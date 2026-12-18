//! A small client for commd: read and set each radio's sub-GHz filter, and read each
//! module's default frequency settings and transmit power limits for the board.
//!
//! Speaks commd's control protocol over UDP (`127.0.0.1:9090`), written here so the hub does
//! not build commd's crates.

use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kaonic_frame::frame::{Frame, FrameSegment};
use kaonic_net::coder::BinaryPacketCoder;
use kaonic_net::network::Network;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::net::UdpSocket;

/// Where commd listens.
pub const DEFAULT_ADDR: &str = "127.0.0.1:9090";
/// commd's packet size and segments per message.
const MTU: usize = 1400;
const SEGMENTS: usize = 5;
/// Datagram size the hub asks for, so each message arrives in one datagram.
const DATAGRAM: usize = 4096;
/// One message in flight at a time.
const QUEUE: usize = 2;
const PATTERN: u16 = 0xBACE;
/// After no answer, commd is not asked again for this long.
const QUIET: Duration = Duration::from_secs(10);
/// commd forgets clients after 75 s of silence; reconnect before that.
const RECONNECT: Duration = Duration::from_secs(60);

type CtrlNetwork = Network<MTU, SEGMENTS, QUEUE, BinaryPacketCoder<MTU>>;
type DatagramNetwork = Network<DATAGRAM, 1, QUEUE, BinaryPacketCoder<DATAGRAM>>;

/// A filter and its passband.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// Name as commd reports it.
    pub label: String,
    /// Lower edge of the passband, kHz.
    pub min_khz: u32,
    /// Upper edge of the passband, kHz.
    pub max_khz: u32,
}

/// A module's filters, the selection (`None` is auto), the one in use, and its band ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filters {
    /// The module's filters; the other fields index into these.
    pub filters: Vec<Filter>,
    /// The filter chosen, `None` for auto.
    pub selected: Option<u8>,
    /// The filter in use now, if any.
    pub active: Option<u8>,
    /// The sub-GHz band's range, kHz, if commd reports it.
    pub sub_ghz: Option<(u32, u32)>,
    /// The 2.4 GHz band's range, kHz, if commd reports it.
    pub band_24: Option<(u32, u32)>,
}

/// A module's frequency settings until it is given others, as commd has them for the board:
/// centre = `freq_hz + channel × spacing_hz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefaultConfig {
    /// Channel 0 frequency, Hz.
    pub freq_hz: u64,
    /// Channel spacing, Hz.
    pub spacing_hz: u64,
    /// Channel number.
    pub channel: u16,
}

/// Why a request to commd failed.
#[derive(Debug)]
pub enum Error {
    /// No answer, or no daemon.
    Unreachable,
    /// commd answered `Error`: no such module or filter.
    Refused,
    /// An answer this client does not understand.
    Protocol,
}

/// A client of one commd. Requests share one socket and go one at a time; after a request
/// goes unanswered, commd is not asked again for a while.
pub struct Commd {
    addr: SocketAddr,
    /// Sent in the connect, e.g. `kaonic-hub/0.4.0`.
    version: String,
    timeout: Duration,
    /// One socket for the hub's life.
    link: tokio::sync::Mutex<Option<Link>>,
    quiet_until: Mutex<Option<Instant>>,
}

/// The socket to commd.
struct Link {
    socket: UdpSocket,
    /// When the hub last connected.
    connected: Option<Instant>,
    network: Box<CtrlNetwork>,
    datagrams: Box<DatagramNetwork>,
    /// Start of the reassembly clock (monotonic, unlike the wall clock).
    epoch: Instant,
}

impl Commd {
    /// A client of the commd at `addr`, introducing itself as `version`.
    pub fn new(addr: SocketAddr, version: &str) -> Self {
        Self {
            addr,
            version: version.to_owned(),
            timeout: Duration::from_millis(300),
            link: tokio::sync::Mutex::new(None),
            quiet_until: Mutex::new(None),
        }
    }

    /// The module's filters, the selection and the one in use, and its band ranges.
    pub async fn filters(&self, module: usize) -> Result<Filters, Error> {
        // GetFiltersRequest { module }
        let mut request = Vec::new();
        variant(&mut request, "GetFiltersRequest");
        array(&mut request, 1);
        uint(&mut request, module as u64);
        let reply = self.request(&request).await?;
        let mut reader = Reader(&reply);
        let (name, value) = reader.variant()?;
        match (name.as_str(), value) {
            ("GetFiltersResponse", true) => {
                // GetFiltersResponse { module, filters, selected, active, ranges }
                if reader.array()? != 5 {
                    return Err(Error::Protocol);
                }
                reader.uint()?;
                let count = reader.array()?;
                let mut filters = Vec::with_capacity(count.min(16));
                for _ in 0..count {
                    // FilterInfo { label, min_khz, max_khz }
                    if reader.array()? != 3 {
                        return Err(Error::Protocol);
                    }
                    let label = reader.str()?;
                    let min_khz = reader.u32()?;
                    let max_khz = reader.u32()?;
                    filters.push(Filter { label, min_khz, max_khz });
                }
                let selected = reader.option_u8()?;
                let active = reader.option_u8()?;
                let mut answer = Filters { filters, selected, active, sub_ghz: None, band_24: None };
                for _ in 0..reader.array()? {
                    // BandRangeInfo { band, min_khz, max_khz }
                    if reader.array()? != 3 {
                        return Err(Error::Protocol);
                    }
                    let band = reader.str()?;
                    let range = Some((reader.u32()?, reader.u32()?));
                    match band.as_str() {
                        "Band09" => answer.sub_ghz = range,
                        "Band24" => answer.band_24 = range,
                        _ => {}
                    }
                }
                Ok(answer)
            }
            ("Error", false) => Err(Error::Refused),
            _ => Err(Error::Protocol),
        }
    }

    /// Selects a filter (`None` is auto).
    pub async fn set_filter(&self, module: usize, filter: Option<u8>) -> Result<(), Error> {
        // SetFilterRequest { module, filter }
        let mut request = Vec::new();
        variant(&mut request, "SetFilterRequest");
        array(&mut request, 2);
        uint(&mut request, module as u64);
        match filter {
            Some(index) => uint(&mut request, u64::from(index)),
            None => request.push(0xc0),
        }
        let reply = self.request(&request).await?;
        let (name, value) = Reader(&reply).variant()?;
        match (name.as_str(), value) {
            ("SetFilterResponse", false) => Ok(()),
            ("Error", false) => Err(Error::Refused),
            _ => Err(Error::Protocol),
        }
    }

    /// The module's default frequency settings for this board. An older commd does not know
    /// the message; its silence does not stop the other requests.
    pub async fn default_config(&self, module: usize) -> Result<DefaultConfig, Error> {
        // GetDefaultRadioConfigRequest { module }
        let mut request = Vec::new();
        variant(&mut request, "GetDefaultRadioConfigRequest");
        array(&mut request, 1);
        uint(&mut request, module as u64);
        let reply = self.request_with(&request, false).await?;
        let mut reader = Reader(&reply);
        let (name, value) = reader.variant()?;
        match (name.as_str(), value) {
            ("GetDefaultRadioConfigResponse", true) => {
                // GetDefaultRadioConfigResponse { module, config: RadioConfig { freq, channel_spacing, channel, bandwidth_filter } }
                if reader.array()? != 2 {
                    return Err(Error::Protocol);
                }
                reader.uint()?;
                if reader.array()? != 4 {
                    return Err(Error::Protocol);
                }
                let freq_hz = reader.uint()?;
                let spacing_hz = reader.uint()?;
                let channel = u16::try_from(reader.uint()?).map_err(|_| Error::Protocol)?;
                Ok(DefaultConfig { freq_hz, spacing_hz, channel })
            }
            ("Error", false) => Err(Error::Refused),
            _ => Err(Error::Protocol),
        }
    }

    /// The highest TX power the module's board takes, per modulation. An older commd does
    /// not know the message; its silence does not stop the other requests.
    pub async fn radio_limits(&self, module: usize) -> Result<crate::radio_config::TxPowerLimits, Error> {
        // GetRadioLimitsRequest { module }
        let mut request = Vec::new();
        variant(&mut request, "GetRadioLimitsRequest");
        array(&mut request, 1);
        uint(&mut request, module as u64);
        let reply = self.request_with(&request, false).await?;
        let mut reader = Reader(&reply);
        let (name, value) = reader.variant()?;
        match (name.as_str(), value) {
            ("GetRadioLimitsResponse", true) => {
                // GetRadioLimitsResponse { module, ofdm_tx_power, qpsk_tx_power, fsk_tx_power }
                if reader.array()? != 4 {
                    return Err(Error::Protocol);
                }
                reader.uint()?;
                Ok(crate::radio_config::TxPowerLimits { ofdm: reader.powers()?, qpsk: reader.powers()?, fsk: reader.powers()? })
            }
            ("Error", false) => Err(Error::Refused),
            _ => Err(Error::Protocol),
        }
    }

    async fn request(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        self.request_with(payload, true).await
    }

    /// `quiet`: whether silence makes the client stop asking for a while.
    async fn request_with(&self, payload: &[u8], quiet: bool) -> Result<Vec<u8>, Error> {
        if self.quiet_until.lock().expect("commd lock").is_some_and(|until| Instant::now() < until) {
            return Err(Error::Unreachable);
        }
        let result = tokio::time::timeout(self.timeout, self.exchange(payload)).await;
        match result {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(error)) => {
                log::debug!("commd {}: {error}", self.addr);
                if quiet {
                    self.go_quiet();
                }
                Err(Error::Unreachable)
            }
            Err(_) => {
                log::debug!("commd {}: no answer", self.addr);
                if quiet {
                    self.go_quiet();
                }
                Err(Error::Unreachable)
            }
        }
    }

    fn go_quiet(&self) {
        *self.quiet_until.lock().expect("commd lock") = Some(Instant::now() + QUIET);
    }

    async fn exchange(&self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut link = self.link.lock().await;
        if link.is_none() {
            let local: SocketAddr = if self.addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().expect("valid address");
            let socket = UdpSocket::bind(local).await?;
            socket.connect(self.addr).await?;
            *link = Some(Link {
                socket,
                connected: None,
                network: Box::new(CtrlNetwork::new(BinaryPacketCoder::new())),
                datagrams: Box::new(DatagramNetwork::new(BinaryPacketCoder::new())),
                epoch: Instant::now(),
            });
        }
        let link = link.as_mut().expect("link opened");

        let connected = match link.connected.take() {
            Some(at) if at.elapsed() <= RECONNECT => at,
            _ => {
                self.connect(link).await?;
                Instant::now()
            }
        };
        // Restored only on success, so a failed request forces a reconnect.
        let reply = link.ask(payload).await?;
        link.connected = Some(connected);
        Ok(reply)
    }

    /// Connects for config only (no frames), with large datagrams only when commd is on this
    /// device. An older commd does not answer; the hub then continues without connecting.
    async fn connect(&self, link: &mut Link) -> io::Result<()> {
        // ConnectRequest { version, mtu, events }
        let mut connect = Vec::new();
        variant(&mut connect, "ConnectRequest");
        array(&mut connect, 3);
        string(&mut connect, &self.version);
        uint(&mut connect, if self.addr.ip().is_loopback() { DATAGRAM } else { MTU } as u64);
        connect.push(0xc2);
        let Ok(reply) = tokio::time::timeout(self.timeout / 2, link.ask(&connect)).await else {
            log::debug!("commd {}: no answer to the connect, asking without it", self.addr);
            return Ok(());
        };
        // ConnectResponse { version, mtu }
        let reply = reply?;
        let mut reader = Reader(&reply);
        let accepted = matches!(reader.variant(), Ok((name, true)) if name == "ConnectResponse")
            && reader.array().is_ok_and(|len| len == 2)
            && reader.str().is_ok()
            && reader.uint().is_ok();
        if accepted { Ok(()) } else { Err(io::Error::other("commd refused the connect")) }
    }
}

impl Link {
    /// Sends one request and waits for its answer, skipping anything else.
    async fn ask(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        // Drop what commd pushed meanwhile (it sends frames to its clients).
        let mut buffer = vec![0u8; DATAGRAM];
        while self.socket.try_recv(&mut buffer).is_ok() {}

        let id = OsRng.next_u32();
        let mut message = Vec::with_capacity(12 + payload.len());
        message.extend_from_slice(&PATTERN.to_le_bytes());
        message.extend_from_slice(&0u16.to_le_bytes());
        message.extend_from_slice(&id.to_le_bytes());
        message.extend_from_slice(&0u32.to_le_bytes());
        message.extend_from_slice(payload);

        let mut frames = Box::new([Frame::<MTU>::new(); SEGMENTS]);
        let segments = self.network.transmit(&message, OsRng, &mut frames[..]).map_err(|_| io::Error::other("message too large"))?;
        for segment in segments {
            self.socket.send(segment.as_slice()).await?;
        }

        let mut assembled = Box::new(FrameSegment::<MTU, SEGMENTS>::new());
        let mut whole = Box::new(FrameSegment::<DATAGRAM, 1>::new());
        loop {
            let length = self.socket.recv(&mut buffer).await?;
            let now = self.epoch.elapsed().as_millis() + 1;
            let bytes = if length <= MTU {
                let mut frame = Frame::<MTU>::new();
                frame.copy_from_slice(&buffer[..length]);
                if self.network.receive(now, &frame).is_err() {
                    continue;
                }
                match self.network.process(now, &mut assembled) {
                    Ok(packet) => packet.as_slice().to_vec(),
                    Err(_) => continue,
                }
            } else {
                let mut frame = Box::new(Frame::<DATAGRAM>::new());
                frame.copy_from_slice(&buffer[..length]);
                if self.datagrams.receive(now, &frame).is_err() {
                    continue;
                }
                match self.datagrams.process(now, &mut whole) {
                    Ok(packet) => packet.as_slice().to_vec(),
                    Err(_) => continue,
                }
            };
            // Header: pattern u16, version u16, id u32, flags u32 (little-endian).
            let Some((&[p0, p1, _, _, i0, i1, i2, i3, ..], body)) = bytes.split_first_chunk::<12>() else { continue };
            if u16::from_le_bytes([p0, p1]) == PATTERN && u32::from_le_bytes([i0, i1, i2, i3]) == id {
                return Ok(body.to_vec());
            }
        }
    }
}

fn now_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis())
}

/* ── the MessagePack this needs ── */

fn array(out: &mut Vec<u8>, len: usize) {
    if len < 16 {
        out.push(0x90 | len as u8);
    } else {
        out.push(0xdc);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn uint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0x7f => out.push(value as u8),
        0x80..=0xff => out.extend_from_slice(&[0xcc, value as u8]),
        0x100..=0xffff => {
            out.push(0xcd);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xce);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(0xcf);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn string(out: &mut Vec<u8>, text: &str) {
    let len = text.len();
    if len < 32 {
        out.push(0xa0 | len as u8);
    } else if len < 256 {
        out.extend_from_slice(&[0xd9, len as u8]);
    } else {
        out.push(0xda);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(text.as_bytes());
}

/// The start of a variant with a value: a one-entry map from its name.
fn variant(out: &mut Vec<u8>, name: &str) {
    out.push(0x81);
    string(out, name);
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let (&first, rest) = self.0.split_first().ok_or(Error::Protocol)?;
        self.0 = rest;
        Ok(first)
    }

    fn bytes(&mut self, len: usize) -> Result<&[u8], Error> {
        if self.0.len() < len {
            return Err(Error::Protocol);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn be(&mut self, len: usize) -> Result<u64, Error> {
        Ok(self.bytes(len)?.iter().fold(0u64, |value, byte| value << 8 | u64::from(*byte)))
    }

    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn uint(&mut self) -> Result<u64, Error> {
        match self.byte()? {
            byte @ 0x00..=0x7f => Ok(u64::from(byte)),
            0xcc => self.be(1),
            0xcd => self.be(2),
            0xce => self.be(4),
            0xcf => self.be(8),
            _ => Err(Error::Protocol),
        }
    }

    fn array(&mut self) -> Result<usize, Error> {
        match self.byte()? {
            byte @ 0x90..=0x9f => Ok(usize::from(byte & 0x0f)),
            0xdc => Ok(self.be(2)? as usize),
            0xdd => Ok(self.be(4)? as usize),
            _ => Err(Error::Protocol),
        }
    }

    fn str(&mut self) -> Result<String, Error> {
        let len = match self.byte()? {
            byte @ 0xa0..=0xbf => usize::from(byte & 0x1f),
            0xd9 => self.be(1)? as usize,
            0xda => self.be(2)? as usize,
            0xdb => self.be(4)? as usize,
            _ => return Err(Error::Protocol),
        };
        String::from_utf8(self.bytes(len)?.to_vec()).map_err(|_| Error::Protocol)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.uint()?).map_err(|_| Error::Protocol)
    }

    /// A TX power register value, 0 to 31.
    fn power(&mut self) -> Result<u8, Error> {
        u8::try_from(self.uint()?).ok().filter(|power| *power <= crate::radio_config::TX_POWER_REGISTER_MAX).ok_or(Error::Protocol)
    }

    /// A table of TX power values, one per rate: exactly `N` of them.
    fn powers<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        if self.array()? != N {
            return Err(Error::Protocol);
        }
        let mut powers = [0u8; N];
        for power in &mut powers {
            *power = self.power()?;
        }
        Ok(powers)
    }

    fn option_u8(&mut self) -> Result<Option<u8>, Error> {
        if self.peek() == Some(0xc0) {
            self.byte()?;
            return Ok(None);
        }
        u8::try_from(self.uint()?).map(Some).map_err(|_| Error::Protocol)
    }

    /// A variant's name, and whether a value follows.
    fn variant(&mut self) -> Result<(String, bool), Error> {
        if self.peek() == Some(0x81) {
            self.byte()?;
            return Ok((self.str()?, true));
        }
        Ok((self.str()?, false))
    }
}

/// A fake commd for tests: answers the filter messages from a fixed table.
pub struct FakeCommd {
    /// Where it listens (the bound port when asked for port 0).
    pub addr: SocketAddr,
    /// The selection per module, as last set.
    pub selected: std::sync::Arc<Mutex<Vec<Option<u8>>>>,
    /// When false, connect requests go unanswered, as with an older commd.
    pub knows_connect: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl FakeCommd {
    /// Listens on `addr`; needs a tokio runtime.
    pub async fn spawn(addr: SocketAddr, modules: usize, filters: Vec<Filter>, sub_ghz: (u32, u32)) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        let addr = socket.local_addr()?;
        let selected = std::sync::Arc::new(Mutex::new(vec![None; modules]));
        let state = selected.clone();
        let knows_connect = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let knows = knows_connect.clone();
        tokio::spawn(async move {
            let mut network = Box::new(CtrlNetwork::new(BinaryPacketCoder::new()));
            let mut assembled = Box::new(FrameSegment::<MTU, SEGMENTS>::new());
            let mut buffer = vec![0u8; MTU];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
                let now = now_ms();
                let mut frame = Frame::<MTU>::new();
                frame.copy_from_slice(&buffer[..length]);
                if network.receive(now, &frame).is_err() {
                    continue;
                }
                let Ok(packet) = network.process(now, &mut assembled) else { continue };
                let bytes = packet.as_slice().to_vec();
                if bytes.len() < 12 {
                    continue;
                }
                let is_connect = Reader(&bytes[12..]).variant().is_ok_and(|(name, _)| name == "ConnectRequest");
                if is_connect && !knows.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                let reply = Self::answer(&state, &filters, sub_ghz, &bytes[12..]);
                let mut message = bytes[..12].to_vec();
                message.extend_from_slice(&reply);
                let mut frames = Box::new([Frame::<MTU>::new(); SEGMENTS]);
                let Ok(segments) = network.transmit(&message, OsRng, &mut frames[..]) else { continue };
                for segment in segments {
                    let _ = socket.send_to(segment.as_slice(), peer).await;
                }
            }
        });
        Ok(Self { addr, selected, knows_connect })
    }

    fn answer(state: &Mutex<Vec<Option<u8>>>, filters: &[Filter], sub_ghz: (u32, u32), payload: &[u8]) -> Vec<u8> {
        let mut reply = Vec::new();
        let mut reader = Reader(payload);
        let mut selected = state.lock().expect("fake commd lock");
        match reader.variant() {
            Ok((name, true)) if name == "GetFiltersRequest" => {
                let module = reader.array().and_then(|_| reader.uint()).ok().map(|module| module as usize);
                let Some(&current) = module.and_then(|module| selected.get(module)) else {
                    string(&mut reply, "Error");
                    return reply;
                };
                variant(&mut reply, "GetFiltersResponse");
                array(&mut reply, 5);
                uint(&mut reply, module.unwrap_or_default() as u64);
                array(&mut reply, filters.len());
                for filter in filters {
                    array(&mut reply, 3);
                    string(&mut reply, &filter.label);
                    uint(&mut reply, u64::from(filter.min_khz));
                    uint(&mut reply, u64::from(filter.max_khz));
                }
                let active = current.or((!filters.is_empty()).then_some(0));
                for value in [current, active] {
                    match value {
                        Some(index) => uint(&mut reply, u64::from(index)),
                        None => reply.push(0xc0),
                    }
                }
                array(&mut reply, 2);
                for (band, (min, max)) in [("Band09", sub_ghz), ("Band24", (2_400_000, 2_483_500))] {
                    array(&mut reply, 3);
                    string(&mut reply, band);
                    uint(&mut reply, u64::from(min));
                    uint(&mut reply, u64::from(max));
                }
            }
            Ok((name, true)) if name == "GetDefaultRadioConfigRequest" => {
                let module = reader.array().and_then(|_| reader.uint()).ok().map(|module| module as usize);
                match module.filter(|module| *module < selected.len()) {
                    Some(module) => {
                        variant(&mut reply, "GetDefaultRadioConfigResponse");
                        array(&mut reply, 2);
                        uint(&mut reply, module as u64);
                        array(&mut reply, 4);
                        // The fake is a Kaonic 1X: 433.92 MHz, channel 0.
                        uint(&mut reply, 433_920_000);
                        uint(&mut reply, 200_000);
                        uint(&mut reply, 0);
                        string(&mut reply, "Narrow");
                    }
                    None => string(&mut reply, "Error"),
                }
            }
            Ok((name, true)) if name == "GetRadioLimitsRequest" => {
                let module = reader.array().and_then(|_| reader.uint()).ok().map(|module| module as usize);
                match module.filter(|module| *module < selected.len()) {
                    Some(module) => {
                        // Lower than the hub's own table, so a test sees whose limits apply.
                        variant(&mut reply, "GetRadioLimitsResponse");
                        array(&mut reply, 4);
                        uint(&mut reply, module as u64);
                        for table in [&[22, 22, 22, 22, 20, 18, 16][..], &[17, 17, 17, 16, 16], &[15; 6]] {
                            array(&mut reply, table.len());
                            for &power in table {
                                uint(&mut reply, power);
                            }
                        }
                    }
                    None => string(&mut reply, "Error"),
                }
            }
            Ok((name, true)) if name == "SetFilterRequest" => {
                let request = reader.array().and_then(|_| Ok((reader.uint()? as usize, reader.option_u8()?)));
                match request {
                    Ok((module, filter)) if module < selected.len() && filter.is_none_or(|index| usize::from(index) < filters.len()) => {
                        selected[module] = filter;
                        string(&mut reply, "SetFilterResponse");
                    }
                    _ => string(&mut reply, "Error"),
                }
            }
            Ok((name, true)) if name == "ConnectRequest" => {
                let request = reader.array().and_then(|_| Ok((reader.str()?, reader.uint()?, reader.byte()?)));
                match request {
                    // Only accept a connect with events off.
                    Ok((_, mtu, 0xc2)) => {
                        variant(&mut reply, "ConnectResponse");
                        array(&mut reply, 2);
                        string(&mut reply, "fake-commd/1");
                        uint(&mut reply, mtu.clamp(MTU as u64, DATAGRAM as u64));
                    }
                    _ => string(&mut reply, "Error"),
                }
            }
            _ => string(&mut reply, "NotImplemented"),
        }
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// kaonic-ctrl's own encoding (rmp-serde), as its protocol tests pin it.
    #[test]
    fn requests_are_encoded_as_commd_expects() {
        let mut get = Vec::new();
        variant(&mut get, "GetFiltersRequest");
        array(&mut get, 1);
        uint(&mut get, 1);
        let mut expected = vec![0x81, 0xb1];
        expected.extend_from_slice(b"GetFiltersRequest");
        expected.extend_from_slice(&[0x91, 0x01]);
        assert_eq!(get, expected);

        let mut set = Vec::new();
        variant(&mut set, "SetFilterRequest");
        array(&mut set, 2);
        uint(&mut set, 1);
        uint(&mut set, 2);
        let mut expected = vec![0x81, 0xb0];
        expected.extend_from_slice(b"SetFilterRequest");
        expected.extend_from_slice(&[0x92, 0x01, 0x02]);
        assert_eq!(set, expected);
    }

    #[test]
    fn a_filters_response_from_rmp_serde_is_read() {
        // rmp-serde's bytes for GetFiltersResponse { module: 1, filters: [{ "Wide", 730000,
        // 960000 }], selected: None, active: Some(0), ranges: [{ Band09, 863000, 928000 }] }.
        let mut bytes = vec![0x81, 0xb2];
        bytes.extend_from_slice(b"GetFiltersResponse");
        bytes.extend_from_slice(&[0x95, 0x01, 0x91, 0x93, 0xa4]);
        bytes.extend_from_slice(b"Wide");
        bytes.extend_from_slice(&[0xce, 0x00, 0x0b, 0x23, 0x90, 0xce, 0x00, 0x0e, 0xa6, 0x00, 0xc0, 0x00, 0x91, 0x93, 0xa6]);
        bytes.extend_from_slice(b"Band09");
        bytes.extend_from_slice(&[0xce, 0x00, 0x0d, 0x2b, 0x18, 0xce, 0x00, 0x0e, 0x29, 0x00]);
        let mut reader = Reader(&bytes);
        assert_eq!(reader.variant().unwrap(), ("GetFiltersResponse".to_owned(), true));
        assert_eq!(reader.array().unwrap(), 5);
        assert_eq!(reader.uint().unwrap(), 1);
        assert_eq!(reader.array().unwrap(), 1);
        assert_eq!(reader.array().unwrap(), 3);
        assert_eq!(reader.str().unwrap(), "Wide");
        assert_eq!(reader.u32().unwrap(), 730_000);
        assert_eq!(reader.u32().unwrap(), 960_000);
        assert_eq!(reader.option_u8().unwrap(), None);
        assert_eq!(reader.option_u8().unwrap(), Some(0));
        assert_eq!(reader.array().unwrap(), 1);
        assert_eq!(reader.array().unwrap(), 3);
        assert_eq!(reader.str().unwrap(), "Band09");
        assert_eq!(reader.u32().unwrap(), 863_000);
        assert_eq!(reader.u32().unwrap(), 928_000);
        assert!(reader.0.is_empty());
    }

    #[test]
    fn integers_and_strings_round_trip() {
        for value in [0, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000] {
            let mut out = Vec::new();
            uint(&mut out, value);
            assert_eq!(Reader(&out).uint().unwrap(), value);
        }
        for len in [0, 31, 32, 255, 256] {
            let text = "x".repeat(len);
            let mut out = Vec::new();
            string(&mut out, &text);
            assert_eq!(Reader(&out).str().unwrap(), text);
        }
        assert!(Reader(&[0xa5, b'a']).str().is_err());
        assert!(Reader(&[0xcd, 0x01, 0x00]).option_u8().is_err());
    }

    #[tokio::test]
    async fn the_client_talks_to_a_commd_over_udp() {
        let table = vec![
            Filter { label: "Wide 730–960 MHz".into(), min_khz: 730_000, max_khz: 960_000 },
            Filter { label: "868 MHz".into(), min_khz: 862_000, max_khz: 876_000 },
        ];
        let fake = FakeCommd::spawn("127.0.0.1:0".parse().unwrap(), 2, table.clone(), (863_000, 928_000)).await.unwrap();
        let commd = Commd::new(fake.addr, "kaonic-hub/test");
        let filters = commd.filters(1).await.unwrap();
        assert_eq!(filters, Filters { filters: table, selected: None, active: Some(0), sub_ghz: Some((863_000, 928_000)), band_24: Some((2_400_000, 2_483_500)) });
        commd.set_filter(1, Some(1)).await.unwrap();
        assert_eq!(commd.filters(1).await.unwrap().selected, Some(1));
        assert!(matches!(commd.set_filter(1, Some(5)).await, Err(Error::Refused)));
        assert!(matches!(commd.filters(5).await, Err(Error::Refused)));
        commd.set_filter(1, None).await.unwrap();
        assert_eq!(fake.selected.lock().unwrap()[1], None);
        assert_eq!(commd.default_config(0).await.unwrap(), DefaultConfig { freq_hz: 433_920_000, spacing_hz: 200_000, channel: 0 });
        assert!(matches!(commd.default_config(5).await, Err(Error::Refused)));
        let limits = commd.radio_limits(1).await.unwrap();
        assert_eq!(limits, crate::radio_config::TxPowerLimits { ofdm: [22, 22, 22, 22, 20, 18, 16], qpsk: [17, 17, 17, 16, 16], fsk: [15; 6] });
        assert!(matches!(commd.radio_limits(5).await, Err(Error::Refused)));

        // Nobody there: unreachable, and not asked again for a while.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nobody = Commd::new(silent.local_addr().unwrap(), "kaonic-hub/test");
        let started = Instant::now();
        assert!(matches!(nobody.filters(0).await, Err(Error::Unreachable)));
        assert!(matches!(nobody.filters(0).await, Err(Error::Unreachable)));
        assert!(started.elapsed() < Duration::from_millis(600));

        // An older commd is still usable.
        fake.knows_connect.store(false, std::sync::atomic::Ordering::Relaxed);
        let unconnected = Commd::new(fake.addr, "kaonic-hub/test");
        assert_eq!(unconnected.filters(1).await.unwrap().filters.len(), 2);

        // An older commd that ignores the default request does not silence the rest.
        let older = Commd::new(silent.local_addr().unwrap(), "kaonic-hub/test");
        assert!(matches!(older.default_config(0).await, Err(Error::Unreachable)));
        assert!(older.quiet_until.lock().unwrap().is_none());
    }

    /// kaonic-ctrl pins the connect messages to these bytes.
    #[test]
    fn the_connect_messages_are_encoded_as_commd_expects() {
        let mut connect = Vec::new();
        variant(&mut connect, "ConnectRequest");
        array(&mut connect, 3);
        string(&mut connect, "hub/1");
        uint(&mut connect, 4096);
        connect.push(0xc2);
        let mut expected = vec![0x81, 0xae];
        expected.extend_from_slice(b"ConnectRequest");
        expected.extend_from_slice(&[0x93, 0xa5]);
        expected.extend_from_slice(b"hub/1");
        expected.extend_from_slice(&[0xcd, 0x10, 0x00, 0xc2]);
        assert_eq!(connect, expected);
    }

    /// kaonic-ctrl pins the limits messages to these bytes.
    #[test]
    fn the_limits_messages_are_encoded_as_commd_expects() {
        let mut get = Vec::new();
        variant(&mut get, "GetRadioLimitsRequest");
        array(&mut get, 1);
        uint(&mut get, 1);
        let mut expected = vec![0x81, 0xb5];
        expected.extend_from_slice(b"GetRadioLimitsRequest");
        expected.extend_from_slice(&[0x91, 0x01]);
        assert_eq!(get, expected);

        let mut reply = vec![0x81, 0xb6];
        reply.extend_from_slice(b"GetRadioLimitsResponse");
        reply.extend_from_slice(&[0x94, 0x00, 0x97, 25, 25, 25, 25, 23, 21, 19]);
        reply.extend_from_slice(&[0x95, 20, 20, 20, 20, 20, 0x96, 20, 20, 20, 20, 20, 20]);
        let mut reader = Reader(&reply);
        assert_eq!(reader.variant().unwrap(), ("GetRadioLimitsResponse".to_owned(), true));
        assert_eq!(reader.array().unwrap(), 4);
        reader.uint().unwrap();
        assert_eq!(reader.powers::<7>().unwrap(), [25, 25, 25, 25, 23, 21, 19]);
        assert_eq!(reader.powers::<5>().unwrap(), [20; 5]);
        // A table of the wrong length is refused.
        assert!(reader.powers::<5>().is_err());
        // Above the register's range is refused, never taken as a limit.
        assert!(Reader(&[32]).power().is_err());
        assert_eq!(Reader(&[31]).power().unwrap(), 31);
    }

    /// kaonic-ctrl pins `GetDefaultRadioConfigRequest { module: 1 }` to these bytes.
    #[test]
    fn the_default_request_is_encoded_as_commd_expects() {
        let mut get = Vec::new();
        variant(&mut get, "GetDefaultRadioConfigRequest");
        array(&mut get, 1);
        uint(&mut get, 1);
        let mut expected = vec![0x81, 0xbc];
        expected.extend_from_slice(b"GetDefaultRadioConfigRequest");
        expected.extend_from_slice(&[0x91, 0x01]);
        assert_eq!(get, expected);
    }
}
