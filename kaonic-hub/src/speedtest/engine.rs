//! The two ends of one phase (one direction) of a test: a sender and a receiver of
//! datagrams, over the tunnel (UDP) or the secure link (radio), and of a TCP stream.
//!
//! The receiver drives a datagram phase: it asks with START until data comes, and reports
//! what arrived every [`REPORT_EVERY`]. The sender stops by itself when those reports stop,
//! so a cancel or a fading link never leaves it sending blind. The side that asked for the
//! test also probes the round trip (ECHO) and gives up when the link turns too slow.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until};

use super::stats::{Pace, RateControl, Receiver, kbps};
use super::wire::{self, Body, Message, Report};

const START_WAIT: Duration = Duration::from_secs(6);
const START_EVERY: Duration = Duration::from_millis(300);
pub const REPORT_EVERY: Duration = Duration::from_millis(250);
/// A sender hearing no report for this long stops.
const FEEDBACK_SILENCE: Duration = Duration::from_secs(3);
/// A receiver hearing no data for this long takes the phase as over.
const DATA_SILENCE: Duration = Duration::from_secs(3);
/// After END, late datagrams are still counted for this long.
const END_GRACE: Duration = Duration::from_millis(400);
/// A sender waits this long for the receiver's last report.
const FINAL_WAIT: Duration = Duration::from_secs(3);
/// A receiver gives up this long after the phase should have ended.
const RECEIVE_SLACK: Duration = Duration::from_secs(4);
const PROBE_EVERY: Duration = Duration::from_secs(1);
/// The link is too slow for the mesh's own traffic: no answer to a probe for this long, or
/// a round trip longer than `RTT_LIMIT` `SLOW_IN_A_ROW` times running (one slow answer is
/// queueing at full rate, not a link in trouble).
const PROBE_SILENCE: Duration = Duration::from_secs(6);
const RTT_LIMIT: Duration = Duration::from_secs(4);
const SLOW_IN_A_ROW: u32 = 2;
/// The rate of a paced sender is set again this often from the reports.
const RATE_INTERVAL: Duration = Duration::from_millis(500);
const TCP_CHUNK: usize = 4096;

/// Why a test stopped early: a short code the API turns into words.
pub type Reason = &'static str;
pub type Outcome<T> = Result<T, Reason>;
/// Set to a reason to stop the phase now.
pub type Stop = watch::Receiver<Option<Reason>>;

/// Datagrams to and from the other side, whatever carries them.
pub struct Io {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

impl Io {
    /// A connected UDP socket. The pumps end when the `Io` is dropped.
    pub fn udp(socket: UdpSocket) -> Self {
        let socket = Arc::new(socket);
        let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>(16);
        let (incoming, rx) = mpsc::channel(256);
        let sender = socket.clone();
        tokio::spawn(async move {
            while let Some(bytes) = outgoing.recv().await {
                // A full socket buffer or an unreachable peer is loss, as on the air.
                let _ = sender.send(&bytes).await;
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0; wire::MAX_LEN + 1];
            loop {
                tokio::select! {
                    _ = incoming.closed() => return,
                    read = socket.recv(&mut buffer) => match read {
                        Ok(len) => {
                            let _ = incoming.try_send(buffer[..len].to_vec());
                        }
                        // ICMP unreachable before the other side bound: keep listening.
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    },
                }
            }
        });
        Self { tx, rx }
    }

    /// Mux messages on [`wire::STREAM`] of the secure link to `peer`, sent as bulk link data.
    pub fn link(links: Arc<kaonic_mesh::links::Links>, peer: String, max_packet: usize) -> Self {
        let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>(4);
        let (incoming, rx) = mpsc::channel(256);
        let mut received = links.subscribe();
        let to = peer.clone();
        let sender = links.clone();
        tokio::spawn(async move {
            while let Some(payload) = outgoing.recv().await {
                let mut queue = std::collections::VecDeque::from([kaonic_mux::Message { kind: kaonic_mux::Kind::Data, stream: wire::STREAM, payload }]);
                if let (Some(packet), _) = kaonic_mux::pack(&mut queue, max_packet) {
                    sender.send(&to, &packet).await;
                }
            }
        });
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = incoming.closed() => return,
                    message = received.recv() => match message {
                        Ok(message) if message.peer == peer => {
                            let Ok(frames) = kaonic_mux::parse(&message.packet) else { continue };
                            for frame in frames.iter().filter(|frame| frame.kind == kaonic_mux::Kind::Data && frame.stream == wire::STREAM) {
                                let _ = incoming.try_send(frame.payload.to_vec());
                            }
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => return,
                    },
                }
            }
        });
        Self { tx, rx }
    }

    /// Two ends joined in memory, dropping every `drop_every`th datagram each way (0: none).
    #[cfg(test)]
    pub fn pair(drop_every: u32) -> (Self, Self) {
        fn relay(drop_every: u32) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
            let (tx, mut from) = mpsc::channel::<Vec<u8>>(64);
            let (to, rx) = mpsc::channel(1024);
            tokio::spawn(async move {
                let mut count = 0u32;
                while let Some(bytes) = from.recv().await {
                    count += 1;
                    if drop_every == 0 || !count.is_multiple_of(drop_every) {
                        let _ = to.try_send(bytes);
                    }
                }
            });
            (tx, rx)
        }
        let (a_tx, b_rx) = relay(drop_every);
        let (b_tx, a_rx) = relay(drop_every);
        (Self { tx: a_tx, rx: a_rx }, Self { tx: b_tx, rx: b_rx })
    }

    async fn put(&self, message: &Message) -> Outcome<()> {
        self.tx.send(message.encode()).await.map_err(|_| "closed")
    }
}

/// What one side knows about the phase as it runs; the asking side samples it every second.
#[derive(Clone, Debug, Default)]
pub struct Live {
    /// The receiver's counters: ours, or the other side's last report.
    pub report: Report,
    pub sent_packets: u32,
    pub sent_bytes: u64,
    /// The sender's totals from its END, when we are the receiver.
    pub sender_total: Option<(u32, u64)>,
    pub rtts_ms: Vec<f64>,
    pub rate_kbps: Option<f64>,
    /// From the sending TCP socket (Linux).
    pub retransmits: Option<u32>,
    pub tcp_rtt_ms: Option<f64>,
    /// How long the sender sent.
    pub sent_for: Option<Duration>,
    /// From the first byte received to the last, when we are the receiver.
    pub received_for: Option<Duration>,
}

/// One phase of a session, as either side runs it.
pub struct Phase {
    pub session: u32,
    pub phase: u8,
    pub duration: Duration,
    /// The session's clock for timestamps in DATA and ECHO.
    pub origin: Instant,
    pub live: Arc<Mutex<Live>>,
    /// This side probes the round trip.
    pub probe: bool,
}

impl Phase {
    fn us(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }

    fn update(&self, change: impl FnOnce(&mut Live)) {
        change(&mut self.live.lock().expect("speed test lock"));
    }

    fn message(&self, body: Body) -> Message {
        Message::new(self.session, self.phase, body)
    }
}

fn reason(stop: &Stop) -> Reason {
    stop.borrow().unwrap_or("stopped")
}

/// Round-trip probes, and the verdict when the link gets too slow.
struct Probe {
    enabled: bool,
    next: Instant,
    id: u32,
    heard: Instant,
    slow: u32,
}

impl Probe {
    fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Self { enabled, next: now, id: 0, heard: now, slow: 0 }
    }

    fn due(&self) -> Option<Instant> {
        self.enabled.then_some(self.next)
    }

    async fn tick(&mut self, phase: &Phase, io: &Io) -> Outcome<()> {
        if !self.enabled || Instant::now() < self.next {
            return Ok(());
        }
        if self.heard.elapsed() > PROBE_SILENCE {
            return Err("link_slow");
        }
        io.put(&phase.message(Body::Echo { id: self.id, sent_us: phase.us() as u32 })).await?;
        self.id = self.id.wrapping_add(1);
        self.next = Instant::now() + PROBE_EVERY;
        Ok(())
    }

    fn on_echoed(&mut self, phase: &Phase, sent_us: u32) -> Outcome<()> {
        let rtt = Duration::from_micros((phase.us() as u32).wrapping_sub(sent_us).into());
        self.heard = Instant::now();
        phase.update(|live| live.rtts_ms.push((rtt.as_secs_f64() * 10_000.0).round() / 10.0));
        self.slow = if rtt > RTT_LIMIT { self.slow + 1 } else { 0 };
        if self.slow >= SLOW_IN_A_ROW { Err("link_slow") } else { Ok(()) }
    }
}

/// Handles what every loop handles alike; returns the rest of this phase's messages.
async fn take(phase: &Phase, io: &Io, probe: &mut Probe, bytes: &[u8]) -> Outcome<Option<Body>> {
    let Some(message) = Message::decode(bytes) else { return Ok(None) };
    if message.session != phase.session {
        return Ok(None);
    }
    match message.body {
        Body::Echo { id, sent_us } => {
            io.put(&Message::new(message.session, message.phase, Body::Echoed { id, sent_us })).await?;
            Ok(None)
        }
        Body::Echoed { sent_us, .. } => probe.on_echoed(phase, sent_us).map(|()| None),
        body if message.phase == phase.phase => Ok(Some(body)),
        _ => Ok(None),
    }
}

fn earliest(times: impl IntoIterator<Item = Option<Instant>>) -> Instant {
    times.into_iter().flatten().min().unwrap_or_else(|| Instant::now() + Duration::from_secs(1))
}

/// Sends datagrams of `size` bytes for the phase's duration, once the receiver asks, at the
/// rate `rate` sets from the receiver's reports every [`RATE_INTERVAL`].
pub async fn send_datagrams(phase: &Phase, io: &mut Io, stop: &mut Stop, size: usize, mut rate: RateControl) -> Outcome<()> {
    let mut probe = Probe::new(phase.probe);
    let asked_by = Instant::now() + START_WAIT;
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return Err(reason(stop)),
            bytes = io.rx.recv() => {
                let bytes = bytes.ok_or("closed")?;
                if let Some(Body::Start) = take(phase, io, &mut probe, &bytes).await? {
                    break;
                }
            }
            _ = sleep_until(earliest([Some(asked_by), probe.due()])) => {
                if Instant::now() >= asked_by {
                    return Err("no_start");
                }
                probe.tick(phase, io).await?;
            }
        }
    }

    let started = Instant::now();
    let end = started + phase.duration;
    let mut pace = Pace::new(rate.kbps, started.into_std());
    let (mut seq, mut heard) = (0u32, started);
    let mut next_send = started;
    let (mut interval_end, mut interval_sent, mut interval_report) = (started + RATE_INTERVAL, 0u64, Report::default());
    phase.update(|live| live.rate_kbps = Some(rate.kbps));
    loop {
        let now = Instant::now();
        if now >= end {
            break;
        }
        if now.duration_since(heard) > FEEDBACK_SILENCE {
            return Err("no_feedback");
        }
        let wake = earliest([Some(end), Some(next_send), probe.due(), Some(heard + FEEDBACK_SILENCE), Some(interval_end)]);
        tokio::select! {
            biased;
            _ = stop.changed() => return Err(reason(stop)),
            bytes = io.rx.recv() => {
                let bytes = bytes.ok_or("closed")?;
                if let Some(Body::Report(report)) = take(phase, io, &mut probe, &bytes).await? {
                    heard = Instant::now();
                    phase.update(|live| live.report = report);
                }
            }
            _ = sleep_until(wake) => {
                let now = Instant::now();
                if now >= next_send && now < end {
                    io.put(&phase.message(Body::Data { seq, sent_us: phase.us() as u32, len: size })).await?;
                    seq = seq.wrapping_add(1);
                    phase.update(|live| {
                        live.sent_packets += 1;
                        live.sent_bytes += size as u64;
                    });
                    pace.book(size, now.into_std());
                    next_send = pace.next().into();
                }
                probe.tick(phase, io).await?;
                if now >= interval_end {
                    let (sent, report) = {
                        let live = phase.live.lock().expect("speed test lock");
                        (live.sent_bytes, live.report)
                    };
                    let got = report.packets.saturating_sub(interval_report.packets);
                    let lost = report.lost.saturating_sub(interval_report.lost);
                    let loss = if got + lost == 0 { 0.0 } else { f64::from(lost) / f64::from(got + lost) };
                    let kbps = rate.on_interval(kbps(sent - interval_sent, RATE_INTERVAL), kbps(report.bytes.saturating_sub(interval_report.bytes), RATE_INTERVAL), loss);
                    pace.set_rate(kbps);
                    phase.update(|live| live.rate_kbps = Some(kbps));
                    (interval_end, interval_sent, interval_report) = (now + RATE_INTERVAL, sent, report);
                }
            }
        }
    }
    let (packets, bytes) = {
        let live = phase.live.lock().expect("speed test lock");
        (live.sent_packets, live.sent_bytes)
    };
    phase.update(|live| live.sent_for = Some(started.elapsed()));
    // END three times: it may be lost like any datagram.
    for _ in 0..3 {
        io.put(&phase.message(Body::End { packets, bytes })).await?;
    }
    let deadline = Instant::now() + FINAL_WAIT;
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return Err(reason(stop)),
            bytes = io.rx.recv() => {
                let bytes = bytes.ok_or("closed")?;
                if let Some(Body::Report(report)) = take(phase, io, &mut probe, &bytes).await? {
                    phase.update(|live| live.report = report);
                    if report.last {
                        return Ok(());
                    }
                }
            }
            // The last report was lost: the one before it stands.
            _ = sleep_until(deadline) => return Ok(()),
        }
    }
}

/// Receives a datagram phase: asks for it, counts it and reports every [`REPORT_EVERY`] or
/// every `report_after` datagrams.
pub async fn receive_datagrams(phase: &Phase, io: &mut Io, stop: &mut Stop, report_after: u32) -> Outcome<()> {
    let mut probe = Probe::new(phase.probe);
    let mut receiver = Receiver::default();
    let asked = Instant::now();
    let (mut first, mut last_data, mut ended) = (None::<Instant>, asked, None::<Instant>);
    let (mut next_start, mut next_report, mut unreported) = (asked, asked + REPORT_EVERY, 0u32);
    loop {
        let now = Instant::now();
        match first {
            None if now.duration_since(asked) >= START_WAIT => return Err("no_data"),
            Some(first) if now >= first + phase.duration + RECEIVE_SLACK || now.duration_since(last_data) >= DATA_SILENCE => break,
            _ => {}
        }
        if ended.is_some_and(|ended| now >= ended) {
            break;
        }
        let wake = earliest([first.is_none().then_some(next_start), first.map(|_| next_report), probe.due(), ended, Some(now + Duration::from_secs(1))]);
        tokio::select! {
            biased;
            _ = stop.changed() => return Err(reason(stop)),
            bytes = io.rx.recv() => {
                let bytes = bytes.ok_or("closed")?;
                match take(phase, io, &mut probe, &bytes).await? {
                    Some(Body::Data { seq, sent_us, len }) => {
                        let now = Instant::now();
                        if first.is_none() {
                            first = Some(now);
                            next_report = now + REPORT_EVERY;
                        }
                        last_data = now;
                        receiver.on_data(seq, sent_us, phase.us(), len);
                        let report = receiver.report(false);
                        let span = first.map(|first| now.duration_since(first));
                        phase.update(|live| {
                            live.report = report;
                            live.received_for = span;
                        });
                        unreported += 1;
                        if unreported >= report_after {
                            io.put(&phase.message(Body::Report(report))).await?;
                            (unreported, next_report) = (0, now + REPORT_EVERY);
                        }
                    }
                    Some(Body::End { packets, bytes }) => {
                        phase.update(|live| live.sender_total = Some((packets, bytes)));
                        ended.get_or_insert(Instant::now() + END_GRACE);
                        last_data = Instant::now();
                    }
                    _ => {}
                }
            }
            _ = sleep_until(wake) => {
                let now = Instant::now();
                if first.is_none() && now >= next_start {
                    io.put(&phase.message(Body::Start)).await?;
                    next_start = now + START_EVERY;
                }
                // Reported even when nothing came: the sender stops when the reports do.
                if first.is_some() && now >= next_report {
                    io.put(&phase.message(Body::Report(receiver.report(false)))).await?;
                    (unreported, next_report) = (0, now + REPORT_EVERY);
                }
                probe.tick(phase, io).await?;
            }
        }
    }
    let report = receiver.report(true);
    phase.update(|live| live.report = report);
    for _ in 0..3 {
        io.put(&phase.message(Body::Report(report))).await?;
    }
    Ok(())
}

/// The round trip (µs) and retransmissions of a TCP socket, where the kernel tells.
#[cfg(target_os = "linux")]
pub fn tcp_info(stream: &TcpStream) -> Option<(u32, u32)> {
    use std::os::fd::AsRawFd;
    // SAFETY: tcp_info is plain data; getsockopt writes at most `len` bytes into it.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let done = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, (&raw mut info).cast(), &mut len) };
    (done == 0).then_some((info.tcpi_rtt, info.tcpi_total_retrans))
}

#[cfg(not(target_os = "linux"))]
pub fn tcp_info(_: &TcpStream) -> Option<(u32, u32)> {
    None
}

/// Notes the socket's figures; counts slow round trips in `slow`.
fn note_tcp_info(phase: &Phase, stream: &TcpStream, slow: &mut u32) -> Outcome<()> {
    let Some((rtt_us, retransmits)) = tcp_info(stream) else { return Ok(()) };
    let rtt = Duration::from_micros(rtt_us.into());
    phase.update(|live| {
        live.retransmits = Some(retransmits);
        live.tcp_rtt_ms = Some((rtt.as_secs_f64() * 10_000.0).round() / 10.0);
    });
    *slow = if rtt > RTT_LIMIT { *slow + 1 } else { 0 };
    if *slow >= SLOW_IN_A_ROW { Err("link_slow") } else { Ok(()) }
}

/// Writes for the phase's duration. With `reports`, the receiver's REPORTs come back on the
/// same connection and fill [`Live::report`].
pub async fn send_tcp(phase: &Phase, stream: TcpStream, stop: &mut Stop, reports: bool) -> Outcome<()> {
    let (mut read, mut write) = stream.into_split();
    let started = Instant::now();
    let end = started + phase.duration;
    let chunk: Vec<u8> = (0..TCP_CHUNK).map(|i| (i as u32).wrapping_mul(31) as u8).collect();
    let writer = async {
        let (mut next_check, mut slow) = (started + Duration::from_secs(1), 0);
        while Instant::now() < end {
            tokio::select! {
                written = write.write(&chunk) => {
                    let written = written.map_err(|_| "closed")?;
                    phase.update(|live| live.sent_bytes += written as u64);
                }
                _ = sleep_until(end.min(next_check)) => {}
            }
            if Instant::now() >= next_check {
                note_tcp_info(phase, write.as_ref(), &mut slow)?;
                next_check += Duration::from_secs(1);
            }
        }
        phase.update(|live| live.sent_for = Some(started.elapsed()));
        let _ = note_tcp_info(phase, write.as_ref(), &mut 0);
        let _ = write.shutdown().await;
        Ok(())
    };
    let reader = async {
        if !reports {
            return;
        }
        let mut buffer = [0; wire::REPORT_LEN];
        while read.read_exact(&mut buffer).await.is_ok() {
            if let Some(Message { body: Body::Report(report), session, .. }) = Message::decode(&buffer)
                && session == phase.session
            {
                phase.update(|live| live.report = report);
                if report.last {
                    return;
                }
            }
        }
    };
    tokio::select! {
        biased;
        _ = stop.changed() => Err(reason(stop)),
        (written, _) = async { tokio::join!(writer, async { let _ = tokio::time::timeout_at(end + FINAL_WAIT, reader).await; }) } => written,
    }
}

/// Reads for the phase's duration, counting what arrives. With `report_back`, writes a
/// REPORT to the sender every [`REPORT_EVERY`] and a last one at the end.
pub async fn receive_tcp(phase: &Phase, mut stream: TcpStream, stop: &mut Stop, report_back: bool) -> Outcome<()> {
    let started = Instant::now();
    let give_up = started + phase.duration + RECEIVE_SLACK;
    let mut first = None::<Instant>;
    let mut buffer = vec![0; 16 * 1024];
    let mut next_report = started + REPORT_EVERY;
    let report = |phase: &Phase, last: bool| {
        let live = phase.live.lock().expect("speed test lock");
        phase.message(Body::Report(Report { last, ..live.report })).encode()
    };
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => return Err(reason(stop)),
            read = stream.read(&mut buffer) => match read {
                Ok(0) | Err(_) => break,
                Ok(len) => {
                    let first = *first.get_or_insert_with(Instant::now);
                    phase.update(|live| {
                        live.report.bytes += len as u64;
                        live.report.packets += 1;
                        live.received_for = Some(first.elapsed());
                    });
                }
            },
            _ = sleep_until(give_up.min(next_report)) => {
                if Instant::now() >= give_up {
                    break;
                }
                if report_back {
                    stream.write_all(&report(phase, false)).await.map_err(|_| "closed")?;
                }
                next_report += REPORT_EVERY;
            }
        }
    }
    if report_back {
        let _ = stream.write_all(&report(phase, true)).await;
        let _ = stream.shutdown().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phase(probe: bool, duration_ms: u64) -> Phase {
        Phase { session: 42, phase: 0, duration: Duration::from_millis(duration_ms), origin: Instant::now(), live: Default::default(), probe }
    }

    fn live(phase: &Phase) -> Live {
        phase.live.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn a_lossy_datagram_phase_measures_what_arrived() {
        let (mut a, mut b) = Io::pair(10);
        let (sender, receiver) = (phase(true, 1500), phase(false, 1500));
        let (_keep, mut stop_a) = watch::channel(None);
        let mut stop_b = stop_a.clone();
        let (sent, received) = tokio::join!(
            send_datagrams(&sender, &mut a, &mut stop_a, 700, RateControl::new(300.0, 8.0, 300.0, true)),
            receive_datagrams(&receiver, &mut b, &mut stop_b, u32::MAX),
        );
        assert_eq!((sent, received), (Ok(()), Ok(())));
        let (sent, got) = (live(&sender), live(&receiver));
        assert!(sent.sent_packets > 20, "{sent:?}");
        // Every tenth datagram (and report) is dropped.
        let loss = 1.0 - f64::from(got.report.packets) / f64::from(sent.sent_packets);
        assert!((0.05..0.15).contains(&loss), "loss {loss}: {got:?} of {sent:?}");
        assert_eq!(got.report.bytes, u64::from(got.report.packets) * 700);
        assert_eq!(got.sender_total, Some((sent.sent_packets, sent.sent_bytes)));
        assert_eq!(sent.report.packets, got.report.packets, "the sender has the last report");
        assert!(!sent.rtts_ms.is_empty(), "the asking side probed the round trip");
    }

    #[tokio::test]
    async fn a_paced_phase_keeps_to_its_rate() {
        let (mut a, mut b) = Io::pair(0);
        let (sender, receiver) = (phase(false, 1000), phase(false, 1000));
        let (_keep, mut stop_a) = watch::channel(None);
        let mut stop_b = stop_a.clone();
        let rate = RateControl::new(400.0, 8.0, 400.0, true);
        let (sent, received) = tokio::join!(
            send_datagrams(&sender, &mut a, &mut stop_a, 500, rate),
            receive_datagrams(&receiver, &mut b, &mut stop_b, u32::MAX),
        );
        assert_eq!((sent, received), (Ok(()), Ok(())));
        // 400 kbit/s for one second: 100 datagrams of 500 bytes.
        let packets = live(&sender).sent_packets;
        assert!((95..=102).contains(&packets), "{packets}");
        let got = live(&receiver).report;
        assert_eq!((got.packets, got.lost, got.ooo), (packets, 0, 0));
    }

    #[tokio::test]
    async fn a_sender_without_reports_stops_by_itself() {
        let (mut a, b) = Io::pair(0);
        let sender = phase(false, 10_000);
        let (_keep, mut stop) = watch::channel(None);
        // A receiver that asks once, then goes silent.
        b.tx.send(Message::new(42, 0, Body::Start).encode()).await.unwrap();
        let started = Instant::now();
        let sent = send_datagrams(&sender, &mut a, &mut stop, 500, RateControl::new(40.0, 8.0, 40.0, true)).await;
        assert_eq!(sent, Err("no_feedback"));
        assert!(started.elapsed() < FEEDBACK_SILENCE + Duration::from_secs(1));
        // 40 kbit/s is 10 datagrams a second: about 3 s of them, then nothing.
        assert!((28..=33).contains(&live(&sender).sent_packets), "{}", live(&sender).sent_packets);
        drop(b.rx);
    }

    /// Two ends where a → b carries `kbps` behind a 150 ms queue, dropping what would wait
    /// longer (as the radio's queue for bulk data does); b → a carries everything.
    fn shaped(kbps: f64) -> (Io, Io) {
        let (a_tx, mut from_a) = mpsc::channel::<Vec<u8>>(64);
        let (to_b, b_rx) = mpsc::channel(4096);
        let (b_tx, a_rx) = mpsc::channel(4096);
        tokio::spawn(async move {
            let mut free_at = Instant::now();
            while let Some(bytes) = from_a.recv().await {
                let now = Instant::now();
                if free_at > now + Duration::from_millis(150) {
                    continue;
                }
                free_at = free_at.max(now) + Duration::from_secs_f64(bytes.len() as f64 * 8.0 / (kbps * 1000.0));
                let _ = to_b.try_send(bytes);
            }
        });
        (Io { tx: a_tx, rx: a_rx }, Io { tx: b_tx, rx: b_rx })
    }

    #[tokio::test]
    async fn the_sender_climbs_to_what_the_link_carries_and_holds_just_below() {
        let (mut a, mut b) = shaped(1400.0);
        let (sender, receiver) = (phase(false, 5000), phase(false, 5000));
        let (_keep, mut stop_a) = watch::channel(None);
        let mut stop_b = stop_a.clone();
        // Starting at half a 2400 kbit/s radio, as a test on MCS 6 does.
        let (sent, received) = tokio::join!(
            send_datagrams(&sender, &mut a, &mut stop_a, 750, RateControl::new(1200.0, 8.0, 4800.0, false)),
            receive_datagrams(&receiver, &mut b, &mut stop_b, u32::MAX),
        );
        assert_eq!((sent, received), (Ok(()), Ok(())));
        let rate = live(&sender).rate_kbps.unwrap();
        assert!((1100.0..1600.0).contains(&rate), "settled at {rate} for a 1400 kbit/s link");
        let got = live(&receiver);
        let kbps = got.report.bytes as f64 * 8.0 / 1000.0 / got.received_for.unwrap().as_secs_f64();
        assert!(kbps > 1100.0, "{kbps} kbit/s arrived");
    }

    #[tokio::test]
    async fn a_start_above_a_slow_link_comes_back_to_its_rate() {
        let (mut a, mut b) = shaped(300.0);
        let (sender, receiver) = (phase(false, 5000), phase(false, 5000));
        let (_keep, mut stop_a) = watch::channel(None);
        let mut stop_b = stop_a.clone();
        let (sent, received) = tokio::join!(
            send_datagrams(&sender, &mut a, &mut stop_a, 750, RateControl::new(1200.0, 8.0, 4800.0, false)),
            receive_datagrams(&receiver, &mut b, &mut stop_b, u32::MAX),
        );
        assert_eq!((sent, received), (Ok(()), Ok(())));
        let rate = live(&sender).rate_kbps.unwrap();
        assert!((220.0..360.0).contains(&rate), "settled at {rate} for a 300 kbit/s link");
        let got = live(&receiver);
        let kbps = got.report.bytes as f64 * 8.0 / 1000.0 / got.received_for.unwrap().as_secs_f64();
        assert!(kbps > 240.0, "{kbps} kbit/s arrived");
    }

    #[tokio::test]
    async fn a_stop_ends_the_phase_with_its_reason() {
        let (mut a, _b) = Io::pair(0);
        let receiver = phase(false, 10_000);
        let (stopper, mut stop) = watch::channel(None);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = stopper.send(Some("ptt_active"));
        });
        assert_eq!(receive_datagrams(&receiver, &mut a, &mut stop, 1).await, Err("ptt_active"));
    }

    #[tokio::test]
    async fn tcp_upload_and_download_over_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, receiver) = (phase(false, 800), phase(false, 800));
        let (_keep, mut stop_a) = watch::channel(None);
        let mut stop_b = stop_a.clone();
        let (client, server) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (sent, received) = tokio::join!(send_tcp(&sender, client.unwrap(), &mut stop_a, true), receive_tcp(&receiver, server.unwrap().0, &mut stop_b, true));
        assert_eq!((sent, received), (Ok(()), Ok(())));
        let (sent, got) = (live(&sender), live(&receiver));
        assert!(sent.sent_bytes > 0 && got.report.bytes == sent.sent_bytes, "{sent:?} {got:?}");
        assert_eq!(sent.report.bytes, got.report.bytes, "the last report came back");
        assert!(sent.report.last);
        if cfg!(target_os = "linux") {
            assert!(sent.retransmits.is_some());
        }
    }
}
