//! Moving a package from the admin to a node over the radio, in the background.
//!
//! The admin sends the package gzipped, in chunks that each fit one radio packet, on its own
//! mux stream over the node's authenticated link. The node writes each chunk where it belongs
//! in a file and answers with what it has: every chunk below `base`, and a bitmap of the 64
//! after it. The admin keeps a window of chunks in flight, sends again what was not
//! confirmed in time, and paces itself to a share of the airtime, pausing while someone talks.
//!
//! What the node has received is kept on disk, so a transfer cut by the radio, or by either
//! side restarting, goes on where it stopped when the admin offers the same package again.
//! Once every chunk is in, the node checks the whole file's SHA-256 and unpacks it; the
//! package is then installed through the node's own update path, by a remote request.
//!
//! Messages: `tag u8 | id [8]` then
//! - OFFER (1): `size u32 | unpacked u32 | sha256 [32]`
//! - STATUS (2): `base u32 | bitmap u64 | state u8` (0 receiving, 1 ready, 2 bad)
//! - CHUNK (3): `index u32 | bytes`
//! - CANCEL (4): nothing

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use kaonic_mux::{Kind, Message as MuxMessage};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::app::App;

/// The mux stream for transfers.
pub const STREAM: u8 = 7;
/// Bytes of package per chunk: with its header, one mux message in one radio packet.
pub const CHUNK: usize = 720;
/// The largest package sent (gzipped).
pub const MAX_SIZE: u32 = 64 * 1024 * 1024;
/// Chunks sent and not yet confirmed.
const WINDOW: usize = 16;
/// The node confirms after this many chunks, or after `ACK_DELAY` without one.
const ACK_EVERY: u32 = 8;
const ACK_DELAY: Duration = Duration::from_millis(300);
/// A chunk not confirmed for this long is sent again; twice as long after each resend
/// without progress, up to `RTO_MAX`.
const RTO: Duration = Duration::from_millis(2500);
const RTO_MAX: Duration = Duration::from_secs(20);
/// The share of the airtime a transfer may use.
const AIRTIME_SHARE: f64 = 0.5;
/// Airtime per byte when the radio's bit rate is not known: about 100 kbit/s.
const NOMINAL_US_PER_BYTE: u64 = 80;
/// A node that never answers an offer for this long does not take transfers (an older hub).
const FIRST_ANSWER: Duration = Duration::from_secs(90);
/// The node saves what it has received after this many chunks.
const SAVE_EVERY: u32 = 32;

const OFFER: u8 = 1;
const STATUS: u8 = 2;
const DATA: u8 = 3;
const CANCEL: u8 = 4;

/// A transfer's id: the first 8 bytes of the gzipped package's SHA-256.
pub type Id = [u8; 8];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    Receiving,
    /// Complete, checked and unpacked: ready to install.
    Ready,
    /// Complete but not what was offered; the node dropped it.
    Bad,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Offer { id: Id, size: u32, unpacked: u32, sha256: [u8; 32] },
    Status { id: Id, base: u32, bitmap: u64, state: Received },
    Chunk { id: Id, index: u32, bytes: Vec<u8> },
    Cancel { id: Id },
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + CHUNK);
        match self {
            Frame::Offer { id, size, unpacked, sha256 } => {
                out.push(OFFER);
                out.extend_from_slice(id);
                out.extend_from_slice(&size.to_be_bytes());
                out.extend_from_slice(&unpacked.to_be_bytes());
                out.extend_from_slice(sha256);
            }
            Frame::Status { id, base, bitmap, state } => {
                out.push(STATUS);
                out.extend_from_slice(id);
                out.extend_from_slice(&base.to_be_bytes());
                out.extend_from_slice(&bitmap.to_be_bytes());
                out.push(match state {
                    Received::Receiving => 0,
                    Received::Ready => 1,
                    Received::Bad => 2,
                });
            }
            Frame::Chunk { id, index, bytes } => {
                out.push(DATA);
                out.extend_from_slice(id);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(bytes);
            }
            Frame::Cancel { id } => {
                out.push(CANCEL);
                out.extend_from_slice(id);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        let id: Id = rest.get(..8)?.try_into().ok()?;
        let rest = &rest[8..];
        let u32_at = |at: usize| Some(u32::from_be_bytes(rest.get(at..at + 4)?.try_into().ok()?));
        match tag {
            OFFER if rest.len() == 40 => Some(Frame::Offer { id, size: u32_at(0)?, unpacked: u32_at(4)?, sha256: rest[8..40].try_into().ok()? }),
            STATUS if rest.len() == 13 => Some(Frame::Status {
                id,
                base: u32_at(0)?,
                bitmap: u64::from_be_bytes(rest[4..12].try_into().ok()?),
                state: match rest[12] {
                    0 => Received::Receiving,
                    1 => Received::Ready,
                    2 => Received::Bad,
                    _ => return None,
                },
            }),
            DATA if rest.len() > 4 && rest.len() <= 4 + CHUNK => Some(Frame::Chunk { id, index: u32_at(0)?, bytes: rest[4..].to_vec() }),
            CANCEL if rest.is_empty() => Some(Frame::Cancel { id }),
            _ => None,
        }
    }
}

pub fn chunks(size: u32) -> u32 {
    size.div_ceil(CHUNK as u32)
}

pub fn id_hex(id: &Id) -> String {
    crate::random::hex(id)
}

/// Sends one frame to `peer` on the transfer stream; false without a link.
async fn send(app: &App, peer: &str, frame: &Frame) -> bool {
    let mut queue = VecDeque::from([MuxMessage { kind: Kind::Data, stream: STREAM, payload: frame.encode() }]);
    let (Some(packet), _) = kaonic_mux::pack(&mut queue, super::MAX_PACKET) else { return false };
    match app.links.get() {
        Some(links) => links.send(peer, &packet).await,
        None => false,
    }
}

/* ── the node's side ── */

/// What the node has of one transfer, kept beside the file so it survives a restart.
struct Incoming {
    id: Id,
    size: u32,
    unpacked: u32,
    sha256: [u8; 32],
    have: Vec<bool>,
    /// Chunks since the last save and since the last status sent.
    unsaved: u32,
    unacked: u32,
    state: Received,
}

impl Incoming {
    fn base(&self) -> u32 {
        self.have.iter().position(|have| !have).unwrap_or(self.have.len()) as u32
    }

    fn bitmap(&self) -> u64 {
        let base = self.base() as usize;
        (0..64).filter(|bit| self.have.get(base + 1 + bit).copied().unwrap_or(false)).fold(0, |map, bit| map | 1 << bit)
    }

    fn status(&self) -> Frame {
        Frame::Status { id: self.id, base: self.base(), bitmap: self.bitmap(), state: self.state }
    }
}

static INCOMING: LazyLock<Mutex<Option<Incoming>>> = LazyLock::new(Default::default);
/// When a status is due for chunks not yet confirmed.
static ACK_DUE: LazyLock<Mutex<Option<(String, Instant)>>> = LazyLock::new(Default::default);

fn incoming_dir(app: &App) -> PathBuf {
    app.config.state_dir.join("incoming")
}

/// The unpacked package of a finished transfer, ready to install.
pub fn received_package(app: &App, id: &str) -> Option<PathBuf> {
    let path = incoming_dir(app).join(format!("{id}.kpkg"));
    (id.len() == 16 && id.bytes().all(|byte| byte.is_ascii_hexdigit()) && path.is_file()).then_some(path)
}

fn paths(dir: &Path, id: &Id) -> (PathBuf, PathBuf, PathBuf) {
    let name = id_hex(id);
    (dir.join(format!("{name}.gz")), dir.join(format!("{name}.meta")), dir.join(format!("{name}.kpkg")))
}

/// `size unpacked sha256hex` then the bitmap of chunks received as 0/1 characters.
fn save_meta(path: &Path, incoming: &Incoming) -> std::io::Result<()> {
    let have: String = incoming.have.iter().map(|have| if *have { '1' } else { '0' }).collect();
    let text = format!("{} {} {}\n{have}\n", incoming.size, incoming.unpacked, crate::random::hex(&incoming.sha256));
    let partial = path.with_extension("meta.tmp");
    std::fs::write(&partial, text)?;
    std::fs::rename(partial, path)
}

fn load_meta(path: &Path, id: Id, size: u32, unpacked: u32, sha256: [u8; 32]) -> Option<Incoming> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let head = lines.next()?;
    if head != format!("{size} {unpacked} {}", crate::random::hex(&sha256)) {
        return None;
    }
    let have: Vec<bool> = lines.next()?.chars().map(|c| c == '1').collect();
    (have.len() == chunks(size) as usize).then_some(Incoming { id, size, unpacked, sha256, have, unsaved: 0, unacked: 0, state: Received::Receiving })
}

/// A frame from our admin.
pub(super) async fn on_node_frame(app: &App, admin: &str, frame: Frame) {
    let dir = incoming_dir(app);
    let reply = match frame {
        Frame::Offer { id, size, unpacked, sha256 } => offer(&dir, id, size, unpacked, sha256),
        Frame::Chunk { id, index, bytes } => {
            let reply = chunk(&dir, id, index, &bytes);
            if reply.is_none() {
                *ACK_DUE.lock().expect("ack lock") = Some((admin.to_owned(), Instant::now() + ACK_DELAY));
            }
            reply
        }
        Frame::Cancel { id } => {
            cancel_incoming(&dir, &id);
            None
        }
        Frame::Status { .. } => None,
    };
    if let Some(reply) = reply {
        send(app, admin, &reply).await;
    }
}

fn offer(dir: &Path, id: Id, size: u32, unpacked: u32, sha256: [u8; 32]) -> Option<Frame> {
    if size == 0 || size > MAX_SIZE || unpacked > MAX_SIZE.saturating_mul(4) || id != sha256[..8] {
        return Some(Frame::Status { id, base: 0, bitmap: 0, state: Received::Bad });
    }
    let mut current = INCOMING.lock().expect("incoming lock");
    if let Some(known) = current.as_ref().filter(|known| known.id == id) {
        return Some(known.status());
    }
    if let Err(error) = std::fs::create_dir_all(dir) {
        log::warn!("transfer: cannot make {}: {error}", dir.display());
        return None;
    }
    // One transfer at a time: an older one goes.
    if let Ok(entries) = std::fs::read_dir(dir) {
        let keep = id_hex(&id);
        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with(&keep) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let (data, meta, package) = paths(dir, &id);
    let mut incoming = load_meta(&meta, id, size, unpacked, sha256).unwrap_or_else(|| Incoming {
        id,
        size,
        unpacked,
        sha256,
        have: vec![false; chunks(size) as usize],
        unsaved: 0,
        unacked: 0,
        state: Received::Receiving,
    });
    if package.is_file() && incoming.have.iter().all(|have| *have) {
        incoming.state = Received::Ready;
    } else if let Err(error) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&data).and_then(|file| file.set_len(u64::from(size))) {
        log::warn!("transfer: cannot keep {}: {error}", data.display());
        return None;
    }
    let received = incoming.have.iter().filter(|have| **have).count();
    log::info!("transfer {}: offered {size} bytes; {received} of {} chunks here already", id_hex(&id), incoming.have.len());
    let status = incoming.status();
    *current = Some(incoming);
    Some(status)
}

fn chunk(dir: &Path, id: Id, index: u32, bytes: &[u8]) -> Option<Frame> {
    let mut current = INCOMING.lock().expect("incoming lock");
    let incoming = current.as_mut().filter(|incoming| incoming.id == id)?;
    if incoming.state != Received::Receiving {
        return Some(incoming.status());
    }
    let count = incoming.have.len() as u32;
    let expected = if index + 1 == count { incoming.size as usize - (count as usize - 1) * CHUNK } else { CHUNK };
    if index >= count || bytes.len() != expected {
        return None;
    }
    let (data, meta, package) = paths(dir, &id);
    if !incoming.have[index as usize] {
        let written = std::fs::OpenOptions::new().write(true).open(&data).and_then(|mut file| {
            file.seek(SeekFrom::Start(u64::from(index) * CHUNK as u64))?;
            file.write_all(bytes)
        });
        if let Err(error) = written {
            log::warn!("transfer {}: cannot write chunk {index}: {error}", id_hex(&id));
            return None;
        }
        incoming.have[index as usize] = true;
        incoming.unsaved += 1;
    }
    incoming.unacked += 1;
    if incoming.have.iter().all(|have| *have) {
        incoming.state = finish(&data, &package, incoming);
        let _ = save_meta(&meta, incoming);
        incoming.unacked = 0;
        return Some(incoming.status());
    }
    if incoming.unsaved >= SAVE_EVERY {
        incoming.unsaved = 0;
        let _ = save_meta(&meta, incoming);
    }
    if incoming.unacked >= ACK_EVERY {
        incoming.unacked = 0;
        return Some(incoming.status());
    }
    None
}

/// Checks the whole file and unpacks it.
fn finish(data: &Path, package: &Path, incoming: &Incoming) -> Received {
    let digest = std::fs::File::open(data).and_then(|mut file| {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hasher.finalize())
    });
    if !digest.is_ok_and(|digest| digest[..] == incoming.sha256) {
        log::warn!("transfer {}: the package does not match what was offered; dropped", id_hex(&incoming.id));
        let _ = std::fs::remove_file(data);
        return Received::Bad;
    }
    match gunzip(data, package) {
        Ok(size) if size == u64::from(incoming.unpacked) => {
            log::info!("transfer {}: complete, {} bytes unpacked", id_hex(&incoming.id), size);
            let _ = std::fs::remove_file(data);
            Received::Ready
        }
        Ok(size) => {
            log::warn!("transfer {}: unpacked to {size} bytes, not {}", id_hex(&incoming.id), incoming.unpacked);
            let _ = std::fs::remove_file(package);
            Received::Bad
        }
        Err(error) => {
            log::warn!("transfer {}: cannot unpack: {error}", id_hex(&incoming.id));
            let _ = std::fs::remove_file(package);
            Received::Bad
        }
    }
}

/// `gzip -dc data > package`, the package's size.
fn gunzip(data: &Path, package: &Path) -> std::io::Result<u64> {
    let out = std::fs::File::create(package)?;
    let status = std::process::Command::new("gzip").arg("-dc").arg(data).stdout(out).status()?;
    if !status.success() {
        return Err(std::io::Error::other("gzip failed"));
    }
    Ok(std::fs::metadata(package)?.len())
}

fn cancel_incoming(dir: &Path, id: &Id) {
    let mut current = INCOMING.lock().expect("incoming lock");
    if current.as_ref().is_some_and(|incoming| incoming.id == *id) {
        *current = None;
    }
    let (data, meta, package) = paths(dir, id);
    for path in [data, meta, package] {
        let _ = std::fs::remove_file(path);
    }
    log::info!("transfer {}: cancelled by the admin", id_hex(id));
}

/// Sends a status for chunks the admin has not heard about yet; run on a short timer.
pub(super) async fn flush_ack(app: &App) {
    let due = {
        let mut due = ACK_DUE.lock().expect("ack lock");
        match due.as_ref() {
            Some((_, at)) if *at <= Instant::now() => due.take(),
            _ => None,
        }
    };
    let Some((admin, _)) = due else { return };
    let status = INCOMING.lock().expect("incoming lock").as_mut().map(|incoming| {
        incoming.unacked = 0;
        incoming.status()
    });
    if let Some(status) = status {
        send(app, &admin, &status).await;
    }
}

/* ── the admin's side ── */

/// The admin's transfers waiting for a node's statuses, by (node, id).
type Waiting = HashMap<(String, Id), mpsc::Sender<Frame>>;
static WAITING: LazyLock<Mutex<Waiting>> = LazyLock::new(Default::default);

/// A status for one of this admin's transfers; true if one was waiting for it.
pub(super) fn on_admin_frame(peer: &str, frame: &Frame) -> bool {
    let Frame::Status { id, .. } = frame else { return false };
    let waiting = WAITING.lock().expect("transfer lock");
    match waiting.get(&(peer.to_owned(), *id)) {
        Some(sender) => {
            let _ = sender.try_send(frame.clone());
            true
        }
        None => false,
    }
}

struct Registered((String, Id));

impl Drop for Registered {
    fn drop(&mut self) {
        WAITING.lock().expect("transfer lock").remove(&self.0);
    }
}

/// A gzipped package on the admin, ready to send.
#[derive(Clone, Debug)]
pub struct Outgoing {
    pub id: Id,
    pub path: PathBuf,
    pub size: u32,
    pub unpacked: u32,
    pub sha256: [u8; 32],
}

/// How a transfer is doing, for its job.
pub struct Progress {
    pub sent_bytes: u64,
    pub rate_bytes_per_sec: f64,
}

pub enum Outcome {
    Ready,
    Cancelled,
    Failed(String),
}

/// The admin's sending state: which chunks the node confirmed and which are in flight.
struct Window {
    acked: Vec<bool>,
    in_flight: HashMap<u32, Instant>,
    /// Rounds of resends without a new confirmation: each doubles the wait. One fade makes
    /// several chunks go again, but counts once.
    resends: u32,
    last_round: Option<Instant>,
}

impl Window {
    fn new(count: u32) -> Self {
        Self { acked: vec![false; count as usize], in_flight: HashMap::new(), resends: 0, last_round: None }
    }

    fn apply(&mut self, base: u32, bitmap: u64) {
        for index in 0..(base as usize).min(self.acked.len()) {
            self.acked[index] = true;
        }
        for bit in 0..64 {
            let index = base as usize + 1 + bit;
            if bitmap & (1 << bit) != 0 && index < self.acked.len() {
                self.acked[index] = true;
            }
        }
        let acked = &self.acked;
        let before = self.in_flight.len();
        self.in_flight.retain(|index, _| !acked[*index as usize]);
        if self.in_flight.len() < before {
            self.resends = 0;
            self.last_round = None;
        }
    }

    /// How long a chunk waits for its confirmation before it goes again.
    fn rto(&self) -> Duration {
        kaonic_mesh::backoff::Backoff::nth(RTO, RTO_MAX, self.resends + 1)
    }

    /// The next chunk to send: one in flight past `rto` first, else the first not sent.
    fn next(&self, now: Instant, rto: Duration) -> Option<u32> {
        if let Some((&index, _)) = self.in_flight.iter().filter(|(_, sent)| now.duration_since(**sent) >= rto).min_by_key(|(index, _)| **index) {
            return Some(index);
        }
        if self.in_flight.len() >= WINDOW {
            return None;
        }
        (0..self.acked.len() as u32).find(|index| !self.acked[*index as usize] && !self.in_flight.contains_key(index))
    }

    fn done(&self) -> usize {
        self.acked.iter().filter(|acked| **acked).count()
    }

    fn complete(&self) -> bool {
        self.acked.iter().all(|acked| *acked)
    }
}

/// Sends `package` to `node` until the node has it ready, it is cancelled, or the node stays
/// silent for `give_up`. `progress` is told how far it is.
pub async fn push(app: &App, node: &str, package: &Outgoing, cancelled: &(dyn Fn() -> bool + Sync), give_up: Duration, progress: &mut (dyn FnMut(Progress) + Send)) -> Outcome {
    let (sender, mut statuses) = mpsc::channel(256);
    let key = (node.to_owned(), package.id);
    WAITING.lock().expect("transfer lock").insert(key.clone(), sender);
    let _registered = Registered(key);
    let file = match std::fs::read(&package.path) {
        Ok(bytes) if bytes.len() == package.size as usize => bytes,
        Ok(_) => return Outcome::Failed("The package on this device changed.".into()),
        Err(error) => return Outcome::Failed(format!("The package on this device cannot be read: {error}.")),
    };
    let mut window = Window::new(chunks(package.size));
    let offer = Frame::Offer { id: package.id, size: package.size, unpacked: package.unpacked, sha256: package.sha256 };
    let started = Instant::now();
    let mut heard: Option<Instant> = None;
    let mut offered: Option<Instant> = None;
    // Chunks the node had when it first answered: the rate counts only what this run sent.
    let mut had: Option<usize> = None;
    let mut pending: VecDeque<Frame> = VecDeque::new();
    loop {
        if cancelled() {
            for _ in 0..2 {
                send(app, node, &Frame::Cancel { id: package.id }).await;
            }
            return Outcome::Cancelled;
        }
        while let Ok(frame) = statuses.try_recv() {
            pending.push_back(frame);
        }
        while let Some(frame) = pending.pop_front() {
            let Frame::Status { base, bitmap, state, .. } = frame else { continue };
            heard = Some(Instant::now());
            match state {
                Received::Ready => return Outcome::Ready,
                Received::Bad => return Outcome::Failed("The node received a damaged package.".into()),
                Received::Receiving => {
                    window.apply(base, bitmap);
                    had.get_or_insert(window.done());
                }
            }
        }
        if heard.is_none() && started.elapsed() >= FIRST_ANSWER {
            return Outcome::Failed("The node does not take updates over the radio: its hub is older than this feature. Update it once over USB or Wi-Fi.".into());
        }
        let silent_since = heard.unwrap_or(started);
        if silent_since.elapsed() >= give_up {
            return Outcome::Failed("The node stopped answering.".into());
        }
        let done = window.done();
        let rate = (done.saturating_sub(had.unwrap_or(done)) * CHUNK) as f64 / started.elapsed().as_secs_f64().max(1.0);
        progress(Progress { sent_bytes: (done * CHUNK).min(package.size as usize) as u64, rate_bytes_per_sec: rate });

        // Not heard yet, or quiet for a while (link lost, node restarted): offer again, which
        // also asks for its status. What was in flight is sent again once it answers.
        let quiet = heard.is_none_or(|at| at.elapsed() >= Duration::from_secs(10));
        if quiet {
            if offered.is_none_or(|at| at.elapsed() >= Duration::from_secs(3)) {
                send(app, node, &offer).await;
                offered = Some(Instant::now());
                window.in_flight.clear();
            }
            wait(&mut statuses, &mut pending, Duration::from_millis(500)).await;
            continue;
        }
        if window.complete() {
            // The node is checking and unpacking it; its status says when it is ready.
            if offered.is_none_or(|at| at.elapsed() >= Duration::from_secs(5)) {
                send(app, node, &offer).await;
                offered = Some(Instant::now());
            }
            wait(&mut statuses, &mut pending, Duration::from_millis(500)).await;
            continue;
        }
        // Voice first: nothing goes out while someone talks.
        if app.ptt.get().is_some_and(|ptt| ptt.talker().is_some()) {
            wait(&mut statuses, &mut pending, Duration::from_millis(200)).await;
            continue;
        }
        let Some(index) = window.next(Instant::now(), window.rto()) else {
            wait(&mut statuses, &mut pending, Duration::from_millis(100)).await;
            continue;
        };
        let start = index as usize * CHUNK;
        let frame = Frame::Chunk { id: package.id, index, bytes: file[start..(start + CHUNK).min(file.len())].to_vec() };
        // The link's and the radio frame's own headers come on top.
        let length = frame.encode().len() + 64;
        if !send(app, node, &frame).await {
            wait(&mut statuses, &mut pending, Duration::from_secs(2)).await;
            continue;
        }
        let now = Instant::now();
        if window.in_flight.insert(index, now).is_some() && window.last_round.is_none_or(|at| now.duration_since(at) >= window.rto()) {
            window.resends = window.resends.saturating_add(1);
            window.last_round = Some(now);
        }
        // Paced to the share: the chunk's airtime, stretched so the rest stays free.
        let airtime = app.mesh.as_ref().and_then(|mesh| mesh.radio_settings()).map_or(length as u64 * NOMINAL_US_PER_BYTE, |settings| settings.airtime_us(length));
        tokio::time::sleep(Duration::from_micros((airtime as f64 / AIRTIME_SHARE) as u64)).await;
    }
}

/// Waits up to `limit` for a status from the node, kept in `pending`.
async fn wait(statuses: &mut mpsc::Receiver<Frame>, pending: &mut VecDeque<Frame>, limit: Duration) {
    if let Ok(Some(frame)) = tokio::time::timeout(limit, statuses.recv()).await {
        pending.push_back(frame);
    }
}

/// Gzips the package at `source` into `dir`, for sending.
pub fn pack(source: &Path, dir: &Path) -> std::io::Result<Outgoing> {
    std::fs::create_dir_all(dir)?;
    let unpacked = u32::try_from(std::fs::metadata(source)?.len()).map_err(|_| std::io::Error::other("too large"))?;
    let partial = dir.join(format!("upload-{}.gz", crate::random::hex(&crate::random::bytes::<4>().map_err(|_| std::io::Error::other("random"))?)));
    let out = std::fs::File::create(&partial)?;
    let status = std::process::Command::new("gzip").arg("-9").arg("-c").arg(source).stdout(out).status()?;
    if !status.success() {
        let _ = std::fs::remove_file(&partial);
        return Err(std::io::Error::other("gzip failed"));
    }
    let bytes = std::fs::read(&partial)?;
    let size = u32::try_from(bytes.len()).ok().filter(|size| *size <= MAX_SIZE).ok_or_else(|| std::io::Error::other("too large"))?;
    let sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let id: Id = sha256[..8].try_into().expect("8 bytes");
    let path = dir.join(format!("{}.gz", id_hex(&id)));
    std::fs::rename(&partial, &path)?;
    Ok(Outgoing { id, path, size, unpacked, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let id = [1, 2, 3, 4, 5, 6, 7, 8];
        for frame in [
            Frame::Offer { id, size: 5_000_000, unpacked: 12_000_000, sha256: [9; 32] },
            Frame::Status { id, base: 17, bitmap: 0b1011, state: Received::Receiving },
            Frame::Status { id, base: 0, bitmap: 0, state: Received::Ready },
            Frame::Chunk { id, index: 6943, bytes: vec![7; CHUNK] },
            Frame::Cancel { id },
        ] {
            assert_eq!(Frame::decode(&frame.encode()), Some(frame));
        }
        assert_eq!(Frame::decode(&[DATA]), None);
        assert_eq!(Frame::decode(&Frame::Chunk { id, index: 0, bytes: vec![0; CHUNK + 1] }.encode()), None);
    }

    #[test]
    fn a_chunk_fits_one_radio_packet() {
        let frame = Frame::Chunk { id: [0; 8], index: u32::MAX, bytes: vec![0; CHUNK] };
        let mut queue = VecDeque::from([MuxMessage { kind: Kind::Data, stream: STREAM, payload: frame.encode() }]);
        let (packet, _) = kaonic_mux::pack(&mut queue, super::super::MAX_PACKET);
        assert!(packet.is_some_and(|packet| packet.len() <= super::super::MAX_PACKET));
    }

    #[test]
    fn the_window_resends_what_was_not_confirmed() {
        let mut window = Window::new(40);
        let now = Instant::now();
        for _ in 0..WINDOW {
            let index = window.next(now, RTO).unwrap();
            window.in_flight.insert(index, now);
        }
        assert_eq!(window.next(now, RTO), None, "a full window waits");
        // Chunks 0..5 and 7 arrived; 5 and 6 did not.
        window.apply(5, 0b10);
        assert_eq!(window.done(), 6);
        assert_eq!(window.next(now, RTO), Some(16), "room again: the next new chunk");
        let later = now + RTO;
        assert_eq!(window.next(later, RTO), Some(5), "the oldest unconfirmed first");
    }

    #[test]
    fn the_node_reports_what_it_has() {
        let mut incoming = Incoming { id: [0; 8], size: 10 * CHUNK as u32, unpacked: 1, sha256: [0; 32], have: vec![false; 10], unsaved: 0, unacked: 0, state: Received::Receiving };
        for index in [0, 1, 2, 4, 6] {
            incoming.have[index] = true;
        }
        assert_eq!(incoming.base(), 3);
        // Bits after the base: 4 → bit 0, 6 → bit 2.
        assert_eq!(incoming.bitmap(), 0b101);
        let mut window = Window::new(10);
        window.apply(incoming.base(), incoming.bitmap());
        assert_eq!(window.acked, incoming.have);
    }

    /// The node's side with real files: chunks out of order and missing, a restart part way,
    /// and the package unpacked as it was sent.
    #[test]
    fn a_package_arrives_whole_across_a_restart() {
        let root = std::env::temp_dir().join(format!("kh-transfer-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (outgoing_dir, incoming) = (root.join("out"), root.join("in"));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("hub.kpkg");
        let original: Vec<u8> = (0..200_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        std::fs::write(&source, &original).unwrap();
        let package = pack(&source, &outgoing_dir).unwrap();
        let file = std::fs::read(&package.path).unwrap();
        let count = chunks(package.size);
        let send_chunk = |index: u32| {
            let start = index as usize * CHUNK;
            chunk(&incoming, package.id, index, &file[start..(start + CHUNK).min(file.len())])
        };
        let status = offer(&incoming, package.id, package.size, package.unpacked, package.sha256).unwrap();
        assert!(matches!(status, Frame::Status { base: 0, state: Received::Receiving, .. }));
        // Every chunk but 3, from the back; then the node "restarts".
        for index in (0..count).rev().filter(|index| *index != 3) {
            send_chunk(index);
        }
        let Some(Incoming { have, .. }) = INCOMING.lock().unwrap().take() else { panic!("receiving") };
        assert_eq!(have.iter().filter(|have| !**have).count(), 1);
        // Saved every SAVE_EVERY chunks: offered again, it knows most of them.
        assert!(matches!(offer(&incoming, package.id, package.size, package.unpacked, package.sha256), Some(Frame::Status { .. })));
        let mut last = None;
        let missing: Vec<u32> = INCOMING.lock().unwrap().as_ref().unwrap().have.iter().enumerate().filter(|(_, have)| !**have).map(|(index, _)| index as u32).collect();
        // Chunk 3, and at most the chunks since the last save.
        assert!(missing.contains(&3) && missing.len() <= SAVE_EVERY as usize, "{} of {count} to send again", missing.len());
        for index in missing {
            last = send_chunk(index);
        }
        assert!(matches!(last, Some(Frame::Status { state: Received::Ready, .. })));
        let received = std::fs::read(incoming.join(format!("{}.kpkg", id_hex(&package.id)))).unwrap();
        assert_eq!(received, original);
        *INCOMING.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn what_was_received_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("kh-transfer-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let meta = dir.join("x.meta");
        let mut incoming = Incoming { id: [3; 8], size: 3 * CHUNK as u32, unpacked: 9, sha256: [3; 32], have: vec![true, false, true], unsaved: 0, unacked: 0, state: Received::Receiving };
        save_meta(&meta, &incoming).unwrap();
        let loaded = load_meta(&meta, [3; 8], incoming.size, 9, [3; 32]).unwrap();
        assert_eq!(loaded.have, incoming.have);
        // Another package of the same id is not taken for this one.
        assert!(load_meta(&meta, [3; 8], incoming.size, 10, [3; 32]).is_none());
        incoming.have = vec![true; 3];
        let _ = std::fs::remove_dir_all(dir);
    }
}
