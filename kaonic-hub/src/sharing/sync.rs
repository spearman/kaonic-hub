//! Spreading the network settings over the links.
//!
//! On mux control stream [`STREAM`]:
//! ```text
//! KNG1 (digest)  = "KNG1" | generation u64 | hash[4] | state u8     17 bytes
//! KNR1 (request) = "KNR1" | generation u64 | hash[4]                16 bytes
//! KNCF (blob)    = the signed settings themselves
//! ```
//! `hash` is the start of the blob's SHA-256 (zero with no blob). Each node sends its digest
//! to a peer whose link comes up, to every peer every [`GOSSIP_EVERY`] and after it takes a
//! newer blob. A node that sees a higher `(generation, hash)` asks that peer for it after a
//! random wait, one request at a time. A peer that does not answer within [`PULL_TIMEOUT`]
//! with what it showed is distrusted for a while: the request goes to the peer showing the
//! next highest blob above the one held, and the distrusted peer is asked again only when no
//! other does. So a made-up digest delays the real settings by one timeout at most. Any node
//! serves the blob: it verifies on its own. The admin also sends it unasked to its peers
//! when it signs one.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kaonic_mesh::links::Links;
use kaonic_mux::{Kind, Message};
use kaonic_trust::NetworkConfig;
use tokio::sync::{Notify, broadcast, mpsc};

/// The mux stream carrying the network settings on the links.
pub const STREAM: u8 = 10;
const DIGEST: &[u8; 4] = b"KNG1";
const REQUEST: &[u8; 4] = b"KNR1";
const BLOB: &[u8; 4] = b"KNCF";
pub const GOSSIP_EVERY: Duration = Duration::from_secs(30);
/// A request unanswered this long goes to another peer.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest random wait before a request, so a change does not make every neighbour ask at once.
pub const PULL_JITTER_MS: u64 = 2_000;
/// Nodes whose digests are remembered (the oldest heard goes first).
const HEARD_MAX: usize = 256;
/// A digest not heard again for this long is forgotten.
pub const HEARD_TTL: Duration = Duration::from_secs(60 * 60);
/// Nodes remembered as running a hub with network sharing (the one heard longest ago goes
/// first).
const SUPPORTERS_MAX: usize = 1024;
/// A peer that did not serve what its digest showed is asked only when no other linked peer
/// shows a newer blob, for this long, doubled with each time in a row up to [`DISTRUST_MAX`].
pub const DISTRUST_FIRST: Duration = Duration::from_secs(30);
pub const DISTRUST_MAX: Duration = Duration::from_secs(10 * 60);
/// How far above the generation held the admin signs when nodes report higher ones it could
/// not verify, so a node reporting a made-up generation cannot use up the range.
pub const MAX_JUMP: u64 = 1024;

/// A node's role in internet sharing, as its digest reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    None,
    /// Takes internet from an exit.
    User,
    /// Shares its internet with the network.
    Exit,
    /// A listed exit without working internet.
    Standby,
    /// Uses internet of its own rather than an exit's.
    Own,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::User => "user",
            Self::Exit => "exit",
            Self::Standby => "standby",
            Self::Own => "own",
        }
    }
}

/// The node's own internet as its probe sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Internet {
    Unknown,
    Online,
    NeedsSignIn,
    Offline,
}

impl Internet {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Online => "online",
            Self::NeedsSignIn => "needs_sign_in",
            Self::Offline => "offline",
        }
    }
}

/// Why a node does not apply the settings it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    /// The VPN is not running on it.
    VpnOff,
    /// A version or mode this hub does not know: it needs an update.
    Unsupported,
    Failed,
}

impl Fault {
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::VpnOff => Some("vpn_off"),
            Self::Unsupported => Some("unsupported"),
            Self::Failed => Some("failed"),
        }
    }

    /// The fault as the two bits a digest's state byte carries.
    pub fn bits(self) -> u8 {
        match self {
            Self::None => 0,
            Self::VpnOff => 1,
            Self::Unsupported => 2,
            Self::Failed => 3,
        }
    }

    pub fn from_bits(bits: u8) -> Self {
        match bits {
            1 => Self::VpnOff,
            2 => Self::Unsupported,
            3 => Self::Failed,
            _ => Self::None,
        }
    }
}

/// The state byte of a digest: bits 0-2 role (0 none, 1 user, 2 exit, 3 standby, 4 own),
/// bit 3 applied, bits 4-5 internet (0 unknown, 1 online, 2 needs sign-in, 3 offline),
/// bits 6-7 fault (0 none, 1 VPN off, 2 unsupported, 3 failed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeState {
    pub role: Role,
    pub applied: bool,
    pub internet: Internet,
    pub fault: Fault,
}

impl Default for NodeState {
    fn default() -> Self {
        Self { role: Role::None, applied: false, internet: Internet::Unknown, fault: Fault::None }
    }
}

impl NodeState {
    pub fn to_byte(self) -> u8 {
        let role = match self.role {
            Role::None => 0,
            Role::User => 1,
            Role::Exit => 2,
            Role::Standby => 3,
            Role::Own => 4,
        };
        let internet = match self.internet {
            Internet::Unknown => 0,
            Internet::Online => 1,
            Internet::NeedsSignIn => 2,
            Internet::Offline => 3,
        };
        role | (u8::from(self.applied) << 3) | (internet << 4) | (self.fault.bits() << 6)
    }

    /// Roles a later hub may add read as none.
    pub fn from_byte(byte: u8) -> Self {
        let role = match byte & 0b111 {
            1 => Role::User,
            2 => Role::Exit,
            3 => Role::Standby,
            4 => Role::Own,
            _ => Role::None,
        };
        let internet = match (byte >> 4) & 0b11 {
            1 => Internet::Online,
            2 => Internet::NeedsSignIn,
            3 => Internet::Offline,
            _ => Internet::Unknown,
        };
        Self { role, applied: byte & 0b1000 != 0, internet, fault: Fault::from_bits(byte >> 6) }
    }
}

/// A blob's place in the order, as digests carry it: `(generation, hash)`.
pub type Key = (u64, [u8; 4]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest {
    pub generation: u64,
    pub hash: [u8; 4],
    pub state: u8,
}

impl Digest {
    pub fn key(&self) -> Key {
        (self.generation, self.hash)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = DIGEST.to_vec();
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.hash);
        out.push(self.state);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let body: &[u8; 13] = bytes.strip_prefix(DIGEST)?.try_into().ok()?;
        Some(Self { generation: u64::from_be_bytes(body[..8].try_into().unwrap()), hash: body[8..12].try_into().unwrap(), state: body[12] })
    }
}

pub fn encode_request(key: Key) -> Vec<u8> {
    let mut out = REQUEST.to_vec();
    out.extend_from_slice(&key.0.to_be_bytes());
    out.extend_from_slice(&key.1);
    out
}

pub fn decode_request(bytes: &[u8]) -> Option<Key> {
    let body: &[u8; 12] = bytes.strip_prefix(REQUEST)?.try_into().ok()?;
    Some((u64::from_be_bytes(body[..8].try_into().unwrap()), body[8..12].try_into().unwrap()))
}

/// What a node last said about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heard {
    pub digest: Digest,
    pub at: Instant,
    /// Unix seconds.
    pub ts: i64,
}

/// What the engine wants done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Send { peer: String, payload: Vec<u8> },
    /// A newer blob was taken: store and apply it.
    Accepted(NetworkConfig),
}

/// Where the one request stands.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// Not sent yet: the random wait runs until `send_at`.
    Waiting { send_at: Instant },
    /// Sent: the blob is due by `deadline`.
    Asked { deadline: Instant },
}

/// The one request in flight, or about to be sent.
#[derive(Clone, Debug)]
struct Pull {
    want: Key,
    peer: String,
    stage: Stage,
    /// Peers this request went to already.
    asked: HashSet<String>,
}

/// A peer that did not serve what its digest showed.
#[derive(Clone, Copy, Debug)]
struct Distrust {
    /// Times in a row.
    failures: u32,
    /// Asked only as a last resort before this.
    until: Instant,
}

/// The sync's state: the blob held, what peers said, and the pull. No I/O.
#[derive(Debug, Default)]
pub struct Engine {
    root: Option<[u8; 32]>,
    blob: Option<NetworkConfig>,
    state: u8,
    heard: HashMap<String, Heard>,
    /// Nodes that sent a digest (their hub knows network sharing), with when last.
    supporters: HashMap<String, Instant>,
    pull: Option<Pull>,
    distrusted: HashMap<String, Distrust>,
}

impl Engine {
    pub fn new(root: Option<[u8; 32]>) -> Self {
        Self { root, ..Self::default() }
    }

    /// The admin root's public key, which every blob must verify against. Returns whether it
    /// changed (the blob held is then dropped).
    pub fn set_root(&mut self, root: Option<[u8; 32]>) -> bool {
        if self.root == root {
            return false;
        }
        self.root = root;
        self.blob = None;
        self.pull = None;
        true
    }

    pub fn root(&self) -> Option<[u8; 32]> {
        self.root
    }

    pub fn blob(&self) -> Option<&NetworkConfig> {
        self.blob.as_ref()
    }

    pub fn key(&self) -> Key {
        self.blob.as_ref().map_or((0, [0; 4]), |blob| (blob.generation(), blob.fingerprint()))
    }

    pub fn digest(&self) -> Digest {
        let (generation, hash) = self.key();
        Digest { generation, hash, state: self.state }
    }

    /// The node's state for its digest; returns whether it changed.
    pub fn set_state(&mut self, state: NodeState) -> bool {
        let byte = state.to_byte();
        std::mem::replace(&mut self.state, byte) != byte
    }

    pub fn heard(&self) -> &HashMap<String, Heard> {
        &self.heard
    }

    /// The generation the admin signs next: above the one held and above those nodes report
    /// (an admin that lost its store), but at most [`MAX_JUMP`] above the one held. None once
    /// the range is used up.
    pub fn next_generation(&self) -> Option<u64> {
        let held = self.key().0;
        let heard = self.heard.values().map(|heard| heard.digest.generation).max().unwrap_or(0);
        heard.min(held.saturating_add(MAX_JUMP)).max(held).checked_add(1)
    }

    /// Whether `peer` ever sent a digest, so its hub knows network sharing.
    pub fn supports_sharing(&self, peer: &str) -> bool {
        self.supporters.contains_key(peer)
    }

    /// Forgets digests not heard for [`HEARD_TTL`], and peers that last failed to serve
    /// long ago.
    pub fn expire(&mut self, now: Instant) {
        self.heard.retain(|_, heard| now.saturating_duration_since(heard.at) < HEARD_TTL);
        self.distrusted.retain(|_, distrust| now.saturating_duration_since(distrust.until) < DISTRUST_MAX);
    }

    /// Takes a blob (stored, or just signed here) if it verifies and is newer.
    pub fn install(&mut self, blob: NetworkConfig) -> bool {
        let Some(root) = self.root else { return false };
        if NetworkConfig::from_bytes(blob.as_bytes(), &root).is_err() || !blob.is_newer_than(self.blob.as_ref()) {
            return false;
        }
        if self.pull.as_ref().is_some_and(|pull| pull.want <= (blob.generation(), blob.fingerprint())) {
            self.pull = None;
        }
        self.blob = Some(blob);
        true
    }

    /// Our digest to each of `peers`.
    pub fn gossip(&self, peers: &[String]) -> Vec<Out> {
        let payload = self.digest().encode();
        peers.iter().map(|peer| Out::Send { peer: peer.clone(), payload: payload.clone() }).collect()
    }

    /// A control message on [`STREAM`] from `peer`. `jitter` is the wait before a pull.
    pub fn received(&mut self, peer: &str, payload: &[u8], now: Instant, ts: i64, jitter: Duration, established: &[String]) -> Vec<Out> {
        if let Some(digest) = Digest::decode(payload) {
            self.note(peer, digest, now, ts);
            self.offered(peer, digest.key(), now, jitter, established);
            return Vec::new();
        }
        if let Some(wanted) = decode_request(payload) {
            // Ours, or newer than what was asked: either serves.
            return match &self.blob {
                Some(blob) if self.key() >= wanted => vec![Out::Send { peer: peer.to_owned(), payload: blob.as_bytes().to_vec() }],
                _ => Vec::new(),
            };
        }
        if payload.starts_with(BLOB) {
            return self.take(peer, payload, now, established);
        }
        Vec::new()
    }

    /// `peer` shows the blob `key`: one above ours is asked for, unless a request is out.
    /// A distrusted peer's is asked for only while no other linked peer shows a newer blob.
    /// Either way it stays in `heard`, where a request turns next.
    fn offered(&mut self, peer: &str, key: Key, now: Instant, jitter: Duration, established: &[String]) {
        if key <= self.key() || (self.distrusts(peer, now) && self.next_source(&HashSet::new(), established, now).is_some()) {
            return;
        }
        match &mut self.pull {
            None => self.pull = Some(Pull { want: key, peer: peer.to_owned(), stage: Stage::Waiting { send_at: now + jitter }, asked: HashSet::new() }),
            // Not sent yet: the highest offer is asked for.
            Some(pull) if matches!(pull.stage, Stage::Waiting { .. }) && key > pull.want => {
                pull.want = key;
                pull.peer = peer.to_owned();
            }
            Some(_) => {}
        }
    }

    /// A blob from `peer`: taken if it verifies and is newer, whoever sent it and whether
    /// asked for or not.
    fn take(&mut self, peer: &str, payload: &[u8], now: Instant, established: &[String]) -> Vec<Out> {
        let Some(root) = self.root else { return Vec::new() };
        let Ok(blob) = NetworkConfig::from_bytes(payload, &root) else {
            log::debug!("sharing: {peer} sent network settings that do not verify");
            self.answered_wrongly(peer, None, now);
            return Vec::new();
        };
        self.answered_wrongly(peer, Some((blob.generation(), blob.fingerprint())), now);
        if !self.install(blob.clone()) {
            return Vec::new();
        }
        self.distrusted.remove(peer);
        let mut out = vec![Out::Accepted(blob)];
        out.extend(self.gossip(established));
        out
    }

    /// If `peer` is the one asked and answered with less than it showed (`key`; None: nothing
    /// that verifies), its time to answer is over, so the next tick asks another peer.
    fn answered_wrongly(&mut self, peer: &str, key: Option<Key>, now: Instant) {
        if let Some(pull) = &mut self.pull
            && pull.peer == peer
            && matches!(pull.stage, Stage::Asked { .. })
            && key.is_none_or(|key| key < pull.want)
        {
            pull.stage = Stage::Asked { deadline: now };
        }
    }

    fn note(&mut self, peer: &str, digest: Digest, at: Instant, ts: i64) {
        if self.supporters.len() >= SUPPORTERS_MAX
            && !self.supporters.contains_key(peer)
            && let Some(oldest) = self.supporters.iter().min_by_key(|(_, heard)| **heard).map(|(peer, _)| peer.clone())
        {
            self.supporters.remove(&oldest);
        }
        self.supporters.insert(peer.to_owned(), at);
        self.heard.insert(peer.to_owned(), Heard { digest, at, ts });
        if self.heard.len() > HEARD_MAX
            && let Some(oldest) = self.heard.iter().min_by_key(|(_, heard)| heard.at).map(|(peer, _)| peer.clone())
        {
            self.heard.remove(&oldest);
        }
    }

    /// Whether `peer` lately failed to serve what it showed.
    fn distrusts(&self, peer: &str, now: Instant) -> bool {
        self.distrusted.get(peer).is_some_and(|distrust| now < distrust.until)
    }

    /// `peer` did not serve what it showed: for a while it is asked only as a last resort.
    fn distrust(&mut self, peer: &str, now: Instant) {
        if self.distrusted.len() >= HEARD_MAX
            && !self.distrusted.contains_key(peer)
            && let Some(first) = self.distrusted.iter().min_by_key(|(_, distrust)| distrust.until).map(|(peer, _)| peer.clone())
        {
            self.distrusted.remove(&first);
        }
        let distrust = self.distrusted.entry(peer.to_owned()).or_insert(Distrust { failures: 0, until: now });
        distrust.failures = distrust.failures.saturating_add(1);
        distrust.until = now + kaonic_vpn::share::backoff(distrust.failures, DISTRUST_FIRST, DISTRUST_MAX);
    }

    /// The linked peer to ask next: the one showing the highest blob above the one held,
    /// among those not in `asked` and not distrusted.
    fn next_source(&self, asked: &HashSet<String>, established: &[String], now: Instant) -> Option<(String, Key)> {
        let held = self.key();
        self.heard
            .iter()
            .filter(|(peer, heard)| heard.digest.key() > held && !asked.contains(*peer) && established.contains(peer) && !self.distrusts(peer, now))
            .max_by(|a, b| a.1.digest.key().cmp(&b.1.digest.key()).then(b.0.cmp(a.0)))
            .map(|(peer, heard)| (peer.clone(), heard.digest.key()))
    }

    /// Sends the request when its wait is over. One not answered in time makes its peer
    /// distrusted and goes to the next source; with none left it is dropped, and a later
    /// digest starts a new one.
    pub fn tick(&mut self, now: Instant, established: &[String]) -> Vec<Out> {
        let held = self.key();
        let Some(mut pull) = self.pull.take() else { return Vec::new() };
        if pull.want <= held {
            return Vec::new();
        }
        let timed_out = match pull.stage {
            Stage::Waiting { send_at } if now < send_at => None,
            Stage::Asked { deadline } if now < deadline => None,
            Stage::Waiting { .. } => Some(false),
            Stage::Asked { .. } => Some(true),
        };
        let Some(timed_out) = timed_out else {
            self.pull = Some(pull);
            return Vec::new();
        };
        if timed_out {
            self.distrust(&pull.peer, now);
        }
        // A first request goes to the peer that showed the blob, if its link is still up.
        if timed_out || !established.contains(&pull.peer) {
            pull.asked.insert(pull.peer.clone());
            let Some((peer, want)) = self.next_source(&pull.asked, established, now) else { return Vec::new() };
            pull.peer = peer;
            pull.want = want;
        }
        pull.asked.insert(pull.peer.clone());
        pull.stage = Stage::Asked { deadline: now + PULL_TIMEOUT };
        let request = Out::Send { peer: pull.peer.clone(), payload: encode_request(pull.want) };
        self.pull = Some(pull);
        vec![request]
    }

    /// Whether a request is waiting or in flight.
    pub fn pulling(&self) -> bool {
        self.pull.is_some()
    }
}

/// The engine shared between the link task and the API.
#[derive(Default)]
pub struct Gossip {
    engine: Mutex<Engine>,
    /// Gossip to every peer now; with `push`, the blob too.
    kick: Notify,
    push: std::sync::atomic::AtomicBool,
}

impl Gossip {
    pub fn with<T>(&self, work: impl FnOnce(&mut Engine) -> T) -> T {
        work(&mut self.engine.lock().expect("sharing engine lock"))
    }

    /// Sends our digest to every peer soon; with `push`, our blob as well.
    pub fn kick(&self, push: bool) {
        if push {
            self.push.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.kick.notify_one();
    }
}

fn random_jitter() -> Duration {
    let bytes = crate::random::bytes::<2>().unwrap_or_default();
    Duration::from_millis(u64::from(u16::from_be_bytes(bytes)) % (PULL_JITTER_MS + 1))
}

async fn send(links: &Links, peer: &str, payload: Vec<u8>) -> bool {
    let mut queue: VecDeque<Message> = [Message { kind: Kind::Control, stream: STREAM, payload }].into();
    let Some(packet) = kaonic_mux::pack(&mut queue, 799).0 else { return false };
    links.send(peer, &packet).await
}

/// Runs the sync on `links` until they close. Blobs taken from peers go to `accepted`.
pub async fn run(links: Arc<Links>, gossip: Arc<Gossip>, accepted: mpsc::UnboundedSender<NetworkConfig>) {
    let mut changes = links.changes();
    let mut received = links.subscribe();
    let mut every = tokio::time::interval(GOSSIP_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pull_tick = tokio::time::interval(Duration::from_millis(250));
    pull_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let out: Vec<Out> = tokio::select! {
            change = changes.recv() => match change {
                Ok(peer) if links.established().contains(&peer) => gossip.with(|engine| engine.gossip(&[peer])),
                Ok(_) => Vec::new(),
                Err(broadcast::error::RecvError::Lagged(_)) => gossip.with(|engine| engine.gossip(&links.established())),
                Err(broadcast::error::RecvError::Closed) => return,
            },
            message = received.recv() => match message {
                Ok(message) => {
                    let Ok(frames) = kaonic_mux::parse(&message.packet) else { continue };
                    let established = links.established();
                    let mut out = Vec::new();
                    for frame in frames.into_iter().filter(|frame| frame.kind == Kind::Control && frame.stream == STREAM) {
                        let ts = crate::clock::now();
                        out.extend(gossip.with(|engine| engine.received(&message.peer, frame.payload, Instant::now(), ts, random_jitter(), &established)));
                    }
                    out
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            },
            _ = gossip.kick.notified() => {
                let established = links.established();
                let push = gossip.push.swap(false, std::sync::atomic::Ordering::Relaxed);
                gossip.with(|engine| {
                    let mut out = Vec::new();
                    if push && let Some(blob) = engine.blob() {
                        out.extend(established.iter().map(|peer| Out::Send { peer: peer.clone(), payload: blob.as_bytes().to_vec() }));
                    }
                    out.extend(engine.gossip(&established));
                    out
                })
            },
            _ = every.tick() => gossip.with(|engine| {
                engine.expire(Instant::now());
                engine.gossip(&links.established())
            }),
            _ = pull_tick.tick() => {
                if !gossip.with(|engine| engine.pulling()) {
                    continue;
                }
                let established = links.established();
                gossip.with(|engine| engine.tick(Instant::now(), &established))
            },
        };
        for out in out {
            match out {
                Out::Send { peer, payload } => {
                    send(&links, &peer, payload).await;
                }
                Out::Accepted(blob) => {
                    let _ = accepted.send(blob);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaonic_pki::{IdentityHash, SigningKey};

    fn admin() -> SigningKey {
        SigningKey::from_bytes(&[1; 32])
    }

    fn root() -> [u8; 32] {
        admin().verifying_key().to_bytes()
    }

    fn blob(generation: u64) -> NetworkConfig {
        NetworkConfig::sign(&admin(), generation, &[IdentityHash([9; 16])], []).unwrap()
    }

    fn peers(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn sent_to(out: &[Out]) -> Vec<(&str, &[u8])> {
        out.iter().filter_map(|out| match out {
            Out::Send { peer, payload } => Some((peer.as_str(), &payload[..4])),
            Out::Accepted(_) => None,
        }).collect()
    }

    #[test]
    fn digests_and_requests_round_trip_on_the_wire() {
        let digest = Digest { generation: 7, hash: [1, 2, 3, 4], state: 0x9a };
        let bytes = digest.encode();
        assert_eq!(bytes.len(), 17);
        assert_eq!(&bytes[..12], b"KNG1\0\0\0\0\0\0\0\x07");
        assert_eq!(Digest::decode(&bytes), Some(digest));
        assert_eq!(Digest::decode(&bytes[..16]), None);
        let request = encode_request((7, [1, 2, 3, 4]));
        assert_eq!(request.len(), 16);
        assert_eq!(decode_request(&request), Some((7, [1, 2, 3, 4])));
        assert_eq!(decode_request(&bytes), None, "a digest is not a request");
    }

    #[test]
    fn the_state_byte_carries_role_internet_applied_and_fault() {
        let state = NodeState { role: Role::Standby, applied: true, internet: Internet::NeedsSignIn, fault: Fault::Unsupported };
        assert_eq!(state.to_byte(), 0b1010_1011);
        assert_eq!(NodeState::from_byte(state.to_byte()), state);
        for role in [Role::None, Role::User, Role::Exit, Role::Standby, Role::Own] {
            let state = NodeState { role, ..NodeState::default() };
            assert_eq!(NodeState::from_byte(state.to_byte()).role, role);
        }
        assert_eq!(NodeState::from_byte(0b0000_0111).role, Role::None, "a role from a later hub");
    }

    #[test]
    fn a_higher_digest_is_pulled_after_the_wait_and_from_another_peer_on_timeout() {
        let start = Instant::now();
        let mut engine = Engine::new(Some(root()));
        let newer = blob(5);
        let digest = Digest { generation: 5, hash: newer.fingerprint(), state: 0 };
        let linked = peers(&["a", "b", "c"]);
        assert!(engine.received("a", &digest.encode(), start, 0, Duration::from_millis(800), &linked).is_empty());
        engine.received("b", &digest.encode(), start, 0, Duration::ZERO, &linked);
        let older = Digest { generation: 2, hash: [7; 4], state: 0 };
        engine.received("c", &older.encode(), start, 0, Duration::ZERO, &linked);
        assert!(engine.tick(start + Duration::from_millis(500), &linked).is_empty(), "still waiting");
        let out = engine.tick(start + Duration::from_millis(800), &linked);
        assert_eq!(sent_to(&out), vec![("a", &b"KNR1"[..])], "one request, to the first peer that showed it");
        assert!(engine.tick(start + Duration::from_secs(3), &linked).is_empty(), "one at a time");
        let out = engine.tick(start + Duration::from_millis(800) + PULL_TIMEOUT, &linked);
        assert_eq!(sent_to(&out), vec![("b", &b"KNR1"[..])], "a has not answered: b showed it too");
        let out = engine.tick(start + Duration::from_secs(11), &linked);
        assert_eq!(out, vec![Out::Send { peer: "c".into(), payload: encode_request(older.key()) }], "nor has b: c's is older, but newer than ours");
        assert!(engine.tick(start + Duration::from_secs(20), &linked).is_empty() && !engine.pulling(), "nobody is left to ask");
        // The blob arrives: taken, and our new digest goes to every peer.
        let out = engine.received("b", newer.as_bytes(), start, 0, Duration::ZERO, &linked);
        assert!(matches!(&out[0], Out::Accepted(taken) if taken == &newer));
        assert_eq!(sent_to(&out), vec![("a", &b"KNG1"[..]), ("b", &b"KNG1"[..]), ("c", &b"KNG1"[..])]);
        assert!(!engine.pulling() && engine.tick(start + Duration::from_secs(30), &linked).is_empty());
        assert_eq!(engine.key(), (5, newer.fingerprint()));
    }

    #[test]
    fn requests_are_served_and_old_or_forged_blobs_are_ignored() {
        let mut engine = Engine::new(Some(root()));
        assert!(engine.install(blob(4)));
        let linked = peers(&["a"]);
        let now = Instant::now();
        let out = engine.received("a", &encode_request((4, blob(4).fingerprint())), now, 0, Duration::ZERO, &linked);
        assert_eq!(out, vec![Out::Send { peer: "a".into(), payload: blob(4).as_bytes().to_vec() }]);
        assert!(engine.received("a", &encode_request((9, [0; 4])), now, 0, Duration::ZERO, &linked).is_empty(), "we do not have that one");
        assert!(engine.received("a", blob(3).as_bytes(), now, 0, Duration::ZERO, &linked).is_empty(), "older");
        assert!(engine.received("a", blob(4).as_bytes(), now, 0, Duration::ZERO, &linked).is_empty(), "the same");
        let forged = NetworkConfig::sign(&SigningKey::from_bytes(&[2; 32]), 9, &[], []).unwrap();
        assert!(engine.received("a", forged.as_bytes(), now, 0, Duration::ZERO, &linked).is_empty());
        // A lower digest needs nothing from us: that peer pulls.
        assert!(engine.received("a", &Digest { generation: 1, hash: [0; 4], state: 0 }.encode(), now, 0, Duration::ZERO, &linked).is_empty());
        assert!(!engine.pulling());
        assert_eq!(engine.next_generation(), Some(5));
        engine.received("a", &Digest { generation: 12, hash: [0; 4], state: 0 }.encode(), now, 0, Duration::ZERO, &linked);
        assert_eq!(engine.next_generation(), Some(13), "the admin signs above what any node showed");
    }

    #[test]
    fn a_made_up_generation_moves_the_next_one_only_a_little() {
        let mut engine = Engine::new(Some(root()));
        assert!(engine.install(blob(4)));
        let now = Instant::now();
        engine.received("liar", &Digest { generation: u64::MAX, hash: [0; 4], state: 0 }.encode(), now, 0, Duration::ZERO, &peers(&["liar"]));
        assert_eq!(engine.next_generation(), Some(4 + MAX_JUMP + 1), "capped above the one held");
        // Signed there, the next edit is still possible.
        assert!(engine.install(blob(4 + MAX_JUMP + 1)));
        assert_eq!(engine.next_generation(), Some(4 + MAX_JUMP + 1 + MAX_JUMP + 1));
        let mut last = Engine::new(Some(root()));
        assert!(last.install(blob(u64::MAX)));
        assert_eq!(last.next_generation(), None, "the range used up is refused, not wrapped");
    }

    #[test]
    fn digests_expire_but_a_node_that_sent_one_stays_known() {
        let mut engine = Engine::new(Some(root()));
        let start = Instant::now();
        engine.received("a", &Digest { generation: 3, hash: [0; 4], state: 0 }.encode(), start, 0, Duration::ZERO, &peers(&["a"]));
        assert!(engine.supports_sharing("a") && !engine.supports_sharing("b"));
        engine.expire(start + HEARD_TTL / 2);
        assert_eq!(engine.heard().len(), 1);
        engine.expire(start + HEARD_TTL);
        assert!(engine.heard().is_empty() && engine.next_generation() == Some(1), "a node gone an hour no longer counts");
        assert!(engine.supports_sharing("a"));
        assert!(Engine::new(None).set_root(Some(root())) && !engine.set_root(Some(root())));
    }

    #[test]
    fn a_made_up_digest_delays_the_real_settings_by_one_timeout() {
        let start = Instant::now();
        let mut engine = Engine::new(Some(root()));
        assert!(engine.install(blob(4)));
        let linked = peers(&["honest", "liar"]);
        let made_up = Digest { generation: u64::MAX, hash: [0xff; 4], state: 0 };
        let real = blob(5);
        let shown = Digest { generation: 5, hash: real.fingerprint(), state: 0 };
        engine.received("liar", &made_up.encode(), start, 0, Duration::ZERO, &linked);
        assert_eq!(sent_to(&engine.tick(start, &linked)), vec![("liar", &b"KNR1"[..])]);
        // The honest digest comes while the liar is asked: kept, and asked for on the timeout.
        engine.received("honest", &shown.encode(), start + Duration::from_secs(1), 0, Duration::ZERO, &linked);
        assert!(engine.tick(start + Duration::from_secs(2), &linked).is_empty(), "one at a time");
        let out = engine.tick(start + PULL_TIMEOUT, &linked);
        assert_eq!(out, vec![Out::Send { peer: "honest".into(), payload: encode_request(shown.key()) }]);
        let out = engine.received("honest", real.as_bytes(), start + PULL_TIMEOUT, 0, Duration::ZERO, &linked);
        assert!(matches!(&out[0], Out::Accepted(taken) if taken == &real) && !engine.pulling());
        // Distrusted, the liar cannot take over a request that waits to go to the honest peer.
        let next = blob(6);
        let shown = Digest { generation: 6, hash: next.fingerprint(), state: 0 };
        let later = start + PULL_TIMEOUT + Duration::from_secs(1);
        engine.received("honest", &shown.encode(), later, 0, Duration::from_millis(800), &linked);
        engine.received("liar", &made_up.encode(), later, 0, Duration::ZERO, &linked);
        let out = engine.tick(later + Duration::from_millis(800), &linked);
        assert_eq!(out, vec![Out::Send { peer: "honest".into(), payload: encode_request(shown.key()) }]);
        // Trusted again after the wait, it could.
        assert!(engine.distrusts("liar", later) && !engine.distrusts("liar", start + PULL_TIMEOUT + DISTRUST_FIRST));
    }

    #[test]
    fn an_only_neighbour_whose_answer_was_lost_is_asked_again_on_its_next_digest() {
        let start = Instant::now();
        let mut engine = Engine::new(Some(root()));
        let linked = peers(&["a"]);
        let newer = blob(2);
        let shown = Digest { generation: 2, hash: newer.fingerprint(), state: 0 };
        engine.received("a", &shown.encode(), start, 0, Duration::ZERO, &linked);
        assert_eq!(sent_to(&engine.tick(start, &linked)), vec![("a", &b"KNR1"[..])]);
        assert!(engine.tick(start + PULL_TIMEOUT, &linked).is_empty() && !engine.pulling(), "lost on the radio");
        let again = start + GOSSIP_EVERY;
        assert!(engine.distrusts("a", again));
        engine.received("a", &shown.encode(), again, 0, Duration::ZERO, &linked);
        assert_eq!(sent_to(&engine.tick(again, &linked)), vec![("a", &b"KNR1"[..])], "nobody else shows it");
        let out = engine.received("a", newer.as_bytes(), again, 0, Duration::ZERO, &linked);
        assert!(matches!(&out[0], Out::Accepted(taken) if taken == &newer));
        assert!(!engine.distrusts("a", again), "it served: trusted again");
    }

    #[test]
    fn an_answer_other_than_what_was_shown_moves_the_request_on_at_once() {
        let start = Instant::now();
        let linked = peers(&["a", "b"]);
        let newer = blob(5);
        let shown = Digest { generation: 5, hash: newer.fingerprint(), state: 0 };
        let higher = Digest { generation: 9, hash: [1; 4], state: 0 };
        let forged = NetworkConfig::sign(&SigningKey::from_bytes(&[2; 32]), 9, &[], []).unwrap();
        for (answer, taken) in [(forged.as_bytes(), false), (blob(3).as_bytes(), true)] {
            let mut engine = Engine::new(Some(root()));
            engine.received("a", &higher.encode(), start, 0, Duration::ZERO, &linked);
            engine.received("b", &shown.encode(), start, 0, Duration::ZERO, &linked);
            assert_eq!(sent_to(&engine.tick(start, &linked)), vec![("a", &b"KNR1"[..])]);
            let out = engine.received("a", answer, start, 0, Duration::ZERO, &linked);
            assert_eq!(out.iter().any(|out| matches!(out, Out::Accepted(_))), taken, "a real blob newer than ours is still taken");
            let out = engine.tick(start + Duration::from_millis(250), &linked);
            assert_eq!(out, vec![Out::Send { peer: "b".into(), payload: encode_request(shown.key()) }], "without waiting for the timeout");
            assert!(engine.distrusts("a", start + Duration::from_secs(1)) && !engine.distrusts("b", start + Duration::from_secs(1)));
        }
    }

    #[test]
    fn the_supporter_heard_longest_ago_makes_room_for_a_new_one() {
        let mut engine = Engine::new(Some(root()));
        let start = Instant::now();
        let digest = Digest { generation: 1, hash: [0; 4], state: 0 }.encode();
        for at in 0..SUPPORTERS_MAX {
            engine.received(&format!("n{at}"), &digest, start + Duration::from_millis(at as u64), 0, Duration::ZERO, &[]);
        }
        engine.received("new", &digest, start + Duration::from_secs(60), 0, Duration::ZERO, &[]);
        assert!(engine.supports_sharing("new") && engine.supports_sharing("n1") && !engine.supports_sharing("n0"));
    }

    /// Nodes in a line, passing messages until nothing moves: a blob signed at one end reaches
    /// the other by digests and pulls alone.
    #[test]
    fn a_new_blob_spreads_along_a_line_of_nodes() {
        let names = ["n0", "n1", "n2", "n3"];
        let neighbours = |at: usize| -> Vec<String> { [at.checked_sub(1), (at + 1 < names.len()).then_some(at + 1)].into_iter().flatten().map(|at| names[at].to_owned()).collect() };
        let mut engines: Vec<Engine> = names.iter().map(|_| Engine::new(Some(root()))).collect();
        let index = |name: &str| names.iter().position(|known| *known == name).unwrap();
        assert!(engines[0].install(blob(1)));
        let mut queue: VecDeque<(usize, String, Vec<u8>)> = engines[0].gossip(&neighbours(0)).into_iter().filter_map(|out| match out {
            Out::Send { peer, payload } => Some((0, peer, payload)),
            Out::Accepted(_) => None,
        }).collect();
        let mut now = Instant::now();
        for _ in 0..200 {
            while let Some((from, to, payload)) = queue.pop_front() {
                let at = index(&to);
                for out in engines[at].received(names[from], &payload, now, 0, Duration::from_millis(300), &neighbours(at)) {
                    if let Out::Send { peer, payload } = out {
                        queue.push_back((at, peer, payload));
                    }
                }
            }
            now += Duration::from_millis(250);
            for (at, engine) in engines.iter_mut().enumerate() {
                for out in engine.tick(now, &neighbours(at)) {
                    if let Out::Send { peer, payload } = out {
                        queue.push_back((at, peer, payload));
                    }
                }
            }
        }
        assert!(engines.iter().all(|engine| engine.key().0 == 1), "{:?}", engines.iter().map(Engine::key).collect::<Vec<_>>());
    }
}
