//! What the radio sends and hears, frame by frame, for the traffic analyser:
//! the last frames in a ring, and a live feed of new ones.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use reticulum::destination::link::LinkId;
use reticulum::hash::AddressHash;
use reticulum::packet::{DestinationType, Packet, PacketContext, PacketType};
use tokio::sync::broadcast;

/// Frames kept for `GET /radio/frames` and for new subscribers.
const RECENT: usize = 500;
/// Links whose purpose is remembered; past this the oldest is forgotten.
const LINK_TAGS: usize = 1024;
/// A message the hub noted is matched to its frame within this long, else forgotten.
const NOTE_TTL: std::time::Duration = std::time::Duration::from_secs(3);
/// Links with notes waiting, and notes per link; past these the oldest go first. Only setup
/// messages are noted (provisioning, handshakes), so few are ever waiting.
const NOTED_LINKS: usize = 256;
const NOTES_PER_LINK: usize = 16;
/// Received frames searched for the one a decrypted message came in.
const NOTE_LOOKBACK: usize = 64;

/// Bytes a link packet carries for a message of `plain` bytes: IV, AES-CBC with PKCS7 padding, HMAC.
pub fn link_sealed_len(plain: usize) -> usize {
    16 + (plain / 16 + 1) * 16 + 32
}

/// A step the packet header names: link setup and upkeep. None for a message on a link, which
/// only the hub that sent or decrypted it can name.
fn header_step(packet: &Packet) -> Option<&'static str> {
    Some(match (packet.header.packet_type, packet.context) {
        (PacketType::LinkRequest, _) => "Link request",
        (PacketType::Proof, PacketContext::LinkRequestProof) => "Link proof",
        (PacketType::Proof, PacketContext::LinkProof) => "Delivery proof",
        (PacketType::Data, PacketContext::LinkRTT) => "Link RTT",
        (PacketType::Data, PacketContext::KeepAlive) => "Keepalive",
        (PacketType::Data, PacketContext::LinkClose) => "Link close",
        (PacketType::Data, PacketContext::LinkIdentify) => "Link identify",
        (PacketType::Data, PacketContext::PathResponse) => "Path response",
        (PacketType::Data, PacketContext::Request) => "Request",
        (PacketType::Data, PacketContext::Response) => "Response",
        (PacketType::Data, PacketContext::Channel) => "Channel",
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Rx,
    Tx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Announce,
    Data,
    LinkRequest,
    Proof,
    /// Part of a packet not yet complete.
    Segment,
    /// Received, but could not be decoded.
    Corrupt,
}

/// What a link is for, as the node that opened or answered it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPurpose {
    /// The admin taking a node that waits for one (`KPV1`).
    Provisioning,
    /// A secure link before both sides accepted each other.
    Handshake,
    /// A secure link both sides accepted.
    Secure,
}

/// What a complete packet's header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    pub kind: FrameKind,
    pub hops: u8,
    pub destination: AddressHash,
    pub destination_type: DestinationType,
    pub len: usize,
    /// The link the packet opens or travels on.
    pub link: Option<LinkId>,
    /// Bytes of the packet's payload.
    pub data_len: usize,
    /// What the header says the packet does, if it says.
    pub step: Option<&'static str>,
}

impl PacketInfo {
    pub fn of(packet: &Packet, len: usize) -> Self {
        let kind = match packet.header.packet_type {
            PacketType::Data => FrameKind::Data,
            PacketType::Announce => FrameKind::Announce,
            PacketType::LinkRequest => FrameKind::LinkRequest,
            PacketType::Proof => FrameKind::Proof,
        };
        let link = match (packet.header.packet_type, packet.header.destination_type) {
            (PacketType::LinkRequest, _) => Some(LinkId::from(packet)),
            // Addressed to the link id, though its header says single.
            (PacketType::Proof, _) if packet.context == PacketContext::LinkRequestProof => Some(packet.destination),
            (_, DestinationType::Link) => Some(packet.destination),
            _ => None,
        };
        Self { kind, hops: packet.header.hops, destination: packet.destination, destination_type: packet.header.destination_type, len, link, data_len: packet.data.len(), step: header_step(packet) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRecord {
    /// Numbers frames in the order recorded, from 1; 0 until recorded.
    pub seq: u64,
    /// Unix milliseconds.
    pub ts_ms: i64,
    pub direction: Direction,
    /// Bytes on the air.
    pub len: usize,
    pub rssi: Option<i8>,
    pub airtime_us: u64,
    pub kind: FrameKind,
    pub packet: Option<PacketInfo>,
    /// What its link was for when the frame went or came, if it travels on a known link.
    pub purpose: Option<LinkPurpose>,
    /// The step it carried: from the header, or the message the hub noted.
    pub step: Option<&'static str>,
}

impl PacketInfo {
    /// A message on a link: what only the hub can name.
    fn is_message(&self) -> bool {
        self.kind == FrameKind::Data && self.destination_type == DestinationType::Link && self.step.is_none()
    }
}

/// What a tap sees: every frame and packet with its bytes, and what links are for.
pub enum Tapped<'a> {
    /// One frame as it was on the air.
    Frame { direction: Direction, ts_ms: i64, rssi: Option<i8>, airtime_us: u64, corrupt: bool, bytes: &'a [u8] },
    /// One whole Reticulum packet, serialized.
    Packet { direction: Direction, ts_ms: i64, bytes: &'a [u8] },
    /// A link was given a purpose, with the peer at its other end when known.
    Link { link: &'a LinkId, purpose: LinkPurpose, peer: Option<&'a str> },
    /// A message of `plain` bytes on a link was named.
    Step { link: &'a LinkId, direction: Direction, plain: usize, step: &'static str },
}

pub type Tap = Box<dyn Fn(Tapped<'_>) + Send + Sync>;

/// A link's purpose and the peer at its other end, when known.
pub type LinkTag = (LinkPurpose, Option<String>);

/// How a peer is heard when its frames come straight from it (not through a relay).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Heard {
    /// Signal strength, dBm, averaged over its last frames.
    pub rssi_dbm: f32,
    /// When its last such frame came, Unix milliseconds.
    pub last_ms: i64,
    pub frames: u64,
}

/// Weight of a new frame in the average: a power change shows after a few frames.
const HEARD_WEIGHT: f32 = 0.5;
/// Peers tracked at most.
const HEARD_MAX: usize = 64;

pub struct Traffic {
    /// The last frames, and the last sequence number given.
    recent: Mutex<(VecDeque<FrameRecord>, u64)>,
    feed: broadcast::Sender<FrameRecord>,
    /// Known links, oldest first.
    links: Mutex<(HashMap<LinkId, LinkTag>, VecDeque<LinkId>)>,
    /// Messages handed to a link and not yet seen going out: sealed length, step, when.
    sent: Mutex<HashMap<LinkId, VecDeque<(usize, &'static str, std::time::Instant)>>>,
    /// Gets a copy of everything while set; `tapped` saves taking the lock when there is none.
    tap: std::sync::RwLock<Option<Tap>>,
    tapped: std::sync::atomic::AtomicBool,
    /// Peers heard directly on their links, by identity hash.
    heard: Mutex<HashMap<String, Heard>>,
}

impl Default for Traffic {
    fn default() -> Self {
        Self { recent: Mutex::new((VecDeque::with_capacity(RECENT), 0)), feed: broadcast::channel(1024).0, links: Mutex::default(), sent: Mutex::default(), tap: std::sync::RwLock::new(None), tapped: std::sync::atomic::AtomicBool::new(false), heard: Mutex::default() }
    }
}

impl Traffic {
    /// Sends a copy of everything to `tap` from now on; None stops it.
    pub fn set_tap(&self, tap: Option<Tap>) {
        let mut slot = self.tap.write().expect("tap lock");
        self.tapped.store(tap.is_some(), std::sync::atomic::Ordering::Relaxed);
        *slot = tap;
    }

    /// Removes the tap unless `keep` says otherwise, decided under the tap's lock.
    pub fn clear_tap_unless(&self, keep: impl FnOnce() -> bool) {
        let mut slot = self.tap.write().expect("tap lock");
        if !keep() {
            self.tapped.store(false, std::sync::atomic::Ordering::Relaxed);
            *slot = None;
        }
    }

    pub fn tap(&self, event: Tapped<'_>) {
        if !self.tapped.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if let Some(tap) = &*self.tap.read().expect("tap lock") {
            tap(event);
        }
    }

    /// Labels the link's frames from now on. A known peer is kept when `peer` is None.
    pub fn tag_link(&self, id: &LinkId, purpose: LinkPurpose, peer: Option<&str>) {
        self.tap(Tapped::Link { link: id, purpose, peer });
        let (tags, order) = &mut *self.links.lock().expect("link tags lock");
        if let Some((current, known)) = tags.get_mut(id) {
            *current = purpose;
            if let Some(peer) = peer {
                *known = Some(peer.to_owned());
            }
            return;
        }
        if order.len() >= LINK_TAGS
            && let Some(oldest) = order.pop_front()
        {
            tags.remove(&oldest);
        }
        tags.insert(*id, (purpose, peer.map(str::to_owned)));
        order.push_back(*id);
        // A link is often known only after its first frames (a node learns a link is for
        // provisioning from its first message): those frames take its purpose too.
        let (recent, _) = &mut *self.recent.lock().expect("traffic lock");
        for frame in recent.iter_mut().rev().take(NOTE_LOOKBACK) {
            if frame.purpose.is_none() && frame.packet.is_some_and(|packet| packet.link == Some(*id)) {
                frame.purpose = Some(purpose);
            }
        }
    }

    pub fn link_tag(&self, id: &LinkId) -> Option<LinkTag> {
        self.links.lock().expect("link tags lock").0.get(id).cloned()
    }

    /// The hub hands `plain` bytes, the step `step`, to the link: its frame will carry the step.
    pub fn note_sent(&self, link: &LinkId, plain: usize, step: &'static str) {
        self.tap(Tapped::Step { link, direction: Direction::Tx, plain, step });
        let mut sent = self.sent.lock().expect("sent notes lock");
        if sent.len() >= NOTED_LINKS && !sent.contains_key(link) {
            sent.retain(|_, notes| notes.back().is_some_and(|(_, _, at)| at.elapsed() < NOTE_TTL));
            if sent.len() >= NOTED_LINKS {
                return;
            }
        }
        let notes = sent.entry(*link).or_default();
        if notes.len() >= NOTES_PER_LINK {
            notes.pop_front();
        }
        notes.push_back((link_sealed_len(plain), step, std::time::Instant::now()));
    }

    /// The hub decrypted `plain` bytes, the step `step`, from the link: names the frame it came in.
    pub fn note_received(&self, link: &LinkId, plain: usize, step: &'static str) {
        self.tap(Tapped::Step { link, direction: Direction::Rx, plain, step });
        let sealed = link_sealed_len(plain);
        let oldest = now_ms() - NOTE_TTL.as_millis() as i64;
        let (recent, _) = &mut *self.recent.lock().expect("traffic lock");
        let frame = recent.iter_mut().rev().take(NOTE_LOOKBACK).take_while(|frame| frame.ts_ms >= oldest).find(|frame| {
            frame.direction == Direction::Rx
                && frame.step.is_none()
                && frame.packet.is_some_and(|packet| packet.link == Some(*link) && packet.is_message() && packet.data_len == sealed)
        });
        if let Some(frame) = frame {
            frame.step = Some(step);
        }
    }

    /// The frame `seq` as it is now: a received one may have been named since it was fed.
    pub fn current(&self, frame: &FrameRecord) -> FrameRecord {
        let (recent, _) = &*self.recent.lock().expect("traffic lock");
        let first = recent.front().map_or(0, |first| first.seq);
        frame.seq.checked_sub(first).and_then(|index| recent.get(index as usize)).filter(|found| found.seq == frame.seq).copied().unwrap_or(*frame)
    }

    /// The step of a message going out: the oldest note of its length; older notes were dropped.
    fn sent_step(&self, packet: &PacketInfo) -> Option<&'static str> {
        let link = packet.link?;
        let mut sent = self.sent.lock().expect("sent notes lock");
        let notes = sent.get_mut(&link)?;
        notes.retain(|(_, _, at)| at.elapsed() < NOTE_TTL);
        let index = notes.iter().position(|(sealed, _, _)| *sealed == packet.data_len)?;
        let step = notes[index].1;
        notes.drain(..=index);
        if notes.is_empty() {
            sent.remove(&link);
        }
        Some(step)
    }

    pub fn record(&self, mut frame: FrameRecord) {
        if let Some(link) = frame.packet.and_then(|packet| packet.link) {
            let tag = self.link_tag(&link);
            if frame.purpose.is_none() {
                frame.purpose = tag.as_ref().map(|(purpose, _)| *purpose);
            }
            // Hops 0: sent by the peer itself, so its signal is the peer's.
            if let (Direction::Rx, Some(rssi), Some((_, Some(peer))), Some(0)) = (frame.direction, frame.rssi, tag, frame.packet.map(|packet| packet.hops)) {
                self.note_heard(peer, rssi, frame.ts_ms);
            }
        }
        if frame.step.is_none()
            && let Some(packet) = frame.packet
        {
            frame.step = match packet.step {
                Some(step) => Some(step),
                None if frame.direction == Direction::Tx && packet.is_message() => self.sent_step(&packet),
                None => None,
            };
        }
        {
            let (recent, seq) = &mut *self.recent.lock().expect("traffic lock");
            *seq += 1;
            frame.seq = *seq;
            if recent.len() == RECENT {
                recent.pop_front();
            }
            recent.push_back(frame);
        }
        // Sent under no lock: a frame recorded meanwhile may reach the feed first.
        let _ = self.feed.send(frame);
    }

    fn note_heard(&self, peer: String, rssi: i8, ts_ms: i64) {
        let mut heard = self.heard.lock().expect("heard lock");
        if heard.len() >= HEARD_MAX && !heard.contains_key(&peer) {
            let oldest = heard.iter().min_by_key(|(_, entry)| entry.last_ms).map(|(peer, _)| peer.clone());
            if let Some(oldest) = oldest {
                heard.remove(&oldest);
            }
        }
        let entry = heard.entry(peer).or_insert(Heard { rssi_dbm: f32::from(rssi), last_ms: ts_ms, frames: 0 });
        entry.rssi_dbm += HEARD_WEIGHT * (f32::from(rssi) - entry.rssi_dbm);
        entry.last_ms = ts_ms;
        entry.frames += 1;
    }

    /// Every peer heard directly, with how.
    pub fn heard(&self) -> Vec<(String, Heard)> {
        self.heard.lock().expect("heard lock").iter().map(|(peer, heard)| (peer.clone(), *heard)).collect()
    }

    /// The last frames, oldest first.
    pub fn recent(&self) -> Vec<FrameRecord> {
        self.recent.lock().expect("traffic lock").0.iter().copied().collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<FrameRecord> {
        self.feed.subscribe()
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ts_ms: i64) -> FrameRecord {
        FrameRecord { seq: 0, ts_ms, direction: Direction::Rx, len: 100, rssi: Some(-60), airtime_us: 1400, kind: FrameKind::Corrupt, packet: None, purpose: None, step: None }
    }

    #[test]
    fn keeps_the_latest_frames_and_feeds_new_ones() {
        let traffic = Traffic::default();
        let mut feed = traffic.subscribe();
        for ts in 0..(RECENT as i64 + 5) {
            traffic.record(frame(ts));
        }
        let recent = traffic.recent();
        assert_eq!(recent.len(), RECENT);
        assert_eq!(recent.first().unwrap().ts_ms, 5);
        assert_eq!(recent.first().unwrap().seq, 6);
        assert_eq!(recent.last().unwrap().ts_ms, RECENT as i64 + 4);
        assert_eq!(feed.try_recv().unwrap().ts_ms, 0);
    }

    #[test]
    fn a_peer_is_heard_only_from_frames_it_sent_itself() {
        let traffic = Traffic::default();
        let link = AddressHash::new_from_slice(&[7; 16]);
        traffic.tag_link(&link, LinkPurpose::Secure, Some("peer"));
        let frame = |hops, rssi| FrameRecord {
            seq: 0,
            ts_ms: 1_000,
            direction: Direction::Rx,
            len: 100,
            rssi: Some(rssi),
            airtime_us: 1,
            kind: FrameKind::Data,
            packet: Some(PacketInfo { kind: FrameKind::Data, hops, destination: link, destination_type: DestinationType::Link, len: 80, link: Some(link), data_len: 64, step: None }),
            purpose: None,
            step: None,
        };
        traffic.record(frame(1, -20));
        assert!(traffic.heard().is_empty(), "relayed: the relay's signal, not the peer's");
        traffic.record(frame(0, -40));
        traffic.record(frame(0, -50));
        let heard = traffic.heard();
        assert_eq!(heard.len(), 1);
        assert_eq!((heard[0].0.as_str(), heard[0].1.rssi_dbm, heard[0].1.frames), ("peer", -45.0, 2));
    }

    #[test]
    fn a_tap_gets_everything_while_set_and_nothing_after() {
        let traffic = Traffic::default();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let packet = || Tapped::Packet { direction: Direction::Rx, ts_ms: 0, bytes: &[1, 2, 3] };
        traffic.tap(packet());
        let count = seen.clone();
        traffic.set_tap(Some(Box::new(move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })));
        traffic.tap(packet());
        traffic.note_sent(&AddressHash::new_from_slice(&[4; 16]), 10, "step");
        traffic.set_tap(None);
        traffic.tap(packet());
        assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn frames_on_a_tagged_link_carry_its_purpose_at_the_time() {
        let traffic = Traffic::default();
        let link = AddressHash::new_from_slice(&[4; 16]);
        let on_link = || FrameRecord {
            packet: Some(PacketInfo { kind: FrameKind::Data, hops: 0, destination: link, destination_type: DestinationType::Link, len: 80, link: Some(link), data_len: 64, step: None }),
            kind: FrameKind::Data,
            ..frame(1)
        };
        traffic.record(on_link());
        traffic.tag_link(&link, LinkPurpose::Handshake, Some("peer"));
        traffic.record(on_link());
        traffic.tag_link(&link, LinkPurpose::Secure, None);
        traffic.record(on_link());
        let purposes: Vec<_> = traffic.recent().iter().map(|frame| frame.purpose).collect();
        // The frame from before the link was known takes its first purpose; later ones keep theirs.
        assert_eq!(purposes, [Some(LinkPurpose::Handshake), Some(LinkPurpose::Handshake), Some(LinkPurpose::Secure)]);
        assert_eq!(traffic.link_tag(&link), Some((LinkPurpose::Secure, Some("peer".to_owned()))));
        for n in 0..LINK_TAGS {
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&(n as u64 + 10).to_be_bytes());
            traffic.tag_link(&AddressHash::new_from_slice(&bytes), LinkPurpose::Provisioning, None);
        }
        assert_eq!(traffic.link_tag(&link), None, "the oldest tag went first");
    }
}
