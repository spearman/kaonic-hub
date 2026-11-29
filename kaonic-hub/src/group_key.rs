//! The network's group key for push-to-talk, and the GROUP
//! channel it opens.
//!
//! - Stored in the keystore as `ptt/group-key` = `epoch u8 | key`.
//! - The admin device makes epoch 1 (at setup, or the first time it is needed) and hands the
//!   current key to every node in `PROVISION`.
//! - Revoking a node rotates it: the admin makes the next epoch. Nodes keep reading the
//!   previous epoch for ten minutes.
//! - Kept in sync on the links: a node reports the key it holds to its admin when their link
//!   comes up and after every key it is sent (a few bytes). The admin sends the key only when
//!   a report shows another one, or none comes within `REPORT_WAIT`, then again with a growing
//!   wait until the node reports the same key.
//! - A node holding a newer epoch than the admin (an admin restored from its seed phrase)
//!   makes the admin rotate past it, at most every `ROTATE_EVERY`.
//! - On the links the key travels as a mux control message on stream 3:
//!   `"KGK1" | epoch u8 | key`, taken only from the admin's authenticated link. Reports go on
//!   stream 8: `"KGS1" | held u8 | epoch u8 | fingerprint[4]` (held 0: no key).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use kaonic_mesh::group::{GroupChannel, GroupKeyMaterial};
use kaonic_mux::{Kind, Message};
use tokio::sync::broadcast;

use crate::app::App;
use crate::provision;

pub const PTT_GROUP_KEY: &str = "ptt/group-key";
/// The GROUP destination push-to-talk speaks on: `kaonic.ptt.all`.
pub const ASPECT: &str = "ptt.all";
/// The mux stream carrying group keys on the links.
pub const KEY_STREAM: u8 = 3;
const KEY_MAGIC: &[u8; 4] = b"KGK1";
/// The mux stream carrying nodes' reports of the key they hold.
pub const STATE_STREAM: u8 = 8;
const STATE_MAGIC: &[u8; 4] = b"KGS1";
/// The admin sends its key again after this, doubling up to `RESEND_MAX`, until the node
/// reports holding it.
const RESEND_FIRST: Duration = Duration::from_secs(2);
/// After a link comes up, the admin waits this long for the node's report before sending the
/// key anyway: a node in sync costs only its report.
const REPORT_WAIT: Duration = Duration::from_secs(20);
/// A node's reports closer together than this are ignored.
const REPORT_MIN_GAP: Duration = Duration::from_secs(1);
/// A node that never answered this many sends does not report: it then gets the key only every
/// `LEGACY_RESEND`.
const LEGACY_AFTER: u32 = 5;
const LEGACY_RESEND: Duration = Duration::from_secs(600);
const RESEND_MAX: Duration = Duration::from_secs(120);
/// A rotation because a node holds a newer epoch happens at most this often: any member could
/// report one.
const ROTATE_EVERY: Duration = Duration::from_secs(600);

/// A key as a node reports it: epoch and fingerprint.
pub type Held = (u8, [u8; 4]);

/// What the admin does about a node's report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sync {
    /// The node holds our key.
    InSync,
    /// The node holds an older key, or none: it takes ours.
    Resend,
    /// The node holds a newer epoch, or another key of ours: it refuses ours, so we move past it.
    Rotate,
}

/// The epoch to rotate to past a node holding `theirs`, if that is ahead of `ours`: a report far
/// ahead (by more than half the epochs) would make a key every honest node refuses as older.
pub fn rotation_target(ours: u8, theirs: u8) -> Option<u8> {
    let target = theirs.wrapping_add(1).max(1);
    is_newer(target, ours).then_some(target)
}

/// The admin's decision on a node's report, given the key it holds itself.
pub fn decide(ours: Held, theirs: Option<Held>) -> Sync {
    match theirs {
        None => Sync::Resend,
        Some(theirs) if theirs == ours => Sync::InSync,
        Some((epoch, _)) if is_newer(ours.0, epoch) => Sync::Resend,
        Some(_) => Sync::Rotate,
    }
}

fn fingerprint_bytes(key: &GroupKeyMaterial) -> [u8; 4] {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(&key.key);
    [digest[0], digest[1], digest[2], digest[3]]
}

pub fn held(key: &GroupKeyMaterial) -> Held {
    (key.epoch, fingerprint_bytes(key))
}

/// `"KGS1" | held | epoch | fingerprint`.
pub fn encode_state(held: Option<Held>) -> Vec<u8> {
    let mut out = STATE_MAGIC.to_vec();
    match held {
        Some((epoch, fingerprint)) => {
            out.extend_from_slice(&[1, epoch]);
            out.extend_from_slice(&fingerprint);
        }
        None => out.extend_from_slice(&[0, 0, 0, 0, 0, 0]),
    }
    out
}

/// None when the bytes are not a report; Some(None) for a node holding no key.
pub fn decode_state(bytes: &[u8]) -> Option<Option<Held>> {
    let body = bytes.strip_prefix(STATE_MAGIC)?;
    let [has, epoch, a, b, c, d] = <[u8; 6]>::try_from(body).ok()?;
    Some((has == 1).then_some((epoch, [a, b, c, d])))
}

/// Wakes the admin's sync after its key changed.
static KEY_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// `"KGK1" | epoch | key`, as in `PROVISION` and on the links.
pub fn encode(key: &GroupKeyMaterial) -> Vec<u8> {
    let mut out = KEY_MAGIC.to_vec();
    out.extend_from_slice(&key.to_bytes());
    out
}

pub fn decode(bytes: &[u8]) -> Option<GroupKeyMaterial> {
    GroupKeyMaterial::from_bytes(bytes.strip_prefix(KEY_MAGIC)?)
}

/// A short public fingerprint of a key for logs (the first 4 bytes of its SHA-256): equal on
/// every node holding the same key, and says nothing about the key itself.
pub fn fingerprint(key: &GroupKeyMaterial) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(&key.key)[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The key this node holds.
pub async fn stored(app: &App) -> Option<GroupKeyMaterial> {
    let bytes = app.secrets(|keys| Ok(keys.get(PTT_GROUP_KEY).map(|secret| secret.expose().to_vec()))).await.ok()??;
    GroupKeyMaterial::from_bytes(&bytes)
}

async fn store(app: &App, key: &GroupKeyMaterial) -> bool {
    let bytes = key.to_bytes();
    app.secrets(move |keys| keys.set(PTT_GROUP_KEY, bytes)).await.is_ok()
}

/// On the admin device: the current key, made (epoch 1) if there is none yet.
pub async fn admin_key(app: &App) -> Option<GroupKeyMaterial> {
    if !provision::is_admin_device(app).await {
        return None;
    }
    if let Some(key) = stored(app).await {
        return Some(key);
    }
    let key = GroupKeyMaterial::generate(1);
    if !store(app, &key).await {
        return None;
    }
    log::info!("ptt: made the group key, epoch {}", key.epoch);
    Some(key)
}

/// Opens the GROUP channel with the stored key (the admin makes one if needed), and starts
/// listening for keys on the links. Does nothing without a mesh.
pub async fn start(app: &App) {
    let Some(mesh) = app.mesh.clone() else { return };
    let key = match admin_key(app).await {
        Some(key) => Some(key),
        None => stored(app).await,
    };
    if let Some(key) = key {
        open(app, &mesh, key).await;
    }
    spawn_listeners(app);
}

async fn open(app: &App, mesh: &Arc<kaonic_mesh::Mesh>, key: GroupKeyMaterial) {
    log::info!("ptt: group key epoch {} ({})", key.epoch, fingerprint(&key));
    match GroupChannel::open(mesh, ASPECT, key).await {
        Ok(channel) => {
            let _ = app.ptt_group.set(channel);
        }
        Err(error) => log::error!("ptt: cannot open the group channel: {error}"),
    }
}

/// Whether epoch `new` comes after `current` (epochs wrap at 255).
pub fn is_newer(new: u8, current: u8) -> bool {
    (new.wrapping_sub(current) as i8) > 0
}

/// A key from the admin (in a first `PROVISION`, or on its authenticated link): stored and
/// used only if its epoch is newer than ours, so a recorded old key cannot roll the group
/// back. The admin device makes its own keys and takes none.
pub async fn adopt(app: &App, key: GroupKeyMaterial) -> bool {
    if provision::is_admin_device(app).await {
        log::warn!("ptt: the admin device ignored a group key (epoch {})", key.epoch);
        return false;
    }
    if let Some(current) = stored(app).await
        && !is_newer(key.epoch, current.epoch)
    {
        if current.epoch != key.epoch || current.key != key.key {
            crate::eventlog::record("ptt-key", format_args!("refused epoch {} from the admin: holding epoch {} ({})", key.epoch, current.epoch, fingerprint(&current)));
        }
        return false;
    }
    if !store(app, &key).await {
        log::error!("ptt: cannot store the group key");
        return false;
    }
    crate::eventlog::record("ptt-key", format_args!("took epoch {} ({}) from the admin", key.epoch, fingerprint(&key)));
    match app.ptt_group.get() {
        Some(channel) => channel.set_key(key).await,
        None => {
            if let Some(mesh) = app.mesh.clone() {
                open(app, &mesh, key).await;
            }
        }
    }
    true
}

/// On the admin device, after a revocation: the next epoch, used at once and sent to every
/// node still linked (the revoked one's link is already closed).
pub async fn rotate(app: &App) {
    let Some(current) = admin_key(app).await else { return };
    rotate_to(app, current.epoch.wrapping_add(1).max(1)).await;
}

/// Makes a key of `epoch`, uses it at once and has the sync send it to every linked node.
async fn rotate_to(app: &App, epoch: u8) {
    let next = GroupKeyMaterial::generate(epoch);
    if !store(app, &next).await {
        log::error!("ptt: cannot store the new group key");
        return;
    }
    crate::eventlog::record("ptt-key", format_args!("rotated to epoch {} ({})", next.epoch, fingerprint(&next)));
    if let Some(channel) = app.ptt_group.get() {
        channel.set_key(next).await;
    }
    KEY_CHANGED.notify_one();
}

/// One mux control message to `peer` on its authenticated link, named for the traffic analyser.
async fn send_control(app: &App, peer: &str, stream: u8, payload: Vec<u8>, step: &'static str) -> bool {
    let Some(links) = app.links.get() else { return false };
    let mut queue: VecDeque<Message> = [Message { kind: Kind::Control, stream, payload }].into();
    let Some(packet) = kaonic_mux::pack(&mut queue, 799).0 else { return false };
    if let (Some(mesh), Some(link)) = (app.mesh.as_ref(), links.link_of(peer)) {
        mesh.traffic().note_sent(&link, packet.len(), step);
    }
    links.send(peer, &packet).await
}

async fn send(app: &App, peer: &str, key: &GroupKeyMaterial) -> bool {
    let sent = send_control(app, peer, KEY_STREAM, encode(key), "Push-to-talk key").await;
    if sent {
        log::debug!("ptt: sent group key epoch {} to {peer}", key.epoch);
    }
    sent
}

/// A node tells its admin which key it holds.
async fn report(app: &App, admin: &str) {
    let held = stored(app).await.map(|key| held(&key));
    send_control(app, admin, STATE_STREAM, encode_state(held), "Push-to-talk key state").await;
}

/// Keeps the key in sync on the links: the admin's sync task, and on every node the reports
/// it sends and the keys it takes.
fn spawn_listeners(app: &App) {
    let Some(links) = app.links.get().cloned() else { return };
    let (reports, reports_rx) = tokio::sync::mpsc::channel::<(String, Option<Held>)>(64);
    spawn_admin_sync(app, links.clone(), reports_rx);

    // A node reports its key whenever its link to the admin comes up.
    let mut changes = links.changes();
    let node_app = app.clone();
    let node_links = links.clone();
    tokio::spawn(async move {
        loop {
            let peer = match changes.recv().await {
                Ok(peer) => peer,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let admin = crate::api::our_admin(&node_app).await.ok().flatten();
            if admin.as_deref() == Some(peer.as_str()) && node_links.established().contains(&peer) && !provision::is_admin_device(&node_app).await {
                report(&node_app, &peer).await;
            }
        }
    });

    let mut received = links.subscribe();
    let node_app = app.clone();
    tokio::spawn(async move {
        loop {
            let message = match received.recv().await {
                Ok(message) => message,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let Ok(frames) = kaonic_mux::parse(&message.packet) else { continue };
            for frame in frames {
                if frame.kind != Kind::Control {
                    continue;
                }
                let note = |step| {
                    if let (Some(mesh), Some(link)) = (node_app.mesh.as_ref(), links.link_of(&message.peer)) {
                        mesh.traffic().note_received(&link, message.packet.len(), step);
                    }
                };
                if frame.stream == STATE_STREAM {
                    note("Push-to-talk key state");
                    if let Some(held) = decode_state(frame.payload) {
                        let _ = reports.try_send((message.peer.clone(), held));
                    }
                    continue;
                }
                if frame.stream != KEY_STREAM {
                    continue;
                }
                note("Push-to-talk key");
                let admin = crate::api::our_admin(&node_app).await.ok().flatten();
                if admin.as_deref() != Some(message.peer.as_str()) {
                    static NOTED: crate::clock::Every = crate::clock::Every::secs(crate::clock::LOG_EVERY);
                    if NOTED.due() {
                        log::warn!("ptt: ignored a group key from {}, not the admin", message.peer);
                    } else {
                        log::debug!("ptt: ignored a group key from {}, not the admin", message.peer);
                    }
                    continue;
                }
                if let Some(key) = decode(frame.payload) {
                    adopt(&node_app, key).await;
                }
                // Taken or not, the admin learns what we hold, and stops or moves on.
                report(&node_app, &message.peer).await;
            }
        }
    });
}

/// A linked node the admin is bringing up to its key.
struct Pending {
    backoff: kaonic_mesh::backoff::Backoff,
    next_at: tokio::time::Instant,
    /// The key went at least once since this began.
    sent: bool,
    /// Sends since the node last reported.
    unanswered: u32,
}

impl Pending {
    /// Send at once (the node holds another key, or ours changed).
    fn now() -> Self {
        Self::after(Duration::ZERO)
    }

    /// Not sent yet: waiting for the report, or about to send.
    fn not_sent(&self) -> bool {
        !self.sent
    }

    fn after(wait: Duration) -> Self {
        Self { backoff: kaonic_mesh::backoff::Backoff::new(RESEND_FIRST, RESEND_MAX), next_at: tokio::time::Instant::now() + wait, sent: false, unanswered: 0 }
    }
}

/// On the admin device: sends the key to every linked node until it reports holding it.
fn spawn_admin_sync(app: &App, links: Arc<kaonic_mesh::links::Links>, mut reports: tokio::sync::mpsc::Receiver<(String, Option<Held>)>) {
    let app = app.clone();
    let mut changes = links.changes();
    tokio::spawn(async move {
        let mut pending: HashMap<String, Pending> = HashMap::new();
        let mut last_rotation: Option<tokio::time::Instant> = None;
        // Per linked node: when it last reported, whether it already made us rotate on this link,
        // and whether a refused rotation was logged.
        let mut last_report: HashMap<String, tokio::time::Instant> = HashMap::new();
        let mut rotated_for: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut noted: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                change = changes.recv() => match change {
                    // Its link came up (or went): wait for its report, then send only if needed.
                    // A node still linked keeps its state (a duplicate link closing changes nothing).
                    Ok(peer) => {
                        if links.established().contains(&peer) {
                            pending.entry(peer).or_insert_with(|| Pending::after(REPORT_WAIT));
                        } else {
                            pending.remove(&peer);
                            last_report.remove(&peer);
                            rotated_for.remove(&peer);
                            noted.remove(&peer);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        for peer in links.established() {
                            pending.entry(peer).or_insert_with(|| Pending::after(REPORT_WAIT));
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                report = reports.recv() => {
                    let Some((peer, theirs)) = report else { return };
                    let now = tokio::time::Instant::now();
                    if last_report.get(&peer).is_some_and(|at| now.duration_since(*at) < REPORT_MIN_GAP) {
                        continue;
                    }
                    last_report.insert(peer.clone(), now);
                    if let Some(node) = pending.get_mut(&peer) {
                        node.unanswered = 0;
                    }
                    let Some(ours) = admin_key(&app).await else { continue };
                    let shown = |held: Option<Held>| held.map_or("no key".to_owned(), |(epoch, print)| format!("epoch {epoch} ({})", print.iter().map(|byte| format!("{byte:02x}")).collect::<String>()));
                    match decide(held(&ours), theirs) {
                        Sync::InSync => {
                            if pending.remove(&peer).is_some() {
                                crate::eventlog::record("ptt-key", format_args!("{peer} in sync: {}", shown(theirs)));
                            }
                        }
                        Sync::Resend => {
                            // Sent now unless a resend is already counting down.
                            let entry = pending.entry(peer.clone()).or_insert_with(Pending::now);
                            if entry.not_sent() {
                                crate::eventlog::record("ptt-key", format_args!("{peer} holds {}, ours is {}: sending ours", shown(theirs), shown(Some(held(&ours)))));
                                entry.next_at = tokio::time::Instant::now();
                            }
                        }
                        Sync::Rotate => {
                            let (epoch, _) = theirs.expect("only a held key makes us rotate");
                            let target = rotation_target(ours.epoch, epoch);
                            let waiting = last_rotation.is_some_and(|at| at.elapsed() < ROTATE_EVERY);
                            match target {
                                Some(target) if !waiting && rotated_for.insert(peer.clone()) => {
                                    crate::eventlog::record("ptt-key", format_args!("{peer} holds {}, which refuses ours ({}): rotating to epoch {target}", shown(theirs), shown(Some(held(&ours)))));
                                    last_rotation = Some(now);
                                    rotate_to(&app, target).await;
                                }
                                _ => {
                                    if noted.insert(peer.clone()) {
                                        let why = if target.is_none() { "too far ahead to rotate past" } else { "not rotating again yet" };
                                        crate::eventlog::record("ptt-key", format_args!("{peer} holds {}, ours is {}: {why}", shown(theirs), shown(Some(held(&ours)))));
                                    }
                                    pending.entry(peer).or_insert_with(Pending::now);
                                }
                            }
                        }
                    }
                },
                _ = KEY_CHANGED.notified() => {
                    for peer in links.established() {
                        pending.insert(peer, Pending::now());
                    }
                },
                _ = tick.tick() => {
                    let now = tokio::time::Instant::now();
                    if !pending.values().any(|node| node.next_at <= now) {
                        continue;
                    }
                    let Some(key) = admin_key(&app).await else {
                        pending.clear();
                        continue;
                    };
                    let established = links.established();
                    pending.retain(|peer, _| established.contains(peer));
                    for (peer, node) in pending.iter_mut().filter(|(_, node)| node.next_at <= now) {
                        send(&app, peer, &key).await;
                        node.sent = true;
                        node.unanswered = node.unanswered.saturating_add(1);
                        // A node that never reports takes the key without saying so.
                        let wait = if node.unanswered >= LEGACY_AFTER { LEGACY_RESEND } else { node.backoff.next_wait() };
                        node.next_at = now + wait;
                    }
                },
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_are_newer_across_the_wrap() {
        assert!(is_newer(2, 1) && is_newer(1, 255) && is_newer(100, 1));
        assert!(!is_newer(1, 1) && !is_newer(1, 2) && !is_newer(255, 1) && !is_newer(100, 200));
        // 57 rotations after 200, past the wrap.
        assert!(is_newer(1, 200));
    }

    #[test]
    fn the_admin_resends_until_a_node_holds_its_key_and_moves_past_a_newer_one() {
        let ours = (5, [1, 2, 3, 4]);
        assert_eq!(decide(ours, Some(ours)), Sync::InSync);
        assert_eq!(decide(ours, None), Sync::Resend, "no key yet");
        assert_eq!(decide(ours, Some((4, [9; 4]))), Sync::Resend, "an older epoch takes ours");
        assert_eq!(decide(ours, Some((9, [9; 4]))), Sync::Rotate, "a newer epoch refuses ours");
        assert_eq!(decide(ours, Some((5, [9; 4]))), Sync::Rotate, "the same epoch with another key refuses ours");
        assert_eq!(decide((1, [1; 4]), Some((255, [9; 4]))), Sync::Resend, "across the wrap 1 is newer than 255");
    }

    #[test]
    fn a_report_far_ahead_does_not_make_a_key_every_node_refuses() {
        assert_eq!(rotation_target(5, 9), Some(10));
        assert_eq!(rotation_target(5, 5), Some(6), "the same epoch with another key");
        assert_eq!(rotation_target(255, 255), Some(1), "past the wrap, never epoch 0");
        assert_eq!(rotation_target(5, 5u8.wrapping_add(127)), None, "half the epochs ahead would look older to every node");
        assert_eq!(rotation_target(5, 5u8.wrapping_add(126)), Some(5u8.wrapping_add(127)));
    }

    #[test]
    fn reports_round_trip_on_the_wire() {
        assert_eq!(decode_state(&encode_state(Some((7, [1, 2, 3, 4])))), Some(Some((7, [1, 2, 3, 4]))));
        assert_eq!(decode_state(&encode_state(None)), Some(None));
        assert_eq!(decode_state(b"KGS1\x01"), None);
        assert_eq!(decode_state(&encode(&GroupKeyMaterial::generate(1))), None, "a key is not a report");
    }

    #[test]
    fn keys_round_trip_on_the_wire() {
        let key = GroupKeyMaterial::generate(7);
        let decoded = decode(&encode(&key)).unwrap();
        assert_eq!((decoded.epoch, &decoded.key), (7, &key.key));
        assert!(decode(b"KGK2\x01").is_none());
        assert!(decode(&encode(&key)[..20]).is_none());
    }
}
