//! The date across the network. Kaonic boards have no battery clock, so each boot starts
//! from whatever the system has; nodes keep and share UTC (local time is the web UI's job).
//!
//! - At start the clock is moved forward to the best time known: the last one saved here
//!   (every ten minutes and whenever the clock is set), or [`FLOOR`]. That is a guess, not a
//!   valid time.
//! - A clock is *valid* once it was set this boot (from a browser, the admin or a peer), or
//!   when the kernel says NTP keeps it.
//! - Whenever an authenticated link comes up, both sides send their time, and every node
//!   sends it again each [`SYNC_EVERY`]. The newest valid time wins: a node takes a peer's
//!   time when its own clock is not valid, or when the peer's is ahead by more than
//!   [`STEP_OVER_MS`]. The clock is never stepped back this way, so the network settles on
//!   the latest clock among its nodes (not when NTP keeps a node's clock).
//! - The web UI sets this device's clock from the browser (`PUT /api/v1/system/time`; it does
//!   so by itself while the clock is not valid and an admin is signed in), and pushes it to the
//!   network on request (`POST /api/v1/system/time/sync`). A time set on the admin device is
//!   pushed at once. A pushed time is sent *set by hand*: nodes take it even when it is behind
//!   theirs, and pass it on when it moved their clock, so a clock that ran ahead can be put
//!   right.
//!
//! On the links it travels as a mux control message on stream [`STREAM`]:
//! `"KTM1" | unix ms i64 BE | flags u8` (bit 0: the sender's clock is valid; bit 1: set by
//! hand). Only links that passed the certificate handshake carry it; a member could still
//! move the network's clock forward, which is the trade for getting a date without the admin
//! in reach.
//!
//! Stepping the clock moves stored browser sessions by as much, so a jump does not sign
//! anyone out (or keep a session past its limits).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use kaonic_mux::{Kind, Message};
use serde::Serialize;
use tokio::sync::broadcast;

use crate::app::App;
use crate::clock;

/// The mux stream carrying time on the links.
pub const STREAM: u8 = 6;
const MAGIC: &[u8; 4] = b"KTM1";
const FLAG_VALID: u8 = 0x01;
const FLAG_BY_HAND: u8 = 0x02;
/// No clock is earlier than this (2026-01-01T00:00:00Z): anything before is unset.
pub const FLOOR_MS: i64 = 1_767_225_600_000;
/// Nor later than this (2100-01-01T00:00:00Z).
pub const CEILING_MS: i64 = 4_102_444_800_000;
/// How often every node sends its time on its links.
pub const SYNC_EVERY: Duration = Duration::from_secs(60);
/// A peer's time is taken only when ahead by more than this, so the clock is not stepped
/// back and forth by the links' delay.
pub const STEP_OVER_MS: i64 = 2_000;
/// How often the time is saved, as the best guess for the next boot (the flash is spared).
const SAVE_EVERY: Duration = Duration::from_secs(600);
/// The settings key holding the last time saved, unix seconds.
const LAST_KNOWN: &str = "time.last_known";

/// Where this boot's valid clock came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Browser,
    /// A time set by hand on another node, passed on by this peer.
    ByHand(String),
    /// A peer, by identity hash.
    Peer(String),
}

impl Source {
    fn name(&self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::ByHand(_) => "hand",
            Self::Peer(_) => "peer",
        }
    }
}

struct Synced {
    source: Source,
    /// Unix ms when it was last set or confirmed.
    at_ms: i64,
}

static SYNCED: Mutex<Option<Synced>> = Mutex::new(None);

/// Where a valid clock is noted for this boot, in the run directory (tmpfs): a restarted hub
/// still knows the clock was set, and a reboot forgets it. `source TAB peer TAB at_ms`.
const VALID_FILE: &str = "time-valid";

fn note_valid(app: &App, synced: &Synced) {
    let peer = match &synced.source {
        Source::Peer(peer) | Source::ByHand(peer) => peer.as_str(),
        Source::Browser => "",
    };
    let text = format!("{}\t{peer}\t{}\n", synced.source.name(), synced.at_ms);
    if let Err(error) = std::fs::write(app.config.run_dir.join(VALID_FILE), text) {
        log::warn!("time: cannot note the valid clock: {error}");
    }
}

fn read_valid(text: &str) -> Option<Synced> {
    let mut parts = text.trim_end().split('\t');
    let (name, peer, at_ms) = (parts.next()?, parts.next()?, parts.next()?.parse().ok()?);
    let source = match name {
        "browser" => Source::Browser,
        "hand" => Source::ByHand(peer.to_owned()),
        "peer" => Source::Peer(peer.to_owned()),
        _ => return None,
    };
    Some(Synced { source, at_ms })
}

/// The clock as `GET /system/time` shows it.
#[derive(Clone, Debug, Serialize)]
pub struct TimeView {
    /// UTC, unix milliseconds.
    pub now_ms: i64,
    /// The clock is valid: set this boot, or kept by NTP.
    pub valid: bool,
    /// `browser`, `hand` (set by hand on another node), `peer` or `ntp`; None while not valid.
    pub source: Option<&'static str>,
    /// The peer it came from, for `peer`.
    pub peer: Option<String>,
    /// When it was last set or confirmed (unix ms).
    pub synced_ms: Option<i64>,
}

pub fn view() -> TimeView {
    let synced = SYNCED.lock().expect("time lock");
    let ntp = synced.is_none() && ntp_synced();
    TimeView {
        now_ms: clock::now_ms(),
        valid: synced.is_some() || ntp,
        source: synced.as_ref().map(|synced| synced.source.name()).or(ntp.then_some("ntp")),
        peer: synced.as_ref().and_then(|synced| match &synced.source {
            Source::Peer(peer) | Source::ByHand(peer) => Some(peer.clone()),
            Source::Browser => None,
        }),
        synced_ms: synced.as_ref().map(|synced| synced.at_ms),
    }
}

/// The clock is valid (set this boot, or kept by NTP).
pub fn is_valid() -> bool {
    SYNCED.lock().expect("time lock").is_some() || ntp_synced()
}

/// A time as it travels between nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub now_ms: i64,
    /// The sender's clock is valid.
    pub valid: bool,
    /// Set by hand from a browser (here or passed on).
    pub by_hand: bool,
}

pub fn encode(stamp: Stamp) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&stamp.now_ms.to_be_bytes());
    out.push(if stamp.valid { FLAG_VALID } else { 0 } | if stamp.by_hand { FLAG_BY_HAND } else { 0 });
    out
}

/// None for anything else, or a time out of range.
pub fn decode(bytes: &[u8]) -> Option<Stamp> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (time, flags) = rest.split_first_chunk::<8>()?;
    let [flags] = flags else { return None };
    let now_ms = i64::from_be_bytes(*time);
    in_range(now_ms).then_some(Stamp { now_ms, valid: flags & FLAG_VALID != 0, by_hand: flags & FLAG_BY_HAND != 0 })
}

pub fn in_range(now_ms: i64) -> bool {
    (FLOOR_MS..CEILING_MS).contains(&now_ms)
}

/// What to do with a time a peer sent.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Ignore,
    /// Take it (step the clock if it is off by more than the margin) and mark the clock valid.
    Take,
}

/// `theirs` already counts the link's delay. `ours_valid`: set this boot. `ntp`: the kernel's
/// NTP keeps our clock.
fn decide(theirs: Stamp, ours_ms: i64, ours_valid: bool, ntp: bool) -> Decision {
    if !theirs.valid || ntp {
        return Decision::Ignore;
    }
    if theirs.by_hand || !ours_valid || theirs.now_ms - ours_ms > STEP_OVER_MS {
        Decision::Take
    } else {
        Decision::Ignore
    }
}

/// At start, before anything is stored with a time: moves the clock forward to the best time
/// known (the last saved, or [`FLOOR_MS`]) if it is behind it.
pub async fn restore(app: &App) {
    if app.config.dev {
        return;
    }
    // Set earlier this boot, before the hub restarted: still valid.
    if let Some(synced) = std::fs::read_to_string(app.config.run_dir.join(VALID_FILE)).ok().as_deref().and_then(read_valid) {
        log::info!("time: the clock was set this boot (from the {})", synced.source.name());
        *SYNCED.lock().expect("time lock") = Some(synced);
        return;
    }
    let saved = app
        .store
        .call(|c| kaonic_store::settings::get(c, LAST_KNOWN))
        .await
        .ok()
        .flatten()
        .and_then(|text| text.parse::<i64>().ok())
        .and_then(|secs| secs.checked_mul(1000))
        .filter(|&ms| in_range(ms));
    let best = saved.unwrap_or(FLOOR_MS).max(FLOOR_MS);
    let now = clock::now_ms();
    if now >= best || ntp_synced() {
        return;
    }
    match set_system_clock(best) {
        Ok(()) => log::info!("time: the clock was unset, moved to the last known time {} (not valid until synced)", best / 1000),
        Err(error) => log::warn!("time: cannot move the clock to the last known time: {error}"),
    }
}

/// Sets the clock to `now_ms` (UTC) and marks it valid, from `source`. Moves sessions by the
/// step, saves the time and tells the web UI. `Err` when the system refuses.
pub async fn set(app: &App, now_ms: i64, source: Source) -> Result<(), String> {
    if !in_range(now_ms) {
        return Err("time out of range".into());
    }
    let before = clock::now_ms();
    let step = now_ms - before;
    let was_valid = is_valid();
    let by_hand = matches!(source, Source::Browser | Source::ByHand(_));
    let from_browser = source == Source::Browser;
    let stepped = step.abs() > STEP_OVER_MS;
    if step.abs() > STEP_OVER_MS || !was_valid {
        if app.config.dev {
            return Err("the clock is not set in development mode".into());
        }
        set_system_clock(now_ms)?;
        let secs = step.div_euclid(1000);
        if secs != 0 {
            let _ = app.store.call(move |c| kaonic_store::sessions::shift(c, secs)).await;
        }
        log::info!("time: clock set from the {} ({:+} ms)", source.name(), step);
    }
    let changed_source = {
        let mut synced = SYNCED.lock().expect("time lock");
        let changed = synced.as_ref().map(|synced| &synced.source) != Some(&source);
        let now = Synced { source, at_ms: clock::now_ms() };
        note_valid(app, &now);
        *synced = Some(now);
        changed
    };
    if stepped || changed_source || from_browser {
        save(app).await;
        app.bus.publish("system", "time.changed", view());
    }
    if from_browser && crate::provision::is_admin_device(app).await {
        // The admin's clock is the network's: every node takes it now.
        let nodes = send_all(app, true).await;
        log::info!("time: the admin's new time went to {nodes} node(s)");
    } else if by_hand && !from_browser && stepped {
        // A time pushed by hand is passed on while it moves clocks.
        send_all(app, true).await;
    } else if !was_valid {
        // Others that came up while we had no date get it now.
        send_all(app, false).await;
    }
    Ok(())
}

async fn save(app: &App) {
    let secs = clock::now();
    if !in_range(secs.saturating_mul(1000)) {
        return;
    }
    let _ = app.store.call(move |c| kaonic_store::settings::set(c, LAST_KNOWN, &secs.to_string())).await;
}

fn message(by_hand: bool) -> Vec<u8> {
    let now = clock::now_ms();
    let valid = is_valid() && in_range(now);
    encode(Stamp { now_ms: now, valid, by_hand: by_hand && valid })
}

async fn send(app: &App, peer: &str, by_hand: bool) -> bool {
    let Some(links) = app.links.get() else { return false };
    let mut queue: VecDeque<Message> = [Message { kind: Kind::Control, stream: STREAM, payload: message(by_hand) }].into();
    let Some(packet) = kaonic_mux::pack(&mut queue, 799).0 else { return false };
    links.send(peer, &packet).await
}

/// Sends the time on every link; how many took it.
async fn send_all(app: &App, by_hand: bool) -> usize {
    let Some(links) = app.links.get().cloned() else { return 0 };
    let mut sent = 0;
    for peer in links.established() {
        if send(app, &peer, by_hand).await {
            sent += 1;
        }
    }
    sent
}

/// Pushes this device's time to every node as set by hand: they take it even when behind
/// theirs. None while this device's clock is not valid.
pub async fn push(app: &App) -> Option<usize> {
    if !is_valid() {
        return None;
    }
    Some(send_all(app, true).await)
}

/// Half the link's round trip, the best guess of how old a time from `peer` is.
async fn delay_ms(app: &App, peer: &str) -> i64 {
    let Some(links) = app.links.get() else { return 0 };
    links.view().await.into_iter().find(|view| view.peer == peer && view.state == "up").and_then(|view| view.rtt_ms).map_or(0, |rtt| (rtt / 2) as i64)
}

/// Saves the time now and then; on the links, sends it when a link comes up and each
/// [`SYNC_EVERY`], and takes it from peers. Call after `start_links`.
pub fn spawn(app: &App) {
    let save_app = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SAVE_EVERY);
        tick.tick().await;
        loop {
            tick.tick().await;
            if is_valid() {
                save(&save_app).await;
            }
        }
    });

    let Some(links) = app.links.get().cloned() else { return };

    let mut changes = links.changes();
    let up_app = app.clone();
    let up_links = links.clone();
    tokio::spawn(async move {
        loop {
            let peer = match changes.recv().await {
                Ok(peer) => peer,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            if up_links.established().contains(&peer) {
                send(&up_app, &peer, false).await;
            }
        }
    });

    let sync_app = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SYNC_EVERY);
        loop {
            tick.tick().await;
            if is_valid() {
                send_all(&sync_app, false).await;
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
                if frame.kind != Kind::Control || frame.stream != STREAM {
                    continue;
                }
                let Some(mut theirs) = decode(frame.payload) else { continue };
                theirs.now_ms = theirs.now_ms.saturating_add(delay_ms(&node_app, &message.peer).await);
                let ours_valid = SYNCED.lock().expect("time lock").is_some();
                if decide(theirs, clock::now_ms(), ours_valid, ntp_synced()) == Decision::Ignore {
                    continue;
                }
                let source = if theirs.by_hand { Source::ByHand(message.peer.clone()) } else { Source::Peer(message.peer.clone()) };
                if let Err(error) = set(&node_app, theirs.now_ms, source).await {
                    static NOTED: clock::Every = clock::Every::secs(clock::LOG_EVERY);
                    if NOTED.due() {
                        log::warn!("time: cannot take the time from {}: {error}", message.peer);
                    }
                }
            }
        }
    });
}

#[cfg(target_os = "linux")]
fn set_system_clock(now_ms: i64) -> Result<(), String> {
    let time = libc::timespec { tv_sec: now_ms.div_euclid(1000) as libc::time_t, tv_nsec: (now_ms.rem_euclid(1000) * 1_000_000) as libc::c_long };
    // SAFETY: a valid timespec, read only.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &time) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(not(target_os = "linux"))]
fn set_system_clock(_now_ms: i64) -> Result<(), String> {
    Err("setting the clock is only supported on Linux".into())
}

/// The kernel says NTP keeps the clock (`adjtimex` does not report `TIME_ERROR`).
#[cfg(target_os = "linux")]
fn ntp_synced() -> bool {
    // SAFETY: a zeroed timex with modes 0 only reads the kernel's state.
    let mut timex: libc::timex = unsafe { std::mem::zeroed() };
    let state = unsafe { libc::adjtimex(&mut timex) };
    state >= 0 && state != libc::TIME_ERROR
}

#[cfg(not(target_os = "linux"))]
fn ntp_synced() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(now_ms: i64, valid: bool, by_hand: bool) -> Stamp {
        Stamp { now_ms, valid, by_hand }
    }

    #[test]
    fn a_clock_set_this_boot_is_read_back() {
        let synced = read_valid("peer\tab12\t1795870777223\n").unwrap();
        assert_eq!(synced.source, Source::Peer("ab12".into()));
        assert_eq!(synced.at_ms, 1_795_870_777_223);
        assert_eq!(read_valid("browser\t\t5").unwrap().source, Source::Browser);
        assert!(read_valid("ntp\t\t5").is_none());
        assert!(read_valid("").is_none());
    }

    #[test]
    fn time_round_trips_on_the_wire() {
        let now = FLOOR_MS + 123_456;
        for (valid, by_hand) in [(true, false), (false, false), (true, true)] {
            assert_eq!(decode(&encode(stamp(now, valid, by_hand))), Some(stamp(now, valid, by_hand)));
        }
    }

    #[test]
    fn bad_or_out_of_range_times_are_refused() {
        assert_eq!(decode(&encode(stamp(0, true, false))), None, "before the floor");
        assert_eq!(decode(&encode(stamp(CEILING_MS, true, false))), None, "past the ceiling");
        let mut long = encode(stamp(FLOOR_MS, true, false));
        long.push(0);
        assert_eq!(decode(&long), None);
        assert_eq!(decode(&encode(stamp(FLOOR_MS, true, false))[..12]), None);
        assert_eq!(decode(b"KGK1\0\0\0\0\0\0\0\0\x01"), None, "another message");
    }

    #[test]
    fn the_newest_valid_time_wins() {
        let ours = FLOOR_MS + 1_000_000;
        // Without a valid clock, any valid time is taken.
        assert_eq!(decide(stamp(ours - 60_000, true, false), ours, false, false), Decision::Take);
        // Once valid, only a newer one, beyond the links' jitter.
        assert_eq!(decide(stamp(ours + 60_000, true, false), ours, true, false), Decision::Take);
        assert_eq!(decide(stamp(ours + STEP_OVER_MS, true, false), ours, true, false), Decision::Ignore);
        assert_eq!(decide(stamp(ours - 60_000, true, false), ours, true, false), Decision::Ignore, "never back");
        // A time set by hand is taken even when behind.
        assert_eq!(decide(stamp(ours - 60_000, true, true), ours, true, false), Decision::Take);
        // Never a time its sender does not trust, nor over NTP.
        assert_eq!(decide(stamp(ours + 60_000, false, false), ours, false, false), Decision::Ignore);
        assert_eq!(decide(stamp(ours + 60_000, true, true), ours, true, true), Decision::Ignore);
    }
}
