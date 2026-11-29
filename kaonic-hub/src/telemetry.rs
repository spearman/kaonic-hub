//! Local telemetry: while the admin has it on, every radio frame and Reticulum packet, what the
//! hub knows about them and snapshots of the system go into one file in the run directory
//! (memory), so nothing of it survives a reboot.
//!
//! The file: `"KTL1" | version u8 | 3 zero bytes`, then records
//! `type u8 | length u32 | time u64 | body`, little endian, the time in Unix microseconds.
//!
//! ```text
//! 1 frame     direction u8 (0 received, 1 sent) | flags u8 (1: not decoded) | rssi i8 (127: none)
//!             | airtime u32 (microseconds) | the frame as it was on the air
//! 2 packet    direction u8 | the Reticulum packet, serialized
//! 3 event     JSON, with a `kind`
//! 4 snapshot  JSON: the device, its peers, the radio and push-to-talk
//! ```

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kaonic_mesh::traffic::{Direction, LinkPurpose, Tapped};
use serde::Serialize;
use serde_json::json;

const MAGIC: &[u8; 4] = b"KTL1";
const VERSION: u8 = 1;
const FILE: &str = "telemetry.ktl";
/// A recording stops by itself after this long, or at this size (it is held in memory).
pub const MAX_TIME: Duration = Duration::from_secs(30 * 60);
pub const MAX_BYTES: u64 = 48 * 1024 * 1024;

pub const FRAME: u8 = 1;
pub const PACKET: u8 = 2;
pub const EVENT: u8 = 3;
pub const SNAPSHOT: u8 = 4;

/// Set while recording: all a reporter checks when there is none.
static ON: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<State> = Mutex::new(State { dir: None, recording: None, last: None, run: 0 });

struct State {
    dir: Option<PathBuf>,
    recording: Option<Recording>,
    /// How the last recording ended; its file stays until the next one or a reboot.
    last: Option<Finished>,
    /// Counts recordings, so a snapshot task knows its own is over.
    run: u64,
}

struct Recording {
    file: BufWriter<File>,
    started: Instant,
    started_ts_ms: i64,
    bytes: u64,
    records: u64,
}

#[derive(Clone)]
struct Finished {
    started_ts_ms: i64,
    stopped_ts_ms: i64,
    bytes: u64,
    records: u64,
    reason: String,
}

#[derive(Debug, Serialize)]
pub struct Status {
    /// `idle` (nothing recorded), `recording`, or `stopped` (a file to download).
    pub state: &'static str,
    pub started_ts_ms: Option<i64>,
    pub stopped_ts_ms: Option<i64>,
    /// How long it has recorded, or did.
    pub elapsed_secs: u64,
    pub bytes: u64,
    pub records: u64,
    /// Why it stopped: `stopped`, `time limit`, `size limit`, or a write error.
    pub reason: Option<String>,
    pub max_secs: u64,
    pub max_bytes: u64,
}

/// Where recordings go. A file left by an earlier run of the hub is removed.
pub fn init(run_dir: &Path) {
    let _ = std::fs::remove_file(run_dir.join(FILE));
    STATE.lock().expect("telemetry lock").dir = Some(run_dir.to_owned());
}

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Starts a recording, replacing the last one. Returns its number, or why not.
pub fn start() -> std::io::Result<u64> {
    let mut state = STATE.lock().expect("telemetry lock");
    if state.recording.is_some() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "already recording"));
    }
    let dir = state.dir.clone().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no run directory"))?;
    std::fs::create_dir_all(&dir)?;
    let mut file = BufWriter::new(File::create(dir.join(FILE))?);
    file.write_all(MAGIC)?;
    file.write_all(&[VERSION, 0, 0, 0])?;
    state.recording = Some(Recording { file, started: Instant::now(), started_ts_ms: crate::clock::now_ms(), bytes: 8, records: 0 });
    state.last = None;
    state.run += 1;
    ON.store(true, Ordering::Relaxed);
    Ok(state.run)
}

/// Stops the recording, if one runs; its file stays for the download.
pub fn stop() {
    finish(&mut STATE.lock().expect("telemetry lock"), "stopped");
}

fn finish(state: &mut State, reason: &str) {
    ON.store(false, Ordering::Relaxed);
    let Some(mut recording) = state.recording.take() else { return };
    let end = json!({ "kind": "telemetry.stop", "reason": reason }).to_string();
    let _ = write_record(&mut recording, EVENT, None, &[end.as_bytes()]);
    let flushed = recording.file.flush();
    let reason = match flushed {
        Ok(()) => reason.to_owned(),
        Err(error) => format!("{reason}; not all of it was written: {error}"),
    };
    log::info!("telemetry: stopped ({reason}), {} records, {} bytes", recording.records, recording.bytes);
    state.last = Some(Finished { started_ts_ms: recording.started_ts_ms, stopped_ts_ms: crate::clock::now_ms(), bytes: recording.bytes, records: recording.records, reason });
}

pub fn status() -> Status {
    let state = STATE.lock().expect("telemetry lock");
    let limits = (MAX_TIME.as_secs(), MAX_BYTES);
    match (&state.recording, &state.last) {
        (Some(recording), _) => Status { state: "recording", started_ts_ms: Some(recording.started_ts_ms), stopped_ts_ms: None, elapsed_secs: recording.started.elapsed().as_secs(), bytes: recording.bytes, records: recording.records, reason: None, max_secs: limits.0, max_bytes: limits.1 },
        (None, Some(last)) => Status { state: "stopped", started_ts_ms: Some(last.started_ts_ms), stopped_ts_ms: Some(last.stopped_ts_ms), elapsed_secs: u64::try_from((last.stopped_ts_ms - last.started_ts_ms) / 1000).unwrap_or(0), bytes: last.bytes, records: last.records, reason: Some(last.reason.clone()), max_secs: limits.0, max_bytes: limits.1 },
        (None, None) => Status { state: "idle", started_ts_ms: None, stopped_ts_ms: None, elapsed_secs: 0, bytes: 0, records: 0, reason: None, max_secs: limits.0, max_bytes: limits.1 },
    }
}

/// The recording's file, written out as far as it has got; None when there is none.
pub fn file() -> Option<PathBuf> {
    let mut state = STATE.lock().expect("telemetry lock");
    if let Some(recording) = &mut state.recording {
        let _ = recording.file.flush();
    } else if state.last.is_none() {
        return None;
    }
    state.dir.as_ref().map(|dir| dir.join(FILE))
}

/// Whether the recording numbered `run` is still the one running.
pub fn running(run: u64) -> bool {
    let state = STATE.lock().expect("telemetry lock");
    state.recording.is_some() && state.run == run
}

/// One record, timed now unless `at_ms` (Unix milliseconds) says when it happened. The
/// recording stops at its limits and on a write error.
fn record(kind: u8, at_ms: Option<i64>, parts: &[&[u8]]) {
    if !on() {
        return;
    }
    let mut state = STATE.lock().expect("telemetry lock");
    let Some(recording) = &mut state.recording else { return };
    let over = if recording.started.elapsed() >= MAX_TIME {
        Some("time limit".to_owned())
    } else if recording.bytes >= MAX_BYTES {
        Some("size limit".to_owned())
    } else {
        write_record(recording, kind, at_ms, parts).err().map(|error| error.to_string())
    };
    if let Some(reason) = over {
        finish(&mut state, &reason);
    }
}

fn write_record(recording: &mut Recording, kind: u8, at_ms: Option<i64>, parts: &[&[u8]]) -> std::io::Result<()> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let time = match at_ms {
        Some(at_ms) => u64::try_from(at_ms).unwrap_or(0) * 1000,
        None => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_micros() as u64),
    };
    recording.file.write_all(&[kind])?;
    recording.file.write_all(&(length as u32).to_le_bytes())?;
    recording.file.write_all(&time.to_le_bytes())?;
    for part in parts {
        recording.file.write_all(part)?;
    }
    recording.bytes += 13 + length as u64;
    recording.records += 1;
    Ok(())
}

/// An event, built only while recording.
pub fn event(build: impl FnOnce() -> serde_json::Value) {
    if on() {
        record(EVENT, None, &[build().to_string().as_bytes()]);
    }
}

pub fn snapshot(value: &serde_json::Value) {
    record(SNAPSHOT, None, &[value.to_string().as_bytes()]);
}

/// Writes what the mesh taps.
pub fn tapped(tapped: Tapped<'_>) {
    let way = |direction: Direction| match direction {
        Direction::Rx => 0u8,
        Direction::Tx => 1u8,
    };
    match tapped {
        Tapped::Frame { direction, ts_ms, rssi, airtime_us, corrupt, bytes } => {
            let mut head = [way(direction), u8::from(corrupt), rssi.unwrap_or(127) as u8, 0, 0, 0, 0];
            head[3..].copy_from_slice(&(u32::try_from(airtime_us).unwrap_or(u32::MAX)).to_le_bytes());
            record(FRAME, Some(ts_ms), &[&head, bytes]);
        }
        Tapped::Packet { direction, ts_ms, bytes } => record(PACKET, Some(ts_ms), &[&[way(direction)], bytes]),
        Tapped::Link { link, purpose, peer } => event(|| {
            let purpose = match purpose {
                LinkPurpose::Provisioning => "provisioning",
                LinkPurpose::Handshake => "handshake",
                LinkPurpose::Secure => "secure",
            };
            json!({ "kind": "link", "link": kaonic_mesh::node::hex(link), "purpose": purpose, "peer": peer })
        }),
        Tapped::Step { link, direction, plain, step } => event(|| {
            json!({ "kind": "step", "link": kaonic_mesh::node::hex(link), "direction": if way(direction) == 0 { "rx" } else { "tx" }, "plain_len": plain, "step": step })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The records of a file: (type, time, body).
    fn parse(bytes: &[u8]) -> Vec<(u8, u64, Vec<u8>)> {
        assert_eq!(&bytes[..5], b"KTL1\x01");
        let mut records = Vec::new();
        let mut at = 8;
        while at < bytes.len() {
            let length = u32::from_le_bytes(bytes[at + 1..at + 5].try_into().unwrap()) as usize;
            let time = u64::from_le_bytes(bytes[at + 5..at + 13].try_into().unwrap());
            records.push((bytes[at], time, bytes[at + 13..at + 13 + length].to_vec()));
            at += 13 + length;
        }
        records
    }

    #[test]
    fn a_recording_holds_frames_packets_events_and_ends_with_why_it_stopped() {
        let dir = std::env::temp_dir().join(format!("kaonic-telemetry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        init(&dir);
        assert_eq!(status().state, "idle");
        assert!(file().is_none());
        // Nothing is written while off.
        tapped(Tapped::Packet { direction: Direction::Rx, ts_ms: 0, bytes: &[1, 2, 3] });

        let run = start().unwrap();
        assert!(start().is_err(), "one recording at a time");
        assert!(running(run) && on());
        tapped(Tapped::Frame { direction: Direction::Rx, ts_ms: 1_700_000_000_123, rssi: Some(-40), airtime_us: 2500, corrupt: true, bytes: &[9; 36] });
        tapped(Tapped::Packet { direction: Direction::Tx, ts_ms: 0, bytes: &[1, 2, 3] });
        event(|| json!({ "kind": "test" }));
        snapshot(&json!({ "device": "x" }));
        assert_eq!(status().records, 4);
        stop();
        assert!(!on() && !running(run));

        let status = status();
        assert_eq!((status.state, status.reason.as_deref(), status.records), ("stopped", Some("stopped"), 5));
        let bytes = std::fs::read(file().unwrap()).unwrap();
        assert_eq!(bytes.len() as u64, status.bytes);
        let records = parse(&bytes);
        assert_eq!(records.iter().map(|record| record.0).collect::<Vec<_>>(), [FRAME, PACKET, EVENT, SNAPSHOT, EVENT]);
        let frame = &records[0].2;
        assert_eq!((frame[0], frame[1], frame[2] as i8, u32::from_le_bytes(frame[3..7].try_into().unwrap()), &frame[7..]), (0, 1, -40, 2500, &[9u8; 36][..]));
        assert_eq!(records[1].2, [1, 1, 2, 3]);
        assert_eq!(records[0].1, 1_700_000_000_123_000, "when the frame was heard, in microseconds");
        let last: serde_json::Value = serde_json::from_slice(&records[4].2).unwrap();
        assert_eq!((last["kind"].as_str(), last["reason"].as_str()), (Some("telemetry.stop"), Some("stopped")));

        // The next recording replaces the file.
        start().unwrap();
        stop();
        assert_eq!(std::fs::read(file().unwrap()).unwrap().len() as u64, super::status().bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
