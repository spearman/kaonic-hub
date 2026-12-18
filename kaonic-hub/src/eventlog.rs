//! The device's own record of what matters when the mesh misbehaves: group key sync and
//! rotations, provisioning outcomes, secure links coming and going. One line per event in
//! `events.log` (default `/var/log/kaonic-hub`), kept across restarts; at `MAX_BYTES` it moves
//! to `events.log.1` and a new one starts, so it never takes more than twice that.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

const FILE: &str = "events.log";
const OLD: &str = "events.log.1";
const MAX_BYTES: u64 = 512 * 1024;

static LOG: OnceLock<Mutex<PathBuf>> = OnceLock::new();

/// Keeps the log in `dir` (created if missing). Until called, events only go to the journal.
pub fn init(dir: PathBuf) {
    if let Err(error) = std::fs::create_dir_all(&dir) {
        log::warn!("events: cannot use {}: {error}", dir.display());
        return;
    }
    let _ = LOG.set(Mutex::new(dir));
}

/// One event: `kind` is a short topic (`ptt-key`, `provision`, `link`). Also logged.
pub fn record(kind: &str, text: impl std::fmt::Display) {
    // One line per event: text from other nodes (a refusal's reason) cannot start new lines.
    let text: String = text.to_string().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let line = format!("{} {kind:<10} {text}", crate::clock::utc(crate::clock::now()));
    log::info!("event: {kind} {text}");
    crate::telemetry::event(|| serde_json::json!({ "kind": "log", "topic": kind, "text": text }));
    let Some(dir) = LOG.get() else { return };
    let dir = dir.lock().expect("event log lock");
    if let Err(error) = append(&dir, &line, MAX_BYTES) {
        static NOTED: crate::clock::Every = crate::clock::Every::secs(crate::clock::LOG_EVERY);
        if NOTED.due() {
            log::warn!("events: cannot write {}: {error}", dir.join(FILE).display());
        }
    }
}

/// Appends `line` to `dir/events.log`, first moving a file of `max` bytes or more to
/// `events.log.1` (replacing the one there).
fn append(dir: &std::path::Path, line: &str, max: u64) -> std::io::Result<()> {
    let path = dir.join(FILE);
    if std::fs::metadata(&path).is_ok_and(|meta| meta.len() >= max) {
        std::fs::rename(&path, dir.join(OLD))?;
    }
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{line}")
}

/// The last `count` events, oldest first.
pub fn tail(count: usize) -> Vec<String> {
    let mut lines: std::collections::VecDeque<String> = std::collections::VecDeque::with_capacity(count);
    for line in all_lines() {
        if lines.len() == count {
            lines.pop_front();
        }
        lines.push_back(line);
    }
    lines.into()
}

/// Every event kept, oldest first.
pub fn all() -> String {
    let mut out = String::new();
    for line in all_lines() {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn all_lines() -> impl Iterator<Item = String> {
    let files: Vec<PathBuf> = match LOG.get() {
        Some(dir) => {
            let dir = dir.lock().expect("event log lock");
            vec![dir.join(OLD), dir.join(FILE)]
        }
        None => Vec::new(),
    };
    files.into_iter().filter_map(|path| std::fs::File::open(path).ok()).flat_map(|file| std::io::BufReader::new(file).lines().map_while(Result::ok))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_rotates_and_never_takes_more_than_two_files() {
        let dir = std::env::temp_dir().join(format!("kaonic-eventlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let max = 1000;
        for n in 0..500 {
            append(&dir, &format!("event {n:04} {}", "x".repeat(40)), max).unwrap();
        }
        let size = |name: &str| std::fs::metadata(dir.join(name)).map_or(0, |meta| meta.len());
        assert!(size(FILE) > 0 && size(FILE) < max + 60, "current {}", size(FILE));
        assert!(size(OLD) >= max && size(OLD) < max + 60, "previous {}", size(OLD));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "only the current and the previous file");
        // The newest event is last in the current file; the previous file holds the ones before.
        let current = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(current.lines().last().unwrap().starts_with("event 0499"));
        let previous = std::fs::read_to_string(dir.join(OLD)).unwrap();
        let first_current: u32 = current.lines().next().unwrap()[6..10].parse().unwrap();
        let last_previous: u32 = previous.lines().last().unwrap()[6..10].parse().unwrap();
        assert_eq!(last_previous + 1, first_current, "no event lost at the rotation");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
