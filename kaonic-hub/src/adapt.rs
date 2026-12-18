//! Adaptive radio at run time: one [`kaonic_adapt::Band`] per band the hub configured, fed a
//! sample of the mesh band every couple of seconds. What it changes goes to the driver only,
//! never into the saved settings, and nothing of it survives a restart. Every decision is kept
//! (the last [`KEPT`]), published live, recorded in telemetry and, when it changes something,
//! in the event log.
//!
//! For TX power, linked peers tell each other how they hear one another on [`REPORT_STREAM`]:
//! `"KAR1" | flags u8 | TX power u8 | noise floor i8 | RSSI i8 | ms since heard u32 BE`, where
//! flag 1 asks for reports back, 127 means unknown and `u32::MAX` never heard. A node only
//! sends them while it adapts its power, or while a peer that does asks.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

use std::collections::HashMap;
use std::time::Duration;

use kaonic_adapt::{Band, Configured, Decision, Neighbour, Outcome, Part, Reason, Report, Sample, Targets};
use kaonic_mux::{Kind, Message};
use kaonic_mesh::radio_config::BandConfig;
use serde::Serialize;
use serde_json::json;

use crate::app::App;

/// Decisions kept for the Traffic page.
pub const KEPT: usize = 100;
/// The mux stream of the reports between peers.
pub const REPORT_STREAM: u8 = 9;
const REPORT_MAGIC: &[u8; 4] = b"KAR1";
const REPORT_EVERY: Duration = Duration::from_secs(15);
/// A peer that asked for reports gets them this long after its last request.
const ASKED_FOR: Duration = Duration::from_secs(60);
/// Voice ended this recently still counts as on the air.
const VOICE_GRACE: Duration = Duration::from_secs(2);
const UNKNOWN: i8 = 127;

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub seq: u64,
    pub ts_ms: i64,
    pub band: &'static str,
    pub interface: &'static str,
    #[serde(flatten)]
    pub decision: Decision,
    pub text: String,
}

struct Running {
    band: &'static str,
    interface: &'static str,
    /// No driver behind it (the emulator): decisions are made and recorded, nothing written.
    emulated: bool,
    adapt: Band,
    history: VecDeque<Point>,
}

/// Samples kept for the chart: 15 minutes at one every 2 s.
const HISTORY: usize = 450;

/// What adaptation ran at one sample, for the chart.
#[derive(Clone, Copy)]
struct Point {
    ts_ms: i64,
    cca_threshold: i8,
    noise_floor: Option<i32>,
    tx_power: u8,
    margin: Option<i32>,
}

#[derive(Default)]
struct State {
    bands: Vec<Running>,
    log: VecDeque<Entry>,
    seq: u64,
}

static STATE: Mutex<State> = Mutex::new(State { bands: Vec::new(), log: VecDeque::new(), seq: 0 });

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().expect("adaptation lock")
}

fn attr(interface: &str, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/sys/class/net/{interface}/rf215/{name}"))
}

/// What the driver runs now, for the values adaptation sets.
fn driver_values(interface: &str) -> Option<Targets> {
    let read = |name: &str| std::fs::read_to_string(attr(interface, name)).ok()?.trim().parse::<i32>().ok();
    Some(Targets {
        tx_power: u8::try_from(read("frontend/tx_power")?).ok()?,
        cca_threshold: i8::try_from(read("cca/threshold")?).ok()?,
        lna_bypass: read("frontend/lna_bypass")? != 0,
    })
}

/// Tells the mesh the TX power adaptation runs on its band, so the mesh does not put the
/// configured one back.
fn tell_mesh(app: &App, band: &str, targets: Targets, configured: u8) {
    if crate::api::radio_bands::mesh_band_id(app) == Some(band)
        && let Some(mesh) = app.mesh.as_ref()
    {
        mesh.set_adapted_tx_power((targets.tx_power != configured).then_some(targets.tx_power));
    }
}

/// Writes the targets that differ from what the driver runs. The threshold is a plain setting;
/// the front-end values reconfigure the transceiver, so they are written only when they change.
fn write_targets(interface: &str, targets: Targets) {
    let found = driver_values(interface);
    let write = |name: &str, value: String| {
        if let Err(error) = std::fs::write(attr(interface, name), &value) {
            log::warn!("adaptation {interface}: {name} = {value}: {error}");
        }
    };
    if found.is_none_or(|found| found.cca_threshold != targets.cca_threshold) {
        write("cca/threshold", targets.cca_threshold.to_string());
    }
    if found.is_none_or(|found| found.lna_bypass != targets.lna_bypass) {
        write("frontend/lna_bypass", u8::from(targets.lna_bypass).to_string());
    }
    if found.is_none_or(|found| found.tx_power != targets.tx_power) {
        write("frontend/tx_power", targets.tx_power.to_string());
    }
}

fn configured_of(config: &BandConfig, can_bypass: bool) -> Configured {
    let mcs = match config.modulation {
        kaonic_mesh::radio_config::Modulation::Ofdm { mcs, .. } => Some(mcs),
        _ => None,
    };
    Configured {
        required_snr_db: kaonic_adapt::settings::required_snr_db(mcs),
        tx_power: config.tx_power,
        cca_threshold: config.cca.threshold_dbm,
        lna_bypass: config.frontend.lna_bypass,
        can_bypass: can_bypass && config.frontend.agc_map > 0,
        legal_cca_max: kaonic_adapt::settings::legal_cca_max(config.centre_hz()),
    }
}

/// The band was just configured (at start or by the admin) and runs `config`: adaptation starts
/// again from it. `can_bypass`: the board's front end can bypass its external LNA on its own.
pub fn configure(app: &App, band: &'static str, interface: &'static str, config: &BandConfig, can_bypass: bool, emulated: bool) {
    let now = Instant::now();
    let configured = configured_of(config, can_bypass);
    let (adapt, mut decisions) = Band::new(config.adapt, configured, now);
    let previous = {
        let mut state = state();
        let previous = state.bands.iter().position(|running| running.band == band).map(|index| state.bands.remove(index));
        // The chart goes on across a change of settings; it is run-time only like the rest.
        let previous_history = previous.as_ref().map(|running| running.history.clone());
        let history = previous_history.unwrap_or_default();
        state.bands.push(Running { band, interface, emulated, adapt, history });
        previous.map(|running| *running.adapt.settings())
    };
    let note = |reason: Reason| Decision { part: Part::Adaptation, outcome: Outcome::Changed, from: None, to: None, reason, peer: None, inputs: Default::default() };
    match (previous.is_some_and(|settings| settings.enabled), config.adapt.enabled) {
        (false, true) => decisions.insert(0, note(Reason::Enabled)),
        (true, false) => decisions.insert(0, note(Reason::Disabled)),
        (true, true) if previous != Some(config.adapt) => decisions.insert(0, note(Reason::Settings)),
        _ => {}
    }
    let targets = state().bands.iter().find(|running| running.band == band).map(|running| running.adapt.targets());
    if let Some(targets) = targets {
        tell_mesh(app, band, targets, config.tx_power);
        if config.adapt.enabled && !emulated {
            write_targets(interface, targets);
        }
    }
    record(app, band, interface, decisions);
}

/// A band switched off or not run by the hub any more.
pub fn forget(band: &str) {
    state().bands.retain(|running| running.band != band);
}

/// The configured values in place of what adaptation runs, and the adaptation settings, so the
/// Radio page, saved records and network-wide changes always see what the admin set.
/// None while the band has not been configured since start.
pub fn configured_view(band: &str, mut config: BandConfig) -> Option<BandConfig> {
    let state = state();
    let running = state.bands.iter().find(|running| running.band == band)?;
    let configured = running.adapt.configured();
    config.tx_power = configured.tx_power;
    config.cca.threshold_dbm = configured.cca_threshold;
    config.frontend.lna_bypass = configured.lna_bypass;
    config.adapt = *running.adapt.settings();
    Some(config)
}

/// One sample of the mesh band: an energy reading taken at `ed_at_ms` and the counters after it.
pub struct Observed {
    pub band: &'static str,
    pub ed_dbm: Option<i32>,
    pub ed_at_ms: i64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub last_tx_ms: i64,
    pub last_rx_ms: i64,
    pub tx_dropped: u64,
}

pub fn observe(app: &App, observed: &Observed) {
    let idle_ms = kaonic_adapt::IDLE_AFTER.as_millis() as i64;
    // A frame after the reading may hide one just before it: only a reading with no frame
    // anywhere near it counts.
    let quiet = |last: i64| last == 0 || last < observed.ed_at_ms - idle_ms;
    let sample = Sample {
        at: Instant::now(),
        ed_dbm: observed.ed_dbm,
        idle: quiet(observed.last_tx_ms) && quiet(observed.last_rx_ms),
        tx_frames: observed.tx_frames,
        tx_dropped: observed.tx_dropped,
        rx_frames: observed.rx_frames,
        neighbours: neighbours(app),
        talking: voice_on_air(app),
    };
    let (band, interface, emulated, decisions, targets, configured_power) = {
        let mut state = state();
        let Some(running) = state.bands.iter_mut().find(|running| running.band == observed.band) else { return };
        // Observed even while off, so the noise floor is known for the reports a peer asks for.
        let mut decisions = running.adapt.observe(&sample);
        if !running.adapt.active() {
            return;
        }
        if running.history.len() == HISTORY {
            running.history.pop_front();
        }
        let targets = running.adapt.targets();
        running.history.push_back(Point {
            ts_ms: crate::clock::now_ms(),
            cca_threshold: targets.cca_threshold,
            noise_floor: running.adapt.noise_floor(),
            tx_power: targets.tx_power,
            margin: running.adapt.weakest_margin(),
        });
        if !running.emulated
            && let Some(found) = driver_values(running.interface)
            && found != running.adapt.targets()
            && decisions.iter().all(|decision| decision.outcome != Outcome::Changed)
        {
            decisions.extend(running.adapt.restored(found));
        }
        (running.band, running.interface, running.emulated, decisions, running.adapt.targets(), running.adapt.configured().tx_power)
    };
    if decisions.iter().any(|decision| decision.outcome == Outcome::Changed) {
        tell_mesh(app, band, targets, configured_power);
        if !emulated {
            write_targets(interface, targets);
        }
    }
    record(app, band, interface, decisions);
}

/* ── reports between peers ── */

/// One peer's report: how it hears this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wire {
    /// The sender adapts its power and wants reports back.
    asks: bool,
    tx_power: u8,
    noise_dbm: Option<i8>,
    rssi_dbm: Option<i8>,
    heard_ago_ms: Option<u32>,
}

fn encode(wire: &Wire) -> Vec<u8> {
    let mut out = REPORT_MAGIC.to_vec();
    out.push(u8::from(wire.asks));
    out.push(wire.tx_power);
    out.push(wire.noise_dbm.unwrap_or(UNKNOWN) as u8);
    out.push(wire.rssi_dbm.unwrap_or(UNKNOWN) as u8);
    out.extend_from_slice(&wire.heard_ago_ms.unwrap_or(u32::MAX).to_be_bytes());
    out
}

fn decode(data: &[u8]) -> Option<Wire> {
    let rest = data.strip_prefix(REPORT_MAGIC)?;
    let (head, ago) = rest.split_first_chunk::<4>()?;
    let ago = u32::from_be_bytes(*ago.first_chunk::<4>()?);
    let known = |value: u8| Some(value as i8).filter(|value| *value != UNKNOWN);
    Some(Wire { asks: head[0] & 1 != 0, tx_power: head[1], noise_dbm: known(head[2]), rssi_dbm: known(head[3]), heard_ago_ms: (ago != u32::MAX).then_some(ago) })
}

#[derive(Default)]
struct Reports {
    /// The last report from each peer, and when it came.
    from: HashMap<String, (Instant, Wire)>,
    /// Peers that asked for reports, and when last.
    asked: HashMap<String, Instant>,
    last_voice: Option<Instant>,
}

static REPORTS: std::sync::LazyLock<Mutex<Reports>> = std::sync::LazyLock::new(Mutex::default);

fn reports() -> std::sync::MutexGuard<'static, Reports> {
    REPORTS.lock().expect("adaptation reports lock")
}

fn ms(value: i64) -> Duration {
    Duration::from_millis(u64::try_from(value).unwrap_or(0))
}

/// Peers heard directly, with their last reports.
fn neighbours(app: &App) -> Vec<Neighbour> {
    let Some(mesh) = app.mesh.as_ref() else { return Vec::new() };
    let now_ms = crate::clock::now_ms();
    let reports = reports();
    mesh.traffic()
        .heard()
        .into_iter()
        .map(|(peer, heard)| {
            let report = reports.from.get(&peer).map(|(at, wire)| Report {
                age: at.elapsed(),
                rssi_dbm: wire.rssi_dbm.map(i32::from),
                noise_dbm: wire.noise_dbm.map(i32::from),
                heard_us_ago: wire.heard_ago_ms.map(|ago| Duration::from_millis(u64::from(ago))),
            });
            Neighbour { id: peer, heard_ago: ms(now_ms - heard.last_ms), report }
        })
        .collect()
}

fn voice_on_air(app: &App) -> bool {
    let on_air = app.ptt.get().is_some_and(|ptt| ptt.on_air());
    let mut reports = reports();
    if on_air {
        reports.last_voice = Some(Instant::now());
    }
    on_air || reports.last_voice.is_some_and(|at| at.elapsed() < VOICE_GRACE)
}

/// What this node tells `peer`: its power and noise, and how it hears the peer.
fn report_for(app: &App, peer: &str, asks: bool, tx_power: u8, noise: Option<i32>) -> Wire {
    let heard = app.mesh.as_ref().and_then(|mesh| mesh.traffic().heard().into_iter().find(|(id, _)| id == peer).map(|(_, heard)| heard));
    let clamp = |dbm: i32| dbm.clamp(-126, 126) as i8;
    Wire {
        asks,
        tx_power,
        noise_dbm: noise.map(clamp),
        rssi_dbm: heard.map(|heard| clamp(heard.rssi_dbm.round() as i32)),
        heard_ago_ms: heard.map(|heard| u32::try_from(crate::clock::now_ms() - heard.last_ms).unwrap_or(u32::MAX)),
    }
}

async fn send_report(app: &App, peer: &str, wire: &Wire) {
    let Some(links) = app.links.get() else { return };
    let mut queue: std::collections::VecDeque<Message> = [Message { kind: Kind::Control, stream: REPORT_STREAM, payload: encode(wire) }].into();
    let Some(packet) = kaonic_mux::pack(&mut queue, 799).0 else { return };
    if let (Some(mesh), Some(link)) = (app.mesh.as_ref(), links.link_of(peer)) {
        mesh.traffic().note_sent(&link, packet.len(), "Radio report");
    }
    links.send(peer, &packet).await;
}

/// Sends reports while this node adapts its power or a peer asks, and keeps the ones received.
pub fn spawn_reports(app: &App) {
    let Some(links) = app.links.get().cloned() else { return };
    let send_app = app.clone();
    let send_links = links.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(REPORT_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Some(band) = crate::api::radio_bands::mesh_band_id(&send_app) else { continue };
            let (adapting, tx_power, noise) = {
                let state = state();
                let Some(running) = state.bands.iter().find(|running| running.band == band) else { continue };
                let adapt = &running.adapt;
                (adapt.active() && adapt.settings().power.enabled, adapt.targets().tx_power, adapt.noise_floor())
            };
            let asked: Vec<String> = {
                let mut reports = reports();
                reports.asked.retain(|_, at| at.elapsed() < ASKED_FOR);
                reports.from.retain(|_, (at, _)| at.elapsed() < ASKED_FOR * 10);
                reports.asked.keys().cloned().collect()
            };
            for peer in send_links.established() {
                if adapting || asked.contains(&peer) {
                    let wire = report_for(&send_app, &peer, adapting, tx_power, noise);
                    send_report(&send_app, &peer, &wire).await;
                }
            }
        }
    });

    let mut received = links.subscribe();
    let note_app = app.clone();
    tokio::spawn(async move {
        loop {
            let message = match received.recv().await {
                Ok(message) => message,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            };
            let Ok(frames) = kaonic_mux::parse(&message.packet) else { continue };
            for frame in frames {
                if frame.kind != Kind::Control || frame.stream != REPORT_STREAM {
                    continue;
                }
                if let (Some(mesh), Some(link)) = (note_app.mesh.as_ref(), links.link_of(&message.peer)) {
                    mesh.traffic().note_received(&link, message.packet.len(), "Radio report");
                }
                let Some(wire) = decode(frame.payload) else { continue };
                let mut reports = reports();
                let now = Instant::now();
                if wire.asks {
                    reports.asked.insert(message.peer.clone(), now);
                }
                reports.from.insert(message.peer.clone(), (now, wire));
            }
        }
    });
}

/// The last reports, for the API and telemetry.
fn reports_view() -> serde_json::Value {
    let reports = reports();
    let from: serde_json::Map<String, serde_json::Value> = reports
        .from
        .iter()
        .map(|(peer, (at, wire))| {
            (peer.clone(), json!({ "age_secs": at.elapsed().as_secs(), "tx_power": wire.tx_power, "noise_dbm": wire.noise_dbm, "rssi_dbm": wire.rssi_dbm, "heard_ago_ms": wire.heard_ago_ms, "asks": wire.asks }))
        })
        .collect();
    serde_json::Value::Object(from)
}

fn dbm(value: Option<i32>) -> String {
    value.map_or_else(|| "–".to_owned(), |value| format!("{value} dBm"))
}

/// The decision in words, for the event log and the Traffic page.
fn describe(decision: &Decision) -> String {
    let inputs = &decision.inputs;
    let (from, to) = (decision.from, decision.to);
    match (decision.part, decision.reason) {
        (Part::Adaptation, Reason::Enabled) => "Adaptation on: starting from the configured values".to_owned(),
        (Part::Adaptation, Reason::Disabled) => "Adaptation off: the configured values are back".to_owned(),
        (Part::Adaptation, Reason::Settings) => "Adaptation settings changed: starting again from the configured values".to_owned(),
        (Part::Cca, Reason::Measuring) => format!("Busy threshold held at {}: measuring the noise floor", dbm(from)),
        (Part::Cca, Reason::NoiseFloor) => format!("Busy threshold {} → {}: noise floor {}", dbm(from), dbm(to), dbm(inputs.noise_floor_dbm)),
        (Part::Cca, Reason::Starved) => format!(
            "Busy threshold {} → {}: {}% of frames dropped and nothing heard",
            dbm(from),
            dbm(to),
            inputs.dropped_pct.map_or_else(|| "most".to_owned(), |pct| pct.to_string())
        ),
        (Part::Cca, Reason::Recovered) => format!("Busy threshold {} → {}: frames go out again", dbm(from), dbm(to)),
        (Part::Cca, Reason::NoReadings) => format!("Busy threshold back to {}: no noise readings for a minute", dbm(to)),
        (Part::Cca, Reason::Restored) => format!("Busy threshold put back to {}: the driver ran {}", dbm(to), dbm(from)),
        (Part::Bypass, Reason::StrongSignals) => "LNA bypass on: the transceiver bypasses the external LNA on strong signals".to_owned(),
        (Part::Bypass, Reason::Restored) => "LNA bypass put back: the driver ran without it".to_owned(),
        (Part::Power, Reason::Restored) => format!("TX power put back to {}: the driver ran {}", to.unwrap_or_default(), from.unwrap_or_default()),
        (Part::Power, reason) => {
            let peer = decision.peer.as_deref().map_or_else(String::new, |peer| peer.chars().take(8).collect());
            let margin = inputs.margin_db.map_or_else(String::new, |margin| format!(", {margin} dB margin"));
            let change = match (from, to) {
                (Some(from), Some(to)) => format!("TX power {from} → {to}"),
                (Some(from), None) => format!("TX power held at {from}"),
                _ => "TX power".to_owned(),
            };
            let why = match reason {
                Reason::MarginHigh => format!("every neighbour has room; weakest {peer}{margin}"),
                Reason::MarginLow => format!("{peer} hears this node with too little room{margin}"),
                Reason::ReportMissing => format!("no recent report from {peer}, or it no longer hears this node"),
                Reason::NewNeighbour => format!("new neighbour {peer}"),
                Reason::NoNeighbours => "no neighbour heard".to_owned(),
                Reason::Rollback => format!("the last step down hurt {peer}{margin}; held above it for 10 minutes"),
                Reason::Waiting => format!("waiting for {peer} to report its signal and noise"),
                Reason::Talking => "voice on the air".to_owned(),
                Reason::Budget => "the changes allowed this minute are spent".to_owned(),
                other => format!("{other:?}"),
            };
            format!("{change}: {why}")
        }
        (part, Reason::Budget) => format!("{part:?} change to {} held: the changes allowed this minute are spent", to.map_or_else(String::new, |to| to.to_string())),
        (part, reason) => format!("{part:?}: {reason:?}"),
    }
}

fn record(app: &App, band: &'static str, interface: &'static str, decisions: Vec<Decision>) {
    for decision in decisions {
        let text = describe(&decision);
        let entry = {
            let mut state = state();
            state.seq += 1;
            let entry = Entry { seq: state.seq, ts_ms: crate::clock::now_ms(), band, interface, decision, text };
            if state.log.len() == KEPT {
                state.log.pop_front();
            }
            state.log.push_back(entry.clone());
            entry
        };
        if entry.decision.outcome == Outcome::Changed {
            log::info!("adaptation {interface}: {}", entry.text);
            crate::eventlog::record("adapt", format_args!("{interface}: {}", entry.text));
        }
        crate::telemetry::event(|| json!({ "kind": "adapt", "entry": &entry }));
        app.bus.publish("radio", "radio.adapt", &entry);
    }
}

/// Every band's adaptation and the decisions kept, newest last.
pub fn view() -> serde_json::Value {
    let state = state();
    let bands: Vec<serde_json::Value> = state
        .bands
        .iter()
        .map(|running| {
            let adapt = &running.adapt;
            let configured = adapt.configured();
            json!({
                "band": running.band,
                "interface": running.interface,
                "enabled": adapt.active(),
                "configured": { "tx_power": configured.tx_power, "cca_threshold_dbm": configured.cca_threshold, "lna_bypass": configured.lna_bypass },
                "now": { "tx_power": adapt.targets().tx_power, "cca_threshold_dbm": adapt.targets().cca_threshold, "lna_bypass": adapt.targets().lna_bypass },
                "noise_floor_dbm": adapt.noise_floor(),
                "readings": adapt.readings(),
                "boost_db": adapt.boost_db(),
                "can_bypass": configured.can_bypass,
                "legal_cca_max_dbm": configured.legal_cca_max,
            })
        })
        .collect();
    json!({ "bands": bands, "entries": state.log, "kept": KEPT, "reports": reports_view() })
}

/// Every adapting band's values over the last 15 minutes, as columns, oldest first.
pub fn history() -> serde_json::Value {
    let state = state();
    let bands: Vec<serde_json::Value> = state
        .bands
        .iter()
        .filter(|running| !running.history.is_empty())
        .map(|running| {
            let column = |pick: fn(&Point) -> serde_json::Value| running.history.iter().map(pick).collect::<Vec<_>>();
            let configured = running.adapt.configured();
            let settings = running.adapt.settings();
            json!({
                "band": running.band,
                "configured_tx_power": configured.tx_power,
                "configured_cca_threshold_dbm": configured.cca_threshold,
                "down_margin_db": settings.power.down_margin_db,
                "up_margin_db": settings.power.up_margin_db,
                "ts_ms": column(|point| json!(point.ts_ms)),
                "cca_threshold_dbm": column(|point| json!(point.cca_threshold)),
                "noise_floor_dbm": column(|point| json!(point.noise_floor)),
                "tx_power": column(|point| json!(point.tx_power)),
                "margin_db": column(|point| json!(point.margin)),
            })
        })
        .collect();
    json!({ "bands": bands })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_reads_back_with_its_unknowns() {
        let full = Wire { asks: true, tx_power: 12, noise_dbm: Some(-103), rssi_dbm: Some(-48), heard_ago_ms: Some(1_500) };
        assert_eq!(decode(&encode(&full)), Some(full));
        let unknown = Wire { asks: false, tx_power: 4, noise_dbm: None, rssi_dbm: None, heard_ago_ms: None };
        assert_eq!(encode(&unknown).len(), 12);
        assert_eq!(decode(&encode(&unknown)), Some(unknown));
        assert_eq!(decode(b"KAR1\\x01"), None, "short");
        assert_eq!(decode(b"KTM1aaaaaaaa"), None, "another stream's message");
    }
}
