//! One band's adaptation: from samples of its channel to the values the driver should run.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::noise::NoiseFloor;
use crate::settings::{CCA_FLOOR_DBM, Settings};

mod power;
pub use power::{Neighbour, Report};

/// A reading counts towards the noise floor only this long after the band last sent or heard
/// a frame, so its own transmissions and its neighbours' are not taken for noise.
pub const IDLE_AFTER: Duration = Duration::from_millis(50);
/// No usable reading this long: the threshold goes back to the configured one.
const NO_READINGS: Duration = Duration::from_secs(60);
/// The threshold changes at most this often, and only by this much or more.
const CCA_DWELL: Duration = Duration::from_secs(5);
const CCA_HYSTERESIS_DB: i32 = 2;
/// A noise floor that rises raises the threshold at most this much per period; falls are
/// followed at once.
const CCA_RISE_DB: i32 = 2;
const CCA_RISE_EVERY: Duration = Duration::from_secs(10);
/// Starving: over this window, at least this many frames sent, this share dropped by the busy
/// check, and nothing heard. Each starved period raises the threshold by the step, up to the
/// cap; it eases back one dB per decay period once frames go out again.
const STARVE_WINDOW: Duration = Duration::from_secs(6);
const STARVE_MIN_FRAMES: u64 = 3;
const STARVE_SHARE_PCT: u64 = 20;
const STARVE_STEP_DB: i32 = 3;
const STARVE_EVERY: Duration = Duration::from_secs(5);
const STARVE_DECAY: Duration = Duration::from_secs(30);
/// Held decisions of one reason are recorded at most this often.
const HELD_EVERY: Duration = Duration::from_secs(60);

/// What the admin configured for the band, which adaptation starts from and comes back to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Configured {
    pub tx_power: u8,
    pub cca_threshold: i8,
    pub lna_bypass: bool,
    /// The board's front end lets the transceiver bypass the external LNA on its own.
    pub can_bypass: bool,
    /// The band's legal ceiling for the busy threshold, where one applies.
    pub legal_cca_max: Option<i8>,
    /// Signal to noise the band's modulation needs, dB: a neighbour's margin is what it has
    /// above this.
    pub required_snr_db: i32,
}

/// What the driver should run now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Targets {
    pub tx_power: u8,
    pub cca_threshold: i8,
    pub lna_bypass: bool,
}

/// One look at the channel and the neighbours. Counters are the totals since the radio came up.
#[derive(Clone, Debug)]
pub struct Sample {
    pub at: Instant,
    /// An energy reading, dBm, when one could be taken.
    pub ed_dbm: Option<i32>,
    /// Nothing was sent or heard for [`IDLE_AFTER`] before the reading.
    pub idle: bool,
    pub tx_frames: u64,
    /// Frames the driver dropped (the busy check gave up).
    pub tx_dropped: u64,
    pub rx_frames: u64,
    /// Peers heard directly, with what they last reported.
    pub neighbours: Vec<Neighbour>,
    /// Voice is on the air (or just was): no step down now.
    pub talking: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Adaptation,
    Cca,
    Power,
    Bypass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Changed,
    /// Due, but not made: the reason says what stopped it.
    Held,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Enabled,
    Disabled,
    Settings,
    /// Waiting for enough idle readings to know the noise floor.
    Measuring,
    NoiseFloor,
    /// Frames were being dropped while nothing was heard.
    Starved,
    /// Frames go out again; the extra margin eases off.
    Recovered,
    NoReadings,
    /// The driver ran something else (restarted or set by another program).
    Restored,
    StrongSignals,
    /// The change budget for the minute is spent.
    Budget,
    /// Every neighbour hears this node with room to spare.
    MarginHigh,
    /// A neighbour hears this node with too little room.
    MarginLow,
    /// A neighbour sent no report recently, or reported not hearing this node.
    ReportMissing,
    /// A neighbour appeared.
    NewNeighbour,
    /// Nobody was heard for a while.
    NoNeighbours,
    /// A step down hurt a neighbour: the previous power is back.
    Rollback,
    /// Waiting for every neighbour to report.
    Waiting,
    /// Voice on the air.
    Talking,
}

/// What a decision was based on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Inputs {
    pub noise_floor_dbm: Option<i32>,
    pub readings: usize,
    pub last_ed_dbm: Option<i32>,
    /// Share of frames dropped over the starvation window, percent.
    pub dropped_pct: Option<u8>,
    pub heard_frames: Option<u64>,
    /// Extra threshold added while starved, dB.
    pub boost_db: i32,
    pub cap_dbm: Option<i32>,
    /// Neighbours heard directly.
    pub neighbours: usize,
    /// The weakest neighbour's margin, dB.
    pub margin_db: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub part: Part,
    pub outcome: Outcome,
    pub from: Option<i32>,
    pub to: Option<i32>,
    pub reason: Reason,
    /// The neighbour it was about, when one decided it.
    pub peer: Option<String>,
    pub inputs: Inputs,
}

/// Totals of a sample, for the next one's differences.
#[derive(Clone, Copy, Debug)]
struct Counters {
    at: Instant,
    tx_frames: u64,
    tx_dropped: u64,
    rx_frames: u64,
}

#[derive(Clone, Copy, Debug)]
struct Delta {
    at: Instant,
    sent: u64,
    dropped: u64,
    heard: u64,
}

#[derive(Debug)]
pub struct Band {
    settings: Settings,
    configured: Configured,
    targets: Targets,
    noise: NoiseFloor,
    last_ed: Option<i32>,
    last_reading: Instant,
    previous: Option<Counters>,
    deltas: VecDeque<Delta>,
    boost: i32,
    boost_changed: Option<Instant>,
    cca_changed: Option<Instant>,
    cca_rose: Option<Instant>,
    changes: VecDeque<Instant>,
    held: Vec<(Reason, Instant)>,
    measuring_noted: bool,
    power: power::PowerState,
}

impl Band {
    /// A band starting from its configured values; the decisions are those made at once.
    pub fn new(settings: Settings, configured: Configured, now: Instant) -> (Self, Vec<Decision>) {
        let mut band = Self {
            settings,
            configured,
            targets: Targets { tx_power: configured.tx_power, cca_threshold: configured.cca_threshold, lna_bypass: configured.lna_bypass },
            noise: NoiseFloor::default(),
            last_ed: None,
            last_reading: now,
            previous: None,
            deltas: VecDeque::new(),
            boost: 0,
            boost_changed: None,
            cca_changed: None,
            cca_rose: None,
            changes: VecDeque::new(),
            held: Vec::new(),
            measuring_noted: false,
            power: power::PowerState::default(),
        };
        let mut decisions = Vec::new();
        if band.active() && settings.bypass && configured.can_bypass && !configured.lna_bypass {
            band.targets.lna_bypass = true;
            decisions.push(band.decision(Part::Bypass, Outcome::Changed, Some(0), Some(1), Reason::StrongSignals));
        }
        (band, decisions)
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn configured(&self) -> &Configured {
        &self.configured
    }

    pub fn active(&self) -> bool {
        self.settings.enabled
    }

    pub fn targets(&self) -> Targets {
        self.targets
    }

    pub fn noise_floor(&self) -> Option<i32> {
        self.noise.floor()
    }

    pub fn readings(&self) -> usize {
        self.noise.len()
    }

    pub fn boost_db(&self) -> i32 {
        self.boost
    }

    /// The weakest neighbour's margin at the last sample, dB, when every neighbour had reported.
    pub fn weakest_margin(&self) -> Option<i32> {
        self.power.margin
    }

    /// The driver was found running `found` instead of the targets: it is put back.
    pub fn restored(&self, found: Targets) -> Vec<Decision> {
        let mut decisions = Vec::new();
        if found.cca_threshold != self.targets.cca_threshold {
            decisions.push(self.decision(Part::Cca, Outcome::Changed, Some(found.cca_threshold.into()), Some(self.targets.cca_threshold.into()), Reason::Restored));
        }
        if found.lna_bypass != self.targets.lna_bypass {
            decisions.push(self.decision(Part::Bypass, Outcome::Changed, Some(found.lna_bypass.into()), Some(self.targets.lna_bypass.into()), Reason::Restored));
        }
        if found.tx_power != self.targets.tx_power {
            decisions.push(self.decision(Part::Power, Outcome::Changed, Some(found.tx_power.into()), Some(self.targets.tx_power.into()), Reason::Restored));
        }
        decisions
    }

    pub fn observe(&mut self, sample: &Sample) -> Vec<Decision> {
        let mut decisions = Vec::new();
        if let Some(previous) = self.previous {
            self.deltas.push_back(Delta {
                at: sample.at,
                sent: sample.tx_frames.saturating_sub(previous.tx_frames),
                dropped: sample.tx_dropped.saturating_sub(previous.tx_dropped),
                heard: sample.rx_frames.saturating_sub(previous.rx_frames),
            });
        }
        self.previous = Some(Counters { at: sample.at, tx_frames: sample.tx_frames, tx_dropped: sample.tx_dropped, rx_frames: sample.rx_frames });
        while self.deltas.front().is_some_and(|delta| sample.at.duration_since(delta.at) > STARVE_WINDOW) {
            self.deltas.pop_front();
        }
        self.last_ed = sample.ed_dbm;
        if let (Some(dbm), true) = (sample.ed_dbm, sample.idle) {
            self.noise.add(dbm);
            self.last_reading = sample.at;
        }
        if self.active() && self.settings.cca.enabled {
            self.adapt_cca(sample.at, &mut decisions);
        }
        if self.active() && self.settings.power.enabled {
            self.adapt_power(sample, &mut decisions);
        }
        decisions
    }

    fn cap(&self) -> i32 {
        let cap = i32::from(self.settings.cca.max_dbm);
        self.configured.legal_cca_max.map_or(cap, |legal| cap.min(legal.into()))
    }

    /// Dropped share and frames heard over the window, once it covers most of it.
    fn starvation(&self, now: Instant) -> Option<(u64, u64, u64)> {
        let first = self.deltas.front()?;
        if now.duration_since(first.at) + Duration::from_secs(2) < STARVE_WINDOW {
            return None;
        }
        let (sent, dropped, heard) = self.deltas.iter().fold((0, 0, 0), |(s, d, h), delta| (s + delta.sent, d + delta.dropped, h + delta.heard));
        Some((sent, dropped, heard))
    }

    fn adapt_cca(&mut self, now: Instant, decisions: &mut Vec<Decision>) {
        let current = i32::from(self.targets.cca_threshold);
        let configured = i32::from(self.configured.cca_threshold);
        if now.duration_since(self.last_reading) >= NO_READINGS {
            self.noise.clear();
            self.boost = 0;
            if current != configured {
                self.set_cca(now, configured, Reason::NoReadings, decisions);
            }
            return;
        }
        let Some(floor) = self.noise.floor() else {
            if !self.measuring_noted {
                self.measuring_noted = true;
                decisions.push(self.decision(Part::Cca, Outcome::Held, Some(current), None, Reason::Measuring));
            }
            return;
        };
        let cap = self.cap();
        let base = (floor + i32::from(self.settings.cca.offset_db)).clamp(i32::from(CCA_FLOOR_DBM), cap.max(i32::from(CCA_FLOOR_DBM)));

        let starved = self.starvation(now).is_some_and(|(sent, dropped, heard)| sent >= STARVE_MIN_FRAMES && dropped * 100 >= sent * STARVE_SHARE_PCT && heard == 0);
        let since_boost = self.boost_changed.map_or(Duration::MAX, |at| now.duration_since(at));
        let mut reason = Reason::NoiseFloor;
        if starved && base + self.boost < cap && since_boost >= STARVE_EVERY {
            self.boost = (self.boost + STARVE_STEP_DB).min(cap - base);
            self.boost_changed = Some(now);
            reason = Reason::Starved;
        } else if !starved && self.boost > 0 && since_boost >= STARVE_DECAY {
            self.boost -= 1;
            self.boost_changed = Some(now);
            reason = Reason::Recovered;
        }
        let mut target = (base + self.boost).min(cap);
        if reason == Reason::NoiseFloor && target > current {
            // A floor that creeps up is followed slowly; a starved band moves at once.
            if self.cca_rose.is_some_and(|at| now.duration_since(at) < CCA_RISE_EVERY) {
                return;
            }
            target = target.min(current + CCA_RISE_DB);
        }
        let step = (target - current).abs();
        // Starved and still below the cap: any rise helps, however small.
        let urgent = starved && target > current;
        if urgent {
            reason = Reason::Starved;
        }
        if step == 0 || (step < CCA_HYSTERESIS_DB && !urgent && reason != Reason::Recovered) {
            return;
        }
        if !urgent && self.cca_changed.is_some_and(|at| now.duration_since(at) < CCA_DWELL) {
            return;
        }
        self.set_cca(now, target, reason, decisions);
    }

    fn set_cca(&mut self, now: Instant, target: i32, reason: Reason, decisions: &mut Vec<Decision>) {
        let current = i32::from(self.targets.cca_threshold);
        if !self.spend(now) {
            if self.note_held(Reason::Budget, now) {
                decisions.push(self.decision(Part::Cca, Outcome::Held, Some(current), Some(target), Reason::Budget));
            }
            return;
        }
        if target > current {
            self.cca_rose = Some(now);
        }
        self.cca_changed = Some(now);
        self.targets.cca_threshold = target.clamp(i32::from(i8::MIN), i32::from(i8::MAX)) as i8;
        decisions.push(self.decision(Part::Cca, Outcome::Changed, Some(current), Some(target), reason));
    }

    /// Takes one change from the minute's budget, if any is left.
    fn spend(&mut self, now: Instant) -> bool {
        while self.changes.front().is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60)) {
            self.changes.pop_front();
        }
        if self.changes.len() >= usize::from(self.settings.max_changes_per_min) {
            return false;
        }
        self.changes.push_back(now);
        true
    }

    /// Whether a held decision of this reason is due to be recorded again.
    fn note_held(&mut self, reason: Reason, now: Instant) -> bool {
        match self.held.iter_mut().find(|(held, _)| *held == reason) {
            Some((_, at)) if now.duration_since(*at) < HELD_EVERY => false,
            Some((_, at)) => {
                *at = now;
                true
            }
            None => {
                self.held.push((reason, now));
                true
            }
        }
    }

    fn decision(&self, part: Part, outcome: Outcome, from: Option<i32>, to: Option<i32>, reason: Reason) -> Decision {
        let window = self.previous.map(|sample| sample.at).and_then(|now| self.starvation(now));
        Decision {
            part,
            outcome,
            from,
            to,
            reason,
            peer: None,
            inputs: Inputs {
                noise_floor_dbm: self.noise.floor(),
                readings: self.noise.len(),
                last_ed_dbm: self.last_ed,
                dropped_pct: window.and_then(|(sent, dropped, _)| (sent > 0).then(|| (dropped * 100 / sent).min(100) as u8)),
                heard_frames: window.map(|(_, _, heard)| heard),
                boost_db: self.boost,
                cap_dbm: Some(self.cap()),
                neighbours: 0,
                margin_db: None,
            },
        }
    }
}

#[cfg(test)]
mod tests;
