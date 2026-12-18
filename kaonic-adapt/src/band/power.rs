//! TX power: as low as every neighbour allows, never below what the weakest one needs.
//!
//! Power is set for the weakest neighbour heard directly, from what the neighbours report: how
//! strongly each hears this node above its own noise. It steps down slowly, only when every
//! neighbour has reported since the last change and all have room to spare, and each step is
//! watched and undone if it hurt anyone. Anything unknown sends it back up to the configured
//! power: a missing report, a neighbour that no longer hears this node, a new neighbour, or
//! nobody heard at all.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::{Band, Decision, Outcome, Part, Reason, Sample};

/// A report older than this no longer counts.
pub const REPORT_FRESH: Duration = Duration::from_secs(30);
/// After a new neighbour appears, or the power went back up for safety, no step down for this
/// long.
const NEW_HOLD: Duration = Duration::from_secs(60);
/// A power a step down had to be undone from is not gone below again for this long.
const FLOOR_LIFE: Duration = Duration::from_secs(600);
/// A report reflects this node's power only if the reporter heard it this long after the
/// change.
const REPORT_SETTLE: Duration = Duration::from_secs(1);

/// A peer heard directly.
#[derive(Clone, Debug, PartialEq)]
pub struct Neighbour {
    /// Its identity hash.
    pub id: String,
    /// Since its last frame heard directly.
    pub heard_ago: Duration,
    /// Its last report on how it hears this node.
    pub report: Option<Report>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// Since the report came.
    pub age: Duration,
    /// How strongly it hears this node, dBm; None: it does not hear it directly.
    pub rssi_dbm: Option<i32>,
    /// Its noise floor, dBm.
    pub noise_dbm: Option<i32>,
    /// How long before sending the report it last heard this node.
    pub heard_us_ago: Option<Duration>,
}

#[derive(Debug, Default)]
pub(super) struct PowerState {
    /// Neighbours seen since adaptation started, and when first.
    known: HashMap<String, Instant>,
    alone_since: Option<Instant>,
    changed: Option<Instant>,
    last_down: Option<Instant>,
    hold_down_until: Option<Instant>,
    /// A step down being watched: when, and the power before it.
    watch: Option<(Instant, u8)>,
    /// Powers not to go below for a set of neighbours, until when.
    floors: Vec<(Vec<String>, u8, Instant)>,
    /// The weakest neighbour's margin at the last look, when every neighbour had reported.
    pub(super) margin: Option<i32>,
}

/// What a neighbour's report says about this node, now.
enum Heard {
    /// Margin above what the modulation needs, dB, and whether it reflects the current power.
    Margin(i32, bool),
    /// No fresh report, or the neighbour does not hear this node.
    Unknown,
}

impl Band {
    fn heard(&self, neighbour: &Neighbour, now: Instant) -> Heard {
        let Some(report) = neighbour.report.filter(|report| report.age <= REPORT_FRESH) else { return Heard::Unknown };
        let (Some(rssi), Some(noise)) = (report.rssi_dbm, report.noise_dbm) else { return Heard::Unknown };
        let margin = rssi - noise - self.configured.required_snr_db;
        // The frame it heard went out after the last change, so the margin is at this power.
        let current = match (self.power.changed, report.heard_us_ago) {
            (None, _) => true,
            (Some(changed), Some(ago)) => report.age + ago + REPORT_SETTLE <= now.duration_since(changed),
            (Some(_), None) => false,
        };
        Heard::Margin(margin, current)
    }

    pub(super) fn adapt_power(&mut self, sample: &Sample, decisions: &mut Vec<Decision>) {
        let now = sample.at;
        let keep = Duration::from_secs(u64::from(self.settings.power.keep_mins) * 60);
        let mut set: Vec<&Neighbour> = sample.neighbours.iter().filter(|neighbour| neighbour.heard_ago <= keep).collect();
        set.sort_by(|a, b| a.id.cmp(&b.id));
        let configured = self.configured.tx_power;
        let power = self.targets.tx_power;
        self.power.floors.retain(|(_, _, until)| *until > now);
        self.power.margin = None;

        if set.is_empty() {
            let since = *self.power.alone_since.get_or_insert(now);
            if power < configured && now.duration_since(since) >= Duration::from_secs(u64::from(self.settings.power.alone_secs)) {
                self.set_power(now, configured, Reason::NoNeighbours, None, set.len(), None, decisions);
            }
            return;
        }
        self.power.alone_since = None;

        let mut new = None;
        for neighbour in &set {
            if !self.power.known.contains_key(&neighbour.id) {
                self.power.known.insert(neighbour.id.clone(), now);
                new = Some(neighbour.id.clone());
            }
        }
        if let Some(peer) = new {
            self.power.hold_down_until = Some(now + NEW_HOLD);
            if power < configured {
                self.set_power(now, configured, Reason::NewNeighbour, Some(peer), set.len(), None, decisions);
                return;
            }
        }

        // The weakest neighbour decides; an unknown one sends the power back up.
        let mut weakest: Option<(i32, &str)> = None;
        let mut all_current = true;
        for neighbour in &set {
            match self.heard(neighbour, now) {
                Heard::Unknown => {
                    if power < configured {
                        self.set_power(now, configured, Reason::ReportMissing, Some(neighbour.id.clone()), set.len(), None, decisions);
                    } else {
                        self.held_power(now, Reason::Waiting, Some(neighbour.id.clone()), set.len(), None, decisions);
                    }
                    return;
                }
                Heard::Margin(margin, current) => {
                    all_current &= current;
                    if weakest.is_none_or(|(least, _)| margin < least) {
                        weakest = Some((margin, &neighbour.id));
                    }
                }
            }
        }
        let Some((margin, peer)) = weakest.map(|(margin, peer)| (margin, peer.to_owned())) else { return };
        self.power.margin = Some(margin);
        let up_margin = i32::from(self.settings.power.up_margin_db);

        if let Some((since, previous)) = self.power.watch {
            if margin < up_margin {
                let ids: Vec<String> = set.iter().map(|neighbour| neighbour.id.clone()).collect();
                self.power.floors.push((ids, previous, now + FLOOR_LIFE));
                self.power.watch = None;
                self.set_power(now, previous, Reason::Rollback, Some(peer), set.len(), Some(margin), decisions);
                return;
            }
            if now.duration_since(since) >= Duration::from_secs(u64::from(self.settings.power.watch_secs)) {
                self.power.watch = None;
            }
        }

        if margin < up_margin && power < configured {
            let up = power.saturating_add(self.settings.power.up_step).min(configured);
            self.power.watch = None;
            self.set_power(now, up, Reason::MarginLow, Some(peer), set.len(), Some(margin), decisions);
            return;
        }

        let ids: Vec<&str> = set.iter().map(|neighbour| neighbour.id.as_str()).collect();
        let floor = self
            .power
            .floors
            .iter()
            .filter(|(floor_ids, _, _)| floor_ids.iter().map(String::as_str).eq(ids.iter().copied()))
            .map(|(_, floor, _)| *floor)
            .max()
            .unwrap_or(0);
        let lowest = self.settings.power.min.max(floor);
        let room = margin > i32::from(self.settings.power.down_margin_db);
        if !room || power <= lowest || !all_current || self.power.watch.is_some() {
            return;
        }
        if self.power.hold_down_until.is_some_and(|until| now < until) {
            return;
        }
        let every = Duration::from_secs(u64::from(self.settings.power.down_every_secs));
        if self.power.last_down.is_some_and(|at| now.duration_since(at) < every) {
            return;
        }
        if sample.talking {
            self.held_power(now, Reason::Talking, Some(peer), set.len(), Some(margin), decisions);
            return;
        }
        if !self.spend(now) {
            self.held_power(now, Reason::Budget, Some(peer), set.len(), Some(margin), decisions);
            return;
        }
        self.power.watch = Some((now, power));
        self.power.last_down = Some(now);
        self.set_power(now, power - 1, Reason::MarginHigh, Some(peer), set.len(), Some(margin), decisions);
    }

    #[allow(clippy::too_many_arguments)]
    fn set_power(&mut self, now: Instant, to: u8, reason: Reason, peer: Option<String>, neighbours: usize, margin: Option<i32>, decisions: &mut Vec<Decision>) {
        let from = self.targets.tx_power;
        if to == from {
            return;
        }
        self.targets.tx_power = to;
        self.power.changed = Some(now);
        if matches!(reason, Reason::ReportMissing | Reason::NoNeighbours | Reason::NewNeighbour | Reason::Rollback) {
            self.power.hold_down_until = Some(now + NEW_HOLD);
        }
        let mut decision = self.decision(Part::Power, Outcome::Changed, Some(from.into()), Some(to.into()), reason);
        decision.peer = peer;
        decision.inputs.neighbours = neighbours;
        decision.inputs.margin_db = margin;
        decisions.push(decision);
    }

    fn held_power(&mut self, now: Instant, reason: Reason, peer: Option<String>, neighbours: usize, margin: Option<i32>, decisions: &mut Vec<Decision>) {
        if !self.note_held(reason, now) {
            return;
        }
        let mut decision = self.decision(Part::Power, Outcome::Held, Some(self.targets.tx_power.into()), None, reason);
        decision.peer = peer;
        decision.inputs.neighbours = neighbours;
        decision.inputs.margin_db = margin;
        decisions.push(decision);
    }
}
