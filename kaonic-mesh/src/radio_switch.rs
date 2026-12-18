//! Changing the mesh band on every node: the admin runs a [`Change`], each node a [`Follower`].
//!
//! Every message is acknowledged and resent until it is. PREPARE carries the changed fields and
//! each node accepts or refuses them; GO gives the delay to the switch, counted from arrival, so
//! no common clock is needed; CONFIRM, sent on the new settings, makes a node keep them, and a
//! node not confirmed goes back. CANCEL calls a change off before or after the switch.
//!
//! Hubs up to 0.3.2 know only `KRC1` (a full record and a delay of at most 60 s); they get it
//! in the last minute of a hard change.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::radio_config::{BandConfig, Modulation};

pub const PREPARE_MAGIC: &[u8; 4] = b"KRP2";
pub const GO_MAGIC: &[u8; 4] = b"KRG2";
pub const CONFIRM_MAGIC: &[u8; 4] = b"KRK2";
pub const CANCEL_MAGIC: &[u8; 4] = b"KRX2";
pub const ACK_MAGIC: &[u8; 4] = b"KRA2";

pub const FREQUENCY: u16 = 1 << 0;
pub const CHANNEL: u16 = 1 << 1;
pub const SPACING: u16 = 1 << 2;
pub const MODULATION: u16 = 1 << 3;
pub const FCS: u16 = 1 << 4;
pub const TX_POWER: u16 = 1 << 5;
pub const CCA: u16 = 1 << 6;
pub const FRONTEND: u16 = 1 << 7;
pub const ADAPT: u16 = 1 << 8;
/// The fields every node of a mesh must share to hear each other.
pub const LINK: u16 = FREQUENCY | CHANNEL | SPACING | MODULATION | FCS;
pub const ALL: u16 = LINK | TX_POWER | CCA | FRONTEND | ADAPT;

/// The longest from the request to the switch.
pub const MAX_LEAD: Duration = Duration::from_secs(180);
/// What a pre-protocol node accepts as its delay.
pub const LEGACY_MAX_LEAD: Duration = Duration::from_secs(60);
/// Copies sent per tick, so a large mesh is paced rather than sent in one burst.
pub const BURST: usize = 8;
/// How often the hub calls [`Change::tick`] and [`Follower::tick`].
pub const TICK: Duration = Duration::from_millis(200);
/// A node forgets a prepared change no GO followed within this.
pub const PREPARED_LIFE: Duration = MAX_LEAD;

/// The fields that differ between `a` and `b`.
pub fn diff(a: &BandConfig, b: &BandConfig) -> u16 {
    let mut mask = 0;
    for (differs, bit) in [
        (a.frequency_hz != b.frequency_hz, FREQUENCY),
        (a.channel != b.channel, CHANNEL),
        (a.channel_spacing_hz != b.channel_spacing_hz, SPACING),
        (a.modulation != b.modulation, MODULATION),
        (a.fcs != b.fcs, FCS),
        (a.tx_power != b.tx_power, TX_POWER),
        (a.cca != b.cca, CCA),
        (a.frontend != b.frontend, FRONTEND),
        (a.adapt != b.adapt, ADAPT),
    ] {
        if differs {
            mask |= bit;
        }
    }
    mask
}

/// The fields a change from `now` to `next` sends. A hard change sends every link field, since
/// the centre frequency depends on all of them.
pub fn mask(now: &BandConfig, next: &BandConfig) -> u16 {
    let changed = diff(now, next);
    if is_hard(changed) { changed | LINK } else { changed }
}

pub fn is_hard(mask: u16) -> bool {
    mask & LINK != 0
}

/// `base` with the fields in `mask` taken from `from`.
pub fn overlay(base: &BandConfig, from: &BandConfig, mask: u16) -> BandConfig {
    let mut out = *base;
    if mask & FREQUENCY != 0 {
        out.frequency_hz = from.frequency_hz;
    }
    if mask & CHANNEL != 0 {
        out.channel = from.channel;
    }
    if mask & SPACING != 0 {
        out.channel_spacing_hz = from.channel_spacing_hz;
    }
    if mask & MODULATION != 0 {
        out.modulation = from.modulation;
    }
    if mask & FCS != 0 {
        out.fcs = from.fcs;
    }
    if mask & TX_POWER != 0 {
        out.tx_power = from.tx_power;
    }
    if mask & CCA != 0 {
        out.cca = from.cca;
    }
    if mask & FRONTEND != 0 {
        out.frontend = from.frontend;
    }
    if mask & ADAPT != 0 {
        out.adapt = from.adapt;
    }
    out
}

/* ── wire ── */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// `"KRP2" | id u32 | mask u16 | band record`
    Prepare { id: u32, mask: u16, config: BandConfig },
    /// `"KRG2" | id u32 | ms until the switch u32 | ms to wait for CONFIRM after it u32`
    Go { id: u32, in_ms: u32, confirm_ms: u32 },
    /// `"KRK2" | id u32`
    Confirm { id: u32 },
    /// `"KRX2" | id u32 | ms until a switched node goes back u32`
    Cancel { id: u32, in_ms: u32 },
    /// `"KRA2" | id u32 | phase u8 | status u8 | TX power u8` (0xff: none)
    Ack { id: u32, phase: Phase, status: AckStatus, tx_power: Option<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Prepare,
    Go,
    Confirm,
    Cancel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckStatus {
    Accepted,
    /// The node's board cannot take the change.
    Refused,
    /// The node does not know this change (it lost the PREPARE, e.g. across a restart).
    Unknown,
}

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = data.split_first_chunk::<N>()?;
    *data = rest;
    Some(*head)
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match *self {
            Self::Prepare { id, mask, config } => {
                out.extend_from_slice(PREPARE_MAGIC);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&mask.to_be_bytes());
                out.extend_from_slice(config.encode().as_bytes());
            }
            Self::Go { id, in_ms, confirm_ms } => {
                out.extend_from_slice(GO_MAGIC);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&in_ms.to_be_bytes());
                out.extend_from_slice(&confirm_ms.to_be_bytes());
            }
            Self::Confirm { id } => {
                out.extend_from_slice(CONFIRM_MAGIC);
                out.extend_from_slice(&id.to_be_bytes());
            }
            Self::Cancel { id, in_ms } => {
                out.extend_from_slice(CANCEL_MAGIC);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&in_ms.to_be_bytes());
            }
            Self::Ack { id, phase, status, tx_power } => {
                out.extend_from_slice(ACK_MAGIC);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(match phase {
                    Phase::Prepare => 0,
                    Phase::Go => 1,
                    Phase::Confirm => 2,
                    Phase::Cancel => 3,
                });
                out.push(match status {
                    AckStatus::Accepted => 0,
                    AckStatus::Refused => 1,
                    AckStatus::Unknown => 2,
                });
                out.push(tx_power.unwrap_or(0xff));
            }
        }
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let (magic, mut rest) = data.split_first_chunk::<4>()?;
        let id = u32::from_be_bytes(take::<4>(&mut rest)?);
        match magic {
            m if m == PREPARE_MAGIC => {
                let mask = u16::from_be_bytes(take::<2>(&mut rest)?);
                // A field this hub does not know cannot be half-applied: refuse the message.
                if mask & !ALL != 0 {
                    return None;
                }
                let config = BandConfig::decode(std::str::from_utf8(rest).ok()?)?;
                Some(Self::Prepare { id, mask, config })
            }
            m if m == GO_MAGIC => {
                let in_ms = u32::from_be_bytes(take::<4>(&mut rest)?);
                let confirm_ms = u32::from_be_bytes(take::<4>(&mut rest)?);
                Some(Self::Go { id, in_ms, confirm_ms })
            }
            m if m == CONFIRM_MAGIC => Some(Self::Confirm { id }),
            m if m == CANCEL_MAGIC => Some(Self::Cancel { id, in_ms: u32::from_be_bytes(take::<4>(&mut rest)?) }),
            m if m == ACK_MAGIC => {
                let [phase, status, tx_power] = take::<3>(&mut rest)?;
                let phase = match phase {
                    0 => Phase::Prepare,
                    1 => Phase::Go,
                    2 => Phase::Confirm,
                    3 => Phase::Cancel,
                    _ => return None,
                };
                let status = match status {
                    0 => AckStatus::Accepted,
                    1 => AckStatus::Refused,
                    2 => AckStatus::Unknown,
                    _ => return None,
                };
                Some(Self::Ack { id, phase, status, tx_power: (tx_power != 0xff).then_some(tx_power) })
            }
            _ => None,
        }
    }
}

/* ── timing ── */

/// A rough PHY bit rate, for timing estimates.
pub fn bit_rate_bps(modulation: Modulation) -> u32 {
    const CHIP_KCHIPS: [u32; 4] = [100, 200, 1000, 2000];
    const FSK_KSYMBOLS: [u32; 6] = [50, 100, 150, 200, 300, 400];
    match modulation {
        Modulation::Off => 50_000,
        Modulation::Ofdm { mcs, opt } => {
            let settings = crate::settings::RadioSettings { ofdm_mcs: mcs, ofdm_opt: opt, ..crate::settings::RadioSettings::sub_ghz_default() };
            settings.bit_rate().unwrap_or(50_000)
        }
        // Rate mode 0 spreads the most; each mode halves the spreading.
        Modulation::Qpsk { fchip, mode } => CHIP_KCHIPS.get(usize::from(fchip)).copied().unwrap_or(100) * 1000 / 32 * (1 << mode.min(4)),
        Modulation::Fsk { srate, mord, fec, .. } => {
            let bits = FSK_KSYMBOLS.get(usize::from(srate)).copied().unwrap_or(50) * 1000 * if mord == 1 { 2 } else { 1 };
            if fec { bits / 2 } else { bits }
        }
    }
}

/// How a change is paced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The longest PREPARE waits for answers.
    pub prepare: Duration,
    /// From GO to the switch.
    pub go: Duration,
    /// Between copies to a node that has not answered.
    pub round: Duration,
    /// No GO this close to the switch: it could arrive after it.
    pub guard: Duration,
    /// After the switch, how long the admin sends CONFIRM.
    pub confirm: Duration,
}

impl Plan {
    /// How long a node waits for CONFIRM before it goes back.
    pub fn node_confirm(&self) -> Duration {
        self.confirm + self.round + self.guard
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Not every round fits before the switch.
    TooMany,
    /// Pre-protocol nodes take at most a minute of delay.
    TooManyForOlderHubs,
}

/// One message and its acknowledgement on the air, with framing and channel access.
fn exchange_us(modulation: Modulation) -> u64 {
    const BYTES: u64 = 2 * 160;
    BYTES * 8 * 1_000_000 / u64::from(bit_rate_bps(modulation).max(1)) + 2 * 8_000
}

/// Paces a change for `targets` nodes with the slowest round trip `max_rtt`. `now` asks for the
/// shortest safe lead; `legacy` limits it to what older hubs accept.
pub fn plan(targets: usize, max_rtt: Duration, from: Modulation, to: Modulation, now: bool, legacy: bool) -> Result<Plan, PlanError> {
    let pacing = TICK * u32::try_from(targets.max(1).div_ceil(BURST)).unwrap_or(u32::MAX);
    let round_on = |modulation| (Duration::from_micros(exchange_us(modulation) * targets.max(1) as u64).max(pacing) + max_rtt).max(Duration::from_secs(1));
    let round = round_on(from);
    let guard = max_rtt + Duration::from_millis(500);
    // "Now" allows two copies per phase rather than three.
    let (prepare_base, go_base, rounds) = if now { (Duration::from_secs(2), Duration::from_secs(2), 2) } else { (Duration::from_secs(8), Duration::from_secs(5), 3) };
    let prepare = (round * rounds).max(prepare_base);
    let go = (round * rounds + guard).max(go_base);
    // Allows for links coming back on the new band.
    let confirm = (round_on(to) * 3 + Duration::from_secs(30)).max(Duration::from_secs(60));
    if legacy && go > LEGACY_MAX_LEAD {
        return Err(PlanError::TooManyForOlderHubs);
    }
    if prepare + go > MAX_LEAD {
        return Err(PlanError::TooMany);
    }
    Ok(Plan { prepare, go, round, guard, confirm })
}

/* ── the admin ── */

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Target {
    /// Announces a hub version that may predate this protocol.
    pub older: bool,
    /// An older hub that did not answer PREPARE: it follows `KRC1` and cannot confirm.
    pub legacy: bool,
    pub prepare: Option<AckStatus>,
    pub go: Option<AckStatus>,
    pub confirm: Option<AckStatus>,
    pub cancel: Option<AckStatus>,
    /// The TX power the node will run (capped to its board).
    pub tx_power: Option<u8>,
    pub sent: u32,
    last_sent: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Preparing,
    /// GO is out; the switch is at `Change::switch_at`.
    Scheduled,
    /// Switched; CONFIRM is out.
    Confirming,
    /// Sending CANCEL until every node acknowledges or `until`; then this device goes back if
    /// `revert`, and the change ends as `outcome`.
    Cancelling { until: Instant, outcome: Outcome, revert: bool },
    Done(Outcome),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The new settings are kept here and on every node that confirmed.
    Kept,
    /// Called off before the switch; nobody moved.
    Cancelled(CancelReason),
    /// Called off after the switch, or nobody confirmed: everyone goes back.
    Reverted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    /// A node's board cannot take a hard change: it would be left behind.
    Refused,
    /// No node answered PREPARE or GO.
    NoAnswer,
    /// The admin asked.
    Asked,
}

/// What the admin should do now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Send(String, Message),
    /// `KRC1` with whole seconds, to a pre-protocol node.
    SendLegacy(String, u16),
    /// Switch this device to the new settings (not saved yet).
    Switch,
    /// Save the new settings: a node confirmed them, so they are what the mesh runs.
    Keep,
    /// Put this device back on the previous settings.
    Revert,
}

/// The admin's side of one change.
#[derive(Clone, Debug)]
pub struct Change {
    pub id: u32,
    pub mask: u16,
    pub previous: BandConfig,
    pub next: BandConfig,
    pub plan: Plan,
    pub stage: Stage,
    pub targets: BTreeMap<String, Target>,
    pub started: Instant,
    /// Set when GO goes out.
    pub switch_at: Option<Instant>,
    confirm_until: Option<Instant>,
    cancel: Option<CancelReason>,
    /// The admin called it off (rather than it ending on its own).
    pub asked: bool,
    /// The new settings are saved here (at the first confirmation).
    saved: bool,
}

impl Change {
    /// `targets` is each node with whether it announces a hub that may predate this protocol.
    pub fn new(id: u32, previous: BandConfig, next: BandConfig, targets: impl IntoIterator<Item = (String, bool)>, plan: Plan, now: Instant) -> Self {
        let targets = targets.into_iter().map(|(peer, older)| (peer, Target { older, ..Target::default() })).collect();
        Self { id, mask: mask(&previous, &next), previous, next, plan, stage: Stage::Preparing, targets, started: now, switch_at: None, confirm_until: None, cancel: None, asked: false, saved: false }
    }

    pub fn is_hard(&self) -> bool {
        is_hard(self.mask)
    }

    pub fn is_done(&self) -> bool {
        matches!(self.stage, Stage::Done(_))
    }

    /// Calls the change off: before the switch nobody moves; after it everyone goes back.
    pub fn cancel(&mut self) {
        if !self.is_done() {
            self.cancel = Some(CancelReason::Asked);
            self.asked = true;
        }
    }

    /// Records a node's answer. False for another change or a stranger.
    pub fn ack(&mut self, peer: &str, id: u32, phase: Phase, status: AckStatus, tx_power: Option<u8>) -> bool {
        if id != self.id {
            return false;
        }
        let Some(target) = self.targets.get_mut(peer) else { return false };
        match phase {
            Phase::Prepare => {
                // A refusal stands: a later copy cannot make the board able to take it.
                if target.prepare != Some(AckStatus::Refused) {
                    target.prepare = Some(status);
                }
                target.tx_power = tx_power.or(target.tx_power);
            }
            Phase::Go => target.go = Some(status),
            // A confirmation counts only on the new settings.
            Phase::Confirm => {
                if self.stage == Stage::Confirming {
                    target.confirm = Some(status);
                }
            }
            Phase::Cancel => target.cancel = Some(status),
        }
        true
    }

    fn count(&self, pick: impl Fn(&Target) -> bool) -> usize {
        self.targets.values().filter(|target| pick(target)).count()
    }

    pub fn accepted(&self) -> Vec<&str> {
        self.targets.iter().filter(|(_, t)| t.prepare == Some(AckStatus::Accepted)).map(|(p, _)| p.as_str()).collect()
    }

    pub fn refused(&self) -> Vec<&str> {
        self.targets.iter().filter(|(_, t)| t.prepare == Some(AckStatus::Refused)).map(|(p, _)| p.as_str()).collect()
    }

    /// Nodes on this protocol that never answered PREPARE.
    pub fn missing(&self) -> Vec<&str> {
        self.targets.iter().filter(|(_, t)| !t.legacy && t.prepare.is_none()).map(|(p, _)| p.as_str()).collect()
    }

    pub fn confirmed(&self) -> Vec<&str> {
        self.targets.iter().filter(|(_, t)| t.confirm == Some(AckStatus::Accepted)).map(|(p, _)| p.as_str()).collect()
    }

    pub fn legacy(&self) -> Vec<&str> {
        self.targets.iter().filter(|(_, t)| t.legacy).map(|(p, _)| p.as_str()).collect()
    }

    fn due(target: &mut Target, now: Instant, round: Duration, burst: &mut usize) -> bool {
        if *burst == 0 || target.last_sent.is_some_and(|sent| now.duration_since(sent) < round) {
            return false;
        }
        *burst -= 1;
        target.sent += 1;
        target.last_sent = Some(now);
        true
    }

    fn reset_rounds(&mut self) {
        for target in self.targets.values_mut() {
            target.last_sent = None;
        }
    }

    /// Starts calling the change off: see [`Stage::Cancelling`].
    fn call_off(&mut self, now: Instant, outcome: Outcome, revert: bool) {
        // Going back is timed like the switch: every node gets its copy first.
        let until = now + (self.plan.round * 3 + self.plan.guard).max(Duration::from_secs(3));
        self.stage = Stage::Cancelling { until, outcome, revert };
        self.reset_rounds();
    }

    /// Nodes that may hold the change: asked to drop it until they acknowledge.
    fn holders(&self) -> impl Iterator<Item = (&String, &Target)> {
        self.targets.iter().filter(|(_, t)| t.prepare.is_some() || t.sent > 0)
    }

    /// Advances the change. `heard`: a packet arrived on the new settings (the only sign an
    /// older hub gives).
    pub fn tick(&mut self, now: Instant, rtt: impl Fn(&str) -> Duration, heard: bool) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.cancel.take().is_some() {
            match self.stage {
                Stage::Preparing | Stage::Scheduled => self.call_off(now, Outcome::Cancelled(CancelReason::Asked), false),
                Stage::Confirming => self.call_off(now, Outcome::Reverted, true),
                Stage::Cancelling { .. } | Stage::Done(_) => {}
            }
        }
        let round = self.plan.round;
        let id = self.id;
        let mut burst = BURST;
        match self.stage {
            Stage::Preparing => {
                let answered = self.targets.values().all(|t| t.prepare.is_some());
                if answered || now >= self.started + self.plan.prepare {
                    for target in self.targets.values_mut() {
                        target.legacy = target.older && target.prepare.is_none();
                    }
                    if self.is_hard() && !self.refused().is_empty() {
                        self.call_off(now, Outcome::Cancelled(CancelReason::Refused), false);
                        return self.tick(now, rtt, heard);
                    }
                    // A node that did not answer would be left behind by a hard change.
                    let silent = if self.is_hard() { !self.missing().is_empty() } else { false };
                    let legacy_follow = self.is_hard() && !self.legacy().is_empty();
                    if silent || (self.accepted().is_empty() && !legacy_follow) {
                        self.call_off(now, Outcome::Cancelled(CancelReason::NoAnswer), false);
                        return self.tick(now, rtt, heard);
                    }
                    self.stage = Stage::Scheduled;
                    self.switch_at = Some(now + self.plan.go);
                    self.reset_rounds();
                    self.send_go(now, &rtt, &mut actions, &mut burst);
                } else {
                    for (peer, target) in &mut self.targets {
                        if target.prepare.is_none() && Self::due(target, now, round, &mut burst) {
                            actions.push(Action::Send(peer.clone(), Message::Prepare { id, mask: self.mask, config: self.next }));
                        }
                    }
                }
            }
            Stage::Scheduled => {
                let switch_at = self.switch_at.expect("scheduled change has a time");
                // A node without its switch time would be left behind: call off while there is time.
                let unready = self
                    .targets
                    .values()
                    .any(|t| !t.legacy && t.prepare == Some(AckStatus::Accepted) && t.go != Some(AckStatus::Accepted));
                if now + self.plan.guard >= switch_at && self.is_hard() && unready {
                    self.call_off(now, Outcome::Cancelled(CancelReason::NoAnswer), false);
                    return self.tick(now, rtt, heard);
                }
                if now >= switch_at {
                    let follow = self.count(|t| t.go == Some(AckStatus::Accepted)) + self.legacy().len() * usize::from(self.is_hard());
                    if follow == 0 {
                        self.call_off(now, Outcome::Cancelled(CancelReason::NoAnswer), false);
                        return self.tick(now, rtt, heard);
                    }
                    actions.push(Action::Switch);
                    self.stage = Stage::Confirming;
                    self.confirm_until = Some(now + self.plan.confirm);
                    self.reset_rounds();
                } else {
                    self.send_go(now, &rtt, &mut actions, &mut burst);
                }
            }
            Stage::Confirming => {
                let until = self.confirm_until.expect("confirming change has a deadline");
                let waiting: Vec<String> = self
                    .targets
                    .iter()
                    .filter(|(_, t)| t.prepare == Some(AckStatus::Accepted) && t.confirm.is_none())
                    .map(|(p, _)| p.clone())
                    .collect();
                let confirmed = !self.confirmed().is_empty();
                let legacy_heard = heard && self.is_hard() && !self.legacy().is_empty();
                // Save with the first confirmation, as the nodes do, so a restart agrees with them.
                if (confirmed || legacy_heard) && !self.saved {
                    self.saved = true;
                    actions.push(Action::Keep);
                }
                if (waiting.is_empty() && confirmed) || (now >= until && (confirmed || legacy_heard)) {
                    self.stage = Stage::Done(Outcome::Kept);
                } else if now >= until {
                    self.call_off(now, Outcome::Reverted, true);
                    return self.tick(now, rtt, heard);
                } else {
                    for peer in waiting {
                        let target = self.targets.get_mut(&peer).expect("target");
                        if Self::due(target, now, round, &mut burst) {
                            actions.push(Action::Send(peer, Message::Confirm { id }));
                        }
                    }
                }
            }
            Stage::Cancelling { until, outcome, revert } => {
                // Older hubs never acknowledge.
                let open: Vec<String> = self.holders().filter(|(_, t)| !t.legacy && t.cancel.is_none()).map(|(p, _)| p.clone()).collect();
                // After the switch everyone goes back together at `until`, so a relay that went
                // back early cannot cut off the nodes behind it; before it, nobody moved.
                if (open.is_empty() && !revert) || now >= until {
                    if revert {
                        actions.push(Action::Revert);
                    }
                    self.stage = Stage::Done(outcome);
                } else if !revert || now + self.plan.guard < until {
                    let left = until.saturating_duration_since(now);
                    for peer in open {
                        let lead = left.saturating_sub((rtt(&peer) / 2).min(Duration::from_secs(2)));
                        let in_ms = if revert { u32::try_from(lead.as_millis()).unwrap_or(u32::MAX) } else { 0 };
                        let target = self.targets.get_mut(&peer).expect("target");
                        if Self::due(target, now, round, &mut burst) {
                            actions.push(Action::Send(peer, Message::Cancel { id, in_ms }));
                        }
                    }
                }
            }
            Stage::Done(_) => {}
        }
        actions
    }

    fn send_go(&mut self, now: Instant, rtt: &impl Fn(&str) -> Duration, actions: &mut Vec<Action>, burst: &mut usize) {
        let switch_at = self.switch_at.expect("scheduled change has a time");
        if now + self.plan.guard >= switch_at {
            return;
        }
        let left = switch_at - now;
        let confirm_ms = u32::try_from(self.plan.node_confirm().as_millis()).unwrap_or(u32::MAX);
        let (id, round, hard) = (self.id, self.plan.round, self.is_hard());
        for (peer, target) in &mut self.targets {
            // Late rather than early: a relay that moves first strands the nodes behind it.
            let lead = left.saturating_sub((rtt(peer) / 2).min(Duration::from_secs(2)));
            if target.legacy {
                if hard && lead <= LEGACY_MAX_LEAD && Self::due(target, now, round, burst) {
                    let secs = u16::try_from(lead.as_millis().div_ceil(1000)).unwrap_or(u16::MAX);
                    actions.push(Action::SendLegacy(peer.clone(), secs));
                }
            } else if target.prepare == Some(AckStatus::Accepted) && target.go.is_none() && Self::due(target, now, round, burst) {
                let in_ms = u32::try_from(lead.as_millis()).unwrap_or(u32::MAX);
                actions.push(Action::Send(peer.clone(), Message::Go { id, in_ms, confirm_ms }));
            }
        }
    }
}

/* ── a node ── */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FollowState {
    Idle,
    Prepared { id: u32, next: BandConfig, previous: BandConfig, since: Instant },
    Scheduled { id: u32, next: BandConfig, previous: BandConfig, at: Instant, confirm: Duration },
    Switched { id: u32, next: BandConfig, previous: BandConfig, since: Instant, until: Instant },
    /// Called off after the switch: back to `previous` at `at`, with every other node.
    Reverting { id: u32, next: BandConfig, previous: BandConfig, at: Instant },
}

/// What a node should do now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeAction {
    Reply(Message),
    /// Switch to these settings, not saved yet.
    Switch(BandConfig),
    /// Save these settings: the change is kept.
    Keep(BandConfig),
    /// Go back to these settings.
    Revert(BandConfig),
}

/// A node's side: the change it holds and the ones it has finished.
#[derive(Clone, Debug)]
pub struct Follower {
    state: FollowState,
    finished: VecDeque<u32>,
    /// The last change kept and the settings before it, in case the admin calls it off.
    kept: Option<(u32, BandConfig)>,
}

impl Default for Follower {
    fn default() -> Self {
        Self { state: FollowState::Idle, finished: VecDeque::new(), kept: None }
    }
}

fn ack(id: u32, phase: Phase, status: AckStatus, tx_power: Option<u8>) -> NodeAction {
    NodeAction::Reply(Message::Ack { id, phase, status, tx_power })
}

impl Follower {
    fn finish(&mut self, id: u32) {
        self.state = FollowState::Idle;
        self.finished.push_back(id);
        while self.finished.len() > 16 {
            self.finished.pop_front();
        }
    }

    /// The change being followed, if any: its id, settings and whether it has switched.
    pub fn current(&self) -> Option<(u32, BandConfig, bool)> {
        match self.state {
            FollowState::Idle => None,
            FollowState::Prepared { id, next, .. } | FollowState::Scheduled { id, next, .. } => Some((id, next, false)),
            FollowState::Switched { id, next, .. } | FollowState::Reverting { id, next, .. } => Some((id, next, true)),
        }
    }

    /// Time left until this node switches, if a switch is scheduled.
    pub fn switch_in(&self, now: Instant) -> Option<Duration> {
        match self.state {
            FollowState::Scheduled { at, .. } => Some(at.saturating_duration_since(now)),
            _ => None,
        }
    }

    /// A message from our admin. `check` returns the settings this board would run with the
    /// change laid over its own, or None if it cannot.
    pub fn on_message(&mut self, now: Instant, message: Message, current: BandConfig, check: impl Fn(&BandConfig) -> Option<BandConfig>) -> Vec<NodeAction> {
        match message {
            Message::Prepare { id, mask, config } => {
                if self.finished.contains(&id) {
                    return vec![ack(id, Phase::Prepare, AckStatus::Accepted, None)];
                }
                match self.state {
                    FollowState::Prepared { id: held, next, .. } | FollowState::Scheduled { id: held, next, .. } if held == id => {
                        vec![ack(id, Phase::Prepare, AckStatus::Accepted, Some(next.tx_power))]
                    }
                    // The admin runs one change at a time: a copy now is stale.
                    FollowState::Switched { .. } | FollowState::Reverting { .. } => Vec::new(),
                    _ => match check(&overlay(&current, &config, mask)) {
                        Some(next) => {
                            if let FollowState::Prepared { id: old, .. } | FollowState::Scheduled { id: old, .. } = self.state {
                                self.finish(old);
                            }
                            self.kept = None;
                            self.state = FollowState::Prepared { id, next, previous: current, since: now };
                            vec![ack(id, Phase::Prepare, AckStatus::Accepted, Some(next.tx_power))]
                        }
                        None => vec![ack(id, Phase::Prepare, AckStatus::Refused, None)],
                    },
                }
            }
            Message::Go { id, in_ms, confirm_ms } => match self.state {
                FollowState::Prepared { id: held, next, previous, .. } if held == id => {
                    let at = now + Duration::from_millis(u64::from(in_ms)).min(MAX_LEAD);
                    let confirm = Duration::from_millis(u64::from(confirm_ms)).clamp(Duration::from_secs(30), Duration::from_secs(600));
                    self.state = FollowState::Scheduled { id, next, previous, at, confirm };
                    vec![ack(id, Phase::Go, AckStatus::Accepted, None)]
                }
                // A later copy keeps the first schedule.
                FollowState::Scheduled { id: held, .. } | FollowState::Switched { id: held, .. } | FollowState::Reverting { id: held, .. } if held == id => {
                    vec![ack(id, Phase::Go, AckStatus::Accepted, None)]
                }
                _ if self.finished.contains(&id) => vec![ack(id, Phase::Go, AckStatus::Accepted, None)],
                _ => vec![ack(id, Phase::Go, AckStatus::Unknown, None)],
            },
            Message::Confirm { id } => match self.state {
                FollowState::Switched { id: held, next, previous, .. } if held == id => {
                    self.finish(id);
                    self.kept = Some((id, previous));
                    vec![NodeAction::Keep(next), ack(id, Phase::Confirm, AckStatus::Accepted, None)]
                }
                _ if self.finished.contains(&id) => vec![ack(id, Phase::Confirm, AckStatus::Accepted, None)],
                _ => Vec::new(),
            },
            Message::Cancel { id, in_ms } => {
                let at = now + Duration::from_millis(u64::from(in_ms)).min(MAX_LEAD);
                match self.state {
                    FollowState::Prepared { id: held, .. } | FollowState::Scheduled { id: held, .. } if held == id => self.finish(id),
                    FollowState::Switched { id: held, next, previous, .. } if held == id => {
                        self.state = FollowState::Reverting { id, next, previous, at };
                    }
                    FollowState::Idle => {
                        if let Some((kept, previous)) = self.kept.take() {
                            if kept == id {
                                self.state = FollowState::Reverting { id, next: previous, previous, at };
                            } else {
                                self.kept = Some((kept, previous));
                            }
                        }
                    }
                    // A later copy keeps the first time.
                    _ => {}
                }
                vec![ack(id, Phase::Cancel, AckStatus::Accepted, None)]
            }
            Message::Ack { .. } => Vec::new(),
        }
    }

    /// `admin_heard`: when a packet from our admin last arrived over its link. Heard after the
    /// switch, the admin is on the new settings too, which counts as a confirmation.
    pub fn tick(&mut self, now: Instant, admin_heard: Option<Instant>) -> Vec<NodeAction> {
        match self.state {
            FollowState::Prepared { id, since, .. } if now.duration_since(since) >= PREPARED_LIFE => {
                self.finish(id);
                Vec::new()
            }
            FollowState::Scheduled { id, next, previous, at, confirm } if now >= at => {
                self.state = FollowState::Switched { id, next, previous, since: now, until: now + confirm };
                vec![NodeAction::Switch(next)]
            }
            FollowState::Switched { id, next, previous, since, until } if now >= until => {
                self.finish(id);
                if admin_heard.is_some_and(|heard| heard > since) {
                    self.kept = Some((id, previous));
                    vec![NodeAction::Keep(next)]
                } else {
                    vec![NodeAction::Revert(previous)]
                }
            }
            FollowState::Reverting { id, previous, at, .. } if now >= at => {
                self.finish(id);
                vec![NodeAction::Revert(previous)]
            }
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests;
