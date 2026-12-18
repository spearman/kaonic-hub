use super::*;

const R09: Configured = Configured { tx_power: 18, cca_threshold: -80, lna_bypass: false, can_bypass: true, legal_cca_max: None, required_snr_db: 7 };
const R30_868: Configured = Configured { tx_power: 10, cca_threshold: -80, lna_bypass: false, can_bypass: false, legal_cca_max: Some(-79), required_snr_db: 7 };

fn on() -> Settings {
    let mut settings = Settings { enabled: true, ..Settings::default() };
    settings.power.enabled = false;
    settings
}

/// Feeds a sample every 2 s; `traffic` gives (sent, dropped, heard) for each interval.
struct Feed {
    band: Band,
    at: Instant,
    sample: Sample,
    decisions: Vec<Decision>,
}

impl Feed {
    fn new(settings: Settings, configured: Configured) -> Self {
        let at = Instant::now();
        let (band, decisions) = Band::new(settings, configured, at);
        Self { band, at, sample: Sample { at, ed_dbm: None, idle: true, tx_frames: 0, tx_dropped: 0, rx_frames: 0, neighbours: Vec::new(), talking: false }, decisions }
    }

    fn run(&mut self, seconds: u64, ed: Option<i32>, idle: bool, (sent, dropped, heard): (u64, u64, u64)) {
        for _ in 0..seconds / 2 {
            self.at += Duration::from_secs(2);
            self.sample = Sample {
                at: self.at,
                ed_dbm: ed,
                idle,
                tx_frames: self.sample.tx_frames + sent,
                tx_dropped: self.sample.tx_dropped + dropped,
                rx_frames: self.sample.rx_frames + heard,
                neighbours: Vec::new(),
                talking: false,
            };
            let decisions = self.band.observe(&self.sample);
            self.decisions.extend(decisions);
        }
    }

    fn threshold(&self) -> i8 {
        self.band.targets().cca_threshold
    }

    fn changes(&self, reason: Reason) -> usize {
        self.decisions.iter().filter(|d| d.outcome == Outcome::Changed && d.reason == reason).count()
    }
}

#[test]
fn off_it_changes_nothing() {
    let mut feed = Feed::new(Settings::default(), R09);
    feed.run(120, Some(-60), true, (10, 8, 0));
    assert_eq!(feed.band.targets(), Targets { tx_power: 18, cca_threshold: -80, lna_bypass: false });
    assert!(feed.decisions.is_empty());
}

#[test]
fn it_starts_from_the_configured_values_and_waits_for_the_noise_floor() {
    let mut feed = Feed::new(on(), R30_868);
    assert_eq!(feed.threshold(), -80);
    feed.run(10, Some(-107), true, (0, 0, 0));
    assert_eq!(feed.threshold(), -80, "five readings are not enough");
    assert_eq!(feed.decisions.iter().filter(|d| d.reason == Reason::Measuring).count(), 1, "noted once");
}

#[test]
fn a_quiet_channel_lowers_the_threshold_down_to_its_floor() {
    let mut feed = Feed::new(on(), R30_868);
    feed.run(60, Some(-107), true, (0, 0, 0));
    assert_eq!(feed.threshold(), -95, "noise + 10 would be −97; −95 is the lowest");
}

#[test]
fn the_868_band_never_goes_above_its_legal_limit() {
    let mut feed = Feed::new(on(), R30_868);
    feed.run(600, Some(-75), true, (10, 10, 0));
    assert_eq!(feed.threshold(), -79);
}

/// The first r09 recording: idle around −86 dBm, then readings of −77 dBm with most frames
/// dropped and nothing heard. The fixed −80 dBm threshold left it unable to send.
#[test]
fn an_r09_whose_channel_reads_above_the_fixed_threshold_gets_its_frames_out() {
    let mut feed = Feed::new(on(), R09);
    feed.run(60, Some(-86), true, (2, 0, 1));
    assert_eq!(feed.threshold(), -76, "noise + 10, followed 2 dB at a time");
    feed.run(30, Some(-77), true, (20, 12, 0));
    assert!(feed.threshold() >= -67, "starved: raised at once, got {}", feed.threshold());
    assert!(feed.changes(Reason::Starved) >= 1);
    assert!(feed.threshold() <= -65, "never above the cap");
}

#[test]
fn readings_taken_around_frames_are_not_noise() {
    let mut feed = Feed::new(on(), R30_868);
    feed.run(60, Some(-30), false, (5, 0, 5));
    assert_eq!(feed.band.readings(), 0);
    assert_eq!(feed.threshold(), -80);
}

#[test]
fn without_readings_it_goes_back_to_the_configured_threshold() {
    let mut feed = Feed::new(on(), R30_868);
    feed.run(60, Some(-107), true, (0, 0, 0));
    assert_ne!(feed.threshold(), -80);
    feed.run(70, None, true, (0, 0, 0));
    assert_eq!(feed.threshold(), -80);
    assert_eq!(feed.changes(Reason::NoReadings), 1);
}

#[test]
fn the_extra_margin_eases_off_once_frames_go_out() {
    let mut feed = Feed::new(on(), R09);
    feed.run(60, Some(-86), true, (2, 0, 1));
    feed.run(20, Some(-86), true, (20, 15, 0));
    let starved = feed.threshold();
    assert!(starved > -76);
    feed.run(600, Some(-86), true, (5, 0, 3));
    assert_eq!(feed.threshold(), -76, "back to noise + 10");
    assert!(feed.changes(Reason::Recovered) >= 1);
}

#[test]
fn changes_stop_at_the_budget_and_the_hold_is_recorded_once_a_minute() {
    let settings = Settings { max_changes_per_min: 1, ..on() };
    let mut feed = Feed::new(settings, R09);
    feed.run(30, Some(-86), true, (2, 0, 1));
    feed.run(30, Some(-60), true, (20, 20, 0));
    let held = feed.decisions.iter().filter(|d| d.outcome == Outcome::Held && d.reason == Reason::Budget).count();
    let changed = feed.decisions.iter().filter(|d| d.outcome == Outcome::Changed).count();
    assert!(changed <= 1 + 1, "one a minute over the minute that ran, got {changed}");
    assert_eq!(held, 1);
}

#[test]
fn the_bypass_is_offered_only_where_the_front_end_can_switch_it() {
    let (r09, decisions) = Band::new(on(), R09, Instant::now());
    assert!(r09.targets().lna_bypass);
    assert_eq!(decisions[0].reason, Reason::StrongSignals);
    let (r30, decisions) = Band::new(on(), R30_868, Instant::now());
    assert!(!r30.targets().lna_bypass);
    assert!(decisions.is_empty());
    let (off, _) = Band::new(Settings { bypass: false, ..on() }, R09, Instant::now());
    assert!(!off.targets().lna_bypass);
}

#[test]
fn tx_power_stays_at_the_configured_value() {
    let mut feed = Feed::new(on(), R09);
    feed.run(300, Some(-86), true, (10, 0, 10));
    assert_eq!(feed.band.targets().tx_power, 18);
}

#[test]
fn a_driver_found_on_other_values_is_put_back() {
    let (band, _) = Band::new(on(), R09, Instant::now());
    let decisions = band.restored(Targets { tx_power: 18, cca_threshold: -80, lna_bypass: false });
    assert_eq!(decisions.len(), 1);
    assert_eq!((decisions[0].part, decisions[0].reason), (Part::Bypass, Reason::Restored));
}

/* ── TX power ── */

/// Neighbours as path losses: one hears this node at `power + offset` dBm, over a −100 dBm
/// noise floor; the modulation needs 7 dB, so the margin is `power + offset + 93`.
struct Air {
    band: Band,
    at: Instant,
    /// (id, offset, reports, hears us)
    neighbours: Vec<(&'static str, i32, bool, bool)>,
    talking: bool,
    decisions: Vec<Decision>,
}

impl Air {
    fn new(neighbours: &[(&'static str, i32)]) -> Self {
        let mut settings = Settings { enabled: true, ..Settings::default() };
        settings.cca.enabled = false;
        let at = Instant::now();
        let (band, decisions) = Band::new(settings, R09, at);
        Self { band, at, neighbours: neighbours.iter().map(|(id, offset)| (*id, *offset, true, true)).collect(), talking: false, decisions }
    }

    fn power(&self) -> u8 {
        self.band.targets().tx_power
    }

    /// Runs for `seconds`; each neighbour reports every tick on a frame heard a second earlier,
    /// at the power then.
    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds / 2 {
            let before = self.power();
            self.at += Duration::from_secs(2);
            let neighbours = self
                .neighbours
                .iter()
                .map(|(id, offset, reports, hears)| Neighbour {
                    id: (*id).to_owned(),
                    heard_ago: Duration::from_secs(1),
                    report: reports.then_some(Report {
                        age: Duration::from_millis(500),
                        rssi_dbm: hears.then_some(i32::from(before) + offset),
                        noise_dbm: Some(-100),
                        heard_us_ago: Some(Duration::from_secs(1)),
                    }),
                })
                .collect();
            let sample = Sample { at: self.at, ed_dbm: None, idle: false, tx_frames: 0, tx_dropped: 0, rx_frames: 0, neighbours, talking: self.talking };
            let decisions = self.band.observe(&sample);
            self.decisions.extend(decisions);
        }
    }

    fn reasons(&self) -> Vec<Reason> {
        self.decisions.iter().filter(|d| d.part == Part::Power && d.outcome == Outcome::Changed).map(|d| d.reason).collect()
    }
}

#[test]
fn a_close_neighbour_never_pulls_the_power_below_what_a_far_one_needs() {
    // At the configured 18 the far one has 16 dB of margin: inside the band, so no step down.
    let mut air = Air::new(&[("near", -30), ("far", -95)]);
    air.run(1200);
    assert_eq!(air.power(), 18);
    assert!(air.reasons().is_empty());
}

#[test]
fn with_room_everywhere_it_steps_down_slowly_to_where_the_weakest_still_has_room() {
    let mut air = Air::new(&[("a", -60), ("b", -70)]);
    air.run(60);
    assert_eq!(air.power(), 18, "no step down in the first minute after a neighbour appears");
    air.run(120);
    let early = air.power();
    assert!(early >= 18 - 4, "at most one step per 30 s, got {early}");
    air.run(1800);
    // b's margin is power + 23: it stops above 20 dB, at 18 − 0 … power 5 is the lowest.
    assert_eq!(air.power(), 5, "b keeps 28 dB even at the lowest power");
    assert!(air.reasons().iter().all(|reason| *reason == Reason::MarginHigh));
}

#[test]
fn it_stops_where_the_weakest_neighbour_would_have_too_little_room() {
    // Margin = power + offset + 93; with −88 it is power + 5: room above 20 dB until power 15.
    let mut air = Air::new(&[("edge", -88)]);
    air.run(1800);
    assert_eq!(air.power(), 15);
}

#[test]
fn a_neighbour_that_stops_reporting_sends_the_power_back_up_at_once() {
    let mut air = Air::new(&[("a", -60)]);
    air.run(900);
    assert!(air.power() < 18);
    air.neighbours[0].2 = false;
    air.run(32);
    assert_eq!(air.power(), 18);
    assert_eq!(air.reasons().last(), Some(&Reason::ReportMissing));
}

#[test]
fn after_going_back_up_for_safety_it_waits_a_minute_before_stepping_down_again() {
    let mut air = Air::new(&[("a", -60)]);
    air.run(900);
    air.neighbours[0].2 = false;
    air.run(2);
    assert_eq!(air.power(), 18, "back up on the first tick without a report");
    air.neighbours[0].2 = true;
    air.run(56);
    assert_eq!(air.power(), 18, "held for a minute after the jump");
    air.run(30);
    assert!(air.power() < 18);
}

#[test]
fn a_neighbour_that_no_longer_hears_this_node_sends_the_power_back_up() {
    let mut air = Air::new(&[("a", -60)]);
    air.run(900);
    assert!(air.power() < 18);
    air.neighbours[0].3 = false;
    air.run(2);
    assert_eq!(air.power(), 18);
}

#[test]
fn a_step_that_hurts_a_neighbour_is_undone_and_not_tried_again_soon() {
    let mut air = Air::new(&[("a", -80)]);
    air.run(600);
    let low = air.power();
    assert!(low < 18);
    // The neighbour fades: at this power its margin falls below 12 dB during the watch.
    air.neighbours[0].1 = -100;
    air.run(40);
    let rollback = air.decisions.iter().find(|d| d.reason == Reason::Rollback).expect("a rollback");
    let floor = rollback.to.expect("its power") as u8;
    air.neighbours[0].1 = -80;
    for _ in 0..150 {
        air.run(2);
        assert!(air.power() >= floor, "the floor holds for ten minutes");
    }
}

#[test]
fn a_low_margin_steps_up() {
    let mut air = Air::new(&[("a", -60)]);
    air.run(900);
    let low = air.power();
    air.neighbours[0].1 = -60 - 30;
    air.run(4);
    assert!(air.power() > low);
    assert!(air.reasons().contains(&Reason::MarginLow));
}

#[test]
fn alone_it_keeps_the_configured_power_and_returns_to_it() {
    let mut alone = Air::new(&[]);
    alone.run(600);
    assert_eq!(alone.power(), 18);
    assert!(alone.reasons().is_empty());

    let mut air = Air::new(&[("a", -60)]);
    air.run(900);
    assert!(air.power() < 18);
    air.neighbours.clear();
    air.run(20);
    assert!(air.power() < 18, "not before the alone time");
    air.run(20);
    assert_eq!(air.power(), 18);
    assert_eq!(air.reasons().last(), Some(&Reason::NoNeighbours));
}

#[test]
fn a_new_neighbour_brings_the_power_back_up() {
    let mut air = Air::new(&[("a", -60)]);
    air.run(900);
    assert!(air.power() < 18);
    air.neighbours.push(("new", -60, false, false));
    air.run(2);
    assert_eq!(air.power(), 18);
    assert_eq!(air.reasons().last(), Some(&Reason::NewNeighbour));
}

#[test]
fn no_step_down_while_voice_is_on_the_air() {
    let mut air = Air::new(&[("a", -60)]);
    air.talking = true;
    air.run(600);
    assert_eq!(air.power(), 18);
    assert!(air.decisions.iter().any(|d| d.outcome == Outcome::Held && d.reason == Reason::Talking));
}
