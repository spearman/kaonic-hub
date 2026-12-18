use super::*;
use crate::radio_config::Cca;

fn sample() -> BandConfig {
    BandConfig::default_for(true)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

const OFDM: Modulation = Modulation::Ofdm { mcs: 6, opt: 0 };

fn small_plan() -> Plan {
    Plan { prepare: ms(8_000), go: ms(5_000), round: ms(1_000), guard: ms(500), confirm: ms(60_000) }
}

fn sends(actions: &[Action]) -> Vec<(&str, &Message)> {
    actions.iter().filter_map(|action| if let Action::Send(peer, message) = action { Some((peer.as_str(), message)) } else { None }).collect()
}

#[test]
fn messages_round_trip_and_bad_ones_are_dropped() {
    let config = BandConfig { channel: 3, ..sample() };
    for message in [
        Message::Prepare { id: 7, mask: CHANNEL | TX_POWER, config },
        Message::Go { id: 7, in_ms: 12_345, confirm_ms: 90_000 },
        Message::Confirm { id: 7 },
        Message::Cancel { id: 7, in_ms: 3_000 },
        Message::Ack { id: 7, phase: Phase::Prepare, status: AckStatus::Refused, tx_power: None },
        Message::Ack { id: 7, phase: Phase::Go, status: AckStatus::Unknown, tx_power: Some(20) },
    ] {
        let bytes = message.encode();
        assert_eq!(Message::decode(&bytes), Some(message));
        for cut in 0..bytes.len().min(14) {
            assert_eq!(Message::decode(&bytes[..cut]), None, "{message:?} cut at {cut}");
        }
    }
    // A field this hub does not know is refused, not half-applied.
    let mut unknown = Message::Prepare { id: 1, mask: CHANNEL, config }.encode();
    unknown[8] = 0x80;
    assert_eq!(Message::decode(&unknown), None);
    assert_eq!(Message::decode(&crate::radio_config::encode_switch(10, &sample())), None);
    assert_eq!(crate::radio_config::decode_switch(&Message::Confirm { id: 1 }.encode()), None);
    let mut bad_status = Message::Ack { id: 1, phase: Phase::Go, status: AckStatus::Accepted, tx_power: None }.encode();
    bad_status[9] = 9;
    assert_eq!(Message::decode(&bad_status), None);
}

#[test]
fn only_changed_fields_go_and_a_hard_change_sends_the_whole_link() {
    let now = sample();
    let louder = BandConfig { tx_power: 14, ..now };
    assert_eq!(mask(&now, &now), 0);
    assert_eq!(mask(&now, &louder), TX_POWER);
    assert!(!is_hard(TX_POWER | CCA | FRONTEND));
    let node = BandConfig { cca: Cca { threshold_dbm: -70, ..now.cca }, ..now };
    let applied = overlay(&node, &louder, TX_POWER);
    assert_eq!((applied.tx_power, applied.cca), (14, node.cca), "the node keeps its own CCA");
    assert_eq!(overlay(&node, &louder, 0), node);
    let moved = BandConfig { channel: 2, ..now };
    assert_eq!(mask(&now, &moved), LINK);
    // A node on another base frequency lands on the admin's centre, not its own plus the step.
    let other_base = BandConfig { frequency_hz: now.frequency_hz - 200_000, channel: now.channel + 1, ..now };
    assert_eq!(overlay(&other_base, &moved, mask(&now, &moved)).centre_hz(), moved.centre_hz());
}

#[test]
fn the_plan_scales_and_refuses_what_cannot_fit() {
    let slow = Modulation::Fsk { srate: 0, midx: 3, mord: 0, bt: 0, fec: true, dw: true, preamble: 8 };
    let rtt = ms(300);
    let one = plan(1, rtt, OFDM, OFDM, false, false).unwrap();
    assert_eq!((one.prepare, one.go, one.confirm), (ms(8_000), ms(5_000), ms(60_000)));
    let quick = plan(1, rtt, OFDM, OFDM, true, false).unwrap();
    assert!(quick.prepare + quick.go <= ms(5_000), "{quick:?}");
    let mut last = Duration::ZERO;
    for nodes in [1, 10, 100, 256] {
        let p = plan(nodes, ms(3_000), OFDM, OFDM, false, false).unwrap();
        assert!(p.go >= p.round * 3 + p.guard && p.prepare >= p.round * 3);
        assert!(p.prepare + p.go >= last, "grows with the mesh");
        last = p.prepare + p.go;
    }
    // Slower target modulation: longer confirmation.
    assert!(plan(100, rtt, OFDM, slow, false, false).unwrap().confirm > plan(100, rtt, OFDM, OFDM, false, false).unwrap().confirm);
    assert!(plan(256, ms(3_000), OFDM, OFDM, false, false).is_ok(), "the largest allowlist fits on OFDM");
    assert_eq!(plan(256, ms(3_000), slow, slow, false, false), Err(PlanError::TooMany));
    assert_eq!(plan(200, ms(3_000), slow, slow, false, true), Err(PlanError::TooManyForOlderHubs));
    assert!(plan(0, Duration::ZERO, Modulation::Off, Modulation::Off, false, false).is_ok());
    assert!(bit_rate_bps(OFDM) > bit_rate_bps(slow));
    for index in 0..8 {
        assert!(bit_rate_bps(Modulation::Qpsk { fchip: index, mode: index }) > 0);
        assert!(bit_rate_bps(Modulation::Fsk { srate: index, midx: 0, mord: 0, bt: 0, fec: false, dw: true, preamble: 8 }) > 0);
    }
}

fn change(next: BandConfig, targets: &[(&str, bool)], start: Instant) -> Change {
    Change::new(42, sample(), next, targets.iter().map(|(p, l)| (p.to_string(), *l)), small_plan(), start)
}

fn zero(_: &str) -> Duration {
    Duration::ZERO
}

#[test]
fn a_hard_change_prepares_goes_switches_and_keeps_on_confirmation() {
    let t = Instant::now();
    let next = BandConfig { channel: 12, ..sample() };
    let mut change = change(next, &[("a", false), ("b", false)], t);
    let first = change.tick(t, zero, false);
    assert_eq!(sends(&first).len(), 2);
    assert!(matches!(sends(&first)[0].1, Message::Prepare { id: 42, mask: LINK, .. }));
    assert!(change.tick(t + ms(500), zero, false).is_empty(), "not again within a round");
    assert_eq!(sends(&change.tick(t + ms(1_000), zero, false)).len(), 2, "resent to nodes that did not answer");
    change.ack("a", 42, Phase::Prepare, AckStatus::Accepted, Some(10));
    assert!(!change.ack("a", 41, Phase::Prepare, AckStatus::Accepted, None), "another change");
    assert!(!change.ack("x", 42, Phase::Prepare, AckStatus::Accepted, None), "a stranger");
    change.ack("b", 42, Phase::Prepare, AckStatus::Accepted, Some(10));
    // Everyone answered: GO at once, no need to wait out the prepare window.
    let go = change.tick(t + ms(1_200), |p| if p == "b" { ms(2_000) } else { Duration::ZERO }, false);
    assert_eq!(change.stage, Stage::Scheduled);
    let go = sends(&go);
    assert_eq!(go[0], ("a", &Message::Go { id: 42, in_ms: 5_000, confirm_ms: 61_500 }));
    assert_eq!(go[1], ("b", &Message::Go { id: 42, in_ms: 4_000, confirm_ms: 61_500 }), "less half the round trip");
    change.ack("a", 42, Phase::Go, AckStatus::Accepted, None);
    let again = change.tick(t + ms(2_200), zero, false);
    assert_eq!(sends(&again).iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec!["b"]);
    change.ack("b", 42, Phase::Go, AckStatus::Accepted, None);
    assert!(change.tick(t + ms(5_900), zero, false).is_empty(), "nothing within the guard");
    assert_eq!(change.tick(t + ms(6_200), zero, false), vec![Action::Switch]);
    assert_eq!(change.stage, Stage::Confirming);
    assert_eq!(sends(&change.tick(t + ms(6_300), zero, false)).len(), 2);
    change.ack("a", 42, Phase::Confirm, AckStatus::Accepted, None);
    change.ack("b", 42, Phase::Confirm, AckStatus::Accepted, None);
    assert_eq!(change.tick(t + ms(7_000), zero, false), vec![Action::Keep]);
    assert_eq!(change.stage, Stage::Done(Outcome::Kept));
}

#[test]
fn a_refusal_or_silence_calls_a_hard_change_off_before_anyone_moves() {
    let t = Instant::now();
    let next = BandConfig { channel: 12, ..sample() };
    let mut refused = change(next, &[("a", false), ("b", false)], t);
    refused.tick(t, zero, false);
    refused.ack("a", 42, Phase::Prepare, AckStatus::Accepted, None);
    refused.ack("b", 42, Phase::Prepare, AckStatus::Refused, None);
    refused.ack("b", 42, Phase::Prepare, AckStatus::Accepted, None);
    let actions = refused.tick(t + ms(100), zero, false);
    assert!(matches!(refused.stage, Stage::Cancelling { outcome: Outcome::Cancelled(CancelReason::Refused), revert: false, .. }));
    assert!(!actions.contains(&Action::Switch));
    assert_eq!(sends(&actions).len(), 2, "both told to drop it");
    assert_eq!(sends(&refused.tick(t + ms(1_100), zero, false)).len(), 2, "until they acknowledge");
    refused.ack("a", 42, Phase::Cancel, AckStatus::Accepted, None);
    refused.ack("b", 42, Phase::Cancel, AckStatus::Accepted, None);
    refused.tick(t + ms(1_200), zero, false);
    assert_eq!(refused.stage, Stage::Done(Outcome::Cancelled(CancelReason::Refused)));

    // A node on this protocol that never answers holds a hard change back: it would be left behind.
    let mut silent = change(next, &[("a", false), ("b", false)], t);
    silent.tick(t, zero, false);
    silent.ack("a", 42, Phase::Prepare, AckStatus::Accepted, None);
    let actions = silent.tick(t + ms(8_000), zero, false);
    assert!(matches!(silent.stage, Stage::Cancelling { outcome: Outcome::Cancelled(CancelReason::NoAnswer), .. }));
    assert!(!actions.contains(&Action::Switch));
    silent.tick(t + ms(11_500), zero, false);
    assert_eq!(silent.stage, Stage::Done(Outcome::Cancelled(CancelReason::NoAnswer)), "gives up asking in the end");

    // Prepared but no GO was acknowledged: nobody is known to move, so neither does the admin.
    let mut no_go = change(next, &[("a", false)], t);
    no_go.tick(t, zero, false);
    no_go.ack("a", 42, Phase::Prepare, AckStatus::Accepted, None);
    no_go.tick(t + ms(100), zero, false);
    // Called off as GO stops going out, while there is still time before the switch.
    let actions = no_go.tick(t + ms(4_700), zero, false);
    assert!(matches!(no_go.stage, Stage::Cancelling { outcome: Outcome::Cancelled(CancelReason::NoAnswer), .. }));
    assert_eq!(sends(&actions), vec![("a", &Message::Cancel { id: 42, in_ms: 0 })]);
}

#[test]
fn a_soft_change_goes_ahead_without_the_nodes_that_refuse() {
    let t = Instant::now();
    let mut soft = change(BandConfig { tx_power: 20, ..sample() }, &[("a", false), ("b", false)], t);
    soft.tick(t, zero, false);
    soft.ack("a", 42, Phase::Prepare, AckStatus::Accepted, Some(20));
    soft.ack("b", 42, Phase::Prepare, AckStatus::Refused, None);
    soft.tick(t + ms(100), zero, false);
    assert_eq!(soft.stage, Stage::Scheduled);
    assert_eq!(soft.refused(), vec!["b"]);
}

#[test]
fn nobody_confirming_puts_the_admin_back_and_partial_confirmation_keeps() {
    let t = Instant::now();
    let next = BandConfig { channel: 12, ..sample() };
    let run = |confirm_a: bool| {
        let mut c = change(next, &[("a", false), ("b", false)], t);
        c.tick(t, zero, false);
        c.ack("a", 42, Phase::Prepare, AckStatus::Accepted, None);
        c.ack("b", 42, Phase::Prepare, AckStatus::Accepted, None);
        c.tick(t + ms(100), zero, false);
        c.ack("a", 42, Phase::Go, AckStatus::Accepted, None);
        c.ack("b", 42, Phase::Go, AckStatus::Accepted, None);
        // A confirmation before the switch does not count.
        assert!(c.ack("a", 42, Phase::Confirm, AckStatus::Accepted, None));
        assert!(c.confirmed().is_empty());
        assert_eq!(c.tick(t + ms(5_100), zero, false), vec![Action::Switch]);
        if confirm_a {
            c.ack("a", 42, Phase::Confirm, AckStatus::Accepted, None);
        }
        // Packets heard prove nothing on this protocol: only a confirmation keeps.
        let actions = c.tick(t + ms(65_100), zero, true);
        (c, actions)
    };
    let (mut alone, actions) = run(false);
    // CANCEL goes out on the new settings with a common time to go back; this device goes back
    // then too, even once every node has acknowledged, so a relay never moves first.
    assert!(matches!(alone.stage, Stage::Cancelling { outcome: Outcome::Reverted, revert: true, .. }));
    assert!(!actions.contains(&Action::Revert));
    assert_eq!(sends(&actions), vec![("a", &Message::Cancel { id: 42, in_ms: 3_500 }), ("b", &Message::Cancel { id: 42, in_ms: 3_500 })]);
    alone.ack("a", 42, Phase::Cancel, AckStatus::Accepted, None);
    alone.ack("b", 42, Phase::Cancel, AckStatus::Accepted, None);
    assert!(alone.tick(t + ms(65_300), zero, false).is_empty());
    assert_eq!(alone.tick(t + ms(68_600), zero, false), vec![Action::Revert]);
    assert_eq!(alone.stage, Stage::Done(Outcome::Reverted));
    let (partial, actions) = run(true);
    assert_eq!(partial.stage, Stage::Done(Outcome::Kept));
    assert!(actions.contains(&Action::Keep));
    assert_eq!(partial.confirmed(), vec!["a"]);
}

#[test]
fn older_hubs_get_krc1_in_the_last_minute_of_hard_changes_only() {
    let t = Instant::now();
    let plan = Plan { go: ms(70_000), ..small_plan() };
    let next = BandConfig { channel: 12, ..sample() };
    let mut c = Change::new(42, sample(), next, [("new".to_owned(), false), ("old".to_owned(), true), ("dev".to_owned(), true)], plan, t);
    assert_eq!(sends(&c.tick(t, zero, false)).len(), 3, "older hubs are asked too: a build may know the protocol");
    c.ack("new", 42, Phase::Prepare, AckStatus::Accepted, None);
    c.ack("dev", 42, Phase::Prepare, AckStatus::Accepted, None);
    let go = c.tick(t + ms(8_000), zero, false);
    assert_eq!(c.legacy(), vec!["old"]);
    assert!(!go.iter().any(|a| matches!(a, Action::SendLegacy(..))), "70 s is beyond what an old hub takes");
    let late = c.tick(t + ms(23_000), zero, false);
    assert!(late.contains(&Action::SendLegacy("old".into(), 55)), "{late:?}");
    // Older hubs alone still follow: the admin keeps if a packet is heard after the switch.
    let mut legacy_only = Change::new(43, sample(), next, [("old".to_owned(), true)], small_plan(), t);
    legacy_only.tick(t, zero, false);
    legacy_only.tick(t + ms(8_000), zero, false);
    assert_eq!(legacy_only.stage, Stage::Scheduled);
    assert_eq!(legacy_only.tick(t + ms(13_000), zero, false), vec![Action::Switch]);
    assert_eq!(legacy_only.tick(t + ms(73_000), zero, true), vec![Action::Keep]);
    // A soft change does not reach them (KRC1 would overwrite their own settings).
    let mut soft = Change::new(44, sample(), BandConfig { tx_power: 12, ..sample() }, [("old".to_owned(), true)], small_plan(), t);
    soft.tick(t, zero, false);
    soft.tick(t + ms(8_000), zero, false);
    assert_eq!(soft.stage, Stage::Done(Outcome::Cancelled(CancelReason::NoAnswer)));
}

#[test]
fn a_large_mesh_is_paced_not_burst() {
    let t = Instant::now();
    let peers: Vec<(String, bool)> = (0..20).map(|n| (format!("n{n:02}"), false)).collect();
    let mut c = Change::new(42, sample(), BandConfig { channel: 12, ..sample() }, peers, small_plan(), t);
    assert_eq!(sends(&c.tick(t, zero, false)).len(), BURST);
    assert_eq!(sends(&c.tick(t + ms(200), zero, false)).len(), BURST);
    assert_eq!(sends(&c.tick(t + ms(400), zero, false)).len(), 20 - 2 * BURST);
    assert!(c.tick(t + ms(600), zero, false).is_empty());
}

#[test]
fn a_cancel_before_the_switch_stops_it_and_after_reverts() {
    let t = Instant::now();
    let next = BandConfig { channel: 12, ..sample() };
    let mut c = change(next, &[("a", false)], t);
    c.tick(t, zero, false);
    c.ack("a", 42, Phase::Prepare, AckStatus::Accepted, None);
    c.tick(t + ms(100), zero, false);
    c.cancel();
    let actions = c.tick(t + ms(200), zero, false);
    assert!(matches!(c.stage, Stage::Cancelling { outcome: Outcome::Cancelled(CancelReason::Asked), revert: false, .. }));
    assert_eq!(sends(&actions), vec![("a", &Message::Cancel { id: 42, in_ms: 0 })]);
    c.ack("a", 42, Phase::Cancel, AckStatus::Accepted, None);
    assert!(c.tick(t + ms(300), zero, false).is_empty());
    assert_eq!(c.stage, Stage::Done(Outcome::Cancelled(CancelReason::Asked)));

    // Called off after the switch: CANCEL on the new settings, everyone back at the same time.
    let mut after = change(next, &[("a", false)], t);
    after.tick(t, zero, false);
    after.ack("a", 42, Phase::Prepare, AckStatus::Accepted, None);
    after.tick(t + ms(100), zero, false);
    after.ack("a", 42, Phase::Go, AckStatus::Accepted, None);
    assert_eq!(after.tick(t + ms(5_100), zero, false), vec![Action::Switch]);
    after.cancel();
    let actions = after.tick(t + ms(5_200), zero, false);
    assert_eq!(sends(&actions), vec![("a", &Message::Cancel { id: 42, in_ms: 3_500 })]);
    assert!(!actions.contains(&Action::Revert));
    after.ack("a", 42, Phase::Cancel, AckStatus::Accepted, None);
    assert!(after.tick(t + ms(5_300), zero, false).is_empty());
    assert_eq!(after.tick(t + ms(8_700), zero, false), vec![Action::Revert]);
    // Called off before any answer came back: the nodes may still hold the PREPARE.
    let mut early = change(next, &[("a", false), ("b", false)], t);
    early.tick(t, zero, false);
    early.cancel();
    assert_eq!(sends(&early.tick(t + ms(10), zero, false)).len(), 2);
}

fn accept_all(config: &BandConfig) -> Option<BandConfig> {
    Some(*config)
}

#[test]
fn a_node_follows_prepare_go_and_keeps_only_when_confirmed() {
    let t = Instant::now();
    let now = sample();
    let next = BandConfig { channel: 12, ..now };
    let mut node = Follower::default();
    let reply = node.on_message(t, Message::Prepare { id: 1, mask: LINK, config: next }, now, accept_all);
    assert_eq!(reply, vec![ack(1, Phase::Prepare, AckStatus::Accepted, Some(10))]);
    node.on_message(t, Message::Go { id: 1, in_ms: 3_000, confirm_ms: 60_000 }, now, accept_all);
    // A later copy keeps the first schedule.
    node.on_message(t + ms(1_000), Message::Go { id: 1, in_ms: 9_000, confirm_ms: 60_000 }, now, accept_all);
    assert_eq!(node.switch_in(t + ms(1_000)), Some(ms(2_000)));
    assert!(node.tick(t + ms(2_900), None).is_empty());
    assert_eq!(node.tick(t + ms(3_000), None), vec![NodeAction::Switch(next)]);
    let keep = node.on_message(t + ms(4_000), Message::Confirm { id: 1 }, next, accept_all);
    assert_eq!(keep, vec![NodeAction::Keep(next), ack(1, Phase::Confirm, AckStatus::Accepted, None)]);
    assert!(node.tick(t + ms(200_000), None).is_empty(), "kept: nothing left to revert");
    // Late copies of the finished change are answered, never acted on.
    assert_eq!(node.on_message(t + ms(5_000), Message::Prepare { id: 1, mask: LINK, config: next }, next, accept_all), vec![ack(1, Phase::Prepare, AckStatus::Accepted, None)]);
    assert_eq!(node.current(), None);
}

#[test]
fn a_node_goes_back_without_confirmation_or_on_cancel() {
    let t = Instant::now();
    let now = sample();
    let next = BandConfig { channel: 12, ..now };
    let mut node = Follower::default();
    node.on_message(t, Message::Prepare { id: 1, mask: LINK, config: next }, now, accept_all);
    node.on_message(t, Message::Go { id: 1, in_ms: 0, confirm_ms: 60_000 }, now, accept_all);
    assert_eq!(node.tick(t, None), vec![NodeAction::Switch(next)]);
    assert!(node.tick(t + ms(59_000), None).is_empty());
    assert_eq!(node.tick(t + ms(60_000), None), vec![NodeAction::Revert(now)]);

    // No CONFIRM came (say the admin restarted), but the admin is heard on the new settings:
    // that is as good as a confirmation.
    let mut heard = Follower::default();
    heard.on_message(t, Message::Prepare { id: 8, mask: LINK, config: next }, now, accept_all);
    heard.on_message(t, Message::Go { id: 8, in_ms: 0, confirm_ms: 60_000 }, now, accept_all);
    heard.tick(t, None);
    assert_eq!(heard.tick(t + ms(60_000), Some(t - ms(1))), vec![NodeAction::Revert(now)], "heard before the switch proves nothing");
    let mut heard = Follower::default();
    heard.on_message(t, Message::Prepare { id: 9, mask: LINK, config: next }, now, accept_all);
    heard.on_message(t, Message::Go { id: 9, in_ms: 0, confirm_ms: 60_000 }, now, accept_all);
    heard.tick(t, None);
    assert_eq!(heard.tick(t + ms(60_000), Some(t + ms(30_000))), vec![NodeAction::Keep(next)]);

    let mut cancelled = Follower::default();
    cancelled.on_message(t, Message::Prepare { id: 2, mask: LINK, config: next }, now, accept_all);
    cancelled.on_message(t, Message::Go { id: 2, in_ms: 0, confirm_ms: 60_000 }, now, accept_all);
    cancelled.tick(t, None);
    // Goes back at the time the admin gives, not on arrival.
    let back = cancelled.on_message(t + ms(1_000), Message::Cancel { id: 2, in_ms: 2_000 }, next, accept_all);
    assert_eq!(back, vec![ack(2, Phase::Cancel, AckStatus::Accepted, None)]);
    assert!(cancelled.tick(t + ms(2_900), None).is_empty());
    assert_eq!(cancelled.tick(t + ms(3_000), None), vec![NodeAction::Revert(now)]);

    let mut before = Follower::default();
    before.on_message(t, Message::Prepare { id: 3, mask: LINK, config: next }, now, accept_all);
    before.on_message(t, Message::Cancel { id: 3, in_ms: 0 }, now, accept_all);
    assert_eq!(before.current(), None);
    assert_eq!(before.on_message(t, Message::Go { id: 3, in_ms: 0, confirm_ms: 60_000 }, now, accept_all), vec![ack(3, Phase::Go, AckStatus::Accepted, None)]);
    assert!(before.tick(t + ms(10), None).is_empty(), "a cancelled change never switches");
}

#[test]
fn a_kept_change_called_off_afterwards_goes_back() {
    let t = Instant::now();
    let now = sample();
    let next = BandConfig { channel: 12, ..now };
    let mut node = Follower::default();
    node.on_message(t, Message::Prepare { id: 5, mask: LINK, config: next }, now, accept_all);
    node.on_message(t, Message::Go { id: 5, in_ms: 0, confirm_ms: 60_000 }, now, accept_all);
    node.tick(t, None);
    node.on_message(t, Message::Confirm { id: 5 }, next, accept_all);
    // Another node did not confirm and the admin called it off: this one goes back too.
    node.on_message(t + ms(1_000), Message::Cancel { id: 5, in_ms: 1_000 }, next, accept_all);
    assert_eq!(node.tick(t + ms(2_000), None), vec![NodeAction::Revert(now)]);
    // Only once, and only for that change.
    assert_eq!(node.on_message(t + ms(2_000), Message::Cancel { id: 5, in_ms: 1_000 }, now, accept_all), vec![ack(5, Phase::Cancel, AckStatus::Accepted, None)]);
    assert!(node.tick(t + ms(9_000), None).is_empty());
    let mut other = Follower::default();
    other.on_message(t, Message::Prepare { id: 6, mask: LINK, config: next }, now, accept_all);
    other.on_message(t, Message::Go { id: 6, in_ms: 0, confirm_ms: 60_000 }, now, accept_all);
    other.tick(t, None);
    other.on_message(t, Message::Confirm { id: 6 }, next, accept_all);
    other.on_message(t, Message::Cancel { id: 7, in_ms: 0 }, next, accept_all);
    assert!(other.tick(t + ms(10_000), None).is_empty(), "another change's CANCEL");
}

#[test]
fn a_node_refuses_what_its_board_cannot_take_and_forgets_stale_prepares() {
    let t = Instant::now();
    let now = sample();
    let next = BandConfig { channel: 12, ..now };
    let mut node = Follower::default();
    let refused = node.on_message(t, Message::Prepare { id: 1, mask: LINK, config: next }, now, |_| None);
    assert_eq!(refused, vec![ack(1, Phase::Prepare, AckStatus::Refused, None)]);
    assert_eq!(node.current(), None);
    // TX power over the board's limit is capped, and the capped value reported.
    let capped = node.on_message(t, Message::Prepare { id: 2, mask: TX_POWER, config: BandConfig { tx_power: 31, ..now } }, now, |c| Some(BandConfig { tx_power: c.tx_power.min(25), ..*c }));
    assert_eq!(capped, vec![ack(2, Phase::Prepare, AckStatus::Accepted, Some(25))]);
    // A GO for a change this node never prepared.
    assert_eq!(node.on_message(t, Message::Go { id: 9, in_ms: 0, confirm_ms: 0 }, now, accept_all), vec![ack(9, Phase::Go, AckStatus::Unknown, None)]);
    node.tick(t + PREPARED_LIFE, None);
    assert_eq!(node.current(), None, "a prepare without GO is forgotten");
    // A newer change replaces a prepared one; the older id is then ignored.
    node.on_message(t, Message::Prepare { id: 3, mask: LINK, config: next }, now, accept_all);
    node.on_message(t, Message::Prepare { id: 4, mask: LINK, config: next }, now, accept_all);
    assert_eq!(node.current().map(|c| c.0), Some(4));
    node.on_message(t, Message::Prepare { id: 3, mask: LINK, config: next }, now, accept_all);
    assert_eq!(node.current().map(|c| c.0), Some(4));
}
