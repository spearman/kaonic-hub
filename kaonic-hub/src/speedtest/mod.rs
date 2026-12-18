//! A speed test between this device and one node: how fast data gets there and back.
//!
//! The Kaonic Admin asks a node with the remote operation `speed_test_start`; the node opens
//! a server for that one test and answers with its port. Then one phase runs per direction:
//!
//! - `tcp`: one TCP connection over the mesh VPN, tunnel address to tunnel address.
//! - `udp`: datagrams over the mesh VPN, paced from half the radio's PHY rate, climbing fast
//!   while nearly everything arrives and settling just below the rate that loses.
//! - `radio`: the same pacing straight on the secure link (mux stream [`wire::STREAM`]), no
//!   IP and no VPN.
//!
//! The headline figure is the steady throughput, once the sender found its rate.
//!
//! `speed_test_stop` ends the test and answers with what the node measured. A node takes
//! part in one test at a time, and starts one at most every [`stats::EVERY`]. Either side
//! stops when anyone talks (push-to-talk), when the link goes or gets too slow, and at a
//! hard deadline. Test traffic is bulk link data, which the radio sends after voice and
//! control (announces, link upkeep).

pub mod engine;
pub mod session;
pub mod stats;
pub mod wire;
pub mod client;
pub mod server;

use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::app::App;
use crate::error::{ApiError, ApiResult};
use engine::Reason;
use stats::{Gate, RateControl, Refusal};

pub const MAX_DURATION_S: u32 = 30;
pub const DEFAULT_DURATION_S: u32 = 10;
/// Added to the test's duration for the hard deadline on both sides.
const DEADLINE_SLACK: Duration = Duration::from_secs(10);
/// Chosen UDP rates, kbit/s.
pub const MIN_RATE_KBPS: u32 = 8;
pub const MAX_RATE_KBPS: u32 = 5000;
/// When the radio's bit rate is unknown: where a paced test starts, kbit/s.
const FALLBACK_START_KBPS: f64 = 200.0;
/// A paced test starts at this share of the mesh radio's PHY bit rate (goodput is about half
/// of it), so it reaches the link's capacity within a second or two.
const START_SHARE: f64 = 0.5;
/// And climbs at most to this multiple of it (the mesh may send on more than one radio).
const MAX_SHARE: f64 = 2.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Tcp,
    Udp,
    Radio,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Tcp => "TCP",
            Mode::Udp => "UDP",
            Mode::Radio => "radio",
        }
    }
}

/// Seen from the device that asks: download is node → us.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Download,
    Upload,
}

/// One test as both sides run it; the asking side sends it with `speed_test_start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub session: u32,
    pub mode: Mode,
    /// In order; one phase each.
    pub directions: Vec<Direction>,
    pub duration_s: u32,
    /// A chosen UDP rate; none: found by climbing.
    #[serde(default)]
    pub rate_kbps: Option<u32>,
    /// The asking side's UDP port.
    #[serde(default)]
    pub port: Option<u16>,
}

impl Plan {
    /// Why the plan cannot run, if so.
    pub fn check(&self) -> Result<(), (&'static str, &'static str)> {
        if self.directions.is_empty() || self.directions.len() > 2 || (self.directions.len() == 2 && self.directions[0] == self.directions[1]) {
            return Err(("direction", "Use download, upload or both."));
        }
        if !(1..=MAX_DURATION_S).contains(&self.duration_s) {
            return Err(("duration_s", "Use 1 to 30 seconds."));
        }
        if self.rate_kbps.is_some_and(|rate| !(MIN_RATE_KBPS..=MAX_RATE_KBPS).contains(&rate)) {
            return Err(("rate_kbps", "Use 8 to 5000 kbit/s."));
        }
        if self.rate_kbps.is_some() && self.mode != Mode::Udp {
            return Err(("rate_kbps", "A rate can be chosen for UDP only."));
        }
        if self.mode == Mode::Udp && self.port.is_none() {
            return Err(("port", "A UDP test needs the asking side's port."));
        }
        Ok(())
    }

    pub fn duration(&self) -> Duration {
        Duration::from_secs(self.duration_s.into())
    }

    /// When both sides give up whatever happens.
    pub fn deadline(&self) -> Duration {
        self.duration() * self.directions.len() as u32 + DEADLINE_SLACK
    }
}

static GATE: LazyLock<Mutex<Gate>> = LazyLock::new(Default::default);

/// The one test this node takes part in, asking or serving.
pub fn gate() -> MutexGuard<'static, Gate> {
    GATE.lock().expect("speed test gate lock")
}

/// This node's part in test `session`, given back when dropped however the work ends: as if
/// it never started until [`Slot::agreed`], as a test that ran after.
pub struct Slot {
    session: u32,
    previous: Option<std::time::Instant>,
    agreed: bool,
}

impl Slot {
    pub fn take(session: u32) -> Result<Self, Refusal> {
        let previous = gate().begin(session, std::time::Instant::now())?;
        Ok(Self { session, previous, agreed: false })
    }

    /// Both sides agreed: from now on the test counts.
    pub fn agreed(&mut self) {
        self.agreed = true;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut gate = gate();
        if self.agreed {
            gate.end(self.session, std::time::Instant::now());
        } else {
            gate.undo(self.session, self.previous);
        }
    }
}

/// A refusal as the API answers it; `here` says whether this device refused.
pub fn refused(refusal: Refusal, here: bool) -> ApiError {
    let (who, whose) = if here { ("this device", "This device") } else { ("that node", "That node") };
    match refusal {
        Refusal::Busy => ApiError::new(StatusCode::CONFLICT, "test_busy", format!("A speed test is already running on {who}. Wait for it to finish.")),
        Refusal::Wait(secs) => ApiError {
            retry_after: Some(secs),
            ..ApiError::new(StatusCode::TOO_MANY_REQUESTS, "test_wait", format!("{whose} ran a speed test moments ago. Tests are spaced out to keep the radio free: try again in {secs} s."))
        },
    }
}

pub fn ptt_active() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "ptt_active", "Someone is talking on push-to-talk. Try again when the channel is quiet.")
}

/// Anyone holds the push-to-talk floor that this node hears.
pub fn ptt_on_air(app: &App) -> bool {
    app.ptt.get().is_some_and(|ptt| ptt.on_air())
}

pub fn link_up(app: &App, peer: &str) -> bool {
    app.links.get().is_some_and(|links| links.link_of(peer).is_some())
}

/// Our tunnel address and the peer's, from the running VPN.
pub fn tunnel_pair(app: &App, peer: &str) -> ApiResult<(Ipv4Addr, Ipv4Addr)> {
    let Some(vpn) = app.vpn.get() else {
        return Err(ApiError::unavailable("vpn_unavailable", "The mesh VPN is not running, so TCP and UDP cannot be tested. Try the radio test."));
    };
    let status = vpn.status();
    let theirs = status.peers.iter().find(|known| known.peer == peer).and_then(|known| known.tunnel);
    let theirs = theirs.ok_or_else(|| ApiError::unavailable("vpn_unavailable", "The mesh VPN does not reach this node yet. Try again in a minute, or try the radio test."))?;
    Ok((status.tunnel, theirs))
}

/// Largest link packet of a radio test: the VPN's, so the test measures what the link carries.
pub fn radio_packet(app: &App) -> usize {
    app.vpn_config.as_ref().map_or(crate::remote::MAX_PACKET, |config| config.max_packet)
}

/// The datagram size of a UDP or radio test: as large as one packet may be, so nothing is
/// split and the VPN's repair of small packets does not hide loss.
pub fn datagram_size(app: &App, mode: Mode) -> usize {
    let size = match mode {
        Mode::Radio => kaonic_mux::max_payload(radio_packet(app)),
        _ => {
            let mtu = app.vpn.get().map(|vpn| vpn.status().mtu).or(app.vpn_config.as_ref().map(|config| config.mtu())).unwrap_or(576);
            usize::from(mtu).saturating_sub(28)
        }
    };
    size.clamp(wire::DATA_HEADER, wire::MAX_LEN)
}

/// The mesh radio's PHY bit rate, kbit/s, when known (OFDM).
fn phy_kbps(app: &App) -> Option<f64> {
    app.mesh.as_ref().and_then(|mesh| mesh.radio_settings()).and_then(|settings| settings.bit_rate()).map(|bps| f64::from(bps) / 1000.0)
}

/// The pacing of a UDP or radio test: the chosen rate, or a climb from half the radio's PHY
/// bit rate.
pub fn rate_control(app: &App, chosen: Option<u32>) -> RateControl {
    let (min, max) = (f64::from(MIN_RATE_KBPS), f64::from(MAX_RATE_KBPS));
    match (chosen, phy_kbps(app)) {
        (Some(rate), _) => RateControl::new(f64::from(rate), min, max, true),
        (None, Some(phy)) => RateControl::new(phy * START_SHARE, min, (phy * MAX_SHARE).min(max), false),
        (None, None) => RateControl::new(FALLBACK_START_KBPS, min, max, false),
    }
}

/// The mesh radio as configured, for comparing the result with: `{modulation, phy_kbps}`.
pub fn radio_nominal(app: &App) -> Option<serde_json::Value> {
    let settings = app.mesh.as_ref().and_then(|mesh| mesh.radio_settings())?;
    let phy = settings.bit_rate().map(|bps| bps / 1000);
    // The driver numbers OFDM options from 0; the standard from 1.
    Some(serde_json::json!({ "modulation": format!("OFDM MCS{}, option {}", settings.ofdm_mcs, settings.ofdm_opt + 1), "phy_kbps": phy }))
}

/// Sets the stop reason unless one is set already.
pub fn stop_with(stop: &watch::Sender<Option<Reason>>, reason: Reason) {
    stop.send_if_modified(|current| {
        if current.is_some() {
            return false;
        }
        *current = Some(reason);
        true
    });
}

const GUARD_EVERY: Duration = Duration::from_millis(200);

/// Stops the test when anyone talks, when the link to `peer` goes, or at `deadline`. Ends
/// with the test (when nobody watches `stop` any more).
pub fn guard(app: &App, peer: &str, deadline: tokio::time::Instant, stop: Arc<watch::Sender<Option<Reason>>>) {
    let (app, peer) = (app.clone(), peer.to_owned());
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(GUARD_EVERY);
        loop {
            tokio::select! {
                _ = stop.closed() => return,
                _ = tick.tick() => {}
            }
            let reason = if ptt_on_air(&app) {
                "ptt_active"
            } else if !link_up(&app, &peer) {
                "link_lost"
            } else if tokio::time::Instant::now() >= deadline {
                "timeout"
            } else {
                continue;
            };
            stop_with(&stop, reason);
            return;
        }
    });
}

/// Plain words for a stop reason.
pub fn reason_text(reason: &str) -> &'static str {
    match reason {
        "cancelled" => "Cancelled.",
        "ptt_active" => "Stopped: someone started talking on push-to-talk.",
        "link_lost" => "Stopped: the secure link to the node was lost.",
        "link_slow" => "Stopped: the link got too slow for the mesh's own traffic.",
        "no_feedback" => "Stopped: the other side stopped answering.",
        "no_start" | "no_data" => "The other side did not start sending. The link may be too weak.",
        "timeout" => "Stopped: the test ran past its time limit.",
        "closed" => "Stopped: the connection closed.",
        "connect" => "Could not connect to the node over the mesh VPN.",
        _ => "Stopped.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(mode: Mode, directions: Vec<Direction>) -> Plan {
        Plan { session: 1, mode, directions, duration_s: 10, rate_kbps: None, port: (mode == Mode::Udp).then_some(4000) }
    }

    #[test]
    fn plans_are_checked_and_have_a_hard_deadline() {
        let both = plan(Mode::Tcp, vec![Direction::Download, Direction::Upload]);
        assert_eq!(both.check(), Ok(()));
        assert_eq!(both.deadline(), Duration::from_secs(30), "both directions and 10 s");
        assert_eq!(plan(Mode::Tcp, vec![]).check().unwrap_err().0, "direction");
        assert_eq!(plan(Mode::Tcp, vec![Direction::Upload, Direction::Upload]).check().unwrap_err().0, "direction");
        assert_eq!(Plan { duration_s: 31, ..plan(Mode::Radio, vec![Direction::Upload]) }.check().unwrap_err().0, "duration_s");
        assert_eq!(Plan { rate_kbps: Some(64), ..plan(Mode::Radio, vec![Direction::Upload]) }.check().unwrap_err().0, "rate_kbps");
        assert_eq!(Plan { rate_kbps: Some(64), ..plan(Mode::Udp, vec![Direction::Upload]) }.check(), Ok(()));
        assert_eq!(Plan { port: None, ..plan(Mode::Udp, vec![Direction::Upload]) }.check().unwrap_err().0, "port");
        // As the node reads it: unknown fields are refused.
        assert!(serde_json::from_value::<Plan>(serde_json::json!({ "session": 1, "mode": "tcp", "directions": ["upload"], "duration_s": 5, "extra": 1 })).is_err());
    }

    #[tokio::test]
    async fn a_slot_is_given_back_however_its_holder_ends() {
        // Taken while the node is asked; then the request is dropped (the browser went away).
        let session = 0x5107_0001;
        let holder = tokio::spawn(async move {
            let _slot = Slot::take(session);
            std::future::pending::<()>().await;
        });
        while gate().running() != Some(session) {
            tokio::task::yield_now().await;
        }
        assert!(matches!(Slot::take(session + 1), Err(Refusal::Busy)));
        holder.abort();
        let _ = holder.await;
        assert_eq!(gate().running(), None);
        // It never agreed, so it does not count: the next one starts at once.
        let mut slot = Slot::take(session + 2).unwrap();
        slot.agreed();
        drop(slot);
        assert_eq!(gate().running(), None);
        assert!(matches!(Slot::take(session + 3), Err(Refusal::Wait(_))), "a test that ran counts");
    }

    #[test]
    fn refusals_say_who_refused_and_when_to_try_again() {
        let busy = refused(Refusal::Busy, false);
        assert_eq!((busy.status, busy.code), (StatusCode::CONFLICT, "test_busy"));
        assert!(busy.message.contains("that node"));
        let wait = refused(Refusal::Wait(12), true);
        assert_eq!((wait.status, wait.code, wait.retry_after), (StatusCode::TOO_MANY_REQUESTS, "test_wait", Some(12)));
        assert!(wait.message.contains("12 s"));
    }
}
