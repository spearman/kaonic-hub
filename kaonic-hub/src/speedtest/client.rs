//! The asking side: the Kaonic Admin starts a test on one of its nodes and runs its half.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::engine::{Io, Live, Phase, Reason};
use super::session::{self, Counters, Dial, Sampler};
use super::{DEFAULT_DURATION_S, Direction, Mode, Plan, Slot, datagram_size, guard, radio_packet, ptt_active, ptt_on_air, rate_control, reason_text, refused, tunnel_pair};
use crate::app::App;
use crate::error::{ApiError, ApiResult};
use crate::remote::admin;

/// How long the node may take to hand back its counters.
const STOP_WAIT: Duration = Duration::from_secs(12);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    #[default]
    Download,
    Upload,
    Both,
}

/// `POST /peers/{peer_id}/speed-test`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub mode: Mode,
    #[serde(default)]
    pub direction: Choice,
    #[serde(default = "default_duration")]
    pub duration_s: u32,
    #[serde(default)]
    pub rate_kbps: Option<u32>,
}

fn default_duration() -> u32 {
    DEFAULT_DURATION_S
}

impl Request {
    pub fn directions(&self) -> Vec<Direction> {
        match self.direction {
            Choice::Download => vec![Direction::Download],
            Choice::Upload => vec![Direction::Upload],
            Choice::Both => vec![Direction::Download, Direction::Upload],
        }
    }
}

/// A test the node agreed to serve, ready to run.
pub struct Prepared {
    app: App,
    peer: String,
    pub plan: Plan,
    dial: Dial,
    rtt_idle_ms: Option<u64>,
    radio: Option<Value>,
    /// Given back when the test ends, or if it never runs.
    slot: Slot,
}

/// The node's refusal in this API's words.
fn node_error(error: ApiError) -> ApiError {
    if admin::unknown_op(&error) {
        return ApiError::new(StatusCode::CONFLICT, "peer_too_old", "This node needs a hub update before it can run speed tests.");
    }
    let status = match error.code {
        "test_busy" | "ptt_active" => StatusCode::CONFLICT,
        "test_wait" => StatusCode::TOO_MANY_REQUESTS,
        "vpn_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        "peer_timeout" => StatusCode::GATEWAY_TIMEOUT,
        _ => return error,
    };
    ApiError { status, ..error }
}

/// Checks everything this device can, takes its test slot and asks the node to serve.
pub async fn prepare(app: &App, peer: &str, request: Request) -> ApiResult<Prepared> {
    let mut plan = Plan { session: 0, mode: request.mode, directions: request.directions(), duration_s: request.duration_s, rate_kbps: request.rate_kbps, port: None };
    if request.mode == Mode::Udp {
        // A placeholder until the socket is bound; checked like the rest.
        plan.port = Some(0);
    }
    plan.check().map_err(|(field, message)| ApiError::field(field, message))?;
    admin::reachable(app, peer).await?;
    if ptt_on_air(app) {
        return Err(ptt_active());
    }
    let addresses = match plan.mode {
        Mode::Radio => None,
        _ => Some(tunnel_pair(app, peer)?),
    };
    plan.session = loop {
        let session = u32::from_be_bytes(crate::random::bytes::<4>()?);
        if session != 0 {
            break session;
        }
    };
    let slot = Slot::take(plan.session).map_err(|refusal| refused(refusal, true))?;
    asked(app, peer, plan, addresses, slot).await
}

async fn asked(app: &App, peer: &str, mut plan: Plan, addresses: Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)>, mut slot: Slot) -> ApiResult<Prepared> {
    let udp = match (plan.mode, addresses) {
        (Mode::Udp, Some((ours, _))) => {
            let socket = tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(ours), 0)).await?;
            plan.port = Some(socket.local_addr()?.port());
            Some(socket)
        }
        _ => None,
    };
    let rtt_idle_ms = match app.links.get() {
        Some(links) => links.view().await.into_iter().find(|link| link.peer == peer).and_then(|link| link.rtt_ms),
        None => None,
    };
    let answer = admin::request(app, peer, json!({ "op": "speed_test_start", "plan": plan })).await.map_err(node_error)?;
    let port = answer["port"].as_u64().and_then(|port| u16::try_from(port).ok());
    let dial = match (plan.mode, addresses, port, udp) {
        (Mode::Tcp, Some((ours, theirs)), Some(port), _) => Dial::Tcp { from: IpAddr::V4(ours), to: SocketAddr::new(IpAddr::V4(theirs), port) },
        (Mode::Udp, Some((_, theirs)), Some(port), Some(socket)) => {
            socket.connect(SocketAddr::new(IpAddr::V4(theirs), port)).await?;
            Dial::Datagrams(Io::udp(socket))
        }
        (Mode::Radio, _, _, _) => {
            let links = app.links.get().cloned().ok_or_else(|| ApiError::unavailable("peer_unreachable", "This device has no secure links."))?;
            Dial::Datagrams(Io::link(links, peer.to_owned(), radio_packet(app)))
        }
        _ => return Err(ApiError::new(StatusCode::BAD_GATEWAY, "upstream", "The node sent an answer this device cannot read.")),
    };
    slot.agreed();
    crate::eventlog::record("speedtest", format_args!("{} speed test of {} s with {peer} started", plan.mode.name(), plan.duration_s));
    Ok(Prepared { app: app.clone(), peer: peer.to_owned(), plan, dial, rtt_idle_ms, radio: super::radio_nominal(app), slot })
}

/// The result as the job shows it, also part way.
fn result(plan: &Plan, peer: &str, rtt_idle_ms: Option<u64>, radio: &Option<Value>, phases: Vec<Value>, stopped: Option<Reason>) -> Value {
    json!({
        "mode": plan.mode,
        "peer_id": peer,
        "duration_s": plan.duration_s,
        "rtt_idle_ms": rtt_idle_ms,
        "radio": radio,
        "phases": phases,
        "stopped": stopped,
        "stopped_text": stopped.map(reason_text),
    })
}

/// A reason the node sent, as one of ours.
fn known_reason(reason: &str) -> Option<Reason> {
    ["ptt_active", "link_lost", "link_slow", "no_feedback", "no_start", "no_data", "timeout", "closed"].into_iter().find(|known| *known == reason)
}

/// Runs the test to its end, or until `stop` says why not. `progress` gets the share done,
/// a line on what is happening, and the result so far, about every second. Returns the
/// result and why it stopped early, if it did.
pub async fn run(prepared: Prepared, stop: Arc<watch::Sender<Option<Reason>>>, mut progress: impl FnMut(f32, String, Value)) -> (Value, Option<Reason>) {
    let Prepared { app, peer, plan, mut dial, rtt_idle_ms, radio, slot } = prepared;
    let mut watching = stop.subscribe();
    guard(&app, &peer, Instant::now() + plan.deadline(), stop.clone());
    let origin = Instant::now();
    let size = datagram_size(&app, plan.mode);
    let total = plan.duration().as_secs_f32() * plan.directions.len() as f32;
    let mut done: Vec<(Direction, Live, Vec<f64>)> = Vec::new();
    let mut stopped = None;
    for (index, &direction) in plan.directions.iter().enumerate() {
        let phase = Phase { session: plan.session, phase: index as u8, duration: plan.duration(), origin, live: Arc::default(), probe: true };
        let mut sampler = Sampler::default();
        let outcome = {
            let asking = session::ask(&plan, index, &mut dial, &mut watching, &phase, size, rate_control(&app, plan.rate_kbps));
            tokio::pin!(asking);
            let started = Instant::now();
            let mut tick = tokio::time::interval_at(started + Duration::from_secs(1), Duration::from_secs(1));
            loop {
                tokio::select! {
                    outcome = &mut asking => break outcome,
                    _ = tick.tick() => {
                        let live = phase.live.lock().expect("speed test lock").clone();
                        // One sample per second of data; the wait for the last report after it is not the link's speed.
                        if sampler.samples_kbps.len() < plan.duration_s as usize {
                            sampler.sample(live.report.bytes, Instant::now());
                        }
                        let elapsed = started.elapsed().min(plan.duration()).as_secs_f32();
                        let share = (index as f32 * plan.duration().as_secs_f32() + elapsed) / total;
                        let detail = format!("{} {} of {} s", if direction == Direction::Download { "Download" } else { "Upload" }, elapsed.round(), plan.duration_s);
                        let mut phases: Vec<Value> = done.iter().map(|(direction, live, samples)| session::phase_result(plan.mode, *direction, plan.duration(), live, None, samples)).collect();
                        phases.push(session::phase_result(plan.mode, direction, started.elapsed().min(plan.duration()), &live, None, &sampler.samples_kbps));
                        progress(share, detail, result(&plan, &peer, rtt_idle_ms, &radio, phases, None));
                    }
                }
            }
        };
        done.push((direction, phase.live.lock().expect("speed test lock").clone(), sampler.samples_kbps));
        if let Err(reason) = outcome {
            stopped = Some(reason);
            break;
        }
    }
    drop(dial);
    let so_far = done.iter().map(|(direction, live, samples)| session::phase_result(plan.mode, *direction, plan.duration(), live, None, samples)).collect();
    progress(1.0, "Collecting the node's figures".into(), result(&plan, &peer, rtt_idle_ms, &radio, so_far, None));
    // The node's counters; it stops serving now if it had not.
    let remote = tokio::time::timeout(STOP_WAIT, admin::request(&app, &peer, json!({ "op": "speed_test_stop", "session": plan.session }))).await;
    let remote = match remote {
        Ok(Ok(remote)) => Some(remote),
        Ok(Err(error)) => {
            log::warn!("speed test: no figures from {peer}: {}", error.message);
            None
        }
        Err(_) => None,
    };
    let counters: Vec<Counters> = remote.as_ref().and_then(|remote| serde_json::from_value(remote["phases"].clone()).ok()).unwrap_or_default();
    // Their side often knows better why it stopped (someone talked near it).
    if matches!(stopped, Some("no_feedback" | "no_data" | "no_start" | "closed"))
        && let Some(theirs) = remote.as_ref().and_then(|remote| remote["stopped"].as_str()).and_then(known_reason)
    {
        stopped = Some(theirs);
    }
    drop(slot);
    let phases = done.iter().enumerate().map(|(index, (direction, live, samples))| session::phase_result(plan.mode, *direction, plan.duration(), live, counters.get(index).filter(|counters| counters.direction == *direction), samples)).collect();
    let result = result(&plan, &peer, rtt_idle_ms, &radio, phases, stopped);
    crate::eventlog::record("speedtest", format_args!("{} speed test with {peer}: {}", plan.mode.name(), summary(&result)));
    (result, stopped)
}

/// One line for the event log.
fn summary(result: &Value) -> String {
    let mut parts: Vec<String> = result["phases"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|phase| {
            let mut line = format!("{} {} kbit/s", phase["direction"].as_str().unwrap_or("?"), phase["throughput_kbps"]["avg"]);
            if let Some(loss) = phase["loss_pct"].as_f64() {
                line += &format!(", {loss} % lost");
            }
            line
        })
        .collect();
    if let Some(stopped) = result["stopped"].as_str() {
        parts.push(format!("stopped ({stopped})"));
    }
    if parts.is_empty() { "nothing measured".into() } else { parts.join("; ") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_have_defaults_and_refuse_unknown_fields() {
        let request: Request = serde_json::from_value(json!({ "mode": "radio" })).unwrap();
        assert_eq!((request.direction, request.duration_s, request.rate_kbps), (Choice::Download, 10, None));
        assert_eq!(serde_json::from_value::<Request>(json!({ "mode": "udp", "direction": "both" })).unwrap().directions(), vec![Direction::Download, Direction::Upload]);
        assert!(serde_json::from_value::<Request>(json!({ "mode": "radio", "size": 1 })).is_err());
        assert!(serde_json::from_value::<Request>(json!({ "mode": "ip" })).is_err());
    }

    #[test]
    fn the_node_refusals_keep_their_codes_with_fitting_statuses() {
        let from_node = |code: &'static str, message: &str| node_error(ApiError::new(StatusCode::BAD_GATEWAY, code, message));
        let old = from_node("bad_request", "This node does not know that operation. Update it.");
        assert_eq!((old.status, old.code), (StatusCode::CONFLICT, "peer_too_old"));
        assert_eq!(from_node("test_busy", "x").status, StatusCode::CONFLICT);
        assert_eq!(from_node("test_wait", "x").status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(from_node("vpn_unavailable", "x").status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(from_node("remote_failed", "x").status, StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn the_event_log_line_sums_up_each_direction() {
        let result = json!({ "phases": [{ "direction": "download", "throughput_kbps": { "avg": 81.5 }, "loss_pct": 2.5 }, { "direction": "upload", "throughput_kbps": { "avg": 64.0 }, "loss_pct": null }], "stopped": "ptt_active" });
        assert_eq!(summary(&result), "download 81.5 kbit/s, 2.5 % lost; upload 64.0 kbit/s; stopped (ptt_active)");
        assert_eq!(summary(&json!({ "phases": [], "stopped": null })), "nothing measured");
    }
}
