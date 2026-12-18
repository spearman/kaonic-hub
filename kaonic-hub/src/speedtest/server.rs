//! The node's side: serves one test for its admin, through the remote operations
//! `speed_test_start` and `speed_test_stop`.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::engine::{Io, Reason};
use super::session::{self, Listening};
use super::{Mode, Plan, Slot, datagram_size, guard, radio_packet, ptt_active, ptt_on_air, rate_control, refused, stop_with, tunnel_pair};
use crate::app::App;
use crate::error::{ApiError, ApiResult};

/// How long `speed_test_stop` waits for the test to wind down.
const STOP_WAIT: Duration = Duration::from_secs(3);

struct Served {
    session: u32,
    answer: Value,
    stop: Arc<watch::Sender<Option<Reason>>>,
    /// Set when the test is over.
    result: Option<Value>,
}

/// The test served now, or the last one (kept for a repeated stop).
static SERVED: LazyLock<Mutex<Option<Served>>> = LazyLock::new(Default::default);

fn served() -> std::sync::MutexGuard<'static, Option<Served>> {
    SERVED.lock().expect("speed test lock")
}

/// `speed_test_start`: opens a server for `plan`, asked by `peer`, and answers with its port.
pub async fn start(app: &App, peer: &str, plan: Value) -> ApiResult<Value> {
    // Never a plain bad request: the admin reads that as a hub without this operation.
    let plan: Plan = serde_json::from_value(plan).map_err(|_| ApiError::field("plan", "This speed test is not valid."))?;
    plan.check().map_err(|(field, message)| ApiError::field(field, message))?;
    if let Some(answer) = served().as_ref().filter(|served| served.session == plan.session).map(|served| served.answer.clone()) {
        return Ok(answer);
    }
    if ptt_on_air(app) {
        return Err(ptt_active());
    }
    let addresses = match plan.mode {
        Mode::Radio => None,
        _ => Some(tunnel_pair(app, peer)?),
    };
    // Read by the admin's user: "that node".
    let mut slot = Slot::take(plan.session).map_err(|refusal| refused(refusal, false))?;
    let (listening, port) = open(app, peer, &plan, addresses).await?;
    slot.agreed();
    let answer = json!({ "session": plan.session, "port": port });
    let stop = Arc::new(watch::channel(None).0);
    *served() = Some(Served { session: plan.session, answer: answer.clone(), stop: stop.clone(), result: None });
    crate::eventlog::record("speedtest", format_args!("serving a {} speed test of {} s for {peer}", plan.mode.name(), plan.duration_s));
    tokio::spawn(serve(app.clone(), peer.to_owned(), plan, listening, stop, slot));
    Ok(answer)
}

async fn open(app: &App, peer: &str, plan: &Plan, addresses: Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)>) -> ApiResult<(Listening, Option<u16>)> {
    let failed = |error: std::io::Error| {
        log::warn!("speed test: cannot open the server: {error}");
        ApiError::unavailable("vpn_unavailable", "This node could not open the test on its mesh VPN address.")
    };
    match (plan.mode, addresses) {
        (Mode::Tcp, Some((ours, theirs))) => {
            let listener = session::listen(IpAddr::V4(ours)).map_err(failed)?;
            let port = listener.local_addr().map_err(failed)?.port();
            Ok((Listening::Tcp { listener, allowed: IpAddr::V4(theirs) }, Some(port)))
        }
        (Mode::Udp, Some((ours, theirs))) => {
            let socket = tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(ours), 0)).await.map_err(failed)?;
            // Connected: datagrams from anywhere else never reach the test.
            socket.connect(SocketAddr::new(IpAddr::V4(theirs), plan.port.unwrap_or_default())).await.map_err(failed)?;
            let port = socket.local_addr().map_err(failed)?.port();
            Ok((Listening::Datagrams(Io::udp(socket)), Some(port)))
        }
        _ => {
            let links = app.links.get().cloned().ok_or_else(|| ApiError::unavailable("peer_unreachable", "This node has no secure links."))?;
            Ok((Listening::Datagrams(Io::link(links, peer.to_owned(), radio_packet(app))), None))
        }
    }
}

async fn serve(app: App, peer: String, plan: Plan, mut listening: Listening, stop: Arc<watch::Sender<Option<Reason>>>, slot: Slot) {
    let mut watching = stop.subscribe();
    guard(&app, &peer, tokio::time::Instant::now() + plan.deadline(), stop.clone());
    let size = datagram_size(&app, plan.mode);
    let (counters, stopped) = session::serve(&plan, &mut listening, &mut watching, size, || rate_control(&app, plan.rate_kbps)).await;
    drop(listening);
    // `ended`: the admin's stop, the normal end.
    let stopped = stopped.filter(|reason| *reason != "ended");
    let result = json!({ "phases": counters, "stopped": stopped });
    if let Some(served) = served().as_mut().filter(|served| served.session == plan.session) {
        served.result = Some(result);
    }
    drop(slot);
    crate::eventlog::record("speedtest", format_args!("served a {} speed test for {peer}: {}", plan.mode.name(), stopped.unwrap_or("done")));
}

/// `speed_test_stop`: ends the test `session` and answers with this node's counters.
pub async fn stop(session: u32) -> ApiResult<Value> {
    let over = || ApiError::new(StatusCode::CONFLICT, "test_over", "This speed test is over.");
    {
        let served = served();
        let served = served.as_ref().filter(|served| served.session == session).ok_or_else(over)?;
        if let Some(result) = &served.result {
            return Ok(result.clone());
        }
        stop_with(&served.stop, "ended");
    }
    let deadline = tokio::time::Instant::now() + STOP_WAIT;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Some(result) = served().as_ref().filter(|served| served.session == session).and_then(|served| served.result.clone()) {
            return Ok(result);
        }
    }
    Err(over())
}
