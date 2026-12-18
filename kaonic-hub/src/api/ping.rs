//! `POST /vpn/ping`: ICMP echo to a node on the mesh VPN with the system's `ping`, bound to the
//! tunnel interface so the probes cross the mesh. Only addresses on the mesh are pinged.

use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;

use axum::extract::State;
use axum::response::Response;
use kaonic_vpn::ip::Cidr;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Json, no_store};
use crate::app::App;
use crate::auth::Viewer;
use crate::error::{ApiError, ApiResult};

/// Seconds to wait for each reply: a loaded radio link can take seconds.
const WAIT_SECS: u64 = 5;
const DEFAULT_COUNT: u32 = 4;
const MAX_COUNT: u32 = 10;

/// One ping at a time on the device.
static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingBody {
    address: String,
    count: Option<u32>,
}

/// A host address of `network`: inside it and, up to /30, not its network or broadcast address.
fn host_of(network: &Cidr, address: Ipv4Addr) -> bool {
    network.contains(address) && (network.prefix_len() > 30 || (address != network.network() && address != network.broadcast()))
}

/// On the mesh: a host address of the tunnel network, or of a network another node advertises
/// that is in use.
fn on_mesh(address: Ipv4Addr, network: &Cidr, routes: &[Cidr]) -> bool {
    if network.contains(address) {
        return host_of(network, address);
    }
    routes.iter().any(|route| host_of(route, address))
}

fn value<'a>(line: &'a str, keys: &[&str]) -> Option<&'a str> {
    line.split_whitespace().find_map(|word| keys.iter().find_map(|key| word.strip_prefix(key)))
}

/// Round trip of each probe `1..=count` in ms from `ping -n` output, `None` when lost. The
/// first reply to a probe counts; duplicates and error lines are ignored.
fn replies(output: &str, count: u32) -> Vec<Option<f64>> {
    let mut rtts = vec![None; count as usize];
    for line in output.lines().filter(|line| line.contains("bytes from")) {
        let seq = value(line, &["icmp_seq="]).and_then(|seq| seq.parse::<usize>().ok());
        let time = value(line, &["time="]).and_then(|time| time.parse::<f64>().ok());
        if let (Some(seq), Some(time)) = (seq, time)
            && let Some(slot @ None) = seq.checked_sub(1).and_then(|index| rtts.get_mut(index))
        {
            *slot = Some(time);
        }
    }
    rtts
}

fn summary(rtts: &[Option<f64>]) -> Value {
    let got: Vec<f64> = rtts.iter().flatten().copied().collect();
    let round = |ms: f64| (ms * 10.0).round() / 10.0;
    let avg = (!got.is_empty()).then(|| round(got.iter().sum::<f64>() / got.len() as f64));
    json!({
        "ok": !got.is_empty(),
        "latency_ms": avg,
        "sent": rtts.len(),
        "received": got.len(),
        "rtts_ms": rtts.iter().map(|rtt| rtt.map(round)).collect::<Vec<_>>(),
        "min_ms": got.iter().copied().reduce(f64::min).map(round),
        "avg_ms": avg,
        "max_ms": got.iter().copied().reduce(f64::max).map(round),
    })
}

fn failed(detail: &str) -> ApiError {
    ApiError::unavailable("ping_failed", format!("The ping could not be sent: {detail}"))
}

/// What `ping` printed, if it ran its probes: exit status 0 (replies) or 1 (none) under its
/// `PING` header line. Anything else is an error, unless replies came in before it.
fn ran(code: Option<i32>, stdout: &str, stderr: &str) -> ApiResult<()> {
    let probed = matches!(code, Some(0 | 1)) && stdout.starts_with("PING ");
    if probed || stdout.contains("bytes from") {
        return Ok(());
    }
    Err(failed(stderr.lines().next().map(str::trim).filter(|line| !line.is_empty()).unwrap_or("ping failed")))
}

/// Runs `ping` out of `interface`; its output, whatever came back. A timeout kills it.
async fn run(interface: &str, address: Ipv4Addr, count: u32) -> ApiResult<String> {
    // Probes a second apart, then the last one's wait.
    let deadline = u64::from(count) + WAIT_SECS;
    // iputils' ping, not BusyBox's: its output and flags are the ones parsed here.
    let mut command = tokio::process::Command::new("ping");
    command
        .args(["-n", "-c", &count.to_string(), "-i", "1", "-W", &WAIT_SECS.to_string(), "-I", interface])
        .arg(address.to_string())
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let output = match tokio::time::timeout(Duration::from_secs(deadline + 2), command.output()).await {
        Err(_) => return Err(failed("it did not finish in time")),
        Ok(Err(error)) => {
            log::warn!("ping: {error}");
            return Err(ApiError::unavailable("ping_unavailable", "This device cannot run ping."));
        }
        Ok(Ok(output)) => output,
    };
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    ran(output.status.code(), &stdout, &String::from_utf8_lossy(&output.stderr))?;
    Ok(stdout)
}

/// `POST /vpn/ping`: `count` probes a second apart; a ping without replies is `ok=false`.
pub async fn ping(State(app): State<App>, _: Viewer, Json(body): Json<PingBody>) -> ApiResult<Response> {
    let address: Ipv4Addr = body.address.trim().parse().map_err(|_| ApiError::field("address", "Enter an IPv4 address, like 10.77.1.2."))?;
    let count = body.count.unwrap_or(DEFAULT_COUNT);
    if !(1..=MAX_COUNT).contains(&count) {
        return Err(ApiError::field("count", "Use 1 to 10."));
    }
    let status = app.vpn.get().map(|vpn| vpn.status());
    let network = match (&status, &app.vpn_config) {
        (Some(status), _) => status.network,
        (None, Some(config)) => config.network,
        (None, None) => "10.77.0.0/16".parse().expect("valid prefix"),
    };
    let routes: Vec<Cidr> = status.iter().flat_map(|status| status.remote.iter().filter(|route| !route.conflict).map(|route| route.prefix)).collect();
    if !on_mesh(address, &network, &routes) {
        let message = format!("{address} is not on the mesh VPN. Ping a tunnel address in {network} or a network another node offers.");
        return Err(ApiError { code: "not_on_mesh", message: message.clone(), ..ApiError::field("address", message) });
    }
    let Some(status) = status else {
        return Err(ApiError::unavailable("vpn_unavailable", "The VPN is not running on this device."));
    };
    let Ok(_running) = RUNNING.try_lock() else {
        return Err(ApiError { message: "Another ping is running. Try again in a few seconds.".into(), ..ApiError::rate_limited(WAIT_SECS) });
    };
    let output = run(&status.interface, address, count).await?;
    Ok(no_store(axum::Json(summary(&replies(&output, count)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn only_mesh_addresses_are_pinged() {
        let network = cidr("10.77.0.0/16");
        let routes = [cidr("10.78.3.0/24"), cidr("10.79.0.0/16")];
        for address in ["10.77.1.2", "10.77.255.254", "10.78.3.9", "10.79.200.1"] {
            assert!(on_mesh(address.parse().unwrap(), &network, &routes), "{address}");
        }
        for address in ["8.8.8.8", "1.1.1.1", "192.168.1.1", "10.78.4.1", "10.77.0.0", "10.77.255.255", "10.78.3.0", "10.78.3.255", "10.79.255.255", "255.255.255.255", "224.0.0.1"] {
            assert!(!on_mesh(address.parse().unwrap(), &network, &routes), "{address}");
        }
        assert!(!on_mesh("10.1.2.3".parse().unwrap(), &cidr("10.90.0.0/16"), &[]), "the network is read, not assumed");
        assert!(on_mesh("10.90.0.5".parse().unwrap(), &cidr("10.90.0.0/16"), &[]));
        // A host route and a point-to-point pair have no network or broadcast address.
        let narrow = [cidr("10.80.0.7/32"), cidr("10.81.0.0/31")];
        for address in ["10.80.0.7", "10.81.0.0", "10.81.0.1"] {
            assert!(on_mesh(address.parse().unwrap(), &network, &narrow), "{address}");
        }
    }

    #[test]
    fn a_ping_that_did_not_probe_is_an_error_not_a_lost_reply() {
        let header = "PING 10.77.4.2 (10.77.4.2) from 10.77.1.1 kaonic0: 56(84) bytes of data.\n";
        assert!(ran(Some(0), &format!("{header}64 bytes from 10.77.4.2: icmp_seq=1 ttl=64 time=31.4 ms\n"), "").is_ok());
        assert!(ran(Some(1), header, "").is_ok(), "no reply");
        // Replies that came in before an error still count.
        assert!(ran(Some(2), &format!("{header}64 bytes from 10.77.4.2: icmp_seq=1 ttl=64 time=31.4 ms\n"), "ping: sendmsg: Network is down").is_ok());
        let missing = ran(Some(2), "", "ping: SO_BINDTODEVICE kaonic0: No such device\n").unwrap_err();
        assert_eq!((missing.code, missing.message.as_str()), ("ping_failed", "The ping could not be sent: ping: SO_BINDTODEVICE kaonic0: No such device"));
        assert_eq!(ran(Some(1), "", "ping: invalid option -- 'n'").unwrap_err().code, "ping_failed", "exit 1 without probing");
        assert_eq!(ran(None, "", "").unwrap_err().message, "The ping could not be sent: ping failed", "killed by a signal");
    }

    #[test]
    fn iputils_output_gives_each_probe_with_losses_and_duplicates() {
        let output = "\
PING 10.77.4.2 (10.77.4.2) from 10.77.1.1 kaonic0: 56(84) bytes of data.
64 bytes from 10.77.4.2: icmp_seq=1 ttl=64 time=31.4 ms
64 bytes from 10.77.4.2: icmp_seq=3 ttl=64 time=1204 ms
64 bytes from 10.77.4.2: icmp_seq=3 ttl=64 time=1300 ms (DUP!)
64 bytes from 10.77.4.2: icmp_seq=4 ttl=64 time=40.0 ms
64 bytes from 10.77.4.2: icmp_seq=9 ttl=64 time=40.0 ms

--- 10.77.4.2 ping statistics ---
4 packets transmitted, 3 received, +1 duplicates, 25% packet loss, time 3004ms
rtt min/avg/max/mdev = 31.400/425.133/1204.000/550.700 ms
";
        let rtts = replies(output, 4);
        assert_eq!(rtts, vec![Some(31.4), None, Some(1204.0), Some(40.0)]);
        let summary = summary(&rtts);
        assert_eq!(summary["ok"], json!(true));
        assert_eq!((summary["sent"].as_u64(), summary["received"].as_u64()), (Some(4), Some(3)));
        assert_eq!(summary["rtts_ms"], json!([31.4, null, 1204.0, 40.0]));
        assert_eq!((summary["min_ms"].as_f64(), summary["max_ms"].as_f64()), (Some(31.4), Some(1204.0)));
        assert_eq!((summary["avg_ms"].as_f64(), summary["latency_ms"].as_f64()), (Some(425.1), Some(425.1)));
    }

    #[test]
    fn unreachable_and_silent_pings_have_no_replies() {
        let output = "\
PING 10.77.9.9 (10.77.9.9) from 10.77.1.1 kaonic0: 56(84) bytes of data.
From 10.77.1.1 icmp_seq=1 Destination Host Unreachable
From 10.77.1.1 icmp_seq=2 Destination Host Unreachable

--- 10.77.9.9 ping statistics ---
2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 1001ms
";
        let rtts = replies(output, 2);
        assert_eq!(rtts, vec![None, None]);
        let summary = summary(&rtts);
        assert_eq!((summary["ok"].clone(), summary["latency_ms"].clone(), summary["min_ms"].clone()), (json!(false), Value::Null, Value::Null));
        assert_eq!(summary["rtts_ms"], json!([null, null]));
        assert_eq!(replies("", 3), vec![None, None, None]);
    }
}
