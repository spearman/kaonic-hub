//! The phases of one test on each side, and the result they add up to. Free of the app, so
//! both sides run over loopback in tests.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{Instant, sleep_until};

use super::engine::{self, Io, Live, Outcome, Phase, Stop};
use super::stats::{RateControl, kbps, loss_pct, round1, steady};
use super::wire::{self, Body, Message, Report};
use super::{Direction, Mode, Plan};

/// The asking side connects within this long, and says HELLO within `HELLO_WAIT`.
const ACCEPT_WAIT: Duration = Duration::from_secs(8);
const HELLO_WAIT: Duration = Duration::from_secs(3);

/// A TCP socket; the kernel sizes its buffers to the link's rate and round trip.
fn tcp_socket() -> std::io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    Ok(socket)
}

/// The serving side's TCP listener on `at`, any free port.
pub fn listen(at: IpAddr) -> std::io::Result<TcpListener> {
    let socket = tcp_socket()?;
    socket.bind(SocketAddr::new(at, 0))?;
    // Room for a stray connection besides the test's own; only the test's is served.
    socket.listen(4)
}

/// The asking side's connection for phase `index`, from `from` (its tunnel address).
pub async fn connect(from: IpAddr, to: SocketAddr, session: u32, index: u8) -> Outcome<TcpStream> {
    let socket = tcp_socket().map_err(|_| "connect")?;
    socket.bind(SocketAddr::new(from, 0)).map_err(|_| "connect")?;
    let mut stream = tokio::time::timeout(ACCEPT_WAIT, socket.connect(to)).await.map_err(|_| "connect")?.map_err(|_| "connect")?;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &Message::new(session, index, Body::Hello).encode()).await.map_err(|_| "closed")?;
    Ok(stream)
}

/// The next connection from `allowed` that says HELLO for this session and phase; others
/// are closed.
async fn accept(listener: &TcpListener, allowed: IpAddr, session: u32, index: u8, stop: &mut Stop) -> Outcome<TcpStream> {
    let deadline = Instant::now() + ACCEPT_WAIT;
    loop {
        let accepted = tokio::select! {
            biased;
            _ = stop.changed() => return Err(stop.borrow().unwrap_or("stopped")),
            accepted = listener.accept() => accepted,
            _ = sleep_until(deadline) => return Err("no_start"),
        };
        let Ok((mut stream, from)) = accepted else { continue };
        if from.ip() != allowed {
            log::warn!("speed test: refused a connection from {from}");
            continue;
        }
        let mut hello = [0; wire::HEADER];
        if let Ok(Ok(_)) = tokio::time::timeout(HELLO_WAIT, stream.read_exact(&mut hello)).await
            && Message::decode(&hello) == Some(Message::new(session, index, Body::Hello))
        {
            return Ok(stream);
        }
    }
}

/// What carries the serving side's phases.
pub enum Listening {
    Tcp { listener: TcpListener, allowed: IpAddr },
    Datagrams(Io),
}

/// What carries the asking side's phases.
pub enum Dial {
    Tcp { from: IpAddr, to: SocketAddr },
    Datagrams(Io),
}

/// One side's counters of a phase; the serving side sends them back with `speed_test_stop`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Counters {
    pub direction: Direction,
    pub sent_packets: u32,
    pub sent_bytes: u64,
    pub sent_for_ms: Option<u64>,
    /// From the first byte received to the last.
    #[serde(default)]
    pub received_for_ms: Option<u64>,
    pub received_bytes: u64,
    pub received_packets: u32,
    pub lost: u32,
    pub ooo: u32,
    pub jitter_us: u32,
    pub retransmits: Option<u32>,
    pub tcp_rtt_ms: Option<f64>,
    /// The paced rate a UDP sender ended at.
    #[serde(default)]
    pub rate_kbps: Option<f64>,
}

impl Counters {
    pub fn of(direction: Direction, live: &Live) -> Self {
        let report = live.report;
        Self {
            direction,
            sent_packets: live.sent_packets,
            sent_bytes: live.sent_bytes,
            sent_for_ms: live.sent_for.map(|sent| sent.as_millis() as u64),
            received_for_ms: live.received_for.map(|received| received.as_millis() as u64),
            received_bytes: report.bytes,
            received_packets: report.packets,
            lost: report.lost,
            ooo: report.ooo,
            jitter_us: report.jitter_us,
            retransmits: live.retransmits,
            tcp_rtt_ms: live.tcp_rtt_ms,
            rate_kbps: live.rate_kbps,
        }
    }

    fn report(&self) -> Report {
        Report { bytes: self.received_bytes, packets: self.received_packets, lost: self.lost, ooo: self.ooo, jitter_us: self.jitter_us, highest: None, last: true }
    }
}

/// Datagram receivers report on a timer, not per datagram: reverse traffic is airtime too.
const REPORT_AFTER: u32 = u32::MAX;

/// Serves every phase of `plan` until done or stopped: the counters of each phase it got to,
/// and why it stopped early, if it did.
pub async fn serve(plan: &Plan, listening: &mut Listening, stop: &mut Stop, size: usize, rate: impl Fn() -> RateControl) -> (Vec<Counters>, Option<engine::Reason>) {
    let origin = Instant::now();
    let mut counters = Vec::new();
    for (index, &direction) in plan.directions.iter().enumerate() {
        let phase = Phase { session: plan.session, phase: index as u8, duration: plan.duration(), origin, live: Arc::default(), probe: false };
        // Download is what this side sends.
        let outcome = match (&mut *listening, direction) {
            (Listening::Tcp { listener, allowed }, direction) => match accept(listener, *allowed, plan.session, index as u8, stop).await {
                Ok(stream) if direction == Direction::Download => engine::send_tcp(&phase, stream, stop, false).await,
                Ok(stream) => engine::receive_tcp(&phase, stream, stop, true).await,
                Err(reason) => Err(reason),
            },
            (Listening::Datagrams(io), Direction::Download) => engine::send_datagrams(&phase, io, stop, size, rate()).await,
            (Listening::Datagrams(io), Direction::Upload) => engine::receive_datagrams(&phase, io, stop, REPORT_AFTER).await,
        };
        counters.push(Counters::of(direction, &phase.live.lock().expect("speed test lock")));
        if let Err(reason) = outcome {
            return (counters, Some(reason));
        }
    }
    (counters, None)
}

/// Runs phase `index` of `plan` on the asking side, which probes the round trip.
pub async fn ask(plan: &Plan, index: usize, dial: &mut Dial, stop: &mut Stop, phase: &Phase, size: usize, rate: RateControl) -> Outcome<()> {
    match (dial, plan.directions[index]) {
        (Dial::Tcp { from, to }, direction) => {
            let stream = connect(*from, *to, plan.session, index as u8).await?;
            if direction == Direction::Download { engine::receive_tcp(phase, stream, stop, false).await } else { engine::send_tcp(phase, stream, stop, true).await }
        }
        (Dial::Datagrams(io), Direction::Download) => engine::receive_datagrams(phase, io, stop, REPORT_AFTER).await,
        (Dial::Datagrams(io), Direction::Upload) => engine::send_datagrams(phase, io, stop, size, rate).await,
    }
}

/// Per-second throughput of a running phase, from the receiver's byte count.
#[derive(Debug, Default)]
pub struct Sampler {
    pub samples_kbps: Vec<f64>,
    last: Option<(Instant, u64)>,
}

impl Sampler {
    /// Takes a sample of `bytes` received so far; nothing before the first byte.
    pub fn sample(&mut self, bytes: u64, now: Instant) {
        match self.last {
            Some((at, before)) => {
                self.samples_kbps.push(kbps(bytes.saturating_sub(before), now.duration_since(at)));
                self.last = Some((now, bytes));
            }
            None if bytes > 0 => self.last = Some((now, bytes)),
            None => {}
        }
    }
}

/// A phase's result as the API shows it, from the asking side's view (`local`) and the
/// serving side's counters (`remote`), when they came.
pub fn phase_result(mode: Mode, direction: Direction, duration: Duration, local: &Live, remote: Option<&Counters>, samples: &[f64]) -> Value {
    let local_counters = Counters::of(direction, local);
    // Download: they send and we receive.
    let (receiver, sender) = match direction {
        Direction::Download => (local.report, remote.cloned()),
        Direction::Upload => (remote.map_or(local.report, Counters::report), Some(local_counters.clone())),
    };
    let sent_packets = sender.as_ref().map(|sender| sender.sent_packets).filter(|packets| *packets > 0).or(local.sender_total.map(|(packets, _)| packets));
    // The receiver's own clock: it keeps counting while queues drain after the sender stops.
    let received_for = match direction {
        Direction::Download => local.received_for,
        Direction::Upload => remote.and_then(|remote| remote.received_for_ms).map(Duration::from_millis),
    };
    let sent_for = sender.as_ref().and_then(|sender| sender.sent_for_ms).map(Duration::from_millis);
    let span = received_for.filter(|span| *span >= Duration::from_millis(500)).or(sent_for).unwrap_or(duration);
    let avg = kbps(receiver.bytes, span.max(Duration::from_millis(500)));
    let peak = samples.iter().copied().fold(avg, f64::max);
    // The headline: what the link sustained once the sender found its rate.
    let steady = steady(samples).unwrap_or(avg);
    let datagrams = mode != Mode::Tcp;
    let rtts = &local.rtts_ms;
    let tcp_sender = sender.as_ref().filter(|_| mode == Mode::Tcp);
    let rtt = if datagrams { (!rtts.is_empty()).then(|| round1(rtts.iter().sum::<f64>() / rtts.len() as f64)) } else { tcp_sender.and_then(|sender| sender.tcp_rtt_ms) };
    let rtt_max = if datagrams { rtts.iter().copied().reduce(f64::max) } else { None };
    json!({
        "direction": direction,
        "duration_s": round1(span.as_secs_f64()),
        "bytes": receiver.bytes,
        "throughput_kbps": { "steady": steady, "avg": avg, "peak": peak },
        "samples_kbps": samples,
        "loss_pct": if datagrams { loss_pct(&receiver, sent_packets) } else { None },
        "jitter_ms": datagrams.then(|| round1(f64::from(receiver.jitter_us) / 1000.0)),
        "out_of_order": datagrams.then_some(receiver.ooo),
        "packets": datagrams.then(|| json!({ "sent": sent_packets, "received": receiver.packets })),
        "retransmits": tcp_sender.and_then(|sender| sender.retransmits),
        "rtt_ms": rtt,
        "rtt_max_ms": rtt_max,
        "rate_kbps": sender.as_ref().filter(|_| mode != Mode::Tcp).and_then(|sender| sender.rate_kbps),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::watch;

    fn plan(mode: Mode, directions: Vec<Direction>) -> Plan {
        Plan { session: 7, mode, directions, duration_s: 1, rate_kbps: (mode == Mode::Udp).then_some(200), port: (mode == Mode::Udp).then_some(1) }
    }

    /// Both sides of `plan` over `dial` and `listening`: the asking side's results and the
    /// serving side's counters.
    async fn both(plan: Plan, mut dial: Dial, mut listening: Listening) -> (Vec<Value>, Vec<Counters>, Option<engine::Reason>) {
        let (_keep, mut stop) = watch::channel(None);
        let mut server_stop = stop.clone();
        let rate = || RateControl::new(200.0, 8.0, 200.0, true);
        let server = serve(&plan, &mut listening, &mut server_stop, 600, rate);
        let client = async {
            let mut results = Vec::new();
            let origin = Instant::now();
            for index in 0..plan.directions.len() {
                let phase = Phase { session: plan.session, phase: index as u8, duration: plan.duration(), origin, live: Arc::default(), probe: true };
                assert_eq!(ask(&plan, index, &mut dial, &mut stop, &phase, 600, rate()).await, Ok(()), "phase {index}");
                results.push(phase.live.lock().unwrap().clone());
            }
            results
        };
        let (local, (counters, stopped)) = tokio::join!(client, server);
        let results = local.iter().zip(&plan.directions).enumerate().map(|(index, (live, &direction))| phase_result(plan.mode, direction, plan.duration(), live, counters.get(index), &[])).collect();
        (results, counters, stopped)
    }

    #[tokio::test]
    async fn tcp_both_ways_over_loopback_only_from_the_allowed_address() {
        let loopback: IpAddr = [127, 0, 0, 1].into();
        let listener = listen(loopback).unwrap();
        let to = listener.local_addr().unwrap();
        // A stranger connecting first is refused; the test still runs.
        let stranger = TcpStream::connect(to).await.unwrap();
        let (results, counters, stopped) = both(plan(Mode::Tcp, vec![Direction::Download, Direction::Upload]), Dial::Tcp { from: loopback, to }, Listening::Tcp { listener, allowed: loopback }).await;
        drop(stranger);
        assert_eq!(stopped, None);
        assert_eq!(counters.len(), 2);
        for (result, counters) in results.iter().zip(&counters) {
            assert!(result["bytes"].as_u64().unwrap() > 0, "{result}");
            assert!(result["throughput_kbps"]["avg"].as_f64().unwrap() > 0.0, "{result}");
            assert!(result["loss_pct"].is_null() && result["jitter_ms"].is_null(), "no datagram figures for TCP: {result}");
            let moved = if counters.direction == Direction::Download { counters.sent_bytes } else { counters.received_bytes };
            assert_eq!(result["bytes"].as_u64(), Some(moved), "both sides agree: {result}");
        }
    }

    #[tokio::test]
    async fn tcp_from_another_address_is_never_served() {
        let listener = listen([127, 0, 0, 1].into()).unwrap();
        let to = listener.local_addr().unwrap();
        let (_keep, mut stop) = watch::channel(None);
        let session = plan(Mode::Tcp, vec![Direction::Download]);
        let mut listening = Listening::Tcp { listener, allowed: [10, 77, 0, 9].into() };
        let started = Instant::now();
        let (_, (counters, stopped)) = tokio::join!(connect([127, 0, 0, 1].into(), to, 7, 0), serve(&session, &mut listening, &mut stop, 600, || RateControl::new(1.0, 1.0, 1.0, true)));
        assert_eq!(stopped, Some("no_start"));
        assert_eq!(counters[0].sent_bytes, 0);
        assert!(started.elapsed() >= ACCEPT_WAIT);
    }

    #[tokio::test]
    async fn udp_both_ways_over_loopback() {
        let (asking, serving) = (tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(), tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        asking.connect(serving.local_addr().unwrap()).await.unwrap();
        serving.connect(asking.local_addr().unwrap()).await.unwrap();
        let (results, counters, stopped) = both(plan(Mode::Udp, vec![Direction::Download, Direction::Upload]), Dial::Datagrams(Io::udp(asking)), Listening::Datagrams(Io::udp(serving))).await;
        assert_eq!(stopped, None);
        for result in &results {
            // 200 kbit/s for a second: about 41 datagrams of 600 bytes, none lost.
            let packets = &result["packets"];
            assert!((38..=44).contains(&packets["received"].as_u64().unwrap()), "{result}");
            assert_eq!(packets["sent"], packets["received"], "{result}");
            assert_eq!(result["loss_pct"], 0.0, "{result}");
            assert_eq!(result["rate_kbps"], 200.0);
            let avg = result["throughput_kbps"]["avg"].as_f64().unwrap();
            assert!((170.0..230.0).contains(&avg), "{result}");
            assert!(result["rtt_ms"].is_number(), "{result}");
        }
        assert_eq!(counters[1].received_packets, results[1]["packets"]["received"].as_u64().unwrap() as u32);
    }

    #[tokio::test]
    async fn radio_mode_over_a_lossy_link() {
        let (asking, serving) = Io::pair(7);
        let (results, _, stopped) = both(plan(Mode::Radio, vec![Direction::Upload]), Dial::Datagrams(asking), Listening::Datagrams(serving)).await;
        assert_eq!(stopped, None);
        let loss = results[0]["loss_pct"].as_f64().unwrap();
        assert!((8.0..20.0).contains(&loss), "{}", results[0]);
        assert!(results[0]["rate_kbps"].is_number(), "{}", results[0]);
    }

    #[test]
    fn samples_start_with_the_first_byte() {
        let start = Instant::now();
        let mut sampler = Sampler::default();
        sampler.sample(0, start);
        sampler.sample(1000, start + Duration::from_secs(1));
        sampler.sample(13_500, start + Duration::from_secs(2));
        sampler.sample(13_500, start + Duration::from_millis(2500));
        assert_eq!(sampler.samples_kbps, vec![100.0, 0.0]);
    }

    #[test]
    fn a_result_takes_the_receiver_view_for_bytes_and_the_sender_for_loss() {
        let local = Live { report: Report { bytes: 90_000, packets: 90, lost: 5, ooo: 2, jitter_us: 12_340, highest: Some(94), last: true }, rtts_ms: vec![300.0, 500.0], sender_total: Some((100, 100_000)), ..Live::default() };
        let result = phase_result(Mode::Radio, Direction::Download, Duration::from_secs(10), &local, None, &[60.0, 80.0, 70.0]);
        assert_eq!(result["throughput_kbps"], json!({ "steady": 75.0, "avg": 72.0, "peak": 80.0 }));
        assert_eq!((result["loss_pct"].as_f64(), result["jitter_ms"].as_f64(), result["out_of_order"].as_u64()), (Some(10.0), Some(12.3), Some(2)));
        assert_eq!((result["rtt_ms"].as_f64(), result["rtt_max_ms"].as_f64()), (Some(400.0), Some(500.0)));
        assert_eq!(result["packets"], json!({ "sent": 100, "received": 90 }));
        // Upload: the serving side counted what arrived.
        let sent = Live { sent_packets: 50, sent_bytes: 50_000, sent_for: Some(Duration::from_secs(5)), ..Live::default() };
        let remote = Counters { direction: Direction::Upload, sent_packets: 0, sent_bytes: 0, sent_for_ms: None, received_for_ms: None, received_bytes: 45_000, received_packets: 45, lost: 5, ooo: 0, jitter_us: 0, retransmits: None, tcp_rtt_ms: None, rate_kbps: None };
        let result = phase_result(Mode::Udp, Direction::Upload, Duration::from_secs(10), &sent, Some(&remote), &[]);
        assert_eq!((result["bytes"].as_u64(), result["loss_pct"].as_f64(), result["duration_s"].as_f64()), (Some(45_000), Some(10.0), Some(5.0)));
        assert_eq!(result["throughput_kbps"], json!({ "steady": 72.0, "avg": 72.0, "peak": 72.0 }));
        // TCP download: the sender stopped after 5 s, the receiver drained its buffer for 3 s more.
        let drained = Live { report: Report { bytes: 80_000, ..Report::default() }, received_for: Some(Duration::from_secs(8)), ..Live::default() };
        let theirs = Counters { direction: Direction::Download, sent_packets: 0, sent_bytes: 80_000, sent_for_ms: Some(5000), ..remote };
        let result = phase_result(Mode::Tcp, Direction::Download, Duration::from_secs(5), &drained, Some(&theirs), &[90.0, 70.0, 80.0, 60.0, 80.0, 60.0, 60.0, 30.0]);
        assert_eq!(result["throughput_kbps"], json!({ "steady": 58.0, "avg": 80.0, "peak": 90.0 }), "by the receiver's 8 s, not the sender's 5");
        assert_eq!(result["duration_s"], 8.0);
    }
}
