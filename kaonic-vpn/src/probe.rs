//! Internet health of the upstream interface: a plain HTTP request to a no-content address,
//! sent out of that interface only (`SO_BINDTODEVICE`), so a node that routes through the mesh
//! still tests its own upstream. A 204 answer is internet; any other answer is a sign-in page.
//!
//! [`Health`] adds hysteresis (down after [`FAILS_DOWN`] failures, up after [`OKS_UP`]
//! successes). Names are resolved by the system resolver; if that fails, by a direct query to
//! the clients' DNS servers out of the upstream, so a node whose own resolver is the clients'
//! dnsmasq (which answers nothing while offline) still sees its internet come back. Names
//! that resolve neither way are [`Outcome::NoDns`]: offline, with its own detail.

use std::time::Duration;

/// Probe targets as `(host, path)`; a 204 from either one is internet.
pub const TARGETS: [(&str, &str); 2] = [("connectivitycheck.gstatic.com", "/generate_204"), ("cp.cloudflare.com", "/generate_204")];
/// Time between probes.
pub const EVERY: Duration = Duration::from_secs(30);
/// Time between probes while a change is being confirmed.
pub const RECHECK: Duration = Duration::from_secs(5);
/// Time limit for one target: resolving, connecting and the answer together.
pub const TIMEOUT: Duration = Duration::from_secs(8);
/// Failures in a row that take internet down, and successes that bring it back.
pub const FAILS_DOWN: u32 = 3;
pub const OKS_UP: u32 = 2;

/// One probe's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// 204 from a target.
    Online,
    /// An answer other than 204: a captive portal.
    SignIn(u16),
    /// The target's name did not resolve.
    NoDns(String),
    /// No answer.
    Failed(String),
}

/// What the API shows about the upstream's internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Not probed: no upstream, or probing not needed.
    Unknown,
    Online,
    /// Answers, but not with 204.
    NeedsSignIn,
    Offline,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Online => "online",
            Self::NeedsSignIn => "needs_sign_in",
            Self::Offline => "offline",
        }
    }
}

/// Probe results of one interface, with hysteresis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    pub interface: String,
    pub healthy: bool,
    /// No result yet: the first result decides at once.
    pub fresh: bool,
    pub fails: u32,
    pub oks: u32,
    pub last: Option<Outcome>,
    /// Unix seconds of the last probe.
    pub last_ts: Option<i64>,
}

impl Health {
    pub fn new(interface: &str) -> Self {
        Self { interface: interface.to_owned(), healthy: false, fresh: true, fails: 0, oks: 0, last: None, last_ts: None }
    }

    /// Takes a probe result. Returns whether `healthy` changed.
    pub fn record(&mut self, outcome: Outcome, now: i64) -> bool {
        let was = self.healthy;
        if outcome == Outcome::Online {
            self.oks += 1;
            self.fails = 0;
            if self.fresh || self.oks >= OKS_UP {
                self.healthy = true;
            }
        } else {
            self.fails += 1;
            self.oks = 0;
            if self.fresh || self.fails >= FAILS_DOWN {
                self.healthy = false;
            }
        }
        self.fresh = false;
        self.last = Some(outcome);
        self.last_ts = Some(now);
        was != self.healthy
    }

    /// Time until the next probe: [`RECHECK`] while a failure or success has to be confirmed.
    pub fn interval(&self) -> Duration {
        if (self.healthy && self.fails > 0) || (!self.healthy && self.oks > 0) { RECHECK } else { EVERY }
    }

    pub fn state(&self) -> State {
        match (&self.last, self.healthy) {
            (None, _) => State::Unknown,
            (_, true) => State::Online,
            (Some(Outcome::SignIn(_)), false) => State::NeedsSignIn,
            (Some(_), false) => State::Offline,
        }
    }

    /// A line for the API.
    pub fn detail(&self) -> Option<String> {
        Some(match self.last.as_ref()? {
            Outcome::Online if self.healthy => format!("Internet works on {}.", self.interface),
            Outcome::Online => format!("Internet answers again on {}; waiting for one more check.", self.interface),
            Outcome::SignIn(code) => format!("{} needs a sign-in (the check got HTTP {code}).", self.interface),
            Outcome::NoDns(error) => format!("No internet on {}: names do not resolve (DNS: {error}).", self.interface),
            Outcome::Failed(error) => format!("No internet on {}: {error}.", self.interface),
        })
    }
}

/// The status code of an HTTP/1.x answer.
pub fn status_code(head: &[u8]) -> Option<u16> {
    let line = head.split(|byte| *byte == b'\n').next()?;
    let text = std::str::from_utf8(line).ok()?;
    let mut parts = text.split_whitespace();
    parts.next().filter(|version| version.starts_with("HTTP/1."))?;
    let code = parts.next()?;
    (code.len() == 3).then(|| code.parse().ok()).flatten()
}

/// The request for `host` and `path`.
pub fn request(host: &str, path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: kaonic-hub\r\nAccept: */*\r\nConnection: close\r\n\r\n")
}

/// A DNS query for the A record of `host` with transaction `id`.
pub fn dns_query(id: u16, host: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(18 + host.len());
    packet.extend_from_slice(&id.to_be_bytes());
    // Recursion desired, one question.
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        packet.push(label.len().min(63) as u8);
        packet.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    packet
}

/// Skips a (possibly compressed) name at `at`; returns the offset after it.
fn skip_name(packet: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *packet.get(at)?;
        match length {
            0 => return Some(at + 1),
            _ if length & 0xc0 == 0xc0 => return Some(at + 2),
            _ => at += 1 + usize::from(length),
        }
    }
}

/// The IPv4 addresses in the answer to [`dns_query`] `id`, or why there are none.
pub fn dns_answer(id: u16, packet: &[u8]) -> Result<Vec<std::net::Ipv4Addr>, String> {
    let word = |at: usize| packet.get(at..at + 2).map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
    if packet.len() < 12 || word(0) != Some(id) || packet[2] & 0x80 == 0 {
        return Err("not an answer to the query".into());
    }
    match packet[3] & 0x0f {
        0 => {}
        2 => return Err("server failure".into()),
        3 => return Err("no such name".into()),
        5 => return Err("refused".into()),
        code => return Err(format!("error code {code}")),
    }
    let (questions, answers) = (word(4).unwrap_or(0), word(6).unwrap_or(0));
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(packet, at).ok_or("short answer")? + 4;
    }
    let mut found = Vec::new();
    for _ in 0..answers {
        at = skip_name(packet, at).ok_or("short answer")?;
        let (kind, length) = (word(at).ok_or("short answer")?, usize::from(word(at + 8).ok_or("short answer")?));
        let data = packet.get(at + 10..at + 10 + length).ok_or("short answer")?;
        if kind == 1 && length == 4 {
            found.push(std::net::Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        at += 10 + length;
    }
    if found.is_empty() { Err("no IPv4 address".into()) } else { Ok(found) }
}

/// Combines the targets' results: online if any answered 204, else a sign-in if any answered.
pub fn combine(results: Vec<Outcome>) -> Outcome {
    if results.contains(&Outcome::Online) {
        return Outcome::Online;
    }
    if let Some(sign_in) = results.iter().find(|result| matches!(result, Outcome::SignIn(_))) {
        return sign_in.clone();
    }
    results.into_iter().next().unwrap_or_else(|| Outcome::Failed("no probe target".into()))
}

/// Probes the targets out of `interface`, stopping at the first 204. `servers` resolve the
/// targets when the system resolver cannot. Blocks for up to [`TIMEOUT`] per target.
pub fn probe(interface: &str, servers: &[std::net::Ipv4Addr]) -> Outcome {
    let mut results = Vec::new();
    for (host, path) in TARGETS {
        let result = fetch(interface, servers, host, path);
        let online = result == Outcome::Online;
        results.push(result);
        if online {
            break;
        }
    }
    combine(results)
}

/// Asks each of `servers` for `host` over UDP out of `interface`, until `deadline`.
#[cfg(target_os = "linux")]
fn resolve_direct(interface: &str, servers: &[std::net::Ipv4Addr], host: &str, deadline: std::time::Instant) -> Result<Vec<std::net::Ipv4Addr>, String> {
    let mut why = "no DNS server to ask".to_owned();
    for (index, server) in servers.iter().enumerate() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(format!("{why}; out of time"));
        }
        // Share what is left among the servers still to ask.
        let wait = (left / (servers.len() - index) as u32).max(Duration::from_millis(1));
        let id = (std::process::id() as u16) ^ (index as u16).wrapping_mul(0x9e37);
        let attempt = || -> std::io::Result<Result<Vec<std::net::Ipv4Addr>, String>> {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            socket.bind_device(Some(interface.as_bytes()))?;
            socket.set_read_timeout(Some(wait))?;
            let socket: std::net::UdpSocket = socket.into();
            socket.connect((*server, 53))?;
            socket.send(&dns_query(id, host))?;
            let mut buffer = [0u8; 1500];
            loop {
                let read = socket.recv(&mut buffer)?;
                // A stray datagram: wait for ours.
                if buffer[..read].get(..2) == Some(&id.to_be_bytes()[..]) {
                    return Ok(dns_answer(id, &buffer[..read]));
                }
            }
        };
        match attempt() {
            Ok(Ok(addresses)) => return Ok(addresses),
            Ok(Err(error)) => why = format!("{server}: {error}"),
            Err(error) => why = format!("{server}: {error}"),
        }
    }
    Err(why)
}

#[cfg(target_os = "linux")]
fn fetch(interface: &str, servers: &[std::net::Ipv4Addr], host: &str, path: &str) -> Outcome {
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;

    let deadline = std::time::Instant::now() + TIMEOUT;
    let left = || deadline.saturating_duration_since(std::time::Instant::now()).max(Duration::from_millis(1));
    // getaddrinfo has no time limit of its own: wait for it on another thread.
    let (sender, receiver) = std::sync::mpsc::channel();
    let name = host.to_owned();
    std::thread::spawn(move || {
        let _ = sender.send((name.as_str(), 80).to_socket_addrs().map(|addresses| addresses.filter(std::net::SocketAddr::is_ipv4).collect::<Vec<_>>()));
    });
    let system = match receiver.recv_timeout(left().min(TIMEOUT / 2)) {
        Ok(Ok(addresses)) if !addresses.is_empty() => Ok(addresses),
        Ok(Ok(_)) => Err(format!("{host} has no IPv4 address")),
        Ok(Err(error)) => Err(format!("cannot resolve {host}: {error}")),
        Err(_) => Err(format!("resolving {host} timed out")),
    };
    let addresses: Vec<std::net::SocketAddr> = match system {
        Ok(addresses) => addresses,
        Err(error) => match resolve_direct(interface, servers, host, deadline - TIMEOUT / 4) {
            Ok(found) => found.into_iter().map(|address| std::net::SocketAddr::from((address, 80))).collect(),
            Err(direct) => return Outcome::NoDns(format!("{error}; {direct}")),
        },
    };
    let Some(address) = addresses.first() else { return Outcome::NoDns(format!("{host} has no IPv4 address")) };
    let attempt = || -> std::io::Result<Vec<u8>> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        socket.bind_device(Some(interface.as_bytes()))?;
        socket.connect_timeout(&(*address).into(), left())?;
        let mut stream: std::net::TcpStream = socket.into();
        stream.set_write_timeout(Some(left()))?;
        stream.write_all(request(host, path).as_bytes())?;
        let mut head = Vec::new();
        let mut buffer = [0u8; 512];
        while !head.contains(&b'\n') && head.len() < 4096 {
            stream.set_read_timeout(Some(left()))?;
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
        }
        Ok(head)
    };
    match attempt() {
        Ok(head) => match status_code(&head) {
            Some(204) => Outcome::Online,
            Some(code) => Outcome::SignIn(code),
            None => Outcome::Failed(format!("{host} gave no HTTP answer")),
        },
        Err(error) => Outcome::Failed(format!("{host}: {error}")),
    }
}

#[cfg(not(target_os = "linux"))]
fn fetch(_interface: &str, _servers: &[std::net::Ipv4Addr], _host: &str, _path: &str) -> Outcome {
    Outcome::Failed("probing is only supported on Linux".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed() -> Outcome {
        Outcome::Failed("timed out".into())
    }

    #[test]
    fn reads_the_status_line() {
        assert_eq!(status_code(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n"), Some(204));
        assert_eq!(status_code(b"HTTP/1.0 302 Found\r\n"), Some(302));
        assert_eq!(status_code(b"HTTP/1.1 200"), Some(200));
        assert_eq!(status_code(b"SSH-2.0-OpenSSH\r\n"), None);
        assert_eq!(status_code(b"HTTP/1.1 2040 x\r\n"), None);
        assert_eq!(status_code(b""), None);
        assert!(request("cp.cloudflare.com", "/generate_204").starts_with("GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n"));
    }

    #[test]
    fn any_204_is_internet_and_any_other_answer_a_sign_in() {
        assert_eq!(combine(vec![failed(), Outcome::Online]), Outcome::Online);
        assert_eq!(combine(vec![Outcome::SignIn(302), failed()]), Outcome::SignIn(302));
        assert_eq!(combine(vec![failed(), failed()]), failed());
        assert!(matches!(combine(Vec::new()), Outcome::Failed(_)));
    }

    #[test]
    fn a_change_is_confirmed_sooner() {
        let mut health = Health::new("usb0");
        health.record(Outcome::Online, 0);
        assert_eq!(health.interval(), EVERY);
        health.record(failed(), 30);
        assert_eq!(health.interval(), RECHECK, "a failure is checked again soon");
        health.record(failed(), 35);
        health.record(failed(), 40);
        assert!(!health.healthy);
        assert_eq!(health.interval(), EVERY, "down: back to the usual pace");
        health.record(Outcome::Online, 70);
        assert_eq!(health.interval(), RECHECK, "a success is confirmed soon");
    }

    #[test]
    fn three_failures_take_it_down_and_two_successes_bring_it_back() {
        let mut health = Health::new("usb0");
        assert_eq!(health.state(), State::Unknown);
        assert!(health.record(Outcome::Online, 1), "the first result decides at once");
        assert_eq!(health.state(), State::Online);
        assert!(!health.record(failed(), 2));
        assert!(!health.record(Outcome::SignIn(302), 3));
        assert!(health.healthy, "two failures are not enough");
        assert!(health.record(failed(), 4));
        assert_eq!(health.state(), State::Offline);
        assert!(!health.record(Outcome::Online, 5));
        assert!(!health.healthy, "one success is not enough");
        assert!(!health.record(failed(), 6));
        assert!(!health.record(Outcome::Online, 7));
        assert!(health.record(Outcome::Online, 8));
        assert_eq!((health.state(), health.last_ts), (State::Online, Some(8)));
        let mut portal = Health::new("wlan0");
        portal.record(Outcome::SignIn(200), 1);
        assert_eq!(portal.state(), State::NeedsSignIn);
        assert!(portal.detail().unwrap().contains("sign-in"));
    }

    #[test]
    fn a_name_that_does_not_resolve_is_offline_with_its_own_detail() {
        let mut health = Health::new("wlan0");
        health.record(Outcome::Online, 1);
        for at in 2..4 {
            health.record(Outcome::NoDns("refused".into()), at);
            assert!(health.healthy, "DNS failures go down with the same hysteresis");
        }
        health.record(Outcome::NoDns("refused".into()), 4);
        assert_eq!(health.state(), State::Offline);
        assert!(health.detail().unwrap().contains("names do not resolve (DNS: refused)"));
        assert_eq!(combine(vec![Outcome::NoDns("a".into()), Outcome::NoDns("b".into())]), Outcome::NoDns("a".into()));
        assert_eq!(combine(vec![Outcome::NoDns("a".into()), Outcome::Online]), Outcome::Online);
    }

    #[test]
    fn dns_queries_and_answers() {
        let query = dns_query(0x1234, "cp.cloudflare.com");
        assert_eq!(&query[..12], &[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&query[12..], b"\x02cp\x0acloudflare\x03com\x00\x00\x01\x00\x01");
        // The query echoed back as an answer, with a CNAME and an A record (compressed names).
        let mut answer = query.clone();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        answer[6..8].copy_from_slice(&[0, 2]);
        answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 16, 132, 229]);
        assert_eq!(dns_answer(0x1234, &answer), Ok(vec![std::net::Ipv4Addr::new(104, 16, 132, 229)]));
        assert!(dns_answer(0x4321, &answer).is_err(), "another query's answer");
        let mut refused = query.clone();
        refused[2..4].copy_from_slice(&[0x81, 0x85]);
        assert_eq!(dns_answer(0x1234, &refused), Err("refused".into()));
        let mut nxdomain = query.clone();
        nxdomain[2..4].copy_from_slice(&[0x81, 0x83]);
        assert_eq!(dns_answer(0x1234, &nxdomain), Err("no such name".into()));
        assert!(dns_answer(0x1234, &answer[..answer.len() - 2]).is_err(), "cut short");
        assert!(dns_answer(0x1234, &query).is_err(), "a query is no answer");
    }
}
