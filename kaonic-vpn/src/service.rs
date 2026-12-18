//! The running VPN. Packets from the TUN device go to the peer that owns the destination,
//! or to every peer for broadcast and multicast. Packets from a peer go into the TUN device
//! only if their source belongs to that peer. LAN multicast and broadcast are forwarded by
//! rule.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use kaonic_mesh::links::{Links, Received};
use kaonic_mesh::log_limit::LogLimit;
use kaonic_mux::{Kind, Message};
use tokio::sync::{Notify, broadcast, mpsc};

use crate::ip::{self, Cidr, Summary};
use crate::capture::Verdict;
use crate::forward::{self, Emit, Forward};
use crate::table::{Hello, RemoteRoute, Table, Update, tunnel_address};
use crate::tun::{self, Tun};
use crate::share::{self, Exposed, Facts, GatewaySettings, LanNet, Managed, NetworkCheck, NetworkConflict, Plan, PlanInput, ShareSettings, Skipped, UplinkRoutes, UplinkSettings};
use crate::{firewall, flood, kernel, probe};

/// Mux streams.
const STREAM_IP: u8 = 1;
const STREAM_CONTROL: u8 = 2;
/// HELLO interval. HELLOs are not acknowledged; a lost one is covered by the next.
const HELLO_EVERY: Duration = Duration::from_secs(30);
/// A gateway not heard from for this long is dropped.
const GATEWAY_STALE: Duration = Duration::from_secs(100);
/// A client network whose route goes away is kept this long, so a moment without it (networkd
/// reconfiguring the interface) does not stop DHCP or move the node's subnet.
const LAN_HOLD: Duration = Duration::from_secs(20);
/// A custom client network no longer wanted is not taken for a client network this long,
/// while its address winds down.
const SERVED_HOLD: Duration = Duration::from_secs(15 * 60);
/// Max packets read from the TUN device per flush, so they can share link packets.
const BATCH: usize = 64;
/// Size of the packet log for the API.
const LOG: usize = 256;
/// Max datagrams queued for the LAN sockets; more are dropped and counted.
const EMIT_QUEUE: usize = 256;
/// A fault that repeats for every packet (TUN reads and writes) is logged at most this often.
const FAULT_LOG_EVERY: Duration = Duration::from_secs(10);
/// How often the route and network threads look for work besides new plans (exit, dnsmasq).
const WORKER_POLL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct VpnConfig {
    pub network: Cidr,
    pub interface: String,
    /// Extra prefixes we advertise to peers.
    pub advertise: Vec<Cidr>,
    /// Max mux packet size on a link; sets the TUN MTU.
    pub max_packet: usize,
    pub limits: VpnLimits,
    /// Client networks, gateway and uplink settings (can change while running).
    pub share: ShareSettings,
    /// Network-wide sharing laid over `share` (can change while running).
    pub managed: Option<Managed>,
    /// Multicast and broadcast forwarding rules (can change while running).
    pub forward: Vec<forward::Rule>,
}

/// Limits on what peers may do to this node.
#[derive(Clone, Debug)]
pub struct VpnLimits {
    /// Shorter advertised prefixes are refused.
    pub min_prefix_len: u8,
    /// Max advertised prefixes accepted from all peers together.
    pub max_prefixes: usize,
    /// Broadcast and multicast per source: packets per second, and burst.
    pub flood_rate: u32,
    pub flood_burst: u32,
    /// Chatter groups (mDNS, SSDP, 224.0.0.0/24) to flood anyway.
    pub flood_allow: Vec<Cidr>,
    /// Management ports blocked on the tunnel.
    pub protected_tcp: Vec<u16>,
    pub protected_udp: Vec<u16>,
    /// Retransmit lost packets between hubs. All nodes must agree.
    pub arq: bool,
}

impl Default for VpnLimits {
    fn default() -> Self {
        Self { min_prefix_len: 8, max_prefixes: 256, flood_rate: 10, flood_burst: 20, flood_allow: Vec::new(), protected_tcp: vec![80, 443], protected_udp: vec![8781], arq: false }
    }
}

/// The newest value for a worker thread. Values set while it is busy replace each other, so
/// nothing queues up however often they change.
struct Latest<T> {
    value: Mutex<Option<T>>,
    ready: Condvar,
}

impl<T> Latest<T> {
    fn new() -> Self {
        Self { value: Mutex::new(None), ready: Condvar::new() }
    }

    fn set(&self, value: T) {
        *self.value.lock().expect("latest lock") = Some(value);
        self.ready.notify_one();
    }

    /// The newest value, or None if none came within `wait`.
    fn take(&self, wait: Duration) -> Option<T> {
        let value = self.value.lock().expect("latest lock");
        let (mut value, _) = self.ready.wait_timeout_while(value, wait, |value| value.is_none()).expect("latest lock");
        value.take()
    }
}

impl VpnConfig {
    pub fn mtu(&self) -> u16 {
        kaonic_mux::max_payload(self.max_packet).min(1500) as u16
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub dropped: u64,
    /// Unix milliseconds.
    pub last_tx_ms: Option<i64>,
    pub last_rx_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Tx,
    Rx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketLog {
    pub ts_ms: i64,
    pub direction: Direction,
    pub summary: Summary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    pub peer: String,
    pub tunnel: Option<Ipv4Addr>,
    /// `active` (link up, HELLO heard), `pending` (link up, no HELLO yet), `closed`.
    pub state: &'static str,
    pub advertised: Vec<Cidr>,
    pub counters: Counters,
}

/// Gateway state for the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayStatus {
    pub settings: GatewaySettings,
    pub active: bool,
    pub egress: Option<String>,
    /// Destinations offered to peers now; 0.0.0.0/0 only while internet works.
    pub announced: Vec<Cidr>,
    pub available_interfaces: Vec<String>,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkStatus {
    pub settings: UplinkSettings,
    pub active: bool,
    /// The gateway taking the default route, else the first one in use.
    pub peer: Option<String>,
    /// Every destination sent to a gateway.
    pub routes: Vec<Cidr>,
    /// Gateways in use, with their destinations.
    pub uplinks: Vec<UplinkRoutes>,
    /// Destinations skipped because they clash with this node's networks.
    pub conflicts: Vec<Skipped>,
    pub detail: Option<String>,
}

/// The node's own internet: its upstream interface and probe state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InternetStatus {
    /// The interface holding the default route outside the tunnel.
    pub upstream: Option<String>,
    /// Counted as working: probed, or trusted (`trust_default_route`).
    pub working: bool,
    /// Trusted without probing.
    pub trusted: bool,
    pub state: probe::State,
    pub detail: Option<String>,
    /// Unix seconds of the last probe.
    pub last_probe_ts: Option<i64>,
    /// The node uses it rather than a default route from the mesh.
    pub own: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub interface: String,
    pub network: Cidr,
    pub tunnel: Ipv4Addr,
    pub mtu: u16,
    pub advertised: Vec<Cidr>,
    pub remote: Vec<RemoteRoute>,
    pub installed: BTreeSet<Cidr>,
    pub counters: Counters,
    pub peers: Vec<PeerStatus>,
    pub last_error: Option<String>,
    pub share: ShareSettings,
    /// Network-wide sharing laid over `share`, if any.
    pub managed: Option<Managed>,
    /// Our client networks and their mapped prefixes.
    pub lans: Vec<LanNet>,
    /// Why the custom client network cannot be routed, if so.
    pub lan_conflict: Option<NetworkConflict>,
    /// The custom client network is set but not served: client networks or their routes are
    /// off, or its interface has no network yet.
    pub lan_unserved: bool,
    /// Why the last sharing plan could not be applied in full (it is tried again), if so.
    pub share_error: Option<String>,
    pub gateway: GatewayStatus,
    pub uplink: UplinkStatus,
    pub internet: InternetStatus,
    /// Peers offering to be a gateway, with their destinations.
    pub gateways: Vec<(String, Vec<Cidr>)>,
    /// Upstream networks of this node and where the mesh reaches them.
    pub exposed: Vec<Exposed>,
    /// What the client networks are told by DHCP, if served.
    pub client_dhcp: Option<share::Dhcp>,
}

/// Sharing state: settings, detected networks, and what is active.
struct Share {
    settings: ShareSettings,
    /// Network-wide sharing laid over `settings` ([`share::managed`]).
    managed: Option<Managed>,
    lans: Vec<LanNet>,
    /// Mapping attempts per client subnet (bumped on a clash with another node).
    attempts: HashMap<Cidr, u32>,
    /// Custom client networks served, with when last wanted.
    served: HashMap<Cidr, Instant>,
    /// Why the custom client network cannot be routed, if so.
    conflict: Option<NetworkConflict>,
    /// The custom client network is set but not served.
    unserved: bool,
    /// Why the last plan failed to apply, until one applies.
    error: Option<String>,
    /// Client subnets per interface, with when their connected route was last seen.
    seen: HashMap<(String, Cidr), Instant>,
    /// Upstream networks and where the mesh reaches them.
    exposed: Vec<Exposed>,
    /// Mapping attempts per upstream network.
    expose_attempts: HashMap<Cidr, u32>,
    /// Upstream networks per interface, with when their connected route was last seen.
    expose_seen: HashMap<(String, Cidr), Instant>,
    /// Gateways heard, with their destinations and when.
    gateways: HashMap<String, (Vec<Cidr>, Instant)>,
    gateway: GatewayStatus,
    uplink: UplinkStatus,
    internet: InternetStatus,
    /// Probe results of the upstream, while it needs probing (the probe thread fills it).
    health: Option<probe::Health>,
    /// The last plan sent to the network thread.
    planned: Plan,
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as i64)
}

struct State {
    table: Table,
    installed: BTreeSet<Cidr>,
    counters: Counters,
    peers: HashMap<String, Counters>,
    log: VecDeque<PacketLog>,
    last_error: Option<String>,
    /// Flood limits: per source address (outgoing) and per peer (incoming).
    flood_out: flood::Limiter<Ipv4Addr>,
    flood_in: flood::Limiter<String>,
    /// Peers whose wrong tunnel address was already logged.
    wrong_tunnel: HashSet<String>,
}

pub struct Vpn {
    links: Arc<Links>,
    config: VpnConfig,
    tun: Tun,
    state: Mutex<State>,
    /// The routes the kernel should have, for the route thread.
    routes: Arc<Latest<BTreeSet<Cidr>>>,
    /// TUN read and write failures, logged at most every [`FAULT_LOG_EVERY`].
    fault_log: Mutex<LogLimit>,
    /// Packet capture (off until started).
    pub capture: crate::capture::Capture,
    /// Retransmission between hubs.
    pub reliable: Arc<crate::reliable::Reliable>,
    identity: String,
    share: Mutex<Share>,
    /// The newest sharing plan, for the network thread.
    net: Arc<Latest<Plan>>,
    /// Forwarding rules and counters. Taken only after `state` is released, except in the
    /// flood checks, which take `state` then this.
    forward: Mutex<Forward>,
    /// Datagrams for the LAN sockets.
    emits: mpsc::Sender<Emit>,
    forward_changed: Notify,
    /// The upstream's internet came or went: re-plan and tell peers at once.
    internet_changed: Notify,
    /// Where sharing state is kept across restarts of the hub; None in tests.
    state_dir: Option<std::path::PathBuf>,
}

/// Test handles for a VPN started with [`Vpn::start_detached`].
pub struct Detached {
    /// The kernel end of the in-memory TUN device.
    pub tun: tun::TunPipe,
    /// Datagrams the LAN sockets would send.
    pub emits: mpsc::Receiver<Emit>,
}

impl State {
    fn record(&mut self, peer: Option<&str>, direction: Direction, summary: Summary) {
        let now = now_ms();
        let bytes = summary.len as u64;
        let count = |counters: &mut Counters| match direction {
            Direction::Tx => {
                counters.tx_packets += 1;
                counters.tx_bytes += bytes;
                counters.last_tx_ms = Some(now);
            }
            Direction::Rx => {
                counters.rx_packets += 1;
                counters.rx_bytes += bytes;
                counters.last_rx_ms = Some(now);
            }
        };
        count(&mut self.counters);
        if let Some(peer) = peer {
            count(self.peers.entry(peer.to_owned()).or_default());
        }
        if self.log.len() == LOG {
            self.log.pop_back();
        }
        self.log.push_front(PacketLog { ts_ms: now, direction, summary });
    }

    fn drop_one(&mut self, peer: Option<&str>) {
        self.counters.dropped += 1;
        if let Some(peer) = peer {
            self.peers.entry(peer.to_owned()).or_default().dropped += 1;
        }
    }
}

impl Vpn {
    /// Opens and configures the TUN device and starts the VPN.
    pub async fn start(links: Arc<Links>, identity_hash: &str, config: VpnConfig) -> std::io::Result<Arc<Self>> {
        let tun = Tun::open(&config.interface)?;
        let me = tunnel_address(&config.network, identity_hash);
        // `ip` and firewall tools are blocking processes; run them off the async runtime.
        let (interface, network, mtu) = (config.interface.clone(), config.network, config.mtu());
        tokio::task::spawn_blocking(move || tun::configure(&interface, me, &network, mtu)).await.map_err(std::io::Error::other)??;
        log::info!("vpn: {} is {me} on {}, MTU {}", config.interface, config.network, config.mtu());
        let (interface, tcp, udp) = (config.interface.clone(), config.limits.protected_tcp.clone(), config.limits.protected_udp.clone());
        match tokio::task::spawn_blocking(move || firewall::protect(&interface, &tcp, &udp)).await.map_err(std::io::Error::other)? {
            Ok(tool) => log::info!("vpn: management ports closed to {} ({tool})", config.interface),
            Err(error) => log::warn!("vpn: {error}"),
        }
        let (vpn, emits) = Self::launch(links, identity_hash, config, tun, true)?;
        #[cfg(target_os = "linux")]
        tokio::spawn(crate::lan::run(vpn.clone(), emits));
        #[cfg(not(target_os = "linux"))]
        drop(emits);
        Ok(vpn)
    }

    /// Starts the VPN on an in-memory TUN device, without touching the system. For tests.
    pub fn start_detached(links: Arc<Links>, identity_hash: &str, config: VpnConfig) -> std::io::Result<(Arc<Self>, Detached)> {
        let (tun, pipe) = Tun::pipe(&config.interface);
        let (vpn, emits) = Self::launch(links, identity_hash, config, tun, false)?;
        Ok((vpn, Detached { tun: pipe, emits }))
    }

    /// Starts the VPN on `tun`. Kernel routes and sharing plans are applied only if `system`.
    fn launch(links: Arc<Links>, identity_hash: &str, config: VpnConfig, tun: Tun, system: bool) -> std::io::Result<(Arc<Self>, mpsc::Receiver<Emit>)> {
        let me = tunnel_address(&config.network, identity_hash);
        let mut table = Table::new(me, config.advertise.clone(), config.network, config.limits.min_prefix_len, config.limits.max_prefixes);
        table.set_system_routes(kernel::routes(&config.interface));
        let state = State {
            table,
            installed: BTreeSet::new(),
            counters: Counters::default(),
            peers: HashMap::new(),
            log: VecDeque::with_capacity(LOG),
            last_error: None,
            flood_out: flood::Limiter::new(config.limits.flood_rate, config.limits.flood_burst),
            flood_in: flood::Limiter::new(config.limits.flood_rate, config.limits.flood_burst),
            wrong_tunnel: HashSet::new(),
        };
        let routes = Arc::new(Latest::new());
        let net = Arc::new(Latest::new());
        // What a hub that ran before set up: its slots, and the addresses it added (not taken
        // for client networks while they are removed).
        let state_dir = system.then(|| std::path::PathBuf::from(share::STATE_DIR));
        let (attempts, expose_attempts) = state_dir.as_ref().map(|dir| share::load_slots(&dir.join(share::SLOTS_FILE))).unwrap_or_default();
        let served: HashMap<Cidr, Instant> = state_dir
            .as_ref()
            .map(|dir| share::load_addresses(&dir.join(share::ADDRESSES_FILE)))
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(_, address, length)| Cidr::new(address, length))
            .filter(|network| !config.share.mapping_pool.overlaps(network))
            .map(|network| (network, Instant::now()))
            .collect();
        let share = Share {
            settings: config.share.clone(),
            managed: config.managed.clone(),
            lans: Vec::new(),
            attempts,
            served,
            conflict: None,
            unserved: false,
            error: None,
            seen: HashMap::new(),
            exposed: Vec::new(),
            expose_attempts,
            expose_seen: HashMap::new(),
            gateways: HashMap::new(),
            gateway: GatewayStatus { settings: config.share.gateway.clone(), active: false, egress: None, announced: Vec::new(), available_interfaces: Vec::new(), detail: None },
            uplink: UplinkStatus { settings: config.share.uplink.clone(), active: false, peer: None, routes: Vec::new(), uplinks: Vec::new(), conflicts: Vec::new(), detail: None },
            internet: InternetStatus { upstream: None, working: false, trusted: false, state: probe::State::Unknown, detail: None, last_probe_ts: None, own: false },
            health: None,
            planned: Plan::default(),
        };
        let (reliable, received) = crate::reliable::Reliable::start(links.clone(), config.limits.arq);
        let forward = Forward::new(me, config.network, usize::from(config.mtu()), config.forward.clone(), config.share.client_interfaces());
        let (emits, emitted) = mpsc::channel(EMIT_QUEUE);
        let vpn = Arc::new(Self {
            links,
            config,
            tun,
            state: Mutex::new(state),
            routes: routes.clone(),
            fault_log: Mutex::new(LogLimit::new(FAULT_LOG_EVERY)),
            capture: Default::default(),
            reliable,
            identity: identity_hash.to_owned(),
            share: Mutex::new(share),
            net: net.clone(),
            forward: Mutex::new(forward),
            emits,
            forward_changed: Notify::new(),
            internet_changed: Notify::new(),
            state_dir,
        });
        if system {
            let worker = Arc::downgrade(&vpn);
            let interface = vpn.config.interface.clone();
            std::thread::Builder::new().name("vpn-routes".into()).spawn(move || route_worker(interface, routes, worker))?;
            let worker = Arc::downgrade(&vpn);
            let interface = vpn.config.interface.clone();
            let addresses = vpn.state_dir.as_ref().map(|dir| dir.join(share::ADDRESSES_FILE));
            std::thread::Builder::new().name("vpn-net".into()).spawn(move || net_worker(interface, net, worker, addresses))?;
            let worker = Arc::downgrade(&vpn);
            std::thread::Builder::new().name("vpn-probe".into()).spawn(move || probe_worker(worker))?;
        }
        vpn.refresh_share();

        let outgoing = vpn.clone();
        tokio::spawn(async move { outgoing.carry_out().await });
        let incoming = vpn.clone();
        tokio::spawn(async move { incoming.carry_in(received).await });
        let hellos = vpn.clone();
        let changes = vpn.links.changes();
        tokio::spawn(async move { hellos.keep_peers(changes).await });
        Ok((vpn, emitted))
    }

    fn error(&self, error: String) {
        log::warn!("vpn: {error}");
        self.state.lock().expect("vpn lock").last_error = Some(error);
    }

    /// Like [`Self::error`], for a fault that may repeat for every packet.
    fn packet_error(&self, error: String) {
        if let Some(skipped) = self.fault_log.lock().expect("vpn fault log lock").allow(Instant::now()) {
            log::warn!("vpn: {error} ({skipped} more not logged)");
        }
        self.state.lock().expect("vpn lock").last_error = Some(error);
    }

    /// TUN → links.
    async fn carry_out(&self) {
        let mut buffer = vec![0u8; 65536];
        let mut queues: HashMap<String, VecDeque<Message>> = HashMap::new();
        loop {
            let first = match self.tun.read(&mut buffer).await {
                Ok(length) => length,
                Err(error) => {
                    self.packet_error(format!("reading {}: {error}", self.config.interface));
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let mut length = Some(first);
            let mut taken = 0;
            let established = self.links.established();
            while let Some(len) = length {
                let _ = self.route_out(&buffer[..len], &established, &mut queues);
                taken += 1;
                length = if taken < BATCH { self.tun.try_read(&mut buffer).ok().flatten() } else { None };
            }
            self.flush(&mut queues).await;
        }
    }

    /// Sends the queued messages, packing several per link packet.
    async fn flush(&self, queues: &mut HashMap<String, VecDeque<Message>>) {
        for (peer, queue) in queues.iter_mut() {
            loop {
                let (packet, too_large) = kaonic_mux::pack(queue, self.config.max_packet);
                if too_large > 0 {
                    let mut state = self.state.lock().expect("vpn lock");
                    (0..too_large).for_each(|_| state.drop_one(Some(peer)));
                }
                let Some(packet) = packet else { break };
                if !self.reliable.send(peer, &packet).await {
                    self.state.lock().expect("vpn lock").drop_one(Some(peer));
                }
            }
        }
        queues.retain(|_, queue| !queue.is_empty());
    }

    /// Whether a forwarding rule carries this group, even if it is chatter.
    fn forwarded(&self, dst: Ipv4Addr, to_mesh: bool) -> bool {
        self.forward.lock().expect("vpn forward lock").carries(dst, to_mesh)
    }

    /// Queues a packet for the destination's peer, or every peer. Err gives the drop reason.
    fn route_out(&self, packet: &[u8], established: &[String], queues: &mut HashMap<String, VecDeque<Message>>) -> Result<(), &'static str> {
        self.route_out_for(packet, None, established, queues)
    }

    /// Like [`Self::route_out`], but floods count against `budget` instead of the packet's source.
    fn route_out_for(&self, packet: &[u8], budget: Option<Ipv4Addr>, established: &[String], queues: &mut HashMap<String, VecDeque<Message>>) -> Result<(), &'static str> {
        let mut state = self.state.lock().expect("vpn lock");
        let Some(summary) = ip::summarize(packet) else {
            state.drop_one(None);
            self.capture.record(Direction::Tx, None, false, packet, Verdict::Dropped, Some("not_ipv4"));
            return Err("not_ipv4");
        };
        let targets: Vec<String> = if ip::is_flooded(summary.dst, &self.config.network) {
            // Each peer is a separate transmission: drop chatter and rate-limit per source.
            if flood::is_chatter(&summary, &self.config.limits.flood_allow) && !self.forwarded(summary.dst, true) {
                state.drop_one(None);
                self.capture.record(Direction::Tx, None, true, packet, Verdict::Dropped, Some("destination_not_allowed"));
                return Err("destination_not_allowed");
            }
            if !state.flood_out.allow(&budget.unwrap_or(summary.src), Instant::now()) {
                state.drop_one(None);
                self.capture.record(Direction::Tx, None, true, packet, Verdict::Dropped, Some("rate_limited"));
                return Err("rate_limited");
            }
            established.to_vec()
        } else {
            match state.table.route(summary.dst).map(str::to_owned) {
                // Forwarded from a peer back into the mesh: never.
                Some(peer) if state.table.peer_source(summary.src) => {
                    state.drop_one(None);
                    self.capture.record(Direction::Tx, Some(&peer), false, packet, Verdict::Dropped, Some("would_loop"));
                    return Err("would_loop");
                }
                Some(peer) if established.contains(&peer) => vec![peer],
                _ => Vec::new(),
            }
        };
        let flood = ip::is_flooded(summary.dst, &self.config.network);
        if targets.is_empty() {
            let reason = if flood { "no_peers" } else { "no_route" };
            state.drop_one(None);
            self.capture.record(Direction::Tx, None, flood, packet, Verdict::Dropped, Some(reason));
            return Err(reason);
        }
        self.capture.record(Direction::Tx, (!flood).then(|| targets[0].as_str()), flood, packet, Verdict::Sent, None);
        for peer in &targets {
            state.record(Some(peer), Direction::Tx, summary);
            queues.entry(peer.clone()).or_default().push_back(Message { kind: Kind::Data, stream: STREAM_IP, payload: packet.to_vec() });
        }
        Ok(())
    }

    /// A multicast or broadcast datagram from a client network. Flooded to
    /// peers if a rule carries it.
    pub async fn lan_datagram(&self, interface: &str, src: SocketAddrV4, dst: Ipv4Addr, port: u16, payload: &[u8]) {
        let Some(outgoing) = self.forward.lock().expect("vpn forward lock").from_lan(interface, src, dst, port, payload, Instant::now()) else { return };
        self.send_forwarded(outgoing).await;
    }

    /// Like [`Self::lan_datagram`], from a captured IPv4 packet (fragments are reassembled).
    pub async fn lan_packet(&self, interface: &str, link_broadcast: bool, packet: &[u8], networks: &[Cidr], local: &[Ipv4Addr]) {
        let Some(outgoing) = self.forward.lock().expect("vpn forward lock").from_lan_packet(interface, link_broadcast, packet, networks, local, Instant::now()) else { return };
        self.send_forwarded(outgoing).await;
    }

    async fn send_forwarded(&self, outgoing: forward::Outgoing) {
        // Counted against this node's flood budget, whatever the source address.
        let me = self.state.lock().expect("vpn lock").table.me;
        let established = self.links.established();
        let mut queues: HashMap<String, VecDeque<Message>> = HashMap::new();
        // Send all fragments or none; a partial datagram only wastes air time.
        let sent = outgoing.packets.iter().all(|packet| self.route_out_for(packet, Some(me), &established, &mut queues).is_ok());
        if sent {
            self.flush(&mut queues).await;
        }
        self.forward.lock().expect("vpn forward lock").sent(&outgoing, sent);
    }

    /// Sets forwarding rules (validated by the API with [`forward::validate`]).
    pub fn set_forward(&self, rules: Vec<forward::Rule>) {
        self.forward.lock().expect("vpn forward lock").set_rules(rules);
        self.forward_changed.notify_one();
    }

    pub fn forward_rules(&self) -> Vec<forward::Rule> {
        self.forward.lock().expect("vpn forward lock").rules()
    }

    /// The rules with counters and LAN state.
    pub fn forward_status(&self) -> Vec<forward::RuleStatus> {
        self.forward.lock().expect("vpn forward lock").status()
    }

    /// For the LAN side: the forwarding state.
    #[cfg(target_os = "linux")]
    pub(crate) fn forward(&self) -> std::sync::MutexGuard<'_, Forward> {
        self.forward.lock().expect("vpn forward lock")
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn forward_changed(&self) {
        self.forward_changed.notified().await;
    }

    /// Links → TUN.
    async fn carry_in(&self, mut received: broadcast::Receiver<Received>) {
        loop {
            let message = match received.recv().await {
                Ok(message) => message,
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    let mut state = self.state.lock().expect("vpn lock");
                    (0..missed).for_each(|_| state.drop_one(None));
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let Ok(frames) = kaonic_mux::parse(&message.packet) else { continue };
            let mut routes_changed = false;
            for frame in frames {
                match (frame.kind, frame.stream) {
                    (Kind::Data, STREAM_IP) => {
                        let accepted = {
                            let mut state = self.state.lock().expect("vpn lock");
                            let verdict = match ip::summarize(frame.payload) {
                                None => Err("not_ipv4"),
                                Some(summary) if !state.table.allowed_source(&message.peer, summary.src) => Err("source_not_allowed"),
                                // Don't relay to every network this hub reaches.
                                Some(summary) if !state.table.accepts_destination(summary.dst) => Err("destination_not_allowed"),
                                Some(summary) if ip::is_flooded(summary.dst, &self.config.network) && flood::is_chatter(&summary, &self.config.limits.flood_allow) && !self.forwarded(summary.dst, false) => Err("destination_not_allowed"),
                                Some(summary) if ip::is_flooded(summary.dst, &self.config.network) && !state.flood_in.allow(&message.peer, Instant::now()) => Err("rate_limited"),
                                Some(summary) => Ok(summary),
                            };
                            match verdict {
                                Ok(summary) => {
                                    state.record(Some(&message.peer), Direction::Rx, summary);
                                    let flood = ip::is_flooded(summary.dst, &self.config.network);
                                    self.capture.record(Direction::Rx, Some(&message.peer), flood, frame.payload, Verdict::Delivered, None);
                                    Some(flood)
                                }
                                Err(reason) => {
                                    state.drop_one(Some(&message.peer));
                                    self.capture.record(Direction::Rx, Some(&message.peer), false, frame.payload, Verdict::Dropped, Some(reason));
                                    None
                                }
                            }
                        };
                        // Also to client networks if a rule says so. Never to another peer.
                        let emitted_broadcast = accepted == Some(true) && {
                            let mut forward = self.forward.lock().expect("vpn forward lock");
                            match forward.from_mesh(frame.payload, Instant::now()) {
                                Some(emit) => {
                                    let broadcast = emit.address.is_broadcast();
                                    match self.emits.try_send(emit) {
                                        Ok(()) => broadcast,
                                        Err(mpsc::error::TrySendError::Full(emit) | mpsc::error::TrySendError::Closed(emit)) => {
                                            forward.emit_failed(&emit.rule);
                                            false
                                        }
                                    }
                                }
                                None => false,
                            }
                        };
                        // The kernel hands a broadcast sent on a LAN to this node's own sockets
                        // too (unlike multicast, which is sent with loopback off), so a broadcast
                        // re-sent on a client network skips the tunnel: local apps would get it twice.
                        if accepted.is_some() && !emitted_broadcast && let Err(error) = self.tun.write(frame.payload).await {
                            self.packet_error(format!("writing {}: {error}", self.config.interface));
                        }
                    }
                    (Kind::Control, STREAM_CONTROL) if frame.payload.starts_with(b"KVG1") => {
                        if let Some(routes) = share::decode_gateway(frame.payload) {
                            let mut share = self.share.lock().expect("vpn share lock");
                            let changed = share.gateways.get(&message.peer).map(|(known, _)| known) != Some(&routes);
                            if routes.is_empty() {
                                share.gateways.remove(&message.peer);
                            } else {
                                share.gateways.insert(message.peer.clone(), (routes, Instant::now()));
                            }
                            routes_changed |= changed;
                        }
                    }
                    (Kind::Control, STREAM_CONTROL) => {
                        if let Some(hello) = Hello::decode(frame.payload) {
                            let mut state = self.state.lock().expect("vpn lock");
                            let described = format!("{}{}", hello.tunnel, if hello.advertised.is_empty() { String::new() } else { format!(", routes {:?}", hello.advertised.iter().map(ToString::to_string).collect::<Vec<_>>()) });
                            let known = state.table.peer(&message.peer).is_some();
                            match state.table.update(&message.peer, hello, now_ms() / 1000) {
                                Update::Changed => {
                                    // A peer's first HELLO is news; its later changes are route churn.
                                    let level = if known { log::Level::Debug } else { log::Level::Info };
                                    log::log!(level, "vpn: {} is {described}", message.peer);
                                    routes_changed = true;
                                }
                                Update::WrongTunnel { claimed, expected } => {
                                    if state.wrong_tunnel.insert(message.peer.clone()) {
                                        log::warn!("vpn: {} claims tunnel address {claimed}, but its identity gives {expected}: ignoring its HELLO", message.peer);
                                    }
                                }
                                Update::Unchanged | Update::Throttled => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            if routes_changed {
                self.sync_routes();
                if self.refresh_share() {
                    self.send_hello(self.links.established()).await;
                }
            }
        }
    }

    /// Sends HELLO to new peers and periodically to all. Removes peers whose link closed.
    async fn keep_peers(&self, mut changes: broadcast::Receiver<String>) {
        let mut every = tokio::time::interval(HELLO_EVERY);
        loop {
            let to: Vec<String> = tokio::select! {
                change = changes.recv() => match change {
                    Ok(peer) => {
                        let established = self.links.established();
                        if established.contains(&peer) {
                            vec![peer]
                        } else {
                            // Its gateway offer goes with it: re-plan now, not at the next tick.
                            self.forget_closed(&established);
                            if self.refresh_share() { established } else { Vec::new() }
                        }
                    }
                    // A missed close would leave its peer's routes: check every peer.
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let established = self.links.established();
                        self.forget_closed(&established);
                        self.refresh_share();
                        established
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                _ = self.internet_changed.notified() => {
                    self.refresh_share();
                    self.links.established()
                }
                _ = every.tick() => {
                    // Kernel routes may have changed, which changes what peers may advertise.
                    let changed = self.state.lock().expect("vpn lock").table.set_system_routes(kernel::routes(&self.config.interface));
                    if changed {
                        self.sync_routes();
                    }
                    self.refresh_share();
                    self.capture.tidy();
                    self.links.established()
                }
            };
            self.send_hello(to).await;
        }
    }

    /// Forgets the routes, counters and retransmission state of peers whose link is down.
    fn forget_closed(&self, established: &[String]) {
        {
            let mut state = self.state.lock().expect("vpn lock");
            let gone: Vec<String> = state.table.peers().map(|(peer, _)| peer.clone()).filter(|peer| !established.contains(peer)).collect();
            for peer in &gone {
                state.table.remove(peer);
            }
            state.peers.retain(|peer, _| established.contains(peer));
            state.wrong_tunnel.retain(|peer| established.contains(peer));
        }
        self.reliable.forget_closed(established);
        self.sync_routes();
    }

    /// Sends our HELLO and gateway announcement to `to`.
    async fn send_hello(&self, to: Vec<String>) {
        let hello = self.state.lock().expect("vpn lock").table.hello().encode();
        let gateway = {
            let share = self.share.lock().expect("vpn share lock");
            share::encode_gateway(&share.gateway.announced)
        };
        for peer in to {
            let mut queue: VecDeque<Message> = [
                Message { kind: Kind::Control, stream: STREAM_CONTROL, payload: hello.clone() },
                Message { kind: Kind::Control, stream: STREAM_CONTROL, payload: gateway.clone() },
            ]
            .into();
            while let (Some(packet), _) = kaonic_mux::pack(&mut queue, self.config.max_packet) {
                self.links.send(&peer, &packet).await;
            }
        }
    }

    /// Applies new sharing settings and tells peers.
    pub async fn set_share(&self, settings: ShareSettings) {
        {
            let mut share = self.share.lock().expect("vpn share lock");
            share.gateway.settings = settings.gateway.clone();
            share.uplink.settings = settings.uplink.clone();
            self.forward.lock().expect("vpn forward lock").set_lan_interfaces(settings.client_interfaces());
            share.settings = settings;
        }
        self.forward_changed.notify_one();
        self.refresh_share();
        self.send_hello(self.links.established()).await;
    }

    /// Lays network-wide sharing over the node's own settings (None: its own settings alone),
    /// and tells peers.
    pub async fn set_managed(&self, managed: Option<Managed>) {
        {
            let mut share = self.share.lock().expect("vpn share lock");
            if share.managed == managed {
                return;
            }
            share.managed = managed;
        }
        self.refresh_share();
        self.send_hello(self.links.established()).await;
    }

    /// What a custom client network must not collide with, on this node now.
    pub fn network_check(&self) -> NetworkCheck {
        let settings = self.share_settings();
        let serving = settings.serving_interface().unwrap_or_default();
        let others = share::other_networks(&kernel::all_routes(), &serving, &self.config.interface, &settings.mapping_pool);
        NetworkCheck { tunnel: self.config.network, pool: settings.mapping_pool, expose_pool: settings.expose_pool, others }
    }

    /// The node's own settings, without network-wide sharing.
    pub fn share_settings(&self) -> ShareSettings {
        self.share.lock().expect("vpn share lock").settings.clone()
    }

    /// Recomputes client networks, mapped prefixes, gateway and uplink. Sends the plan to the
    /// network thread if it changed. Returns whether our HELLO changed.
    fn refresh_share(&self) -> bool {
        let routes = kernel::all_routes();
        let addresses = kernel::interface_addresses();
        let tun = self.config.interface.as_str();
        let now = Instant::now();
        let mut share_guard = self.share.lock().expect("vpn share lock");
        let mut state = self.state.lock().expect("vpn lock");
        let share = &mut *share_guard;
        let settings = match &share.managed {
            Some(managed) => share::managed(&share.settings, managed, &self.identity),
            None => share.settings.clone(),
        };
        share.gateway.settings = settings.gateway.clone();
        share.uplink.settings = settings.uplink.clone();
        let slots_before = (share.attempts.clone(), share.expose_attempts.clone());

        // Client and upstream networks, and what the node advertises for them.
        let held = held_lans(&mut share.seen, &client_networks(&routes, &settings.client_interfaces()), now);
        let lans = self.client_lans(share, &state.table, &settings, &held, &addresses, now);
        let exposed = self.exposed(share, &state.table, &settings, &routes, now);
        let local: Vec<Cidr> = lans.iter().map(|lan| lan.mapped).chain(exposed.iter().filter_map(|exposed| exposed.mapped)).chain(settings.advertise.iter().copied()).collect();
        let hello_changed = state.table.set_local(local);
        self.check_custom(share, &state.table, &settings, &routes, &lans);

        // Gateway and uplinks, from the upstream's health and the gateways heard.
        let upstream = find_upstream(share, &settings, &routes, tun);
        let roles = self.roles(share, &settings, &routes, &upstream);
        let announced_changed = share.gateway.announced != roles.announced;
        show_roles(share, &roles, available_interfaces(&routes, tun));
        state.table.set_gateway(roles.announced.clone());
        state.table.set_uplinks(roles.uplinks.iter().map(|uplink| (uplink.peer.clone(), uplink.routes.clone())).collect());
        share.internet = internet_status(share.health.as_ref(), &upstream, roles.own_internet);

        // Clash counts of client subnets that are gone.
        share.attempts.retain(|prefix, _| held.iter().any(|(_, held)| held == prefix));
        let slots = (share.attempts.clone(), share.expose_attempts.clone());

        let remote_sources: Vec<Cidr> = state.table.installed().into_iter().collect();
        let plan = share::plan(&PlanInput {
            tun,
            mtu: self.config.mtu(),
            tunnel_network: self.config.network,
            lans: &lans,
            settings: &settings,
            egress: share.gateway.egress.as_deref(),
            remote_sources: &remote_sources,
            uplinks: roles.uplinks,
            exposed: &exposed,
            client_egress: roles.client_egress.as_deref(),
            upstream_internet: upstream.interface.is_some() && (upstream.trusted || share.health.as_ref().is_none_or(|health| health.state() != probe::State::Offline)),
        });
        let forward_lans: Vec<forward::Lan> = lans.iter().map(|lan| forward::Lan { interface: lan.interface.clone(), subnet: lan.subnet, mapped: lan.mapped }).collect();
        share.lans = lans;
        share.exposed = exposed;
        // Re-apply if one of our addresses has gone missing.
        let missing = plan.addresses.iter().any(|(interface, wanted, _)| !addresses.iter().any(|(name, address)| name == interface && address == wanted));
        if plan != share.planned || missing {
            share.planned = plan.clone();
            self.net.set(plan);
        }
        // The packet path waits for `state`, so the file is written without it.
        drop(state);
        if slots != slots_before
            && let Some(dir) = &self.state_dir
            && let Err(error) = share::save_slots(&dir.join(share::SLOTS_FILE), &slots)
        {
            log::warn!("vpn: cannot keep the client network slots: {error}");
        }
        drop(share_guard);
        self.forward.lock().expect("vpn forward lock").set_lans(forward_lans);
        hello_changed || announced_changed
    }

    /// Whether a node with a lower identity advertises a prefix overlapping `mapped`: of two
    /// nodes that picked the same, the higher identity picks again.
    fn outranked(&self, table: &Table, mapped: &Cidr) -> bool {
        table.advertisers_overlapping(mapped).iter().any(|peer| peer.as_str() < self.identity.as_str())
    }

    /// Where the mesh reaches the client subnet `prefix`: its slot in the pool, moved on
    /// while the node is outranked there. `prefix` itself if it is not mapped (`routed`: the
    /// node serves its own pool subnet) or no slot is left.
    fn map_lan(&self, attempts: &mut HashMap<Cidr, u32>, table: &Table, settings: &ShareSettings, prefix: Cidr, routed: bool) -> Cidr {
        loop {
            let attempt = attempts.get(&prefix).copied().unwrap_or(0);
            if !(settings.map_lans || routed) || attempt >= share::MAX_ATTEMPTS {
                return prefix;
            }
            let mapped = share::mapped_subnet(&self.identity, &prefix, &settings.mapping_pool, attempt);
            if !self.outranked(table, &mapped) {
                return mapped;
            }
            attempts.insert(prefix, attempt + 1);
        }
    }

    /// The client networks to share, from the subnets `held` on the client interfaces. An
    /// interface's first subnet is served as the custom network or the node's own pool
    /// subnet (if set so) and kept for setup; the others are shared mapped or as they are.
    fn client_lans(&self, share: &mut Share, table: &Table, settings: &ShareSettings, held: &[(String, Cidr)], addresses: &[(String, Ipv4Addr)], now: Instant) -> Vec<LanNet> {
        let mut lans: Vec<LanNet> = Vec::new();
        // The custom client network, and those served lately (their addresses wind down).
        let custom = served_custom(settings);
        if let Some((_, subnet)) = custom {
            share.served.insert(subnet, now);
        }
        share.served.retain(|_, at| now.saturating_duration_since(*at) < SERVED_HOLD);
        if !settings.share_lans {
            return lans;
        }
        let serving = settings.serving_interface();
        // The node's own pool subnet is served by the hub's DHCP.
        let routed = settings.route_lans && settings.push_routes;
        for interface in &settings.client_interfaces() {
            let mut own = false;
            let custom_here = custom.filter(|_| serving.as_ref() == Some(interface));
            for prefix in held.iter().filter(|(name, _)| name == interface).map(|(_, prefix)| *prefix) {
                // Skip subnets the hub added itself.
                if ((routed || custom.is_some()) && settings.mapping_pool.overlaps(&prefix)) || share.served.contains_key(&prefix) {
                    continue;
                }
                // The interface's first network is kept for setup next to the custom one.
                if let Some((address, subnet)) = custom_here
                    && !own
                {
                    own = true;
                    lans.push(share::custom_lan(interface, address, subnet, Some(prefix)));
                    continue;
                }
                let mapped = self.map_lan(&mut share.attempts, table, settings, prefix, routed);
                // The interface's first /24 is replaced by the node's own subnet.
                if routed && !own && mapped != prefix && mapped.prefix_len() == 24 {
                    own = true;
                    lans.push(LanNet { interface: interface.clone(), subnet: mapped, mapped, address: Some(mapped.host(1)), base: Some(prefix) });
                    continue;
                }
                let mapped = if settings.map_lans { mapped } else { prefix };
                let address = addresses.iter().find(|(name, address)| name == interface && prefix.contains(*address)).map(|(_, address)| *address);
                lans.push(LanNet { interface: interface.clone(), subnet: prefix, mapped, address, base: None });
            }
        }
        lans
    }

    /// The upstream networks made reachable from the mesh, each at its slot in the expose
    /// pool. Held for a moment after they go away, like client networks.
    fn exposed(&self, share: &mut Share, table: &Table, settings: &ShareSettings, routes: &[kernel::Route], now: Instant) -> Vec<Exposed> {
        let tun = self.config.interface.as_str();
        let interfaces: Vec<String> = settings.expose_interfaces().into_iter().map(|(name, _)| name).collect();
        let held = held_lans(&mut share.expose_seen, &share::expose_candidates(routes, &interfaces), now);
        let connected: Vec<(String, Cidr)> = routes.iter().filter(|route| route.connected && route.prefix.prefix_len() > 0 && route.interface != tun && route.interface != "lo").map(|route| (route.interface.clone(), route.prefix)).collect();
        let input = share::ExposeInput { identity: &self.identity, settings, tunnel_network: self.config.network, networks: &held, connected: &connected };
        let exposed = share::expose(&input, &mut share.expose_attempts, |mapped| self.outranked(table, mapped));
        share.expose_attempts.retain(|network, _| held.iter().any(|(_, held)| held == network));
        exposed
    }

    /// Notes whether the custom client network is served, and whether the mesh can route it.
    fn check_custom(&self, share: &mut Share, table: &Table, settings: &ShareSettings, routes: &[kernel::Route], lans: &[LanNet]) {
        let serving = settings.serving_interface();
        share.unserved = settings.client_network.custom().is_some_and(|(address, _)| serving.is_some() && !lans.iter().any(|lan| Some(&lan.interface) == serving.as_ref() && lan.address == Some(address)));
        share.conflict = match (served_custom(settings), &serving) {
            (Some((_, subnet)), Some(serving)) => share::network_conflict(&subnet, &share::other_networks(routes, serving, &self.config.interface, &settings.mapping_pool), &table.advertisers_overlapping(&subnet)),
            _ => None,
        };
    }

    /// The node's gateway and uplinks, from its upstream and what linked gateways offer.
    fn roles(&self, share: &mut Share, settings: &ShareSettings, routes: &[kernel::Route], upstream: &Upstream) -> share::Roles {
        let connected = kernel::connected(routes, &self.config.interface);
        let established = self.links.established();
        share.gateways.retain(|_, (_, heard)| heard.elapsed() < GATEWAY_STALE);
        let mut offers: Vec<(String, Vec<Cidr>)> = share.gateways.iter().filter(|(peer, _)| established.contains(peer)).map(|(peer, (routes, _))| (peer.clone(), routes.clone())).collect();
        offers.sort();
        let current = share.uplink.uplinks.iter().find(|uplink| uplink.default_route).map(|uplink| uplink.peer.clone());
        share::derive(settings, &Facts { upstream: upstream.interface.as_deref(), internet: upstream.working, connected: &connected, offers: &offers, current: current.as_deref() })
    }

    /// Syncs kernel routes to the TUN device with the table.
    fn sync_routes(&self) {
        let wanted = {
            let mut state = self.state.lock().expect("vpn lock");
            let wanted = state.table.installed();
            if wanted == state.installed {
                return;
            }
            state.installed = wanted.clone();
            wanted
        };
        self.routes.set(wanted);
    }

    pub fn status(&self) -> Status {
        let established = self.links.established();
        let share = self.share.lock().expect("vpn share lock");
        let state = self.state.lock().expect("vpn lock");
        let mut peers: Vec<PeerStatus> = state
            .table
            .peers()
            .map(|(peer, entry)| PeerStatus {
                peer: peer.clone(),
                tunnel: Some(entry.tunnel),
                state: if established.contains(peer) { "active" } else { "closed" },
                advertised: entry.advertised.clone(),
                counters: state.peers.get(peer).copied().unwrap_or_default(),
            })
            .collect();
        for peer in &established {
            if state.table.peer(peer).is_none() {
                peers.push(PeerStatus { peer: peer.clone(), tunnel: None, state: "pending", advertised: Vec::new(), counters: state.peers.get(peer).copied().unwrap_or_default() });
            }
        }
        peers.sort_by(|a, b| a.peer.cmp(&b.peer));
        Status {
            interface: self.config.interface.clone(),
            network: self.config.network,
            tunnel: state.table.me,
            mtu: self.config.mtu(),
            advertised: state.table.local.clone(),
            remote: state.table.remote_routes(),
            installed: state.installed.clone(),
            counters: state.counters,
            peers,
            last_error: state.last_error.clone(),
            share: share.settings.clone(),
            managed: share.managed.clone(),
            lans: share.lans.clone(),
            lan_conflict: share.conflict,
            lan_unserved: share.unserved,
            share_error: share.error.clone(),
            gateway: share.gateway.clone(),
            uplink: share.uplink.clone(),
            internet: {
                // Probe results arrive between refreshes.
                let mut internet = share.internet.clone();
                if let Some(health) = &share.health {
                    internet.state = health.state();
                    internet.detail = health.detail().or(internet.detail);
                    internet.last_probe_ts = health.last_ts;
                }
                internet
            },
            gateways: {
                let mut gateways: Vec<(String, Vec<Cidr>)> = share.gateways.iter().map(|(peer, (routes, _))| (peer.clone(), routes.clone())).collect();
                gateways.sort();
                gateways
            },
            exposed: share.exposed.clone(),
            client_dhcp: share.planned.dhcp.clone(),
        }
    }

    /// The last tunnel packets, newest first.
    pub fn packets(&self, limit: usize) -> Vec<PacketLog> {
        self.state.lock().expect("vpn lock").log.iter().take(limit).copied().collect()
    }
}

/// The node's own way to the internet, as one refresh sees it.
struct Upstream {
    /// The interface holding the default route outside the tunnel.
    interface: Option<String>,
    /// Taken as working without probing.
    trusted: bool,
    working: bool,
}

/// The upstream and whether its internet counts as working. A new upstream starts its
/// probing afresh.
fn find_upstream(share: &mut Share, settings: &ShareSettings, routes: &[kernel::Route], tun: &str) -> Upstream {
    let pinned_egress = settings.gateway.egress_interface.as_deref().filter(|_| settings.gateway.enabled);
    let interface = kernel::upstream(routes, tun, pinned_egress);
    let trusted = settings.gateway.trust_default_route;
    match probed(interface.as_deref(), trusted) {
        Some(interface) if share.health.as_ref().is_some_and(|health| health.interface == interface) => {}
        Some(interface) => share.health = Some(probe::Health::new(interface)),
        None => share.health = None,
    }
    let working = interface.is_some() && (trusted || share.health.as_ref().is_some_and(|health| health.healthy));
    Upstream { interface, trusted, working }
}

/// The connected networks on the client interfaces.
fn client_networks(routes: &[kernel::Route], client_interfaces: &[String]) -> Vec<(String, Cidr)> {
    routes
        .iter()
        .filter(|route| route.connected && route.prefix.prefix_len() > 0 && client_interfaces.contains(&route.interface))
        .map(|route| (route.interface.clone(), route.prefix))
        .collect()
}

/// The custom client network, while the settings have it served.
fn served_custom(settings: &ShareSettings) -> Option<(Ipv4Addr, Cidr)> {
    settings.client_network.custom().filter(|_| settings.share_lans && settings.push_routes)
}

/// The interfaces a gateway could send through: every one with a route, but the tunnel.
fn available_interfaces(routes: &[kernel::Route], tun: &str) -> Vec<String> {
    let mut names: Vec<String> = routes.iter().map(|route| route.interface.clone()).filter(|name| name != tun && name != "lo").collect();
    names.sort();
    names.dedup();
    names
}

/// Shows `roles` in the gateway and uplink status.
fn show_roles(share: &mut Share, roles: &share::Roles, available_interfaces: Vec<String>) {
    share.gateway.announced = roles.announced.clone();
    share.gateway.active = roles.egress.is_some() && !roles.announced.is_empty();
    share.gateway.egress = roles.egress.clone();
    share.gateway.detail = roles.gateway_detail.clone();
    share.gateway.available_interfaces = available_interfaces;

    share.uplink.active = !roles.uplinks.is_empty();
    share.uplink.peer = roles.uplinks.iter().find(|uplink| uplink.default_route).or(roles.uplinks.first()).map(|uplink| uplink.peer.clone());
    share.uplink.routes = {
        let mut all: Vec<Cidr> = roles.uplinks.iter().flat_map(|uplink| uplink.routes.iter().copied()).collect();
        all.sort();
        all
    };
    share.uplink.uplinks = roles.uplinks.clone();
    share.uplink.conflicts = roles.conflicts.clone();
    share.uplink.detail = roles.uplink_detail.clone();
}

/// The internet status of `upstream`, with its probe's view (`health`) if it is probed.
fn internet_status(health: Option<&probe::Health>, upstream: &Upstream, own: bool) -> InternetStatus {
    InternetStatus {
        upstream: upstream.interface.clone(),
        working: upstream.working,
        trusted: upstream.trusted && upstream.interface.is_some(),
        state: health.map_or(probe::State::Unknown, probe::Health::state),
        detail: health.and_then(probe::Health::detail).or_else(|| match &upstream.interface {
            None => Some("No default route outside the mesh.".to_owned()),
            Some(interface) if upstream.trusted => Some(format!("The default route on {interface} is trusted without probing.")),
            Some(_) => None,
        }),
        last_probe_ts: health.and_then(|health| health.last_ts),
        own,
    }
}

/// The upstream whose internet is probed: any default route outside the tunnel, so the node's
/// internet is always known, unless it is trusted without probing.
fn probed(upstream: Option<&str>, trusted: bool) -> Option<&str> {
    upstream.filter(|_| !trusted)
}

/// The client subnets to share: the live ones in their kernel order, then any seen within
/// [`LAN_HOLD`]. Updates `seen`.
fn held_lans(seen: &mut HashMap<(String, Cidr), Instant>, live: &[(String, Cidr)], now: Instant) -> Vec<(String, Cidr)> {
    for key in live {
        seen.insert(key.clone(), now);
    }
    seen.retain(|_, at| now.saturating_duration_since(*at) < LAN_HOLD);
    let mut held: Vec<(String, Cidr)> = live.to_vec();
    let mut extra: Vec<(String, Cidr)> = seen.keys().filter(|key| !live.contains(key)).cloned().collect();
    extra.sort();
    held.extend(extra);
    held
}

/// A plan that failed to apply, tried again after a wait that doubles with each failure.
#[derive(Debug, Default)]
struct Retry {
    plan: Option<Plan>,
    at: Option<Instant>,
    failures: u32,
}

/// The first wait before a failed plan is tried again, and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

impl Retry {
    /// `plan` failed; returns the wait before it is tried again.
    fn failed(&mut self, plan: Plan, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let wait = share::backoff(self.failures, RETRY_FIRST, RETRY_MAX);
        self.plan = Some(plan);
        self.at = Some(now + wait);
        wait
    }

    fn succeeded(&mut self) {
        *self = Self::default();
    }

    /// The failed plan, once its wait is over.
    fn due(&mut self, now: Instant) -> Option<Plan> {
        if self.at.is_some_and(|at| now >= at) {
            self.at = None;
            return self.plan.clone();
        }
        None
    }
}

/// Applies the newest sharing plan on its own thread, since the tools it runs are slow.
/// A plan that fails is tried again until it applies (or a newer one comes). Restarts our
/// own dnsmasq if it exits.
fn net_worker(interface: String, plans: Arc<Latest<Plan>>, vpn: Weak<Vpn>, addresses: Option<std::path::PathBuf>) {
    let mut applier = share::Applier::new(addresses);
    let mut logged = String::new();
    let mut retry = Retry::default();
    loop {
        let plan = plans.take(WORKER_POLL).or_else(|| retry.due(Instant::now()));
        let Some(lan_interfaces) = vpn.upgrade().map(|vpn| vpn.share.lock().expect("vpn share lock").settings.client_interfaces()) else { return };
        let Some(plan) = plan else {
            if let Err(error) = applier.tend(&lan_interfaces) {
                match vpn.upgrade() {
                    Some(vpn) => vpn.error(format!("sharing: {error}")),
                    None => return,
                }
            }
            continue;
        };
        match applier.apply(&interface, &plan, &lan_interfaces) {
            Ok(()) => {
                retry.succeeded();
                if let Some(vpn) = vpn.upgrade() {
                    vpn.share.lock().expect("vpn share lock").error = None;
                }
                let summary = format!(
                    "{} client network(s), routes pushed by DHCP {}, gateway {}, uplink {}",
                    plan.dhcp.as_ref().map_or(0, |dhcp| dhcp.nets.len()),
                    plan.dhcp.as_ref().map_or("off".to_owned(), |dhcp| format!("{} ({}router)", dhcp.routes.len(), if dhcp.router { "" } else { "no " })),
                    if plan.nat_post.iter().any(|rule| rule.iter().any(|part| part == "MASQUERADE") && !rule.iter().any(|part| part == &interface)) { "on" } else { "off" },
                    if plan.uplinks.is_empty() { "off".to_owned() } else { plan.uplink_routes().iter().map(ToString::to_string).collect::<Vec<_>>().join(" ") },
                );
                // Remote routes changing alone is route churn.
                let level = if summary == logged { log::Level::Debug } else { log::Level::Info };
                log::log!(level, "vpn: sharing: {summary}");
                logged = summary;
            }
            Err(error) => {
                let wait = retry.failed(plan, Instant::now());
                match vpn.upgrade() {
                    Some(vpn) => {
                        vpn.share.lock().expect("vpn share lock").error = Some(error.to_string());
                        vpn.error(format!("sharing: {error} (trying again in {}s)", wait.as_secs()));
                    }
                    None => return,
                }
            }
        }
    }
}

/// Probes the upstream's internet every [`probe::EVERY`] (sooner to confirm a change) while
/// sharing needs it, and wakes the VPN when it comes or goes.
fn probe_worker(vpn: Weak<Vpn>) {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let due = {
            let Some(vpn) = vpn.upgrade() else { return };
            let share = vpn.share.lock().expect("vpn share lock");
            let now = now_ms() / 1000;
            share.health.as_ref().filter(|health| health.fresh || health.last_ts.is_none_or(|last| now < last || now - last >= health.interval().as_secs() as i64)).map(|health| (health.interface.clone(), share.settings.upstream_dns()))
        };
        let Some((interface, servers)) = due else { continue };
        let outcome = probe::probe(&interface, &servers);
        let Some(vpn) = vpn.upgrade() else { return };
        let changed = {
            let mut share = vpn.share.lock().expect("vpn share lock");
            match share.health.as_mut().filter(|health| health.interface == interface) {
                Some(health) => {
                    let state = health.state();
                    let changed = health.record(outcome, now_ms() / 1000);
                    if changed {
                        log::info!("vpn: internet on {interface} is {}", if health.healthy { "up" } else { "down" });
                    }
                    // Offline and sign-in differ for the clients' DNS too.
                    changed || state != health.state()
                }
                None => false,
            }
        };
        if changed {
            vpn.internet_changed.notify_one();
        }
    }
}

/// Routes to remove and to add to go from `applied` to `wanted`.
fn route_changes(applied: &BTreeSet<Cidr>, wanted: &BTreeSet<Cidr>) -> (Vec<Cidr>, Vec<Cidr>) {
    (applied.difference(wanted).copied().collect(), wanted.difference(applied).copied().collect())
}

/// Makes the kernel's routes match the newest wanted set on its own thread, so `ip` never
/// stalls packet handling. Sets that come while it works are merged into the next one.
fn route_worker(interface: String, wanted: Arc<Latest<BTreeSet<Cidr>>>, vpn: Weak<Vpn>) {
    let mut applied: BTreeSet<Cidr> = BTreeSet::new();
    loop {
        let Some(wanted) = wanted.take(WORKER_POLL) else {
            if vpn.strong_count() == 0 {
                return;
            }
            continue;
        };
        let (remove, add) = route_changes(&applied, &wanted);
        let mut errors: Vec<String> = Vec::new();
        // Removals first, so a prefix moving between peers never has two routes.
        for prefix in remove {
            if let Err(error) = tun::remove_route(&interface, &prefix) {
                errors.push(error.to_string());
            }
            applied.remove(&prefix);
        }
        for prefix in add {
            // One that fails is tried again with the next set.
            match tun::add_route(&interface, &prefix) {
                Ok(()) => {
                    log::debug!("vpn: route {prefix} via {interface}");
                    applied.insert(prefix);
                }
                Err(error) => errors.push(error.to_string()),
            }
        }
        if let Some(first) = errors.first() {
            match vpn.upgrade() {
                Some(vpn) => vpn.error(if errors.len() == 1 { first.clone() } else { format!("{first} (and {} more route errors)", errors.len() - 1) }),
                None => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_gets_only_the_newest_value() {
        let latest = Latest::new();
        for n in 0..10_000 {
            latest.set(n);
        }
        assert_eq!(latest.take(Duration::ZERO), Some(9_999));
        assert_eq!(latest.take(Duration::from_millis(10)), None);
        let latest = Arc::new(latest);
        let setter = latest.clone();
        std::thread::spawn(move || setter.set(7));
        assert_eq!(latest.take(Duration::from_secs(5)), Some(7));
    }

    #[test]
    fn routes_change_by_difference() {
        let set = |prefixes: &[&str]| prefixes.iter().map(|prefix| prefix.parse().unwrap()).collect::<BTreeSet<Cidr>>();
        let (remove, add) = route_changes(&set(&["192.168.20.0/24", "192.168.30.0/24"]), &set(&["192.168.30.0/24", "192.168.40.0/24"]));
        assert_eq!(remove, vec!["192.168.20.0/24".parse().unwrap()]);
        assert_eq!(add, vec!["192.168.40.0/24".parse().unwrap()]);
        // A peer flapping between two sets many times while the worker was busy: one change.
        let latest = Latest::new();
        for n in 0..64 {
            latest.set(if n % 2 == 0 { set(&["192.168.20.0/24"]) } else { set(&["192.168.21.0/24"]) });
        }
        let (remove, add) = route_changes(&set(&["192.168.21.0/24"]), &latest.take(Duration::ZERO).unwrap());
        assert!(remove.is_empty() && add.is_empty());
    }

    #[test]
    fn any_upstream_is_probed_unless_trusted() {
        assert_eq!(probed(Some("wlan0"), false), Some("wlan0"), "also on a node that neither offers nor takes internet");
        assert_eq!(probed(Some("wlan0"), true), None);
        assert_eq!(probed(None, false), None);
    }

    #[test]
    fn a_plan_that_failed_is_tried_again_after_a_growing_wait() {
        let mut retry = Retry::default();
        let start = Instant::now();
        let plan = Plan { ip_forward: true, ..Plan::default() };
        assert_eq!(retry.due(start), None);
        assert_eq!(retry.failed(plan.clone(), start), RETRY_FIRST);
        assert_eq!(retry.due(start + Duration::from_secs(1)), None, "not yet");
        assert_eq!(retry.due(start + RETRY_FIRST), Some(plan.clone()));
        assert_eq!(retry.due(start + RETRY_FIRST), None, "once per failure");
        assert_eq!(retry.failed(plan.clone(), start), RETRY_FIRST * 2);
        for _ in 0..20 {
            retry.failed(plan.clone(), start);
        }
        assert_eq!(retry.at, Some(start + RETRY_MAX), "capped");
        retry.succeeded();
        assert_eq!((retry.plan, retry.failures), (None, 0));
    }

    #[test]
    fn a_client_network_that_blinks_out_is_held_for_a_moment() {
        let lan = ("br0".to_owned(), "192.168.10.0/24".parse::<Cidr>().unwrap());
        let mut seen = HashMap::new();
        let start = Instant::now();
        assert_eq!(held_lans(&mut seen, std::slice::from_ref(&lan), start), vec![lan.clone()]);
        assert_eq!(held_lans(&mut seen, &[], start + Duration::from_secs(2)), vec![lan.clone()], "held while networkd reconfigures");
        assert!(held_lans(&mut seen, &[], start + LAN_HOLD).is_empty(), "gone for good");
        assert!(seen.is_empty());
    }
}
