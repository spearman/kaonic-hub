//! Shares the VPN with end clients: devices on a node's hotspot, LAN and USB (`br0`,
//! `usb0`). On by default.
//!
//! - **Client networks.** Every Kaonic ships the same LAN (192.168.10.0/24), so each node
//!   serves its clients its own /24 of the pool (10.78.0.0/16), picked by identity, and
//!   advertises it (`route_lans`). The node is `.1` there and the shipped address stays for
//!   setup. If two nodes pick the same /24, the higher identity hash picks again.
//! - **A custom client network** ([`ClientNetwork::Custom`]) is served on the first client
//!   interface instead, the same way, but never re-picked: a clash with another node or
//!   interface is reported as a [`NetworkConflict`]. Other client interfaces keep their /24.
//! - **The shipped network.** Clients still on it reach the mesh behind the node's tunnel
//!   address (MASQUERADE). With `route_lans` off it is mapped 1:1 (`NETMAP`) to the node's
//!   /24 instead, which leaves addresses inside app payloads wrong.
//! - **Routes by DHCP** (`push_routes`). dnsmasq pushes classless static routes (option 121,
//!   and 249 for old Windows) for the tunnel network, the pools and other nodes' networks.
//!   Leases are short ([`LEASE`]), as phones support no DHCP FORCERENEW.
//! - **Router and DNS** are given only while the node forwards somewhere (gateway, uplink,
//!   its own internet, or `lan_router: always`), so a laptop keeps its own internet.
//!   Android ignores option 121 and joins only with a router and a DNS server, so with
//!   `lan_router: auto` it always gets the node as both.
//! - **DNS.** The system dnsmasq is the clients' DNS server: it forwards to `dns_servers`
//!   while the node has internet and refuses at once while it has none, so lookups fail
//!   fast. Our own dnsmasq serves DHCP only, so there clients get `dns_servers` directly.
//! - **Metered.** While clients' internet goes over the radio, DHCP carries Android's
//!   metered hint (option 43), so phones hold back background traffic.
//! - **Forwarding**: `ip_forward`, FORWARD rules between client networks and the tunnel, and
//!   TCP MSS clamped to the tunnel MTU.
//! - **Gateway**: a node with an upstream forwards peers' traffic (MASQUERADE) to the
//!   destinations it offers and announces them with `KVG1`. Everything (0.0.0.0/0) is
//!   offered only while the upstream's internet works.
//! - **Uplink**: a node routes chosen destinations (or everything) to gateway peers whose
//!   announcement covers them. These are main-table routes, so with `default_route` the
//!   node's own traffic goes there too, unless it offers everything itself or prefers its
//!   own working internet (`prefer_own_internet`).
//! - **Exposed upstream networks** ([`expose`]): the network of the Wi-Fi client or a USB
//!   upstream (a /24 or smaller) is mapped 1:1 into the expose pool (10.79.0.0/16) and only
//!   the mapped prefix is announced. The node translates it back (`NETMAP`) and masquerades
//!   the mesh's sources there, so hosts on that network need no route.
//!
//! [`derive()`], [`plan`] and the dnsmasq config builders have no side effects.
//! [`Applier::apply`] runs the tools and blocks, so it runs on the VPN's network thread.
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::ip::Cidr;

/// Gateway announcement on mux stream 2 (`count` 0 withdraws it):
/// `"KVG1" | count u8 | (address[4] | length u8) * count`
const GATEWAY: &[u8; 4] = b"KVG1";
pub const MAX_GATEWAY_ROUTES: usize = 32;
/// Mapping attempts before a client network is shared unmapped.
pub const MAX_ATTEMPTS: u32 = 16;
const CHAIN_PRE: &str = "KAONIC_VPN_PRE";
const CHAIN_POST: &str = "KAONIC_VPN_POST";
const CHAIN_MSS: &str = "KAONIC_VPN_MSS";
const CHAIN_FWD: &str = "KAONIC_VPN_FWD";
/// Metric of uplink routes; lower than DHCP default routes.
const UPLINK_METRIC: u32 = 50;
/// Short DHCP leases, so clients pick up new routes within minutes.
pub const LEASE: &str = "10m";
/// A node address that is no longer wanted stays this long (longer than [`LEASE`]), so
/// clients still leased on it can renew, be refused by dnsmasq and lease again.
const ADDRESS_KEEP: std::time::Duration = std::time::Duration::from_secs(12 * 60);
/// First DHCP host offset and number of addresses.
const POOL_OFFSET: u32 = 10;
const POOL_SIZE: u32 = 100;
/// Our config for the system dnsmasq, and the system's base config.
const SYSTEM_CONF: &str = "/etc/dnsmasq.d/kaonic-hub-dhcp.conf";
const BASE_CONF: &str = "/etc/dnsmasq.d/hostapd-dns.conf";
/// An older DHCP config that would serve the same range; disabled while we serve.
const GATEWAY_CONF: &str = "/etc/dnsmasq.d/kaonic-dhcp.conf";
/// Separate from the hub's private run directory: dnsmasq reads it after dropping root.
const RUN_DIR: &str = "/run/kaonic-hub-dhcp";
const OPTS_FILE: &str = "/run/kaonic-hub-dhcp/dhcp-opts";
/// The DNS servers our system dnsmasq forwards to, re-read on SIGHUP.
const SERVERS_FILE: &str = "/run/kaonic-hub-dhcp/dns-servers";
/// Vendor information that Android takes as a metered network (as Android's own tethering
/// sends it).
const ANDROID_METERED: &str = "ANDROID_METERED";
const NETWORKD_DROPIN: &str = "kaonic-hub-dhcp.conf";
/// dnsmasq tag for clients that ignore classless routes.
const NO_ROUTES: &str = "kh-noroutes";
/// Our own dnsmasq exiting by itself is started again after this, doubled each time it exits
/// soon after starting, up to `DNSMASQ_BACKOFF_MAX`.
const DNSMASQ_BACKOFF_FIRST: std::time::Duration = std::time::Duration::from_secs(5);
const DNSMASQ_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(300);
/// A dnsmasq that ran this long before exiting starts the backoff afresh.
const DNSMASQ_STABLE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LanRouter {
    /// Router and DNS only while the node can forward somewhere. Clients that ignore routes
    /// (Android) always get the node as router and DNS, which Android needs to join at all.
    Auto,
    /// Always the router.
    Always,
    Never,
}

impl LanRouter {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "never" => Some(Self::Never),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewaySettings {
    pub enabled: bool,
    /// None: use the default route's interface.
    pub egress_interface: Option<String>,
    /// Destinations forwarded for peers; 0.0.0.0/0 shares everything.
    pub routes: Vec<Cidr>,
    /// Count a default route outside the tunnel as working internet without probing it
    /// (for closed networks where the probe targets are unreachable).
    pub trust_default_route: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkSettings {
    pub enabled: bool,
    /// Gateway peer; None picks the first one heard.
    pub peer: Option<String>,
    /// Send all traffic, the node's own too, through the gateway.
    pub default_route: bool,
    /// Destinations sent to the gateway if not `default_route`.
    pub routes: Vec<Cidr>,
    /// More destinations, each set through its own gateway peer (e.g. a LAN behind another
    /// node while internet goes through this one).
    pub extra: Vec<UplinkExtra>,
    /// With no `peer`: the gateway peers allowed for the main destinations, in priority order.
    /// The one in use is kept while it offers them; else the first that does. Empty: any peer.
    pub candidates: Vec<String>,
}

/// Destinations sent to one more gateway peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkExtra {
    /// None picks the peer with the most specific offer.
    pub peer: Option<String>,
    pub routes: Vec<Cidr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareSettings {
    pub share_lans: bool,
    pub lan_interfaces: Vec<String>,
    pub map_lans: bool,
    /// Serve the node's own pool /24 on client interfaces, routed unmapped.
    pub route_lans: bool,
    pub mapping_pool: Cidr,
    /// Serve DHCP with the mesh routes (option 121/249).
    pub push_routes: bool,
    pub lan_router: LanRouter,
    pub dns_servers: Vec<Ipv4Addr>,
    /// Extra prefixes advertised as is (`PUT /vpn/routes`); never mapped.
    pub advertise: Vec<Cidr>,
    pub gateway: GatewaySettings,
    pub uplink: UplinkSettings,
    /// With its own working internet, the node takes no default route from an uplink.
    pub prefer_own_internet: bool,
    /// Interfaces that are upstreams now (a USB port taking a laptop's internet): never
    /// client networks. Set by the node at run time, not stored with these settings.
    pub excluded_interfaces: Vec<String>,
    /// The network served to clients on the first client interface.
    pub client_network: ClientNetwork,
    /// Make the Wi-Fi client's network reachable from the mesh, mapped into `expose_pool`.
    pub expose_wifi: bool,
    /// Make the network of an upstream port (`excluded_interfaces`) reachable the same way.
    pub expose_usb: bool,
    /// Where exposed networks get their /24 on the mesh.
    pub expose_pool: Cidr,
}

impl ShareSettings {
    /// The DNS servers the clients' lookups go to: `dns_servers`, or the shipped ones if
    /// none are set (an empty list would leave clients with no DNS at all).
    pub fn upstream_dns(&self) -> Vec<Ipv4Addr> {
        if self.dns_servers.is_empty() { Self::default().dns_servers } else { self.dns_servers.clone() }
    }

    /// `lan_interfaces` without the excluded ones.
    pub fn client_interfaces(&self) -> Vec<String> {
        self.lan_interfaces.iter().filter(|name| !self.excluded_interfaces.contains(name)).cloned().collect()
    }

    /// The interface that serves `client_network`: the first client interface.
    pub fn serving_interface(&self) -> Option<String> {
        self.client_interfaces().into_iter().next()
    }

    /// Interfaces whose networks may be exposed, and whether exposure is on for each: the
    /// Wi-Fi client, then the upstream ports. Never a client interface.
    pub fn expose_interfaces(&self) -> Vec<(String, bool)> {
        let clients = self.client_interfaces();
        std::iter::once((WIFI_INTERFACE.to_owned(), self.expose_wifi))
            .chain(self.excluded_interfaces.iter().map(|name| (name.clone(), self.expose_usb)))
            .filter(|(name, _)| !clients.contains(name))
            .collect()
    }
}

impl Default for ShareSettings {
    fn default() -> Self {
        Self {
            share_lans: true,
            lan_interfaces: vec!["br0".into(), "usb0".into()],
            map_lans: true,
            route_lans: true,
            mapping_pool: Cidr::new(Ipv4Addr::new(10, 78, 0, 0), 16).expect("valid prefix"),
            push_routes: true,
            lan_router: LanRouter::Auto,
            dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
            advertise: Vec::new(),
            gateway: GatewaySettings { enabled: false, egress_interface: None, routes: vec![Cidr::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid prefix")], trust_default_route: false },
            uplink: UplinkSettings { enabled: false, peer: None, default_route: true, routes: Vec::new(), extra: Vec::new(), candidates: Vec::new() },
            prefer_own_internet: true,
            excluded_interfaces: Vec::new(),
            client_network: ClientNetwork::Auto,
            expose_wifi: true,
            expose_usb: true,
            expose_pool: Cidr::new(Ipv4Addr::new(10, 79, 0, 0), 16).expect("valid prefix"),
        }
    }
}

/// The Wi-Fi client interface.
pub const WIFI_INTERFACE: &str = "wlan0";

/// The address every Kaonic ships on `br0` for setup. It stays in every mode.
pub const SETUP_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 1);
/// Prefix length of the shipped setup network.
pub const SETUP_PREFIX: u8 = 24;
/// Prefix lengths a custom client network may have.
pub const CUSTOM_PREFIXES: std::ops::RangeInclusive<u8> = 16..=30;

/// The shipped setup network, 192.168.10.0/24.
pub fn setup_network() -> Cidr {
    Cidr::new(SETUP_ADDRESS, SETUP_PREFIX).expect("valid prefix")
}

/// The network served to clients on the serving interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientNetwork {
    /// The node's own /24 from the mapping pool, re-picked on a clash with another node.
    #[default]
    Auto,
    /// A network chosen by the user: the node's address on it (the clients' gateway) and
    /// its prefix length. Routed unmapped and never re-picked.
    Custom { address: Ipv4Addr, prefix: u8 },
}

impl ClientNetwork {
    /// The custom network, if one is set.
    pub fn custom(&self) -> Option<(Ipv4Addr, Cidr)> {
        match *self {
            Self::Auto => None,
            Self::Custom { address, prefix } => Some((address, Cidr::new(address, prefix)?)),
        }
    }
}

/// Why a custom client network is refused: a stable code, the field at fault and a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkRefusal {
    pub code: &'static str,
    /// `address` or `prefix`.
    pub field: &'static str,
    pub message: String,
}

/// What a custom client network must not collide with.
#[derive(Clone, Debug)]
pub struct NetworkCheck {
    pub tunnel: Cidr,
    pub pool: Cidr,
    /// Where upstream networks are mapped onto the mesh.
    pub expose_pool: Cidr,
    /// Connected networks on this node's other interfaces: `(interface, network)`.
    pub others: Vec<(String, Cidr)>,
}

/// Checks a custom client network: a usable host address, a /16 to /30, and no overlap with
/// the tunnel, the mapping and expose pools, the setup network or another interface's network.
pub fn check_client_network(address: Ipv4Addr, prefix: u8, check: &NetworkCheck) -> Result<Cidr, NetworkRefusal> {
    let refuse = |code, field, message: String| Err(NetworkRefusal { code, field, message });
    if !CUSTOM_PREFIXES.contains(&prefix) {
        return refuse("lan_prefix", "prefix", format!("Use a mask from /{} to /{}.", CUSTOM_PREFIXES.start(), CUSTOM_PREFIXES.end()));
    }
    let [first, second, ..] = address.octets();
    let reserved = match first {
        0 => Some("is not a usable address"),
        127 => Some("is a loopback address"),
        169 if second == 254 => Some("is a link-local address"),
        224..=239 => Some("is a multicast address"),
        240..=255 => Some("is a reserved address"),
        _ => None,
    };
    if let Some(why) = reserved {
        return refuse("lan_reserved", "address", format!("{address} {why}."));
    }
    let subnet = Cidr::new(address, prefix).expect("prefix checked");
    if address == subnet.network() {
        return refuse("lan_network_address", "address", format!("{address} is the network address of {subnet}: use a host address such as {}.", subnet.host(1)));
    }
    if address == subnet.broadcast() {
        return refuse("lan_broadcast_address", "address", format!("{address} is the broadcast address of {subnet}: use a host address such as {}.", subnet.host(1)));
    }
    if subnet.overlaps(&check.tunnel) {
        return refuse("lan_tunnel_overlap", "address", format!("{subnet} overlaps the mesh VPN's tunnel network {}.", check.tunnel));
    }
    if subnet.overlaps(&check.pool) {
        return refuse("lan_pool_overlap", "address", format!("{subnet} overlaps {}, where nodes pick their automatic networks: choose Automatic, or a network outside it.", check.pool));
    }
    if subnet.overlaps(&check.expose_pool) {
        return refuse("lan_pool_overlap", "address", format!("{subnet} overlaps {}, where the mesh reaches the nodes' upstream networks: choose a network outside it.", check.expose_pool));
    }
    let setup = setup_network();
    if subnet.overlaps(&setup) {
        return refuse("lan_setup_overlap", "address", format!("{subnet} overlaps the setup network {setup}, which every Kaonic has, so the mesh cannot route it. Choose another network."));
    }
    if let Some((interface, network)) = check.others.iter().find(|(_, network)| network.overlaps(&subnet)) {
        return refuse("lan_interface_overlap", "address", format!("{subnet} overlaps {network}, which this node is on through {interface}."));
    }
    Ok(subnet)
}

/// Whether `settings` (about to be stored) still serve their custom client network: it must
/// pass [`check_client_network`] against the new pools, and DHCP must serve it.
pub fn check_settings_keep_custom(settings: &ShareSettings, check: &NetworkCheck) -> Result<(), NetworkRefusal> {
    let ClientNetwork::Custom { address, prefix } = settings.client_network else { return Ok(()) };
    if !settings.share_lans || !settings.push_routes {
        return Err(NetworkRefusal { code: "lan_conflict", field: "address", message: format!("The custom client network {address}/{prefix} is served only while client networks are shared with their routes: switch the client network to Automatic first.") });
    }
    let check = NetworkCheck { pool: settings.mapping_pool, expose_pool: settings.expose_pool, ..check.clone() };
    check_client_network(address, prefix, &check).map(|_| ())
}

/// Whether a pool (the mapping or the expose pool) may be used: it must not cover the setup
/// network, whose address the hub would otherwise take for its own and remove.
pub fn check_pool(pool: &Cidr) -> Result<(), String> {
    let setup = setup_network();
    if pool.overlaps(&setup) {
        return Err(format!("{pool} overlaps the setup network {setup}, which every Kaonic keeps."));
    }
    Ok(())
}

/// The custom client network stands, but the mesh cannot route it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkConflict {
    /// Another node announces an overlapping network.
    Peer,
    /// One of this node's other interfaces is on an overlapping network.
    Local,
}

impl NetworkConflict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::Local => "local",
        }
    }
}

/// Why the custom network `subnet` cannot be routed: a network on another interface of this
/// node (`others`) first, then another node announcing an overlapping one.
pub fn network_conflict(subnet: &Cidr, others: &[(String, Cidr)], peers_overlapping: &[String]) -> Option<NetworkConflict> {
    if others.iter().any(|(_, network)| network.overlaps(subnet)) {
        Some(NetworkConflict::Local)
    } else if !peers_overlapping.is_empty() {
        Some(NetworkConflict::Peer)
    } else {
        None
    }
}

/// Connected networks outside the tunnel on interfaces other than `serving`, without the
/// pool /24s the hub adds on client interfaces.
pub fn other_networks(routes: &[crate::kernel::Route], serving: &str, tun: &str, pool: &Cidr) -> Vec<(String, Cidr)> {
    let mut networks: Vec<(String, Cidr)> = routes
        .iter()
        .filter(|route| route.connected && route.prefix.prefix_len() > 0 && route.interface != serving && route.interface != tun && route.interface != "lo")
        .filter(|route| !pool.overlaps(&route.prefix))
        .map(|route| (route.interface.clone(), route.prefix))
        .collect();
    networks.sort();
    networks.dedup();
    networks
}

/// The client network on `interface` in custom mode: routed unmapped, next to the
/// interface's setup network `base`.
pub fn custom_lan(interface: &str, address: Ipv4Addr, subnet: Cidr, base: Option<Cidr>) -> LanNet {
    LanNet { interface: interface.to_owned(), subnet, mapped: subnet, address: Some(address), base }
}

/// A client network of this node and its prefix on the mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanNet {
    pub interface: String,
    pub subnet: Cidr,
    /// Equals `subnet` if not mapped.
    pub mapped: Cidr,
    /// The node's address on it (the clients' next hop).
    pub address: Option<Ipv4Addr>,
    /// If `subnet` was added by the hub (the pool /24 or a custom network): the interface's
    /// original network, kept for setup.
    pub base: Option<Cidr>,
}

impl LanNet {
    pub fn is_mapped(&self) -> bool {
        self.mapped != self.subnet
    }
}

/// Maps `subnet` 1:1 into `pool`: a /24 slot picked from the identity, subnet and attempt.
/// Subnets wider than /24 (or pools narrower than /24) are returned unchanged.
pub fn mapped_subnet(identity_hex: &str, subnet: &Cidr, pool: &Cidr, attempt: u32) -> Cidr {
    if subnet.prefix_len() < 24 || pool.prefix_len() > 24 {
        return *subnet;
    }
    let mut seed: u32 = 2_166_136_261;
    let mut mix = |byte: u8| seed = (seed ^ u32::from(byte)).wrapping_mul(16_777_619);
    identity_hex.bytes().for_each(&mut mix);
    subnet.network().octets().into_iter().for_each(&mut mix);
    mix(subnet.prefix_len());
    attempt.to_be_bytes().into_iter().for_each(&mut mix);
    let slots = 1u32 << (24 - pool.prefix_len());
    let slot = seed % slots;
    let base = u32::from(pool.network()) | (slot << 8);
    // Keep the offset inside the /24 (a /25 stays the upper or lower half).
    let offset = u32::from(subnet.network()) & 0xff;
    Cidr::new(Ipv4Addr::from(base | offset), subnet.prefix_len()).unwrap_or(*subnet)
}

/// A network on an upstream interface of this node (the Wi-Fi client, a USB upstream) and
/// where the mesh reaches it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exposed {
    pub interface: String,
    /// The network as it is on the interface.
    pub network: Cidr,
    /// Its place in the expose pool, announced to the mesh. None while not exposed.
    pub mapped: Option<Cidr>,
    /// Why it is not exposed, if so.
    pub reason: Option<&'static str>,
}

pub const EXPOSE_OFF: &str = "Switched off: not reachable from the mesh.";
pub const EXPOSE_WIDE: &str = "Wider than /24: only a /24 or a smaller network can be mapped onto the mesh.";
pub const EXPOSE_MESH: &str = "Overlaps the mesh's own addresses.";
pub const EXPOSE_LOCAL: &str = "Overlaps a network on another interface of this node.";
pub const EXPOSE_FULL: &str = "No free place in the mesh's address pool.";

/// What [`expose`] works from.
pub struct ExposeInput<'a> {
    pub identity: &'a str,
    pub settings: &'a ShareSettings,
    pub tunnel_network: Cidr,
    /// Connected networks on the interfaces of [`ShareSettings::expose_interfaces`].
    pub networks: &'a [(String, Cidr)],
    /// Every connected network of this node outside the tunnel.
    pub connected: &'a [(String, Cidr)],
}

/// The connected networks on `interfaces` that may be exposed: no host or link-local routes.
pub fn expose_candidates(routes: &[crate::kernel::Route], interfaces: &[String]) -> Vec<(String, Cidr)> {
    let link_local = Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16).expect("valid prefix");
    routes
        .iter()
        .filter(|route| route.connected && interfaces.contains(&route.interface) && (1..31).contains(&route.prefix.prefix_len()) && !route.prefix.overlaps(&link_local))
        .map(|route| (route.interface.clone(), route.prefix))
        .collect()
}

/// Maps each upstream network 1:1 into a /24 of the expose pool, as client networks are
/// mapped into theirs. A slot another node with a lower identity announces (`taken`) is
/// picked again, counted in `attempts`. Networks wider than /24, or overlapping the mesh's
/// addresses or another interface's network, are not exposed.
pub fn expose(input: &ExposeInput, attempts: &mut std::collections::HashMap<Cidr, u32>, taken: impl Fn(&Cidr) -> bool) -> Vec<Exposed> {
    let settings = input.settings;
    let pool = settings.expose_pool;
    let enabled: Vec<(String, bool)> = settings.expose_interfaces();
    let mut out: Vec<Exposed> = Vec::new();
    for (interface, network) in input.networks {
        let Some((_, on)) = enabled.iter().find(|(name, _)| name == interface) else { continue };
        if out.iter().any(|exposed| &exposed.interface == interface && &exposed.network == network) {
            continue;
        }
        let ours = [input.tunnel_network, settings.mapping_pool, pool];
        let refusal = if !on {
            Some(EXPOSE_OFF)
        } else if network.prefix_len() < 24 {
            Some(EXPOSE_WIDE)
        } else if ours.iter().any(|prefix| prefix.overlaps(network)) {
            Some(EXPOSE_MESH)
        } else if input.connected.iter().any(|(name, other)| name != interface && other.overlaps(network)) {
            Some(EXPOSE_LOCAL)
        } else {
            None
        };
        let mapped = match refusal {
            Some(_) => None,
            None => loop {
                let attempt = attempts.get(network).copied().unwrap_or(0);
                if attempt >= MAX_ATTEMPTS || pool.prefix_len() > 24 {
                    break None;
                }
                let mapped = mapped_subnet(input.identity, network, &pool, attempt);
                let clash = out.iter().filter_map(|exposed| exposed.mapped).any(|other| other.overlaps(&mapped));
                if clash || taken(&mapped) {
                    attempts.insert(*network, attempt + 1);
                    continue;
                }
                break Some(mapped);
            },
        };
        let reason = refusal.or(mapped.is_none().then_some(EXPOSE_FULL));
        out.push(Exposed { interface: interface.clone(), network: *network, mapped, reason });
    }
    out
}

/// Encodes a gateway announcement (`KVG1`).
pub fn encode_gateway(routes: &[Cidr]) -> Vec<u8> {
    let mut out = GATEWAY.to_vec();
    out.push(routes.len().min(MAX_GATEWAY_ROUTES) as u8);
    for route in routes.iter().take(MAX_GATEWAY_ROUTES) {
        out.extend_from_slice(&route.network().octets());
        out.push(route.prefix_len());
    }
    out
}

pub fn decode_gateway(data: &[u8]) -> Option<Vec<Cidr>> {
    let rest = data.strip_prefix(GATEWAY)?;
    let (&count, mut rest) = rest.split_first()?;
    if usize::from(count) > MAX_GATEWAY_ROUTES {
        return None;
    }
    let mut routes = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (entry, after) = rest.split_first_chunk::<5>()?;
        routes.push(Cidr::new(Ipv4Addr::new(entry[0], entry[1], entry[2], entry[3]), entry[4])?);
        rest = after;
    }
    rest.is_empty().then_some(routes)
}

/// The active uplink: gateway peer and destinations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkRoutes {
    pub peer: String,
    pub default_route: bool,
    /// Kernel routes into the tunnel (`0.0.0.0/0` is the default route).
    pub routes: Vec<Cidr>,
}

/// What [`derive()`] needs to know about the node and its peers.
#[derive(Clone, Debug, Default)]
pub struct Facts<'a> {
    /// The interface holding the default route outside the tunnel (the gateway's egress
    /// interface, if one is set), if any.
    pub upstream: Option<&'a str>,
    /// The upstream's internet works (probed, or trusted).
    pub internet: bool,
    /// Directly connected networks outside the tunnel.
    pub connected: &'a [Cidr],
    /// Linked gateway peers and the destinations each offers, by peer.
    pub offers: &'a [(String, Vec<Cidr>)],
    /// The peer taking the default route now, kept while it still offers it.
    pub current: Option<&'a str>,
}

/// An uplink destination left out, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub prefix: Cidr,
    pub reason: &'static str,
}

/// The node's gateway and uplinks, from its settings and the facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roles {
    /// Gateway egress interface (NAT for peers and the node's own clients), also while
    /// internet is not offered.
    pub egress: Option<String>,
    /// Destinations offered to peers now (`KVG1`).
    pub announced: Vec<Cidr>,
    pub gateway_detail: Option<String>,
    pub uplinks: Vec<UplinkRoutes>,
    pub uplink_detail: Option<String>,
    /// Uplink destinations not installed because they clash with this node's networks.
    pub conflicts: Vec<Skipped>,
    /// The node uses its own internet rather than a mesh default route.
    pub own_internet: bool,
    /// With its own internet in place of the mesh's: the upstream its client networks use
    /// (NAT for them only, nothing offered to peers).
    pub client_egress: Option<String>,
}

/// The start of an identity hash, as nodes are named in messages for the user.
pub fn short(peer: &str) -> &str {
    &peer[..8.min(peer.len())]
}

/// Whether `outer` covers all of `inner`.
fn covers(outer: &Cidr, inner: &Cidr) -> bool {
    outer.prefix_len() <= inner.prefix_len() && outer.contains(inner.network())
}

/// The peer that gets `destination`: `pinned` if its offer covers it, else (unpinned) the one
/// with the most specific covering offer, the lowest identity on a tie.
fn gateway_for<'a>(destination: &Cidr, pinned: Option<&str>, offers: &'a [(String, Vec<Cidr>)]) -> Option<&'a str> {
    offers
        .iter()
        .filter(|(peer, _)| pinned.is_none_or(|pinned| pinned == peer))
        .filter_map(|(peer, routes)| routes.iter().filter(|route| covers(route, destination)).map(|route| route.prefix_len()).max().map(|length| (length, peer)))
        .min_by(|(a_len, a_peer), (b_len, b_peer)| b_len.cmp(a_len).then(a_peer.cmp(b_peer)))
        .map(|(_, peer)| peer.as_str())
}

/// The candidate that gets the main destinations: `current` while it offers all of them,
/// else the first in `candidates` that does.
pub fn choose_exit<'a>(candidates: &'a [String], destinations: &[Cidr], offers: &[(String, Vec<Cidr>)], current: Option<&str>) -> Option<&'a str> {
    let usable = |peer: &str| offers.iter().any(|(offered_by, routes)| offered_by == peer && destinations.iter().all(|destination| routes.iter().any(|route| covers(route, destination))));
    candidates
        .iter()
        .find(|candidate| current == Some(candidate.as_str()) && usable(candidate))
        .or_else(|| candidates.iter().find(|candidate| usable(candidate)))
        .map(String::as_str)
}

/// Network-wide sharing in force on this node, laid over its own settings by [`managed`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Managed {
    /// This node is an exit: it offers everything (0.0.0.0/0) while its internet works.
    pub exit: bool,
    /// The exits whose internet this node takes, in priority order. Empty: none.
    pub exits: Vec<String>,
}

/// The settings to run with under `managed`: it decides whether internet is offered and taken
/// (on or off, and through which exits); the rest stays as set on the node. `me` is never
/// its own exit.
pub fn managed(local: &ShareSettings, managed: &Managed, me: &str) -> ShareSettings {
    let mut settings = local.clone();
    let default = Cidr::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid prefix");
    // Prefixes other than the internet stay as set locally.
    let mut offered: Vec<Cidr> = if local.gateway.enabled { local.gateway.routes.iter().filter(|route| route.prefix_len() > 0).copied().collect() } else { Vec::new() };
    if managed.exit {
        offered.insert(0, default);
    }
    settings.gateway.enabled = !offered.is_empty();
    settings.gateway.routes = if offered.is_empty() { local.gateway.routes.clone() } else { offered };
    let exits: Vec<String> = managed.exits.iter().filter(|exit| exit.as_str() != me).cloned().collect();
    let extra = if local.uplink.enabled { local.uplink.extra.clone() } else { Vec::new() };
    settings.uplink = UplinkSettings { enabled: !exits.is_empty() || !extra.is_empty(), peer: None, default_route: !exits.is_empty(), routes: Vec::new(), extra, candidates: exits };
    settings
}

/// The node's gateway and uplinks. A gateway offers everything only with working internet,
/// and then takes no default route from an uplink; without it, it uses an uplink like any
/// node. Uplink destinations overlapping a connected network are skipped.
pub fn derive(settings: &ShareSettings, facts: &Facts) -> Roles {
    let mut roles = Roles::default();
    let gateway = &settings.gateway;
    if gateway.enabled {
        let egress = gateway.egress_interface.as_deref().or(facts.upstream);
        roles.announced = match egress {
            Some(_) => gateway.routes.iter().filter(|route| route.prefix_len() > 0 || facts.internet).copied().collect(),
            None => Vec::new(),
        };
        let everything = gateway.routes.iter().any(|route| route.prefix_len() == 0);
        roles.gateway_detail = Some(match egress {
            None => "This node has no uplink (no default route) to share.".to_owned(),
            Some(_) if gateway.routes.is_empty() => "No destinations to forward.".to_owned(),
            Some(egress) if everything && !facts.internet => match facts.upstream {
                None => format!("No default route on {egress}: internet is not offered to the mesh."),
                Some(upstream) => format!("No working internet on {upstream}: internet is not offered to the mesh."),
            },
            Some(egress) => format!("Forwarding for the mesh through {egress}."),
        });
        if !gateway.routes.is_empty() {
            roles.egress = egress.map(str::to_owned);
        }
    }
    let exit = roles.announced.iter().any(|route| route.prefix_len() == 0);
    roles.own_internet = !exit && settings.prefer_own_internet && facts.internet;
    // A node that would take the mesh's internet but uses its own serves its clients with it.
    if roles.own_internet && roles.egress.is_none() && settings.uplink.enabled && settings.uplink.default_route {
        roles.client_egress = facts.upstream.map(str::to_owned);
    }

    let uplink = &settings.uplink;
    if !uplink.enabled {
        return roles;
    }
    let default = Cidr::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid prefix");
    let primary: Vec<Cidr> = if uplink.default_route { vec![default] } else { uplink.routes.clone() };
    // Candidates restrict the main destinations to one of them: none usable leaves them out.
    let mut no_candidate = false;
    let primary_peer = match (&uplink.peer, uplink.candidates.is_empty()) {
        (Some(peer), _) => Some(peer.as_str()),
        (None, true) => None,
        (None, false) => {
            let needed: Vec<Cidr> = primary.iter().filter(|route| route.prefix_len() > 0 || !(exit || roles.own_internet)).copied().collect();
            let chosen = choose_exit(&uplink.candidates, &needed, facts.offers, facts.current);
            no_candidate = chosen.is_none() && !needed.is_empty();
            chosen
        }
    };
    let mut wanted: Vec<(Cidr, Option<&str>)> = if no_candidate { Vec::new() } else { primary.into_iter().map(|route| (route, primary_peer)).collect() };
    for extra in &uplink.extra {
        wanted.extend(extra.routes.iter().map(|route| (*route, extra.peer.as_deref())));
    }
    if wanted.is_empty() && !no_candidate {
        roles.uplink_detail = Some("No destinations to send to the gateway.".to_owned());
        return roles;
    }
    let mut notes: Vec<String> = Vec::new();
    if no_candidate {
        notes.push(format!("None of the network's exits ({}) is offering internet (or linked).", uplink.candidates.iter().map(|peer| short(peer)).collect::<Vec<_>>().join(", ")));
    }
    let mut missing: Vec<Option<&str>> = Vec::new();
    for (destination, pinned) in wanted {
        if destination.prefix_len() == 0 && exit {
            notes.push("Internet is not taken from the mesh: this node shares its own.".to_owned());
            continue;
        }
        if destination.prefix_len() == 0 && roles.own_internet {
            notes.push("Internet is not taken from the mesh: this node has its own.".to_owned());
            continue;
        }
        if destination.prefix_len() > 0 {
            let reason = if facts.connected.iter().any(|network| network.overlaps(&destination)) {
                Some("overlaps a network this node is connected to")
            } else if roles.announced.iter().any(|offered| offered.prefix_len() > 0 && offered.overlaps(&destination)) {
                Some("this node offers it itself")
            } else {
                None
            };
            if let Some(reason) = reason {
                roles.conflicts.push(Skipped { prefix: destination, reason });
                continue;
            }
        }
        match gateway_for(&destination, pinned, facts.offers) {
            Some(peer) => match roles.uplinks.iter_mut().find(|uplink| uplink.peer == peer) {
                Some(found) => found.routes.push(destination),
                None => roles.uplinks.push(UplinkRoutes { peer: peer.to_owned(), default_route: false, routes: vec![destination] }),
            },
            None => missing.push(pinned),
        }
    }
    for found in &mut roles.uplinks {
        found.routes.sort();
        found.routes.dedup();
        found.default_route = found.routes.iter().any(|route| route.prefix_len() == 0);
    }
    roles.uplinks.sort_by(|a, b| a.peer.cmp(&b.peer));
    if !roles.uplinks.is_empty() {
        notes.insert(0, format!("Through {}.", roles.uplinks.iter().map(|uplink| short(&uplink.peer)).collect::<Vec<_>>().join(", ")));
    }
    if let Some(pinned) = missing.first() {
        notes.push(match pinned {
            Some(peer) => format!("{} is not offering to be a gateway for these destinations (or is not linked).", short(peer)),
            None => "No node is offering to be a gateway for these destinations.".to_owned(),
        });
    }
    if !roles.conflicts.is_empty() {
        notes.push(format!("Skipped, overlapping this node's networks: {}.", roles.conflicts.iter().map(|skipped| skipped.prefix.to_string()).collect::<Vec<_>>().join(", ")));
    }
    notes.dedup();
    roles.uplink_detail = Some(notes.join(" "));
    roles
}

/// A client network served by DHCP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpNet {
    pub interface: String,
    pub address: Ipv4Addr,
    pub subnet: Cidr,
    /// Another on-link network clients reach directly (the setup network).
    pub on_link: Option<Cidr>,
}

/// DHCP settings for the client networks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dhcp {
    pub nets: Vec<DhcpNet>,
    /// Routes through the node (option 121/249), besides the on-link subnet.
    pub routes: Vec<Cidr>,
    /// Also act as router (default route in 121, option 3) and give DNS.
    pub router: bool,
    /// Clients without option 121 (Android) get the node as router even if `router` is off.
    pub router_fallback: bool,
    /// Upstream DNS servers: the system dnsmasq forwards to them; without it clients get
    /// them directly.
    pub dns: Vec<Ipv4Addr>,
    /// The node has internet, so its DNS forwards; otherwise it refuses at once.
    pub online: bool,
    /// Clients' internet goes over the radio: Android's metered hint is sent.
    pub metered: bool,
}

/// The wanted kernel and DHCP state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub nat_pre: Vec<Vec<String>>,
    pub nat_post: Vec<Vec<String>>,
    pub mss: Vec<Vec<String>>,
    pub forward: Vec<Vec<String>>,
    pub ip_forward: bool,
    /// The node's addresses the hub adds on client interfaces (its pool /24 or custom
    /// network): `(interface, address, prefix length)`. Other pool addresses there are removed.
    pub addresses: Vec<(String, Ipv4Addr, u8)>,
    pub pool: Option<Cidr>,
    pub uplinks: Vec<UplinkRoutes>,
    pub dhcp: Option<Dhcp>,
}

impl Plan {
    /// Kernel routes into the tunnel for the uplinks.
    pub fn uplink_routes(&self) -> Vec<Cidr> {
        let mut routes: Vec<Cidr> = self.uplinks.iter().flat_map(|uplink| uplink.routes.iter().copied()).collect();
        routes.sort();
        routes.dedup();
        routes
    }
}

fn args(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

pub struct PlanInput<'a> {
    pub tun: &'a str,
    pub mtu: u16,
    pub tunnel_network: Cidr,
    pub lans: &'a [LanNet],
    pub settings: &'a ShareSettings,
    /// Gateway egress interface, if the gateway is active.
    pub egress: Option<&'a str>,
    /// Peers' source prefixes (tunnel addresses and usable prefixes). Masqueraded on egress
    /// and pushed to clients as routes.
    pub remote_sources: &'a [Cidr],
    pub uplinks: Vec<UplinkRoutes>,
    /// Upstream networks reachable from the mesh at their mapped prefix.
    pub exposed: &'a [Exposed],
    /// The upstream the node's own client networks use without a gateway ([`Roles::client_egress`]).
    pub client_egress: Option<&'a str>,
    /// The node's own upstream may have internet: there is one and the probe does not say
    /// it is offline (a sign-in page counts, so phones can show it).
    pub upstream_internet: bool,
}

pub fn plan(input: &PlanInput) -> Plan {
    let tun = input.tun;
    let mut plan = Plan::default();
    // Nothing from the tunnel goes back into it (the FORWARD policy may be ACCEPT).
    plan.forward.push(args(&["-i", tun, "-o", tun, "-j", "DROP"]));
    for lan in input.lans {
        let (subnet, mapped) = (lan.subnet.to_string(), lan.mapped.to_string());
        if lan.is_mapped() {
            plan.nat_pre.push(args(&["-d", &mapped, "-j", "NETMAP", "--to", &subnet]));
            plan.nat_post.push(args(&["-o", tun, "-s", &subnet, "-j", "NETMAP", "--to", &mapped]));
        }
        if let (Some(base), Some(address)) = (lan.base, lan.address) {
            // Clients still on the shipped network are masqueraded behind the node.
            plan.nat_post.push(args(&["-o", tun, "-s", &base.to_string(), "-j", "MASQUERADE"]));
            plan.addresses.push((lan.interface.clone(), address, lan.subnet.prefix_len()));
        }
        plan.forward.push(args(&["-i", &lan.interface, "-o", tun, "-j", "ACCEPT"]));
        plan.forward.push(args(&["-i", tun, "-o", &lan.interface, "-j", "ACCEPT"]));
    }
    if let Some(egress) = input.egress {
        let mut sources: Vec<String> = std::iter::once(input.tunnel_network).chain(input.remote_sources.iter().copied()).map(|source| source.to_string()).collect();
        // The gateway's own clients use the uplink too.
        sources.extend(input.lans.iter().flat_map(|lan| std::iter::once(lan.subnet).chain(lan.base)).map(|source| source.to_string()));
        sources.dedup();
        for source in &sources {
            plan.nat_post.push(args(&["-o", egress, "-s", source, "-j", "MASQUERADE"]));
        }
        plan.forward.push(args(&["-i", tun, "-o", egress, "-j", "ACCEPT"]));
        plan.forward.push(args(&["-i", egress, "-o", tun, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]));
        for lan in input.lans {
            plan.forward.push(args(&["-i", &lan.interface, "-o", egress, "-j", "ACCEPT"]));
            plan.forward.push(args(&["-i", egress, "-o", &lan.interface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]));
        }
    }
    // The node's own clients only, through its own upstream.
    let client_egress = input.client_egress.filter(|out| input.egress != Some(*out) && !input.lans.is_empty());
    if let Some(out) = client_egress {
        let mut sources: Vec<Cidr> = input.lans.iter().flat_map(|lan| std::iter::once(lan.subnet).chain(lan.base)).collect();
        sources.sort();
        sources.dedup();
        for source in sources {
            plan.nat_post.push(args(&["-o", out, "-s", &source.to_string(), "-j", "MASQUERADE"]));
        }
        for lan in input.lans {
            plan.forward.push(args(&["-i", &lan.interface, "-o", out, "-j", "ACCEPT"]));
            plan.forward.push(args(&["-i", out, "-o", &lan.interface, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]));
        }
    }
    // Exposed networks: the mapped prefix is translated on the way in, and the mesh's sources
    // are masqueraded behind the node so hosts there answer without a route back.
    let exposed: Vec<(&Exposed, Cidr)> = input.exposed.iter().filter_map(|exposed| Some((exposed, exposed.mapped?))).collect();
    for (exposed, mapped) in &exposed {
        let (interface, network) = (exposed.interface.as_str(), exposed.network.to_string());
        plan.nat_pre.push(args(&["-d", &mapped.to_string(), "-j", "NETMAP", "--to", &network]));
        let mut sources: Vec<Cidr> = vec![input.tunnel_network, input.settings.mapping_pool];
        for source in input.remote_sources {
            if !sources.iter().any(|known| covers(known, source)) {
                sources.push(*source);
            }
        }
        for source in sources {
            plan.nat_post.push(args(&["-o", interface, "-s", &source.to_string(), "-d", &network, "-j", "MASQUERADE"]));
        }
        plan.forward.push(args(&["-i", tun, "-o", interface, "-d", &network, "-j", "ACCEPT"]));
        let back = args(&["-i", interface, "-o", tun, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]);
        if !plan.forward.contains(&back) {
            plan.forward.push(back);
        }
    }
    if !input.lans.is_empty() || input.egress.is_some() || !input.uplinks.is_empty() || !exposed.is_empty() {
        // Clamp TCP MSS so 1500-byte clients fit the tunnel.
        let mss = input.mtu.saturating_sub(40).max(536).to_string();
        plan.mss.push(args(&["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", &mss]));
    }
    for out in input.egress.into_iter().chain(client_egress) {
        // And to the upstream's path MTU (phone tethers, PPPoE).
        plan.mss.push(args(&["-o", out, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]));
    }
    plan.ip_forward = !input.lans.is_empty() || input.egress.is_some() || !exposed.is_empty();
    plan.pool = (input.settings.share_lans || !plan.addresses.is_empty()).then_some(input.settings.mapping_pool);
    plan.uplinks = input.uplinks.clone();

    let nets: Vec<DhcpNet> = input.lans.iter().filter_map(|lan| Some(DhcpNet { interface: lan.interface.clone(), address: lan.address?, subnet: lan.subnet, on_link: lan.base })).collect();
    if input.settings.push_routes && !nets.is_empty() {
        let router = match input.settings.lan_router {
            LanRouter::Always => true,
            LanRouter::Never => false,
            LanRouter::Auto => input.egress.is_some() || client_egress.is_some() || input.uplinks.iter().any(|uplink| uplink.default_route),
        };
        // Tunnel network, mapping pool, expose pool, other nodes' prefixes, and uplink
        // destinations unless the uplink takes everything.
        let mut routes = vec![input.tunnel_network];
        if input.settings.map_lans || input.settings.route_lans {
            routes.push(input.settings.mapping_pool);
        }
        routes.push(input.settings.expose_pool);
        for source in input.remote_sources {
            if !routes.iter().any(|route| route.contains(source.network()) && route.prefix_len() <= source.prefix_len()) {
                routes.push(*source);
            }
        }
        for uplink in &input.uplinks {
            routes.extend(uplink.routes.iter().filter(|route| route.prefix_len() > 0).copied());
        }
        routes.sort();
        routes.dedup();
        let dns = input.settings.upstream_dns();
        let from_mesh = input.uplinks.iter().any(|uplink| uplink.default_route);
        let online = input.upstream_internet || from_mesh;
        // A default route from the mesh wins over the node's own upstream (lower metric).
        let metered = router && from_mesh;
        plan.dhcp = Some(Dhcp { nets, routes, router, router_fallback: input.settings.lan_router == LanRouter::Auto, dns, online, metered });
    }
    plan
}

/// The DHCP pool of `subnet`: up to `POOL_SIZE` host addresses from offset `POOL_OFFSET`
/// (from the first host in small subnets), never including the node's `address`.
pub fn dhcp_range(subnet: &Cidr, address: Ipv4Addr) -> (Ipv4Addr, Ipv4Addr) {
    let network = u32::from(subnet.network());
    let first = network + 1;
    let last = u32::from(subnet.broadcast()).saturating_sub(1).max(first);
    let start = if last - first + 1 > POOL_OFFSET + 1 { network + POOL_OFFSET } else { first };
    let end = (start + POOL_SIZE - 1).min(last);
    let node = u32::from(address);
    if !(start..=end).contains(&node) {
        return (Ipv4Addr::from(start), Ipv4Addr::from(end));
    }
    // The larger side of the node's address.
    let (below, above) = ((start, node.saturating_sub(1)), (node + 1, (node + POOL_SIZE).min(last)));
    let size = |(from, to): (u32, u32)| if to >= from { to - from + 1 } else { 0 };
    let (from, to) = if size(above) >= size(below) && size(above) > 0 { above } else { below };
    (Ipv4Addr::from(from), Ipv4Addr::from(to))
}

/// Our dnsmasq config: a range and tag per client network; routes come from the optsfile.
pub fn dnsmasq_conf(dhcp: &Dhcp, standalone: bool) -> String {
    let mut text = "# Written by kaonic-hub: DHCP for the client networks, with routes to the mesh\n# (option 121/249 from the optsfile, kept current by the hub).\n".to_owned();
    if standalone {
        // Our own dnsmasq: DHCP only, on the client interfaces.
        text += "port=0\nbind-dynamic\n";
    } else {
        // The system dnsmasq is the clients' DNS: only the servers the hub chooses.
        text += &format!("no-resolv\nservers-file={SERVERS_FILE}\n");
    }
    for net in &dhcp.nets {
        text += &format!("interface={}\n", net.interface);
    }
    for net in &dhcp.nets {
        let (start, end) = dhcp_range(&net.subnet, net.address);
        let mask = Ipv4Addr::from(if net.subnet.prefix_len() == 0 { 0 } else { u32::MAX << (32 - u32::from(net.subnet.prefix_len())) });
        text += &format!("dhcp-range=set:kh-{},{start},{end},{mask},{LEASE}\n", net.interface);
    }
    // Tag Android, which ignores option 121 (see `dnsmasq_opts`).
    text += &format!("dhcp-vendorclass=set:{NO_ROUTES},android-dhcp\n");
    text += &format!("dhcp-optsfile={OPTS_FILE}\ndhcp-authoritative\n");
    text
}

/// The longest DHCP option (bytes of option 121's value).
const OPTION_MAX: usize = 255;

/// Bytes one route takes in option 121: the prefix length, the significant octets, the router.
fn route_size(route: &Cidr) -> usize {
    1 + usize::from(route.prefix_len()).div_ceil(8) + 4
}

/// The routes of `routes` that fit option 121 next to `fixed` bytes, wider ones first (they
/// cover more); the rest is left out. In their original order.
fn fit_routes(routes: &[Cidr], fixed: usize) -> Vec<Cidr> {
    let mut by_width: Vec<&Cidr> = routes.iter().collect();
    by_width.sort_by_key(|route| route.prefix_len());
    let mut left = OPTION_MAX.saturating_sub(fixed);
    let mut kept: Vec<Cidr> = Vec::new();
    for route in by_width {
        let size = route_size(route);
        if size <= left {
            left -= size;
            kept.push(*route);
        }
    }
    routes.iter().filter(|route| kept.contains(route)).copied().collect()
}

/// The client's own network (and the setup network), which it reaches without the node.
fn on_link(net: &DhcpNet) -> impl Iterator<Item = Cidr> {
    std::iter::once(net.subnet).chain(net.on_link)
}

/// The routes through the node that `net`'s clients get, and how many did not fit option 121
/// next to the on-link routes and the default route.
fn pushed_routes(dhcp: &Dhcp, net: &DhcpNet) -> (Vec<Cidr>, usize) {
    let default = Cidr::new(Ipv4Addr::UNSPECIFIED, 0).expect("valid prefix");
    let fixed = on_link(net).chain(dhcp.router.then_some(default)).map(|route| route_size(&route)).sum();
    let routes: Vec<Cidr> = dhcp.routes.iter().filter(|route| !(net.subnet.contains(route.network()) && net.subnet.prefix_len() <= route.prefix_len())).copied().collect();
    let kept = fit_routes(&routes, fixed);
    let left_out = routes.len() - kept.len();
    (kept, left_out)
}

/// The most routes any client network is not told about, as they do not fit option 121.
pub fn routes_left_out(dhcp: &Dhcp) -> usize {
    dhcp.nets.iter().map(|net| pushed_routes(dhcp, net).1).max().unwrap_or(0)
}

/// The servers file of the system dnsmasq: `dhcp.dns` while online; none while offline, so
/// it refuses every name it does not know at once (no client caches a refusal).
pub fn dnsmasq_servers(dhcp: &Dhcp) -> String {
    let mut text = "# Written by kaonic-hub: where the clients' DNS goes.\n".to_owned();
    if dhcp.online {
        for server in &dhcp.dns {
            text += &format!("server={server}\n");
        }
    } else {
        text += "# No internet: no server, so names are refused at once.\n";
    }
    text
}

/// The dnsmasq options file: DHCP options per client network. Classless routes are capped at
/// one option's 255 bytes. With `node_dns` the node is the clients' DNS server, else they
/// get `dhcp.dns`.
pub fn dnsmasq_opts(dhcp: &Dhcp, node_dns: bool) -> String {
    let mut text = String::new();
    for net in &dhcp.nets {
        let tag = format!("tag:kh-{}", net.interface);
        let via = net.address.to_string();
        // Clients with option 121 ignore option 3 (RFC 3442), so the default route goes in 121.
        let mut pairs: Vec<String> = Vec::new();
        if dhcp.router {
            pairs.push(format!("0.0.0.0/0,{via}"));
        }
        pairs.extend(pushed_routes(dhcp, net).0.iter().map(|route| format!("{route},{via}")));
        pairs.extend(on_link(net).map(|route| format!("{route},0.0.0.0")));
        let routes = pairs.join(",");
        text += &format!("{tag},option:classless-static-route,{routes}\n{tag},249,{routes}\n");
        let dns = if node_dns { via.clone() } else { dhcp.dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(",") };
        if dhcp.router {
            text += &format!("{tag},option:router,{via}\n");
            if !dns.is_empty() {
                text += &format!("{tag},option:dns-server,{dns}\n");
            }
            if dhcp.metered {
                text += &format!("{tag},43,{ANDROID_METERED}\n");
            }
        } else if dhcp.router_fallback {
            // Android gets the node as router (a default route for this network only) and a
            // DNS server, without which it does not join. Others get neither.
            text += &format!("{tag},tag:{NO_ROUTES},option:router,{via}\n{tag},tag:!{NO_ROUTES},option:router\n");
            if dns.is_empty() {
                text += &format!("{tag},option:dns-server\n");
            } else {
                text += &format!("{tag},tag:{NO_ROUTES},option:dns-server,{dns}\n{tag},tag:!{NO_ROUTES},option:dns-server\n");
            }
        } else {
            // Empty options, or dnsmasq offers itself as router and DNS.
            text += &format!("{tag},option:router\n{tag},option:dns-server\n");
        }
    }
    text
}

/* ── applying a plan (blocking) ── */

fn find(program: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"].iter().map(|dir| PathBuf::from(dir).join(program)).find(|path| path.exists())
}

fn run(program: &Path, args: &[String]) -> io::Result<bool> {
    Ok(Command::new(program).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success())
}

fn run_checked(program: &Path, args: &[String]) -> io::Result<()> {
    let output = Command::new(program).args(args).stdout(Stdio::null()).stderr(Stdio::piped()).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{} {}: {}", program.display(), args.join(" "), String::from_utf8_lossy(&output.stderr).trim())))
    }
}

/// Replaces `path` with `text` in one step: a temporary file next to it, synced, then renamed
/// over it, so a power cut leaves the old file or the new one. The temporary name starts
/// with a dot, which dnsmasq and networkd skip in their config directories.
pub fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let temporary = path.with_file_name(format!(".{}.kaonic-new", name.to_string_lossy()));
    let written = (|| {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(text.as_bytes())?;
        // The file replaced may be one of the image's: its mode stays.
        if let Ok(present) = std::fs::metadata(path) {
            file.set_permissions(present.permissions())?;
        }
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return written;
    }
    // The rename itself is synced where the directory allows it.
    if let Some(parent) = path.parent()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// `iptables` arguments for `table`: waits for the xtables lock rather than failing at once.
fn iptables_args(table: &str, rest: &[&str]) -> Vec<String> {
    ["-w", "10", "-t", table].iter().chain(rest.iter()).map(|part| (*part).to_owned()).collect()
}

/// One of our chains: `on_tun` limits its jump from `parent` to packets from the tunnel.
struct Chain {
    table: &'static str,
    parent: &'static str,
    name: &'static str,
    on_tun: bool,
}

const CHAINS: [Chain; 4] = [
    Chain { table: "nat", parent: "PREROUTING", name: CHAIN_PRE, on_tun: true },
    Chain { table: "nat", parent: "POSTROUTING", name: CHAIN_POST, on_tun: false },
    Chain { table: "mangle", parent: "FORWARD", name: CHAIN_MSS, on_tun: false },
    Chain { table: "filter", parent: "FORWARD", name: CHAIN_FWD, on_tun: false },
];

impl Chain {
    fn rules<'a>(&self, plan: &'a Plan) -> &'a Vec<Vec<String>> {
        match self.name {
            CHAIN_PRE => &plan.nat_pre,
            CHAIN_POST => &plan.nat_post,
            CHAIN_MSS => &plan.mss,
            _ => &plan.forward,
        }
    }

    fn rules_mut<'a>(&self, plan: &'a mut Plan) -> &'a mut Vec<Vec<String>> {
        match self.name {
            CHAIN_PRE => &mut plan.nat_pre,
            CHAIN_POST => &mut plan.nat_post,
            CHAIN_MSS => &mut plan.mss,
            _ => &mut plan.forward,
        }
    }

    /// The jump from the parent chain, as `iptables` takes it after `-C`, `-I` or `-D`.
    fn jump<'a>(&self, tun: &'a str) -> Vec<&'a str> {
        let mut jump = vec![self.parent];
        if self.on_tun {
            jump.extend(["-i", tun]);
        }
        jump.extend(["-j", self.name]);
        jump
    }
}

/// `iptables-restore --noflush` input that replaces the rules of `chains` in `table` in one
/// commit, leaving every other chain of the table alone. None if a rule has a part that
/// would not survive as one word.
pub fn restore_input(table: &str, chains: &[(&str, &[Vec<String>])]) -> Option<String> {
    let plain = |part: &String| !part.is_empty() && !part.contains(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '\\');
    let mut text = format!("*{table}\n");
    // Naming a chain of ours empties it (and makes it if it is missing).
    for (chain, _) in chains {
        text += &format!(":{chain} - [0:0]\n");
    }
    for (chain, rules) in chains {
        for rule in rules.iter() {
            if !rule.iter().all(plain) {
                return None;
            }
            text += &format!("-A {chain} {}\n", rule.join(" "));
        }
    }
    text += "COMMIT\n";
    Some(text)
}

/// Loads `input` with the `iptables-restore` at `program`, keeping the tables' other rules.
fn restore(program: &Path, input: &str) -> io::Result<()> {
    use std::io::Write;
    let mut child = Command::new(program).args(["--wait=10", "--noflush"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    let fed = child.stdin.take().map_or(Ok(()), |mut stdin| stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output()?;
    fed?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{} --noflush: {}", program.display(), String::from_utf8_lossy(&output.stderr).trim())))
    }
}

/// Flushes and refills `chain` rule by rule: for a system without `iptables-restore`.
fn fill_chain(iptables: &Path, chain: &Chain, rules: &[Vec<String>]) -> io::Result<()> {
    let base = |rest: &[&str]| iptables_args(chain.table, rest);
    let _ = run(iptables, &base(&["-N", chain.name]));
    run_checked(iptables, &base(&["-F", chain.name]))?;
    for rule in rules {
        let mut command = base(&["-A", chain.name]);
        command.extend(rule.iter().cloned());
        run_checked(iptables, &command)?;
    }
    Ok(())
}

/// Whether the jump to `chain` is in its parent chain.
fn has_jump(iptables: &Path, chain: &Chain, tun: &str) -> bool {
    let mut check = vec!["-C"];
    check.extend(chain.jump(tun));
    run(iptables, &iptables_args(chain.table, &check)).unwrap_or(false)
}

/// Puts the jump to `chain` first in its parent chain.
fn add_jump(iptables: &Path, chain: &Chain, tun: &str) -> io::Result<()> {
    let jump = chain.jump(tun);
    let mut insert = vec!["-I", jump[0], "1"];
    insert.extend(&jump[1..]);
    run_checked(iptables, &iptables_args(chain.table, &insert))
}

/// Loads the rules of our chains at `chains` (all in one table) from `plan`, in one commit
/// where `iptables-restore` is there, and makes sure each chain is jumped to.
fn load_chains(iptables: &Path, tun: &str, chains: &[usize], plan: &Plan) -> io::Result<()> {
    let table = CHAINS[chains[0]].table;
    let rules: Vec<(&str, &[Vec<String>])> = chains.iter().map(|at| (CHAINS[*at].name, CHAINS[*at].rules(plan).as_slice())).collect();
    // The one next to `iptables`, so both use the same backend.
    let program = iptables.with_file_name("iptables-restore");
    let at_once = match restore_input(table, &rules).filter(|_| program.exists()) {
        Some(input) => restore(&program, &input),
        None => Err(io::Error::new(io::ErrorKind::NotFound, "no iptables-restore")),
    };
    if let Err(error) = at_once {
        // Said once: every plan that changes a chain would say it again.
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
            log::warn!("vpn: firewall rules are loaded one by one, which leaves a chain empty for a moment ({error})");
        }
        for at in chains {
            fill_chain(iptables, &CHAINS[*at], CHAINS[*at].rules(plan))?;
        }
    }
    for at in chains {
        if !has_jump(iptables, &CHAINS[*at], tun) {
            add_jump(iptables, &CHAINS[*at], tun)?;
        }
    }
    Ok(())
}

/// The chains of `chains` whose rules must be loaded: those not known to hold `wanted`'s
/// rules (`loaded` is false until a chain was loaded since start, as the kernel may still
/// hold an earlier hub's rules), and those whose jump is gone.
fn chains_to_load(chains: &[Chain], loaded: &[bool], applied: &Plan, wanted: &Plan, has_jump: impl Fn(&Chain) -> bool) -> Vec<usize> {
    (0..chains.len()).filter(|at| !loaded[*at] || chains[*at].rules(applied) != chains[*at].rules(wanted) || !has_jump(&chains[*at])).collect()
}

/// The highest-priority networkd `.network` file for `interface` (drop-ins use its name).
fn network_file(interface: &str) -> Option<String> {
    for dir in ["/etc/systemd/network", "/run/systemd/network", "/lib/systemd/network", "/usr/lib/systemd/network"] {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        let mut names: Vec<String> = entries.filter_map(|entry| entry.ok()).map(|entry| entry.file_name().to_string_lossy().into_owned()).filter(|name| name.ends_with(".network")).collect();
        names.sort();
        for name in names {
            let Ok(text) = std::fs::read_to_string(Path::new(dir).join(&name)) else { continue };
            if text.lines().any(|line| line.trim() == format!("Name={interface}")) {
                return Some(name);
            }
        }
    }
    None
}

/// A runtime networkd drop-in: turns off networkd's DHCP server while dnsmasq serves, and
/// lists the node's pool address so networkd keeps it. Returns whether it changed.
fn networkd_dropin(interface: &str, serve: Option<&[(Ipv4Addr, u8)]>) -> io::Result<bool> {
    let Some(file) = network_file(interface) else { return Ok(false) };
    let dir = PathBuf::from("/run/systemd/network").join(format!("{file}.d"));
    let path = dir.join(NETWORKD_DROPIN);
    let current = std::fs::read_to_string(&path).ok();
    let wanted = serve.map(|addresses| {
        let mut text = "# Written by kaonic-hub: dnsmasq serves DHCP here, with the mesh routes.\n[Network]\nDHCPServer=no\n".to_owned();
        for (address, length) in addresses {
            text += &format!("\n[Address]\nAddress={address}/{length}\n");
        }
        text
    });
    if wanted == current {
        return Ok(false);
    }
    match wanted {
        Some(text) => {
            std::fs::create_dir_all(&dir)?;
            write_atomic(&path, &text)?;
        }
        None => std::fs::remove_file(&path)?,
    }
    Ok(true)
}

/// Reloads networkd's files and has it set `interfaces` up from them again.
fn reload_networkd(interfaces: &[String]) -> io::Result<()> {
    let Some(networkctl) = find("networkctl") else { return Ok(()) };
    let reloaded = run_checked(&networkctl, &args(&["reload"]));
    for interface in interfaces {
        let _ = run(&networkctl, &args(&["reconfigure", interface]));
    }
    reloaded
}

/// The mark on a line of the base dnsmasq config that is commented out while we serve.
const PARKED: &str = " (DHCP by kaonic-hub-dhcp.conf)";

/// Rewrites the lines of `path` for which `change` gives a new one. Returns whether any did.
fn rewrite_lines(path: &Path, change: impl Fn(&str) -> Option<String>) -> io::Result<bool> {
    let Ok(text) = std::fs::read_to_string(path) else { return Ok(false) };
    let mut changed = false;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            let new = change(line);
            changed |= new.is_some();
            new.unwrap_or_else(|| line.to_owned())
        })
        .collect();
    if changed {
        write_atomic(path, &(lines.join("\n") + "\n"))?;
    }
    Ok(changed)
}

/// Comments out `no-dhcp-interface=<if>` in the base dnsmasq config `path` for the
/// `interfaces` we serve DHCP on.
fn park_base_conf(path: &Path, interfaces: &[String]) -> io::Result<bool> {
    rewrite_lines(path, |line| interfaces.iter().any(|interface| line == format!("no-dhcp-interface={interface}")).then(|| format!("#{line}{PARKED}")))
}

/// Restores every line [`park_base_conf`] commented out.
fn unpark_base_conf(path: &Path) -> io::Result<bool> {
    rewrite_lines(path, |line| line.strip_prefix("#no-dhcp-interface=")?.strip_suffix(PARKED).map(|interface| format!("no-dhcp-interface={interface}")))
}

fn systemd_dnsmasq() -> bool {
    find("systemctl").is_some() && ["/lib/systemd/system/dnsmasq.service", "/usr/lib/systemd/system/dnsmasq.service", "/etc/systemd/system/dnsmasq.service"].iter().any(|path| Path::new(path).exists())
}

/// Runs `systemctl` with `parts`.
fn systemctl(parts: &[&str]) -> io::Result<()> {
    let systemctl = find("systemctl").ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "systemctl is missing"))?;
    run_checked(&systemctl, &args(parts))
}

fn restart_dnsmasq() -> io::Result<()> {
    systemctl(&["restart", "dnsmasq.service"])
}

/// `path` under `root` (`/` on the node).
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// What [`release_files`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Released {
    /// dnsmasq's config changed: restart it.
    pub dnsmasq: bool,
    /// A networkd drop-in was removed: reload networkd.
    pub networkd: bool,
}

/// Puts the DHCP config under `root` back as the image has it: our dnsmasq config removed, the
/// base config's `no-dhcp-interface` lines and the older DHCP config restored, our networkd
/// drop-ins removed.
pub fn release_files(root: &Path) -> io::Result<Released> {
    let mut released = Released::default();
    let conf = under(root, SYSTEM_CONF);
    if conf.exists() {
        std::fs::remove_file(&conf)?;
        released.dnsmasq = true;
    }
    released.dnsmasq |= unpark_base_conf(&under(root, BASE_CONF))?;
    let (older, parked) = (under(root, GATEWAY_CONF), under(root, &format!("{GATEWAY_CONF}.disabled-by-kaonic-hub")));
    if parked.exists() && !older.exists() {
        std::fs::rename(&parked, &older)?;
        released.dnsmasq = true;
    }
    if let Ok(entries) = std::fs::read_dir(under(root, "/run/systemd/network")) {
        for entry in entries.filter_map(|entry| entry.ok()) {
            let dropin = entry.path().join(NETWORKD_DROPIN);
            if entry.file_name().to_string_lossy().ends_with(".network.d") && dropin.exists() {
                std::fs::remove_file(&dropin)?;
                released.networkd = true;
            }
        }
    }
    Ok(released)
}

/// Gives DHCP back to the image's config ([`release_files`]) and has networkd and the system
/// dnsmasq take it up. With `wait` off the restart of dnsmasq is only queued.
fn release_dhcp(lan_interfaces: &[String], wait: bool) -> io::Result<()> {
    let released = release_files(Path::new("/"))?;
    if released.networkd {
        let _ = reload_networkd(lan_interfaces);
    }
    if released.dnsmasq && systemd_dnsmasq() {
        if wait { restart_dnsmasq()? } else { systemctl(&["--no-block", "restart", "dnsmasq.service"])? }
    }
    Ok(())
}

/// Whether the DHCP config under `root` is left from before a reboot: our part in `/etc` is
/// there, but the files in `/run` that it reads are gone, so dnsmasq cannot serve with it.
pub fn is_stale(root: &Path) -> bool {
    let parked = std::fs::read_to_string(under(root, BASE_CONF)).is_ok_and(|text| text.lines().any(|line| line.ends_with(PARKED)));
    (parked || under(root, SYSTEM_CONF).exists()) && !under(root, OPTS_FILE).exists()
}

/// At the hub's start, before it sets anything up: gives DHCP back to the image's config if
/// what is there is left from before a reboot ([`is_stale`]). Returns whether it was.
pub fn release_stale(lan_interfaces: &[String]) -> io::Result<bool> {
    let stale = is_stale(Path::new("/"));
    if stale {
        // Not waited for: the hub is still starting, and dnsmasq must never hold that up.
        release_dhcp(lan_interfaces, false)?;
    }
    Ok(stale)
}

/// Undoes the sharing set-up a hub that ran before left behind, for a start without the VPN:
/// DHCP goes back to the image's config, and the node addresses it added and our firewall
/// chains go away.
pub fn release_system(tun: &str, lan_interfaces: &[String]) -> io::Result<()> {
    release_dhcp(lan_interfaces, true)?;
    let saved = Path::new(STATE_DIR).join(ADDRESSES_FILE);
    if let Some(ip) = find("ip") {
        for (interface, address, length) in load_addresses(&saved).into_iter().filter(|(_, address, _)| *address != SETUP_ADDRESS) {
            let _ = run(&ip, &args(&["addr", "del", &format!("{address}/{length}"), "dev", &interface]));
        }
    }
    let _ = std::fs::remove_file(&saved);
    if let Some(iptables) = find("iptables") {
        for chain in &CHAINS {
            let mut jump = vec!["-D"];
            jump.extend(chain.jump(tun));
            while run(&iptables, &iptables_args(chain.table, &jump))? {}
            let _ = run(&iptables, &iptables_args(chain.table, &["-F", chain.name]));
            let _ = run(&iptables, &iptables_args(chain.table, &["-X", chain.name]));
        }
    }
    Ok(())
}

/// The first wait before the system dnsmasq is restarted again after it failed with our
/// config, doubled each time up to the second.
const SYSTEM_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(30);
const SYSTEM_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(600);

/// The wait after `failures` failures in a row, doubling from `first` up to `max`.
pub fn backoff(failures: u32, first: std::time::Duration, max: std::time::Duration) -> std::time::Duration {
    first.saturating_mul(1 << failures.saturating_sub(1).min(16)).min(max)
}

/// The config of our own dnsmasq, and where its process id is kept so that a later hub can
/// stop one that outlived this hub.
const OWN_CONF: &str = "/run/kaonic-hub-dhcp/dnsmasq-dhcp.conf";
const OWN_PID: &str = "/run/kaonic-hub-dhcp/dnsmasq.pid";

/// Stops the dnsmasq named in `pid_file` if it is one of ours: left running by a hub that
/// crashed, it would keep the DHCP port.
fn stop_orphan(pid_file: &Path) {
    let Some(pid) = std::fs::read_to_string(pid_file).ok().and_then(|text| text.trim().parse::<i32>().ok()).filter(|pid| *pid > 1) else { return };
    let ours = std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| {
        let cmdline = String::from_utf8_lossy(&cmdline);
        cmdline.contains("dnsmasq") && cmdline.contains(OWN_CONF)
    });
    if ours {
        // SAFETY: plain kill(2); the command line shows it is a dnsmasq started with our config.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let _ = std::fs::remove_file(pid_file);
}

/// DHCP for clients: the system dnsmasq service, or our own dnsmasq if there is none.
#[derive(Default)]
struct Dnsmasq {
    child: Option<std::process::Child>,
    started: Option<std::time::Instant>,
    /// Exits soon after starting, in a row.
    exits: u32,
    /// Not started again before this, after it exited by itself.
    retry_at: Option<std::time::Instant>,
    /// The old node addresses last written into the networkd drop-in.
    kept: Vec<(String, Ipv4Addr, u8)>,
    /// The config the system dnsmasq last failed to start with, and when to try it again.
    failed: Option<(Option<Dhcp>, std::time::Instant)>,
    /// Failures of the system dnsmasq in a row.
    failures: u32,
    /// Routes that did not fit the DHCP option, as last logged.
    left_out: usize,
}

impl Dnsmasq {
    /// Reaps our dnsmasq if it exited by itself, and backs off starting it again.
    fn reap(&mut self, now: std::time::Instant) {
        let Some(child) = self.child.as_mut() else { return };
        let status = match child.try_wait() {
            Ok(None) => return,
            Ok(Some(status)) => status.to_string(),
            Err(error) => error.to_string(),
        };
        self.child = None;
        let ran = self.started.map_or(std::time::Duration::ZERO, |started| now.saturating_duration_since(started));
        self.exits = if ran >= DNSMASQ_STABLE { 1 } else { self.exits.saturating_add(1) };
        let wait = backoff(self.exits, DNSMASQ_BACKOFF_FIRST, DNSMASQ_BACKOFF_MAX);
        self.retry_at = Some(now + wait);
        log::warn!("vpn: dnsmasq exited ({status}); starting it again in {}s", wait.as_secs());
    }

    /// Whether `wanted` is the config the system dnsmasq failed with, and its wait is not over.
    fn held_back(&self, wanted: Option<&Dhcp>, now: std::time::Instant) -> Option<std::time::Duration> {
        let (failed, at) = self.failed.as_ref()?;
        (failed.as_ref() == wanted && now < *at).then(|| at.saturating_duration_since(now))
    }

    /// Notes that the system dnsmasq failed with `wanted`.
    fn failed_with(&mut self, wanted: Option<&Dhcp>, now: std::time::Instant) -> std::time::Duration {
        self.failures = self.failures.saturating_add(1);
        let wait = backoff(self.failures, SYSTEM_RETRY_FIRST, SYSTEM_RETRY_MAX);
        self.failed = Some((wanted.cloned(), now + wait));
        wait
    }

    /// Makes DHCP serve `wanted` (None: not at all), `previous` being what it serves now.
    /// `kept`: old node addresses that networkd must keep while they wind down.
    fn apply(&mut self, wanted: Option<&Dhcp>, previous: Option<&Dhcp>, kept: &[(String, Ipv4Addr, u8)], all_interfaces: &[String]) -> io::Result<()> {
        let now = std::time::Instant::now();
        self.reap(now);
        let system = systemd_dnsmasq();
        let backing_off = self.retry_at.is_some_and(|at| now < at);
        let kept_changed = kept != self.kept.as_slice();
        if wanted == previous && !kept_changed && (wanted.is_none() || system || self.child.is_some() || backing_off) {
            return Ok(());
        }
        if let Some(left) = self.held_back(wanted, now) {
            return Err(io::Error::other(format!("dnsmasq did not start with the DHCP config: DHCP is with networkd, trying again in {}s", left.as_secs())));
        }
        self.kept = kept.to_vec();
        self.write_options(wanted, system)?;
        // The networks changing needs a restart; new routes are re-read on SIGHUP.
        let conf_changed = wanted.map(|dhcp| &dhcp.nets) != previous.map(|dhcp| &dhcp.nets);
        if system { self.apply_system(wanted, conf_changed, kept, all_interfaces, now) } else { self.apply_own(wanted, conf_changed, now) }
    }

    /// Writes the files dnsmasq re-reads on SIGHUP: the DHCP options and, for the system
    /// dnsmasq, the DNS servers it forwards to.
    fn write_options(&mut self, wanted: Option<&Dhcp>, system: bool) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(RUN_DIR)?;
        std::fs::set_permissions(RUN_DIR, std::fs::Permissions::from_mode(0o755))?;
        let Some(dhcp) = wanted else { return Ok(()) };
        write_atomic(Path::new(OPTS_FILE), &dnsmasq_opts(dhcp, system))?;
        if system {
            write_atomic(Path::new(SERVERS_FILE), &dnsmasq_servers(dhcp))?;
        }
        let left_out = routes_left_out(dhcp);
        if left_out != std::mem::replace(&mut self.left_out, left_out) && left_out > 0 {
            log::warn!("vpn: {left_out} route(s) do not fit the DHCP route option: clients do not get them");
        }
        Ok(())
    }

    /// The system dnsmasq: our config in its directory, and networkd's DHCP server off on
    /// the interfaces it serves.
    fn apply_system(&mut self, wanted: Option<&Dhcp>, conf_changed: bool, kept: &[(String, Ipv4Addr, u8)], all_interfaces: &[String], now: std::time::Instant) -> io::Result<()> {
        let interfaces: Vec<String> = wanted.map(|dhcp| dhcp.nets.iter().map(|net| net.interface.clone()).collect()).unwrap_or_default();
        let mut networkd_changed = Vec::new();
        for interface in all_interfaces {
            let mut own: Vec<(Ipv4Addr, u8)> = wanted.iter().flat_map(|dhcp| &dhcp.nets).filter(|net| &net.interface == interface && net.on_link.is_some()).map(|net| (net.address, net.subnet.prefix_len())).collect();
            own.extend(kept.iter().filter(|(name, _, _)| name == interface).map(|(_, address, length)| (*address, *length)));
            if networkd_dropin(interface, interfaces.contains(interface).then_some(own.as_slice()))? {
                networkd_changed.push(interface.clone());
            }
        }
        match wanted {
            Some(dhcp) => self.serve_system(dhcp, &interfaces, conf_changed, now)?,
            None => {
                let had = Path::new(SYSTEM_CONF).exists();
                if had {
                    std::fs::remove_file(SYSTEM_CONF)?;
                }
                if unpark_base_conf(Path::new(BASE_CONF))? || had {
                    restart_dnsmasq()?;
                }
            }
        }
        if !networkd_changed.is_empty() {
            reload_networkd(&networkd_changed)?;
        }
        self.failed = None;
        self.failures = 0;
        Ok(())
    }

    /// Writes our config for the system dnsmasq and has it take it up. If it does not start
    /// with it, DHCP goes back to networkd and the config waits ([`Self::held_back`]).
    fn serve_system(&mut self, dhcp: &Dhcp, interfaces: &[String], conf_changed: bool, now: std::time::Instant) -> io::Result<()> {
        // An older DHCP config would serve the same range twice.
        if Path::new(GATEWAY_CONF).exists() {
            std::fs::rename(GATEWAY_CONF, format!("{GATEWAY_CONF}.disabled-by-kaonic-hub"))?;
        }
        let base = park_base_conf(Path::new(BASE_CONF), interfaces)?;
        let conf = dnsmasq_conf(dhcp, false);
        let fresh = std::fs::read_to_string(SYSTEM_CONF).ok().as_deref() != Some(conf.as_str());
        if fresh {
            write_atomic(Path::new(SYSTEM_CONF), &conf)?;
        }
        if !(fresh || base || conf_changed) {
            // Only routes changed: dnsmasq re-reads the optsfile on SIGHUP.
            return systemctl(&["kill", "-s", "HUP", "dnsmasq.service"]);
        }
        restart_dnsmasq()?;
        std::thread::sleep(std::time::Duration::from_secs(1));
        let systemctl = find("systemctl").ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "systemctl is missing"))?;
        if run(&systemctl, &args(&["is-active", "--quiet", "dnsmasq.service"]))? {
            return Ok(());
        }
        // Never leave clients without DHCP: hand it back to networkd.
        let _ = std::fs::remove_file(SYSTEM_CONF);
        let _ = unpark_base_conf(Path::new(BASE_CONF));
        for interface in interfaces {
            let _ = networkd_dropin(interface, None);
        }
        let _ = reload_networkd(interfaces);
        let _ = restart_dnsmasq();
        let wait = self.failed_with(Some(dhcp), now);
        Err(io::Error::other(format!("dnsmasq did not start with the DHCP config: DHCP given back to networkd, no routes pushed; trying again in {}s", wait.as_secs())))
    }

    /// Our own dnsmasq: restarted when the networks change, SIGHUP for new routes.
    fn apply_own(&mut self, wanted: Option<&Dhcp>, conf_changed: bool, now: std::time::Instant) -> io::Result<()> {
        let running = self.child.as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        match wanted {
            Some(_) if running && !conf_changed => {
                let pid = self.child.as_ref().map(|child| child.id() as i32).unwrap_or(0);
                // SAFETY: plain kill(2) on our own child.
                unsafe { libc::kill(pid, libc::SIGHUP) };
            }
            Some(dhcp) => {
                self.stop();
                self.start_own(dhcp, now)?;
            }
            None => self.stop(),
        }
        Ok(())
    }

    fn start_own(&mut self, dhcp: &Dhcp, now: std::time::Instant) -> io::Result<()> {
        let dnsmasq = find("dnsmasq").ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dnsmasq is missing: clients get no routes by DHCP"))?;
        stop_orphan(Path::new(OWN_PID));
        write_atomic(Path::new(OWN_CONF), &dnsmasq_conf(dhcp, true))?;
        let child = Command::new(dnsmasq)
            .args(["--keep-in-foreground", "--log-facility=-", &format!("--conf-file={OWN_CONF}"), "--pid-file="])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _ = write_atomic(Path::new(OWN_PID), &format!("{}\n", child.id()));
        self.child = Some(child);
        self.started = Some(now);
        self.retry_at = None;
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Dnsmasq {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Where the hub keeps what it set up across its own restarts (not across reboots, as the
/// kernel's addresses).
pub const STATE_DIR: &str = "/run/kaonic-hub-vpn";
/// The node addresses the hub added: `interface address length` per line.
pub const ADDRESSES_FILE: &str = "addresses";
/// The mapping attempts: `lan|expose network attempt` per line.
pub const SLOTS_FILE: &str = "slots";

/// Node addresses written by [`save_addresses`]; lines that do not parse are skipped.
pub fn load_addresses(path: &Path) -> Vec<(String, Ipv4Addr, u8)> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (interface, address, length) = (parts.next()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
            (length <= 32).then(|| (interface.to_owned(), address, length))
        })
        .collect()
}

pub fn save_addresses(path: &Path, addresses: &[(String, Ipv4Addr, u8)]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text: String = addresses.iter().map(|(interface, address, length)| format!("{interface} {address} {length}\n")).collect();
    write_atomic(path, &text)
}

/// Mapping attempts per client network and per upstream network.
pub type Slots = (std::collections::HashMap<Cidr, u32>, std::collections::HashMap<Cidr, u32>);

/// Attempts written by [`save_slots`]; lines that do not parse are skipped.
pub fn load_slots(path: &Path) -> Slots {
    let mut slots: Slots = Default::default();
    for line in std::fs::read_to_string(path).unwrap_or_default().lines() {
        let mut parts = line.split_whitespace();
        let (Some(kind), Some(Ok(network)), Some(Ok(attempt))) = (parts.next(), parts.next().map(str::parse::<Cidr>), parts.next().map(str::parse::<u32>)) else { continue };
        let attempt = attempt.min(MAX_ATTEMPTS);
        match kind {
            "lan" => slots.0.insert(network, attempt),
            "expose" => slots.1.insert(network, attempt),
            _ => None,
        };
    }
    slots
}

pub fn save_slots(path: &Path, (lans, exposed): &Slots) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut lines: Vec<String> = lans.iter().map(|(network, attempt)| format!("lan {network} {attempt}")).chain(exposed.iter().map(|(network, attempt)| format!("expose {network} {attempt}"))).collect();
    lines.sort();
    write_atomic(path, &lines.iter().map(|line| format!("{line}\n")).collect::<String>())
}

/// Uplink routes to remove and to add: `present` are the tunnel's uplink routes in the kernel,
/// `applied` those set before (in case the kernel's could not be read).
pub fn uplink_changes(present: &[Cidr], applied: &[Cidr], wanted: &[Cidr]) -> (Vec<Cidr>, Vec<Cidr>) {
    let mut remove: Vec<Cidr> = present.iter().chain(applied).filter(|route| !wanted.contains(route)).copied().collect();
    remove.sort();
    remove.dedup();
    let add: Vec<Cidr> = wanted.iter().filter(|route| !present.contains(route)).copied().collect();
    (remove, add)
}

/// Applies plans and remembers what it did.
#[derive(Default)]
pub struct Applier {
    /// What is in force, stage by stage: a stage that failed keeps the earlier plan's part.
    applied: Plan,
    /// Which of our firewall chains were loaded since start. Until then the kernel may hold
    /// the rules of a hub that ran before.
    loaded: [bool; CHAINS.len()],
    dnsmasq: Dnsmasq,
    /// Node addresses no longer wanted, kept until then ([`ADDRESS_KEEP`]).
    retired: Vec<(String, Ipv4Addr, u8, std::time::Instant)>,
    /// Node addresses this applier added, removed once neither wanted nor kept.
    added: Vec<(String, Ipv4Addr, u8)>,
    /// Where `added` is kept across restarts of the hub.
    state: Option<PathBuf>,
    /// A plan was applied since start (the first one also clears what a hub before left).
    started: bool,
}

impl Applier {
    /// An applier that keeps the addresses it adds in `state` and takes over those a hub
    /// that ran before added.
    pub fn new(state: Option<PathBuf>) -> Self {
        let added = state.as_deref().map(load_addresses).unwrap_or_default();
        Self { added, state, ..Self::default() }
    }

    /// Between plans: restarts our own dnsmasq if it exited by itself.
    /// Also lets go of old node addresses once their time is up.
    pub fn tend(&mut self, lan_interfaces: &[String]) -> io::Result<()> {
        let now = std::time::Instant::now();
        self.dnsmasq.reap(now);
        let before = self.retired.len();
        self.retired.retain(|(_, _, _, until)| now < *until);
        let expired = self.retired.len() != before;
        if expired {
            let plan = self.applied.clone();
            self.addresses(&plan, lan_interfaces)?;
        }
        if !expired && (self.dnsmasq.child.is_some() || self.dnsmasq.retry_at.is_none()) {
            return Ok(());
        }
        let dhcp = self.applied.dhcp.clone();
        let kept = self.kept();
        self.dnsmasq.apply(dhcp.as_ref(), dhcp.as_ref(), &kept, lan_interfaces)
    }

    fn kept(&self) -> Vec<(String, Ipv4Addr, u8)> {
        self.retired.iter().map(|(interface, address, length, _)| (interface.clone(), *address, *length)).collect()
    }

    /// Keeps addresses the last plan had and this one drops; forgets kept ones wanted again.
    /// An address wanted with another prefix length is replaced at once.
    fn retire(&mut self, plan: &Plan, now: std::time::Instant) {
        for (interface, address, length) in &self.applied.addresses {
            let wanted = plan.addresses.iter().any(|(name, wanted, _)| name == interface && wanted == address);
            if !wanted && !self.retired.iter().any(|(name, kept, kept_length, _)| name == interface && kept == address && kept_length == length) {
                log::info!("vpn: keeping {address} on {interface} until clients leased on it have moved");
                self.retired.push((interface.clone(), *address, *length, now + ADDRESS_KEEP));
            }
        }
        self.retired.retain(|(name, kept, _, _)| !plan.addresses.iter().any(|(interface, address, _)| interface == name && address == kept));
    }

    /// Node addresses on `interfaces` to remove: in `pool` or added by the hub earlier, and
    /// neither wanted by `plan` with that prefix length nor kept. Never the setup address.
    fn stale(&self, plan: &Plan, present: &[(String, Ipv4Addr, u8)], interfaces: &[&String]) -> Vec<(String, Ipv4Addr, u8)> {
        let pool = plan.pool.or(self.applied.pool);
        present
            .iter()
            .filter(|(interface, address, _)| interfaces.contains(&interface) && *address != SETUP_ADDRESS)
            .filter(|(interface, address, length)| {
                let ours = self.added.iter().any(|(name, added, _)| name == interface && added == address) || pool.is_some_and(|pool| pool.contains(*address));
                let kept = self.retired.iter().any(|(name, kept, kept_length, _)| name == interface && kept == address && kept_length == length);
                let wanted = plan.addresses.iter().any(|entry| entry == &(interface.clone(), *address, *length));
                ours && !kept && !wanted
            })
            .cloned()
            .collect()
    }

    fn save(&self) {
        if let Some(path) = &self.state
            && let Err(error) = save_addresses(path, &self.added)
        {
            log::warn!("vpn: cannot keep the client network addresses in {}: {error}", path.display());
        }
    }

    /// Adds the wanted node addresses on client interfaces and removes the hub's other ones.
    fn addresses(&mut self, plan: &Plan, lan_interfaces: &[String]) -> io::Result<()> {
        if plan.addresses.is_empty() && self.added.is_empty() && plan.pool.or(self.applied.pool).is_none() {
            return Ok(());
        }
        let present = crate::kernel::interface_prefixes();
        let ip = find("ip").ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "ip is missing: the client network cannot be set up"))?;
        let mut interfaces: Vec<&String> = lan_interfaces.iter().chain(self.applied.addresses.iter().chain(&self.added).chain(&plan.addresses).map(|(interface, _, _)| interface)).collect();
        interfaces.sort();
        interfaces.dedup();
        let before = self.added.clone();
        let mut first_error: Option<io::Error> = None;
        for (interface, address, length) in self.stale(plan, &present, &interfaces) {
            match run_checked(&ip, &args(&["addr", "del", &format!("{address}/{length}"), "dev", &interface])) {
                Ok(()) => self.added.retain(|entry| entry != &(interface.clone(), address, length)),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        for entry in &plan.addresses {
            let (interface, address, length) = entry;
            if !present.contains(entry)
                && let Err(error) = run_checked(&ip, &args(&["addr", "add", &format!("{address}/{length}"), "brd", "+", "dev", interface]))
            {
                first_error.get_or_insert(error);
                continue;
            }
            self.added.retain(|(name, ours, ours_length)| !(name == interface && ours == address && ours_length != length));
            if !self.added.contains(entry) {
                self.added.push(entry.clone());
            }
        }
        if self.added != before {
            self.save();
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Forwarding and our firewall chains. Only chains whose rules changed are loaded, a
    /// table at a time, so a plan that leaves a chain as it is never empties it.
    fn firewall(&mut self, tun: &str, plan: &Plan) -> io::Result<()> {
        let iptables = find("iptables").ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "iptables is missing: client networks cannot be shared"))?;
        // Skip if already on (a container's /proc/sys may be read-only).
        if plan.ip_forward && std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").map_or(true, |text| text.trim() != "1") {
            std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        }
        self.applied.ip_forward = plan.ip_forward;
        let changed = chains_to_load(&CHAINS, &self.loaded, &self.applied, plan, |chain| has_jump(&iptables, chain, tun));
        let mut first_error = None;
        for table in ["nat", "mangle", "filter"] {
            let chains: Vec<usize> = changed.iter().copied().filter(|at| CHAINS[*at].table == table).collect();
            if chains.is_empty() {
                continue;
            }
            let result = load_chains(&iptables, tun, &chains, plan);
            for at in chains {
                self.loaded[at] = result.is_ok();
                if result.is_ok() {
                    *CHAINS[at].rules_mut(&mut self.applied) = CHAINS[at].rules(plan).clone();
                }
            }
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Makes the tunnel's uplink routes in the kernel match `plan`.
    fn uplink_routes(&self, tun: &str, plan: &Plan) -> io::Result<()> {
        let present: Vec<Cidr> = crate::kernel::all_routes().into_iter().filter(|route| route.interface == tun && route.metric == UPLINK_METRIC).map(|route| route.prefix).collect();
        let (remove, add) = uplink_changes(&present, &self.applied.uplink_routes(), &plan.uplink_routes());
        let mut first_error = None;
        for route in &remove {
            // One the kernel does not show is gone already: that removal may fail.
            if let Err(error) = crate::tun::remove_uplink_route(tun, route, UPLINK_METRIC)
                && present.contains(route)
            {
                first_error.get_or_insert(error);
            }
        }
        for route in &add {
            if let Err(error) = crate::tun::add_uplink_route(tun, route, UPLINK_METRIC) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// DHCP for `plan`, once the node has its addresses.
    fn dhcp(&mut self, plan: &Plan, lan_interfaces: &[String]) -> io::Result<()> {
        let kept = self.kept();
        let result = self.dnsmasq.apply(plan.dhcp.as_ref(), self.applied.dhcp.as_ref(), &kept, lan_interfaces);
        match &result {
            Ok(()) => self.applied.dhcp = plan.dhcp.clone(),
            // DHCP went back to networkd: nothing serves the old config any more.
            Err(_) if self.dnsmasq.failed.is_some() => self.applied.dhcp = None,
            Err(_) => {}
        }
        result
    }

    /// Makes the kernel and DHCP match `plan`. Every stage is tried; each one that worked is
    /// remembered, so a failed one is put right by the next apply. The first error is returned.
    pub fn apply(&mut self, tun: &str, plan: &Plan, lan_interfaces: &[String]) -> io::Result<()> {
        let mut first_error: Option<io::Error> = None;
        // Notes a stage's error; whether the stage worked.
        let mut worked = |result: io::Result<()>| match result {
            Ok(()) => true,
            Err(error) => {
                first_error.get_or_insert(error);
                false
            }
        };
        worked(self.firewall(tun, plan));
        self.retire(plan, std::time::Instant::now());
        let addressed = worked(self.addresses(plan, lan_interfaces));
        if addressed {
            self.applied.addresses = plan.addresses.clone();
            self.applied.pool = plan.pool;
        }
        if worked(self.uplink_routes(tun, plan)) {
            self.applied.uplinks = plan.uplinks.clone();
        }
        // A first plan without DHCP: nothing else would remove the config a hub before left.
        if !std::mem::replace(&mut self.started, true) && plan.dhcp.is_none() && self.state.is_some() && systemd_dnsmasq() {
            worked(release_dhcp(lan_interfaces, true));
        }
        // DHCP for a network only once the node has its address there.
        if addressed {
            worked(self.dhcp(plan, lan_interfaces));
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    const ME: &str = "c2b3d952f91803b4890804e0aa16d84e";
    const OTHER: &str = "f6a2d6196f686da0e005c701f1d484fb";

    #[test]
    fn client_networks_map_one_to_one_into_the_pool() {
        let pool = cidr("10.78.0.0/16");
        let lan = cidr("192.168.10.0/24");
        let mine = mapped_subnet(ME, &lan, &pool, 0);
        assert!(pool.overlaps(&mine) && mine.prefix_len() == 24 && mine.network().octets()[3] == 0);
        assert_eq!(mine, mapped_subnet(ME, &lan, &pool, 0), "the same node always picks the same");
        assert_ne!(mine, mapped_subnet(OTHER, &lan, &pool, 0), "another node picks another");
        assert_ne!(mine, mapped_subnet(ME, &lan, &pool, 1), "the next attempt moves");
        let half = mapped_subnet(ME, &cidr("192.168.10.128/25"), &pool, 0);
        assert_eq!((half.prefix_len(), half.network().octets()[3]), (25, 128));
        assert_eq!(mapped_subnet(ME, &cidr("10.40.0.0/16"), &pool, 0), cidr("10.40.0.0/16"), "wider than /24: as it is");
    }

    #[test]
    fn gateway_announcements_round_trip() {
        let routes = vec![cidr("0.0.0.0/0"), cidr("192.168.50.0/24")];
        assert_eq!(decode_gateway(&encode_gateway(&routes)), Some(routes));
        assert_eq!(decode_gateway(&encode_gateway(&[])), Some(Vec::new()));
        assert_eq!(decode_gateway(b"KVG1\x01\x00"), None);
        assert_eq!(decode_gateway(b"KVH1\x00"), None);
    }

    fn lans() -> Vec<LanNet> {
        vec![LanNet { interface: "br0".into(), subnet: cidr("192.168.10.0/24"), mapped: cidr("10.78.7.0/24"), address: Some(Ipv4Addr::new(192, 168, 10, 1)), base: None }]
    }

    fn rules(rules: &[Vec<String>]) -> Vec<String> {
        rules.iter().map(|rule| rule.join(" ")).collect()
    }

    fn input<'a>(lans: &'a [LanNet], settings: &'a ShareSettings, egress: Option<&'a str>, remote: &'a [Cidr], uplink: Option<UplinkRoutes>) -> PlanInput<'a> {
        PlanInput { tun: "kaonic0", mtu: 792, tunnel_network: cidr("10.77.0.0/16"), lans, settings, egress, remote_sources: remote, uplinks: uplink.into_iter().collect(), exposed: &[], client_egress: None, upstream_internet: false }
    }

    const DROP_LOOP: &str = "-i kaonic0 -o kaonic0 -j DROP";

    #[test]
    fn out_of_the_box_a_lan_is_mapped_forwarded_clamped_and_given_the_routes() {
        let settings = ShareSettings::default();
        let lans = lans();
        let remote = [cidr("10.78.9.0/24"), cidr("172.20.0.0/16")];
        let plan = plan(&input(&lans, &settings, None, &remote, None));
        assert_eq!(rules(&plan.nat_pre), vec!["-d 10.78.7.0/24 -j NETMAP --to 192.168.10.0/24"]);
        assert_eq!(rules(&plan.nat_post), vec!["-o kaonic0 -s 192.168.10.0/24 -j NETMAP --to 10.78.7.0/24"]);
        assert_eq!(rules(&plan.forward), vec![DROP_LOOP, "-i br0 -o kaonic0 -j ACCEPT", "-i kaonic0 -o br0 -j ACCEPT"]);
        assert_eq!(rules(&plan.mss), vec!["-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 752"]);
        assert!(plan.ip_forward);
        let dhcp = plan.dhcp.expect("routes are pushed by default");
        assert!(!dhcp.router, "no upstream: no router, the client keeps its own internet");
        // 10.78.9.0/24 is inside the pool; 172.20.0.0/16 is advertised as is.
        assert_eq!(dhcp.routes, vec![cidr("10.77.0.0/16"), cidr("10.78.0.0/16"), cidr("10.79.0.0/16"), cidr("172.20.0.0/16")]);
        let opts = dnsmasq_opts(&dhcp, true);
        assert!(opts.contains("tag:kh-br0,option:classless-static-route,10.77.0.0/16,192.168.10.1,10.78.0.0/16,192.168.10.1,10.79.0.0/16,192.168.10.1,172.20.0.0/16,192.168.10.1,192.168.10.0/24,0.0.0.0\n"), "{opts}");
        assert!(opts.contains("tag:kh-br0,249,10.77.0.0/16,192.168.10.1,"));
        // No router or DNS, except both for Android, which joins no network without them.
        assert!(opts.contains("tag:kh-br0,tag:kh-noroutes,option:router,192.168.10.1\ntag:kh-br0,tag:!kh-noroutes,option:router\ntag:kh-br0,tag:kh-noroutes,option:dns-server,192.168.10.1\ntag:kh-br0,tag:!kh-noroutes,option:dns-server\n"), "{opts}");
        assert!(!opts.contains(",43,"), "no internet, nothing metered");
        let own = dnsmasq_opts(&dhcp, false);
        assert!(own.contains("tag:kh-br0,tag:kh-noroutes,option:dns-server,1.1.1.1,8.8.8.8\n"), "our own dnsmasq answers no DNS: {own}");
        let never = ShareSettings { lan_router: LanRouter::Never, ..ShareSettings::default() };
        let opts = dnsmasq_opts(&super::plan(&input(&lans, &never, None, &remote, None)).dhcp.unwrap(), true);
        assert!(opts.contains("tag:kh-br0,option:router\ntag:kh-br0,option:dns-server\n") && !opts.contains("kh-noroutes"), "dnsmasq must not offer itself as router");
        let conf = dnsmasq_conf(&dhcp, false);
        assert!(conf.contains("dhcp-range=set:kh-br0,192.168.10.10,192.168.10.109,255.255.255.0,10m\n"), "{conf}");
        assert!(conf.contains("dhcp-optsfile=/run/kaonic-hub-dhcp/dhcp-opts") && !conf.contains("port=0"));
        assert!(conf.contains("dhcp-vendorclass=set:kh-noroutes,android-dhcp\n"));
        assert!(conf.contains("no-resolv\nservers-file=/run/kaonic-hub-dhcp/dns-servers\ninterface=br0\n"), "the node answers DNS on every client network: {conf}");
        let own = dnsmasq_conf(&dhcp, true);
        assert!(own.contains("port=0\nbind-dynamic\ninterface=br0\n") && !own.contains("servers-file"));
        // No internet: the node's DNS refuses at once.
        assert!(!dhcp.online && !dnsmasq_servers(&dhcp).contains("server="));
    }

    #[test]
    fn the_nodes_own_network_is_served_routed_next_to_the_setup_address() {
        let settings = ShareSettings::default();
        let lans = vec![LanNet { interface: "br0".into(), subnet: cidr("10.78.7.0/24"), mapped: cidr("10.78.7.0/24"), address: Some(Ipv4Addr::new(10, 78, 7, 1)), base: Some(cidr("192.168.10.0/24")) }];
        let remote = [cidr("10.78.9.0/24")];
        let plan = plan(&input(&lans, &settings, None, &remote, None));
        assert!(plan.nat_pre.is_empty(), "no address is rewritten on the way in");
        // Only clients still on the shipped network are masqueraded.
        assert_eq!(rules(&plan.nat_post), vec!["-o kaonic0 -s 192.168.10.0/24 -j MASQUERADE"]);
        assert_eq!(rules(&plan.forward), vec![DROP_LOOP, "-i br0 -o kaonic0 -j ACCEPT", "-i kaonic0 -o br0 -j ACCEPT"]);
        assert_eq!(plan.addresses, vec![("br0".to_owned(), Ipv4Addr::new(10, 78, 7, 1), 24)]);
        assert_eq!(plan.pool, Some(cidr("10.78.0.0/16")));
        let dhcp = plan.dhcp.expect("DHCP serves it");
        let conf = dnsmasq_conf(&dhcp, false);
        assert!(conf.contains("dhcp-range=set:kh-br0,10.78.7.10,10.78.7.109,255.255.255.0,10m\n"), "{conf}");
        let opts = dnsmasq_opts(&dhcp, true);
        // Other nodes' networks via the node; its own and the setup network on-link.
        assert!(opts.contains("tag:kh-br0,option:classless-static-route,10.77.0.0/16,10.78.7.1,10.78.0.0/16,10.78.7.1,10.79.0.0/16,10.78.7.1,10.78.7.0/24,0.0.0.0,192.168.10.0/24,0.0.0.0\n"), "{opts}");
        assert!(opts.contains("tag:kh-br0,tag:kh-noroutes,option:router,10.78.7.1\n"), "{opts}");
    }

    #[test]
    fn android_fallback_makes_the_node_the_router() {
        let settings = ShareSettings { lan_router: LanRouter::Always, ..ShareSettings::default() };
        let lans = lans();
        let dhcp = plan(&input(&lans, &settings, None, &[], None)).dhcp.unwrap();
        assert!(dhcp.router);
        let opts = dnsmasq_opts(&dhcp, true);
        assert!(opts.contains("classless-static-route,0.0.0.0/0,192.168.10.1,"), "RFC 3442: the default goes in 121 too");
        assert!(opts.contains("tag:kh-br0,option:router,192.168.10.1\ntag:kh-br0,option:dns-server,192.168.10.1\n"), "the node is the DNS server: {opts}");
        assert!(dnsmasq_opts(&dhcp, false).contains("tag:kh-br0,option:router,192.168.10.1\ntag:kh-br0,option:dns-server,1.1.1.1,8.8.8.8\n"));
        let off = ShareSettings { push_routes: false, ..ShareSettings::default() };
        assert_eq!(plan(&input(&lans, &off, None, &[], None)).dhcp, None);
    }

    #[test]
    fn a_gateway_masquerades_peers_and_its_own_clients() {
        let settings = ShareSettings::default();
        let lans = lans();
        let remote = [cidr("10.78.9.0/24")];
        let plan = plan(&input(&lans, &settings, Some("wlan0"), &remote, None));
        let post = rules(&plan.nat_post);
        for source in ["10.77.0.0/16", "10.78.9.0/24", "192.168.10.0/24"] {
            assert!(post.contains(&format!("-o wlan0 -s {source} -j MASQUERADE")), "{source}");
        }
        let forward = rules(&plan.forward);
        assert!(forward.contains(&"-i kaonic0 -o wlan0 -j ACCEPT".to_owned()));
        assert!(forward.contains(&"-i wlan0 -o kaonic0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT".to_owned()));
        assert!(!forward.contains(&"-i wlan0 -o kaonic0 -j ACCEPT".to_owned()), "nothing unsolicited from the uplink into the mesh");
        assert_eq!(forward[0], DROP_LOOP, "tunnel to tunnel is dropped before anything is accepted");
        assert_eq!(rules(&plan.mss)[1], "-o wlan0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu");
        assert!(plan.dhcp.unwrap().router, "auto: the gateway's clients get it as router");
    }

    #[test]
    fn an_uplink_routes_through_the_tunnel_and_tells_clients() {
        let settings = ShareSettings::default();
        let lans = lans();
        let everything = UplinkRoutes { peer: OTHER.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] };
        let plan_all = plan(&input(&lans, &settings, None, &[], Some(everything.clone())));
        assert_eq!(plan_all.uplinks, vec![everything]);
        assert!(plan_all.dhcp.unwrap().router);
        let some = UplinkRoutes { peer: OTHER.into(), default_route: false, routes: vec![cidr("198.51.100.0/24")] };
        let dhcp = plan(&input(&lans, &settings, None, &[], Some(some))).dhcp.unwrap();
        assert!(!dhcp.router, "only some destinations: pushed as routes, no router");
        assert!(dhcp.routes.contains(&cidr("198.51.100.0/24")));
    }

    #[test]
    fn internet_over_the_radio_is_metered_and_the_nodes_dns_forwards_only_with_internet() {
        let settings = ShareSettings::default();
        let lans = lans();
        let exit = UplinkRoutes { peer: OTHER.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] };
        let radio = plan(&input(&lans, &settings, None, &[], Some(exit))).dhcp.unwrap();
        assert!(radio.router && radio.online && radio.metered, "{radio:?}");
        let opts = dnsmasq_opts(&radio, true);
        assert!(opts.contains("tag:kh-br0,option:dns-server,192.168.10.1\ntag:kh-br0,43,ANDROID_METERED\n"), "{opts}");
        assert_eq!(dnsmasq_servers(&radio).lines().filter(|line| !line.starts_with('#')).collect::<Vec<_>>(), vec!["server=1.1.1.1", "server=8.8.8.8"]);

        // Its own upstream: not metered; with the probe saying offline, DNS refuses at once.
        let gateway = plan(&PlanInput { upstream_internet: true, ..input(&lans, &settings, Some("wlan0"), &[], None) }).dhcp.unwrap();
        assert!(gateway.router && gateway.online && !gateway.metered);
        assert!(!dnsmasq_opts(&gateway, true).contains(",43,"));
        let dead = plan(&input(&lans, &settings, Some("wlan0"), &[], None)).dhcp.unwrap();
        assert!(dead.router && !dead.online, "still the router, but lookups fail fast");
        assert!(!dnsmasq_servers(&dead).contains("server="));
        // A gateway whose upstream is down takes the exit's internet: that is the radio.
        let backup = UplinkRoutes { peer: OTHER.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] };
        let backup = plan(&input(&lans, &settings, Some("wlan0"), &[], Some(backup))).dhcp.unwrap();
        assert!(backup.router && backup.online && backup.metered);

        // A node with internet but nothing to forward: its DNS still answers (Android has it as
        // its DNS server, but its connections are not forwarded).
        let alone = plan(&PlanInput { upstream_internet: true, ..input(&lans, &settings, None, &[], None) }).dhcp.unwrap();
        assert!(!alone.router && alone.online && dnsmasq_servers(&alone).contains("server=1.1.1.1\n"));
        // Empty DNS servers fall back to the shipped ones.
        let empty = ShareSettings { dns_servers: Vec::new(), ..ShareSettings::default() };
        assert_eq!(plan(&input(&lans, &empty, None, &[], None)).dhcp.unwrap().dns, ShareSettings::default().dns_servers);
    }

    const X: &str = "0000000aaaaaaaaaaaaaaaaaaaaaaaaa";
    const Y: &str = "0000000bbbbbbbbbbbbbbbbbbbbbbbbb";

    fn gateway_settings(routes: &[&str]) -> ShareSettings {
        let mut settings = ShareSettings::default();
        settings.gateway.enabled = true;
        settings.gateway.routes = routes.iter().map(|route| cidr(route)).collect();
        settings
    }

    fn uplink_settings(default_route: bool, routes: &[&str]) -> ShareSettings {
        let mut settings = ShareSettings::default();
        settings.uplink.enabled = true;
        settings.uplink.default_route = default_route;
        settings.uplink.routes = routes.iter().map(|route| cidr(route)).collect();
        settings
    }

    fn offers(list: &[(&str, &[&str])]) -> Vec<(String, Vec<Cidr>)> {
        list.iter().map(|(peer, routes)| ((*peer).to_owned(), routes.iter().map(|route| cidr(route)).collect())).collect()
    }

    #[test]
    fn a_gateway_offers_everything_only_while_its_internet_works() {
        let settings = gateway_settings(&["0.0.0.0/0", "192.168.50.0/24"]);
        let healthy = derive(&settings, &Facts { upstream: Some("usb0"), internet: true, ..Facts::default() });
        assert_eq!(healthy.announced, vec![cidr("0.0.0.0/0"), cidr("192.168.50.0/24")]);
        assert_eq!(healthy.egress.as_deref(), Some("usb0"));
        let dead = derive(&settings, &Facts { upstream: Some("usb0"), internet: false, ..Facts::default() });
        assert_eq!(dead.announced, vec![cidr("192.168.50.0/24")], "the LAN is still offered, the internet is withdrawn");
        assert!(dead.gateway_detail.unwrap().contains("No working internet on usb0"));
        let only_internet = derive(&gateway_settings(&["0.0.0.0/0"]), &Facts { upstream: Some("usb0"), internet: false, ..Facts::default() });
        assert!(only_internet.announced.is_empty());
        assert_eq!(only_internet.egress.as_deref(), Some("usb0"), "its own clients keep their NAT, e.g. to sign in");
        let none = derive(&settings, &Facts::default());
        assert!(none.announced.is_empty());
        assert_eq!(none.gateway_detail.as_deref(), Some("This node has no uplink (no default route) to share."));
        let mut pinned = gateway_settings(&["0.0.0.0/0"]);
        pinned.gateway.egress_interface = Some("usb0".into());
        let no_route = derive(&pinned, &Facts::default());
        assert!(no_route.announced.is_empty() && no_route.gateway_detail.unwrap().contains("No default route on usb0"));
    }

    #[test]
    fn an_exit_or_a_node_with_its_own_internet_takes_no_default_route_from_the_mesh() {
        let mut both = gateway_settings(&["0.0.0.0/0"]);
        both.uplink = uplink_settings(true, &[]).uplink;
        let heard = offers(&[(X, &["0.0.0.0/0"])]);
        let exit = derive(&both, &Facts { upstream: Some("wlan0"), internet: true, offers: &heard, ..Facts::default() });
        assert!(exit.uplinks.is_empty() && !exit.announced.is_empty());
        assert!(exit.uplink_detail.unwrap().contains("shares its own"));
        let standby = derive(&both, &Facts { upstream: Some("wlan0"), internet: false, offers: &heard, ..Facts::default() });
        assert!(standby.announced.is_empty());
        assert_eq!(standby.uplinks, vec![UplinkRoutes { peer: X.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] }], "a gateway without internet uses another");

        let user = uplink_settings(true, &[]);
        let own = derive(&user, &Facts { upstream: Some("wlan0"), internet: true, offers: &heard, ..Facts::default() });
        assert!(own.own_internet && own.uplinks.is_empty());
        let without = derive(&user, &Facts { upstream: Some("wlan0"), internet: false, offers: &heard, ..Facts::default() });
        assert_eq!(without.uplinks.len(), 1, "its own internet is down: the mesh's is used");
        let mut forced = user.clone();
        forced.prefer_own_internet = false;
        assert_eq!(derive(&forced, &Facts { upstream: Some("wlan0"), internet: true, offers: &heard, ..Facts::default() }).uplinks.len(), 1);
    }

    #[test]
    fn the_exit_in_use_is_kept_while_it_offers_internet_else_the_first_usable() {
        let candidates = vec![X.to_owned(), Y.to_owned()];
        let everything = [cidr("0.0.0.0/0")];
        let both = offers(&[(X, &["0.0.0.0/0"]), (Y, &["0.0.0.0/0"])]);
        assert_eq!(choose_exit(&candidates, &everything, &both, None), Some(X), "list order");
        assert_eq!(choose_exit(&candidates, &everything, &both, Some(Y)), Some(Y), "sticky");
        let only_y = offers(&[(X, &["192.168.50.0/24"]), (Y, &["0.0.0.0/0"])]);
        assert_eq!(choose_exit(&candidates, &everything, &only_y, Some(X)), Some(Y), "X no longer offers internet");
        let stranger = offers(&[("0000000000000000000000000000000c", &["0.0.0.0/0"])]);
        assert_eq!(choose_exit(&candidates, &everything, &stranger, None), None, "a node not listed is never used");
    }

    #[test]
    fn network_wide_sharing_decides_each_role() {
        const ME: &str = "0000000000000000000000000000000e";
        let local = ShareSettings::default();
        let heard = offers(&[(X, &["0.0.0.0/0"]), (Y, &["0.0.0.0/0"])]);
        let internet = Facts { upstream: Some("wlan0"), internet: true, offers: &heard, ..Facts::default() };
        let no_internet = Facts { upstream: Some("wlan0"), internet: false, offers: &heard, ..Facts::default() };
        let none = Facts { offers: &heard, ..Facts::default() };

        // Listed as an exit: offers everything while its internet works, takes none.
        let exit = managed(&local, &Managed { exit: true, exits: vec![ME.into(), X.into()] }, ME);
        assert_eq!(exit.uplink.candidates, vec![X.to_owned()], "never its own exit");
        let roles = derive(&exit, &internet);
        assert_eq!(roles.announced, vec![cidr("0.0.0.0/0")]);
        assert!(roles.uplinks.is_empty());
        // The same exit without internet stands by and uses the next exit.
        let roles = derive(&exit, &no_internet);
        assert!(roles.announced.is_empty());
        assert_eq!(roles.uplinks, vec![UplinkRoutes { peer: X.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] }]);
        // The only exit, without internet: nothing.
        let alone = managed(&local, &Managed { exit: true, exits: vec![ME.into()] }, ME);
        let roles = derive(&alone, &no_internet);
        assert!(roles.announced.is_empty() && roles.uplinks.is_empty() && !alone.uplink.enabled);

        // A user takes internet from the first usable exit, and keeps it.
        let user = managed(&local, &Managed { exit: false, exits: vec![Y.into(), X.into()] }, ME);
        assert!(!user.gateway.enabled && user.uplink.enabled && user.uplink.peer.is_none());
        assert_eq!(derive(&user, &none).uplinks[0].peer, Y);
        assert_eq!(derive(&user, &Facts { current: Some(X), ..none.clone() }).uplinks[0].peer, X);
        let roles = derive(&user, &Facts { offers: &offers(&[("0000000000000000000000000000000c", &["0.0.0.0/0"])]), ..Facts::default() });
        assert!(roles.uplinks.is_empty(), "no listed exit offers internet");
        assert!(roles.uplink_detail.unwrap().contains("None of the network's exits"));
        // With internet of its own it uses that.
        assert!(derive(&user, &internet).own_internet && derive(&user, &internet).uplinks.is_empty());

        // Opted out, or sharing off: neither offers nor takes internet.
        for off in [Managed::default(), Managed { exit: false, exits: Vec::new() }] {
            let settings = managed(&local, &off, ME);
            let roles = derive(&settings, &internet);
            assert!(roles.announced.is_empty() && roles.uplinks.is_empty() && !settings.gateway.enabled && !settings.uplink.enabled);
        }
        // The node's own gateway and uplink switches no longer count; its other prefixes do.
        let mut own = local.clone();
        own.gateway = GatewaySettings { enabled: true, egress_interface: None, routes: vec![cidr("0.0.0.0/0"), cidr("192.168.50.0/24")], trust_default_route: false };
        own.uplink = UplinkSettings { enabled: true, peer: Some(X.into()), default_route: true, routes: Vec::new(), extra: vec![UplinkExtra { peer: Some(Y.into()), routes: vec![cidr("192.168.60.0/24")] }], candidates: Vec::new() };
        let settings = managed(&own, &Managed::default(), ME);
        assert_eq!(settings.gateway.routes, vec![cidr("192.168.50.0/24")]);
        assert!(settings.uplink.enabled && !settings.uplink.default_route && settings.uplink.peer.is_none());
        assert_eq!(settings.uplink.extra.len(), 1);
    }

    #[test]
    fn each_destination_goes_to_the_gateway_with_the_most_specific_offer() {
        let mut settings = uplink_settings(true, &[]);
        settings.uplink.extra = vec![UplinkExtra { peer: None, routes: vec![cidr("192.168.50.0/24")] }];
        let heard = offers(&[(X, &["0.0.0.0/0"]), (Y, &["192.168.50.0/24"])]);
        let roles = derive(&settings, &Facts { offers: &heard, ..Facts::default() });
        assert_eq!(roles.uplinks, vec![
            UplinkRoutes { peer: X.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] },
            UplinkRoutes { peer: Y.into(), default_route: false, routes: vec![cidr("192.168.50.0/24")] },
        ]);
        // A pinned peer gets only what its offer covers.
        let mut pinned = uplink_settings(true, &[]);
        pinned.uplink.peer = Some(Y.into());
        let roles = derive(&pinned, &Facts { offers: &heard, ..Facts::default() });
        assert!(roles.uplinks.is_empty());
        assert!(roles.uplink_detail.unwrap().contains("0000000b is not offering"));
        // A withdrawn default leaves the LAN uplink in place.
        let lan_only = offers(&[(X, &["192.168.50.0/24"])]);
        let roles = derive(&settings, &Facts { offers: &lan_only, ..Facts::default() });
        assert_eq!(roles.uplinks, vec![UplinkRoutes { peer: X.into(), default_route: false, routes: vec![cidr("192.168.50.0/24")] }]);
        assert_eq!(gateway_for(&cidr("10.1.0.0/16"), None, &offers(&[(Y, &["0.0.0.0/0"]), (X, &["0.0.0.0/0"])])), Some(X), "a tie goes to the lowest identity");
    }

    #[test]
    fn an_uplink_destination_on_a_connected_network_is_skipped() {
        let settings = uplink_settings(false, &["192.168.1.0/24", "192.168.50.0/24"]);
        let heard = offers(&[(X, &["0.0.0.0/0"])]);
        let connected = [cidr("192.168.0.0/23")];
        let roles = derive(&settings, &Facts { connected: &connected, offers: &heard, ..Facts::default() });
        assert_eq!(roles.conflicts, vec![Skipped { prefix: cidr("192.168.1.0/24"), reason: "overlaps a network this node is connected to" }]);
        assert_eq!(roles.uplinks[0].routes, vec![cidr("192.168.50.0/24")]);
        assert!(roles.uplink_detail.unwrap().contains("Skipped"));
        let default = derive(&uplink_settings(true, &[]), &Facts { connected: &connected, offers: &heard, ..Facts::default() });
        assert!(default.conflicts.is_empty(), "the default route overlaps everything and is never skipped");
    }

    #[test]
    fn several_uplinks_install_the_union_of_their_routes() {
        let plan = Plan { uplinks: vec![UplinkRoutes { peer: X.into(), default_route: true, routes: vec![cidr("0.0.0.0/0")] }, UplinkRoutes { peer: Y.into(), default_route: false, routes: vec![cidr("192.168.50.0/24")] }], ..Plan::default() };
        assert_eq!(plan.uplink_routes(), vec![cidr("0.0.0.0/0"), cidr("192.168.50.0/24")]);
        let settings = ShareSettings { excluded_interfaces: vec!["usb0".into()], ..ShareSettings::default() };
        assert_eq!(settings.client_interfaces(), vec!["br0".to_owned()]);
    }

    #[test]
    fn nothing_shared_means_no_rules() {
        let settings = ShareSettings { share_lans: false, ..ShareSettings::default() };
        let plan = plan(&input(&[], &settings, None, &[], None));
        assert_eq!(rules(&plan.forward), vec![DROP_LOOP], "only the loop guard");
        assert_eq!(Plan { forward: Vec::new(), ..plan }, Plan::default());
    }

    #[test]
    fn a_dnsmasq_that_exits_is_reaped_and_backed_off() {
        let mut dnsmasq = Dnsmasq::default();
        let start = std::time::Instant::now();
        for exits in 1..=8u32 {
            let mut child = Command::new("true").spawn().unwrap();
            while child.try_wait().unwrap().is_none() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // try_wait already reaped it; reap sees the stored status.
            dnsmasq.child = Some(child);
            dnsmasq.started = Some(start);
            dnsmasq.reap(start);
            assert!(dnsmasq.child.is_none());
            assert_eq!(dnsmasq.exits, exits);
            let wait = dnsmasq.retry_at.unwrap() - start;
            assert_eq!(wait, (DNSMASQ_BACKOFF_FIRST * 2u32.pow(exits - 1)).min(DNSMASQ_BACKOFF_MAX));
        }
        // One that ran a while starts the backoff afresh.
        dnsmasq.child = Some(Command::new("true").spawn().unwrap());
        let later = start + DNSMASQ_STABLE;
        while dnsmasq.child.as_mut().unwrap().try_wait().unwrap().is_none() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        dnsmasq.reap(later);
        assert_eq!((dnsmasq.exits, dnsmasq.retry_at), (1, Some(later + DNSMASQ_BACKOFF_FIRST)));
    }

    #[test]
    fn a_dropped_node_address_is_kept_until_its_leases_have_run_out() {
        let old = ("br0".to_owned(), Ipv4Addr::new(10, 78, 7, 1), 24u8);
        let new = ("br0".to_owned(), Ipv4Addr::new(10, 78, 33, 1), 24u8);
        let mut applier = Applier { applied: Plan { addresses: vec![old.clone()], ..Plan::default() }, ..Applier::default() };
        let now = std::time::Instant::now();
        let moved = Plan { addresses: vec![new.clone()], ..Plan::default() };
        applier.retire(&moved, now);
        assert_eq!(applier.kept(), vec![old.clone()]);
        assert!(applier.retired[0].3 >= now + std::time::Duration::from_secs(10 * 60), "outlives a lease");
        applier.applied = moved;
        applier.retire(&Plan { addresses: vec![old.clone()], ..Plan::default() }, now);
        assert_eq!(applier.kept(), vec![new], "the old one is wanted again, the new one winds down");
    }

    fn check() -> NetworkCheck {
        NetworkCheck { tunnel: cidr("10.77.0.0/16"), pool: cidr("10.78.0.0/16"), expose_pool: cidr("10.79.0.0/16"), others: vec![("wlan0".into(), cidr("192.168.1.0/24")), ("usb0".into(), cidr("172.16.42.0/24"))] }
    }

    fn refused(address: &str, prefix: u8) -> &'static str {
        check_client_network(address.parse().unwrap(), prefix, &check()).expect_err(address).code
    }

    #[test]
    fn a_custom_client_network_is_checked() {
        assert_eq!(check_client_network(Ipv4Addr::new(192, 168, 50, 1), 24, &check()), Ok(cidr("192.168.50.0/24")));
        assert_eq!(check_client_network(Ipv4Addr::new(172, 20, 3, 254), 16, &check()), Ok(cidr("172.20.0.0/16")));
        assert_eq!(check_client_network(Ipv4Addr::new(192, 168, 50, 2), 30, &check()), Ok(cidr("192.168.50.0/30")));
        assert_eq!(refused("192.168.50.1", 15), "lan_prefix");
        assert_eq!(refused("192.168.50.1", 31), "lan_prefix");
        assert_eq!(refused("192.168.50.0", 24), "lan_network_address");
        assert_eq!(refused("192.168.50.255", 24), "lan_broadcast_address");
        assert_eq!(refused("192.168.50.3", 30), "lan_broadcast_address");
        for reserved in ["127.0.0.1", "169.254.3.1", "224.0.1.1", "240.0.0.1", "0.1.2.3"] {
            assert_eq!(refused(reserved, 24), "lan_reserved", "{reserved}");
        }
        assert_eq!(refused("10.77.5.1", 24), "lan_tunnel_overlap");
        assert_eq!(refused("10.64.0.1", 12), "lan_prefix", "too wide before anything else");
        assert_eq!(refused("10.78.5.1", 24), "lan_pool_overlap");
        assert_eq!(refused("10.79.5.1", 24), "lan_pool_overlap", "the expose pool too");
        assert_eq!(refused("10.79.0.1", 16), "lan_pool_overlap");
        assert_eq!(refused("192.168.10.1", 24), "lan_setup_overlap");
        assert_eq!(refused("192.168.10.200", 25), "lan_setup_overlap");
        assert_eq!(refused("192.168.0.1", 16), "lan_setup_overlap");
        let error = check_client_network(Ipv4Addr::new(192, 168, 1, 50), 24, &check()).unwrap_err();
        assert_eq!((error.code, error.field), ("lan_interface_overlap", "address"));
        assert!(error.message.contains("wlan0"), "{}", error.message);
        assert_eq!(check_client_network(Ipv4Addr::new(1, 2, 3, 4), 8, &check()).unwrap_err().field, "prefix");
    }

    #[test]
    fn settings_that_would_drop_the_custom_network_are_refused() {
        let custom = ShareSettings { client_network: ClientNetwork::Custom { address: Ipv4Addr::new(10, 90, 3, 1), prefix: 24 }, ..ShareSettings::default() };
        assert_eq!(check_settings_keep_custom(&custom, &check()), Ok(()));
        let moved = ShareSettings { expose_pool: cidr("10.90.0.0/16"), ..custom.clone() };
        assert_eq!(check_settings_keep_custom(&moved, &check()).unwrap_err().code, "lan_pool_overlap");
        let moved = ShareSettings { mapping_pool: cidr("10.88.0.0/14"), ..custom.clone() };
        assert_eq!(check_settings_keep_custom(&moved, &check()).unwrap_err().code, "lan_pool_overlap");
        for off in [ShareSettings { push_routes: false, ..custom.clone() }, ShareSettings { share_lans: false, ..custom.clone() }] {
            assert_eq!(check_settings_keep_custom(&off, &check()).unwrap_err().code, "lan_conflict");
        }
        assert_eq!(check_settings_keep_custom(&ShareSettings { push_routes: false, ..ShareSettings::default() }, &check()), Ok(()), "automatic: anything goes");
    }

    #[test]
    fn other_networks_leave_out_the_serving_interface_the_tunnel_and_the_pool() {
        let route = |interface: &str, prefix: &str, connected: bool| crate::kernel::Route { interface: interface.into(), prefix: cidr(prefix), connected, metric: 0 };
        let routes = [
            route("br0", "192.168.10.0/24", true),
            route("br0", "192.168.50.0/24", true),
            route("usb0", "10.78.9.0/24", true),
            route("usb0", "172.16.42.0/24", true),
            route("wlan0", "192.168.1.0/24", true),
            route("wlan0", "0.0.0.0/0", false),
            route("kaonic0", "10.77.0.0/16", true),
        ];
        let others = other_networks(&routes, "br0", "kaonic0", &cidr("10.78.0.0/16"));
        assert_eq!(others, vec![("usb0".to_owned(), cidr("172.16.42.0/24")), ("wlan0".to_owned(), cidr("192.168.1.0/24"))]);
    }

    #[test]
    fn the_dhcp_pool_never_holds_the_node_address() {
        let range = |subnet: &str, address: [u8; 4]| {
            let (start, end) = dhcp_range(&cidr(subnet), Ipv4Addr::from(address));
            (start.to_string(), end.to_string())
        };
        let pair = |start: &str, end: &str| (start.to_owned(), end.to_owned());
        assert_eq!(range("10.78.7.0/24", [10, 78, 7, 1]), pair("10.78.7.10", "10.78.7.109"), "as before");
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 50]), pair("192.168.50.51", "192.168.50.150"));
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 200]), pair("192.168.50.10", "192.168.50.109"));
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 100]), pair("192.168.50.101", "192.168.50.200"));
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 250]), pair("192.168.50.10", "192.168.50.109"));
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 254]), pair("192.168.50.10", "192.168.50.109"));
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 105]), pair("192.168.50.106", "192.168.50.205"));
        assert_eq!(range("192.168.50.0/24", [192, 168, 50, 108]), pair("192.168.50.109", "192.168.50.208"));
        assert_eq!(range("172.20.0.0/16", [172, 20, 3, 254]), pair("172.20.0.10", "172.20.0.109"));
        assert_eq!(range("192.168.50.0/29", [192, 168, 50, 1]), pair("192.168.50.2", "192.168.50.6"));
        assert_eq!(range("192.168.50.0/29", [192, 168, 50, 4]), pair("192.168.50.1", "192.168.50.3"));
        assert_eq!(range("192.168.50.0/30", [192, 168, 50, 1]), pair("192.168.50.2", "192.168.50.2"));
        assert_eq!(range("192.168.50.0/30", [192, 168, 50, 2]), pair("192.168.50.1", "192.168.50.1"));
    }

    #[test]
    fn a_custom_network_is_served_routed_next_to_the_setup_address() {
        let settings = ShareSettings { client_network: ClientNetwork::Custom { address: Ipv4Addr::new(192, 168, 50, 1), prefix: 24 }, ..ShareSettings::default() };
        let (address, subnet) = settings.client_network.custom().unwrap();
        assert_eq!(settings.serving_interface().as_deref(), Some("br0"));
        let lans = vec![custom_lan("br0", address, subnet, Some(setup_network()))];
        assert!(!lans[0].is_mapped(), "announced as it is");
        let plan = plan(&input(&lans, &settings, None, &[cidr("10.78.9.0/24")], None));
        assert!(plan.nat_pre.is_empty());
        assert_eq!(rules(&plan.nat_post), vec!["-o kaonic0 -s 192.168.10.0/24 -j MASQUERADE"], "setup clients still reach the mesh");
        assert_eq!(plan.addresses, vec![("br0".to_owned(), Ipv4Addr::new(192, 168, 50, 1), 24)]);
        let dhcp = plan.dhcp.unwrap();
        assert!(dnsmasq_conf(&dhcp, false).contains("dhcp-range=set:kh-br0,192.168.50.10,192.168.50.109,255.255.255.0,10m\n"));
        let opts = dnsmasq_opts(&dhcp, true);
        assert!(opts.contains("classless-static-route,10.77.0.0/16,192.168.50.1,10.78.0.0/16,192.168.50.1,10.79.0.0/16,192.168.50.1,192.168.50.0/24,0.0.0.0,192.168.10.0/24,0.0.0.0\n"), "{opts}");
        assert_eq!(ClientNetwork::Auto.custom(), None);
    }

    #[test]
    fn addresses_the_hub_added_are_removed_once_neither_wanted_nor_kept() {
        let br0 = "br0".to_owned();
        let custom = (br0.clone(), Ipv4Addr::new(192, 168, 50, 1), 24u8);
        let mut applier = Applier { added: vec![custom.clone()], ..Applier::default() };
        let present = vec![(br0.clone(), SETUP_ADDRESS, 24), custom.clone(), (br0.clone(), Ipv4Addr::new(10, 78, 7, 1), 24)];
        let interfaces = [&br0];
        let auto = Plan { addresses: vec![(br0.clone(), Ipv4Addr::new(10, 78, 33, 1), 24)], pool: Some(cidr("10.78.0.0/16")), ..Plan::default() };
        let stale = applier.stale(&auto, &present, &interfaces);
        assert_eq!(stale, vec![custom.clone(), (br0.clone(), Ipv4Addr::new(10, 78, 7, 1), 24)], "the setup address is never touched");
        applier.retired.push((br0.clone(), custom.1, 24, std::time::Instant::now()));
        assert_eq!(applier.stale(&auto, &present, &interfaces).len(), 1, "kept while leases run out");
        let wanted = Plan { addresses: vec![custom.clone()], ..Plan::default() };
        applier.retired.clear();
        assert!(applier.stale(&wanted, &present, &interfaces).is_empty());
    }

    #[test]
    fn the_setup_address_survives_a_pool_that_covers_it() {
        let br0 = "br0".to_owned();
        let applier = Applier::default();
        let present = vec![(br0.clone(), SETUP_ADDRESS, 24), (br0.clone(), Ipv4Addr::new(192, 168, 7, 1), 24)];
        let wide = Plan { pool: Some(cidr("192.168.0.0/16")), ..Plan::default() };
        assert_eq!(applier.stale(&wide, &present, &[&br0]), vec![(br0.clone(), Ipv4Addr::new(192, 168, 7, 1), 24)]);
        assert!(check_pool(&cidr("192.168.0.0/16")).is_err() && check_pool(&cidr("10.78.0.0/16")).is_ok());
    }

    #[test]
    fn a_custom_network_that_only_changes_its_mask_is_replaced() {
        let br0 = "br0".to_owned();
        let narrow = (br0.clone(), Ipv4Addr::new(192, 168, 50, 1), 24u8);
        let wide = (br0.clone(), Ipv4Addr::new(192, 168, 50, 1), 16u8);
        let mut applier = Applier { applied: Plan { addresses: vec![narrow.clone()], ..Plan::default() }, added: vec![narrow.clone()], ..Applier::default() };
        let plan = Plan { addresses: vec![wide.clone()], ..Plan::default() };
        applier.retire(&plan, std::time::Instant::now());
        assert!(applier.kept().is_empty(), "the same address with another mask is not kept beside it");
        assert_eq!(applier.stale(&plan, std::slice::from_ref(&narrow), &[&br0]), vec![narrow.clone()], "the /24 goes");
        assert!(applier.stale(&plan, std::slice::from_ref(&wide), &[&br0]).is_empty(), "the /16 stays");
    }

    #[test]
    fn addresses_and_slots_outlive_a_restart_of_the_hub() {
        let dir = std::env::temp_dir().join(format!("kaonic-vpn-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join(ADDRESSES_FILE);
        let added = vec![("br0".to_owned(), Ipv4Addr::new(192, 168, 50, 1), 24u8)];
        save_addresses(&path, &added).unwrap();
        let applier = Applier::new(Some(path.clone()));
        assert_eq!(applier.added, added, "taken over from the hub that ran before");
        // The left-over custom network is the hub's: removed when no longer wanted.
        let present = vec![("br0".to_owned(), SETUP_ADDRESS, 24), added[0].clone()];
        assert_eq!(applier.stale(&Plan::default(), &present, &[&"br0".to_owned()]), added);
        std::fs::write(&path, "br0 192.168.50.1 24\nnonsense\nbr0 1.2.3.4 99\n").unwrap();
        assert_eq!(load_addresses(&path), added);
        let slots: Slots = ([(cidr("192.168.10.0/24"), 3)].into(), [(cidr("192.168.1.0/24"), 1)].into());
        save_slots(&dir.join(SLOTS_FILE), &slots).unwrap();
        assert_eq!(load_slots(&dir.join(SLOTS_FILE)), slots);
        assert_eq!(load_slots(&dir.join("missing")), Slots::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uplink_routes_are_reconciled_with_the_kernel() {
        let default = cidr("0.0.0.0/0");
        // A failed apply left the default route in the kernel without remembering it.
        assert_eq!(uplink_changes(&[default], &[], &[]), (vec![default], vec![]));
        assert_eq!(uplink_changes(&[], &[default], &[]), (vec![default], vec![]), "the kernel unreadable: what was set goes");
        let lan = cidr("192.168.50.0/24");
        assert_eq!(uplink_changes(&[default], &[default], &[default, lan]), (vec![], vec![lan]), "only what is missing is added");
    }

    #[test]
    fn a_failing_system_dnsmasq_is_not_restarted_before_its_wait() {
        let dhcp = Dhcp { nets: Vec::new(), routes: vec![cidr("10.77.0.0/16")], router: false, router_fallback: true, dns: Vec::new(), online: false, metered: false };
        let mut dnsmasq = Dnsmasq::default();
        let now = std::time::Instant::now();
        assert_eq!(dnsmasq.held_back(Some(&dhcp), now), None);
        assert_eq!(dnsmasq.failed_with(Some(&dhcp), now), SYSTEM_RETRY_FIRST);
        assert!(dnsmasq.held_back(Some(&dhcp), now + std::time::Duration::from_secs(1)).is_some(), "the same config waits");
        let other = Dhcp { router: true, ..dhcp.clone() };
        assert_eq!(dnsmasq.held_back(Some(&other), now), None, "a new config is tried at once");
        assert_eq!(dnsmasq.held_back(Some(&dhcp), now + SYSTEM_RETRY_FIRST), None, "and the same one after the wait");
        assert_eq!(dnsmasq.failed_with(Some(&dhcp), now), SYSTEM_RETRY_FIRST * 2, "doubling");
    }

    #[test]
    fn leftover_dhcp_config_is_put_back_as_the_image_has_it() {
        let root = std::env::temp_dir().join(format!("kaonic-vpn-release-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let at = |path: &str| under(&root, path);
        std::fs::create_dir_all(at("/etc/dnsmasq.d")).unwrap();
        std::fs::create_dir_all(at("/run/systemd/network/61-br0.network.d")).unwrap();
        std::fs::write(at(SYSTEM_CONF), "dhcp-range=set:kh-br0,192.168.50.10,192.168.50.109\n").unwrap();
        std::fs::write(at(BASE_CONF), "interface=br0\n#no-dhcp-interface=br0 (DHCP by kaonic-hub-dhcp.conf)\n").unwrap();
        std::fs::write(at(&format!("{GATEWAY_CONF}.disabled-by-kaonic-hub")), "dhcp-range=192.168.10.10,192.168.10.100\n").unwrap();
        std::fs::write(at("/run/systemd/network/61-br0.network.d/kaonic-hub-dhcp.conf"), "[Network]\nDHCPServer=no\n").unwrap();
        assert!(is_stale(&root), "the files in /run it reads are gone");
        let released = release_files(&root).unwrap();
        assert_eq!(released, Released { dnsmasq: true, networkd: true });
        assert!(!at(SYSTEM_CONF).exists() && at(GATEWAY_CONF).exists());
        assert_eq!(std::fs::read_to_string(at(BASE_CONF)).unwrap(), "interface=br0\nno-dhcp-interface=br0\n");
        assert!(!at("/run/systemd/network/61-br0.network.d/kaonic-hub-dhcp.conf").exists());
        assert_eq!(release_files(&root).unwrap(), Released::default(), "nothing left the second time");
        assert!(!is_stale(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn classless_routes_fit_one_dhcp_option() {
        let mut routes = vec![cidr("10.77.0.0/16"), cidr("10.78.0.0/16"), cidr("10.79.0.0/16")];
        routes.extend((0..60u8).map(|n| Cidr::new(Ipv4Addr::new(172, 16, n, 0), 24).unwrap()));
        let dhcp = Dhcp { nets: vec![DhcpNet { interface: "br0".into(), address: Ipv4Addr::new(10, 78, 7, 1), subnet: cidr("10.78.7.0/24"), on_link: Some(setup_network()) }], routes, router: true, router_fallback: true, dns: Vec::new(), online: true, metered: true };
        let opts = dnsmasq_opts(&dhcp, true);
        let line = opts.lines().find(|line| line.contains("classless-static-route")).unwrap();
        let pairs: Vec<&str> = line.split(',').skip(2).collect();
        let size: usize = pairs.chunks(2).map(|pair| route_size(&pair[0].parse().unwrap())).sum();
        assert!(size <= OPTION_MAX, "{size} bytes");
        for kept in ["0.0.0.0/0", "10.77.0.0/16", "10.78.0.0/16", "10.79.0.0/16", "10.78.7.0/24", "192.168.10.0/24"] {
            assert!(pairs.contains(&kept), "{kept} is always there");
        }
        assert!(pairs.contains(&"172.16.0.0/24") && !pairs.contains(&"172.16.59.0/24"), "as many nodes' networks as fit");
    }

    #[test]
    fn a_node_using_its_own_internet_gives_it_to_its_clients_only() {
        let user = managed(&ShareSettings::default(), &Managed { exit: false, exits: vec![X.into()] }, ME);
        let heard = offers(&[(X, &["0.0.0.0/0"])]);
        let roles = derive(&user, &Facts { upstream: Some("wlan0"), internet: true, offers: &heard, ..Facts::default() });
        assert!(roles.own_internet && roles.uplinks.is_empty() && roles.announced.is_empty() && roles.egress.is_none());
        assert_eq!(roles.client_egress.as_deref(), Some("wlan0"));
        let lans = vec![LanNet { interface: "br0".into(), subnet: cidr("10.78.7.0/24"), mapped: cidr("10.78.7.0/24"), address: Some(Ipv4Addr::new(10, 78, 7, 1)), base: Some(setup_network()) }];
        let plan = plan(&PlanInput { client_egress: roles.client_egress.as_deref(), ..input(&lans, &user, None, &[cidr("10.78.9.0/24")], None) });
        let post = rules(&plan.nat_post);
        assert!(post.contains(&"-o wlan0 -s 10.78.7.0/24 -j MASQUERADE".to_owned()) && post.contains(&"-o wlan0 -s 192.168.10.0/24 -j MASQUERADE".to_owned()), "{post:?}");
        assert!(!post.iter().any(|rule| rule.contains("10.77.0.0/16") || rule.contains("10.78.9.0/24")), "peers get nothing");
        let forward = rules(&plan.forward);
        assert!(forward.contains(&"-i br0 -o wlan0 -j ACCEPT".to_owned()) && !forward.contains(&"-i kaonic0 -o wlan0 -j ACCEPT".to_owned()));
        assert!(plan.dhcp.unwrap().router, "the node is its clients' router");
        // Without internet of its own it takes the exit's.
        let roles = derive(&user, &Facts { upstream: Some("wlan0"), internet: false, offers: &heard, ..Facts::default() });
        assert_eq!((roles.client_egress, roles.uplinks.len()), (None, 1));
    }

    #[test]
    fn a_custom_network_on_another_interface_or_node_is_a_conflict() {
        let mine = cidr("192.168.50.0/24");
        let wlan = vec![("wlan0".to_owned(), cidr("192.168.48.0/22"))];
        let peer = vec![OTHER.to_owned()];
        assert_eq!(network_conflict(&mine, &[], &[]), None);
        assert_eq!(network_conflict(&mine, &[], &peer), Some(NetworkConflict::Peer));
        assert_eq!(network_conflict(&mine, &wlan, &peer), Some(NetworkConflict::Local), "this node's own clash first");
        assert_eq!(network_conflict(&cidr("192.168.60.0/24"), &wlan, &[]), None);
        assert_eq!((NetworkConflict::Peer.as_str(), NetworkConflict::Local.as_str()), ("peer", "local"));
    }

    fn exposing(settings: &ShareSettings, networks: &[(&str, &str)], connected: &[(&str, &str)], attempts: &mut std::collections::HashMap<Cidr, u32>, taken: &[&str]) -> Vec<Exposed> {
        let networks: Vec<(String, Cidr)> = networks.iter().map(|(name, network)| ((*name).to_owned(), cidr(network))).collect();
        let connected: Vec<(String, Cidr)> = connected.iter().map(|(name, network)| ((*name).to_owned(), cidr(network))).collect();
        let taken: Vec<Cidr> = taken.iter().map(|text| cidr(text)).collect();
        let input = ExposeInput { identity: ME, settings, tunnel_network: cidr("10.77.0.0/16"), networks: &networks, connected: &connected };
        expose(&input, attempts, |mapped| taken.iter().any(|other| other.overlaps(mapped)))
    }

    #[test]
    fn an_upstream_network_gets_its_own_slot_in_the_expose_pool() {
        let settings = ShareSettings::default();
        let mut attempts = std::collections::HashMap::new();
        let home = [("wlan0", "192.168.1.0/24")];
        let exposed = exposing(&settings, &home, &home, &mut attempts, &[]);
        let mapped = exposed[0].mapped.expect("exposed by default");
        assert_eq!(mapped, mapped_subnet(ME, &cidr("192.168.1.0/24"), &cidr("10.79.0.0/16"), 0));
        assert!(cidr("10.79.0.0/16").overlaps(&mapped) && mapped.prefix_len() == 24 && exposed[0].reason.is_none());
        assert_eq!(exposed, exposing(&settings, &home, &home, &mut attempts, &[]), "the same node always picks the same");
        // A node with a lower identity announces that slot: pick again, and remember it.
        let again = exposing(&settings, &home, &home, &mut attempts, &[&mapped.to_string()]);
        assert_ne!(again[0].mapped, Some(mapped));
        assert_eq!(attempts.get(&cidr("192.168.1.0/24")), Some(&1));
        // Every slot taken: not exposed rather than announced as it is.
        let full = exposing(&settings, &home, &home, &mut attempts, &["10.79.0.0/16"]);
        assert_eq!((full[0].mapped, full[0].reason), (None, Some(EXPOSE_FULL)));
        // Wi-Fi and USB upstream on two networks never share a slot; a /25 keeps its half.
        let settings = ShareSettings { excluded_interfaces: vec!["usb0".into()], ..ShareSettings::default() };
        let both = [("wlan0", "192.168.1.0/24"), ("usb0", "192.168.7.128/25")];
        let exposed = exposing(&settings, &both, &both, &mut std::collections::HashMap::new(), &[]);
        let (wifi, usb) = (exposed[0].mapped.unwrap(), exposed[1].mapped.unwrap());
        assert!(!wifi.overlaps(&usb));
        assert_eq!((usb.prefix_len(), usb.network().octets()[3]), (25, 128));
    }

    #[test]
    fn only_upstream_networks_that_map_cleanly_are_exposed() {
        let settings = ShareSettings { excluded_interfaces: vec!["usb0".into()], ..ShareSettings::default() };
        let mut attempts = std::collections::HashMap::new();
        let reasons = |settings: &ShareSettings, networks: &[(&str, &str)], connected: &[(&str, &str)]| -> Vec<Option<&'static str>> {
            exposing(settings, networks, connected, &mut std::collections::HashMap::new(), &[]).iter().map(|exposed| exposed.reason).collect()
        };
        assert_eq!(reasons(&settings, &[("wlan0", "172.16.0.0/16")], &[]), vec![Some(EXPOSE_WIDE)]);
        assert_eq!(reasons(&settings, &[("wlan0", "10.77.3.0/24"), ("wlan0", "10.78.3.0/24"), ("usb0", "10.79.3.0/24")], &[]), vec![Some(EXPOSE_MESH); 3]);
        // The setup network every Kaonic has on br0, or the same network on both upstreams.
        assert_eq!(reasons(&settings, &[("wlan0", "192.168.10.0/24")], &[("br0", "192.168.10.0/24")]), vec![Some(EXPOSE_LOCAL)]);
        let same = [("wlan0", "192.168.1.0/24"), ("usb0", "192.168.1.0/24")];
        assert_eq!(reasons(&settings, &same, &same), vec![Some(EXPOSE_LOCAL); 2]);
        let off = ShareSettings { expose_wifi: false, ..settings.clone() };
        let exposed = exposing(&off, &[("wlan0", "192.168.1.0/24"), ("usb0", "192.168.7.0/24")], &[], &mut attempts, &[]);
        assert_eq!((exposed[0].mapped, exposed[0].reason), (None, Some(EXPOSE_OFF)));
        assert!(exposed[1].mapped.is_some(), "the USB upstream has its own switch");
        // Client interfaces are never exposed, nor interfaces that are neither.
        let client = ShareSettings::default();
        assert!(exposing(&client, &[("usb0", "192.168.7.0/24"), ("eth0", "192.168.2.0/24")], &[], &mut attempts, &[]).is_empty());
        assert_eq!(client.expose_interfaces(), vec![("wlan0".to_owned(), true)]);
        assert_eq!(settings.expose_interfaces(), vec![("wlan0".to_owned(), true), ("usb0".to_owned(), true)]);
        // Host and link-local routes are no candidates.
        let route = |interface: &str, prefix: &str, connected: bool| crate::kernel::Route { interface: interface.into(), prefix: cidr(prefix), connected, metric: 0 };
        let routes = [route("wlan0", "0.0.0.0/0", false), route("wlan0", "192.168.1.0/24", true), route("wlan0", "169.254.0.0/16", true), route("wlan0", "192.168.1.1/32", true), route("br0", "192.168.10.0/24", true)];
        assert_eq!(expose_candidates(&routes, &["wlan0".to_owned()]), vec![("wlan0".to_owned(), cidr("192.168.1.0/24"))]);
    }

    #[test]
    fn an_exposed_network_is_translated_masqueraded_and_forwarded() {
        let settings = ShareSettings::default();
        let exposed = [
            Exposed { interface: "wlan0".into(), network: cidr("192.168.1.0/24"), mapped: Some(cidr("10.79.63.0/24")), reason: None },
            Exposed { interface: "usb0".into(), network: cidr("192.168.7.0/24"), mapped: None, reason: Some(EXPOSE_OFF) },
        ];
        let remote = [cidr("10.78.9.0/24"), cidr("192.168.50.0/24")];
        let plan = plan(&PlanInput { exposed: &exposed, ..input(&[], &settings, None, &remote, None) });
        assert_eq!(rules(&plan.nat_pre), vec!["-d 10.79.63.0/24 -j NETMAP --to 192.168.1.0/24"]);
        assert_eq!(
            rules(&plan.nat_post),
            vec![
                "-o wlan0 -s 10.77.0.0/16 -d 192.168.1.0/24 -j MASQUERADE",
                "-o wlan0 -s 10.78.0.0/16 -d 192.168.1.0/24 -j MASQUERADE",
                "-o wlan0 -s 192.168.50.0/24 -d 192.168.1.0/24 -j MASQUERADE",
            ]
        );
        assert_eq!(rules(&plan.forward), vec![DROP_LOOP, "-i kaonic0 -o wlan0 -d 192.168.1.0/24 -j ACCEPT", "-i wlan0 -o kaonic0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]);
        assert!(plan.ip_forward && !plan.mss.is_empty(), "forwarded and clamped even with nothing else shared");
        // The same interface as the gateway's egress: one return rule.
        let with_egress = super::plan(&PlanInput { exposed: &exposed, ..input(&[], &settings, Some("wlan0"), &[], None) });
        assert_eq!(rules(&with_egress.forward).iter().filter(|rule| rule.starts_with("-i wlan0 -o kaonic0")).count(), 1);
        // Clients learn the whole expose pool, whatever this node exposes.
        let lans = lans();
        let dhcp = super::plan(&input(&lans, &settings, None, &[cidr("10.79.63.0/24")], None)).dhcp.unwrap();
        assert!(dhcp.routes.contains(&cidr("10.79.0.0/16")) && !dhcp.routes.contains(&cidr("10.79.63.0/24")));
    }

    #[test]
    fn changed_chains_are_loaded_in_one_commit_per_table() {
        let settings = ShareSettings::default();
        let lans = lans();
        let plan = plan(&input(&lans, &settings, None, &[], None));
        let text = restore_input("nat", &[(CHAIN_PRE, &plan.nat_pre), (CHAIN_POST, &plan.nat_post)]).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(&lines[..3], ["*nat", ":KAONIC_VPN_PRE - [0:0]", ":KAONIC_VPN_POST - [0:0]"], "both chains are emptied in the commit that fills them");
        assert_eq!(lines.last(), Some(&"COMMIT"));
        assert_eq!(lines.iter().filter(|line| line.starts_with("-A KAONIC_VPN_PRE ")).count(), plan.nat_pre.len());
        assert_eq!(lines.iter().filter(|line| line.starts_with("-A KAONIC_VPN_POST ")).count(), plan.nat_post.len());
        assert!(lines.contains(&format!("-A KAONIC_VPN_PRE {}", plan.nat_pre[0].join(" ")).as_str()));
        assert_eq!(restore_input("filter", &[(CHAIN_FWD, &[])]).unwrap(), "*filter\n:KAONIC_VPN_FWD - [0:0]\nCOMMIT\n", "an empty chain is still emptied");
        assert_eq!(restore_input("filter", &[(CHAIN_FWD, &[args(&["-i", "br 0", "-j", "ACCEPT"])])]), None, "a part that is not one word");
    }

    #[test]
    fn only_chains_whose_rules_changed_are_loaded() {
        let settings = ShareSettings::default();
        let lans = lans();
        let wanted = plan(&input(&lans, &settings, None, &[], None));
        let all = |_: &Chain| true;
        assert_eq!(chains_to_load(&CHAINS, &[false; 4], &wanted, &wanted, all), vec![0, 1, 2, 3], "the first plan loads all: a hub before may have left rules");
        assert!(chains_to_load(&CHAINS, &[true; 4], &wanted, &wanted, all).is_empty(), "the same plan touches nothing");
        // Only the DHCP routes differ: no chain is emptied.
        let remote = [cidr("172.20.5.0/24")];
        let routes_only = plan(&input(&lans, &settings, None, &remote, None));
        assert_ne!(routes_only.dhcp, wanted.dhcp);
        assert!(chains_to_load(&CHAINS, &[true; 4], &wanted, &routes_only, all).is_empty());
        let gateway = plan(&input(&lans, &gateway_settings(&["0.0.0.0/0"]), Some("wlan0"), &[], None));
        assert_eq!(chains_to_load(&CHAINS, &[true; 4], &wanted, &gateway, all), vec![1, 2, 3], "NAT in, which the gateway leaves alone, stays");
        assert_eq!(chains_to_load(&CHAINS, &[true, true, false, true], &wanted, &wanted, all), vec![2], "one that failed to load");
        assert_eq!(chains_to_load(&CHAINS, &[true; 4], &wanted, &wanted, |chain| chain.name != CHAIN_FWD), vec![3], "one whose jump is gone");
        assert_eq!(CHAINS[0].jump("kaonic0"), ["PREROUTING", "-i", "kaonic0", "-j", CHAIN_PRE]);
        assert_eq!(CHAINS[3].jump("kaonic0"), ["FORWARD", "-j", CHAIN_FWD]);
    }

    #[test]
    fn a_file_is_replaced_in_one_step_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kaonic-vpn-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hostapd-dns.conf");
        write_atomic(&path, "interface=br0\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&path, "interface=br0\nno-dhcp-interface=br0\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "interface=br0\nno-dhcp-interface=br0\n");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["hostapd-dns.conf".to_owned()], "no temporary file is left");
        assert!(write_atomic(&dir.join("missing").join("file"), "x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dhcp_config_left_from_before_a_reboot_is_stale() {
        let root = std::env::temp_dir().join(format!("kaonic-vpn-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let at = |path: &str| under(&root, path);
        std::fs::create_dir_all(at("/etc/dnsmasq.d")).unwrap();
        std::fs::create_dir_all(at(RUN_DIR)).unwrap();
        std::fs::write(at(BASE_CONF), "interface=br0\nno-dhcp-interface=br0\nno-dhcp-interface=usb0\n").unwrap();
        assert!(!is_stale(&root), "the image's config");
        // The hub serves: its config, with the files in /run.
        assert!(park_base_conf(&at(BASE_CONF), &["br0".to_owned()]).unwrap());
        std::fs::write(at(SYSTEM_CONF), "dhcp-optsfile=/run/kaonic-hub-dhcp/dhcp-opts\n").unwrap();
        std::fs::write(at(OPTS_FILE), "").unwrap();
        assert!(!is_stale(&root), "a hub restart: dnsmasq still serves with it");
        // A reboot empties /run.
        std::fs::remove_file(at(OPTS_FILE)).unwrap();
        assert!(is_stale(&root));
        assert_eq!(release_files(&root).unwrap(), Released { dnsmasq: true, networkd: false });
        assert_eq!(std::fs::read_to_string(at(BASE_CONF)).unwrap(), "interface=br0\nno-dhcp-interface=br0\nno-dhcp-interface=usb0\n");
        assert!(!is_stale(&root) && !at(SYSTEM_CONF).exists());
        // A parked line alone is stale too, whatever its interface.
        std::fs::write(at(BASE_CONF), format!("#no-dhcp-interface=eth1{PARKED}\n")).unwrap();
        assert!(is_stale(&root));
        assert!(unpark_base_conf(&at(BASE_CONF)).unwrap());
        assert_eq!(std::fs::read_to_string(at(BASE_CONF)).unwrap(), "no-dhcp-interface=eth1\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn routes_that_do_not_fit_the_dhcp_option_are_counted() {
        let net = DhcpNet { interface: "br0".into(), address: Ipv4Addr::new(10, 78, 7, 1), subnet: cidr("10.78.7.0/24"), on_link: Some(setup_network()) };
        let few = Dhcp { nets: vec![net.clone()], routes: vec![cidr("10.77.0.0/16")], router: true, router_fallback: true, dns: Vec::new(), online: true, metered: false };
        assert_eq!(routes_left_out(&few), 0);
        let many = Dhcp { routes: (0..60u8).map(|n| Cidr::new(Ipv4Addr::new(172, 16, n, 0), 24).unwrap()).collect(), ..few };
        let left_out = routes_left_out(&many);
        assert!(left_out > 0);
        assert_eq!(dnsmasq_opts(&many, true).lines().next().unwrap().matches("172.16.").count(), 60 - left_out);
    }
}
