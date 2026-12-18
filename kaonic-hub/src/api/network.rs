//! `/network`: the sources and consumers this release manages (the Wi-Fi client, the hotspot,
//! the USB port's role and internet over the mesh), and `/network/sharing`: the network-wide
//! choice of exits.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::{Json, no_store, wifi::wifi_error};
use crate::app::App;
use crate::auth::{Admin, Viewer};
use crate::error::{ApiError, ApiResult};
use crate::sharing::sync::Role;
use crate::usb::UsbRole;
use crate::wifi::WifiView;

#[derive(Serialize)]
pub struct Port {
    id: &'static str,
    enabled: bool,
    status: &'static str,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    clients: Option<u32>,
    /// The Wi-Fi client's and the USB upstream's network as the mesh reaches it.
    #[serde(skip_serializing_if = "Option::is_none")]
    mesh: Option<Mesh>,
}

/// An upstream network made reachable from every node of the mesh at a mapped prefix.
#[derive(Serialize)]
pub struct Mesh {
    /// Exposure is switched on.
    enabled: bool,
    /// The network the interface is on, if any.
    network: Option<String>,
    /// Where the mesh reaches it, while exposed.
    mapped: Option<String>,
    detail: String,
}

/// The mesh view of `interface`'s network. `exposed` is None without a running VPN.
fn mesh_view(interface: &str, enabled: bool, exposed: Option<&[kaonic_vpn::share::Exposed]>, unconnected: &str) -> Mesh {
    let mut here: Vec<&kaonic_vpn::share::Exposed> = exposed.unwrap_or_default().iter().filter(|exposed| exposed.interface == interface).collect();
    here.sort_by_key(|exposed| exposed.mapped.is_none());
    let found = here.first();
    let detail = match (found, exposed) {
        (Some(found), _) => match (found.mapped, found.reason) {
            (Some(mapped), _) => format!("Reachable from every Kaonic as {mapped}."),
            (None, reason) => reason.unwrap_or(kaonic_vpn::share::EXPOSE_FULL).to_owned(),
        },
        _ if !enabled => kaonic_vpn::share::EXPOSE_OFF.to_owned(),
        (None, None) => "The mesh VPN is not running.".to_owned(),
        (None, Some(_)) => unconnected.to_owned(),
    };
    Mesh { enabled, network: found.map(|found| found.network.to_string()), mapped: found.and_then(|found| found.mapped).map(|mapped| mapped.to_string()), detail }
}

#[derive(Serialize)]
pub struct NetworkState {
    active_source: Option<&'static str>,
    sources: Vec<Port>,
    consumers: Vec<Port>,
    lan: Lan,
    /// `client`: a computer on USB is served by the node; `upstream`: it shares its internet.
    usb_role: &'static str,
    /// The USB port as an internet source. Kept out of `sources`, whose ids older web UIs
    /// look up in a fixed table.
    usb_upstream: Port,
    sharing: SharingState,
    clients: Clients,
}

/// What devices on the node's hotspot and USB port get from it, and what to tell their user.
#[derive(Serialize, Debug, PartialEq, Eq)]
struct Clients {
    /// `internet`: the node is everyone's router to the internet; `mesh_only`: devices reach
    /// the mesh but get no internet through the node; `off`: the node pushes no mesh routes.
    internet: &'static str,
    /// The internet goes over the radio, and Android phones are told it is metered.
    metered: bool,
    /// One line for the user, if phones will show something.
    hint: Option<&'static str>,
}

/// What a phone shows on a network without internet, and what to tap.
const MESH_ONLY_HINT: &str = "Phones may say this Wi-Fi has no internet. If Android asks, choose \"Stay connected\" to keep reaching the mesh.";
const METERED_HINT: &str = "Internet comes over the radio: phones treat it as metered. Good for messages and maps, not for video or updates.";

/// The clients' view from the DHCP the VPN serves (None: no VPN or no client network).
fn clients_view(dhcp: Option<&kaonic_vpn::share::Dhcp>) -> Clients {
    match dhcp {
        None => Clients { internet: "off", metered: false, hint: None },
        Some(dhcp) if dhcp.router && dhcp.online => Clients { internet: "internet", metered: dhcp.metered, hint: dhcp.metered.then_some(METERED_HINT) },
        Some(_) => Clients { internet: "mesh_only", metered: false, hint: Some(MESH_ONLY_HINT) },
    }
}

/// This node's part in network-wide internet sharing.
#[derive(Serialize)]
struct SharingState {
    generation: u64,
    exits: Vec<String>,
    role: &'static str,
    exit_id: Option<String>,
    exit_codename: Option<String>,
    internet: &'static str,
    /// This is the admin device, which signs the network settings.
    can_edit: bool,
}

/// The network this node serves its clients (hotspot, LAN): `auto` is its own /24 from the
/// mesh's pool, `custom` the one chosen here.
#[derive(Serialize)]
struct Lan {
    mode: &'static str,
    /// The node's address on it: the clients' gateway.
    address: String,
    prefix: u8,
    subnet: String,
    /// Always reachable for setup and recovery.
    setup_address: String,
    /// `peer` or `local`: the custom network overlaps another node's or another interface's
    /// network, so the mesh cannot route it.
    conflict: Option<&'static str>,
    /// Why the custom network is not served now, if so.
    detail: Option<String>,
}

/// The client network as configured (`share`) and, in automatic mode, as the VPN picked it
/// (`status`: None without a running VPN).
fn lan(share: &kaonic_vpn::share::ShareSettings, status: Option<&kaonic_vpn::service::Status>) -> Lan {
    use kaonic_vpn::share::{ClientNetwork, SETUP_ADDRESS, SETUP_PREFIX};
    let serving = share.serving_interface().unwrap_or_else(|| "br0".to_owned());
    let (mode, address, prefix) = match share.client_network {
        ClientNetwork::Custom { address, prefix } => ("custom", address, prefix),
        ClientNetwork::Auto => {
            let picked = status.and_then(|status| status.lans.iter().find(|lan| lan.interface == serving && lan.base.is_some()).and_then(|lan| Some((lan.address?, lan.subnet.prefix_len()))));
            // Without the VPN: the pool address on the interface, else its first one.
            let present = crate::system::interface_networks(&serving);
            let found = present.iter().find(|network| share.mapping_pool.contains(network.address)).or(present.first()).map(|network| (network.address, network.prefix_len));
            let (address, prefix) = picked.or(found).unwrap_or((SETUP_ADDRESS, SETUP_PREFIX));
            ("auto", address, prefix)
        }
    };
    let subnet = kaonic_vpn::ip::Cidr::new(address, prefix).map_or_else(String::new, |subnet| subnet.to_string());
    Lan {
        mode,
        address: address.to_string(),
        prefix,
        subnet,
        setup_address: SETUP_ADDRESS.to_string(),
        conflict: status.and_then(|status| status.lan_conflict).filter(|_| mode == "custom").map(|conflict| conflict.as_str()),
        detail: status.filter(|status| status.lan_unserved && mode == "custom").map(|_| unserved_detail(share, &serving)),
    }
}

/// Why the custom client network is not served on `serving`.
fn unserved_detail(share: &kaonic_vpn::share::ShareSettings, serving: &str) -> String {
    if share.share_lans && share.push_routes {
        format!("{serving} has no network up yet, so the custom network is not served; it starts once {serving} is up.")
    } else {
        "Client networks or their routes are switched off in the VPN settings, so the custom network is not served.".to_owned()
    }
}

/// Not managed by this release yet: shown as off, and refused when switched on.
fn not_yet(id: &'static str, clients: Option<u32>) -> Port {
    Port {
        id,
        enabled: false,
        status: "off",
        detail: "Not available in this release yet".into(),
        clients,
        mesh: None,
    }
}

/// The mesh as an internet source (`sources.mesh_gateway`) and this node as the exit
/// (`consumers.mesh_peers`).
fn mesh_ports(app: &App, local: &crate::sharing::Local, exit_name: Option<&str>) -> (Port, Port) {
    let managed = crate::sharing::is_managed(app);
    let opted_out = crate::sharing::opted_out(app);
    let role = local.state.role;
    let exits_chosen = managed && !crate::sharing::exits(app).is_empty();
    let (status, detail) = mesh_gateway_status(opted_out, exit_name, role, exits_chosen);
    let source = Port { id: "mesh_gateway", enabled: !opted_out, status, detail, clients: None, mesh: None };
    let users = if role == Role::Exit { app.sharing.gossip.with(|engine| engine.heard().values().filter(|heard| crate::sharing::sync::NodeState::from_byte(heard.digest.state).role == Role::User).count()) } else { 0 };
    let (status, detail) = match role {
        Role::Exit => ("active", "Sharing this node's internet with the mesh".to_owned()),
        _ if local.listed => ("waiting", match &local.internet_detail {
            Some(why) => format!("No working internet to share. {why}"),
            None => "No working internet to share".to_owned(),
        }),
        _ => ("off", "Off".to_owned()),
    };
    let consumer = Port { id: "mesh_peers", enabled: local.listed, status, detail, clients: Some(users as u32), mesh: None };
    (source, consumer)
}

/// `sources.mesh_gateway`'s status and detail. `exits_chosen`: the network settings list exits.
fn mesh_gateway_status(opted_out: bool, exit_name: Option<&str>, role: Role, exits_chosen: bool) -> (&'static str, String) {
    match (exit_name, role) {
        _ if opted_out => ("off", "Off: this node takes no internet from the mesh".to_owned()),
        (Some(exit), _) => ("active", format!("Through {exit}")),
        (None, Role::Exit) => ("off", "Off while this node is the exit: it shares its own internet".to_owned()),
        (None, Role::Own) => ("standby", "Not needed: this node has internet of its own".to_owned()),
        _ if !exits_chosen => ("off", "No exit is chosen for the network".to_owned()),
        (None, _) => ("waiting", "No exit with working internet is in reach".to_owned()),
    }
}

/// The source this node's internet comes from now. Wi-Fi counts only while it holds the
/// upstream and its internet is not known to fail (`internet`: the VPN's upstream and probe).
fn active_source(wifi_connected: bool, usb_leased: bool, internet: Option<(Option<&str>, kaonic_vpn::probe::State)>, mesh_exit: bool) -> Option<&'static str> {
    use kaonic_vpn::probe::State;
    if mesh_exit {
        return Some("mesh_gateway");
    }
    let wifi_works = match internet {
        Some((upstream, state)) => upstream == Some(kaonic_vpn::share::WIFI_INTERFACE) && !matches!(state, State::Offline | State::NeedsSignIn),
        None => !usb_leased,
    };
    (wifi_connected && wifi_works).then_some("wifi_client")
}

/// The network as `GET /network` and the `network` topic show it.
pub async fn state(app: &App, wifi: &WifiView) -> NetworkState {
    let local = crate::sharing::local(app);
    let codenames = crate::sharing::codenames(app);
    let exit_codename = local.exit.as_ref().map(|exit| codenames.get(exit).cloned().filter(|name| !name.is_empty()).unwrap_or_else(|| kaonic_vpn::share::short(exit).to_owned()));
    let (mesh_gateway, mesh_peers) = mesh_ports(app, &local, exit_codename.as_deref());
    let sharing = SharingState {
        generation: crate::sharing::generation(app),
        exits: crate::sharing::exits(app),
        role: local.state.role.as_str(),
        exit_id: local.exit.clone(),
        exit_codename,
        internet: local.state.internet.as_str(),
        can_edit: crate::provision::is_admin_device(app).await,
    };
    let share = super::vpn::current_share(app).await;
    let status = app.vpn.get().map(|vpn| vpn.status());
    let exposed = status.as_ref().map(|status| status.exposed.as_slice());
    let usb_unconnected = match crate::usb::role() {
        UsbRole::Upstream => "No network from the computer on USB yet.",
        UsbRole::Client => "The USB port does not take internet from a computer.",
    };
    let meshes = (
        mesh_view(kaonic_vpn::share::WIFI_INTERFACE, share.expose_wifi, exposed, "Not connected to a Wi-Fi network."),
        mesh_view(crate::usb::INTERFACE, share.expose_usb, exposed, usb_unconnected),
    );
    let mut state = ports(wifi, mesh_gateway, mesh_peers, sharing, lan(&share, status.as_ref()), meshes);
    state.clients = clients_view(status.as_ref().and_then(|status| status.client_dhcp.as_ref()));
    let internet = status.as_ref().map(|status| &status.internet);
    let mesh_exit = local.exit.is_some() && !crate::sharing::opted_out(app);
    state.active_source = active_source(wifi.client.state == "connected", crate::usb::link().1.is_some(), internet.map(|internet| (internet.upstream.as_deref(), internet.state)), mesh_exit);
    state
}

/// Publishes the network's state on the `network` topic.
pub async fn publish(app: &App) {
    if let Ok(wifi) = app.wifi.get().await {
        let state = state(app, &wifi).await;
        app.bus.publish("network", "network.changed", &state);
    }
}

fn ports(wifi: &WifiView, mesh_gateway: Port, mesh_peers: Port, sharing: SharingState, lan: Lan, (wifi_mesh, usb_mesh): (Mesh, Mesh)) -> NetworkState {
    let client = &wifi.client;
    let (status, detail) = match client.state {
        "connected" => (
            "active",
            format!(
                "\"{}\"{}",
                client.ssid.clone().unwrap_or_default(),
                client
                    .signal_dbm
                    .map(|dbm| format!(" at {dbm} dBm"))
                    .unwrap_or_default()
            ),
        ),
        "connecting" => (
            "waiting",
            format!("Joining \"{}\"", client.ssid.clone().unwrap_or_default()),
        ),
        "searching" if wifi.saved.is_empty() => ("waiting", "No network chosen yet".into()),
        "searching" => (
            "waiting",
            match &client.attempt {
                Some(attempt) if attempt.reason == "wrong_password" => {
                    format!("Wrong password for \"{}\"", attempt.ssid)
                }
                _ => "No saved network in range".into(),
            },
        ),
        _ => ("off", "Off".into()),
    };
    let (status, detail) = match &client.fault {
        Some(fault) => ("waiting", fault.clone()),
        None => (status, detail),
    };
    let wifi_client = Port {
        id: "wifi_client",
        enabled: client.state != "off" || client.fault.is_some(),
        status,
        detail,
        clients: None,
        mesh: Some(wifi_mesh),
    };
    let hotspot = Port {
        id: "hotspot",
        enabled: wifi.hotspot.enabled,
        status: if wifi.hotspot.enabled {
            "active"
        } else {
            "off"
        },
        detail: if wifi.hotspot.enabled {
            format!(
                "{}{}",
                wifi.hotspot.ssid,
                if wifi.hotspot.open {
                    " (open, no password)"
                } else {
                    ""
                }
            )
        } else {
            "Off".into()
        },
        clients: Some(0),
        mesh: None,
    };
    let role = crate::usb::role();
    let (carrier, usb_address) = crate::usb::link();
    let usb_internet = Port {
        id: "usb_computer_internet",
        enabled: role == UsbRole::Upstream,
        status: match (role, usb_address) {
            (UsbRole::Client, _) => "off",
            (UsbRole::Upstream, Some(_)) => "active",
            (UsbRole::Upstream, None) => "waiting",
        },
        detail: match (role, usb_address, crate::usb::saved()) {
            (UsbRole::Client, _, _) => "Off".into(),
            (UsbRole::Upstream, Some(address), _) => format!("Connected ({address})"),
            (UsbRole::Upstream, None, false) if carrier => "Waiting for tethering (not saved yet)".into(),
            (UsbRole::Upstream, None, false) => "Nothing on USB (not saved yet)".into(),
            (UsbRole::Upstream, None, true) if carrier => "Waiting for tethering".into(),
            (UsbRole::Upstream, None, true) => "Nothing on USB".into(),
        },
        clients: None,
        mesh: Some(usb_mesh),
    };
    let usb_computer = Port {
        id: "usb_computer",
        enabled: role == UsbRole::Client,
        status: match (role, carrier) {
            (UsbRole::Upstream, _) => "off",
            (UsbRole::Client, true) => "active",
            (UsbRole::Client, false) => "waiting",
        },
        detail: match (role, carrier) {
            (UsbRole::Upstream, _) => "The USB port takes internet from the computer".into(),
            (UsbRole::Client, true) => "A computer is on USB".into(),
            (UsbRole::Client, false) => "No computer on USB".into(),
        },
        clients: Some(u32::from(role == UsbRole::Client && carrier)),
        mesh: None,
    };
    // Set by `state`. Older web UIs only know the ids in `sources`, so the USB upstream is never
    // named there.
    NetworkState {
        active_source: None,
        sources: vec![
            wifi_client,
            not_yet("usb_phone", None),
            mesh_gateway,
        ],
        consumers: vec![
            hotspot,
            usb_computer,
            mesh_peers,
        ],
        lan,
        usb_role: role.as_str(),
        usb_upstream: usb_internet,
        sharing,
        // Set by `state`.
        clients: clients_view(None),
    }
}

pub async fn get_network(State(app): State<App>, _: Viewer) -> ApiResult<Response> {
    let wifi = app.wifi.get().await.map_err(wifi_error)?;
    Ok(no_store(axum::Json(state(&app, &wifi).await)))
}

#[derive(Deserialize, Serialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct Switches {
    #[serde(skip_serializing_if = "Option::is_none")]
    wifi_client: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usb_phone: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usb_computer_internet: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mesh_gateway: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hotspot: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usb_computer: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mesh_peers: Option<bool>,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct NetworkPatch {
    #[serde(default)]
    sources: Switches,
    #[serde(default)]
    consumers: Switches,
    /// `client` or `upstream`.
    #[serde(skip_serializing_if = "Option::is_none")]
    usb_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lan: Option<LanPatch>,
    /// Whether the Wi-Fi client's and the USB upstream's networks are reachable from the mesh.
    #[serde(skip_serializing_if = "Option::is_none")]
    expose: Option<ExposePatch>,
}

#[derive(Deserialize, Serialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct ExposePatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    wifi_client: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usb_computer_internet: Option<bool>,
}

/// The client network: `{"mode": "auto"}` or `{"mode": "custom", "address", "prefix"}`.
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LanPatch {
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<u8>,
}

fn lan_refused(code: &'static str, field: &'static str, message: String) -> ApiError {
    let mut error = ApiError::new(StatusCode::BAD_REQUEST, code, message.clone());
    error.fields.insert(field.to_owned(), message);
    error
}

/// The client network a `lan` patch asks for, checked against this node's networks.
async fn client_network(app: &App, patch: &LanPatch) -> ApiResult<kaonic_vpn::share::ClientNetwork> {
    use kaonic_vpn::share::ClientNetwork;
    match patch.mode.as_str() {
        "auto" => Ok(ClientNetwork::Auto),
        "custom" => {
            let address: std::net::Ipv4Addr = patch
                .address
                .as_deref()
                .and_then(|text| text.trim().parse().ok())
                .ok_or_else(|| lan_refused("lan_address", "address", "Give the node's address on the network (the gateway), like 192.168.50.1.".into()))?;
            let prefix = patch.prefix.ok_or_else(|| lan_refused("lan_prefix", "prefix", "Give the mask as a prefix length, like 24.".into()))?;
            let check = super::vpn::network_check(app).await;
            kaonic_vpn::share::check_client_network(address, prefix, &check).map_err(|refusal| lan_refused(refusal.code, refusal.field, refusal.message))?;
            Ok(ClientNetwork::Custom { address, prefix })
        }
        _ => Err(lan_refused("lan_mode", "mode", "Use auto or custom.".into())),
    }
}

pub async fn patch_network(
    State(app): State<App>,
    _: Admin,
    Json(patch): Json<NetworkPatch>,
) -> ApiResult<Response> {
    let state = apply_patch(&app, patch).await?;
    Ok(no_store(axum::Json(state)))
}

/// Applies a `PATCH /network` here, or for the admin over the mesh; the new state.
pub(crate) async fn apply_patch(app: &App, patch: NetworkPatch) -> ApiResult<NetworkState> {
    let unsupported = [
        patch.sources.usb_phone,
        patch.sources.mesh_peers,
        patch.consumers.mesh_gateway,
        patch.sources.hotspot,
        patch.consumers.wifi_client,
        patch.sources.usb_computer,
        patch.consumers.usb_computer_internet,
    ];
    if unsupported.contains(&Some(true)) {
        return Err(ApiError::conflict(
            "That switch is not available in this release yet.",
        ));
    }
    // This node as the exit is the admin's choice, signed for the whole network.
    let exit_change = match patch.consumers.mesh_peers {
        Some(on) => {
            let me = crate::sharing::me(app).await.ok_or_else(ApiError::internal)?;
            let listed = crate::sharing::exits(app).contains(&me);
            if !crate::provision::is_admin_device(app).await {
                // Switching off what is already off changes nothing.
                if on || listed {
                    return Err(crate::sharing::admin_only());
                }
                None
            } else {
                Some((me, on))
            }
        }
        None => None,
    };
    // Checked before anything changes.
    let lan = match &patch.lan {
        Some(lan) => Some(client_network(app, lan).await?),
        None => None,
    };
    // The USB port's role: by name, or by the switches of its two sides.
    let by_name = match &patch.usb_role {
        Some(text) => Some(UsbRole::parse(text).ok_or_else(|| ApiError::field("usb_role", "Use client or upstream."))?),
        None => None,
    };
    let by_switch = match (patch.sources.usb_computer_internet, patch.consumers.usb_computer) {
        (Some(true), Some(true)) => return Err(ApiError::field("usb_role", "The USB port is either a client or an upstream.")),
        (Some(true), _) => Some(UsbRole::Upstream),
        (Some(false), _) | (None, Some(true)) => Some(UsbRole::Client),
        (None, _) => None,
    };
    if let (Some(a), Some(b)) = (by_name, by_switch)
        && a != b
    {
        return Err(ApiError::field("usb_role", "usb_role and the USB switches disagree."));
    }
    if let Some((me, true)) = &exit_change {
        let exits = crate::sharing::exits(app);
        if !exits.contains(me) && exits.len() >= kaonic_trust::netconf::MAX_EXITS {
            return Err(ApiError::conflict(format!("The network has {} exits already: take one off first.", exits.len())));
        }
    }
    // Everything is checked; the USB port goes last, as switching it can cut this request's
    // own connection.
    if let Some(network) = lan {
        super::vpn::set_client_network(app, network).await?;
    }
    if let Some(expose) = &patch.expose {
        super::vpn::set_expose(app, expose.wifi_client, expose.usb_computer_internet).await?;
    }
    if let Some(on) = patch.sources.wifi_client {
        app.wifi.set_client(on).await.map_err(wifi_error)?;
    }
    if let Some(on) = patch.consumers.hotspot {
        app.wifi.set_hotspot_on(on).await.map_err(wifi_error)?;
    }
    if let Some(on) = patch.sources.mesh_gateway {
        crate::sharing::set_opted_out(app, !on).await?;
    }
    if let Some((me, on)) = exit_change {
        crate::sharing::set_exit(app, &me, on).await?;
    }
    if let Some(role) = by_name.or(by_switch)
        && role != crate::usb::role()
    {
        crate::usb::set_role(app, role).await?;
    }
    let wifi = app.wifi.get().await.map_err(wifi_error)?;
    let state = state(app, &wifi).await;
    app.bus.publish("network", "network.changed", &state);
    Ok(state)
}

impl NetworkPatch {
    /// `consumers.mesh_peers`, taken out: the admin handles it for another node.
    pub(crate) fn take_mesh_peers(&mut self) -> Option<bool> {
        self.consumers.mesh_peers.take()
    }

    pub(crate) fn is_empty(&self) -> bool {
        let expose = self.expose.as_ref().is_none_or(|expose| expose.wifi_client.is_none() && expose.usb_computer_internet.is_none());
        self.usb_role.is_none() && self.lan.is_none() && expose && [&self.sources, &self.consumers].iter().all(|switches| {
            [switches.wifi_client, switches.usb_phone, switches.usb_computer_internet, switches.mesh_gateway, switches.hotspot, switches.usb_computer, switches.mesh_peers].iter().all(Option::is_none)
        })
    }
}

/// `GET /network/sharing`
pub async fn get_sharing(State(app): State<App>, _: Viewer) -> ApiResult<Response> {
    Ok(no_store(axum::Json(crate::sharing::view(&app).await)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharingBody {
    /// Replaces the exits.
    exits: Vec<String>,
    /// Replaces the opt-outs; kept as they are when left out.
    #[serde(default)]
    opt_out: Option<Vec<String>>,
}

/// `PUT /network/sharing`: the admin's new exits and opt-outs, as a new signed generation.
/// `If-Match: <generation>` refuses it if the settings moved on meanwhile.
pub async fn put_sharing(State(app): State<App>, _: Admin, headers: HeaderMap, Json(body): Json<SharingBody>) -> ApiResult<Response> {
    let if_match = match headers.get(axum::http::header::IF_MATCH) {
        Some(value) => Some(value.to_str().ok().map(|text| text.trim().trim_matches('"')).and_then(|text| text.parse::<u64>().ok()).ok_or_else(|| ApiError::bad_request("If-Match takes the generation the change is based on."))?),
        None => None,
    };
    crate::sharing::publish(&app, if_match, Box::new(move |_, opt_out| Some((body.exits, body.opt_out.unwrap_or(opt_out))))).await?;
    Ok(no_store(axum::Json(crate::sharing::view(&app).await)))
}

/// The admin's view after a change it could not confirm with the node: 202.
pub(crate) async fn accepted_view(app: &App) -> Response {
    (StatusCode::ACCEPTED, no_store(axum::Json(crate::sharing::view(app).await))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaonic_vpn::probe::State;

    #[test]
    fn the_mesh_as_a_source_says_why_it_is_not_in_use() {
        assert_eq!(mesh_gateway_status(false, Some("kaonbee2"), Role::User, true), ("active", "Through kaonbee2".to_owned()));
        assert_eq!(mesh_gateway_status(false, None, Role::Own, true), ("standby", "Not needed: this node has internet of its own".to_owned()));
        assert_eq!(mesh_gateway_status(false, None, Role::None, false), ("off", "No exit is chosen for the network".to_owned()));
        assert_eq!(mesh_gateway_status(false, None, Role::User, false).0, "off", "generation 0 or no exits");
        assert_eq!(mesh_gateway_status(false, None, Role::Exit, true), ("off", "Off while this node is the exit: it shares its own internet".to_owned()));
        assert_eq!(mesh_gateway_status(false, None, Role::User, true).0, "waiting");
        assert_eq!(mesh_gateway_status(true, Some("kaonbee2"), Role::User, true).0, "off", "opted out");
    }

    #[test]
    fn wifi_is_the_active_source_only_while_its_internet_may_work() {
        assert_eq!(active_source(true, false, None, false), Some("wifi_client"), "without the VPN: as associated");
        assert_eq!(active_source(true, false, Some((Some("wlan0"), State::Online)), false), Some("wifi_client"));
        assert_eq!(active_source(true, false, Some((Some("wlan0"), State::Unknown)), false), Some("wifi_client"), "not probed");
        assert_eq!(active_source(true, false, Some((Some("wlan0"), State::NeedsSignIn)), false), None);
        assert_eq!(active_source(true, false, Some((Some("wlan0"), State::Offline)), false), None);
        assert_eq!(active_source(true, true, Some((Some("usb0"), State::Online)), false), None, "the USB upstream holds the route");
        assert_eq!(active_source(true, false, Some((None, State::Unknown)), false), None, "no default route");
        assert_eq!(active_source(false, false, None, true), Some("mesh_gateway"));
    }

    #[test]
    fn clients_are_told_whether_the_node_gives_them_internet() {
        use kaonic_vpn::share::Dhcp;
        let dhcp = Dhcp { nets: Vec::new(), routes: Vec::new(), router: true, router_fallback: true, dns: Vec::new(), online: true, metered: false };
        assert_eq!(clients_view(None), Clients { internet: "off", metered: false, hint: None });
        assert_eq!(clients_view(Some(&dhcp)), Clients { internet: "internet", metered: false, hint: None });
        let radio = Dhcp { metered: true, ..dhcp.clone() };
        assert_eq!(clients_view(Some(&radio)), Clients { internet: "internet", metered: true, hint: Some(METERED_HINT) });
        assert_eq!(clients_view(Some(&Dhcp { online: false, ..dhcp.clone() })).hint, Some(MESH_ONLY_HINT), "router but no internet");
        assert_eq!(clients_view(Some(&Dhcp { router: false, ..dhcp })).internet, "mesh_only");
    }
}
