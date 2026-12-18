//! The USB gadget port's role. As a **client** port (the default) `usb0` is a port of `br0`
//! and a computer on it gets an address from the node. As an **upstream** the computer shares
//! its internet into the node: `usb0` leaves the bridge, takes a DHCP lease with a default
//! route that beats the Wi-Fi client's, and is never served or shared as a client network.
//!
//! The upstream config is a runtime networkd file that sorts before the image's
//! `61-usb0.network`, so removing it gives the image's bridge port back.
//!
//! The node must stay reachable whatever the role: as an upstream `usb0` also has an IPv4
//! link-local address (found by mDNS). The upstream role is saved only once the device on USB
//! gave a lease, so until tethering works a reboot brings the port back as a client. A guard
//! also puts `usb0` back into `br0` in the client role, and the setup address back on `br0`.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::app::App;
use crate::error::{ApiError, ApiResult};

/// The gadget interface.
pub const INTERFACE: &str = "usb0";
const BRIDGE: &str = "br0";
const STORE_KEY: &str = "network.usb_role";
const NETWORK_DIR: &str = "/run/systemd/network";
const NETWORK_FILE: &str = "61-kaonic-usb0.network";
/// Below the Wi-Fi client's 600, above the mesh uplink's 50.
pub const ROUTE_METRIC: u32 = 200;

/// How often the guard checks the bridge and the setup address.
const GUARD_EVERY: Duration = Duration::from_secs(30);

static UPSTREAM: AtomicBool = AtomicBool::new(false);
/// Whether the current role is the stored one; the upstream role is stored on its first lease.
static SAVED: AtomicBool = AtomicBool::new(true);
static GUARD: AtomicBool = AtomicBool::new(false);
/// One change of the role at a time: a switch, the guard's save and its repair never
/// interleave. Taken before the VPN's settings lock, never after it.
static SWITCHING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbRole {
    /// A computer on USB is a client of the node.
    Client,
    /// A computer on USB shares its internet with the node.
    Upstream,
}

impl UsbRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Upstream => "upstream",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "client" => Some(Self::Client),
            "upstream" => Some(Self::Upstream),
            _ => None,
        }
    }
}

/// The role in force.
pub fn role() -> UsbRole {
    if UPSTREAM.load(Ordering::Relaxed) { UsbRole::Upstream } else { UsbRole::Client }
}

/// Interfaces the VPN must not use as client networks in `role`.
pub fn excluded(role: UsbRole) -> Vec<String> {
    match role {
        UsbRole::Client => Vec::new(),
        UsbRole::Upstream => vec![INTERFACE.to_owned()],
    }
}

/// The runtime networkd file for `role` (None: the image's own config). An upstream keeps an
/// IPv4 link-local address next to its lease, so the node stays reachable on USB.
pub fn network_config(role: UsbRole) -> Option<String> {
    (role == UsbRole::Upstream).then(|| {
        format!(
            "# Written by kaonic-hub: the computer on USB shares its internet with this node.\n\
             [Match]\nName={INTERFACE}\n\n[Network]\nDHCP=ipv4\nIPv6AcceptRA=no\nLinkLocalAddressing=ipv4\n\n\
             [DHCPv4]\nRouteMetric={ROUTE_METRIC}\nUseDNS=yes\n"
        )
    })
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = std::process::Command::new(program).args(args).stdin(std::process::Stdio::null()).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr).trim())))
    }
}

/// Writes or removes the runtime networkd file in `dir` for `role`. Returns whether it changed.
pub fn write_network_file(role: UsbRole, dir: &Path) -> io::Result<bool> {
    let path = dir.join(NETWORK_FILE);
    let present = std::fs::read_to_string(&path).ok();
    let wanted = network_config(role);
    if present == wanted {
        return Ok(false);
    }
    match &wanted {
        Some(text) => {
            std::fs::create_dir_all(dir)?;
            kaonic_vpn::share::write_atomic(&path, text)?;
        }
        None => std::fs::remove_file(&path)?,
    }
    Ok(true)
}

/// Makes networkd and the bridge match `role`. Blocking. Going back to the client role tries
/// every step even if one fails, so `usb0` ends up in `br0` whenever possible.
fn apply_system(role: UsbRole, dir: &Path) -> io::Result<()> {
    let changed = write_network_file(role, dir)?;
    let bridged = crate::system::bridge_of(INTERFACE).as_deref() == Some(BRIDGE);
    if !changed && bridged == (role == UsbRole::Client) {
        return Ok(());
    }
    let exists = Path::new("/sys/class/net").join(INTERFACE).exists();
    match role {
        UsbRole::Upstream => {
            // networkd may keep the bridge master on reconfigure: take it out first.
            if exists {
                run("ip", &["link", "set", INTERFACE, "nomaster"])?;
            }
            run("networkctl", &["reload"])?;
            if exists {
                run("networkctl", &["reconfigure", INTERFACE])?;
            }
            Ok(())
        }
        UsbRole::Client => {
            let mut first_error = None;
            let mut step = |result: io::Result<()>| {
                if let Err(error) = result {
                    first_error.get_or_insert(error);
                }
            };
            if exists {
                let _ = run("ip", &["-4", "addr", "flush", "dev", INTERFACE]);
            }
            step(run("networkctl", &["reload"]));
            if exists {
                step(run("networkctl", &["reconfigure", INTERFACE]));
                step(run("ip", &["link", "set", INTERFACE, "master", BRIDGE]));
            }
            match first_error {
                Some(error) if crate::system::bridge_of(INTERFACE).as_deref() != Some(BRIDGE) => Err(error),
                _ => Ok(()),
            }
        }
    }
}

/// Whether the system is the board's (not the dev server or a test host).
fn on_board(app: &App) -> bool {
    !app.config.dev && cfg!(target_os = "linux") && Path::new("/run/systemd/system").exists()
}

async fn apply(app: &App, role: UsbRole) -> io::Result<()> {
    UPSTREAM.store(role == UsbRole::Upstream, Ordering::Relaxed);
    if !on_board(app) {
        return Ok(());
    }
    tokio::task::spawn_blocking(move || apply_system(role, Path::new(NETWORK_DIR))).await.map_err(io::Error::other)?
}

async fn stored(app: &App) -> UsbRole {
    app.store.call(|c| kaonic_store::settings::get(c, STORE_KEY)).await.ok().flatten().as_deref().and_then(UsbRole::parse).unwrap_or(UsbRole::Client)
}

async fn store_role(app: &App, role: UsbRole) -> ApiResult<()> {
    let text = role.as_str().to_owned();
    app.store.call(move |c| kaonic_store::settings::set(c, STORE_KEY, &text)).await?;
    Ok(())
}

/// At start-up, before the VPN: puts the stored role in force (the networkd file is on tmpfs,
/// so after a reboot only a saved upstream role comes back; after a hub restart an unsaved one
/// does too), and starts the guard, which saves the upstream role on its first lease.
pub async fn restore(app: &App) {
    let saved = stored(app).await;
    let pending = saved == UsbRole::Client && on_board(app) && Path::new(NETWORK_DIR).join(NETWORK_FILE).exists();
    let role = if pending { UsbRole::Upstream } else { saved };
    SAVED.store(!pending, Ordering::Relaxed);
    match apply(app, role).await {
        Ok(()) if role == UsbRole::Upstream => log::info!("usb: {INTERFACE} takes internet from the computer on USB"),
        Ok(()) => {}
        Err(error) => log::warn!("usb: could not set {INTERFACE} up as {}: {error}", role.as_str()),
    }
    spawn_guard(app);
}

async fn exclude(app: &App, role: UsbRole) {
    if let Some(vpn) = app.vpn.get() {
        let _editing = crate::api::vpn::SHARE_LOCK.lock().await;
        let mut share = vpn.share_settings();
        share.excluded_interfaces = excluded(role);
        vpn.set_share(share).await;
    }
}

/// Applies a new role, and tells the VPN which interfaces are client networks: before the
/// switch when `usb0` leaves them, after it when it comes back, so the VPN never serves DHCP
/// towards the computer's network. The client role is stored at once, the upstream role on its
/// first lease. On failure the previous role is restored.
pub async fn set_role(app: &App, role: UsbRole) -> ApiResult<()> {
    let _switching = SWITCHING.lock().await;
    let previous = self::role();
    if role == UsbRole::Upstream {
        exclude(app, role).await;
    }
    let mut result = apply(app, role).await;
    if result.is_err() {
        // networkd can briefly not know the link right after the last switch.
        tokio::time::sleep(Duration::from_secs(2)).await;
        result = apply(app, role).await;
    }
    if result.is_ok() && role == UsbRole::Client {
        result = store_role(app, role).await.map_err(|error| io::Error::other(error.message));
    }
    if let Err(error) = result {
        log::warn!("usb: could not set {INTERFACE} up as {}: {error}", role.as_str());
        if let Err(again) = apply(app, previous).await {
            log::warn!("usb: could not go back to {}: {again}", previous.as_str());
        }
        exclude(app, previous).await;
        return Err(ApiError::unavailable("usb_role_failed", format!("The USB port could not be switched, it stays {}: {error}", previous.as_str())));
    }
    if role == UsbRole::Client {
        exclude(app, role).await;
    }
    SAVED.store(role == UsbRole::Client, Ordering::Relaxed);
    spawn_guard(app);
    Ok(())
}

/// The address the computer on USB gave the node: IPv4, not link-local.
fn lease() -> Option<std::net::IpAddr> {
    crate::system::interface_networks(INTERFACE).into_iter().map(|network| network.address).find(|address| !address.is_link_local()).map(std::net::IpAddr::V4)
}

/// The computer on USB as the network page shows it: `(carrier, leased IPv4 address)`.
pub fn link() -> (bool, Option<std::net::IpAddr>) {
    let carrier = std::fs::read_to_string(Path::new("/sys/class/net").join(INTERFACE).join("carrier")).is_ok_and(|text| text.trim() == "1");
    (carrier, lease())
}

/// Whether the current role is stored, so it comes back after a reboot.
pub fn saved() -> bool {
    SAVED.load(Ordering::Relaxed)
}

/// Whether the guard should store the upstream role now: on its first lease.
pub fn should_save(upstream: bool, saved: bool, leased: bool) -> bool {
    upstream && !saved && leased
}

/// Stores the upstream role once the device on USB gave a lease, unless the port was switched
/// back meanwhile.
async fn save_upstream(app: &App) {
    {
        let _switching = SWITCHING.lock().await;
        if role() != UsbRole::Upstream || saved() {
            return;
        }
        if let Err(error) = store_role(app, UsbRole::Upstream).await {
            log::warn!("usb: cannot store the upstream role: {}", error.message);
            return;
        }
        SAVED.store(true, Ordering::Relaxed);
    }
    crate::eventlog::record("usb", format_args!("USB tethering works: saved"));
    log::info!("usb: {INTERFACE} has a lease: the upstream role is saved");
    crate::api::network::publish(app).await;
}

/// Puts `usb0` back into `br0` in the client role, and the setup address back on `br0`.
/// Runs with the role held still.
fn repair_bridge() {
    let exists = |name: &str| Path::new("/sys/class/net").join(name).exists();
    if role() == UsbRole::Client && exists(INTERFACE) && crate::system::bridge_of(INTERFACE).as_deref() != Some(BRIDGE) {
        log::warn!("usb: {INTERFACE} is out of {BRIDGE} in the client role: putting it back");
        if let Err(error) = apply_system(UsbRole::Client, Path::new(NETWORK_DIR)) {
            log::warn!("usb: {error}");
        }
    }
    let setup = kaonic_vpn::share::SETUP_ADDRESS;
    if exists(BRIDGE) && !crate::system::interface_networks(BRIDGE).iter().any(|network| network.address == setup) {
        log::warn!("usb: {BRIDGE} lost the setup address {setup}: adding it back");
        if let Err(error) = run("ip", &["addr", "add", &format!("{setup}/{}", kaonic_vpn::share::SETUP_PREFIX), "dev", BRIDGE]) {
            log::warn!("usb: {error}");
        }
    }
}

/// Starts the guard once: saves the upstream role on its first lease, and on the board repairs
/// the bridge and the setup address.
fn spawn_guard(app: &App) {
    if GUARD.swap(true, Ordering::Relaxed) {
        return;
    }
    let app = app.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(1));
        let mut last_repair = Instant::now();
        loop {
            every.tick().await;
            let now = Instant::now();
            let upstream = role() == UsbRole::Upstream;
            let leased = upstream && lease().is_some();
            if should_save(upstream, saved(), leased) {
                save_upstream(&app).await;
            }
            if on_board(&app) && now.duration_since(last_repair) >= GUARD_EVERY {
                last_repair = now;
                let _switching = SWITCHING.lock().await;
                let _ = tokio::task::spawn_blocking(repair_bridge).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upstream_role_takes_a_lease_and_leaves_the_client_networks() {
        let config = network_config(UsbRole::Upstream).unwrap();
        assert!(config.contains("[Match]\nName=usb0\n"));
        assert!(config.contains("DHCP=ipv4\n") && config.contains("RouteMetric=200\n"));
        assert!(config.contains("LinkLocalAddressing=ipv4\n"), "reachable on USB without a lease");
        assert!(!config.contains("Bridge="), "out of br0");
        assert!(NETWORK_FILE < "61-usb0.network", "sorts before the image's file");
        assert_eq!(network_config(UsbRole::Client), None);
        assert_eq!(excluded(UsbRole::Upstream), vec!["usb0".to_owned()]);
        assert!(excluded(UsbRole::Client).is_empty());
        for role in [UsbRole::Client, UsbRole::Upstream] {
            assert_eq!(UsbRole::parse(role.as_str()), Some(role));
        }
        assert_eq!(UsbRole::parse("auto"), None);
    }

    #[test]
    fn the_upstream_role_is_saved_on_its_first_lease_only() {
        assert!(!should_save(true, false, false), "no lease yet: a reboot goes back to the client role");
        assert!(should_save(true, false, true), "the first lease saves it");
        assert!(!should_save(true, true, true), "saved once");
        assert!(!should_save(true, true, false), "a lost lease keeps the saved role");
        assert!(!should_save(false, false, true), "the client role is stored by the switch itself");
    }

    #[test]
    fn the_network_file_is_written_and_removed_with_the_role() {
        let dir = std::env::temp_dir().join(format!("kaonic-usb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(write_network_file(UsbRole::Upstream, &dir).unwrap());
        assert_eq!(std::fs::read_to_string(dir.join(NETWORK_FILE)).ok(), network_config(UsbRole::Upstream));
        assert!(!write_network_file(UsbRole::Upstream, &dir).unwrap(), "unchanged");
        assert!(write_network_file(UsbRole::Client, &dir).unwrap());
        assert!(!dir.join(NETWORK_FILE).exists(), "the image's bridge port is back");
        assert!(!write_network_file(UsbRole::Client, &dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
