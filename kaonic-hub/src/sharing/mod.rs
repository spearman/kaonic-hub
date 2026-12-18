//! Network-wide internet sharing: the admin picks the exits in signed network settings
//! ([`NetworkConfig`]) with a generation; every node keeps the newest it has seen, passes it on
//! ([`sync`]) and applies it to its VPN by itself.
//!
//! - Generation 0 (no settings yet): each node's own gateway and uplink settings rule.
//! - From generation 1 the settings decide whether a node offers or takes internet: a listed
//!   exit offers 0.0.0.0/0 while its internet works; every other node takes the default route
//!   from the first exit that offers it, unless it opted out (in the settings, or locally).
//! - A version or mode this hub does not know is kept and passed on but not applied: the
//!   node's own settings rule meanwhile.

pub mod sync;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use axum::http::StatusCode;
use kaonic_pki::IdentityHash;
use kaonic_trust::netconf::Mode;
use kaonic_trust::NetworkConfig;
use kaonic_vpn::share::{Managed, short};
use serde_json::{Value, json};

use crate::app::App;
use crate::error::{ApiError, ApiResult};
use sync::{Fault, Gossip, Internet, NodeState, Role};

/// The settings key holding the blob, in hex.
const STORE_KEY: &str = "network.sharing";
/// The settings key of the local opt-out (`sources.mesh_gateway` off).
const OPT_OUT_KEY: &str = "network.mesh_gateway_off";

/// The sharing state of this hub, in the app.
#[derive(Default)]
pub struct Sharing {
    pub gossip: Arc<Gossip>,
    /// Signing and its generation check, one at a time.
    sign: tokio::sync::Mutex<()>,
    /// Applying to the VPN, one at a time, so an older plan never lands after a newer one.
    apply: tokio::sync::Mutex<()>,
    /// The plan last applied.
    applied: std::sync::Mutex<Option<Plan>>,
    opted_out: AtomicBool,
    /// Why the blob held is not applied ([`Fault::bits`]).
    fault: AtomicU8,
}

/// What the blob held means for this node's VPN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// No network settings, or settings this hub cannot apply: the node's own settings rule.
    Own,
    Managed(Managed),
}

/// This node's plan from the blob, its identity and its local opt-out.
pub fn plan(blob: Option<&NetworkConfig>, me: &str, opted_out: bool) -> (Plan, Fault) {
    let Some(blob) = blob.filter(|blob| blob.generation() > 0) else { return (Plan::Own, Fault::None) };
    if !blob.is_known() || blob.mode() == Mode::Auto {
        return (Plan::Own, Fault::Unsupported);
    }
    let exits: Vec<String> = if blob.mode() == Mode::Pinned { blob.exits().iter().map(IdentityHash::to_hex).collect() } else { Vec::new() };
    let listed = exits.iter().any(|exit| exit == me);
    let opted_out = opted_out || IdentityHash::from_hex(me).is_some_and(|hash| blob.is_opted_out(&hash));
    (Plan::Managed(Managed { exit: listed, exits: if opted_out { Vec::new() } else { exits } }), Fault::None)
}

/// This node's identity hash, hex.
pub async fn me(app: &App) -> Option<String> {
    if let Some(mesh) = &app.mesh {
        return Some(mesh.identity_hash().to_owned());
    }
    crate::provision::own_identity(app).await.map(|identity| identity.public().hash().to_hex())
}

/// Points the engine at the admin root this node trusts now (kept if it cannot be read).
/// Returns the root, and whether it changed.
async fn refresh_root(app: &App) -> (Option<[u8; 32]>, bool) {
    let root = crate::provision::trust(app).await.map(|trust| *trust.root().public_key());
    let changed = root.is_some() && app.sharing.gossip.with(|engine| engine.set_root(root));
    (root, changed)
}

/// At start-up, before the VPN: the stored blob (verified again) and the local opt-out.
pub async fn load(app: &App) {
    let opted_out = app.store.call(|c| kaonic_store::settings::get_bool(c, OPT_OUT_KEY, false)).await.unwrap_or(false);
    app.sharing.opted_out.store(opted_out, Ordering::Relaxed);
    if refresh_root(app).await.0.is_none() {
        return;
    }
    let stored = app.store.call(|c| kaonic_store::settings::get(c, STORE_KEY)).await.ok().flatten();
    let Some(bytes) = stored.as_deref().and_then(from_hex) else { return };
    let root = app.sharing.gossip.with(|engine| engine.root()).expect("set above");
    match NetworkConfig::from_bytes(&bytes, &root) {
        Ok(blob) => {
            log::info!("sharing: network settings generation {}", blob.generation());
            app.sharing.gossip.with(|engine| engine.install(blob));
        }
        Err(error) => log::warn!("sharing: the stored network settings are not valid ({error}); waiting for them from a peer"),
    }
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    text.len().is_multiple_of(2).then_some(())?;
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok()).collect()
}

async fn store(app: &App, blob: &NetworkConfig) -> ApiResult<()> {
    let text = crate::random::hex(blob.as_bytes());
    app.store.call(move |c| kaonic_store::settings::set(c, STORE_KEY, &text)).await?;
    Ok(())
}

/// The VPN's start-up config with the network settings laid over it.
pub async fn with_managed(app: &App, mut config: kaonic_vpn::VpnConfig) -> kaonic_vpn::VpnConfig {
    let me = me(app).await.unwrap_or_default();
    let (plan, _) = app.sharing.gossip.with(|engine| plan(engine.blob(), &me, app.sharing.opted_out.load(Ordering::Relaxed)));
    config.managed = match plan {
        Plan::Managed(managed) => Some(managed),
        Plan::Own => None,
    };
    config
}

/// Starts spreading the settings on the links, and applying what arrives. Needs the links.
pub fn spawn(app: &App) {
    let Some(links) = app.links.get().cloned() else { return };
    let (accepted, mut arrivals) = tokio::sync::mpsc::unbounded_channel::<NetworkConfig>();
    tokio::spawn(sync::run(links, app.sharing.gossip.clone(), accepted));
    let taker = app.clone();
    tokio::spawn(async move {
        while let Some(blob) = arrivals.recv().await {
            crate::eventlog::record("sharing", format_args!("took network settings generation {} ({} exit(s))", blob.generation(), blob.exits().len()));
            // Not stored: it is in force until a restart, and then comes from a peer again.
            if let Err(error) = store(&taker, &blob).await {
                log::error!("sharing: cannot store the network settings: {}", error.message);
            }
            apply(&taker).await;
        }
    });
    // The state in our digest follows the VPN (internet and exits come and go).
    let watcher = app.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        let mut shown: Option<(NodeState, Option<String>)> = None;
        loop {
            every.tick().await;
            // A node provisioned while running trusts its admin from then on. A new root drops
            // the settings held, and anything else that moved the plan is applied again.
            let (_, root_changed) = refresh_root(&watcher).await;
            if root_changed || current_plan(&watcher).await != *watcher.sharing.applied.lock().expect("sharing applied lock") {
                apply(&watcher).await;
            }
            let local = local(&watcher);
            if watcher.sharing.gossip.with(|engine| engine.set_state(local.state)) {
                watcher.sharing.gossip.kick(false);
            }
            // The exit in use comes and goes after the settings were applied.
            let now = Some((local.state, local.exit));
            if shown.is_some() && shown != now {
                crate::api::network::publish(&watcher).await;
            }
            shown = now;
        }
    });
}

/// This node's plan from the blob held now.
async fn current_plan(app: &App) -> Option<Plan> {
    let me = me(app).await.unwrap_or_default();
    Some(app.sharing.gossip.with(|engine| plan(engine.blob(), &me, app.sharing.opted_out.load(Ordering::Relaxed))).0)
}

/// Applies the blob held (or none) to the VPN, and tells peers our new state.
pub async fn apply(app: &App) {
    let _applying = app.sharing.apply.lock().await;
    let me = me(app).await.unwrap_or_default();
    let (plan, mut fault) = app.sharing.gossip.with(|engine| plan(engine.blob(), &me, app.sharing.opted_out.load(Ordering::Relaxed)));
    match app.vpn.get() {
        Some(vpn) => match &plan {
            Plan::Own => vpn.set_managed(None).await,
            Plan::Managed(managed) => vpn.set_managed(Some(managed.clone())).await,
        },
        None if plan != Plan::Own && fault == Fault::None => fault = Fault::VpnOff,
        None => {}
    }
    *app.sharing.applied.lock().expect("sharing applied lock") = Some(plan);
    app.sharing.fault.store(fault.bits(), Ordering::Relaxed);
    let state = local(app).state;
    app.sharing.gossip.with(|engine| engine.set_state(state));
    app.sharing.gossip.kick(false);
    crate::api::network::publish(app).await;
}

/// Whether network settings are held (generation above 0).
pub fn is_managed(app: &App) -> bool {
    app.sharing.gossip.with(|engine| engine.key().0) > 0
}

/// Whether the network settings decide this node's internet now (held and applied).
pub fn governs(app: &App) -> bool {
    matches!(*app.sharing.applied.lock().expect("sharing applied lock"), Some(Plan::Managed(_)))
}

pub fn generation(app: &App) -> u64 {
    app.sharing.gossip.with(|engine| engine.key().0)
}

pub fn opted_out(app: &App) -> bool {
    app.sharing.opted_out.load(Ordering::Relaxed)
}

/// Sets the local opt-out (`sources.mesh_gateway` off) and applies it.
pub async fn set_opted_out(app: &App, off: bool) -> ApiResult<()> {
    app.store.call(move |c| kaonic_store::settings::set_bool(c, OPT_OUT_KEY, off)).await?;
    if app.sharing.opted_out.swap(off, Ordering::Relaxed) != off {
        apply(app).await;
    }
    Ok(())
}

/// What this node does in internet sharing now, from its VPN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Local {
    pub state: NodeState,
    /// The exit whose internet this node takes.
    pub exit: Option<String>,
    /// This node is a listed exit (or, without network settings, its gateway offers everything).
    pub listed: bool,
    pub internet_detail: Option<String>,
}

pub fn local(app: &App) -> Local {
    let fault = Fault::from_bits(app.sharing.fault.load(Ordering::Relaxed));
    let Some(vpn) = app.vpn.get() else {
        let fault = if is_managed(app) && fault == Fault::None { Fault::VpnOff } else { fault };
        return Local { state: NodeState { fault, ..NodeState::default() }, exit: None, listed: false, internet_detail: None };
    };
    let status = vpn.status();
    let everything = |routes: &[kaonic_vpn::ip::Cidr]| routes.iter().any(|route| route.prefix_len() == 0);
    let offering = everything(&status.gateway.announced);
    let listed = status.gateway.settings.enabled && everything(&status.gateway.settings.routes);
    let taking = status.uplink.settings.enabled && status.uplink.settings.default_route;
    let exit = status.uplink.uplinks.iter().find(|uplink| uplink.default_route).map(|uplink| uplink.peer.clone());
    let role = match () {
        _ if offering => Role::Exit,
        _ if listed => Role::Standby,
        _ if taking && status.internet.own => Role::Own,
        _ if taking => Role::User,
        _ => Role::None,
    };
    let internet = match status.internet.state {
        _ if status.internet.trusted && status.internet.working => Internet::Online,
        kaonic_vpn::probe::State::Online => Internet::Online,
        kaonic_vpn::probe::State::NeedsSignIn => Internet::NeedsSignIn,
        kaonic_vpn::probe::State::Offline => Internet::Offline,
        kaonic_vpn::probe::State::Unknown => Internet::Unknown,
    };
    // Settings that do not apply in full on this node.
    let fault = if fault == Fault::None && is_managed(app) && status.share_error.is_some() { Fault::Failed } else { fault };
    let applied = fault == Fault::None && (!is_managed(app) || status.managed.is_some());
    Local { state: NodeState { role, applied, internet, fault }, exit, listed, internet_detail: status.internet.detail.clone() }
}

fn parse_ids(field: &'static str, ids: &[String], max: usize) -> ApiResult<Vec<IdentityHash>> {
    if ids.len() > max {
        return Err(ApiError::field(field, format!("At most {max}.")));
    }
    let hashes: Vec<IdentityHash> = ids.iter().map(|id| IdentityHash::from_hex(&id.to_lowercase()).ok_or_else(|| ApiError::field(field, format!("{id} is not a node's identity hash (32 hex digits).")))).collect::<ApiResult<_>>()?;
    if hashes.iter().enumerate().any(|(at, hash)| hashes[..at].contains(hash)) {
        return Err(ApiError::field(field, "A node is listed twice."));
    }
    Ok(hashes)
}

pub fn admin_only() -> ApiError {
    ApiError::forbidden("admin_only", "Only the Kaonic Admin can choose the exit.")
}

/// The exits and opt-outs to sign, from those held (hex); None changes nothing.
pub type Edit = Box<dyn FnOnce(Vec<String>, Vec<String>) -> Option<(Vec<String>, Vec<String>)> + Send>;

/// On the admin device: signs `edit` of the settings held one generation above any seen, takes
/// them, and sends them to every linked node. `if_match` refuses the change if the settings
/// moved on meanwhile. None when `edit` changed nothing.
pub async fn publish(app: &App, if_match: Option<u64>, edit: Edit) -> ApiResult<Option<NetworkConfig>> {
    let _signing = app.sharing.sign.lock().await;
    if !crate::provision::is_admin_device(app).await {
        return Err(admin_only());
    }
    // Newer settings a node reports are fetched first, so the edit starts from them and the
    // new ones are signed above them.
    let deadline = tokio::time::Instant::now() + 2 * sync::PULL_TIMEOUT;
    while app.sharing.gossip.with(|engine| engine.pulling()) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let (listed, current_opt_out) = current_lists(app);
    let Some((exits, opt_out)) = edit(listed.clone(), current_opt_out) else { return Ok(None) };
    let exits = parse_ids("exits", &exits, kaonic_trust::netconf::MAX_EXITS)?;
    let opt_out = parse_ids("opt_out", &opt_out, kaonic_trust::netconf::MAX_OPT_OUT)?;
    let admin = crate::provision::own_identity(app).await.ok_or_else(ApiError::internal)?;
    refresh_root(app).await;
    let members = crate::provision::allowlisted(app).await;
    let own = admin.public().hash();
    if let Some(stranger) = exits.iter().find(|exit| **exit != own && !members.contains(&exit.to_hex())) {
        return Err(ApiError::field("exits", format!("{} is not in this network.", stranger.to_hex())));
    }
    let added: Vec<String> = exits.iter().map(IdentityHash::to_hex).filter(|exit| !listed.contains(exit)).collect();
    if let Some(old) = app.sharing.gossip.with(|engine| unsupported_exit(&added, &own.to_hex(), |peer| engine.supports_sharing(peer))) {
        return Err(exit_unsupported(codenames(app).get(&old).map(String::as_str), &old));
    }
    let (current, next) = app.sharing.gossip.with(|engine| (engine.key().0, engine.next_generation()));
    if if_match.is_some_and(|expected| expected != current) {
        return Err(ApiError::new(StatusCode::CONFLICT, "stale_generation", format!("The network settings changed meanwhile (now generation {current}). Reload and try again.")));
    }
    let next = next.ok_or_else(|| ApiError::conflict("The network settings reached the last possible generation and cannot be changed."))?;
    let blob = NetworkConfig::sign(admin.signing_key(), next, &exits, opt_out).map_err(|error| ApiError::field("exits", error.to_string()))?;
    // Stored first: settings that spread must not be lost by the admin's own restart.
    store(app, &blob).await?;
    if !app.sharing.gossip.with(|engine| engine.install(blob.clone())) {
        // Newer settings arrived meanwhile: those are the ones to keep.
        if let Some(held) = app.sharing.gossip.with(|engine| engine.blob().cloned()) {
            let _ = store(app, &held).await;
        }
        return Err(ApiError::internal());
    }
    let now = crate::clock::now();
    let detail = format!("generation {}: exits {}", blob.generation(), blob.exits().iter().map(|exit| short(&exit.to_hex()).to_owned()).collect::<Vec<_>>().join(", "));
    let _ = app.store.call(move |c| kaonic_store::audit::record(c, now, "admin", "network.sharing", &detail)).await;
    app.sharing.gossip.kick(true);
    apply(app).await;
    Ok(Some(blob))
}

/// The first of the `added` exits that has never sent a digest (an older hub, or one never
/// heard), other than `me`.
pub fn unsupported_exit(added: &[String], me: &str, supports: impl Fn(&str) -> bool) -> Option<String> {
    added.iter().find(|exit| exit.as_str() != me && !supports(exit)).cloned()
}

/// 409 `exit_unsupported` for `node` (named by its codename if known).
pub fn exit_unsupported(codename: Option<&str>, node: &str) -> ApiError {
    let name = codename.filter(|name| !name.is_empty()).unwrap_or(short(node));
    ApiError::new(StatusCode::CONFLICT, "exit_unsupported", format!("{name} runs a hub without network sharing; update it first."))
}

/// `exits` with `node` added last (`on`) or taken out; None if that changes nothing.
pub fn edit_exits(exits: &[String], node: &str, on: bool) -> Option<Vec<String>> {
    let listed = exits.iter().any(|exit| exit == node);
    match (on, listed) {
        (true, false) => Some(exits.iter().cloned().chain(std::iter::once(node.to_owned())).collect()),
        (false, true) => Some(exits.iter().filter(|exit| *exit != node).cloned().collect()),
        _ => None,
    }
}

/// On the admin device: adds `node` to the exits, or takes it off. The generation signed, if
/// anything changed.
pub async fn set_exit(app: &App, node: &str, on: bool) -> ApiResult<Option<u64>> {
    let node = node.to_owned();
    let edit: Edit = Box::new(move |exits, opt_out| edit_exits(&exits, &node, on).map(|exits| (exits, opt_out)));
    Ok(publish(app, None, edit).await?.map(|blob| blob.generation()))
}

/// Waits up to `limit` for `peer`'s digest to show `generation` or later.
pub async fn heard_at_least(app: &App, peer: &str, generation: u64, limit: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if app.sharing.gossip.with(|engine| engine.heard().get(peer).is_some_and(|heard| heard.digest.generation >= generation)) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

/// The exits of the settings held, as hex.
pub fn exits(app: &App) -> Vec<String> {
    current_lists(app).0
}

/// The exits and opt-outs of the settings held, as hex.
fn current_lists(app: &App) -> (Vec<String>, Vec<String>) {
    app.sharing.gossip.with(|engine| match engine.blob() {
        Some(blob) => (blob.exits().iter().map(IdentityHash::to_hex).collect(), blob.opt_out().map(IdentityHash::to_hex).collect()),
        None => (Vec::new(), Vec::new()),
    })
}

/// Codenames of the peers heard announcing themselves.
pub fn codenames(app: &App) -> HashMap<String, String> {
    app.mesh
        .as_ref()
        .map(|mesh| mesh.peers().into_iter().filter_map(|peer| match peer.announced { kaonic_mesh::announce::Announced::Hub(info) => Some((peer.id, info.codename)), _ => None }).collect())
        .unwrap_or_default()
}

/// `GET /network/sharing`: the settings held, and every node's state from its digest.
pub async fn view(app: &App) -> Value {
    let me = me(app).await.unwrap_or_default();
    let can_edit = crate::provision::is_admin_device(app).await;
    let own_codename = app.store.call(|c| kaonic_store::settings::get(c, crate::api::CODENAME)).await.ok().flatten().unwrap_or_default();
    let codenames = codenames(app);
    let generation = generation(app);
    let (exits, opt_out) = current_lists(app);
    let local = local(app);
    let mut nodes = vec![json!({
        "id": me,
        "codename": own_codename,
        "generation": generation,
        "role": local.state.role.as_str(),
        "internet": local.state.internet.as_str(),
        "applied": local.state.applied,
        "error": local.state.fault.as_str(),
        "last_heard_ts": crate::clock::now(),
    })];
    let mut heard: Vec<(String, sync::Heard)> = app.sharing.gossip.with(|engine| engine.heard().iter().map(|(peer, heard)| (peer.clone(), *heard)).collect());
    heard.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen: HashSet<String> = HashSet::from([me.clone()]);
    for (peer, heard) in heard {
        if !seen.insert(peer.clone()) {
            continue;
        }
        let state = NodeState::from_byte(heard.digest.state);
        nodes.push(json!({
            "id": peer,
            "codename": codenames.get(&peer).cloned().unwrap_or_default(),
            "generation": heard.digest.generation,
            "role": state.role.as_str(),
            "internet": state.internet.as_str(),
            "applied": state.applied,
            "error": state.fault.as_str(),
            "last_heard_ts": heard.ts,
        }));
    }
    // Members never heard (an older hub, or not in reach yet).
    let mut members: Vec<String> = crate::provision::allowlisted(app).await.into_iter().filter(|id| !seen.contains(id)).collect();
    members.sort();
    for id in members {
        nodes.push(json!({
            "id": id,
            "codename": codenames.get(&id).cloned().unwrap_or_default(),
            "generation": null,
            "role": "unknown",
            "internet": "unknown",
            "applied": false,
            "error": null,
            "last_heard_ts": null,
        }));
    }
    json!({ "generation": generation, "exits": exits, "opt_out": opt_out, "can_edit": can_edit, "nodes": nodes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaonic_pki::SigningKey;

    const ME: &str = "0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";
    const X: &str = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";

    fn blob(generation: u64, exits: &[&str], opt_out: &[&str]) -> NetworkConfig {
        let hashes = |ids: &[&str]| ids.iter().map(|id| IdentityHash::from_hex(id).unwrap()).collect::<Vec<_>>();
        NetworkConfig::sign(&SigningKey::from_bytes(&[1; 32]), generation, &hashes(exits), hashes(opt_out)).unwrap()
    }

    #[test]
    fn the_blob_decides_each_nodes_part() {
        assert_eq!(plan(None, ME, false), (Plan::Own, Fault::None), "no settings: the node's own");
        let exit = blob(3, &[ME, X], &[]);
        assert_eq!(plan(Some(&exit), ME, false).0, Plan::Managed(Managed { exit: true, exits: vec![ME.into(), X.into()] }));
        let user = blob(3, &[X], &[]);
        assert_eq!(plan(Some(&user), ME, false).0, Plan::Managed(Managed { exit: false, exits: vec![X.into()] }));
        assert_eq!(plan(Some(&user), ME, true).0, Plan::Managed(Managed::default()), "opted out here");
        assert_eq!(plan(Some(&blob(3, &[X], &[ME])), ME, false).0, Plan::Managed(Managed::default()), "opted out by the admin");
        assert_eq!(plan(Some(&blob(4, &[], &[])), ME, false).0, Plan::Managed(Managed::default()), "sharing off");
        // An exit that opted out still shares, but takes no other exit's internet.
        assert_eq!(plan(Some(&exit), ME, true).0, Plan::Managed(Managed { exit: true, exits: Vec::new() }));
    }

    #[test]
    fn settings_this_hub_cannot_read_are_not_applied() {
        use ed25519_dalek::Signer;
        let admin = SigningKey::from_bytes(&[1; 32]);
        let mut body = b"KNCF\x02".to_vec();
        body.extend_from_slice(&9u64.to_be_bytes());
        let mut bytes = body.clone();
        bytes.extend_from_slice(&admin.sign(&body).to_bytes());
        let later = NetworkConfig::from_bytes(&bytes, &admin.verifying_key().to_bytes()).unwrap();
        assert_eq!(plan(Some(&later), ME, false), (Plan::Own, Fault::Unsupported), "the node's own settings, as at start-up");
    }

    #[test]
    fn an_exit_is_added_to_the_others_and_must_know_network_sharing() {
        let (a, b) = (X.to_owned(), ME.to_owned());
        assert_eq!(edit_exits(&[a.clone()], &b, true), Some(vec![a.clone(), b.clone()]), "the other exit stays");
        assert_eq!(edit_exits(&[a.clone(), b.clone()], &b, true), None);
        assert_eq!(edit_exits(&[a.clone(), b.clone()], &a, false), Some(vec![b.clone()]));
        assert_eq!(edit_exits(&[b.clone()], &a, false), None);
        let heard = |peer: &str| peer == X;
        assert_eq!(unsupported_exit(&[a.clone()], ME, heard), None);
        assert_eq!(unsupported_exit(&[b.clone()], ME, heard), None, "this node itself is always allowed");
        let old = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".to_owned();
        assert_eq!(unsupported_exit(&[a, old.clone()], ME, heard), Some(old.clone()));
        let error = exit_unsupported(Some("kaonold1"), &old);
        assert_eq!((error.status, error.code, error.message.as_str()), (StatusCode::CONFLICT, "exit_unsupported", "kaonold1 runs a hub without network sharing; update it first."));
        assert_eq!(exit_unsupported(None, &old).message, "0b0b0b0b runs a hub without network sharing; update it first.");
    }

    #[test]
    fn stored_blobs_read_back_from_hex() {
        let blob = blob(2, &[X], &[]);
        assert_eq!(from_hex(&crate::random::hex(blob.as_bytes())).as_deref(), Some(blob.as_bytes()));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
    }
}
