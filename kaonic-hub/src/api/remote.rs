//! `/peers/{id}/remote/*` and `/remote/jobs`: the Kaonic Admin manages the nodes of its network
//! over their secure links (`crate::remote`).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Extension;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Json, Peer, client, jobs, no_store};
use crate::app::App;
use crate::auth::{self, Admin, Viewer};
use crate::error::{ApiError, ApiResult};
use crate::remote::admin;

/// How long a shell ticket can wait to be used.
const TICKET_LIFE: Duration = Duration::from_secs(30);

async fn audit(app: &App, action: &'static str, detail: String) {
    let now = crate::clock::now();
    let _ = app.store.call(move |c| kaonic_store::audit::record(c, now, "admin", action, &detail)).await;
}

/// `GET /peers/{id}/remote/device`: what the node says about itself.
pub async fn device(State(app): State<App>, _: Viewer, Path(id): Path<String>) -> ApiResult<Response> {
    let info = admin::request(&app, &id, json!({ "op": "info" })).await?;
    // Kept for when the node is out of reach.
    let mesh = info["bands"].as_array().and_then(|bands| bands.iter().find(|band| band["used_by"].as_array().is_some_and(|used| used.iter().any(|u| u == "mesh"))));
    if let Some(band) = mesh {
        let known = crate::api::radio_change::Known { peer: id.clone(), config: band["config"].clone(), source: "reported", change_id: None };
        crate::api::radio_change::remember(&app, vec![known]).await;
    }
    Ok(no_store(axum::Json(remote_device(&id, info))))
}

/// The node's answer in the shape of `RemoteDevice`.
fn remote_device(id: &str, info: Value) -> Value {
    let device = &info["device"];
    json!({
        "id": id,
        "codename": device["codename"],
        "serial": device["serial"],
        "version": device["versions"]["hub"],
        "os_version": device["versions"]["os"],
        "image_version": device["versions"]["image"],
        "model": device["model"],
        "uptime_secs": device["uptime_secs"],
        "battery": info["metrics"]["battery"],
        "bands": info["bands"],
        "metrics": info["metrics"],
        "ptt": info["ptt"],
        "sharing": info["sharing"],
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodenameBody {
    codename: String,
}

/// `PUT /peers/{id}/remote/codename`
pub async fn codename(State(app): State<App>, _: Admin, Path(id): Path<String>, Json(body): Json<CodenameBody>) -> ApiResult<Response> {
    let device = admin::request(&app, &id, json!({ "op": "codename", "codename": body.codename })).await?;
    audit(&app, "remote.codename", format!("{id}: {}", body.codename)).await;
    Ok(no_store(axum::Json(device)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactoryResetBody {
    #[serde(default)]
    password: String,
    confirm: String,
}

/// `POST /peers/{id}/remote/factory-reset`: the node erases itself and returns to setup, free
/// to be provisioned by another admin. The password again, and ERASE.
pub async fn factory_reset(State(app): State<App>, peer: Option<Extension<Peer>>, _: Admin, Path(id): Path<String>, Json(body): Json<FactoryResetBody>) -> ApiResult<Response> {
    if body.confirm != "ERASE" {
        return Err(ApiError::field("confirm", "Type ERASE to confirm."));
    }
    auth::reconfirm(&app, client(peer), &body.password, "password").await?;
    admin::request(&app, &id, json!({ "op": "factory_reset" })).await?;
    audit(&app, "remote.factory_reset", id).await;
    Ok(no_store(StatusCode::ACCEPTED))
}

/// `PUT /peers/{id}/remote/radio/bands/{band}`
pub async fn radio_band(State(app): State<App>, _: Admin, Path((id, band)): Path<(String, String)>, Json(config): Json<Value>) -> ApiResult<Response> {
    crate::api::radio_bands::check_remote(&app, &band, &config).await?;
    let view = admin::request(&app, &id, json!({ "op": "radio", "band": band, "config": config })).await?;
    audit(&app, "remote.radio", format!("{id}: {band}")).await;
    Ok(no_store(axum::Json(view)))
}

/// `PATCH /peers/{id}/remote/ptt`
pub async fn ptt(State(app): State<App>, _: Admin, Path(id): Path<String>, Json(settings): Json<Value>) -> ApiResult<Response> {
    let settings = admin::request(&app, &id, json!({ "op": "ptt", "settings": settings })).await?;
    audit(&app, "remote.ptt", id).await;
    Ok(no_store(axum::Json(settings)))
}

/// `PUT /peers/{id}/remote/vpn/uplink`: the node takes internet from a gateway node, or stops.
pub async fn uplink(State(app): State<App>, _: Admin, Path(id): Path<String>, Json(uplink): Json<Value>) -> ApiResult<Response> {
    let view = admin::request(&app, &id, json!({ "op": "uplink", "uplink": uplink })).await?;
    audit(&app, "remote.uplink", format!("{id}: {}", if view["enabled"] == true { "on" } else { "off" })).await;
    Ok(no_store(axum::Json(view)))
}

/// `PUT /peers/{id}/remote/vpn/gateway`: the node shares its internet with the mesh, or stops.
pub async fn gateway(State(app): State<App>, _: Admin, Path(id): Path<String>, Json(gateway): Json<Value>) -> ApiResult<Response> {
    let view = admin::request(&app, &id, json!({ "op": "gateway", "gateway": gateway })).await?;
    audit(&app, "remote.gateway", format!("{id}: {}", if view["enabled"] == true { "on" } else { "off" })).await;
    Ok(no_store(axum::Json(view)))
}

/* ── hub updates over the mesh ── */

/// A hub package on the admin, gzipped for the radio.
#[derive(Clone, Debug, serde::Serialize, Deserialize)]
struct UpdatePackage {
    id: String,
    version: String,
    signed: bool,
    /// The package's size, and what goes over the radio.
    size_bytes: u32,
    packed_bytes: u32,
    sha256: String,
}

/// Packages kept for sending: the newest few.
const KEEP_PACKAGES: usize = 3;
/// A transfer gives up after the node is silent this long; started again, it resumes.
const SILENT_LIMIT: Duration = Duration::from_secs(15 * 60);
/// How long the node may take to come back with the new hub.
const RESTART_LIMIT: Duration = Duration::from_secs(5 * 60);

fn outgoing_dir(app: &App) -> std::path::PathBuf {
    app.config.state_dir.join("outgoing")
}

fn load_package(app: &App, id: &str) -> Option<(UpdatePackage, crate::remote::transfer::Outgoing)> {
    if id.len() != 16 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let dir = outgoing_dir(app);
    let about: UpdatePackage = serde_json::from_slice(&std::fs::read(dir.join(format!("{id}.json"))).ok()?).ok()?;
    let mut sha256 = [0u8; 32];
    for (at, byte) in sha256.iter_mut().enumerate() {
        *byte = u8::from_str_radix(about.sha256.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    let outgoing = crate::remote::transfer::Outgoing {
        id: sha256[..8].try_into().ok()?,
        path: dir.join(format!("{id}.gz")),
        size: about.packed_bytes,
        unpacked: about.size_bytes,
        sha256,
    };
    Some((about, outgoing))
}

/// `POST /remote/packages`: multipart `file`, `password`. Checks a hub package and keeps it,
/// gzipped, for `POST /remote/jobs` `node_update` to send to nodes.
pub async fn upload_package(State(app): State<App>, peer: Option<Extension<Peer>>, _: Admin, headers: HeaderMap, body: axum::body::Body) -> ApiResult<Response> {
    let form = crate::plugins::upload::read(&app.config.state_dir, &headers, body).await?;
    let file = form.file.ok_or_else(|| ApiError::field("file", "Choose a hub package."))?;
    auth::reconfirm(&app, client(peer), form.password.as_deref().unwrap_or_default(), "password").await?;
    if !crate::provision::is_admin_device(&app).await {
        return Err(ApiError::forbidden("not_admin_device", "Only the Kaonic Admin device can update other nodes."));
    }
    let checked = app.plugins().installer.check(file.path()).await.map_err(super::plugins::error)?;
    if checked.manifest.id != "kaonic-hub" {
        return Err(ApiError::field("file", format!("This is the package of {}, not of the hub.", checked.manifest.id)));
    }
    let (source, dir) = (file.path().to_owned(), outgoing_dir(&app));
    let outgoing = tokio::task::spawn_blocking(move || crate::remote::transfer::pack(&source, &dir))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|error| ApiError::field("file", format!("This package cannot be prepared for the radio: {error}.")))?;
    drop(file);
    let about = UpdatePackage {
        id: crate::remote::transfer::id_hex(&outgoing.id),
        version: checked.manifest.version.to_string(),
        signed: checked.signed,
        size_bytes: outgoing.unpacked,
        packed_bytes: outgoing.size,
        sha256: crate::random::hex(&outgoing.sha256),
    };
    let dir = outgoing_dir(&app);
    std::fs::write(dir.join(format!("{}.json", about.id)), serde_json::to_vec(&about)?).map_err(|_| ApiError::internal())?;
    // The newest few stay, for nodes still to update.
    if let Ok(entries) = std::fs::read_dir(&dir) {
        let mut kept: Vec<(std::time::SystemTime, String)> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                let id = name.strip_suffix(".json")?.to_owned();
                Some((entry.metadata().ok()?.modified().ok()?, id))
            })
            .collect();
        kept.sort();
        for (_, id) in kept.iter().rev().skip(KEEP_PACKAGES) {
            let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
            let _ = std::fs::remove_file(dir.join(format!("{id}.gz")));
        }
    }
    audit(&app, "remote.package", format!("hub {} ({} bytes over the radio)", about.version, about.packed_bytes)).await;
    Ok(no_store(axum::Json(about)))
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_000_000.0)
}

fn duration_text(secs: f64) -> String {
    match secs as u64 {
        0..60 => "under a minute".into(),
        60..3600 => format!("about {} min", (secs / 60.0).round() as u64),
        _ => format!("about {:.1} h", secs / 3600.0),
    }
}

/// Sends the package to the node, has it installed and waits for the node to run it.
async fn update_node(app: &App, job: &jobs::Job, about: &UpdatePackage, outgoing: &crate::remote::transfer::Outgoing, allow_downgrade: bool) -> Result<Value, (String, String)> {
    use crate::remote::transfer::{Outcome, push};
    let node = job.node_id.clone().unwrap_or_default();
    admin::reachable(app, &node).await.map_err(|error| (error.code.to_owned(), error.message))?;
    let mut job = jobs::progress(app, job, 0.0, "Starting the transfer");
    let total = u64::from(about.packed_bytes);
    let mut last_report = Instant::now() - Duration::from_secs(10);
    let id = job.id.clone();
    let outcome = push(app, &node, outgoing, &|| jobs::is_cancelled_id(&id), SILENT_LIMIT, &mut |progress| {
        if last_report.elapsed() < Duration::from_secs(2) {
            return;
        }
        last_report = Instant::now();
        let left = total.saturating_sub(progress.sent_bytes);
        let detail = if progress.rate_bytes_per_sec >= 1.0 {
            format!("Sending {} of {} · {:.1} KB/s · {} left", megabytes(progress.sent_bytes), megabytes(total), progress.rate_bytes_per_sec / 1000.0, duration_text(left as f64 / progress.rate_bytes_per_sec))
        } else {
            format!("Sending {} of {}", megabytes(progress.sent_bytes), megabytes(total))
        };
        job = jobs::progress(app, &job, 0.9 * progress.sent_bytes as f32 / total.max(1) as f32, &detail);
    })
    .await;
    match outcome {
        Outcome::Ready => {}
        Outcome::Cancelled => return Err(("cancelled".into(), String::new())),
        Outcome::Failed(why) => return Err(("transfer_failed".into(), why)),
    }
    let job = jobs::progress(app, &job, 0.9, &format!("Installing hub {} on the node", about.version));
    let started = admin::request(app, &node, json!({ "op": "update", "transfer": about.id, "allow_downgrade": allow_downgrade }))
        .await
        .map_err(|error| (error.code.to_owned(), error.message))?;
    let job = jobs::progress(app, &job, 0.95, &format!("Waiting for the node to come back with hub {}", about.version));
    let deadline = Instant::now() + RESTART_LIMIT;
    // The node restarts its hub: its link drops and comes back.
    tokio::time::sleep(Duration::from_secs(15)).await;
    loop {
        if let Ok(info) = admin::request(app, &node, json!({ "op": "info" })).await {
            let running = info["device"]["versions"]["hub"].as_str().unwrap_or_default().to_owned();
            if running == about.version {
                return Ok(json!({ "version": running, "install": started }));
            }
        }
        if Instant::now() >= deadline {
            let _ = job;
            return Err(("not_running".into(), format!("The node did not come back with hub {} in time. If the new hub did not start, the node went back to the old one.", about.version)));
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::enum_variant_names)]
pub enum JobsInput {
    /// Sends the hub package uploaded with `POST /remote/packages` to each node and installs it.
    NodeUpdate {
        node_ids: Vec<String>,
        package: String,
        #[serde(default)]
        allow_downgrade: bool,
    },
    NodeRestart { node_ids: Vec<String> },
    NodeRadio { node_ids: Vec<String>, band: String, config: Value },
    NodePtt { node_ids: Vec<String>, settings: Value },
}

/// `POST /remote/jobs`: one job per node, run one node at a time (the radio is shared and slow).
pub async fn start_jobs(State(app): State<App>, _: Admin, Json(input): Json<JobsInput>) -> ApiResult<Response> {
    let mut update = None;
    let (kind, node_ids, op) = match input {
        JobsInput::NodeUpdate { node_ids, package, allow_downgrade } => {
            let loaded = load_package(&app, &package).ok_or_else(|| ApiError::field("package", "Upload the hub package again."))?;
            update = Some((loaded, allow_downgrade));
            ("node_update", node_ids, json!({}))
        }
        JobsInput::NodeRestart { node_ids } => ("node_restart", node_ids, json!({ "op": "restart" })),
        JobsInput::NodeRadio { node_ids, band, config } => {
            crate::api::radio_bands::check_remote(&app, &band, &config).await?;
            ("node_radio", node_ids, json!({ "op": "radio", "band": band, "config": config }))
        }
        JobsInput::NodePtt { node_ids, settings } => ("node_ptt", node_ids, json!({ "op": "ptt", "settings": settings })),
    };
    if node_ids.is_empty() || node_ids.len() > 256 {
        return Err(ApiError::field("node_ids", "Pick 1 to 256 nodes."));
    }
    let mut unique = node_ids.clone();
    unique.sort();
    unique.dedup();
    if unique.len() != node_ids.len() {
        return Err(ApiError::field("node_ids", "A node is listed twice."));
    }
    if !crate::provision::is_admin_device(&app).await {
        return Err(ApiError::forbidden("not_admin_device", "Only the Kaonic Admin device can manage other nodes."));
    }
    let allowlist = crate::provision::allowlisted(&app).await;
    if let Some(stranger) = node_ids.iter().find(|id| !allowlist.contains(*id)) {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "not_whitelisted", format!("{stranger} is not in this network.")));
    }
    let queued = node_ids.iter().map(|id| jobs::queue(&app, kind, id)).collect::<ApiResult<Vec<_>>>()?;
    audit(&app, "remote.jobs", format!("{kind} on {} node(s)", queued.len())).await;
    let runner = (app.clone(), queued.clone());
    if let Some(((about, outgoing), allow_downgrade)) = update {
        // One node at a time: each transfer gets the share of the airtime to itself.
        tokio::spawn(async move {
            let (app, queued) = runner;
            for job in queued {
                if jobs::is_cancelled(&job) {
                    jobs::cancelled(&app, &job);
                    continue;
                }
                let node = job.node_id.clone().unwrap_or_default();
                match update_node(&app, &job, &about, &outgoing, allow_downgrade).await {
                    Ok(result) => {
                        jobs::finish(&app, &job, result);
                        audit(&app, "remote.update", format!("{node}: hub {}", about.version)).await;
                    }
                    Err((code, _)) if code == "cancelled" => {
                        jobs::cancelled(&app, &job);
                    }
                    Err((code, message)) => {
                        jobs::fail(&app, &job, &code, &message);
                        audit(&app, "remote.update", format!("{node}: hub {} failed: {message}", about.version)).await;
                    }
                }
            }
        });
        return Ok((StatusCode::ACCEPTED, no_store(axum::Json(json!({ "jobs": queued })))).into_response());
    }
    tokio::spawn(async move {
        let (app, queued) = runner;
        for job in queued {
            let node = job.node_id.clone().unwrap_or_default();
            let job = jobs::progress(&app, &job, 0.1, "Asking the node");
            match admin::request(&app, &node, op.clone()).await {
                Ok(result) => {
                    jobs::finish(&app, &job, result);
                }
                Err(error) => {
                    jobs::fail(&app, &job, error.code, &error.message);
                }
            }
        }
    });
    Ok((StatusCode::ACCEPTED, no_store(axum::Json(json!({ "jobs": queued })))).into_response())
}

/* ── the shell ── */

struct Ticket {
    peer: String,
    /// The session that asked for it: only that session may use it.
    token_hash: Vec<u8>,
    expires: Instant,
}

static TICKETS: LazyLock<Mutex<HashMap<String, Ticket>>> = LazyLock::new(Default::default);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketBody {
    #[serde(default)]
    password: String,
}

/// `POST /peers/{id}/remote/shell/ticket`: the password again, for a one-time ticket that opens
/// the shell's socket (a WebSocket carries no CSRF header, so the ticket stands in for it).
pub async fn shell_ticket(State(app): State<App>, peer: Option<Extension<Peer>>, Admin(caller): Admin, Path(id): Path<String>, Json(body): Json<TicketBody>) -> ApiResult<Response> {
    auth::reconfirm(&app, client(peer), &body.password, "password").await?;
    admin::reachable(&app, &id).await?;
    let ticket = crate::random::hex(&crate::random::bytes::<16>()?);
    {
        let mut tickets = TICKETS.lock().expect("tickets lock");
        tickets.retain(|_, ticket| ticket.expires > Instant::now());
        if tickets.len() >= 16 {
            return Err(ApiError::rate_limited(TICKET_LIFE.as_secs()));
        }
        tickets.insert(ticket.clone(), Ticket { peer: id.clone(), token_hash: caller.token_hash, expires: Instant::now() + TICKET_LIFE });
    }
    Ok(no_store(axum::Json(json!({ "ticket": ticket, "expires_in_secs": TICKET_LIFE.as_secs() }))))
}

#[derive(Deserialize)]
pub struct ShellQuery {
    ticket: String,
    cols: Option<u16>,
    rows: Option<u16>,
}

/// `GET /peers/{id}/remote/shell?ticket=…`: the shell's WebSocket.
pub async fn shell(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, Query(query): Query<ShellQuery>, upgrade: WebSocketUpgrade) -> ApiResult<Response> {
    // Browsers do not apply CORS to WebSockets: this check is what stops another site.
    auth::check_origin(&headers)?;
    if headers.get(axum::http::header::ORIGIN).is_none() && !app.config.dev {
        return Err(ApiError::forbidden("forbidden", "Open the shell from the device's own page."));
    }
    let caller = auth::current(&app, &headers).await?.ok_or_else(|| ApiError::unauthenticated("Sign in to continue."))?;
    if caller.role != auth::Role::Admin {
        return Err(ApiError::forbidden("forbidden", "Only the admin can open a shell."));
    }
    let ticket = TICKETS.lock().expect("tickets lock").remove(&query.ticket);
    let valid = ticket.is_some_and(|ticket| ticket.peer == id && ticket.token_hash == caller.token_hash && ticket.expires > Instant::now());
    if !valid {
        return Err(ApiError::forbidden("ticket_invalid", "Confirm your password to open a shell."));
    }
    admin::reachable(&app, &id).await?;
    let (cols, rows) = (query.cols.unwrap_or(80).clamp(10, 500), query.rows.unwrap_or(24).clamp(2, 500));
    Ok(upgrade.max_message_size(4096).on_upgrade(move |socket| admin::shell(app, id, caller, socket, cols, rows)))
}
