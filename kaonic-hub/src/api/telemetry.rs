//! `/system/telemetry`: a local recording of everything on the radio, started, stopped and
//! downloaded by the admin.

use std::time::Duration;

use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::no_store;
use crate::app::App;
use crate::auth::Admin;
use crate::error::{ApiError, ApiResult};
use crate::telemetry;

/// How often the state of the system is written while recording.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(5);

pub async fn status(_: Admin) -> ApiResult<Response> {
    Ok(no_store(axum::Json(telemetry::status())).into_response())
}

pub async fn start(State(app): State<App>, _: Admin) -> ApiResult<Response> {
    let run = telemetry::start().map_err(|error| match error.kind() {
        std::io::ErrorKind::AlreadyExists => ApiError::conflict("Telemetry is already recording."),
        _ => {
            log::warn!("telemetry: cannot start: {error}");
            ApiError::unavailable("telemetry_unavailable", "This device cannot record telemetry now.")
        }
    })?;
    log::info!("telemetry: recording");
    telemetry::event(|| json!({ "kind": "telemetry.start", "hub": env!("CARGO_PKG_VERSION") }));
    if let Some(mesh) = &app.mesh {
        mesh.traffic().set_tap(Some(Box::new(telemetry::tapped)));
    }
    let task_app = app.clone();
    tokio::spawn(async move {
        // The full report once, then the changing state.
        let report = super::report::report(&task_app).await;
        telemetry::snapshot(&json!({ "report": report, "state": state(&task_app).await }));
        loop {
            tokio::time::sleep(SNAPSHOT_EVERY).await;
            if !telemetry::running(run) {
                break;
            }
            telemetry::snapshot(&json!({ "state": state(&task_app).await }));
        }
        // Ended at a limit: the tap goes too, unless a new recording has taken it over.
        if let Some(mesh) = &task_app.mesh {
            mesh.traffic().clear_tap_unless(telemetry::on);
        }
    });
    Ok(no_store(axum::Json(telemetry::status())).into_response())
}

pub async fn stop(State(app): State<App>, _: Admin) -> ApiResult<Response> {
    telemetry::stop();
    if let Some(mesh) = &app.mesh {
        mesh.traffic().set_tap(None);
    }
    Ok(no_store(axum::Json(telemetry::status())).into_response())
}

pub async fn download(State(app): State<App>, _: Admin) -> ApiResult<Response> {
    let path = telemetry::file().ok_or_else(|| ApiError::not_found("Nothing has been recorded since this device started."))?;
    let bytes = tokio::fs::read(path).await.map_err(|_| ApiError::internal())?;
    let codename = crate::api::node_info(&app).await.map(|info| info.codename).unwrap_or_default();
    let codename: String = codename.chars().filter(char::is_ascii_alphanumeric).collect();
    let name = format!("kaonic-telemetry-{}-{}.ktl", if codename.is_empty() { "node" } else { &codename }, crate::clock::now());
    let mut response = no_store(([(header::CONTENT_TYPE, "application/octet-stream")], bytes)).into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

/// The device, its peers, the radio and push-to-talk as they are now.
async fn state(app: &App) -> serde_json::Value {
    let device = super::device::device_json(app).await.unwrap_or(serde_json::Value::Null);
    let (peers, radio) = match app.mesh.as_deref() {
        Some(mesh) => {
            let context = super::peers::context(app).await;
            let peers: Vec<_> = mesh.peers().iter().filter(|peer| peer.id != mesh.identity_hash()).map(|peer| super::peers::view(app, mesh, peer, &context)).collect();
            (serde_json::to_value(peers).unwrap_or_default(), serde_json::to_value(app.radio_stats.latest(mesh)).unwrap_or_default())
        }
        None => (serde_json::Value::Null, serde_json::Value::Null),
    };
    let ptt = app.ptt.get().map(|ptt| ptt.state());
    json!({ "device": device, "peers": peers, "radio": radio, "ptt": ptt, "adaptation": crate::adapt::view()["bands"] })
}
