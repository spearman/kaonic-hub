//! `GET /system/logs` and `GET /system/logs/download`: the device's event log, the newest
//! lines to read at a glance, or everything with the system report and the hub's recent
//! journal as one file for a support request. Peer identities are in it: admin only.

use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::no_store;
use crate::app::App;
use crate::auth::Admin;
use crate::error::{ApiError, ApiResult};

/// Journal lines of the hub in a download.
const JOURNAL_LINES: &str = "2000";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TailQuery {
    lines: Option<usize>,
}

pub async fn tail(State(_app): State<App>, _: Admin, Query(query): Query<TailQuery>) -> ApiResult<Response> {
    let count = query.lines.unwrap_or(100);
    if !(1..=1000).contains(&count) {
        return Err(ApiError::field("lines", "Use 1 to 1000."));
    }
    let lines = tokio::task::spawn_blocking(move || crate::eventlog::tail(count)).await.unwrap_or_default();
    Ok(no_store(axum::Json(serde_json::json!({ "lines": lines }))).into_response())
}

pub async fn download(State(app): State<App>, _: Admin) -> ApiResult<Response> {
    let mut text = super::report::report(&app).await;
    text.push_str("\nEvent log\n");
    text.push_str(&tokio::task::spawn_blocking(crate::eventlog::all).await.unwrap_or_default());
    text.push_str("\nHub journal (latest lines)\n");
    text.push_str(&journal().await);
    let name = format!("kaonic-logs-{}.txt", crate::clock::utc(crate::clock::now()).replace([' ', ':'], "-").trim_end_matches("-UTC"));
    let disposition = format!("attachment; filename=\"{name}\"");
    Ok(no_store(([(header::CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()), (header::CONTENT_DISPOSITION, disposition)], text)).into_response())
}

/// The hub's latest journal lines, or why there are none.
async fn journal() -> String {
    let run = tokio::process::Command::new("journalctl").args(["-u", "kaonic-hub", "-n", JOURNAL_LINES, "--no-pager", "-o", "short-iso"]).kill_on_drop(true).output();
    match tokio::time::timeout(std::time::Duration::from_secs(10), run).await {
        Ok(Ok(output)) if output.status.success() => String::from_utf8_lossy(&output.stdout).into_owned(),
        Ok(Ok(output)) => format!("(journalctl failed: {})\n", String::from_utf8_lossy(&output.stderr).trim()),
        Ok(Err(error)) => format!("(no journal: {error})\n"),
        Err(_) => "(journalctl did not answer in time)\n".to_owned(),
    }
}
