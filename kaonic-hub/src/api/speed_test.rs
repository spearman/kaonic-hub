//! `POST /peers/{peer_id}/speed-test`: a speed test between this admin device and one of its
//! nodes (`crate::speedtest`), run as a job.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use tokio::sync::watch;

use super::{Json, jobs, no_store};
use crate::app::App;
use crate::auth::Admin;
use crate::error::ApiResult;
use crate::speedtest::{client, reason_text, stop_with};

const CANCEL_CHECK: Duration = Duration::from_millis(200);

/// Answers 202 with the job once the node agreed; the job's `result` fills in as it runs.
pub async fn start(State(app): State<App>, _: Admin, Path(peer): Path<String>, Json(request): Json<client::Request>) -> ApiResult<Response> {
    let prepared = client::prepare(&app, &peer, request).await?;
    let (mode, duration) = (prepared.plan.mode, prepared.plan.duration_s);
    let job = jobs::queue(&app, "speed_test", &peer)?;
    let job = jobs::progress(&app, &job, 0.0, "Starting");
    {
        let (now, detail) = (crate::clock::now(), format!("{peer}: {} for {duration} s", mode.name()));
        let _ = app.store.call(move |c| kaonic_store::audit::record(c, now, "admin", "remote.speed_test", &detail)).await;
    }
    let running = job.clone();
    tokio::spawn(async move {
        let stop = Arc::new(watch::channel(None).0);
        // A cancelled job stops the test.
        let (watcher, id) = (stop.clone(), running.id.clone());
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watcher.closed() => return,
                    _ = tokio::time::sleep(CANCEL_CHECK) => {}
                }
                if jobs::is_cancelled_id(&id) {
                    stop_with(&watcher, "cancelled");
                    return;
                }
            }
        });
        let progress_app = app.clone();
        let progress_job = running.clone();
        let (result, stopped) = client::run(prepared, stop, |done, detail, partial| {
            jobs::progress_with(&progress_app, &progress_job, done, &detail, partial);
        })
        .await;
        let job = jobs::progress_with(&app, &running, 1.0, "Done", result.clone());
        match stopped {
            None => jobs::finish(&app, &job, result),
            Some("cancelled") => jobs::cancelled(&app, &job),
            Some(reason) => jobs::fail(&app, &job, "test_stopped", reason_text(reason)),
        };
    });
    Ok(no_store((StatusCode::ACCEPTED, axum::Json(job))))
}
