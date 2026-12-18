//! `POST /peers/{peer_id}/speed-test` through the real router: who may start a test and what
//! is checked before anything goes on the air.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use kaonic_hub::api::{BOOT_IDENTITY, Jobs};
use kaonic_hub::app::{App, Config, Inner};
use kaonic_hub::auth::{Limiter, Role};
use kaonic_hub::events::Bus;
use kaonic_hub::system::{Device, Metrics};
use kaonic_hub::wifi;
use kaonic_keystore::{Keystore, RawKey};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt;

fn app(name: &str) -> App {
    let dir = std::env::temp_dir().join(format!("kh-speedtest-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("webui")).unwrap();
    std::fs::write(dir.join("webui/index.html"), "<!doctype html>").unwrap();
    let store = kaonic_store::Store::open_in_memory().unwrap();
    let mut keystore = Keystore::create(dir.join("keystore"), &RawKey::generate().unwrap()).unwrap();
    keystore.get_or_generate(BOOT_IDENTITY, 64).unwrap();
    let keystore = Arc::new(Mutex::new(keystore));
    let bus = Bus::new();
    let wifi = wifi::start(Box::new(wifi::NullRadio), store.clone(), keystore.clone(), bus.clone(), "Kaonic /TEST/".into()).unwrap();
    App::new(Inner {
        config: Config {
            state_dir: dir.clone(),
            webui: kaonic_hub::web::Webui::Dir(dir.join("webui")),
            run_dir: dir.join("run"),
            dev: true,
            radio: "rf09_a".into(),
            setup_interfaces: vec!["br0".into()],
            plugins: Default::default(),
        },
        store,
        keystore,
        bus,
        limiter: Limiter::default(),
        argon: Semaphore::new(1),
        device: Device::new(&dir),
        metrics: Metrics::default(),
        wifi,
        jobs: Jobs::default(),
        ca_pem: std::sync::OnceLock::new(),
        mesh: None,
        provisioning: Default::default(),
        radio_stats: Default::default(),
        links: Default::default(),
        ptt_group: Default::default(),
        ptt: Default::default(),
        vpn: Default::default(),
        vpn_error: Default::default(),
        vpn_config: None,
        plugins: Default::default(),
        commd: None,
        sharing: Default::default(),
    })
}

/// A request with the session `(cookie, csrf)`, if any; the status and the JSON answer.
async fn post(router: &axum::Router, session: Option<&(String, String)>, path: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder().method("POST").uri(path).header(header::HOST, "192.168.10.1").header(header::CONTENT_TYPE, "application/json");
    if let Some((cookie, csrf)) = session {
        request = request.header(header::COOKIE, cookie).header("x-kaonic-csrf", csrf);
    }
    let response = router.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn session(app: &App, role: Role) -> (String, String) {
    let (cookie, csrf) = kaonic_hub::auth::start_session(app, role).await.unwrap();
    (cookie.to_str().unwrap().split(';').next().unwrap().to_owned(), csrf)
}

#[tokio::test]
async fn only_the_admin_of_the_admin_device_starts_a_valid_test() {
    let app = app("refusals");
    let router = kaonic_hub::router(app.clone());
    let (status, body) = post(&router, None, "/api/v1/setup", json!({ "mode": "member", "password": "correct-horse-1", "codename": "kaon7qjt" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let path = format!("/api/v1/peers/{}/speed-test", "ab".repeat(16));

    assert_eq!(post(&router, None, &path, json!({ "mode": "radio" })).await.0, StatusCode::UNAUTHORIZED);
    // It uses airtime: viewers may not.
    let viewer = session(&app, Role::Viewer).await;
    let (status, error) = post(&router, Some(&viewer), &path, json!({ "mode": "radio" })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")), "{error}");

    let admin = session(&app, Role::Admin).await;
    for (body, field) in [
        (json!({ "mode": "tcp", "duration_s": 31 }), "duration_s"),
        (json!({ "mode": "tcp", "duration_s": 0 }), "duration_s"),
        (json!({ "mode": "tcp", "rate_kbps": 100 }), "rate_kbps"),
        (json!({ "mode": "udp", "rate_kbps": 5001 }), "rate_kbps"),
    ] {
        let (status, error) = post(&router, Some(&admin), &path, body.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {error}");
        assert!(error["details"]["fields"][field].is_string(), "{body}: {error}");
    }
    for body in [json!({ "mode": "ip" }), json!({ "mode": "udp", "direction": "sideways" }), json!({ "mode": "udp", "size": 1 })] {
        assert_eq!(post(&router, Some(&admin), &path, body.clone()).await.0, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    // A valid test from a member device: only the Kaonic Admin tests its nodes.
    let (status, error) = post(&router, Some(&admin), &path, json!({ "mode": "udp", "direction": "both", "duration_s": 5, "rate_kbps": 64 })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
}
