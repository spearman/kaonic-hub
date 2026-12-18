//! The HTTP API through the real router, on an in-memory store and no Wi-Fi hardware.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use kaonic_hub::api::{BOOT_IDENTITY, Jobs};
use kaonic_hub::app::{App, Config, Inner};
use kaonic_hub::auth::Limiter;
use kaonic_hub::events::Bus;
use kaonic_hub::system::{Device, Metrics};
use kaonic_hub::wifi;
use kaonic_keystore::{Keystore, RawKey};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt;

struct Hub {
    app: App,
    router: axum::Router,
    cookie: Option<String>,
    csrf: Option<String>,
    _dir: std::path::PathBuf,
}

fn hub(name: &str) -> Hub {
    hub_with(name, None)
}

fn hub_with(name: &str, commd: Option<Arc<kaonic_mesh::commd::Commd>>) -> Hub {
    let dir = std::env::temp_dir().join(format!("kh-api-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("webui/assets")).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(
        dir.join("webui/index.html"),
        "<!doctype html><title>Kaonic</title>",
    )
    .unwrap();
    std::fs::write(dir.join("webui/assets/app-1234.js"), "console.log(1)").unwrap();

    let store = kaonic_store::Store::open_in_memory().unwrap();
    let mut keystore =
        Keystore::create(dir.join("keystore"), &RawKey::generate().unwrap()).unwrap();
    keystore.get_or_generate(BOOT_IDENTITY, 64).unwrap();
    let keystore = Arc::new(Mutex::new(keystore));
    let bus = Bus::new();
    let wifi = wifi::start(
        Box::new(wifi::NullRadio),
        store.clone(),
        keystore.clone(),
        bus.clone(),
        "Kaonic /TEST/".into(),
    )
    .unwrap();
    let app = App::new(Inner {
        config: Config {
            state_dir: dir.clone(),
            webui: kaonic_hub::web::Webui::Dir(dir.join("webui")),
            run_dir: dir.join("run"),
            dev: true,
            radio: "rf09_a".into(),
            setup_interfaces: vec!["br0".into(), "usb0".into()],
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
        commd,
        sharing: Default::default(),
    });
    Hub {
        app: app.clone(),
        router: kaonic_hub::router(app),
        cookie: None,
        csrf: None,
        _dir: dir,
    }
}

impl Hub {
    async fn send(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        csrf: bool,
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        self.send_with(method, path, body, csrf, &[]).await
    }

    /// `send` with more request headers.
    async fn send_with(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
        csrf: bool,
        headers: &[(header::HeaderName, &str)],
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "192.168.10.1");
        for (name, value) in headers {
            request = request.header(name, *value);
        }
        if let Some(cookie) = &self.cookie {
            request = request.header(header::COOKIE, cookie);
        }
        if csrf && let Some(token) = &self.csrf {
            request = request.header("x-kaonic-csrf", token);
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        if let Some(set) = parts.headers.get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap().to_owned();
            self.cookie = if pair.ends_with('=') {
                None
            } else {
                Some(pair)
            };
        }
        let bytes = body.collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if let Some(token) = value.get("csrf_token").and_then(Value::as_str) {
            self.csrf = Some(token.to_owned());
        }
        (parts.status, value, parts.headers)
    }

    async fn get(&mut self, path: &str) -> (StatusCode, Value) {
        let (status, value, _) = self.send("GET", path, None, false).await;
        (status, value)
    }

    async fn write(&mut self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let (status, value, _) = self.send(method, path, Some(body), true).await;
        (status, value)
    }

    /// A JSON write with `If-Match`.
    async fn write_if_match(&mut self, method: &str, path: &str, body: Value, if_match: &str) -> (StatusCode, Value) {
        let (status, value, _) = self.send_with(method, path, Some(body), true, &[(header::IF_MATCH, if_match)]).await;
        (status, value)
    }

    async fn set_up(&mut self) {
        let (status, body) = self
            .write(
                "POST",
                "/api/v1/setup",
                json!({ "mode": "member", "password": "correct-horse-1", "codename": "kaon7qjt" }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn setup_signs_in_once_and_only_once() {
    let mut hub = hub("setup");
    let (status, state) = hub.get("/api/v1/auth/state").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state,
        json!({ "setup_required": true, "password_set": false, "authenticated": false, "role": null, "csrf_token": null })
    );

    let (_, identity) = hub.get("/api/v1/setup/identity").await;
    assert_eq!(identity["identity_hash"].as_str().unwrap().len(), 32);
    assert_eq!(identity["public_identity"].as_str().unwrap().len(), 128);

    // Field errors come back per field, in the hub's field names.
    let (status, error) = hub.write("POST", "/api/v1/setup", json!({ "mode": "admin", "password": "password", "codename": "BAD", "seed_phrase": "short" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["code"], "validation_failed");
    let fields = error["details"]["fields"].as_object().unwrap();
    assert!(
        fields.contains_key("password")
            && fields.contains_key("codename")
            && fields.contains_key("seed_phrase")
    );

    // Unknown fields are refused, not ignored.
    let (status, _) = hub.write("POST", "/api/v1/setup", json!({ "mode": "member", "password": "correct-horse-1", "codename": "kaon7qjt", "admin": true })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    hub.set_up().await;
    let (_, state) = hub.get("/api/v1/auth/state").await;
    assert_eq!(
        (state["authenticated"].as_bool(), state["role"].as_str()),
        (Some(true), Some("admin"))
    );

    let (_, device) = hub.get("/api/v1/device").await;
    assert_eq!(device["codename"], "kaon7qjt");
    // A member keeps its boot identity.
    assert_eq!(device["identity_hash"], identity["identity_hash"]);

    let (status, _) = hub
        .write(
            "POST",
            "/api/v1/setup",
            json!({ "mode": "member", "password": "another-pass", "codename": "kaon7qjt" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        hub.get("/api/v1/setup/identity").await.0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn a_new_admin_gets_a_seed_phrase_that_gives_its_identity() {
    let mut hub = hub("phrase");
    let (status, list) = hub.get("/api/v1/setup/wordlist").await;
    assert_eq!((status, list.as_array().map(Vec::len)), (StatusCode::OK, Some(2048)));
    assert_eq!(hub.write("POST", "/api/v1/setup/seed-phrase", json!({ "words": 18 })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, phrase) = hub.write("POST", "/api/v1/setup/seed-phrase", json!({ "words": 12 })).await;
    assert_eq!(status, StatusCode::OK);
    let words: Vec<&str> = phrase["words"].as_array().unwrap().iter().map(|word| word.as_str().unwrap()).collect();
    assert_eq!(words.len(), 12);
    let (_, other) = hub.write("POST", "/api/v1/setup/seed-phrase", json!({ "words": 24 })).await;
    assert_eq!(other["words"].as_array().unwrap().len(), 24);

    // A mistyped word is named before anything slow runs; swapped words fail the checksum.
    let mut typo = words.clone();
    typo[4] = "notaword";
    let (status, error) = hub.write("POST", "/api/v1/setup/derive-identity", json!({ "seed_phrase": typo.join(" ") })).await;
    assert_eq!((status, error["details"]["fields"]["seed_phrase"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("Not on the word list: word 5.")));
    let typed = words.join("  ").to_uppercase();
    let (status, derived) = hub.write("POST", "/api/v1/setup/derive-identity", json!({ "seed_phrase": typed })).await;
    assert_eq!(status, StatusCode::OK, "{derived}");

    let (status, body) = hub.write("POST", "/api/v1/setup", json!({ "mode": "admin", "codename": "kaonadm1", "seed_phrase": words.join(" ") })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, device) = hub.get("/api/v1/device").await;
    assert_eq!(device["identity_hash"], derived["identity_hash"], "the words give the admin");
    // No more phrases once set up.
    assert_eq!(hub.write("POST", "/api/v1/setup/seed-phrase", json!({ "words": 12 })).await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn the_password_is_optional_and_can_be_turned_on_and_off() {
    let mut hub = hub("no-password");
    let (status, body) = hub.write("POST", "/api/v1/setup", json!({ "mode": "member", "codename": "kaon7qjt" })).await;
    assert_eq!((status, body["password_set"].as_bool()), (StatusCode::OK, Some(false)), "{body}");
    // Without a password, opening the UI signs in as admin, also after signing out.
    hub.write("POST", "/api/v1/auth/logout", json!({})).await;
    assert_eq!(hub.get("/api/v1/device").await.0, StatusCode::UNAUTHORIZED);
    let (_, state) = hub.get("/api/v1/auth/state").await;
    assert_eq!((state["authenticated"].as_bool(), state["role"].as_str()), (Some(true), Some("admin")));
    assert_eq!(hub.get("/api/v1/device").await.0, StatusCode::OK);
    // Writes still need the session's CSRF token.
    let (status, _, _) = hub.send("PUT", "/api/v1/device/codename", Some(json!({ "codename": "abcd1234" })), false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Turned on: every session ends and the UI asks for it.
    let (status, _) = hub.write("PUT", "/api/v1/auth/password", json!({ "new": "correct-horse-1" })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, state) = hub.get("/api/v1/auth/state").await;
    assert_eq!((state["authenticated"].as_bool(), state["password_set"].as_bool()), (Some(false), Some(true)));
    assert_eq!(hub.write("POST", "/api/v1/auth/login", json!({ "password": "correct-horse-1" })).await.0, StatusCode::OK);

    // Turning it off needs the current one.
    let (status, error) = hub.write("PUT", "/api/v1/auth/password", json!({ "new": null })).await;
    assert_eq!((status, error["details"]["fields"]["current"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("Wrong password.")));
    let (status, _) = hub.write("PUT", "/api/v1/auth/password", json!({ "current": "correct-horse-1", "new": null })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, state) = hub.get("/api/v1/auth/state").await;
    assert_eq!((state["authenticated"].as_bool(), state["password_set"].as_bool()), (Some(true), Some(false)));
}

#[tokio::test]
async fn the_api_answers_only_requests_addressed_to_the_device() {
    let mut hub = hub("host");
    hub.write("POST", "/api/v1/setup", json!({ "mode": "member", "codename": "kaon7qjt" })).await;
    // A page that pointed its own name at the device (DNS rebinding) gets no session.
    let request = Request::builder().uri("/api/v1/auth/state").header(header::HOST, "evil.example").body(Body::empty()).unwrap();
    let response = hub.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let request = Request::builder().uri("/api/v1/auth/state").header(header::HOST, "kaonic.local").body(Body::empty()).unwrap();
    assert_eq!(hub.router.clone().oneshot(request).await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn writes_need_the_csrf_token_and_a_same_origin() {
    let mut hub = hub("csrf");
    hub.set_up().await;

    let (status, error, _) = hub
        .send(
            "PUT",
            "/api/v1/device/codename",
            Some(json!({ "codename": "abcd1234" })),
            false,
        )
        .await;
    assert_eq!(
        (status, error["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf_failed"))
    );

    let request = Request::builder()
        .method("PUT")
        .uri("/api/v1/device/codename")
        .header(header::HOST, "192.168.10.1")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::COOKIE, hub.cookie.clone().unwrap())
        .header("x-kaonic-csrf", hub.csrf.clone().unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "codename": "abcd1234" }).to_string()))
        .unwrap();
    assert_eq!(
        hub.router.clone().oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let (status, device) = hub
        .write(
            "PUT",
            "/api/v1/device/codename",
            json!({ "codename": "abcd1234" }),
        )
        .await;
    assert_eq!(
        (status, device["codename"].as_str()),
        (StatusCode::OK, Some("abcd1234"))
    );
}

#[tokio::test]
async fn logout_ends_the_session_and_login_is_throttled() {
    let mut hub = hub("login");
    hub.set_up().await;
    let (status, _) = hub.write("POST", "/api/v1/auth/logout", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(hub.get("/api/v1/device").await.0, StatusCode::UNAUTHORIZED);

    for _ in 0..5 {
        let (status, error) = hub
            .write(
                "POST",
                "/api/v1/auth/login",
                json!({ "password": "wrong-password" }),
            )
            .await;
        assert_eq!(
            (status, error["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("unauthenticated"))
        );
    }
    // The sixth wrong one still counts; then even the right password must wait.
    hub.write(
        "POST",
        "/api/v1/auth/login",
        json!({ "password": "wrong-password" }),
    )
    .await;
    let (status, error, headers) = hub
        .send(
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "password": "correct-horse-1" })),
            true,
        )
        .await;
    assert_eq!(
        (status, error["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited"))
    );
    assert!(headers.contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn a_wrong_password_for_a_dangerous_action_is_a_field_error() {
    let mut hub = hub("reset");
    hub.set_up().await;
    let (status, error) = hub
        .write(
            "POST",
            "/api/v1/device/factory-reset",
            json!({ "password": "not-it" }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["details"]["fields"]["password"], "Wrong password.");
    // Still signed in.
    assert_eq!(hub.get("/api/v1/device").await.0, StatusCode::OK);
}

#[tokio::test]
async fn wifi_networks_are_saved_without_ever_returning_their_password() {
    let mut hub = hub("wifi");
    hub.set_up().await;
    let (status, wifi) = hub
        .write(
            "POST",
            "/api/v1/network/wifi/networks",
            json!({ "ssid": "Office", "password": "office-password" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{wifi}");
    assert_eq!(wifi["saved"][0]["ssid"], "Office");
    assert!(!wifi.to_string().contains("office-password"));

    let (status, error) = hub
        .write(
            "POST",
            "/api/v1/network/wifi/networks",
            json!({ "ssid": "Short", "password": "short" }),
        )
        .await;
    assert_eq!(
        (status, error["details"]["fields"]["password"].is_string()),
        (StatusCode::UNPROCESSABLE_ENTITY, true)
    );

    let (status, wifi) = hub
        .write(
            "PATCH",
            "/api/v1/network/wifi/networks/Office",
            json!({ "auto_connect": false }),
        )
        .await;
    assert_eq!(
        (status, wifi["saved"][0]["auto_connect"].as_bool()),
        (StatusCode::OK, Some(false))
    );

    // The hotspot password is shown to the admin who set it.
    let (_, wifi) = hub
        .write(
            "PUT",
            "/api/v1/network/wifi/hotspot",
            json!({ "ssid": "Field HQ", "password": "hotspot-pass" }),
        )
        .await;
    assert_eq!(
        (
            wifi["hotspot"]["password"].as_str(),
            wifi["hotspot"]["open"].as_bool()
        ),
        (Some("hotspot-pass"), Some(false))
    );

    let (status, _) = hub
        .write("DELETE", "/api/v1/network/wifi/networks/Office", json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        hub.write("DELETE", "/api/v1/network/wifi/networks/Office", json!({}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // No client: scanning is refused with a reason, and the network shows the client off.
    let (status, error) = hub
        .write("POST", "/api/v1/network/wifi/scan", json!({}))
        .await;
    assert_eq!(
        (status, error["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_running"))
    );
    let (_, network) = hub.get("/api/v1/network").await;
    assert_eq!(network["sources"][0]["id"], "wifi_client");
}

#[tokio::test]
async fn the_ui_is_served_with_its_headers_and_unknown_api_paths_answer_in_json() {
    let mut hub = hub("web");
    let (status, _, headers) = hub.send("GET", "/nodes/abc", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
    assert!(
        headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );

    let (_, _, headers) = hub.send("GET", "/assets/app-1234.js", None, false).await;
    assert!(
        headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert_eq!(
        hub.send("GET", "/assets/missing.js", None, false).await.0,
        StatusCode::NOT_FOUND
    );

    let (status, error) = hub.get("/api/v1/no-such-thing").await;
    assert_eq!(
        (status, error["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );

    // A plugin page opened directly still runs in an opaque origin, never as the hub.
    let (_, _, headers) = hub.send("GET", "/apps/evil/", None, false).await;
    assert!(
        headers
            .get_all("content-security-policy")
            .iter()
            .any(|value| value.to_str().unwrap().starts_with("sandbox "))
    );
}

#[tokio::test]
async fn the_vpn_capture_needs_the_vpn_and_forwarding_rules_are_kept_without_it() {
    let mut hub = hub("vpn-capture");
    hub.set_up().await;
    let routes = ["/api/v1/vpn/capture", "/api/v1/vpn/capture/packets", "/api/v1/vpn/capture.pcap"];
    // This test hub has no VPN: an admin is told so.
    for path in routes {
        assert_eq!(hub.get(path).await.0, StatusCode::SERVICE_UNAVAILABLE, "{path}");
    }
    assert_eq!(hub.write("POST", "/api/v1/vpn/capture", json!({})).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hub.write("POST", "/api/v1/vpn/capture/stop", json!({})).await.0, StatusCode::SERVICE_UNAVAILABLE);

    // Out of the box every multicast group and broadcast is forwarded; ATAK alone is there to
    // be picked instead, and no rules at all turns it off.
    let (status, state) = hub.get("/api/v1/vpn/forward").await;
    assert_eq!(status, StatusCode::OK, "{state}");
    assert_eq!((&state["active"], state["presets"][0]["id"].as_str(), state["presets"][1]["id"].as_str()), (&json!(false), Some("default"), Some("atak")));
    assert_eq!((state["rules"][0]["name"].as_str(), state["rules"][0]["address"].as_str(), state["rules"][1]["address"].as_str(), state["rules"].as_array().map(Vec::len)), (Some("multicast"), Some("224.0.0.0/4"), Some("255.255.255.255"), Some(2)));
    let (status, off) = hub.write("PUT", "/api/v1/vpn/forward", json!({ "rules": [] })).await;
    assert_eq!((status, &off["rules"]), (StatusCode::OK, &json!([])), "{off}");
    assert_eq!(hub.get("/api/v1/vpn/forward").await.1["rules"], json!([]), "turned off stays off");
    // The preset's rules are taken as they are, and kept (this test hub runs no VPN).
    let (status, state) = hub.write("PUT", "/api/v1/vpn/forward", json!({ "rules": state["presets"][1]["rules"] })).await;
    assert_eq!(status, StatusCode::OK, "{state}");
    let (_, state) = hub.get("/api/v1/vpn/forward").await;
    assert_eq!(state["rules"].as_array().map(Vec::len), Some(2));
    assert_eq!((state["rules"][0]["name"].as_str(), state["rules"][0]["address"].as_str(), &state["rules"][0]["port"]), (Some("atak-sa"), Some("239.2.3.1"), &json!(6969)));
    assert_eq!(state["rules"][1]["counters"]["to_mesh_packets"], json!(0));
    // A rule that is not multicast or broadcast is refused, and the stored rules stay.
    let (status, error) = hub.write("PUT", "/api/v1/vpn/forward", json!({ "rules": [{ "name": "dns", "address": "8.8.8.8", "port": 53 }] })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    assert!(error["details"]["fields"]["address"].as_str().is_some_and(|message| message.starts_with("Rule 1 (dns)")), "{error}");
    assert_eq!(hub.get("/api/v1/vpn/forward").await.1["rules"].as_array().map(Vec::len), Some(2));

    // Signed out, nothing.
    hub.cookie = None;
    for path in routes.into_iter().chain(["/api/v1/vpn/forward"]) {
        assert_eq!(hub.get(path).await.0, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(hub.write("PUT", "/api/v1/vpn/forward", json!({ "rules": [] })).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ping_is_only_for_addresses_on_the_mesh() {
    let mut hub = hub("vpn-ping");
    hub.set_up().await;
    let (status, error) = hub.write("POST", "/api/v1/vpn/ping", json!({ "address": "8.8.8.8" })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("not_on_mesh")), "{error}");
    assert!(error["details"]["fields"]["address"].is_string(), "{error}");
    let (status, error) = hub.write("POST", "/api/v1/vpn/ping", json!({ "address": "10.77.1.2", "count": 11 })).await;
    assert_eq!((status, error["details"]["fields"]["count"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("Use 1 to 10.")), "{error}");
    let (status, _) = hub.write("POST", "/api/v1/vpn/ping", json!({ "address": "nope" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // A tunnel address is accepted; this test hub runs no VPN to send it on.
    let (status, error) = hub.write("POST", "/api/v1/vpn/ping", json!({ "address": "10.77.1.2" })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("vpn_unavailable")), "{error}");
    hub.cookie = None;
    assert_eq!(hub.write("POST", "/api/v1/vpn/ping", json!({ "address": "10.77.1.2" })).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn remote_management_is_for_the_admin_device_and_the_shell_needs_the_password_again() {
    let mut hub = hub("remote");
    hub.set_up().await;
    let node = "ab".repeat(16);
    // A member device manages no other node.
    let (status, error) = hub.write("POST", "/api/v1/remote/jobs", json!({ "kind": "node_restart", "node_ids": [node] })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
    let (status, error) = hub.get(&format!("/api/v1/peers/{node}/remote/device")).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
    let (status, _) = hub.write("PUT", &format!("/api/v1/peers/{node}/remote/codename"), json!({ "codename": "abcd1234" })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Only known operations, with their exact fields.
    let (status, _) = hub.write("POST", "/api/v1/remote/jobs", json!({ "kind": "node_shell", "node_ids": [node], "command": "id" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = hub.write("POST", "/api/v1/remote/jobs", json!({ "kind": "node_restart", "node_ids": [] })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // The shell ticket needs the password; a wrong one is a field error.
    let ticket = format!("/api/v1/peers/{node}/remote/shell/ticket");
    let (status, error) = hub.write("POST", &ticket, json!({ "password": "wrong-password" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    // The right password still finds no node to open a shell on: this device is no admin.
    let (status, error) = hub.write("POST", &ticket, json!({ "password": "correct-horse-1" })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
    // A node's factory reset: ERASE and the password again, and only from the admin device.
    let reset = format!("/api/v1/peers/{node}/remote/factory-reset");
    let (status, error) = hub.write("POST", &reset, json!({ "password": "correct-horse-1", "confirm": "erase" })).await;
    assert_eq!((status, error["details"]["fields"]["confirm"].is_string()), (StatusCode::UNPROCESSABLE_ENTITY, true), "{error}");
    let (status, _) = hub.write("POST", &reset, json!({ "password": "wrong-password", "confirm": "ERASE" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, error) = hub.write("POST", &reset, json!({ "password": "correct-horse-1", "confirm": "ERASE" })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
    // The socket itself needs a ticket (the request is no upgrade here, so only the checks before it run).
    let (status, _) = hub.get(&format!("/api/v1/peers/{node}/remote/shell?ticket=00")).await;
    assert!(status.is_client_error(), "{status}");
    hub.cookie = None;
    let (status, _) = hub.write("POST", "/api/v1/remote/jobs", json!({ "kind": "node_restart", "node_ids": [node] })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A valid uImage header around `payload`, as `mkimage` writes for an ARM Linux kernel.
fn uimage(name: &str, payload: &[u8]) -> Vec<u8> {
    use kaonic_hub::boot::crc32;
    let mut header = vec![0u8; 64];
    header[0..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
    header[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    header[24..28].copy_from_slice(&crc32(payload).to_be_bytes());
    header[28] = 5;
    header[29] = 2;
    header[30] = 2;
    header[32..32 + name.len()].copy_from_slice(name.as_bytes());
    let crc = crc32(&header);
    header[4..8].copy_from_slice(&crc.to_be_bytes());
    [header, payload.to_vec()].concat()
}

#[tokio::test]
async fn kernel_uploads_are_checked_and_boot_changes_need_the_password_and_a_bootable_slot() {
    let mut hub = hub("boot");
    hub.set_up().await;
    // Off the board (dry run) the slots are unknown, but the state answers.
    let (status, state) = hub.get("/api/v1/system/boot").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["dry_run"], json!(true));

    let upload = |hub: &Hub, bytes: Vec<u8>, kind: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/v1/system/boot/kernel/upload?kind={kind}"))
            .header(header::HOST, "192.168.10.1")
            .header(header::COOKIE, hub.cookie.clone().unwrap())
            .header("x-kaonic-csrf", hub.csrf.clone().unwrap())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(bytes))
            .unwrap()
    };
    let garbage = hub.router.clone().oneshot(upload(&hub, b"definitely not a kernel image, just text padding it past 64 bytes".to_vec(), "kernel")).await.unwrap();
    assert_eq!(garbage.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let good = hub.router.clone().oneshot(upload(&hub, uimage("Linux-6.6.129-test", b"zImage"), "kernel")).await.unwrap();
    assert_eq!(good.status(), StatusCode::OK);
    let info: Value = serde_json::from_slice(&good.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(info["version"], json!("6.6.129-test"));
    let (_, staged) = hub.get("/api/v1/system/boot/kernel/staged").await;
    assert_eq!(staged["kernel"]["info"]["format"], json!("uimage"));

    // The password again, then a slot with a system.
    let (status, _) = hub.write("PUT", "/api/v1/system/boot/next", json!({ "slot": "b", "mode": "once", "password": "wrong-password-1" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, body) = hub.write("PUT", "/api/v1/system/boot/next", json!({ "slot": "b", "mode": "once", "password": "correct-horse-1" })).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::CONFLICT, Some("slot_not_bootable")));
    assert_eq!(hub.write("PUT", "/api/v1/system/boot/next", json!({ "slot": "c", "mode": "once", "password": "x" })).await.0, StatusCode::UNPROCESSABLE_ENTITY);

    // Discarding clears what was uploaded; signed out, nothing.
    assert_eq!(hub.send("DELETE", "/api/v1/system/boot/kernel/staged", None, true).await.0, StatusCode::NO_CONTENT);
    let (_, staged) = hub.get("/api/v1/system/boot/kernel/staged").await;
    assert_eq!(staged["kernel"], Value::Null);
    hub.cookie = None;
    assert_eq!(hub.get("/api/v1/system/boot").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_forgotten_password_reset_needs_the_serial_over_usb_and_wrong_guesses_are_throttled() {
    let mut hub = hub("forgot");
    assert_eq!(hub.get("/api/v1/auth/forgot").await.1["set_up"], false);
    hub.set_up().await;
    std::fs::create_dir_all(hub._dir.join("etc/kaonic")).unwrap();
    std::fs::write(hub._dir.join("etc/kaonic/kaonic_serial"), "K1S-30-004217\n").unwrap();
    // Signed out, as someone who forgot the password.
    hub.cookie = None;
    hub.csrf = None;
    let (status, methods) = hub.get("/api/v1/auth/forgot").await;
    assert_eq!(status, StatusCode::OK);
    // The test hub runs in dev mode, where every connection counts as USB; a member has no seed.
    assert_eq!((methods["usb"].clone(), methods["seed"].clone()), (json!(true), json!(false)));

    let reset = |method: &str, serial: &str, confirm: &str| json!({ "method": method, "serial": serial, "confirm": confirm });
    let (status, error) = hub.write("POST", "/api/v1/auth/forgot/factory-reset", json!({ "method": "seed", "seed_phrase": "a long admin seed", "confirm": "ERASE" })).await;
    assert_eq!((status, error["code"].clone()), (StatusCode::FORBIDDEN, json!("seed_unavailable")));
    let (status, error) = hub.write("POST", "/api/v1/auth/forgot/factory-reset", reset("usb", "K1S-30-004217", "erase")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(error["details"]["fields"]["confirm"].is_string());

    // Wrong serials count like wrong passwords.
    let mut throttled = false;
    for _ in 0..8 {
        let (status, _) = hub.write("POST", "/api/v1/auth/forgot/factory-reset", reset("usb", "K1S-00-000000", "ERASE")).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            throttled = true;
            break;
        }
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(throttled, "wrong serials are never throttled");

    // Once throttled, even the right serial waits.
    let (status, _) = hub.write("POST", "/api/v1/auth/forgot/factory-reset", reset("usb", "K1S-30-004217", "ERASE")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // On another device, the right serial erases (in dev mode the hub only logs it).
    let mut other = crate::hub("forgot-ok");
    other.set_up().await;
    std::fs::create_dir_all(other._dir.join("etc/kaonic")).unwrap();
    std::fs::write(other._dir.join("etc/kaonic/kaonic_serial"), "K1S-30-004217\n").unwrap();
    other.cookie = None;
    other.csrf = None;
    let (status, body) = other.write("POST", "/api/v1/auth/forgot/factory-reset", reset("usb", " K1S-30-004217 ", "ERASE")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
}

#[tokio::test]
async fn the_system_report_is_plain_text_for_the_admin() {
    let mut hub = hub("report");
    let request = |cookie: Option<&String>| {
        let mut request = Request::builder().uri("/api/v1/system/report").header(header::HOST, "192.168.10.1");
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::empty()).unwrap()
    };
    assert_eq!(hub.router.clone().oneshot(request(None)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    hub.set_up().await;
    let response = hub.router.clone().oneshot(request(hub.cookie.as_ref())).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/plain"));
    let text = String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    println!("{text}");
    for section in ["Kaonic system report", "Device", "Kaonic software", "OS", "Services", "Mesh", "Plugins"] {
        assert!(text.contains(section), "{section} missing");
    }
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
    assert!(!text.contains("correct-horse-1"), "never the password");
}

/// The kaonic1s r30's filters, as commd reports them.
fn r30_filters() -> Vec<kaonic_mesh::commd::Filter> {
    [("Wide 730–960 MHz", 730_000, 960_000), ("868 MHz", 862_000, 876_000), ("915 MHz", 902_000, 928_000)]
        .into_iter()
        .map(|(label, min_khz, max_khz)| kaonic_mesh::commd::Filter { label: label.into(), min_khz, max_khz })
        .collect()
}

fn band<'a>(bands: &'a Value, id: &str) -> &'a Value {
    bands.as_array().unwrap().iter().find(|band| band["id"] == id).unwrap()
}

#[tokio::test]
async fn the_sub_ghz_filter_is_chosen_per_band_saved_and_handed_to_commd() {
    let fake = kaonic_mesh::commd::FakeCommd::spawn("127.0.0.1:0".parse().unwrap(), 2, r30_filters(), (863_000, 928_000))
        .await
        .unwrap();
    let commd = Arc::new(kaonic_mesh::commd::Commd::new(fake.addr, "kaonic-hub/test"));
    let mut hub = hub_with("filter", Some(commd));

    // Changing it is for the signed-in admin.
    let (status, _) = hub.write("PUT", "/api/v1/radio/bands/a_sub/filter", json!({ "filter": 1 })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    hub.set_up().await;

    let (status, bands) = hub.get("/api/v1/radio/bands").await;
    assert_eq!(status, StatusCode::OK);
    let a_sub = band(&bands, "a_sub");
    assert_eq!(a_sub["filter"], "auto");
    assert_eq!(a_sub["filter_state"], "ok");
    assert_eq!(a_sub["active_filter"], 0);
    assert_eq!(a_sub["filters"][1], json!({ "index": 1, "label": "868 MHz", "min_mhz": 862.0, "max_mhz": 876.0 }));
    assert_eq!(a_sub["filters"].as_array().unwrap().len(), 3);
    assert_eq!((a_sub["min_mhz"].as_f64(), a_sub["max_mhz"].as_f64()), (Some(863.0), Some(928.0)));
    // The 2.4 GHz bands have no filter, only their range.
    let a_24 = band(&bands, "a_24");
    assert_eq!((a_24["filter_state"].as_str(), a_24["filters"].as_array().unwrap().len()), (Some("none"), 0));
    assert_eq!((a_24["min_mhz"].as_f64(), a_24["max_mhz"].as_f64()), (Some(2400.0), Some(2483.5)));

    // Any filter the board has may be chosen, whatever the frequency; it is saved and handed on.
    let (status, view) = hub.write("PUT", "/api/v1/radio/bands/b_sub/filter", json!({ "filter": 2 })).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!((view["filter"].as_u64(), view["active_filter"].as_u64()), (Some(2), Some(2)));
    assert_eq!(*fake.selected.lock().unwrap(), vec![None, Some(2)]);

    // A filter the board does not have, a name, or a filter on a 2.4 GHz band is refused.
    for (path, filter) in [("b_sub", json!(3)), ("b_sub", json!("wide")), ("b_24", json!(1))] {
        let (status, error) = hub.write("PUT", &format!("/api/v1/radio/bands/{path}/filter"), json!({ "filter": filter })).await;
        assert!(status.is_client_error(), "{path} {filter}: {status}");
        if let Some(fields) = error["details"]["fields"].as_object() {
            assert!(fields.contains_key("filter"), "{error}");
        }
    }
    assert_eq!(fake.selected.lock().unwrap()[1], Some(2));

    // commd restarted (back on auto): the saved choice goes back to it.
    fake.selected.lock().unwrap()[1] = None;
    let (_, bands) = hub.get("/api/v1/radio/bands").await;
    assert_eq!(band(&bands, "b_sub")["filter"], 2);
    assert_eq!(fake.selected.lock().unwrap()[1], Some(2));

    // Back to auto.
    let (status, view) = hub.write("PUT", "/api/v1/radio/bands/b_sub/filter", json!({ "filter": "auto" })).await;
    assert_eq!((status, view["filter"].as_str()), (StatusCode::OK, Some("auto")));
    assert_eq!(fake.selected.lock().unwrap()[1], None);
}

#[tokio::test]
async fn without_commd_the_filter_choice_is_kept_and_shown_unavailable() {
    // A port nobody answers on.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let commd = Arc::new(kaonic_mesh::commd::Commd::new(silent.local_addr().unwrap(), "kaonic-hub/test"));
    let mut hub = hub_with("filter-down", Some(commd));
    hub.set_up().await;

    let (status, view) = hub.write("PUT", "/api/v1/radio/bands/a_sub/filter", json!({ "filter": 1 })).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!((view["filter"].as_u64(), view["filter_state"].as_str()), (Some(1), Some("unavailable")));
    assert_eq!(view["filters"], json!([]));
    assert_eq!(view["min_mhz"], Value::Null);

    // No commd at all (a laptop): the same.
    let mut laptop = self::hub("filter-none");
    laptop.set_up().await;
    let (_, bands) = laptop.get("/api/v1/radio/bands").await;
    assert_eq!(band(&bands, "a_sub")["filter_state"], "unavailable");
    assert_eq!(band(&bands, "a_sub")["filter"], "auto");
}

#[tokio::test]
async fn tx_power_is_limited_per_modulation() {
    let mut hub = self::hub("tx-power");
    hub.set_up().await;
    let config = |modulation: Value, tx_power: u8| json!({ "frequency_hz": 868_000_000u64, "channel_spacing_hz": 200_000, "channel": 0, "modulation": modulation, "tx_power": tx_power });
    let ofdm = json!({ "kind": "ofdm", "mcs": 3, "option": 2 });
    let qpsk = json!({ "kind": "qpsk", "chip_rate_khz": 1000, "rate_mode": 2 });
    let fsk = json!({ "kind": "fsk" });
    for (modulation, power) in [(ofdm.clone(), 26), (qpsk.clone(), 21), (fsk, 21), (ofdm, 31)] {
        let (status, error) = hub.write("PUT", "/api/v1/radio/bands/b_sub", config(modulation.clone(), power)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{modulation} at {power}: {error}");
        assert!(error["details"]["fields"]["tx_power"].is_string(), "{error}");
    }
    // Within the limit it passes validation and reaches the driver (none on a laptop).
    let (status, error) = hub.write("PUT", "/api/v1/radio/bands/b_sub", config(qpsk, 20)).await;
    assert_ne!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
}

#[tokio::test]
async fn test_messages_are_checked_and_need_a_radio() {
    let mut hub = self::hub("radio-test");
    let (status, _) = hub.write("POST", "/api/v1/radio/bands/a_sub/test", json!({ "message": "hello" })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    hub.set_up().await;

    let (status, view) = hub.get("/api/v1/radio/bands/a_sub/test").await;
    assert_eq!((status, view["running"].as_bool()), (StatusCode::OK, Some(false)));
    let (status, _) = hub.get("/api/v1/radio/bands/c_sub/test").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for (body, field) in [
        (json!({ "message": "4b4", "format": "hex" }), "message"),
        (json!({ "message": "" }), "message"),
        (json!({ "message": "x".repeat(2048) }), "message"),
        (json!({ "message": "hi", "interval_ms": 10 }), "interval_ms"),
        (json!({ "message": "hi", "count": 3 }), "count"),
    ] {
        let (status, error) = hub.write("POST", "/api/v1/radio/bands/a_sub/test", body.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {error}");
        assert!(error["details"]["fields"][field].is_string(), "{body}: {error}");
    }
    // A good message, but a laptop has no radio to send it on.
    let (status, error) = hub.write("POST", "/api/v1/radio/bands/a_sub/test", json!({ "message": "4b 41 4f", "format": "hex", "interval_ms": 1000 })).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
    let (status, view) = hub.write("POST", "/api/v1/radio/bands/a_sub/test/stop", json!({})).await;
    assert_eq!((status, view["running"].as_bool()), (StatusCode::OK, Some(false)));
}

#[tokio::test]
async fn moving_the_mesh_needs_a_mesh() {
    let mut hub = self::hub("mesh-radio");
    hub.set_up().await;
    for bad in [json!({ "module": 2 }), json!({ "band": "c_sub" }), json!({})] {
        let (status, error) = hub.write("PUT", "/api/v1/radio/mesh", bad).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{error}");
    }
    for good in [json!({ "module": 1 }), json!({ "band": "b_24" })] {
        let (status, error) = hub.write("PUT", "/api/v1/radio/mesh", good).await;
        assert_eq!((status, error["code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("mesh_unavailable")), "{error}");
    }
}

#[tokio::test]
async fn the_clock_is_read_by_viewers_and_set_only_within_range() {
    let mut hub = hub("time");
    assert_eq!(hub.get("/api/v1/system/time").await.0, StatusCode::UNAUTHORIZED);
    hub.set_up().await;
    let (status, time) = hub.get("/api/v1/system/time").await;
    assert_eq!(status, StatusCode::OK);
    assert!(time["now_ms"].as_i64().unwrap() > 0);
    assert!(time["valid"].is_boolean());
    // Out of range, or seconds instead of milliseconds: a field error.
    for bad in [0_i64, 1_767_225_600, 4_102_444_800_000] {
        let (status, body) = hub.write("PUT", "/api/v1/system/time", json!({ "now_ms": bad })).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {body}");
    }
    assert_eq!(hub.write("PUT", "/api/v1/system/time", json!({ "now_ms": 1_800_000_000_000_i64, "tz": "x" })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    // A development hub never sets its host's clock.
    let (status, body) = hub.write("PUT", "/api/v1/system/time", json!({ "now_ms": 1_800_000_000_000_i64 })).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

#[tokio::test]
async fn the_event_log_shows_its_newest_lines_and_downloads_with_the_report() {
    let mut hub = self::hub("event-log");
    let dir = std::env::temp_dir().join(format!("kh-api-{}-event-log-logs", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    kaonic_hub::eventlog::init(dir.clone());
    for n in 0..120 {
        kaonic_hub::eventlog::record("test", format_args!("line {n}"));
    }
    hub.set_up().await;
    let (status, body) = hub.get("/api/v1/system/logs").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let lines = body["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 100, "the newest 100 by default");
    assert!(lines.last().unwrap().as_str().unwrap().ends_with("line 119"));
    assert!(lines.first().unwrap().as_str().unwrap().ends_with("line 20"));
    let (status, _) = hub.get("/api/v1/system/logs?lines=0").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, headers) = hub.send("GET", "/api/v1/system/logs/download", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers[axum::http::header::CONTENT_DISPOSITION].to_str().unwrap().starts_with("attachment; filename=\"kaonic-logs-"));
    // A member not yet provisioned holds no group key.
    let (_, device) = hub.get("/api/v1/device").await;
    assert!(device["ptt_key"].is_null(), "{device}");
}

#[tokio::test]
async fn telemetry_records_between_start_and_stop_and_downloads_as_a_file() {
    let mut hub = self::hub("telemetry");
    let dir = std::env::temp_dir().join(format!("kh-api-{}-telemetry-run", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    kaonic_hub::telemetry::init(&dir);
    hub.set_up().await;
    let (status, body) = hub.get("/api/v1/system/telemetry").await;
    assert_eq!((status, body["state"].as_str(), body["max_secs"].as_u64()), (StatusCode::OK, Some("idle"), Some(1800)));
    let (status, _, _) = hub.send("GET", "/api/v1/system/telemetry/download", None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = hub.write("POST", "/api/v1/system/telemetry/start", json!({})).await;
    assert_eq!((status, body["state"].as_str()), (StatusCode::OK, Some("recording")), "{body}");
    let (status, _) = hub.write("POST", "/api/v1/system/telemetry/start", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    kaonic_hub::telemetry::event(|| json!({ "kind": "test" }));
    let (status, body) = hub.write("POST", "/api/v1/system/telemetry/stop", json!({})).await;
    assert_eq!((status, body["state"].as_str(), body["reason"].as_str()), (StatusCode::OK, Some("stopped"), Some("stopped")), "{body}");
    assert!(body["records"].as_u64().unwrap() >= 3, "{body}");

    let (status, _, headers) = hub.send("GET", "/api/v1/system/telemetry/download", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers[axum::http::header::CONTENT_DISPOSITION].to_str().unwrap().contains(".ktl"));
    let file = std::fs::read(dir.join("telemetry.ktl")).unwrap();
    assert_eq!(&file[..5], b"KTL1\x01");
    assert_eq!(file.len() as u64, body["bytes"].as_u64().unwrap());
}


/// A request body that never sends anything.
struct Stalled;

impl http_body::Body for Stalled {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

#[tokio::test]
async fn an_os_upload_dropped_half_way_leaves_room_for_the_next() {
    let mut hub = self::hub("os-upload-dropped");
    hub.set_up().await;
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/system/os/upload")
        .header(header::HOST, "kaonic.local")
        .header(header::ORIGIN, "https://kaonic.local")
        .header(header::COOKIE, hub.cookie.clone().unwrap())
        .header("x-kaonic-csrf", hub.csrf.clone().unwrap())
        .header(header::CONTENT_LENGTH, "1000")
        .body(Body::new(Stalled))
        .unwrap();
    let upload = hub.router.clone().oneshot(request);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(300), upload).await.is_err(), "the upload waits for its body");
    let (status, os) = hub.get("/api/v1/system/os").await;
    assert_eq!((status, &os["update"]), (StatusCode::OK, &Value::Null), "{os}");
}

#[tokio::test]
async fn the_admin_chooses_the_exit_for_the_network_and_nodes_opt_out_locally() {
    let mut hub = hub("sharing");
    let (_, phrase) = hub.write("POST", "/api/v1/setup/seed-phrase", json!({ "words": 12 })).await;
    let words: Vec<&str> = phrase["words"].as_array().unwrap().iter().map(|word| word.as_str().unwrap()).collect();
    let (status, body) = hub.write("POST", "/api/v1/setup", json!({ "mode": "admin", "codename": "kaonadm1", "seed_phrase": words.join(" ") })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, device) = hub.get("/api/v1/device").await;
    let me = device["identity_hash"].as_str().unwrap().to_owned();

    // No network settings yet: each node's own settings rule.
    let (status, network) = hub.get("/api/v1/network").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(network["sharing"]["generation"], 0);
    assert_eq!(network["sharing"]["can_edit"], true);
    assert_eq!(network["sharing"]["exits"], json!([]));
    let ids: Vec<&str> = network["sources"].as_array().unwrap().iter().map(|port| port["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["wifi_client", "usb_phone", "mesh_gateway"], "the ids older UIs know, and no others");
    let ids: Vec<&str> = network["consumers"].as_array().unwrap().iter().map(|port| port["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["hotspot", "usb_computer", "mesh_peers"]);
    assert_eq!(network["sources"][2]["enabled"], true, "mesh internet is on by default");
    assert_eq!(network["consumers"][2]["enabled"], false);

    // This node becomes the exit: generation 1.
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "consumers": { "mesh_peers": true } })).await;
    assert_eq!(status, StatusCode::OK, "{network}");
    assert_eq!(network["sharing"]["generation"], 1);
    assert_eq!(network["sharing"]["exits"], json!([me]));
    let (_, sharing) = hub.get("/api/v1/network/sharing").await;
    assert_eq!((sharing["generation"].as_u64(), sharing["can_edit"].as_bool()), (Some(1), Some(true)));
    assert_eq!(sharing["nodes"][0]["id"], me.as_str());
    assert_eq!(sharing["nodes"][0]["error"], "vpn_off", "no VPN in this test");
    // The node's own gateway and uplink are the network's now.
    let (status, error) = hub.write("PUT", "/api/v1/vpn/uplink", json!({ "enabled": true })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("managed_by_network")));

    // Edits based on an old generation are refused.
    let (status, error) = hub.write_if_match("PUT", "/api/v1/network/sharing", json!({ "exits": [], "opt_out": [] }), "0").await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("stale_generation")));
    let (status, error) = hub.write_if_match("PUT", "/api/v1/network/sharing", json!({ "exits": ["ab".repeat(16)] }), "1").await;
    assert_eq!((status, error["details"]["fields"]["exits"].is_string()), (StatusCode::UNPROCESSABLE_ENTITY, true), "not in this network");
    let (status, sharing) = hub.write_if_match("PUT", "/api/v1/network/sharing", json!({ "exits": [], "opt_out": [] }), "1").await;
    assert_eq!((status, sharing["generation"].as_u64()), (StatusCode::OK, Some(2)), "{sharing}");
    assert_eq!(sharing["exits"], json!([]));
    // Opt-outs left out of a PUT are kept; exits are replaced.
    let member = "cd".repeat(16);
    let (status, sharing) = hub.write_if_match("PUT", "/api/v1/network/sharing", json!({ "exits": [me], "opt_out": [member] }), "2").await;
    assert_eq!((status, sharing["opt_out"].clone()), (StatusCode::OK, json!([member])), "{sharing}");
    let (status, sharing) = hub.write_if_match("PUT", "/api/v1/network/sharing", json!({ "exits": [] }), "3").await;
    assert_eq!((status, sharing["exits"].clone(), sharing["opt_out"].clone()), (StatusCode::OK, json!([]), json!([member])), "{sharing}");
    // This node as an exit is added to the others, never replacing them.
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "consumers": { "mesh_peers": true } })).await;
    assert_eq!((status, network["sharing"]["exits"].clone()), (StatusCode::OK, json!([me])));
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "consumers": { "mesh_peers": false } })).await;
    assert_eq!((status, network["sharing"]["exits"].clone(), network["sharing"]["generation"].as_u64()), (StatusCode::OK, json!([]), Some(6)));

    // Taking no internet from the mesh is this node's own choice.
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "sources": { "mesh_gateway": false } })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((network["sources"][2]["enabled"].as_bool(), network["sources"][2]["status"].as_str()), (Some(false), Some("off")));
    assert_eq!(network["sharing"]["generation"], 6, "not signed");
}

#[tokio::test]
async fn only_the_admin_device_chooses_the_exit() {
    let mut hub = hub("sharing-member");
    hub.set_up().await;
    let (_, network) = hub.get("/api/v1/network").await;
    assert_eq!(network["sharing"]["can_edit"], false);
    let (status, error) = hub.write("PATCH", "/api/v1/network", json!({ "consumers": { "mesh_peers": true } })).await;
    assert_eq!((status, error["code"].as_str(), error["message"].as_str()), (StatusCode::FORBIDDEN, Some("admin_only"), Some("Only the Kaonic Admin can choose the exit.")));
    assert_eq!(hub.write("PATCH", "/api/v1/network", json!({ "consumers": { "mesh_peers": false } })).await.0, StatusCode::OK, "off is already off");
    let (status, error) = hub.write("PUT", "/api/v1/network/sharing", json!({ "exits": [] })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("admin_only")));
    let (_, sharing) = hub.get("/api/v1/network/sharing").await;
    assert_eq!((sharing["generation"].as_u64(), sharing["nodes"].as_array().map(Vec::len)), (Some(0), Some(1)));
}

#[tokio::test]
async fn the_client_network_is_automatic_or_chosen_and_checked() {
    let mut hub = hub("client-network");
    hub.set_up().await;
    let (_, network) = hub.get("/api/v1/network").await;
    let lan = &network["lan"];
    assert_eq!((lan["mode"].as_str(), lan["setup_address"].as_str(), lan["conflict"].is_null()), (Some("auto"), Some("192.168.10.1"), true), "{lan}");
    assert!(lan["address"].is_string() && lan["subnet"].is_string() && lan["prefix"].is_u64(), "older UIs read address and subnet");

    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "lan": { "mode": "custom", "address": "192.168.50.1", "prefix": 24 } })).await;
    assert_eq!(status, StatusCode::OK, "{network}");
    assert_eq!(network["lan"], json!({ "mode": "custom", "address": "192.168.50.1", "prefix": 24, "subnet": "192.168.50.0/24", "setup_address": "192.168.10.1", "conflict": null, "detail": null }));
    assert_eq!(hub.get("/api/v1/network").await.1["lan"]["subnet"], "192.168.50.0/24", "stored");

    for (lan, code, field) in [
        (json!({ "mode": "custom", "address": "192.168.50.0", "prefix": 24 }), "lan_network_address", "address"),
        (json!({ "mode": "custom", "address": "192.168.50.255", "prefix": 24 }), "lan_broadcast_address", "address"),
        (json!({ "mode": "custom", "address": "192.168.50.1", "prefix": 8 }), "lan_prefix", "prefix"),
        (json!({ "mode": "custom", "address": "10.77.3.1", "prefix": 24 }), "lan_tunnel_overlap", "address"),
        (json!({ "mode": "custom", "address": "10.78.3.1", "prefix": 24 }), "lan_pool_overlap", "address"),
        (json!({ "mode": "custom", "address": "10.79.3.1", "prefix": 24 }), "lan_pool_overlap", "address"),
        (json!({ "mode": "custom", "address": "192.168.10.1", "prefix": 24 }), "lan_setup_overlap", "address"),
        (json!({ "mode": "custom", "address": "169.254.0.1", "prefix": 16 }), "lan_reserved", "address"),
        (json!({ "mode": "custom", "address": "nope", "prefix": 24 }), "lan_address", "address"),
        (json!({ "mode": "custom", "address": "192.168.50.1" }), "lan_prefix", "prefix"),
        (json!({ "mode": "sideways" }), "lan_mode", "mode"),
    ] {
        let (status, error) = hub.write("PATCH", "/api/v1/network", json!({ "lan": lan })).await;
        assert_eq!((status, error["code"].as_str()), (StatusCode::BAD_REQUEST, Some(code)), "{lan}: {error}");
        assert!(error["message"].as_str().is_some_and(|message| !message.is_empty()) && error["details"]["fields"][field].is_string(), "{error}");
    }
    let (status, _) = hub.write("PATCH", "/api/v1/network", json!({ "lan": { "mode": "auto" }, "usb_role": "sideways" })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(hub.get("/api/v1/network").await.1["lan"]["mode"], "custom", "refused patches change nothing");

    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "lan": { "mode": "auto" } })).await;
    assert_eq!((status, network["lan"]["mode"].as_str()), (StatusCode::OK, Some("auto")));
}

#[tokio::test]
async fn a_patch_refused_part_way_leaves_the_usb_port_as_it_was() {
    let mut hub = hub("patch-order");
    hub.set_up().await;
    // Not the admin device: making this node an exit is refused before the USB port moves.
    let (status, _) = hub.write("PATCH", "/api/v1/network", json!({ "usb_role": "upstream", "consumers": { "mesh_peers": true } })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(hub.get("/api/v1/network").await.1["usb_role"], "client");
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "usb_role": "upstream", "expose": { "wifi_client": false } })).await;
    assert_eq!((status, network["usb_role"].as_str()), (StatusCode::OK, Some("upstream")), "{network}");
    assert_eq!(network["usb_upstream"]["status"], "waiting");
    let detail = network["usb_upstream"]["detail"].as_str().unwrap_or_default();
    assert_eq!(detail, "Nothing on USB (not saved yet)");
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "usb_role": "client" })).await;
    assert_eq!((status, network["usb_role"].as_str()), (StatusCode::OK, Some("client")));
}

#[tokio::test]
async fn upstream_networks_are_reachable_from_the_mesh_unless_switched_off() {
    let mut hub = hub("expose");
    hub.set_up().await;
    let (_, network) = hub.get("/api/v1/network").await;
    let wifi = network["sources"].as_array().unwrap().iter().find(|port| port["id"] == "wifi_client").unwrap().clone();
    assert_eq!(wifi["mesh"]["enabled"], true, "{wifi}");
    assert!(wifi["mesh"]["network"].is_null() && wifi["mesh"]["mapped"].is_null() && wifi["mesh"]["detail"].is_string(), "{wifi}");
    assert_eq!(network["usb_upstream"]["mesh"]["enabled"], true);
    assert!(network["consumers"].as_array().unwrap().iter().all(|port| port.get("mesh").is_none()), "only the two upstreams");
    assert_eq!(network["sources"].as_array().unwrap().len(), 3, "no new source ids for older UIs");

    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "expose": { "wifi_client": false } })).await;
    assert_eq!(status, StatusCode::OK, "{network}");
    let wifi = network["sources"].as_array().unwrap().iter().find(|port| port["id"] == "wifi_client").unwrap().clone();
    assert_eq!((wifi["mesh"]["enabled"].as_bool(), wifi["mesh"]["detail"].as_str()), (Some(false), Some("Switched off: not reachable from the mesh.")));
    assert_eq!(network["usb_upstream"]["mesh"]["enabled"], true, "each has its own switch");
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "expose": { "usb_computer_internet": false } })).await;
    assert_eq!((status, network["usb_upstream"]["mesh"]["enabled"].as_bool()), (StatusCode::OK, Some(false)));
    assert_eq!(hub.get("/api/v1/network").await.1["usb_upstream"]["mesh"]["enabled"], false, "stored");
    let (status, _) = hub.write("PATCH", "/api/v1/network", json!({ "expose": { "hotspot": true } })).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, network) = hub.write("PATCH", "/api/v1/network", json!({ "expose": { "wifi_client": true, "usb_computer_internet": true } })).await;
    assert_eq!((status, network["usb_upstream"]["mesh"]["enabled"].as_bool()), (StatusCode::OK, Some(true)));
}

#[tokio::test]
async fn discovery_is_read_by_viewers_and_switched_by_the_admin() {
    let mut hub = hub("discovery");
    assert_eq!(hub.get("/api/v1/system/discovery").await.0, StatusCode::UNAUTHORIZED);
    hub.set_up().await;
    let (status, discovery) = hub.get("/api/v1/system/discovery").await;
    assert_eq!((status, &discovery), (StatusCode::OK, &json!({ "discoverable": true, "published": false })), "on by default; no avahi here");
    let (status, discovery) = hub.write("PATCH", "/api/v1/system/discovery", json!({ "discoverable": false })).await;
    assert_eq!((status, discovery["discoverable"].as_bool()), (StatusCode::OK, Some(false)), "{discovery}");
    assert_eq!(hub.get("/api/v1/system/discovery").await.1["discoverable"], false);
    // Nothing to change is no change; unknown fields are refused.
    let (status, discovery) = hub.write("PATCH", "/api/v1/system/discovery", json!({})).await;
    assert_eq!((status, discovery["discoverable"].as_bool()), (StatusCode::OK, Some(false)));
    assert_eq!(hub.write("PATCH", "/api/v1/system/discovery", json!({ "published": true })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(hub.write("PATCH", "/api/v1/system/discovery", json!({ "discoverable": "yes" })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    // A write without the CSRF token is refused.
    let (status, _, _) = hub.send("PATCH", "/api/v1/system/discovery", Some(json!({ "discoverable": true })), false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(hub.get("/api/v1/system/discovery").await.1["discoverable"], false);
}

#[tokio::test]
async fn a_member_device_reads_and_changes_no_other_nodes_network() {
    let mut hub = hub("remote-network-member");
    hub.set_up().await;
    let path = format!("/api/v1/peers/{}/remote/network", "ab".repeat(16));
    let (status, error) = hub.get(&path).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
    for patch in [json!({ "expose": { "wifi_client": false } }), json!({ "consumers": { "mesh_peers": true } })] {
        let (status, error) = hub.write("PATCH", &path, patch).await;
        assert_eq!((status, error["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_admin_device")), "{error}");
    }
    assert_eq!(hub.write("PATCH", &path, json!({ "consumers": { "mesh": true } })).await.0, StatusCode::UNPROCESSABLE_ENTITY, "unknown switch");
    hub.cookie = None;
    assert_eq!(hub.get(&path).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_nodes_exit_is_signed_only_after_the_rest_of_its_network_patch_is_taken() {
    use kaonic_hub::sharing::sync::Digest;
    let mut hub = hub("remote-network-admin");
    let (_, phrase) = hub.write("POST", "/api/v1/setup/seed-phrase", json!({ "words": 12 })).await;
    let words: Vec<&str> = phrase["words"].as_array().unwrap().iter().map(|word| word.as_str().unwrap()).collect();
    let (status, body) = hub.write("POST", "/api/v1/setup", json!({ "mode": "admin", "codename": "kaonadm1", "seed_phrase": words.join(" ") })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A node outside the network is refused before anything else.
    let stranger = format!("/api/v1/peers/{}/remote/network", "ab".repeat(16));
    let (status, error) = hub.get(&stranger).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("not_whitelisted")), "{error}");
    for patch in [json!({ "expose": { "wifi_client": false } }), json!({ "consumers": { "mesh_peers": true } })] {
        let (status, error) = hub.write("PATCH", &stranger, patch).await;
        assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("not_whitelisted")), "{error}");
    }

    // A node of the network, with no link to it in this test.
    let node = kaonic_hub::identity::NodeIdentity::generate().unwrap().public().hash();
    let admin = hub.app.secrets(|keys| Ok(keys.get(kaonic_hub::api::NODE_IDENTITY).unwrap().expose().to_vec())).await.unwrap();
    let admin = kaonic_hub::identity::NodeIdentity::from_bytes(&admin.try_into().unwrap());
    let allowlist = kaonic_trust::Allowlist::sign(admin.signing_key(), 1000, [node]).unwrap().as_bytes().to_vec();
    hub.app.secrets(move |keys| keys.set(kaonic_hub::api::TRUST_ALLOWLIST, allowlist)).await.unwrap();
    let (node, path) = (node.to_hex(), format!("/api/v1/peers/{}/remote/network", node.to_hex()));
    let generation = |sharing: &Value| sharing["generation"].as_u64();
    let (status, error) = hub.get(&path).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::GATEWAY_TIMEOUT, Some("peer_unreachable")), "{error}");
    let (status, error) = hub.write("PATCH", &path, json!({ "expose": { "wifi_client": false } })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::GATEWAY_TIMEOUT, Some("peer_unreachable")), "{error}");
    // Its hub was never heard to know network sharing: it cannot be an exit yet.
    let (status, error) = hub.write("PATCH", &path, json!({ "consumers": { "mesh_peers": true } })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::CONFLICT, Some("exit_unsupported")), "{error}");
    hub.app.sharing.gossip.with(|engine| engine.received(&node, &Digest { generation: 0, hash: [0; 4], state: 0 }.encode(), std::time::Instant::now(), 0, std::time::Duration::ZERO, &[]));

    // The rest of the patch does not reach the node: nothing is signed.
    let (status, error) = hub.write("PATCH", &path, json!({ "consumers": { "mesh_peers": true }, "expose": { "wifi_client": false } })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::GATEWAY_TIMEOUT, Some("peer_unreachable")), "{error}");
    let (_, sharing) = hub.get("/api/v1/network/sharing").await;
    assert_eq!((generation(&sharing), &sharing["exits"]), (Some(0), &json!([])), "{sharing}");

    // The exit alone is signed and spreads by itself: 202 with the admin's view.
    let (status, sharing) = hub.write("PATCH", &path, json!({ "consumers": { "mesh_peers": true } })).await;
    assert_eq!((status, generation(&sharing), &sharing["exits"]), (StatusCode::ACCEPTED, Some(1), &json!([node])), "{sharing}");
    // Already the exit: nothing is signed, and the node still does not answer.
    let (status, error) = hub.write("PATCH", &path, json!({ "consumers": { "mesh_peers": true } })).await;
    assert_eq!((status, error["code"].as_str()), (StatusCode::GATEWAY_TIMEOUT, Some("peer_unreachable")), "{error}");
    let (status, sharing) = hub.write("PATCH", &path, json!({ "consumers": { "mesh_peers": false } })).await;
    assert_eq!((status, generation(&sharing), &sharing["exits"]), (StatusCode::ACCEPTED, Some(2), &json!([])), "{sharing}");
}
