//! `/media/*`: stream a camera or a video file to another node, or receive a stream, and
//! preview it in the browser over a WebSocket (the browser decodes).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;

use super::{Json, no_store};
use crate::app::App;
use crate::auth::{self, Admin, Caller, Viewer};
use crate::error::{ApiError, ApiResult};
use crate::media::{self, Media, Output, PreviewEvent, Source};
use crate::server::ws_send;

static MEDIA: LazyLock<Media> = LazyLock::new(Media::default);

/// The UDP port streams arrive on unless another is chosen.
const DEFAULT_PORT: u16 = 5600;
/// The running session's request, so a restarted hub resumes it.
const SESSION_KEY: &str = "media.session";
/// How often a saved session is tried again while it cannot start (another node not on the VPN yet).
const RESTORE_EVERY: Duration = Duration::from_secs(5);
/// Preview sockets at once: each carries the whole stream.
const MAX_PREVIEWS: usize = 4;
/// Preview sockets take no input beyond control messages.
const MAX_MESSAGE: usize = 4096;
const PING_EVERY: Duration = Duration::from_secs(20);
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
const SESSION_CHECK: Duration = Duration::from_secs(30);

/// `GET /media/capabilities`: cameras, encoders and files on this node.
pub async fn capabilities(_: Viewer) -> ApiResult<Response> {
    let capabilities = media::capabilities().await;
    Ok(no_store(axum::Json(json!({ "default_port": DEFAULT_PORT, "pace_kbps": media::DEFAULT_PACE_KBPS, "capabilities": capabilities }))))
}

/// `GET /media/session`: the stream running on this node, if any.
pub async fn session(_: Viewer) -> ApiResult<Response> {
    Ok(no_store(axum::Json(json!({ "session": MEDIA.view() }))))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum OutputInput {
    Peer { peer_id: String, port: Option<u16> },
    /// An IPv4 address on a local network.
    Host { host: IpAddr, port: u16 },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StartInput {
    source: Source,
    #[serde(default)]
    outputs: Vec<OutputInput>,
    pace_kbps: Option<u32>,
}

fn peer_address(app: &App, peer_id: &str, port: u16) -> ApiResult<SocketAddr> {
    let vpn = app.vpn.get().ok_or_else(|| ApiError::unavailable("vpn_unavailable", "The mesh VPN is not running, so there is no way to another node."))?;
    let status = vpn.status();
    let peer = status.peers.iter().find(|peer| peer.peer == peer_id).ok_or_else(|| ApiError::field("outputs", "That node is not on the VPN."))?;
    let tunnel = peer.tunnel.ok_or_else(|| ApiError::field("outputs", "That node has no VPN address yet."))?;
    Ok(SocketAddr::new(IpAddr::V4(tunnel), port))
}

/// `PUT /media/session`: starts a stream and saves it, so it resumes after a restart. Refused
/// while one runs (`409`).
pub async fn start(State(app): State<App>, Admin(_): Admin, Json(input): Json<StartInput>) -> ApiResult<Response> {
    start_session(&app, input.clone()).await?;
    let text = serde_json::to_string(&input).map_err(|_| ApiError::internal())?;
    app.store.call(move |c| kaonic_store::settings::set(c, SESSION_KEY, &text)).await?;
    Ok((StatusCode::CREATED, no_store(axum::Json(json!({ "session": MEDIA.view() })))).into_response())
}

async fn start_session(app: &App, input: StartInput) -> ApiResult<()> {
    if MEDIA.running() {
        return Err(ApiError::conflict("A stream is running; stop it first."));
    }
    if input.outputs.len() > 4 {
        return Err(ApiError::field("outputs", "At most 4 outputs."));
    }
    let mut input = input;
    let mut outputs = Vec::new();
    for output in &input.outputs {
        outputs.push(match output {
            OutputInput::Peer { peer_id, port } => {
                let port = port.unwrap_or(DEFAULT_PORT);
                if port < 1024 {
                    return Err(ApiError::field("outputs", "Use a port from 1024 up."));
                }
                Output::Peer { peer_id: peer_id.clone(), address: peer_address(app, peer_id, port)? }
            }
            OutputInput::Host { host, port } => {
                let IpAddr::V4(v4) = host else {
                    return Err(ApiError::field("outputs", "Give an IPv4 address."));
                };
                if *port == 0 || v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() {
                    return Err(ApiError::field("outputs", "Give the address of a computer on a local network, and a port."));
                }
                Output::Host { address: SocketAddr::new(*host, *port) }
            }
        });
    }
    let capabilities = media::capabilities().await;
    let mut allow: media::Allow = Arc::new(|_| false);
    let (mut camera, mut file) = (None, None);
    match &mut input.source {
        Source::Camera { device, codec, encoder, bitrate_kbps, .. } => {
            // The bitrate used, also as the session shows it.
            *bitrate_kbps = Some(bitrate_kbps.unwrap_or(700).clamp(100, 4000));
            camera = Some(capabilities.cameras.iter().find(|camera| &camera.device == device).cloned().ok_or_else(|| ApiError::field("source", "There is no such camera."))?);
            let needs = match (codec, encoder) {
                (media::Codec::H264, media::Encoder::Cpu) => capabilities.cpu_h264,
                (media::Codec::H264, media::Encoder::Camera) => capabilities.camera_h264,
                _ => capabilities.gstreamer,
            };
            if !needs {
                return Err(ApiError::unavailable("encoder_unavailable", "This node has no GStreamer encoder for that choice."));
            }
            if outputs.is_empty() {
                return Err(ApiError::field("outputs", "Choose where to send the stream."));
            }
        }
        Source::File { name, .. } => {
            if !media::valid_file_name(name) || !capabilities.files.iter().any(|known| &known.name == name) {
                return Err(ApiError::field("source", "There is no such file."));
            }
            if !capabilities.gstreamer {
                return Err(ApiError::unavailable("encoder_unavailable", "This node has no GStreamer to play files."));
            }
            file = media::media_dir().map(|dir| dir.join(name.as_str()));
            if outputs.is_empty() {
                return Err(ApiError::field("outputs", "Choose where to send the stream."));
            }
        }
        Source::Udp { port } => {
            if *port < 1024 {
                return Err(ApiError::field("source", "Use a port from 1024 up."));
            }
            // Only other nodes may feed this node's stream: their datagrams come over the VPN.
            let network = app.vpn_config.as_ref().map(|config| config.network).ok_or_else(|| ApiError::unavailable("vpn_unavailable", "Streams arrive over the mesh VPN, which is not running."))?;
            allow = Arc::new(move |ip| matches!(ip, IpAddr::V4(v4) if network.contains(v4)));
        }
    }
    let start = media::Start {
        source: input.source,
        outputs,
        camera,
        file,
        mtu: capabilities.mtu,
        pace_kbps: input.pace_kbps.unwrap_or(media::DEFAULT_PACE_KBPS).clamp(100, 10_000),
        allow,
    };
    match MEDIA.start(start).await {
        Ok(()) => Ok(()),
        Err(error) if error == "busy" => Err(ApiError::conflict("A stream is running; stop it first.")),
        Err(error) => Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "media_failed", error)),
    }
}

/// `DELETE /media/session`: stops the stream; it no longer resumes after a restart.
pub async fn stop(State(app): State<App>, Admin(_): Admin) -> ApiResult<Response> {
    app.store.call(|c| kaonic_store::settings::delete(c, SESSION_KEY)).await?;
    MEDIA.stop();
    Ok(no_store(axum::Json(json!({ "session": null }))))
}

/// At start: resumes the saved session, trying again until it starts (a node it streams to may
/// not be on the VPN yet), unless it is stopped or replaced meanwhile.
pub fn restore(app: App) {
    tokio::spawn(async move {
        loop {
            let saved = app.store.call(|c| kaonic_store::settings::get(c, SESSION_KEY)).await.ok().flatten();
            let Some(input) = saved.and_then(|text| serde_json::from_str::<StartInput>(&text).ok()) else { return };
            if MEDIA.running() {
                return;
            }
            match start_session(&app, input).await {
                Ok(()) => {
                    log::info!("media: the saved session resumed");
                    return;
                }
                Err(error) => log::debug!("media: the saved session cannot resume yet: {}", error.message),
            }
            tokio::time::sleep(RESTORE_EVERY).await;
        }
    });
}

/// `GET /media/preview`: a WebSocket carrying the stream as it arrives. Text messages describe
/// it (`{"format": "mpegts" | "rtp-jpeg"}`, `{"stopped": true}`); binary messages are its
/// datagrams, unchanged. At most a few at once; closed with 4401 when the sign-in ends.
pub async fn preview(State(app): State<App>, headers: HeaderMap, upgrade: WebSocketUpgrade) -> ApiResult<Response> {
    // Browsers do not apply CORS to WebSockets: this check is what stops another site.
    auth::check_origin(&headers)?;
    if headers.get(axum::http::header::ORIGIN).is_none() && !app.config.dev {
        return Err(ApiError::forbidden("forbidden", "Open the preview from the device's own page."));
    }
    let caller = auth::current(&app, &headers).await?.ok_or_else(|| ApiError::unauthenticated("Sign in to continue."))?;
    if MEDIA.previews() >= MAX_PREVIEWS {
        return Err(ApiError::unavailable("previews_full", "Too many previews are open; close one first."));
    }
    Ok(upgrade.max_message_size(MAX_MESSAGE).on_upgrade(move |socket| serve(app, caller, socket)))
}

async fn serve(app: App, caller: Caller, mut socket: WebSocket) {
    let (mut events, format) = MEDIA.subscribe();
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut session = tokio::time::interval(SESSION_CHECK);
    let mut last_heard = tokio::time::Instant::now();
    if let Some(format) = format
        && !ws_send(&mut socket, Message::Text(json!({ "format": format }).to_string().into())).await
    {
        return;
    }
    loop {
        tokio::select! {
            event = events.recv() => {
                let message = match event {
                    Ok(PreviewEvent::Packet(data)) => Message::Binary(data),
                    Ok(PreviewEvent::Format(format)) => Message::Text(json!({ "format": format }).to_string().into()),
                    Ok(PreviewEvent::Stopped) => Message::Text(json!({ "stopped": true }).to_string().into()),
                    // A slow browser misses packets; its decoder waits for the next keyframe.
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                if !ws_send(&mut socket, message).await {
                    break;
                }
            }
            incoming = socket.recv() => {
                if !matches!(incoming, Some(Ok(_))) {
                    break;
                }
                last_heard = tokio::time::Instant::now();
            }
            _ = ping.tick() => {
                if last_heard.elapsed() > SILENCE_LIMIT || !ws_send(&mut socket, Message::Ping(Vec::new().into())).await {
                    break;
                }
            }
            _ = session.tick() => {
                let hash = caller.token_hash.clone();
                let now = crate::clock::now();
                let alive = app.store.call(move |c| kaonic_store::sessions::find_and_touch(c, &hash, now)).await.ok().flatten().is_some();
                if !alive {
                    let _ = ws_send(&mut socket, Message::Close(Some(CloseFrame { code: 4401, reason: "session ended".into() }))).await;
                    break;
                }
            }
        }
    }
}
