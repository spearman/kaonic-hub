//! Media streams. A source (a camera or a video file encoded by a GStreamer child, or a stream
//! heard on a UDP port) is relayed as it is to other nodes over the mesh VPN, to hosts on a
//! local network, and to browsers for preview. Nothing is decoded or re-encoded on the way:
//! browsers decode the preview themselves.
//!
//! H.264, H.265 and files travel as MPEG-TS over UDP; MJPEG as RTP/JPEG (RFC 2435).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc};

const TS_PACKET: usize = 188;
const FILE_EXTENSIONS: [&str; 4] = ["ts", "mp4", "mov", "mkv"];
/// Rate the stream to another node is paced at, so bursts do not overflow the radio's queue.
pub const DEFAULT_PACE_KBPS: u32 = 1200;
/// Datagrams older than this in a paced queue are dropped rather than sent late.
const MAX_LAG: Duration = Duration::from_millis(500);
/// Datagrams a paced output holds; more are dropped.
const PACE_QUEUE: usize = 256;
/// Larger datagrams are not a stream this node relays.
const MAX_DATAGRAM: usize = 2048;
/// RFC 2435 carries at most 2040 pixels per side.
const MAX_JPEG_SIDE: u32 = 2040;
/// Last lines of the GStreamer child's output kept for the error report.
const STDERR_LINES: usize = 6;
/// Wait before a failed GStreamer child is started again (a camera plugged back in resumes).
const RETRY_AFTER: Duration = Duration::from_secs(3);
/// A repeated file that ends this fast this many times in a row is not played again.
const INSTANT_RUN: Duration = Duration::from_secs(2);
const INSTANT_RUNS: u32 = 5;
/// How long capabilities are reused, and how long one probe command may take.
const CAPABILITIES_FOR: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Where video files to stream are kept. A folder whose path has characters outside
/// `[A-Za-z0-9._/-]` is not used.
pub fn media_dir() -> Option<PathBuf> {
    let dir = std::env::var("KAONIC_MEDIA_DIR").unwrap_or_else(|_| "/usr/local/media".into());
    dir.chars().all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c)).then(|| PathBuf::from(dir))
}

/// A file name that is safe as a GStreamer argument: `[A-Za-z0-9._-]`, not starting with `.` or `-`.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && !name.starts_with(['.', '-']) && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/* ── capabilities ── */

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CameraSize {
    pub width: u32,
    pub height: u32,
    pub fps: Vec<f32>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct CameraFormat {
    /// `mjpeg`, `yuyv` or `h264`.
    pub format: String,
    pub sizes: Vec<CameraSize>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Camera {
    pub device: String,
    pub name: String,
    pub formats: Vec<CameraFormat>,
}

impl Camera {
    /// Whether the camera captures `format` at this size and frame rate.
    pub fn offers(&self, format: &str, width: u32, height: u32, fps: u32) -> bool {
        self.formats.iter().any(|f| f.format == format && f.sizes.iter().any(|s| s.width == width && s.height == height && s.fps.iter().any(|v| (*v - fps as f32).abs() < 0.01)))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MediaFile {
    pub name: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Capabilities {
    pub cameras: Vec<Camera>,
    /// Software H.264 (x264) and camera H.264 (UVC) encoding available to GStreamer.
    pub cpu_h264: bool,
    pub camera_h264: bool,
    pub gstreamer: bool,
    pub files: Vec<MediaFile>,
    /// The folder files are read from, if usable.
    pub media_dir: Option<String>,
    /// The mesh VPN's MTU, which sizes the datagrams sent to other nodes.
    pub mtu: u32,
}

/// Parses `v4l2-ctl --list-formats-ext`.
pub fn parse_formats(text: &str) -> Vec<CameraFormat> {
    let mut formats: Vec<CameraFormat> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            let format = match line.split('\'').nth(1).unwrap_or_default() {
                "MJPG" => "mjpeg",
                "YUYV" => "yuyv",
                "H264" => "h264",
                _ => "",
            };
            formats.push(CameraFormat { format: format.to_owned(), sizes: Vec::new() });
        } else if let Some(size) = line.strip_prefix("Size: Discrete ") {
            let Some((width, height)) = size.split_once('x') else { continue };
            let (Ok(width), Ok(height)) = (width.trim().parse(), height.trim().parse()) else { continue };
            if let Some(format) = formats.last_mut() {
                format.sizes.push(CameraSize { width, height, fps: Vec::new() });
            }
        } else if line.starts_with("Interval:") {
            let fps = line.split('(').nth(1).and_then(|rest| rest.split(' ').next()).and_then(|value| value.parse::<f32>().ok());
            if let (Some(fps), Some(size)) = (fps, formats.last_mut().and_then(|format| format.sizes.last_mut())) {
                size.fps.push(fps);
            }
        }
    }
    formats.retain(|format| !format.format.is_empty() && !format.sizes.is_empty());
    formats
}

/// Runs a probe at low priority, killed if it takes too long.
async fn run(program: &str, args: &[&str]) -> Option<String> {
    let child = tokio::process::Command::new("nice").args(["-n", "10", program]).args(args).stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).output();
    let output = tokio::time::timeout(PROBE_TIMEOUT, child).await.ok()?.ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn has_element(name: &str) -> bool {
    run("gst-inspect-1.0", &["--exists", name]).await.is_some()
}

async fn cameras() -> Vec<Camera> {
    let mut devices: Vec<String> = std::fs::read_dir("/dev")
        .map(|dir| dir.filter_map(Result::ok).map(|entry| entry.file_name().to_string_lossy().into_owned()).filter(|name| name.len() > 5 && name.starts_with("video") && name[5..].chars().all(|c| c.is_ascii_digit())).collect())
        .unwrap_or_default();
    devices.sort_by_key(|name| name[5..].parse::<u32>().unwrap_or(u32::MAX));
    let mut cameras = Vec::new();
    for name in devices.into_iter().take(16) {
        let device = format!("/dev/{name}");
        let Some(listing) = run("v4l2-ctl", &["-d", &device, "--list-formats-ext"]).await else { continue };
        let formats = parse_formats(&listing);
        if formats.is_empty() {
            continue;
        }
        let info = run("v4l2-ctl", &["-d", &device, "--info"]).await.unwrap_or_default();
        let name = info.lines().find_map(|line| line.trim().strip_prefix("Card type").map(|rest| rest.trim_start_matches([' ', ':', '\t']).trim().to_owned())).unwrap_or_else(|| device.clone());
        cameras.push(Camera { device, name, formats });
    }
    cameras
}

pub fn files() -> Vec<MediaFile> {
    let Some(dir) = media_dir() else { return Vec::new() };
    let mut files: Vec<MediaFile> = std::fs::read_dir(dir)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()).is_some_and(|ext| FILE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())))
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    valid_file_name(&name).then_some(())?;
                    Some(MediaFile { name, bytes: entry.metadata().ok()?.len() })
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| a.name.cmp(&b.name));
    files
}

pub fn vpn_mtu() -> u32 {
    std::fs::read_to_string("/sys/class/net/kaonic0/mtu").ok().and_then(|text| text.trim().parse().ok()).unwrap_or(786)
}

static CAPABILITIES: tokio::sync::Mutex<Option<(Instant, Capabilities)>> = tokio::sync::Mutex::const_new(None);

/// What this node can stream, probed at most every few seconds whoever asks.
pub async fn capabilities() -> Capabilities {
    let mut cached = CAPABILITIES.lock().await;
    if let Some((at, capabilities)) = cached.as_ref()
        && at.elapsed() < CAPABILITIES_FOR
    {
        return capabilities.clone();
    }
    let gstreamer = has_element("udpsink").await;
    let capabilities = Capabilities {
        cameras: cameras().await,
        cpu_h264: gstreamer && has_element("x264enc").await,
        camera_h264: gstreamer && has_element("uvch264src").await,
        gstreamer,
        files: files(),
        media_dir: media_dir().map(|dir| dir.to_string_lossy().into_owned()),
        mtu: vpn_mtu(),
    };
    *cached = Some((Instant::now(), capabilities.clone()));
    capabilities
}

/* ── what to stream ── */

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Codec {
    Mjpeg,
    H264,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Encoder {
    /// The camera encodes (MJPEG, or H.264 on a UVC H.264 camera).
    Camera,
    /// x264 on this node's CPU.
    Cpu,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Source {
    Camera { device: String, width: u32, height: u32, fps: u32, codec: Codec, encoder: Encoder, bitrate_kbps: Option<u32> },
    File { name: String, #[serde(default)] repeat: bool },
    Udp { port: u16 },
}

/// Where a stream goes. A peer is addressed through its tunnel address on the mesh VPN.
#[derive(Clone, Debug, PartialEq)]
pub enum Output {
    Peer { peer_id: String, address: SocketAddr },
    Host { address: SocketAddr },
}

/// How the stream is carried, as browsers need to know to decode it.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Mpegts,
    RtpJpeg,
}

/// Recognises a stream from a datagram: MPEG-TS sync byte or an RTP/JPEG header.
pub fn sniff(datagram: &[u8]) -> Option<Format> {
    match datagram {
        [0x47, ..] if datagram.len() % TS_PACKET == 0 => Some(Format::Mpegts),
        [first, second, ..] if first >> 6 == 2 && second & 0x7f == 26 => Some(Format::RtpJpeg),
        _ => None,
    }
}

fn tokens(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// The GStreamer pipeline (gst-launch arguments) that encodes `source` into `port` on loopback.
/// Values come from numbers, fixed words and an enumerated device; the file path is one argument.
pub fn pipeline(source: &Source, camera: Option<&Camera>, file: Option<&Path>, port: u16, mtu: u32) -> Result<Vec<String>, String> {
    let sink = format!("udpsink host=127.0.0.1 port={port} sync=false async=false");
    let rtp_mtu = mtu.saturating_sub(28).max(400);
    match source {
        Source::Camera { width, height, fps, codec, encoder, bitrate_kbps, .. } => {
            let camera = camera.ok_or("There is no such camera.")?;
            let device = &camera.device;
            let kbps = bitrate_kbps.unwrap_or(700);
            let mut line = match (codec, encoder) {
                (Codec::Mjpeg, _) => {
                    if !camera.offers("mjpeg", *width, *height, *fps) {
                        return Err(format!("The camera has no MJPEG at {width}x{height} and {fps} fps."));
                    }
                    if *width > MAX_JPEG_SIDE || *height > MAX_JPEG_SIDE {
                        return Err(format!("MJPEG streams are at most {MAX_JPEG_SIDE} pixels per side."));
                    }
                    tokens(&format!("v4l2src device={device} ! image/jpeg,width={width},height={height},framerate={fps}/1 ! rtpjpegpay pt=26 mtu={rtp_mtu} !"))
                }
                (Codec::H264, Encoder::Camera) => {
                    if !camera.offers("h264", *width, *height, *fps) {
                        return Err(format!("The camera has no H.264 at {width}x{height} and {fps} fps."));
                    }
                    tokens(&format!(
                        "uvch264src device={device} name=src auto-start=true rate-control=cbr initial-bitrate={bps} average-bitrate={bps} peak-bitrate={peak} iframe-period=2000 \
                         src.vfsrc ! queue ! fakesink sync=false \
                         src.vidsrc ! queue ! video/x-h264,width={width},height={height},framerate={fps}/1 ! h264parse config-interval=-1 ! mpegtsmux alignment=7 !",
                        bps = kbps * 1000,
                        peak = kbps * 1200
                    ))
                }
                (Codec::H264, Encoder::Cpu) => {
                    let input = if camera.offers("yuyv", *width, *height, *fps) {
                        format!("v4l2src device={device} ! video/x-raw,format=YUY2,width={width},height={height},framerate={fps}/1")
                    } else if camera.offers("mjpeg", *width, *height, *fps) {
                        format!("v4l2src device={device} ! image/jpeg,width={width},height={height},framerate={fps}/1 ! jpegdec")
                    } else {
                        return Err(format!("The camera has no picture at {width}x{height} and {fps} fps."));
                    };
                    tokens(&format!(
                        "{input} ! videoconvert ! video/x-raw,format=I420 ! x264enc tune=zerolatency speed-preset=ultrafast threads=1 bframes=0 bitrate={kbps} vbv-buf-capacity=300 key-int-max={gop} \
                         ! video/x-h264,profile=constrained-baseline ! h264parse config-interval=-1 ! mpegtsmux alignment=7 !",
                        gop = fps * 2
                    ))
                }
            };
            line.extend(tokens(&sink));
            Ok(line)
        }
        Source::File { .. } => {
            let path = file.ok_or("There is no such file.")?;
            let mut line = vec!["filesrc".to_owned(), format!("location={}", path.to_string_lossy()), "!".to_owned()];
            if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ts")) {
                line.extend(tokens("tsparse set-timestamps=true alignment=7 !"));
            } else {
                line.extend(tokens("parsebin ! mpegtsmux alignment=7 !"));
            }
            line.extend(tokens(&format!("udpsink host=127.0.0.1 port={port} sync=true async=false")));
            Ok(line)
        }
        Source::Udp { .. } => Err("A UDP source needs no pipeline.".into()),
    }
}

/* ── the relay ── */

#[derive(Default)]
pub struct Stats {
    pub in_packets: AtomicU64,
    pub in_bytes: AtomicU64,
    pub sent_packets: AtomicU64,
    pub dropped: AtomicU64,
    /// Datagrams from senders not allowed, too large, or not of the stream's format.
    pub rejected: AtomicU64,
    pub send_errors: AtomicU64,
    /// When the last datagram arrived, in ms since the session started.
    pub last_in_ms: AtomicU64,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatsView {
    pub in_packets: u64,
    pub in_kbps: u64,
    pub sent_packets: u64,
    pub dropped: u64,
    pub rejected: u64,
    pub send_errors: u64,
    pub previews: usize,
}

/// What browsers receive on the preview socket.
#[derive(Clone, Debug)]
pub enum PreviewEvent {
    /// The stream's format, once known; sent again to each new browser.
    Format(Format),
    Packet(Bytes),
    Stopped,
}

/// Pacing for one output: a datagram leaves no sooner than the bits before it allow at `kbps`.
pub struct Pace {
    bits_per_ms: f64,
    next: Instant,
}

impl Pace {
    pub fn new(kbps: u32) -> Self {
        Pace { bits_per_ms: f64::from(kbps.max(64)), next: Instant::now() }
    }

    /// How long to wait at `now` before sending `bytes`.
    pub fn wait(&mut self, bytes: usize, now: Instant) -> Duration {
        let start = self.next.max(now);
        self.next = start + Duration::from_secs_f64(bytes as f64 * 8.0 / self.bits_per_ms / 1000.0);
        start - now
    }
}

/// Cuts an MPEG-TS datagram into datagrams of whole TS packets that fit `mtu`.
pub fn ts_chunks(datagram: &[u8], mtu: u32) -> impl Iterator<Item = &[u8]> {
    let per = ((mtu as usize).saturating_sub(28) / TS_PACKET).max(1) * TS_PACKET;
    datagram.chunks(per)
}

/// Who may feed a session: loopback for a GStreamer child, VPN peers for a received stream.
pub type Allow = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Sends one paced output from its queue, dropping what waited too long.
async fn paced(mut queue: mpsc::Receiver<(Instant, Bytes)>, socket: Arc<UdpSocket>, address: SocketAddr, kbps: u32, stats: Arc<Stats>) {
    let mut pace = Pace::new(kbps);
    while let Some((arrived, data)) = queue.recv().await {
        if arrived.elapsed() > MAX_LAG {
            stats.dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let wait = pace.wait(data.len(), Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        if socket.send_to(&data, address).await.is_ok() {
            stats.sent_packets.fetch_add(1, Ordering::Relaxed);
        } else {
            stats.send_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct Relay {
    started: Instant,
    input: UdpSocket,
    allow: Allow,
    outputs: Vec<Output>,
    mtu: u32,
    pace_kbps: u32,
    stats: Arc<Stats>,
    preview: broadcast::Sender<PreviewEvent>,
    format: Arc<Mutex<Option<Format>>>,
}

impl Relay {
    async fn run(self) {
        let send = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(socket) => Arc::new(socket),
            Err(error) => {
                log::warn!("media: no socket to send on: {error}");
                return;
            }
        };
        // Each output to another node has its own paced queue, so neither the preview nor the
        // other outputs wait for the radio.
        let mut queues = Vec::new();
        let mut hosts = Vec::new();
        let mut workers = Vec::new();
        for output in &self.outputs {
            match output {
                Output::Peer { address, .. } => {
                    let (sender, receiver) = mpsc::channel(PACE_QUEUE);
                    workers.push(tokio::spawn(paced(receiver, send.clone(), *address, self.pace_kbps, self.stats.clone())));
                    queues.push(sender);
                }
                Output::Host { address } => hosts.push(*address),
            }
        }
        let _workers = AbortOnDrop(workers);
        let mut buffer = vec![0u8; 65536];
        loop {
            let Ok((length, from)) = self.input.recv_from(&mut buffer).await else { break };
            let datagram = &buffer[..length];
            if length > MAX_DATAGRAM || !(self.allow)(from.ip()) {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Some(kind) = sniff(datagram) else {
                self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            {
                let mut known = self.format.lock().expect("media format lock");
                match *known {
                    None => {
                        *known = Some(kind);
                        let _ = self.preview.send(PreviewEvent::Format(kind));
                    }
                    Some(format) if format != kind => {
                        self.stats.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Some(_) => {}
                }
            }
            self.stats.in_packets.fetch_add(1, Ordering::Relaxed);
            self.stats.in_bytes.fetch_add(length as u64, Ordering::Relaxed);
            self.stats.last_in_ms.store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
            let data = Bytes::copy_from_slice(datagram);
            if self.preview.receiver_count() > 0 {
                let _ = self.preview.send(PreviewEvent::Packet(data.clone()));
            }
            for address in &hosts {
                // Hosts are on a local network: the datagram goes as it came.
                if send.send_to(&data, address).await.is_ok() {
                    self.stats.sent_packets.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.stats.send_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            if queues.is_empty() {
                continue;
            }
            let arrived = Instant::now();
            let parts: Vec<Bytes> = if kind == Format::Mpegts { ts_chunks(&data, self.mtu).map(|part| data.slice_ref(part)).collect() } else { vec![data] };
            for queue in &queues {
                for part in &parts {
                    if queue.try_send((arrived, part.clone())).is_err() {
                        self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.iter().for_each(tokio::task::JoinHandle::abort);
    }
}

/* ── the session ── */

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Running,
    /// The GStreamer child failed; it is started again every few seconds.
    Failed,
    /// A file that is not repeated played to its end.
    Ended,
}

#[derive(Clone, Debug, Serialize)]
pub struct OutputView {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    pub address: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionView {
    pub state: State,
    /// `producer` for a camera or file, `consumer` for a UDP source.
    pub role: &'static str,
    pub source: Source,
    pub outputs: Vec<OutputView>,
    pub format: Option<Format>,
    pub started_ts_ms: i64,
    pub stats: StatsView,
    pub error: Option<String>,
}

/// What the GStreamer supervisor reports to the session.
#[derive(Default)]
struct Child {
    error: Mutex<Option<String>>,
    failed: AtomicBool,
    ended: AtomicBool,
}

struct Session {
    source: Source,
    outputs: Vec<Output>,
    started: Instant,
    started_ts_ms: i64,
    stats: Arc<Stats>,
    format: Arc<Mutex<Option<Format>>>,
    child: Arc<Child>,
    _tasks: AbortOnDrop,
}

/// The node's media: at most one session at a time.
pub struct Media {
    session: Mutex<Option<Session>>,
    preview: broadcast::Sender<PreviewEvent>,
}

impl Default for Media {
    fn default() -> Self {
        Media { session: Mutex::new(None), preview: broadcast::channel(256).0 }
    }
}

/// Everything a start needs, checked by the caller.
pub struct Start {
    pub source: Source,
    pub outputs: Vec<Output>,
    /// For a camera source: the camera as enumerated.
    pub camera: Option<Camera>,
    /// For a file source: its path.
    pub file: Option<PathBuf>,
    pub mtu: u32,
    pub pace_kbps: u32,
    /// For a UDP source: which senders are relayed.
    pub allow: Allow,
}

impl Media {
    /// A preview subscription and the stream's format if already known. Subscribing first means
    /// a format found meanwhile still arrives as an event.
    pub fn subscribe(&self) -> (broadcast::Receiver<PreviewEvent>, Option<Format>) {
        let events = self.preview.subscribe();
        let format = self.session.lock().expect("media lock").as_ref().and_then(|session| *session.format.lock().expect("media format lock"));
        (events, format)
    }

    pub fn previews(&self) -> usize {
        self.preview.receiver_count()
    }

    pub fn running(&self) -> bool {
        self.session.lock().expect("media lock").is_some()
    }

    pub async fn start(&self, start: Start) -> Result<(), String> {
        if self.running() {
            return Err("busy".into());
        }
        let (bind, allow): (SocketAddr, Allow) = match start.source {
            Source::Udp { port } => ((Ipv4Addr::UNSPECIFIED, port).into(), start.allow),
            _ => ((Ipv4Addr::LOCALHOST, 0).into(), Arc::new(|ip: IpAddr| ip.is_loopback())),
        };
        let input = UdpSocket::bind(bind).await.map_err(|error| format!("Cannot listen on {bind}: {error}."))?;
        let port = input.local_addr().map_err(|error| error.to_string())?.port();
        let pipeline = match &start.source {
            Source::Udp { .. } => None,
            source => Some(pipeline(source, start.camera.as_ref(), start.file.as_deref(), port, start.mtu)?),
        };
        let started = Instant::now();
        let stats = Arc::new(Stats::default());
        let format = Arc::new(Mutex::new(None));
        let child = Arc::new(Child::default());
        let relay = Relay {
            started,
            input,
            allow,
            outputs: start.outputs.clone(),
            mtu: start.mtu,
            pace_kbps: start.pace_kbps,
            stats: stats.clone(),
            preview: self.preview.clone(),
            format: format.clone(),
        };
        let mut tasks = vec![tokio::spawn(relay.run())];
        if let Some(arguments) = pipeline {
            let repeat = matches!(start.source, Source::File { repeat: true, .. });
            tasks.push(tokio::spawn(supervise(arguments, repeat, child.clone())));
        }
        let tasks = AbortOnDrop(tasks);
        let mut session = self.session.lock().expect("media lock");
        if session.is_some() {
            return Err("busy".into());
        }
        *session = Some(Session { source: start.source, outputs: start.outputs, started, started_ts_ms: crate::clock::now() * 1000, stats, format, child, _tasks: tasks });
        Ok(())
    }

    pub fn stop(&self) -> bool {
        let stopped = self.session.lock().expect("media lock").take().is_some();
        if stopped {
            let _ = self.preview.send(PreviewEvent::Stopped);
        }
        stopped
    }

    pub fn view(&self) -> Option<SessionView> {
        let session = self.session.lock().expect("media lock");
        let session = session.as_ref()?;
        let seconds = session.started.elapsed().as_secs_f64().max(1.0);
        let stats = &session.stats;
        let silent_ms = (session.started.elapsed().as_millis() as u64).saturating_sub(stats.last_in_ms.load(Ordering::Relaxed));
        // A child that failed and was started again counts as running once data flows again.
        let state = if session.child.ended.load(Ordering::Relaxed) {
            State::Ended
        } else if session.child.failed.load(Ordering::Relaxed) && silent_ms > 3000 {
            State::Failed
        } else {
            State::Running
        };
        Some(SessionView {
            state,
            role: if matches!(session.source, Source::Udp { .. }) { "consumer" } else { "producer" },
            source: session.source.clone(),
            outputs: session
                .outputs
                .iter()
                .map(|output| match output {
                    Output::Peer { peer_id, address } => OutputView { kind: "peer", peer_id: Some(peer_id.clone()), address: address.to_string() },
                    Output::Host { address } => OutputView { kind: "host", peer_id: None, address: address.to_string() },
                })
                .collect(),
            format: *session.format.lock().expect("media format lock"),
            started_ts_ms: session.started_ts_ms,
            stats: StatsView {
                in_packets: stats.in_packets.load(Ordering::Relaxed),
                in_kbps: (stats.in_bytes.load(Ordering::Relaxed) as f64 * 8.0 / 1000.0 / seconds) as u64,
                sent_packets: stats.sent_packets.load(Ordering::Relaxed),
                dropped: stats.dropped.load(Ordering::Relaxed),
                rejected: stats.rejected.load(Ordering::Relaxed),
                send_errors: stats.send_errors.load(Ordering::Relaxed),
                previews: self.preview.receiver_count(),
            },
            error: session.child.error.lock().expect("media error lock").clone(),
        })
    }
}

fn gst_command(arguments: &[String]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("nice");
    command.args(["-n", "10", "gst-launch-1.0", "-q", "-e"]).args(arguments).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    // The child dies with the hub, even when the hub exits without unwinding. `nice` execs,
    // and the setting survives the exec.
    #[cfg(target_os = "linux")]
    // SAFETY: prctl is async-signal-safe and only changes the child being started.
    unsafe {
        command.pre_exec(|| if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) });
    }
    command
}

/// Runs the GStreamer child at a lower priority than the radio. It is started again after a
/// failure and at the end of a repeated file; the last failure is kept for the session view.
async fn supervise(arguments: Vec<String>, repeat: bool, report: Arc<Child>) {
    let fail = |message: String| {
        *report.error.lock().expect("media error lock") = Some(message);
        report.failed.store(true, Ordering::Relaxed);
    };
    let mut instant_runs = 0;
    loop {
        let mut child = match gst_command(&arguments).spawn() {
            Ok(child) => child,
            Err(error) => {
                fail(format!("GStreamer could not start: {error}."));
                tokio::time::sleep(RETRY_AFTER).await;
                continue;
            }
        };
        let started = Instant::now();
        let mut last: VecDeque<String> = VecDeque::new();
        if let Some(stderr) = child.stderr.take() {
            let mut reader = BufReader::new(stderr);
            let mut line = Vec::new();
            while reader.read_until(b'\n', &mut line).await.is_ok_and(|read| read > 0) {
                if last.len() == STDERR_LINES {
                    last.pop_front();
                }
                last.push_back(String::from_utf8_lossy(&line).trim_end().chars().take(300).collect());
                line.clear();
            }
        }
        let clean = child.wait().await.is_ok_and(|status| status.success());
        let quick = started.elapsed() < INSTANT_RUN;
        instant_runs = if quick { instant_runs + 1 } else { 0 };
        if clean && !repeat {
            report.ended.store(true, Ordering::Relaxed);
            return;
        }
        if instant_runs >= INSTANT_RUNS {
            fail("The stream ends as soon as it starts; it is not started again.".into());
            return;
        }
        if clean {
            report.failed.store(false, Ordering::Relaxed);
        } else {
            let detail = last.into_iter().collect::<Vec<_>>().join(" ");
            log::warn!("media: GStreamer ended, starting it again: {detail}");
            fail(if detail.is_empty() { "The stream's GStreamer process ended.".into() } else { detail });
        }
        if quick || !clean {
            tokio::time::sleep(RETRY_AFTER).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BRIO: &str = "ioctl: VIDIOC_ENUM_FMT\n\tType: Video Capture\n\n\t[0]: 'YUYV' (YUYV 4:2:2)\n\t\tSize: Discrete 640x480\n\t\t\tInterval: Discrete 0.033s (30.000 fps)\n\t\t\tInterval: Discrete 0.200s (5.000 fps)\n\t[1]: 'MJPG' (Motion-JPEG, compressed)\n\t\tSize: Discrete 1280x720\n\t\t\tInterval: Discrete 0.033s (30.000 fps)\n\t\t\tInterval: Discrete 0.133s (7.500 fps)\n";

    fn brio() -> Camera {
        Camera { device: "/dev/video0".into(), name: "BRIO".into(), formats: parse_formats(BRIO) }
    }

    fn camera_source(width: u32, height: u32, fps: u32, codec: Codec, encoder: Encoder) -> Source {
        Source::Camera { device: "/dev/video0".into(), width, height, fps, codec, encoder, bitrate_kbps: Some(500) }
    }

    #[test]
    fn camera_formats_are_read_from_v4l2_ctl() {
        let formats = parse_formats(BRIO);
        assert_eq!(formats.len(), 2);
        assert_eq!(formats[1].format, "mjpeg");
        assert_eq!(formats[1].sizes[0], CameraSize { width: 1280, height: 720, fps: vec![30.0, 7.5] });
        assert!(parse_formats("[0]: 'GREY' (8-bit Greyscale)\n\tSize: Discrete 340x340\n").is_empty());
    }

    #[test]
    fn pipelines_follow_the_choice_and_check_the_camera() {
        let camera = brio();
        let line = pipeline(&camera_source(1280, 720, 30, Codec::Mjpeg, Encoder::Camera), Some(&camera), None, 5000, 786).unwrap().join(" ");
        assert!(line.contains("rtpjpegpay pt=26 mtu=758") && line.contains("port=5000"), "{line}");
        let line = pipeline(&camera_source(640, 480, 5, Codec::H264, Encoder::Cpu), Some(&camera), None, 5000, 786).unwrap().join(" ");
        assert!(line.contains("format=YUY2") && line.contains("bitrate=500") && line.contains("key-int-max=10"), "{line}");
        assert!(pipeline(&camera_source(640, 480, 30, Codec::Mjpeg, Encoder::Camera), Some(&camera), None, 5000, 786).is_err());
        assert!(pipeline(&camera_source(640, 480, 30, Codec::H264, Encoder::Camera), Some(&camera), None, 5000, 786).is_err());
    }

    #[test]
    fn file_paths_stay_one_argument_and_names_are_plain() {
        let source = Source::File { name: "clip.ts".into(), repeat: false };
        let line = pipeline(&source, None, Some(Path::new("/usr/local/media/clip.ts")), 5000, 786).unwrap();
        assert_eq!(line[1], "location=/usr/local/media/clip.ts");
        assert!(valid_file_name("demo-720p_30.ts"));
        for bad in ["", ".hidden.ts", "-x.ts", "a b.ts", "a\tb.ts", "a/b.ts", "a\u{a0}b.ts", "x!y.ts"] {
            assert!(!valid_file_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn streams_are_recognised_and_ts_fits_the_mtu() {
        assert_eq!(sniff(&[0x47; 1316]), Some(Format::Mpegts));
        assert_eq!(sniff(&[0x80, 26, 0, 0]), Some(Format::RtpJpeg));
        assert_eq!(sniff(&[0x80, 96, 0, 0]), None);
        let chunks: Vec<usize> = ts_chunks(&[0x47; 1316], 786).map(<[u8]>::len).collect();
        assert_eq!(chunks, vec![752, 564]);
    }

    #[test]
    fn pacing_spreads_datagrams_at_the_rate() {
        let mut pace = Pace::new(1000);
        let now = Instant::now();
        assert_eq!(pace.wait(1000, now), Duration::ZERO);
        let second = pace.wait(1000, now);
        assert!(second > Duration::from_micros(7900) && second < Duration::from_micros(8100), "{second:?}");
        // Time that passed idle is not saved up as a burst.
        assert_eq!(pace.wait(1000, now + Duration::from_secs(1)), Duration::ZERO);
    }

    #[tokio::test]
    async fn the_relay_cuts_ts_for_peers_and_rejects_the_rest() {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let input = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let to = input.local_addr().unwrap();
        let stats = Arc::new(Stats::default());
        let relay = Relay {
            started: Instant::now(),
            input,
            allow: Arc::new(|ip: IpAddr| ip.is_loopback()),
            outputs: vec![Output::Peer { peer_id: "p".into(), address: peer.local_addr().unwrap() }],
            mtu: 786,
            pace_kbps: 100_000,
            stats: stats.clone(),
            preview: broadcast::channel(16).0,
            format: Arc::new(Mutex::new(None)),
        };
        let task = tokio::spawn(relay.run());
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        sender.send_to(&[0x47; 1316], to).await.unwrap();
        // Another format than the stream's, and an oversized datagram.
        sender.send_to(&[0x80, 26, 0, 0], to).await.unwrap();
        sender.send_to(&[0u8; 3000], to).await.unwrap();
        let mut buffer = [0u8; 2048];
        let first = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buffer)).await.unwrap().unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buffer)).await.unwrap().unwrap();
        assert_eq!((first, second), (752, 564));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(stats.rejected.load(Ordering::Relaxed), 2);
        task.abort();
    }
}
