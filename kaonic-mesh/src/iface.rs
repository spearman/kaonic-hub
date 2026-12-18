//! Reticulum over one radio: a reticulum-rs interface whose packets travel as
//! FEC-coded `kaonic-net` frames (`kaonic-fec`).
//!
//! A packet becomes one to three frames (segments); received frames are
//! decoded and reassembled before Reticulum sees them. Every packet is
//! broadcast on the air: the radio has no addressing of its own.
//!
//! Decoding runs on its own thread, so correcting a damaged frame never stalls the
//! runtime (radio, voice, HTTP) on the board's single core.
//! Sending goes through a queue in three classes, voice first, then control
//! (announces, link setup, keepalives), then bulk link data; Reticulum hands over
//! a packet without waiting for the radio, and bulk is dropped, oldest first,
//! rather than holding up voice or control when the channel is full.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kaonic_frame::frame::{Frame, FrameSegment};
use kaonic_net::error::NetworkError;
use kaonic_net::network::Network;
use rand::rngs::OsRng;
use reticulum::buffer::{InputBuffer, OutputBuffer};
use reticulum::hash::AddressHash;
use reticulum::iface::{Interface, InterfaceContext, RxMessage, TxMessage};
use reticulum::packet::{DestinationType, Packet, PacketContext, PacketType};
use reticulum::serde::Serialize;

use crate::log_limit::LogLimit;
use crate::radio::{FRAME_SIZE, RadioSocket};
use crate::settings::RadioSettings;
use crate::traffic::{Direction, FrameKind, FrameRecord, PacketInfo, Tapped, Traffic};

/// The largest Reticulum packet: two header bytes, a transport and a destination hash, a
/// context byte, and the data.
const MAX_PACKET: usize = 2 + 16 + 16 + 1 + reticulum::packet::PACKET_MDU;
const SEGMENTS: usize = 3;
const REASSEMBLY_QUEUE: usize = 32;
/// Frames waiting for the decode thread; more are dropped (the radio outran the CPU).
const DECODE_QUEUE: usize = 64;
/// Packets waiting to go on the air, per class: voice, control, bulk.
const TX_LIMITS: [usize; 3] = [16, 64, 24];
/// Bulk that waited longer than this is stale: dropped, so queues do not turn into delay
/// (TCP and the VPN's repair react to a loss far sooner than to a growing round trip).
const BULK_SOJOURN: std::time::Duration = std::time::Duration::from_millis(150);
/// A radio fault repeats for every packet: it is logged at most this often.
const FAULT_LOG_EVERY: Duration = Duration::from_secs(10);

type Coder = fec::FecCoder;

type RadioNetwork = Network<FRAME_SIZE, SEGMENTS, REASSEMBLY_QUEUE, Coder>;

/// Frames coded with `kaonic-fec`, and the pacing, listen-window and answer-guard settings,
/// tunable through `KAONIC_*` environment variables.
mod fec {
    use kaonic_frame::frame::Frame;
    use kaonic_net::coder::PacketCoder;
    use kaonic_net::error::NetworkError;
    use kaonic_net::packet::Packet;

    use super::FRAME_SIZE;

    /// A switch that is `on` unless the environment sets it to 1 or 0; other values are ignored.
    fn flag_or(name: &str, on: bool) -> bool {
        match std::env::var(name).as_deref() {
            Ok("1") => true,
            Ok("0") => false,
            _ => on,
        }
    }

    fn flag(name: &str) -> bool {
        flag_or(name, false)
    }

    /// `KAONIC_PRECISE_TIMER=1`: pace frames with a timerfd instead of tokio's 1 ms timer wheel.
    pub fn precise_timer() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| flag("KAONIC_PRECISE_TIMER"))
    }

    /// `KAONIC_BULK_NO_ANSWER_GUARD=1`: bulk link data skips the answer guard; control keeps it.
    pub fn bulk_skips_answer_guard() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| flag("KAONIC_BULK_NO_ANSWER_GUARD"))
    }

    /// A one-shot timerfd on CLOCK_MONOTONIC, polled by the runtime: microsecond wake-ups.
    #[cfg(target_os = "linux")]
    pub struct PreciseTimer(tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>);

    /// Elsewhere there is no timerfd: never constructed.
    #[cfg(not(target_os = "linux"))]
    pub struct PreciseTimer;

    #[cfg(not(target_os = "linux"))]
    impl PreciseTimer {
        pub fn new() -> std::io::Result<Self> {
            Err(std::io::ErrorKind::Unsupported.into())
        }

        pub async fn sleep_until(&self, deadline: tokio::time::Instant) {
            tokio::time::sleep_until(deadline).await;
        }
    }

    #[cfg(target_os = "linux")]
    impl PreciseTimer {
        pub fn new() -> std::io::Result<Self> {
            use std::os::fd::FromRawFd;
            // SAFETY: plain syscall; the result is checked before use.
            let fd = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: fd is a fresh descriptor owned by nobody else.
            let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            // SAFETY: the descriptor is owned by the AsyncFd from here on, so it stays open while registered.
            Ok(Self(unsafe { tokio::io::unix::AsyncFd::register(owned) }?))
        }

        pub async fn sleep_until(&self, deadline: tokio::time::Instant) {
            use std::os::fd::AsRawFd;
            let now = tokio::time::Instant::now();
            if deadline <= now {
                return;
            }
            let wait = deadline - now;
            let spec = libc::itimerspec {
                it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
                it_value: libc::timespec { tv_sec: wait.as_secs() as libc::time_t, tv_nsec: wait.subsec_nanos() as libc::c_long },
            };
            let fd = self.0.get_ref().as_raw_fd();
            // SAFETY: valid fd and itimerspec.
            if unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) } != 0 {
                tokio::time::sleep_until(deadline).await;
                return;
            }
            loop {
                let Ok(mut ready) = self.0.readable().await else { return };
                let mut expirations = 0u64;
                // SAFETY: reads 8 bytes into a u64.
                let read = unsafe { libc::read(fd, (&mut expirations as *mut u64).cast(), 8) };
                if read == 8 {
                    return;
                }
                ready.clear_ready();
            }
        }
    }

    /// Per-frame timing of the send loop, logged every few seconds.
    #[derive(Default)]
    pub struct TxTiming {
        frames: u64,
        late_us: u64,
        late_max_us: u64,
        answer_waits: u64,
        answer_us: u64,
        send_us: u64,
        send_max_us: u64,
        prep_us: u64,
        cycle_us: u64,
        airtime_us: u64,
        last_start: Option<tokio::time::Instant>,
        since: Option<tokio::time::Instant>,
    }

    impl TxTiming {
        #[allow(clippy::too_many_arguments)]
        pub fn frame(&mut self, iface: &str, prep: std::time::Duration, late: std::time::Duration, answer: std::time::Duration, send: std::time::Duration, airtime_us: u64, started: tokio::time::Instant) {
            let us = |d: std::time::Duration| d.as_micros() as u64;
            self.frames += 1;
            self.prep_us += us(prep);
            self.late_us += us(late);
            self.late_max_us = self.late_max_us.max(us(late));
            if !answer.is_zero() {
                self.answer_waits += 1;
                self.answer_us += us(answer);
            }
            self.send_us += us(send);
            self.send_max_us = self.send_max_us.max(us(send));
            self.airtime_us += airtime_us;
            if let Some(last) = self.last_start {
                self.cycle_us += us(started - last);
            }
            self.last_start = Some(started);
            let since = *self.since.get_or_insert(started);
            if started - since >= std::time::Duration::from_secs(5) && self.frames > 1 {
                let n = self.frames;
                log::debug!(
                    "txtiming {iface}: {n} frames, cycle {} us (airtime {}), prep {}, timer late {} (max {}), answer-guard waits {} avg {} us, send {} (max {})",
                    self.cycle_us / (n - 1), self.airtime_us / n, self.prep_us / n, self.late_us / n, self.late_max_us,
                    self.answer_waits, self.answer_us / self.answer_waits.max(1), self.send_us / n, self.send_max_us
                );
                *self = Self { last_start: Some(started), since: Some(started), ..Self::default() };
            }
        }
    }

    fn env_ms(name: &str) -> Option<std::time::Duration> {
        std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok()).map(std::time::Duration::from_millis)
    }

    /// Shortest listen-window period: a window after every frame would leave no room to send.
    const LISTEN_PERIOD_MIN: std::time::Duration = std::time::Duration::from_millis(10);

    /// `KAONIC_ANSWER_GUARD_MS` / `KAONIC_ANSWER_JITTER_MS` override the answer guard and its jitter.
    pub fn answer_guard() -> (std::time::Duration, std::time::Duration) {
        static GUARD: std::sync::OnceLock<(std::time::Duration, std::time::Duration)> = std::sync::OnceLock::new();
        *GUARD.get_or_init(|| {
            (env_ms("KAONIC_ANSWER_GUARD_MS").unwrap_or(std::time::Duration::from_millis(11)), env_ms("KAONIC_ANSWER_JITTER_MS").unwrap_or(std::time::Duration::from_millis(1)))
        })
    }

    /// `KAONIC_LISTEN_EVERY_MS` + `KAONIC_LISTEN_MS`: after sending for that long, stay quiet for a
    /// listen window, so neighbours can answer (keepalives, proofs, voice) during a long burst.
    pub fn listen_window() -> Option<(std::time::Duration, std::time::Duration)> {
        static WINDOW: std::sync::OnceLock<Option<(std::time::Duration, std::time::Duration)>> = std::sync::OnceLock::new();
        *WINDOW.get_or_init(|| {
            let every = env_ms("KAONIC_LISTEN_EVERY_MS").unwrap_or(std::time::Duration::from_millis(250)).max(LISTEN_PERIOD_MIN);

            Some((every, env_ms("KAONIC_LISTEN_MS").unwrap_or(std::time::Duration::from_millis(18))))
        })
    }

    /// `KAONIC_ANSWER_WAIT_QUIET` (on; 0 turns it off): an answer waits until the channel has really
    /// been quiet for the answer guard, re-checked up to `KAONIC_ANSWER_MAX_WAIT_MS`, so it lands
    /// in a sender's listen window.
    pub fn answer_waits_for_quiet() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| flag_or("KAONIC_ANSWER_WAIT_QUIET", true))
    }

    /// `KAONIC_LISTEN_DYNAMIC` (on; 0 turns it off): the listen window period adapts to demand. A window a neighbour
    /// used halves the period (down to `KAONIC_LISTEN_MIN_MS`, default 60); an unused one grows it
    /// by half (up to `KAONIC_LISTEN_MAX_MS`, default 1000). A neighbour heard mid-burst sets the
    /// minimum at once. A window stays open while neighbours keep talking, up to 4× its length.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn listen_dynamic() -> Option<(std::time::Duration, std::time::Duration)> {
        static DYNAMIC: std::sync::OnceLock<Option<(std::time::Duration, std::time::Duration)>> = std::sync::OnceLock::new();
        *DYNAMIC.get_or_init(|| {
            flag_or("KAONIC_LISTEN_DYNAMIC", true).then(|| {
                let min = env_ms("KAONIC_LISTEN_MIN_MS").unwrap_or(std::time::Duration::from_millis(60)).max(LISTEN_PERIOD_MIN);

                (min, env_ms("KAONIC_LISTEN_MAX_MS").unwrap_or(std::time::Duration::from_secs(1)).max(min))
            })
        })
    }

    /// `KAONIC_TX_THREAD` (on; 0 turns it off): frames are paced and sent by a real-time thread,
    /// not the runtime.
    pub fn tx_thread_enabled() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| flag_or("KAONIC_TX_THREAD", true))
    }

    /// Frame flag: the sender listens now; a neighbour may answer at once, without the guard.
    #[cfg(target_os = "linux")]
    const TURN: u8 = kaonic_fec::FLAG_A;
    /// Frame flag: the last answer in a handed-over turn; the channel goes back.
    #[cfg(target_os = "linux")]
    const DONE: u8 = kaonic_fec::FLAG_B;
    /// How long a sender that handed over waits for the first answer: the neighbour's wake-up,
    /// channel check and a short frame on air, as it is heard only once received in full.
    #[cfg(target_os = "linux")]
    const REPLY_WAIT: std::time::Duration = std::time::Duration::from_millis(10);
    /// How long it keeps listening after an answer not marked DONE.
    #[cfg(target_os = "linux")]
    const REPLY_GAP: std::time::Duration = std::time::Duration::from_millis(8);
    /// How long a handed-over turn stays open for this node to go on answering after its own
    /// frame. Kept well inside the sender's waits, so an answer never starts after the sender took
    /// the channel back.
    #[cfg(target_os = "linux")]
    const TURN_START: std::time::Duration = std::time::Duration::from_millis(4);
    /// How long after a TURN or DONE frame arrived this node may start answering it: inside the
    /// sender's `REPLY_WAIT`, with room for the answer to be built.
    #[cfg(target_os = "linux")]
    const TURN_ANSWER: std::time::Duration = std::time::Duration::from_millis(8);

    /// What the TX thread has heard on the channel.
    #[cfg(target_os = "linux")]
    struct Heard {
        /// When the last frame arrived.
        at: std::time::Instant,
        /// This node holds a handed-over turn until then.
        granted_until: Option<std::time::Instant>,
        /// A DONE frame came in.
        done: bool,
    }

    #[cfg(target_os = "linux")]
    impl Heard {
        fn granted(&self) -> bool {
            self.granted_until.is_some_and(|until| std::time::Instant::now() < until)
        }
    }

    /// Bytes queued below this socket and not yet sent: frames in the kernel queue or the driver.
    #[cfg(target_os = "linux")]
    fn queued(fd: &std::os::fd::OwnedFd) -> Option<libc::c_int> {
        use std::os::fd::AsRawFd;
        let mut queued: libc::c_int = 0;
        // SAFETY: TIOCOUTQ/SIOCOUTQ writes one c_int.
        (unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCOUTQ, &mut queued) } == 0).then_some(queued)
    }

    /// How long ago the last frame read from `fd` arrived, from its kernel receive stamp
    /// (SIOCGSTAMP); zero when the kernel has none.
    #[cfg(target_os = "linux")]
    fn received_ago(fd: &std::os::fd::OwnedFd) -> std::time::Duration {
        use std::os::fd::AsRawFd;
        const SIOCGSTAMP: libc::c_ulong = 0x8906;
        let mut stamp = libc::timeval { tv_sec: 0, tv_usec: 0 };

        // SAFETY: SIOCGSTAMP writes one timeval.
        if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGSTAMP as _, &mut stamp) } != 0 {
            return std::time::Duration::ZERO;
        }

        let at = std::time::UNIX_EPOCH + std::time::Duration::new(stamp.tv_sec as u64, stamp.tv_usec as u32 * 1000);
        // A clock step makes the stamp useless; then the frame counts as just heard.
        std::time::SystemTime::now().duration_since(at).ok().filter(|ago| *ago < std::time::Duration::from_secs(10)).unwrap_or_default()
    }

    /// Waits until at most one frame is still queued below this socket, `unit` being what one
    /// frame costs there. The frame on air and the next one in the driver keep the radio busy; more
    /// would wait in the kernel queue and be dropped there without the sender knowing, so the radio
    /// sets the pace. Gives up after 100 ms.
    #[cfg(target_os = "linux")]
    fn wait_for_room(fd: &std::os::fd::OwnedFd, unit: libc::c_int) {
        if unit <= 0 {
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
        while queued(fd).is_some_and(|queued| queued > unit + unit / 2) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
    }

    /// One encoded frame for the TX thread.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub struct TxJob {
        pub frame: Vec<u8>,
        pub airtime_us: u64,
        pub answers: bool,
    }

    /// Starts the TX thread on its own send-only packet socket; frames go through a one-slot channel.
    #[cfg(target_os = "linux")]
    pub fn spawn_tx_thread(iface: &str, counters: std::sync::Arc<std::sync::Mutex<super::Counters>>) -> std::io::Result<tokio::sync::mpsc::Sender<TxJob>> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::time::{Duration, Instant};
        let name = std::ffi::CString::new(iface).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: valid C string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        // SAFETY: plain socket(2); blocking, send-only (bound with protocol zero).
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fresh descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: all-zero sockaddr_ll is valid.
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as libc::c_ushort;
        address.sll_ifindex = index as libc::c_int;
        // SAFETY: address initialised and sized.
        if unsafe { libc::bind(fd.as_raw_fd(), &address as *const libc::sockaddr_ll as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // A second socket that hears every frame on the interface, read only by this thread, so an
        // answer knows when the channel was last busy without waiting for the runtime.
        // SAFETY: plain socket(2).
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fresh descriptor.
        let listen = unsafe { OwnedFd::from_raw_fd(raw) };
        let ignore_outgoing: libc::c_int = 1;

        // Without it this node hears its own frames and takes them for a neighbour's.
        // SAFETY: valid option value.
        if unsafe { libc::setsockopt(listen.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_IGNORE_OUTGOING, (&ignore_outgoing as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) } != 0 {
            log::warn!("radio-tx {iface}: cannot ignore outgoing frames: {}", std::io::Error::last_os_error());
        }

        let mut heard_address = address;
        heard_address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        // SAFETY: address initialised and sized.
        if unsafe { libc::bind(listen.as_raw_fd(), &heard_address as *const libc::sockaddr_ll as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<TxJob>(1);
        let iface = iface.to_owned();
        std::thread::Builder::new().name("radio-tx".into()).spawn(move || {
            let param = libc::sched_param { sched_priority: 30 };
            // SAFETY: valid sched_param for this thread.
            if unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) } != 0 {
                log::warn!("radio-tx: no SCHED_FIFO: {}", std::io::Error::last_os_error());
            }
            let guard = frame_guard();
            let (answer_guard, answer_jitter) = answer_guard();
            let mut quiet_until = Instant::now();
            let mut burst_start: Option<Instant> = None;
            let mut timing = TxTiming::default();
            let mut heard = Heard { at: Instant::now(), granted_until: None, done: false };
            let mut window_due: Option<Duration> = None;
            let dynamic = listen_dynamic();
            let mut period = listen_window().map_or(Duration::from_millis(500), |(every, _)| every);
            let (mut windows, mut used_windows, mut period_sum_ms) = (0u64, 0u64, 0u64);
            let mut unit: libc::c_int = 0;
            let mut sink = vec![0u8; 64];
            let mut fault_log = crate::log_limit::LogLimit::new(super::FAULT_LOG_EVERY);
            // Reads every frame queued on the listening socket; true if there was one. A frame
            // marked TURN or DONE hands this node the channel; an unmarked one (its sender going
            // on) takes it back. Times come from the kernel's receive stamp, so frames that waited
            // in the socket while this thread was idle count as old.
            let mut drain = |heard: &mut Heard| {
                let mut any = false;
                loop {
                    // SAFETY: the buffer is valid for its length; frames are truncated, only their header matters.
                    let n = unsafe { libc::recv(listen.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len(), libc::MSG_DONTWAIT | libc::MSG_TRUNC) };
                    if n < 0 {
                        break;
                    }
                    any = true;

                    let at = Instant::now().checked_sub(received_ago(&listen)).unwrap_or_else(Instant::now);

                    heard.at = heard.at.max(at);

                    let flags = kaonic_fec::flags(&sink[..(n as usize).min(sink.len())]);

                    if flags & DONE != 0 {
                        heard.done = true;
                    }
                    heard.granted_until = (flags & (TURN | DONE) != 0).then(|| at + TURN_ANSWER);
                }
                any
            };
            while let Some(job) = rx.blocking_recv() {
                // A neighbour heard while this node is mid-burst wants the air now.
                if drain(&mut heard) && dynamic.is_some() && burst_start.is_some() {
                    period = dynamic.map_or(period, |(min, _)| min);
                }
                let ready = Instant::now();
                if quiet_until > ready {
                    std::thread::sleep(quiet_until - ready);
                }
                let late = Instant::now().saturating_duration_since(quiet_until.max(ready));
                let answer_start = Instant::now();
                if job.answers && !heard.granted() {
                    let give_up = answer_start + answer_max_wait();
                    let jitter = Duration::from_micros(rand::random::<u64>() % (answer_jitter.as_micros() as u64 + 1));
                    loop {
                        drain(&mut heard);
                        let clear = heard.at + answer_guard + jitter;
                        let now = Instant::now();
                        if now >= clear || now >= give_up || heard.granted() {
                            break;
                        }
                        // Sleep until clear, waking early if a frame is heard.
                        let mut poll = libc::pollfd { fd: listen.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                        let wait_ms = (clear.min(give_up) - now).as_micros().div_ceil(1000) as libc::c_int;
                        // SAFETY: one valid pollfd.
                        unsafe { libc::poll(&mut poll, 1, wait_ms) };
                        if !answer_waits_for_quiet() {
                            break;
                        }
                    }
                }
                wait_for_room(&fd, unit);
                let started = Instant::now();
                quiet_until = started + Duration::from_micros(job.airtime_us) + guard;
                if let Some((_, window)) = listen_window() {
                    let every = period;
                    let burst = match burst_start {
                        Some(start) if started.saturating_duration_since(start) < every + window * 4 => start,
                        _ => started,
                    };
                    if started.saturating_duration_since(burst) >= every {
                        window_due = Some(window);
                        burst_start = None;
                    } else {
                        burst_start = Some(burst);
                    }
                }
                // A listen window follows this frame: hand the channel over. In a handed-over turn,
                // the last frame queued gives it back.
                let mut frame = job.frame;
                let mut flags = if window_due.is_some() { TURN } else { 0 };
                if heard.granted() {
                    if rx.is_empty() {
                        flags |= DONE;
                        heard.granted_until = None;
                    } else {
                        // The next answer starts right after this one.
                        heard.granted_until = Some(Instant::now() + Duration::from_micros(job.airtime_us) + TURN_START);
                    }
                }
                kaonic_fec::set_flags(&mut frame, flags);
                let before = queued(&fd).unwrap_or(0);
                // SAFETY: the slice is valid for its length during the call.
                let sent = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
                // What this frame added below the socket, unless the one before left meanwhile.
                if let Some(after) = queued(&fd).filter(|&after| after > before) {
                    unit = after - before;
                }
                if let Some(window) = window_due.take() {
                    // The window must be silence on air: wait until the driver has sent everything
                    // queued (SIOCOUTQ 0), then stay quiet for the window.
                    let deadline = Instant::now() + Duration::from_millis(60);
                    loop {
                        let mut queued: libc::c_int = 0;
                        // SAFETY: TIOCOUTQ/SIOCOUTQ writes one c_int.
                        let ok = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCOUTQ, &mut queued) } == 0;
                        if !ok || queued == 0 || Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    let open = quiet_until.max(Instant::now());
                    if let Some((min, max)) = dynamic {
                        // Listen actively: the window stays open while neighbours keep talking.
                        if open > Instant::now() {
                            std::thread::sleep(open - Instant::now());
                        }
                        drain(&mut heard);
                        heard.done = false;
                        let mut close = open + REPLY_WAIT;
                        let mut used = false;
                        loop {
                            let now = Instant::now();
                            if now >= close {
                                break;
                            }
                            let mut poll = libc::pollfd { fd: listen.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                            let wait_ms = (close - now).as_micros().div_ceil(1000) as libc::c_int;
                            // SAFETY: one valid pollfd.
                            unsafe { libc::poll(&mut poll, 1, wait_ms) };
                            if drain(&mut heard) {
                                used = true;
                                if heard.done {
                                    break;
                                }
                                close = (heard.at + REPLY_GAP).min(open + window * 4).max(close);
                            }
                        }
                        period = if used { (period / 2).max(min) } else { (period * 3 / 2).min(max) };
                        windows += 1;
                        used_windows += u64::from(used);
                        period_sum_ms += period.as_millis() as u64;
                        if windows % 20 == 0 {
                            log::debug!("listen {iface}: last 20 windows, {used_windows} used, period avg {} ms, now {} ms", period_sum_ms / 20, period.as_millis());
                            used_windows = 0;
                            period_sum_ms = 0;
                        }
                        quiet_until = Instant::now();
                    } else {
                        quiet_until = open + window;
                    }
                }
                if sent < 0 {
                    let error = std::io::Error::last_os_error();

                    counters.lock().expect("counters lock").tx_errors += 1;
                    if let Some(skipped) = fault_log.allow(Instant::now()) {
                        log::warn!("radio-tx {iface}: send: {error} ({skipped} more not logged)");
                    }
                }
                timing.frame(&iface, Duration::ZERO, late, started - answer_start, started.elapsed(), job.airtime_us, tokio::time::Instant::from_std(started));
            }
        })?;
        Ok(tx)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn spawn_tx_thread(_iface: &str, _counters: std::sync::Arc<std::sync::Mutex<super::Counters>>) -> std::io::Result<tokio::sync::mpsc::Sender<TxJob>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    /// `KAONIC_ANSWER_MAX_WAIT_MS`: how long an answer waits for quiet before sending anyway.
    pub fn answer_max_wait() -> std::time::Duration {
        static WAIT: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
        *WAIT.get_or_init(|| env_ms("KAONIC_ANSWER_MAX_WAIT_MS").unwrap_or(std::time::Duration::from_millis(1200)))
    }

    /// Frames coded by kaonic-net's FEC coder at `KAONIC_FEC_LEVEL` 1 (default) or 4. The decoder
    /// reads the level from each frame, so either side decodes both.
    pub enum FecCoder {
        L1(kaonic_net::coder::FecPacketCoder<FRAME_SIZE, 1>),
        L4(kaonic_net::coder::FecPacketCoder<FRAME_SIZE, 4>),
    }

    impl FecCoder {
        pub fn new() -> Self {
            match std::env::var("KAONIC_FEC_LEVEL").as_deref() {
                Ok("4") => Self::L4(Default::default()),
                _ => Self::L1(Default::default()),
            }
        }

        fn stats(&self) -> kaonic_net::coder::FecStats {
            match self {
                Self::L1(coder) => coder.stats(),
                Self::L4(coder) => coder.stats(),
            }
        }
    }

    impl PacketCoder<FRAME_SIZE> for FecCoder {
        // The smaller of the two levels' segments, so packets are split the same way at either.
        const MAX_PAYLOAD_SIZE: usize = <kaonic_net::coder::FecPacketCoder<FRAME_SIZE, 1> as PacketCoder<FRAME_SIZE>>::MAX_PAYLOAD_SIZE;

        fn encode(&mut self, input: &Packet<FRAME_SIZE>, output: &mut Frame<FRAME_SIZE>) -> Result<(), NetworkError> {
            match self {
                Self::L1(coder) => coder.encode(input, output),
                Self::L4(coder) => coder.encode(input, output),
            }
        }

        fn decode(&mut self, input: &Frame<FRAME_SIZE>, output: &mut Packet<FRAME_SIZE>) -> Result<(), NetworkError> {
            let result = match self {
                Self::L1(coder) => coder.decode(input, output),
                Self::L4(coder) => coder.decode(input, output),
            };
            let stats = self.stats();

            if stats.frames % 2000 == 0 {
                log::debug!("fec: {} frames, {} corrected ({} bytes), {} failed", stats.frames, stats.corrected_frames, stats.corrected_bytes, stats.failed);
            }
            result
        }
    }

    pub fn frame_guard() -> std::time::Duration {
        static GUARD: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
        *GUARD.get_or_init(|| {
            let ms = std::env::var("KAONIC_FRAME_GUARD_MS").ok().and_then(|v| v.parse::<u64>().ok());
            ms.map_or(std::time::Duration::from_millis(1), std::time::Duration::from_millis)
        })
    }
}

/// What the radio heard from each direct neighbour, by destination hash.
/// The signal of the last first-hand announce from each destination, until the transport has
/// checked the announce's signature and the mesh takes it (`node.rs`). Anyone can transmit
/// announce-shaped frames, so it holds at most `NEIGHBOURS_MAX` entries, the newest.
pub type Neighbours = Arc<Mutex<HashMap<AddressHash, (i8, std::time::Instant)>>>;
pub const NEIGHBOURS_MAX: usize = 64;

/// Counters for the API and for finding faults in the field.
#[derive(Clone, Debug, Default)]
pub struct Counters {
    pub rx_frames: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_decode_errors: u64,
    pub tx_frames: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    pub last_rssi: Option<i8>,
    /// Estimated time on air, microseconds.
    pub rx_airtime_us: u64,
    pub tx_airtime_us: u64,
    /// Frames dropped because decoding fell behind.
    pub rx_queue_drops: u64,
    /// Packets dropped from a full send queue (bulk first).
    pub tx_queue_drops: u64,
    /// When a frame was last sent and last heard, Unix milliseconds (0: never).
    pub last_tx_ms: i64,
    pub last_rx_ms: i64,
}

/// The send queue's class of a packet: 0 voice (group), 1 control, 2 bulk link data.
fn class_of(packet: &Packet) -> usize {
    match (packet.header.packet_type, packet.header.destination_type) {
        (PacketType::Data, DestinationType::Group) => 0,
        (PacketType::Data, DestinationType::Link) if packet.context == PacketContext::None => 2,
        _ => 1,
    }
}

/// Packets waiting for the radio, by class.
#[derive(Default)]
struct TxQueue {
    classes: [VecDeque<(std::time::Instant, TxMessage)>; 3],
}

impl TxQueue {
    /// Queues a packet; returns whether one had to be dropped to make room.
    fn push(&mut self, message: TxMessage) -> bool {
        let class = class_of(&message.packet);
        let queue = &mut self.classes[class];
        let dropped = queue.len() >= TX_LIMITS[class];
        if dropped {
            queue.pop_front();
        }
        queue.push_back((std::time::Instant::now(), message));
        dropped
    }

    /// The next packet to send, and how many stale bulk packets were dropped to get to it.
    fn pop(&mut self, now: std::time::Instant) -> (Option<TxMessage>, u64) {
        let mut stale = 0;
        while self.classes[2].front().is_some_and(|(queued, _)| now.duration_since(*queued) > BULK_SOJOURN) {
            self.classes[2].pop_front();
            stale += 1;
        }
        (self.classes.iter_mut().find_map(VecDeque::pop_front).map(|(_, message)| message), stale)
    }
}

/// A received frame on its way to the decode thread.
struct Heard {
    bytes: Vec<u8>,
    rssi: Option<i8>,
    now: u128,
}

pub struct RadioInterface {
    socket: Arc<RadioSocket>,
    neighbours: Neighbours,
    counters: Arc<Mutex<Counters>>,
    traffic: Arc<Traffic>,
    /// For estimating time on air; None when unknown.
    settings: Option<RadioSettings>,
}

impl RadioInterface {
    pub fn new(socket: RadioSocket, neighbours: Neighbours, counters: Arc<Mutex<Counters>>, traffic: Arc<Traffic>, settings: Option<RadioSettings>) -> Self {
        Self { socket: Arc::new(socket), neighbours, counters, traffic, settings }
    }

    /// The interface's worker, for `InterfaceManager::spawn`.
    pub async fn spawn(context: InterfaceContext<Self>) {
        let (socket, neighbours, counters, traffic, settings) = {
            let inner = context.inner.lock().expect("interface lock");
            (inner.socket.clone(), inner.neighbours.clone(), inner.counters.clone(), inner.traffic.clone(), inner.settings)
        };
        let airtime = move |bytes: usize| settings.as_ref().map_or(0, |settings| settings.airtime_us(bytes));
        let address = context.channel.address;
        let (rx_channel, mut tx_channel) = context.channel.split();
        let cancel = context.cancel;

        // When the radio last finished hearing a frame, for the answer guard.
        let last_heard = Arc::new(Mutex::new(tokio::time::Instant::now()));
        // Frames go to a decode thread; what it decodes goes straight to the transport.
        let (heard_tx, heard_rx) = std::sync::mpsc::sync_channel::<Heard>(DECODE_QUEUE);
        {
            let counters = counters.clone();
            let traffic = traffic.clone();
            let neighbours = neighbours.clone();
            let rx_channel = rx_channel.clone();
            let name = format!("radio-rx-{}", socket.iface());
            let spawned = std::thread::Builder::new().name(name).spawn(move || {
                decode(heard_rx, address, rx_channel, counters, traffic, neighbours, airtime);
            });
            if let Err(error) = spawned {
                log::error!("radio {}: cannot start the decode thread: {error}", socket.iface());
            }
        }
        let receive = {
            let socket = socket.clone();
            let counters = counters.clone();
            let last_heard = last_heard.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; FRAME_SIZE];
                let mut fault_log = LogLimit::new(FAULT_LOG_EVERY);
                loop {
                    let received = tokio::select! {
                        _ = cancel.cancelled() => break,
                        received = socket.recv(&mut buffer) => received,
                    };
                    let length = match received {
                        Ok(Some(length)) => length,
                        Ok(None) => continue,
                        Err(error) => {
                            if let Some(skipped) = fault_log.allow(std::time::Instant::now()) {
                                log::error!("radio {}: receive: {error} ({skipped} more not logged)", socket.iface());
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            continue;
                        }
                    };
                    *last_heard.lock().expect("last heard lock") = tokio::time::Instant::now();
                    let heard = Heard { bytes: buffer[..length].to_vec(), rssi: socket.last_rssi(), now: now_ms() };
                    if heard_tx.try_send(heard).is_err() {
                        counters.lock().expect("counters lock").rx_queue_drops += 1;
                    }
                }
            })
        };

        // Reticulum's channel holds one packet: always take it at once, so the transport never
        // waits for the radio; the queue orders and bounds what waits.
        let queue: Arc<Mutex<TxQueue>> = Arc::default();
        let ready = Arc::new(tokio::sync::Notify::new());
        let pull = {
            let queue = queue.clone();
            let ready = ready.clone();
            let counters = counters.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                loop {
                    let message = tokio::select! {
                        _ = cancel.cancelled() => break,
                        message = tx_channel.recv() => match message {
                            Some(message) => message,
                            None => break,
                        },
                    };
                    if queue.lock().expect("tx queue lock").push(message) {
                        counters.lock().expect("counters lock").tx_queue_drops += 1;
                    }
                    ready.notify_one();
                }
            })
        };

        let transmit = tokio::spawn(async move {
            let mut network = RadioNetwork::new(Coder::new());
            let mut serialized = vec![0u8; reticulum::packet::PACKET_MDU * 2];
            let mut frames = [Frame::<FRAME_SIZE>::new(); SEGMENTS];
            let mut quiet_until = tokio::time::Instant::now();
            let mut fault_log = LogLimit::new(FAULT_LOG_EVERY);
            let precise = if fec::precise_timer() { fec::PreciseTimer::new().ok() } else { None };
            let mut timing = fec::TxTiming::default();
            let mut burst_start: Option<tokio::time::Instant> = None;
            let tx_thread = if fec::tx_thread_enabled() && !socket.is_emulated() {
                fec::spawn_tx_thread(socket.iface(), counters.clone()).inspect_err(|error| log::error!("radio-tx: {error}")).ok()
            } else {
                None
            };
            loop {
                let (next, stale) = queue.lock().expect("tx queue lock").pop(std::time::Instant::now());
                if stale > 0 {
                    counters.lock().expect("counters lock").tx_queue_drops += stale;
                }
                let Some(message) = next else {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = ready.notified() => continue,
                    }
                };
                let prep_start = tokio::time::Instant::now();
                let mut output = OutputBuffer::new(&mut serialized);
                if message.packet.serialize(&mut output).is_err() {
                    counters.lock().expect("counters lock").tx_errors += 1;
                    continue;
                }
                let length = output.as_slice().len();
                let encoded = match network.transmit(output.as_slice(), OsRng, &mut frames) {
                    Ok(encoded) => encoded,
                    Err(error) => {
                        if let Some(skipped) = fault_log.allow(std::time::Instant::now()) {
                            log::warn!("radio {}: encode: {error:?} ({skipped} more not logged)", socket.iface());
                        }
                        counters.lock().expect("counters lock").tx_errors += 1;
                        continue;
                    }
                };
                let info = PacketInfo::of(&message.packet, length);
                traffic.tap(Tapped::Packet { direction: Direction::Tx, ts_ms: now_ms() as i64, bytes: &serialized[..length] });
                let count = encoded.len();
                let mut sent = 0;
                // Voice answers nobody and must not fall behind the talker it relays.
                let answers = class_of(&message.packet) != 0;
                let answers = answers && !(class_of(&message.packet) == 2 && fec::bulk_skips_answer_guard());
                let prep = prep_start.elapsed();
                let handed = match &tx_thread {
                    Some(thread) => {
                        // Recorded on hand-over, a few milliseconds before the thread sends; a
                        // failed send is counted by the thread.
                        for (index, frame) in encoded.iter().enumerate() {
                            let airtime_us = airtime(frame.as_slice().len());

                            if thread.send(fec::TxJob { frame: frame.as_slice().to_vec(), airtime_us, answers }).await.is_err() {
                                break;
                            }
                            sent += 1;
                            traffic.tap(Tapped::Frame { direction: Direction::Tx, ts_ms: now_ms() as i64, rssi: None, airtime_us, corrupt: false, bytes: frame.as_slice() });
                            {
                                let mut counters = counters.lock().expect("counters lock");
                                counters.tx_airtime_us += airtime_us;
                                counters.last_tx_ms = now_ms() as i64;
                            }

                            let last = index + 1 == count;

                            traffic.record(FrameRecord {
                                seq: 0,
                                ts_ms: now_ms() as i64,
                                direction: Direction::Tx,
                                len: frame.as_slice().len(),
                                rssi: None,
                                airtime_us,
                                kind: if last { info.kind } else { FrameKind::Segment },
                                packet: last.then_some(info),
                                purpose: None,
                                step: None,
                            });
                        }
                        true
                    }
                    None => false,
                };
                if !handed {
                for (index, frame) in encoded.iter().enumerate() {
                    match &precise {
                        Some(timer) => timer.sleep_until(quiet_until).await,
                        None => tokio::time::sleep_until(quiet_until).await,
                    }
                    let late = tokio::time::Instant::now().saturating_duration_since(quiet_until);
                    let answer_start = tokio::time::Instant::now();
                    let (answer_guard, answer_jitter) = fec::answer_guard();
                    let clear = *last_heard.lock().expect("last heard lock") + answer_guard;
                    if answers && tokio::time::Instant::now() < clear {
                        let jitter = Duration::from_micros(rand::random::<u64>() % (answer_jitter.as_micros() as u64 + 1));
                        tokio::time::sleep_until(clear + jitter).await;
                    }
                    if answers && fec::answer_waits_for_quiet() {
                        let give_up = tokio::time::Instant::now() + fec::answer_max_wait();
                        loop {
                            let clear = *last_heard.lock().expect("last heard lock") + answer_guard;
                            let now = tokio::time::Instant::now();
                            if now >= clear || now >= give_up {
                                break;
                            }
                            let jitter = Duration::from_micros(rand::random::<u64>() % (answer_jitter.as_micros() as u64 + 1));
                            tokio::time::sleep_until(clear + jitter).await;
                        }
                    }
                    let started = tokio::time::Instant::now();
                    let airtime_us = airtime(frame.as_slice().len());
                    let guard = fec::frame_guard();
                    quiet_until = started + Duration::from_micros(airtime_us) + guard;
                    if let Some((every, window)) = fec::listen_window() {
                        // A burst is frames sent back to back; a pause longer than the window ends it.
                        let burst = match burst_start {
                            Some(start) if started.saturating_duration_since(start) < every + window * 4 => start,
                            _ => started,
                        };
                        if started.saturating_duration_since(burst) >= every {
                            quiet_until += window;
                            burst_start = None;
                        } else {
                            burst_start = Some(burst);
                        }
                    }
                    let sent_result = socket.send(frame.as_slice()).await;
                    timing.frame(socket.iface(), if index == 0 { prep } else { Duration::ZERO }, late, started - answer_start, started.elapsed(), airtime_us, started);
                    match sent_result {
                        Ok(()) => {
                            sent += 1;
                            traffic.tap(Tapped::Frame { direction: Direction::Tx, ts_ms: now_ms() as i64, rssi: None, airtime_us, corrupt: false, bytes: frame.as_slice() });
                            {
                                let mut counters = counters.lock().expect("counters lock");
                                counters.tx_airtime_us += airtime_us;
                                counters.last_tx_ms = now_ms() as i64;
                            }
                            // Like a received packet: the last frame says what the packet was.
                            let last = index + 1 == count;
                            traffic.record(FrameRecord {
                                seq: 0,
                                ts_ms: now_ms() as i64,
                                direction: Direction::Tx,
                                len: frame.as_slice().len(),
                                rssi: None,
                                airtime_us,
                                kind: if last { info.kind } else { FrameKind::Segment },
                                packet: last.then_some(info),
                                purpose: None,
                                step: None,
                            });
                        }
                        Err(error) => {
                            if let Some(skipped) = fault_log.allow(std::time::Instant::now()) {
                                log::warn!("radio {}: send: {error} ({skipped} more not logged)", socket.iface());
                            }
                            counters.lock().expect("counters lock").tx_errors += 1;
                            break;
                        }
                    }
                }
                }
                {
                    let mut stats = counters.lock().expect("counters lock");
                    stats.tx_frames += sent;
                    stats.tx_packets += 1;
                    stats.tx_bytes += length as u64;
                }
                // Let Reticulum's own tasks run between packets under load.
                tokio::task::yield_now().await;
            }
        });
        let _ = tokio::join!(receive, pull, transmit);
    }
}

impl Interface for RadioInterface {
    fn mtu() -> usize {
        FRAME_SIZE
    }
}

/// The decode thread: FEC, reassembly and parsing of received frames, off the runtime.
fn decode(
    heard: std::sync::mpsc::Receiver<Heard>,
    address: AddressHash,
    rx_channel: reticulum::iface::InterfaceRxSender,
    counters: Arc<Mutex<Counters>>,
    traffic: Arc<Traffic>,
    neighbours: Neighbours,
    airtime: impl Fn(usize) -> u64,
) {
    let mut network = RadioNetwork::new(Coder::new());
    let mut assembled = FrameSegment::<FRAME_SIZE, SEGMENTS>::new();
    while let Ok(Heard { bytes, rssi, now }) = heard.recv() {
        let length = bytes.len();
        let airtime_us = airtime(length);
        let mut record = FrameRecord { seq: 0, ts_ms: now as i64, direction: Direction::Rx, len: length, rssi, airtime_us, kind: FrameKind::Segment, packet: None, purpose: None, step: None };
        let mut frame = Frame::<FRAME_SIZE>::new();
        frame.copy_from_slice(&bytes);
        {
            let mut counters = counters.lock().expect("counters lock");
            counters.rx_frames += 1;
            counters.rx_airtime_us += airtime_us;
            counters.last_rssi = rssi.or(counters.last_rssi);
            counters.last_rx_ms = now as i64;
        }
        let corrupt = network.receive(now, &frame).is_err();
        traffic.tap(Tapped::Frame { direction: Direction::Rx, ts_ms: now as i64, rssi, airtime_us, corrupt, bytes: &bytes });
        if corrupt {
            counters.lock().expect("counters lock").rx_decode_errors += 1;
            traffic.record(FrameRecord { kind: FrameKind::Corrupt, ..record });
            continue;
        }
        loop {
            match network.process(now, &mut assembled) {
                Ok(segment) => {
                    let bytes = segment.as_slice();
                    traffic.tap(Tapped::Packet { direction: Direction::Rx, ts_ms: now as i64, bytes });
                    // Larger than a Reticulum packet can be: dropped here, before it reaches a
                    // decoder that may not check (an older reticulum panicked on it).
                    let too_large = bytes.len() > MAX_PACKET;
                    let decoded = if too_large { None } else { Packet::deserialize(&mut InputBuffer::new(bytes)).ok() };
                    let Some(packet) = decoded else {
                        counters.lock().expect("counters lock").rx_decode_errors += 1;
                        if record.packet.is_none() {
                            record.kind = FrameKind::Corrupt;
                        }
                        continue;
                    };
                    // The frame that completes a packet carries what the packet was.
                    if record.packet.is_none() {
                        let info = PacketInfo::of(&packet, bytes.len());
                        record.kind = info.kind;
                        record.packet = Some(info);
                    }
                    {
                        let mut counters = counters.lock().expect("counters lock");
                        counters.rx_packets += 1;
                        counters.rx_bytes += bytes.len() as u64;
                    }
                    // An announce heard first-hand says who is a direct neighbour, and how loud.
                    if packet.header.packet_type == PacketType::Announce
                        && packet.header.hops == 0
                        && let Some(rssi) = rssi
                    {
                        let mut neighbours = neighbours.lock().expect("neighbours lock");
                        neighbours.insert(packet.destination, (rssi, std::time::Instant::now()));
                        if neighbours.len() > NEIGHBOURS_MAX {
                            let oldest = neighbours.iter().min_by_key(|(_, (_, at))| *at).map(|(destination, _)| *destination);
                            if let Some(oldest) = oldest {
                                neighbours.remove(&oldest);
                            }
                        }
                    }
                    // A plain thread may block on the transport's channel.
                    if rx_channel.blocking_send(RxMessage { address, packet }).is_err() {
                        return;
                    }
                }
                Err(NetworkError::TryAgain) => break,
                Err(_) => {
                    counters.lock().expect("counters lock").rx_decode_errors += 1;
                    if record.packet.is_none() {
                        record.kind = FrameKind::Corrupt;
                    }
                    break;
                }
            }
        }
        traffic.record(record);
    }
}

fn now_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reticulum::iface::TxMessageType;
    use reticulum::packet::Header;

    fn message(packet_type: PacketType, destination_type: DestinationType, context: PacketContext, tag: u8) -> TxMessage {
        let mut packet = Packet { header: Header { packet_type, destination_type, ..Default::default() }, context, ..Default::default() };
        packet.data.safe_write(&[tag]);
        TxMessage { tx_type: TxMessageType::Broadcast(None), packet }
    }

    #[test]
    fn voice_then_control_then_bulk_and_bulk_drops_oldest() {
        let mut queue = TxQueue::default();
        for tag in 0..TX_LIMITS[2] as u8 + 2 {
            queue.push(message(PacketType::Data, DestinationType::Link, PacketContext::None, tag));
        }
        assert!(queue.push(message(PacketType::Data, DestinationType::Link, PacketContext::None, 99)), "full bulk drops one");
        queue.push(message(PacketType::Announce, DestinationType::Single, PacketContext::None, 1));
        queue.push(message(PacketType::Data, DestinationType::Group, PacketContext::None, 2));
        queue.push(message(PacketType::Data, DestinationType::Link, PacketContext::KeepAlive, 3));
        let now = std::time::Instant::now();
        let first = queue.pop(now).0.unwrap();
        assert_eq!(first.packet.header.destination_type, DestinationType::Group, "voice first");
        assert_eq!(queue.pop(now).0.unwrap().packet.header.packet_type, PacketType::Announce);
        assert_eq!(queue.pop(now).0.unwrap().packet.context, PacketContext::KeepAlive);
        let bulk = queue.pop(now).0.unwrap();
        assert_eq!(bulk.packet.data.as_slice(), &[3], "the oldest bulk packets were dropped");
        let (next, stale) = queue.pop(now + BULK_SOJOURN * 2);
        assert!(next.is_none());
        assert_eq!(stale, TX_LIMITS[2] as u64 - 1, "bulk that waited too long is dropped");
    }
}
