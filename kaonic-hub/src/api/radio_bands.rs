//! `/radio/bands`: the four bands (two radio modules × sub-GHz and 2.4 GHz) with every
//! setting the `kaonic_rf215` driver offers, written through sysfs and saved so they come
//! back after a reboot (`kaonic_mesh::radio_config`).
//!
//! Changing the mesh band on one node cuts it off from the others, so the admin device can
//! change it on every node at once (`?scope=network`).
//!
//! The sub-GHz filter is set through commd. The hub saves the choice per band (`auto` or a
//! filter index) and gives it to commd at start and after each band change.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use kaonic_mesh::radio_config::{self, BandConfig, Cca, Frontend, Modulation, Switch, SwitchStep, TxPowerLimits, G24_RANGES, SUB_GHZ_RANGES};
use kaonic_mesh::radio_switch;
use kaonic_mesh::settings::RadioSettings;
use kaonic_mux::Kind;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{Json, no_store};
use crate::app::App;
use crate::auth::{Admin, Viewer};
use crate::error::{ApiError, ApiResult};

/// The mux stream that carries network-wide radio changes.
pub const STREAM_RADIO: u8 = 4;

/// One of the board's four bands: a module's sub-GHz or 2.4 GHz transceiver.
pub(super) struct Band {
    /// The API's name for it, e.g. `a_sub`.
    pub(super) id: &'static str,
    /// Its network interface, e.g. `rf09_a`.
    pub(super) interface: &'static str,
    module: u8,
    sub_ghz: bool,
}

const BANDS: [Band; 4] = [
    Band { id: "a_sub", interface: "rf09_a", module: 0, sub_ghz: true },
    Band { id: "a_24", interface: "rf24_a", module: 0, sub_ghz: false },
    Band { id: "b_sub", interface: "rf09_b", module: 1, sub_ghz: true },
    Band { id: "b_24", interface: "rf24_b", module: 1, sub_ghz: false },
];

/// The band named `id`, or not found.
pub(super) fn band(id: &str) -> ApiResult<&'static Band> {
    BANDS.iter().find(|band| band.id == id).ok_or_else(|| ApiError::not_found("There is no such band."))
}

/// The band's id as `'static` (for the test runs' table).
pub(crate) fn band_id(id: &str) -> ApiResult<&'static str> {
    band(id).map(|band| band.id)
}

/// The band a test message goes out on: its id and interface, if it is on and has a radio.
pub(crate) async fn test_target(app: &App, id: &str) -> ApiResult<(&'static str, &'static str)> {
    let band = band(id)?;
    if emulated(app) {
        return Err(ApiError::unavailable("radio_unavailable", "Test messages need the board's radio; the emulator has none."));
    }
    if current(app, band).await.modulation == Modulation::Off {
        return Err(ApiError::conflict("This band is switched off. Choose a modulation to turn it on first."));
    }
    Ok((band.id, band.interface))
}

/// The frequency ranges the band's transceiver covers, Hz.
pub(super) fn ranges(band: &Band) -> &'static [(u64, u64)] {
    if band.sub_ghz { &SUB_GHZ_RANGES } else { &G24_RANGES }
}

/// The band the mesh runs on (on the emulator, the band its radio stands for).
pub(super) fn mesh_band(app: &App) -> Option<&'static Band> {
    let mesh = app.mesh.as_ref()?;
    let id = super::radio::band_of(mesh.radio());
    BANDS.iter().find(|band| band.id == id)
}

/// The id of the band the mesh runs on.
pub(crate) fn mesh_band_id(app: &App) -> Option<&'static str> {
    mesh_band(app).map(|band| band.id)
}

/// No driver behind this node's radios: the emulator. Settings are then only stored.
fn emulated(app: &App) -> bool {
    app.mesh.as_ref().is_some_and(|mesh| kaonic_mesh::radio::is_emulated(mesh.radio()))
}

fn sysfs(band: &Band) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("/sys/class/net/{}/rf215", band.interface))
}

fn is_up(band: &Band) -> bool {
    let flags = std::fs::read_to_string(format!("/sys/class/net/{}/flags", band.interface)).unwrap_or_default();
    u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).is_ok_and(|flags| flags & 1 != 0)
}

fn store_key(band: &Band) -> String {
    format!("radio.band.{}", band.interface)
}

/// The board's TX power limits for `module`: commd's, kept once read (they are the board's);
/// the hub's table for the machine while commd cannot be asked (an older commd, the emulator).
pub async fn tx_limits(app: &App, module: usize) -> TxPowerLimits {
    // Asked once per radio daemon and module: they do not change while it runs.
    static KNOWN: Mutex<Vec<(usize, usize, TxPowerLimits)>> = Mutex::new(Vec::new());
    if let Some(commd) = app.commd.as_ref() {
        let daemon = Arc::as_ptr(commd) as usize;
        if let Some(limits) = KNOWN.lock().ok().and_then(|known| known.iter().find(|(d, m, _)| *d == daemon && *m == module).map(|(_, _, limits)| *limits)) {
            return limits;
        }
        if let Ok(limits) = commd.radio_limits(module).await {
            if let Ok(mut known) = KNOWN.lock() {
                known.push((daemon, module, limits));
            }
            return limits;
        }
    }
    TxPowerLimits::for_machine(app.device.machine().as_deref())
}

/// The board's TX power limits for the band's module.
pub(super) async fn band_limits(app: &App, band: &Band) -> TxPowerLimits {
    tx_limits(app, usize::from(band.module)).await
}

/// The saved record, with its TX power brought down to today's limit (records saved before it).
async fn stored(app: &App, band: &Band) -> Option<BandConfig> {
    let key = store_key(band);
    let text = app.store.call(move |c| kaonic_store::settings::get(c, &key)).await.ok().flatten()?;
    let saved = BandConfig::decode(&text)?;
    let capped = saved.capped(&band_limits(app, band).await);
    if capped.tx_power != saved.tx_power {
        log::info!("radio {}: saved TX power {} is above the limit, using {}", band.interface, saved.tx_power, capped.tx_power);
    }
    Some(capped)
}

/// A module's sub-GHz settings before anyone chose them: commd's default for the board, else
/// the hub's own table for the machine (a commd without the message). `tries` asks commd again
/// a second apart, for start-up while commd is still coming up.
pub async fn sub_ghz_default(app: &App, module: usize, tries: u32) -> RadioSettings {
    let fallback = RadioSettings::sub_ghz_default_for(app.device.machine().as_deref());
    let Some(commd) = app.commd.as_ref() else { return fallback };
    for attempt in 0..tries.max(1) {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        match commd.default_config(module).await {
            Ok(config) => {
                return RadioSettings { frequency_hz: config.freq_hz, channel: config.channel, channel_spacing_hz: config.spacing_hz, ..fallback };
            }
            Err(kaonic_mesh::commd::Error::Unreachable) => continue,
            Err(_) => break,
        }
    }
    log::debug!("radio module {module}: no default from commd, using the hub's for this board");
    fallback
}

/// The settings a radio starts from when none are saved: the 2.4 GHz band's defaults for a
/// 2.4 GHz interface, else the sub-GHz default of its module ([`sub_ghz_default`]).
pub async fn default_for_interface(app: &App, interface: &str, tries: u32) -> RadioSettings {
    match BANDS.iter().find(|band| band.interface == interface) {
        Some(band) if !band.sub_ghz => kaonic_mesh::radio_config::BandConfig::default_for(false)
            .to_settings()
            .expect("the 2.4 GHz default is OFDM"),
        _ => sub_ghz_default(app, usize::from(interface.ends_with("_b")), tries).await,
    }
}

/// The board's front end lets the transceiver bypass the external LNA on its own: the 1X's
/// sub-GHz bands (frontend pin configuration 3).
fn can_bypass(app: &App, band: &Band) -> bool {
    band.sub_ghz && kaonic_mesh::settings::is_kaonic1x(app.device.machine().as_deref())
}

/// Starts (again) the band's adaptation from what it runs now.
fn adapt_from(app: &App, band: &'static Band, config: &BandConfig) {
    if config.modulation == Modulation::Off {
        crate::adapt::forget(band.id);
    } else {
        crate::adapt::configure(app, band.id, band.interface, config, can_bypass(app, band), emulated(app));
    }
}

/// What the band is configured to run: the driver's view, or (emulator) what was stored, with
/// the values adaptation changes and the adaptation settings as configured. The TX power is
/// capped to the hub's limit, so a change kept or gone back to is one the hub will apply.
pub(super) async fn current(app: &App, band: &Band) -> BandConfig {
    let config = running(app, band).await;
    if let Some(config) = crate::adapt::configured_view(band.id, config) {
        return config;
    }
    let adapt = stored(app, band).await.map(|saved| saved.adapt).unwrap_or_default();
    BandConfig { adapt, ..config }
}

async fn running(app: &App, band: &Band) -> BandConfig {
    if !emulated(app)
        && let Ok(config) = radio_config::read(&sysfs(band), is_up(band))
    {
        return config.capped(&band_limits(app, band).await);
    }
    if let Some(config) = stored(app, band).await {
        return config;
    }
    fresh(app, band).await
}

/// The band's defaults, on its module's sub-GHz start frequency for a sub-GHz band.
async fn fresh(app: &App, band: &Band) -> BandConfig {
    let config = BandConfig::default_for(band.sub_ghz);
    if !band.sub_ghz {
        return config;
    }
    let default = sub_ghz_default(app, usize::from(band.module), 1).await;
    BandConfig { frequency_hz: default.frequency_hz, channel: default.channel, channel_spacing_hz: u32::try_from(default.channel_spacing_hz).unwrap_or(config.channel_spacing_hz), ..config }
}

fn ip_link(interface: &str, up: bool) -> std::io::Result<()> {
    let status = std::process::Command::new("ip").args(["link", "set", "dev", interface, if up { "up" } else { "down" }]).status()?;
    if status.success() { Ok(()) } else { Err(std::io::Error::other(format!("ip link set {interface} failed"))) }
}

/// Validates, applies, saves and tells the mesh and commd.
async fn apply(app: &App, band: &'static Band, config: BandConfig, filter: Option<FilterChoice>) -> ApiResult<()> {
    apply_with(app, band, config, filter, true).await
}

/// As [`apply`]; `persist: false` leaves the saved record alone, so a restart comes back on the
/// settings that last worked.
pub(super) async fn apply_with(app: &App, band: &'static Band, config: BandConfig, filter: Option<FilterChoice>, persist: bool) -> ApiResult<()> {
    let problems = config.validate(ranges(band), &band_limits(app, band).await);
    if !problems.is_empty() {
        return Err(ApiError::invalid(problems));
    }
    let is_mesh = mesh_band(app).is_some_and(|mesh| std::ptr::eq(mesh, band));
    if is_mesh && config.modulation == Modulation::Off {
        return Err(ApiError::field("modulation", "The mesh runs on this band: it cannot be switched off."));
    }
    if config.modulation == Modulation::Off {
        super::radio_test::stop_band(band.id);
    }
    // The mesh keeps its radio on what it was told: tell it first, and put the old settings
    // back if the radio refuses the new ones.
    let mesh = app.mesh.as_ref().filter(|_| is_mesh);
    let previous = mesh.and_then(|mesh| mesh.radio_settings());
    if let Some(mesh) = mesh {
        mesh.set_radio_settings(config.to_settings());
    }
    if !emulated(app) {
        let written = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<&'static str>> {
            if config.modulation == Modulation::Off {
                ip_link(band.interface, false)?;
                return Ok(Vec::new());
            }
            let written = radio_config::apply(&sysfs(band), &config)?;
            if !is_up(band) {
                ip_link(band.interface, true)?;
            }
            Ok(written)
        })
        .await
        .map_err(|_| ApiError::internal())
        .and_then(|result| result.map_err(|error| ApiError::new(StatusCode::BAD_GATEWAY, "radio_rejected", format!("The radio refused the setting: {error}."))));
        let written = match written {
            Ok(written) => written,
            Err(error) => {
                if let Some(mesh) = mesh {
                    mesh.set_radio_settings(previous);
                }
                return Err(error);
            }
        };
        if !written.is_empty() {
            log::info!("radio {}: set {}", band.interface, written.join(", "));
        }
    }
    adapt_from(app, band, &config);
    if persist {
        save(app, band, &config).await?;
    }
    if let Some(filter) = filter {
        store_filter(app, band, filter).await?;
    }
    push_filter(app, band).await;
    Ok(())
}

/// Saves the band's record, which a restart applies.
pub(super) async fn save(app: &App, band: &Band, config: &BandConfig) -> ApiResult<()> {
    let key = store_key(band);
    let text = config.encode();
    app.store.call(move |c| kaonic_store::settings::set(c, &key, &text)).await?;
    Ok(())
}

/// At start, before the mesh: the mesh band's saved record, applied, as the mesh sees it.
pub async fn restore_mesh_band(app: &App, interface: &str) -> Option<kaonic_mesh::settings::RadioSettings> {
    let band = BANDS.iter().find(|band| band.interface == interface)?;
    let config = stored(app, band).await;
    if !kaonic_mesh::radio::is_emulated(interface) {
        // The 2.4 GHz interfaces start down; the mesh's one has to be up.
        let applied = tokio::task::spawn_blocking(move || {
            if let Some(config) = config {
                radio_config::apply(&sysfs(band), &config)?;
            }
            if !is_up(band) {
                ip_link(band.interface, true)?;
            }
            Ok::<_, std::io::Error>(())
        })
        .await
        .ok()?;
        if let Err(error) = applied {
            log::warn!("radio {interface}: saved settings not applied: {error}");
            return None;
        }
    }
    let config = config?;
    push_filter(app, band).await;
    config.to_settings()
}

/// At start: the mesh band's adaptation (its record was applied before the mesh came up), then
/// the other bands' saved records.
pub async fn restore_other_bands(app: &App) {
    if let Some(band) = mesh_band(app) {
        let config = current(app, band).await;
        adapt_from(app, band, &config);
    }
    for band in &BANDS {
        if mesh_band(app).is_some_and(|mesh| std::ptr::eq(mesh, band)) {
            continue;
        }
        if let Some(config) = stored(app, band).await
            && let Err(error) = apply(app, band, config, None).await
        {
            log::warn!("radio {}: saved settings not applied: {}", band.interface, error.message);
        }
    }
}

/* ── the sub-GHz filter and the board's ranges (kaonic-commd) ── */

/// How often a fixed filter choice is re-checked with commd (after a commd restart).
const FILTER_RECONCILE_SECS: u64 = 60;

/// `auto` or a filter index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterChoice {
    Auto,
    Index(u8),
}

impl FilterChoice {
    fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "auto" => Some(Self::Auto),
            index => index.parse().ok().map(Self::Index),
        }
    }

    fn text(self) -> String {
        match self {
            Self::Auto => "auto".to_owned(),
            Self::Index(index) => index.to_string(),
        }
    }

    fn index(self) -> Option<u8> {
        match self {
            Self::Auto => None,
            Self::Index(index) => Some(index),
        }
    }

    fn json(self) -> Value {
        match self {
            Self::Auto => json!("auto"),
            Self::Index(index) => json!(index),
        }
    }
}

impl<'de> Deserialize<'de> for FilterChoice {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(text) if text == "auto" => Ok(Self::Auto),
            Value::Number(number) => number.as_u64().and_then(|index| u8::try_from(index).ok()).map(Self::Index).ok_or_else(|| serde::de::Error::custom("use auto or a filter number")),
            _ => Err(serde::de::Error::custom("use auto or a filter number")),
        }
    }
}

fn filter_key(band: &Band) -> String {
    format!("radio.filter.{}", band.interface)
}

/// The saved filter choice (auto if none).
async fn stored_filter(app: &App, band: &Band) -> FilterChoice {
    let key = filter_key(band);
    let text = app.store.call(move |c| kaonic_store::settings::get(c, &key)).await.ok().flatten();
    text.as_deref().and_then(FilterChoice::parse).unwrap_or(FilterChoice::Auto)
}

async fn store_filter(app: &App, band: &Band, choice: FilterChoice) -> ApiResult<()> {
    let key = filter_key(band);
    let text = choice.text();
    app.store.call(move |c| kaonic_store::settings::set(c, &key, &text)).await?;
    Ok(())
}

/// An index the board does not have is auto.
fn effective(choice: FilterChoice, filters: &kaonic_mesh::commd::Filters) -> FilterChoice {
    match choice {
        FilterChoice::Index(index) if usize::from(index) >= filters.filters.len() => FilterChoice::Auto,
        choice => choice,
    }
}

/// Gives the saved choice to commd.
async fn push_filter(app: &App, band: &Band) {
    let Some(commd) = app.commd.as_ref().filter(|_| band.sub_ghz) else { return };
    let module = usize::from(band.module);
    let choice = stored_filter(app, band).await;
    match commd.set_filter(module, choice.index()).await {
        Ok(()) => log::debug!("radio {}: filter {}", band.interface, choice.text()),
        Err(kaonic_mesh::commd::Error::Unreachable) => log::debug!("radio {}: commd not reachable, filter {} kept", band.interface, choice.text()),
        Err(kaonic_mesh::commd::Error::Refused) if choice != FilterChoice::Auto => {
            log::warn!("radio {}: this board has no filter {}, using auto", band.interface, choice.text());
            let _ = commd.set_filter(module, None).await;
        }
        Err(error) => log::warn!("radio {}: commd refused filter {}: {error:?}", band.interface, choice.text()),
    }
}

fn mhz(khz: u32) -> f64 {
    f64::from(khz) / 1000.0
}

/// The band's filters, choice, active filter and range, from commd.
async fn filter_view(app: &App, band: &Band) -> Value {
    let choice = stored_filter(app, band).await;
    let none = |state: &str, range: Option<(u32, u32)>| {
        json!({
            "filter": choice.json(),
            "filters": [],
            "active_filter": null,
            "filter_state": state,
            "min_mhz": range.map(|range| mhz(range.0)),
            "max_mhz": range.map(|range| mhz(range.1)),
        })
    };
    let Some(commd) = &app.commd else { return none("unavailable", None) };
    let module = usize::from(band.module);
    let mut filters = match commd.filters(module).await {
        Ok(filters) => filters,
        Err(kaonic_mesh::commd::Error::Refused) => return none("none", None),
        Err(_) => return none("unavailable", None),
    };
    let range = if band.sub_ghz { filters.sub_ghz } else { filters.band_24 };
    if !band.sub_ghz || filters.filters.is_empty() {
        return none("none", range);
    }
    let choice = effective(choice, &filters);
    if filters.selected != choice.index() {
        push_filter(app, band).await;
        if let Ok(again) = commd.filters(module).await {
            filters = again;
        }
    }
    json!({
        "filter": choice.json(),
        "filters": filters.filters.iter().enumerate().map(|(index, filter)| json!({
            "index": index,
            "label": filter.label,
            "min_mhz": mhz(filter.min_khz),
            "max_mhz": mhz(filter.max_khz),
        })).collect::<Vec<_>>(),
        "active_filter": filters.active,
        "filter_state": "ok",
        "min_mhz": range.map(|range| mhz(range.0)),
        "max_mhz": range.map(|range| mhz(range.1)),
    })
}

/// Whether the board has this filter. Without commd, any index is kept.
async fn check_filter(app: &App, band: &Band, choice: FilterChoice) -> ApiResult<()> {
    let FilterChoice::Index(index) = choice else { return Ok(()) };
    if !band.sub_ghz {
        return Err(ApiError::field("filter", "This band has no filter to choose; use auto."));
    }
    let Some(commd) = &app.commd else { return Ok(()) };
    let Ok(filters) = commd.filters(usize::from(band.module)).await else { return Ok(()) };
    let count = filters.filters.len();
    if usize::from(index) >= count {
        let known = if count == 0 { "This radio has no filters to choose; use auto.".to_owned() } else { format!("This radio has filters 0 to {}, or auto.", count - 1) };
        return Err(ApiError::field("filter", known));
    }
    Ok(())
}

/// Gives commd back a fixed choice it lost on restart.
pub(crate) async fn reconcile_filters(app: &App) {
    let Some(commd) = &app.commd else { return };
    for band in BANDS.iter().filter(|band| band.sub_ghz) {
        let choice = stored_filter(app, band).await;
        if choice == FilterChoice::Auto {
            continue;
        }
        if let Ok(filters) = commd.filters(usize::from(band.module)).await
            && filters.selected != effective(choice, &filters).index()
        {
            push_filter(app, band).await;
        }
    }
}

/* ── the API's view ── */

const CHIP_RATES_KHZ: [u32; 4] = [100, 200, 1000, 2000];
const FSK_SYMBOL_RATES_KHZ: [u32; 6] = [50, 100, 150, 200, 300, 400];
const FSK_MODULATION_INDEX: [f64; 8] = [0.375, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0];
const FSK_BT: [f64; 4] = [0.5, 1.0, 1.5, 2.0];

fn modulation_view(modulation: Modulation) -> Value {
    match modulation {
        Modulation::Off => json!({ "kind": "off" }),
        Modulation::Ofdm { mcs, opt } => json!({ "kind": "ofdm", "mcs": mcs, "option": opt + 1 }),
        Modulation::Qpsk { fchip, mode } => json!({ "kind": "qpsk", "chip_rate_khz": CHIP_RATES_KHZ.get(fchip as usize), "rate_mode": mode }),
        Modulation::Fsk { srate, midx, mord, bt, fec, dw, preamble } => json!({
            "kind": "fsk",
            "symbol_rate_khz": FSK_SYMBOL_RATES_KHZ.get(srate as usize),
            "modulation_index": FSK_MODULATION_INDEX.get(midx as usize),
            "order": if mord == 1 { 4 } else { 2 },
            "bt": FSK_BT.get(bt as usize),
            "fec": fec,
            "whitening": dw,
            "preamble": preamble,
        }),
    }
}

/// A configuration as the API shows it.
pub(super) fn config_view(config: &BandConfig) -> Value {
    json!({
        "frequency_hz": config.frequency_hz,
        "channel_spacing_hz": config.channel_spacing_hz,
        "channel": config.channel,
        "modulation": modulation_view(config.modulation),
        "tx_power": config.tx_power,
        "fcs": config.fcs,
        "cca": {
            "enabled": config.cca.enabled,
            "threshold_dbm": config.cca.threshold_dbm,
            "listen_us": config.cca.listen_us,
            "retries": config.cca.retries,
            "backoff_us": config.cca.backoff_us,
        },
        "frontend": { "agc_map": config.frontend.agc_map, "agc_target": config.frontend.agc_target, "lna_bypass": config.frontend.lna_bypass },
        "adaptation": config.adapt,
    })
}

/// A network-wide change waiting or in its confirmation minute.
struct Pending {
    band: &'static Band,
    switch: Switch,
    at_ts_ms: i64,
    switched_unix: Option<i64>,
    /// Packets heard on the mesh band when it switched: any more prove a node is on it.
    rx_at_switch: Option<u64>,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// Drops the watch on a change made on this node alone; the admin's change takes over.
pub(super) fn clear_pending() {
    *PENDING.lock().expect("radio pending lock") = None;
}

/// Packets the mesh has received; 0 without a mesh.
pub(super) fn rx_packets(app: &App) -> u64 {
    app.mesh.as_ref().map_or(0, |mesh| mesh.counters().rx_packets)
}

fn limits_view(limits: &TxPowerLimits) -> Value {
    json!({ "ofdm": limits.ofdm, "qpsk": limits.qpsk, "fsk": limits.fsk })
}

async fn band_view(app: &App, band: &'static Band) -> Value {
    let config = current(app, band).await;
    let is_mesh = mesh_band(app).is_some_and(|mesh| std::ptr::eq(mesh, band));
    let mut used_by = Vec::new();
    if is_mesh {
        used_by.push("mesh");
        if app.vpn.get().is_some() {
            used_by.push("vpn");
        }
        if app.ptt_group.get().is_some() {
            used_by.push("ptt");
        }
    }
    let ranges = ranges(band);
    let state = std::fs::read_to_string(sysfs(band).join("state")).map(|state| state.trim().to_owned()).ok();
    let pending = PENDING.lock().expect("radio pending lock").as_ref().filter(|pending| std::ptr::eq(pending.band, band)).map(|pending| {
        let switch_in_ms = pending.switched_unix.is_none().then(|| pending.switch.at.saturating_duration_since(Instant::now()).as_millis() as u64);
        json!({ "at_ts_ms": pending.at_ts_ms, "switch_in_ms": switch_in_ms, "switched": pending.switched_unix.is_some(), "config": config_view(&pending.switch.next) })
    });
    let pending = pending.or_else(|| super::radio_change::view(band));
    let mut view = json!({
        "id": band.id,
        "module": band.module,
        "range": if band.sub_ghz { "sub_ghz" } else { "2g4" },
        "min_hz": ranges.first().map(|range| range.0),
        "max_hz": ranges.last().map(|range| range.1),
        "ranges_hz": ranges.iter().map(|(low, high)| [low, high]).collect::<Vec<_>>(),
        "interface": band.interface,
        "state": if emulated(app) { Some("emulated".to_owned()) } else { state },
        "config": config_view(&config),
        "used_by": used_by,
        "last_rssi": if is_mesh { app.mesh.as_ref().and_then(|mesh| mesh.counters().last_rssi) } else { None },
        "capabilities": if can_bypass(app, band) {
            json!(["fcs", "cca", "frontend", "fsk", "qpsk", "off", "adaptation", "auto_bypass"])
        } else {
            json!(["fcs", "cca", "frontend", "fsk", "qpsk", "off", "adaptation"])
        },
        "tx_power_max": limits_view(&band_limits(app, band).await),
        "pending_switch": pending,
        "last_switch": super::radio_change::last(band),
        "test": super::radio_test::view_of(band.id),
    });
    if let (Value::Object(view), Value::Object(filter)) = (&mut view, filter_view(app, band).await) {
        view.extend(filter);
    }
    view
}

/// `GET /radio/adaptation`: every band's adaptation and its last decisions.
pub async fn adaptation(_: Viewer) -> ApiResult<Response> {
    Ok(no_store(axum::Json(crate::adapt::view())).into_response())
}

/// `GET /radio/adaptation/history`: the adapted values over the last 15 minutes.
pub async fn adaptation_history(_: Viewer) -> ApiResult<Response> {
    Ok(no_store(axum::Json(crate::adapt::history())).into_response())
}

/// `GET /radio/bands`
pub async fn list(State(app): State<App>, _: Viewer) -> ApiResult<Response> {
    let mut views = Vec::new();
    for band in &BANDS {
        views.push(band_view(&app, band).await);
    }
    Ok(no_store(axum::Json(views)))
}

/// `GET /radio/bands/{band}`
pub async fn get(State(app): State<App>, _: Viewer, Path(id): Path<String>) -> ApiResult<Response> {
    Ok(no_store(axum::Json(band_view(&app, band(&id)?).await)))
}

/// A modulation as the API takes it, in its units rather than the driver's indices. FSK fields
/// left out keep the band's current FSK value.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModulationInput {
    Off,
    Ofdm { mcs: u8, option: u8 },
    Qpsk { chip_rate_khz: u32, rate_mode: u8 },
    Fsk {
        symbol_rate_khz: Option<u32>,
        modulation_index: Option<f64>,
        order: Option<u8>,
        bt: Option<f64>,
        fec: Option<bool>,
        whitening: Option<bool>,
        preamble: Option<u16>,
    },
}

/// Listen before talk as the API takes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CcaInput {
    enabled: bool,
    threshold_dbm: i8,
    listen_us: u32,
    retries: u8,
    backoff_us: u32,
}

/// The receiver front end as the API takes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontendInput {
    agc_map: u8,
    agc_target: u8,
    lna_bypass: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// Every field may be left out: it keeps the value the band runs now.
pub struct ConfigInput {
    frequency_hz: Option<u64>,
    channel_spacing_hz: Option<u32>,
    channel: Option<u16>,
    modulation: Option<ModulationInput>,
    tx_power: Option<u8>,
    fcs: Option<bool>,
    cca: Option<CcaInput>,
    frontend: Option<FrontendInput>,
    adaptation: Option<kaonic_adapt::Settings>,
    /// `auto` or a filter's index; left out: unchanged.
    filter: Option<FilterChoice>,
}

fn index_of<T: PartialEq + Copy>(table: &[T], value: Option<T>, current: u8, field: &'static str) -> ApiResult<u8> {
    match value {
        None => Ok(current),
        Some(value) => table.iter().position(|entry| *entry == value).map(|index| index as u8).ok_or_else(|| ApiError::field(field, "Not a value this radio supports.")),
    }
}

/// The input over what the band runs now (fields left out keep their value).
fn merge(input: ConfigInput, now: &BandConfig) -> ApiResult<BandConfig> {
    let modulation = match input.modulation {
        None => now.modulation,
        Some(ModulationInput::Off) => Modulation::Off,
        Some(ModulationInput::Ofdm { mcs, option }) => {
            if !(1..=4).contains(&option) {
                return Err(ApiError::field("modulation.option", "Use option 1 to 4."));
            }
            Modulation::Ofdm { mcs, opt: option - 1 }
        }
        Some(ModulationInput::Qpsk { chip_rate_khz, rate_mode }) => {
            Modulation::Qpsk { fchip: index_of(&CHIP_RATES_KHZ, Some(chip_rate_khz), 0, "modulation.chip_rate_khz")?, mode: rate_mode }
        }
        Some(ModulationInput::Fsk { symbol_rate_khz, modulation_index, order, bt, fec, whitening, preamble }) => {
            let base = match now.modulation {
                Modulation::Fsk { srate, midx, mord, bt, fec, dw, preamble } => (srate, midx, mord, bt, fec, dw, preamble),
                _ => (3, 3, 0, 0, false, true, 8),
            };
            Modulation::Fsk {
                srate: index_of(&FSK_SYMBOL_RATES_KHZ, symbol_rate_khz, base.0, "modulation.symbol_rate_khz")?,
                midx: index_of(&FSK_MODULATION_INDEX, modulation_index, base.1, "modulation.modulation_index")?,
                mord: match order {
                    None => base.2,
                    Some(2) => 0,
                    Some(4) => 1,
                    Some(_) => return Err(ApiError::field("modulation.order", "Use 2 or 4.")),
                },
                bt: index_of(&FSK_BT, bt, base.3, "modulation.bt")?,
                fec: fec.unwrap_or(base.4),
                dw: whitening.unwrap_or(base.5),
                preamble: preamble.unwrap_or(base.6),
            }
        }
    };
    Ok(BandConfig {
        frequency_hz: input.frequency_hz.unwrap_or(now.frequency_hz),
        channel: input.channel.unwrap_or(now.channel),
        channel_spacing_hz: input.channel_spacing_hz.unwrap_or(now.channel_spacing_hz),
        modulation,
        tx_power: input.tx_power.unwrap_or(now.tx_power),
        fcs: input.fcs.unwrap_or(now.fcs),
        cca: input.cca.map_or(now.cca, |cca| Cca { enabled: cca.enabled, threshold_dbm: cca.threshold_dbm, listen_us: cca.listen_us, retries: cca.retries, backoff_us: cca.backoff_us }),
        frontend: input.frontend.map_or(now.frontend, |frontend| Frontend { agc_map: frontend.agc_map, agc_target: frontend.agc_target, lna_bypass: frontend.lna_bypass }),
        adapt: input.adaptation.unwrap_or(now.adapt),
    })
}

/// `scope`: `node` (the default) changes this node only, `network` the mesh band on every node.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeQuery {
    scope: Option<String>,
    /// For `scope=network`: the shortest safe lead rather than the usual one.
    #[serde(default)]
    now: bool,
}

/// `PUT /radio/bands/{band}[?scope=network]`
pub async fn put(State(app): State<App>, Admin(_): Admin, Path(id): Path<String>, Query(query): Query<ScopeQuery>, Json(input): Json<ConfigInput>) -> ApiResult<Response> {
    let band = band(&id)?;
    let now = current(&app, band).await;
    let filter = input.filter;
    let config = merge(input, &now)?;
    match query.scope.as_deref() {
        None | Some("node") => {
            if super::radio_change::busy() {
                return Err(ApiError::conflict("A change of the mesh band on every node is in progress; wait until it ends."));
            }
            Ok(no_store(axum::Json(apply_here(&app, band, now, config, filter).await?)))
        }
        Some("network") => {
            if filter.is_some() {
                return Err(ApiError::field("filter", "The filter belongs to each node's board; set it per node."));
            }
            if !mesh_band(&app).is_some_and(|mesh| std::ptr::eq(mesh, band)) {
                return Err(ApiError::field("scope", "Only the mesh band is changed on every node; set other bands per node."));
            }
            if !crate::provision::is_admin_device(&app).await {
                return Err(ApiError::forbidden("not_admin_device", "Only the Kaonic Admin device can change the radio of every node."));
            }
            // Each node also checks the change against its own board.
            let problems = config.validate(ranges(band), &band_limits(&app, band).await);
            if !problems.is_empty() {
                return Err(ApiError::invalid(problems));
            }
            if config.modulation == Modulation::Off {
                return Err(ApiError::field("modulation", "The mesh band cannot be switched off."));
            }
            if PENDING.lock().expect("radio pending lock").is_some() {
                return Err(ApiError::conflict("A change of the mesh band is in progress; wait until it ends."));
            }
            let started = super::radio_change::start(&app, band, now, config, query.now).await?;
            Ok((StatusCode::ACCEPTED, no_store(axum::Json(started))).into_response())
        }
        Some(_) => Err(ApiError::field("scope", "Use node or network.")),
    }
}

/// `DELETE /radio/bands/{band}/switch`: calls off the change of the mesh band on every node.
/// Before the switch nobody moves; after it this device and the nodes go back.
pub async fn cancel_switch(State(app): State<App>, Admin(_): Admin, Path(id): Path<String>) -> ApiResult<Response> {
    let band = band(&id)?;
    if !super::radio_change::cancel(band) {
        return Err(ApiError::not_found("No change of this band is in progress on this device."));
    }
    super::radio_change::tick(&app).await;
    Ok(no_store(axum::Json(band_view(&app, band).await)))
}

/// Applies a configuration on this node only and returns the band as the API shows it.
async fn apply_here(app: &App, band: &'static Band, now: BandConfig, config: BandConfig, filter: Option<FilterChoice>) -> ApiResult<Value> {
    if let Some(choice) = filter {
        check_filter(app, band, choice).await?;
    }
    // Moving only this node off the mesh band cuts it off from nodes it could hear: like a
    // network switch, it goes back if no node is heard on the new band within a minute.
    // A change made while the last one is still unconfirmed goes back to the configuration
    // that last worked, and replaces that watch.
    let is_mesh = mesh_band(app).is_some_and(|mesh| std::ptr::eq(mesh, band));
    let had_peers = app.mesh.as_ref().is_some_and(|mesh| mesh.peers().iter().any(|peer| mesh.is_online(peer)));
    let watched = PENDING.lock().expect("radio pending lock").as_ref().filter(|pending| std::ptr::eq(pending.band, band) && pending.switched_unix.is_some()).map(|pending| pending.switch.previous);
    let good = watched.unwrap_or(now);
    apply(app, band, config, filter).await?;
    if is_mesh && had_peers && config != good {
        let switch = Switch::applied(good, config, Instant::now());
        let pending = Pending { band, switch, at_ts_ms: crate::clock::now_ms(), switched_unix: Some(crate::clock::now()), rx_at_switch: Some(rx_packets(app)) };
        *PENDING.lock().expect("radio pending lock") = Some(pending);
        log::info!("radio: mesh band changed on this node only; going back in a minute unless a node is heard");
    } else if watched.is_some() {
        *PENDING.lock().expect("radio pending lock") = None;
    }
    Ok(band_view(app, band).await)
}

/// A band change ordered by the admin over the mesh (`remote`): same rules as `PUT` on this node.
pub(crate) async fn apply_remote(app: &App, band_id: &str, input: serde_json::Value) -> ApiResult<Value> {
    let band = band(band_id)?;
    let input: ConfigInput = serde_json::from_value(input).map_err(|error| ApiError::bad_request(format!("The radio settings are not valid: {error}.")))?;
    let now = current(app, band).await;
    let filter = input.filter;
    let config = merge(input, &now)?;
    if mesh_band(app).is_some_and(|mesh| std::ptr::eq(mesh, band)) && radio_switch::is_hard(radio_switch::diff(&now, &config)) {
        return Err(cuts_off());
    }
    if super::radio_change::busy() {
        return Err(ApiError::conflict("A change of the mesh band on every node is in progress; wait until it ends."));
    }
    apply_here(app, band, now, config, filter).await
}

fn cuts_off() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "cuts_off_node",
        "This would move the node off the mesh's frequency, channel or modulation and cut it off. Change the mesh band on every node at once instead; TX power, CCA and the front end can be set per node.",
    )
}

/// Refuses, before a per-node job goes out, a change that would cut the node off the mesh.
pub(crate) async fn check_remote(app: &App, band_id: &str, input: &Value) -> ApiResult<()> {
    let band = band(band_id)?;
    let Some(mesh) = mesh_band(app) else { return Ok(()) };
    if mesh.id != band.id {
        return Ok(());
    }
    let input: ConfigInput = serde_json::from_value(input.clone()).map_err(|error| ApiError::bad_request(format!("The radio settings are not valid: {error}.")))?;
    let now = current(app, band).await;
    let config = merge(input, &now)?;
    if radio_switch::is_hard(radio_switch::diff(&now, &config)) {
        return Err(cuts_off());
    }
    Ok(())
}

/// The body of `PUT /radio/bands/{band}/filter`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterInput {
    filter: FilterChoice,
}

/// `PUT /radio/bands/{band}/filter`
pub async fn put_filter(State(app): State<App>, Admin(_): Admin, Path(id): Path<String>, Json(input): Json<FilterInput>) -> ApiResult<Response> {
    let band = band(&id)?;
    check_filter(&app, band, input.filter).await?;
    store_filter(&app, band, input.filter).await?;
    push_filter(&app, band).await;
    Ok(no_store(axum::Json(band_view(&app, band).await)))
}

/// Every band as the API shows it (for the admin's view of a remote node).
pub(crate) async fn all_bands(app: &App) -> Vec<Value> {
    let mut bands = Vec::new();
    for band in &BANDS {
        bands.push(band_view(app, band).await);
    }
    bands
}

/// Network-wide changes arriving from the admin, the pending change's clock, and the filter check.
pub fn spawn(app: App) {
    tokio::spawn(async move {
        // Network changes are timed to a fraction of a second; the rest runs once a second.
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        // After a slow step, carry on rather than firing the missed ticks back to back.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut received = app.links.get().map(|links| links.subscribe());
        let mut ticks: u64 = 0;
        loop {
            tokio::select! {
                message = async {
                    match &mut received {
                        Some(received) => received.recv().await.ok(),
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(message) = message {
                        on_message(&app, &message.peer, &message.packet).await;
                    }
                }
                _ = tick.tick() => {
                    super::radio_change::tick(&app).await;
                    ticks += 1;
                    if !ticks.is_multiple_of(5) {
                        continue;
                    }
                    if received.is_none() {
                        received = app.links.get().map(|links| links.subscribe());
                    }
                    step(&app).await;
                    if ticks.is_multiple_of(5 * FILTER_RECONCILE_SECS) {
                        reconcile_filters(&app).await;
                    }
                }
            }
        }
    });
}

async fn on_message(app: &App, peer: &str, packet: &[u8]) {
    super::radio_change::note_packet(peer);
    let Ok(frames) = kaonic_mux::parse(packet) else { return };
    for frame in frames {
        if frame.kind != Kind::Control || frame.stream != STREAM_RADIO {
            continue;
        }
        if super::radio_change::on_frame(app, peer, frame.payload).await {
            continue;
        }
        // Only our admin may change the radio of this node.
        if crate::api::our_admin(app).await.ok().flatten().as_deref() != Some(peer) {
            static NOTED: crate::clock::Every = crate::clock::Every::secs(crate::clock::LOG_EVERY);
            if NOTED.due() {
                log::warn!("radio: ignored a radio change from {peer}, which is not our admin");
            } else {
                log::debug!("radio: ignored a radio change from {peer}, which is not our admin");
            }
            continue;
        }
        let Some((in_secs, config)) = radio_config::decode_switch(frame.payload) else { continue };
        // The admin's newer change wins.
        if super::radio_change::following() {
            continue;
        }
        // An admin on older software may ask for more power than this node allows.
        let Some(band) = mesh_band(app) else { continue };
        let limits = band_limits(app, band).await;
        let config = config.capped(&limits);
        if !config.validate(ranges(band), &limits).is_empty() || config.modulation == Modulation::Off {
            log::warn!("radio: ignored an invalid radio change from the admin");
            continue;
        }
        let previous = current(app, band).await;
        let at = Instant::now() + Duration::from_secs(u64::from(in_secs.min(60)));
        let at_ts_ms = crate::clock::now_ms() + i64::from(in_secs.min(60)) * 1000;
        *PENDING.lock().expect("radio pending lock") = Some(Pending { band, switch: Switch::new(previous, config, at), at_ts_ms, switched_unix: None, rx_at_switch: None });
        log::info!("radio: the admin changes the mesh band in {in_secs} s");
    }
}

async fn step(app: &App) {
    let action = {
        let mut pending = PENDING.lock().expect("radio pending lock");
        let Some(current) = pending.as_mut() else { return };
        // Heard: any packet decoded since we switched, so a node is on the same settings
        // (announces alone come too seldom to show it within the minute).
        let heard = current.rx_at_switch.is_some_and(|at_switch| rx_packets(app) > at_switch);
        let step = current.switch.tick(Instant::now(), heard.then(Instant::now));
        if matches!(step, SwitchStep::Apply(_)) {
            current.switched_unix = Some(crate::clock::now());
        }
        if matches!(step, SwitchStep::Keep | SwitchStep::Revert(_)) {
            let band = current.band;
            *pending = None;
            Some((band, step))
        } else {
            Some((current.band, step))
        }
    };
    let Some((band, step)) = action else { return };
    match step {
        SwitchStep::Wait | SwitchStep::Keep => {
            if step == SwitchStep::Keep {
                log::info!("radio: the new mesh band works, keeping it");
            }
        }
        SwitchStep::Apply(config) => {
            log::info!("radio: switching the mesh band now");
            if let Err(error) = apply(app, band, config, None).await {
                log::warn!("radio: switching failed: {}", error.message);
            }
            let rx = rx_packets(app);
            if let Some(pending) = PENDING.lock().expect("radio pending lock").as_mut().filter(|pending| std::ptr::eq(pending.band, band)) {
                pending.rx_at_switch = Some(rx);
            }
        }
        SwitchStep::Revert(config) => {
            log::warn!("radio: nobody heard on the new mesh band within a minute, going back");
            if let Err(error) = apply(app, band, config, None).await {
                log::warn!("radio: going back failed: {}", error.message);
            }
        }
    }
}

/* ── which radio module carries the mesh ── */

/// The settings key of the mesh's radio interface, chosen on the Radio page.
pub const MESH_RADIO_KEY: &str = "mesh.radio";

/// The mesh radio chosen on the Radio page, if one was and it is a band of this board.
pub async fn saved_mesh_radio(store: &kaonic_store::Store) -> Option<&'static str> {
    let text = store.call(|c| kaonic_store::settings::get(c, MESH_RADIO_KEY)).await.ok().flatten()?;
    BANDS.iter().find(|band| band.interface == text.trim()).map(|band| band.interface)
}

/// The band on `module` in the same range (sub-GHz or 2.4 GHz) as `from`.
fn same_band_on(module: u8, from: &Band) -> Option<&'static Band> {
    BANDS.iter().find(|band| band.module == module && band.sub_ghz == from.sub_ghz)
}

/// The body of `PUT /radio/mesh`: `band`, or `module` for older clients.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshRadioInput {
    /// The band to run the mesh on.
    band: Option<String>,
    /// 0 = radio A, 1 = radio B, in the mesh band's range; for clients that predate `band`.
    module: Option<u8>,
}

#[derive(Serialize)]
struct MeshRadioView {
    band: &'static str,
    module: u8,
    interface: &'static str,
    restarting: bool,
}

/// Refuses a request that names no band of this board, before anything else is looked at.
fn check_mesh_input(input: &MeshRadioInput) -> ApiResult<()> {
    match (&input.band, input.module) {
        (Some(id), _) if !BANDS.iter().any(|band| band.id == id) => Err(ApiError::field("band", "Use a_sub, a_24, b_sub or b_24.")),
        (None, Some(module)) if module > 1 => Err(ApiError::field("module", "Use 0 (radio A) or 1 (radio B).")),
        (None, None) => Err(ApiError::field("band", "Choose a band.")),
        _ => Ok(()),
    }
}

/// The band `input` asks the mesh to move to from `from`.
fn mesh_target(input: &MeshRadioInput, from: &Band) -> ApiResult<&'static Band> {
    check_mesh_input(input)?;
    match (&input.band, input.module) {
        (Some(id), _) => band(id),
        (None, Some(module)) => same_band_on(module, from).ok_or_else(ApiError::internal),
        (None, None) => Err(ApiError::internal()),
    }
}

/// `PUT /radio/mesh`: moves the mesh (and the links, VPN and push-to-talk on it) to another band.
/// In the same range the mesh band's settings and filter choice go with it, so the node stays on
/// the network's frequency; in the other range the band runs on its own saved settings. The
/// choice is saved and the hub restarts on it.
pub async fn put_mesh_radio(State(app): State<App>, Admin(_): Admin, Json(input): Json<MeshRadioInput>) -> ApiResult<Response> {
    check_mesh_input(&input)?;
    let Some(from) = mesh_band(&app) else {
        return Err(ApiError::unavailable("mesh_unavailable", "The mesh is not running on this hub, so there is nothing to move."));
    };
    if emulated(&app) {
        return Err(ApiError::unavailable("radio_unavailable", "The emulator's nodes have one radio; there is nothing to move."));
    }
    let to = mesh_target(&input, from)?;
    if std::ptr::eq(from, to) {
        return Ok(no_store(axum::Json(MeshRadioView { band: to.id, module: to.module, interface: to.interface, restarting: false })));
    }
    if PENDING.lock().expect("radio pending lock").is_some() || super::radio_change::busy() {
        return Err(ApiError::conflict("A change of the mesh band is in progress; wait until it ends."));
    }
    if !std::path::Path::new(&format!("/sys/class/net/{}", to.interface)).exists() {
        return Err(ApiError::unavailable("radio_unavailable", format!("This board has no radio {} ({}).", if to.module == 0 { "A" } else { "B" }, to.interface)));
    }
    super::radio_test::stop_band(to.id);
    let (config, filter) = if from.sub_ghz == to.sub_ghz {
        (current(&app, from).await, stored_filter(&app, from).await)
    } else {
        let config = match stored(&app, to).await.filter(|config| config.modulation != Modulation::Off) {
            Some(config) => config,
            None => fresh(&app, to).await,
        };
        (config, stored_filter(&app, to).await)
    };
    apply(&app, to, config, Some(filter)).await?;
    let interface = to.interface.to_owned();
    app.store.call(move |c| kaonic_store::settings::set(c, MESH_RADIO_KEY, &interface)).await?;
    let detail = format!("{} to {}", from.interface, to.interface);
    let stamp = crate::clock::now();
    let _ = app.store.call(move |c| kaonic_store::audit::record(c, stamp, "admin", "radio.mesh", &detail)).await;
    log::info!("radio: the mesh moves from {} to {}; restarting", from.interface, to.interface);
    // Answer first; systemd (Restart=always) starts the hub again on the new radio.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        std::process::exit(0);
    });
    Ok((StatusCode::ACCEPTED, no_store(axum::Json(MeshRadioView { band: to.id, module: to.module, interface: to.interface, restarting: true }))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mesh_moves_to_the_same_range_on_the_other_module() {
        let a_sub = band("a_sub").unwrap();
        let b_24 = band("b_24").unwrap();
        assert_eq!(same_band_on(1, a_sub).unwrap().interface, "rf09_b");
        assert_eq!(same_band_on(0, a_sub).unwrap().interface, "rf09_a");
        assert_eq!(same_band_on(0, b_24).unwrap().interface, "rf24_a");
        assert!(same_band_on(2, a_sub).is_none());
    }

    #[test]
    fn the_mesh_moves_to_the_band_asked_for() {
        let a_sub = band("a_sub").unwrap();
        let target = |json: &str| mesh_target(&serde_json::from_str(json).unwrap(), a_sub).map(|band| band.interface);

        assert_eq!(target(r#"{"band":"b_24"}"#).unwrap(), "rf24_b");
        assert_eq!(target(r#"{"band":"a_24"}"#).unwrap(), "rf24_a");
        assert_eq!(target(r#"{"module":1}"#).unwrap(), "rf09_b");
        assert!(target(r#"{"band":"c_sub"}"#).is_err());
        assert!(target(r#"{"module":2}"#).is_err());
        assert!(target("{}").is_err());
    }

    fn input(json: &str) -> ConfigInput {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn input_maps_onto_driver_indices_and_keeps_what_it_leaves_out() {
        let now = BandConfig::default_for(true);
        let ofdm = merge(input(r#"{"frequency_hz":868000000,"channel_spacing_hz":200000,"channel":0,"modulation":{"kind":"ofdm","mcs":3,"option":2},"tx_power":12}"#), &now).unwrap();
        assert_eq!(ofdm.modulation, Modulation::Ofdm { mcs: 3, opt: 1 });
        assert_eq!(ofdm.cca, now.cca);
        let qpsk = merge(input(r#"{"frequency_hz":868000000,"channel_spacing_hz":200000,"channel":0,"modulation":{"kind":"qpsk","chip_rate_khz":1000,"rate_mode":2},"tx_power":12,"fcs":true}"#), &now).unwrap();
        assert_eq!(qpsk.modulation, Modulation::Qpsk { fchip: 2, mode: 2 });
        assert!(qpsk.fcs);
        let fsk = merge(input(r#"{"frequency_hz":868000000,"channel_spacing_hz":200000,"channel":0,"modulation":{"kind":"fsk","symbol_rate_khz":100,"modulation_index":1.0,"order":4,"bt":2.0,"whitening":false},"tx_power":12,"cca":{"enabled":false,"threshold_dbm":-90,"listen_us":0,"retries":10,"backoff_us":300}}"#), &now).unwrap();
        assert_eq!(fsk.modulation, Modulation::Fsk { srate: 1, midx: 3, mord: 1, bt: 3, fec: false, dw: false, preamble: 8 });
        assert_eq!(fsk.cca.threshold_dbm, -90);
        assert!(merge(input(r#"{"frequency_hz":1,"channel_spacing_hz":1,"channel":0,"modulation":{"kind":"qpsk","chip_rate_khz":300,"rate_mode":0},"tx_power":1}"#), &now).is_err());
        assert!(merge(input(r#"{"frequency_hz":1,"channel_spacing_hz":1,"channel":0,"modulation":{"kind":"ofdm","mcs":1,"option":5},"tx_power":1}"#), &now).is_err());
        assert!(serde_json::from_str::<ConfigInput>(r#"{"frequency_hz":1,"channel_spacing_hz":1,"channel":0,"modulation":{"kind":"off"},"tx_power":1,"bogus":1}"#).is_err());
    }

    #[test]
    fn lowering_the_power_below_adaptations_lowest_keeps_that_lowest() {
        let mut now = BandConfig::default_for(false);
        now.adapt.power.min = 6;
        let lower = merge(input(r#"{"frequency_hz":2450000000,"channel_spacing_hz":200000,"channel":5,"modulation":{"kind":"ofdm","mcs":6,"option":1},"tx_power":3}"#), &now).unwrap();
        assert_eq!((lower.tx_power, lower.adapt), (3, now.adapt));
        assert!(lower.adapt.validate().is_empty());
    }

    #[test]
    fn views_name_the_radio_values() {
        let view = modulation_view(Modulation::Fsk { srate: 1, midx: 3, mord: 1, bt: 3, fec: true, dw: false, preamble: 8 });
        assert_eq!(view["symbol_rate_khz"], 100);
        assert_eq!(view["order"], 4);
        assert_eq!(view["bt"], 2.0);
        assert_eq!(modulation_view(Modulation::Ofdm { mcs: 6, opt: 0 })["option"], 1);
        assert_eq!(modulation_view(Modulation::Qpsk { fchip: 3, mode: 1 })["chip_rate_khz"], 2000);
    }

    #[test]
    fn a_filter_is_auto_or_an_index_and_stored_as_text() {
        assert_eq!(serde_json::from_str::<FilterChoice>("\"auto\"").unwrap(), FilterChoice::Auto);
        assert_eq!(serde_json::from_str::<FilterChoice>("2").unwrap(), FilterChoice::Index(2));
        for bad in ["\"wide\"", "-1", "256", "1.5", "null"] {
            assert!(serde_json::from_str::<FilterChoice>(bad).is_err(), "{bad}");
        }
        for choice in [FilterChoice::Auto, FilterChoice::Index(0), FilterChoice::Index(2)] {
            assert_eq!(FilterChoice::parse(&choice.text()), Some(choice));
        }
        assert_eq!(FilterChoice::parse("saw868"), None);
        let with_filter = input(r#"{"frequency_hz":868000000,"channel_spacing_hz":200000,"channel":0,"modulation":{"kind":"off"},"tx_power":1,"filter":1}"#);
        assert_eq!(with_filter.filter, Some(FilterChoice::Index(1)));
        // A saved index the board does not have is auto.
        let filters = kaonic_mesh::commd::Filters { filters: vec![kaonic_mesh::commd::Filter { label: "Wide".into(), min_khz: 1, max_khz: 2 }], ..Default::default() };
        assert_eq!(effective(FilterChoice::Index(3), &filters), FilterChoice::Auto);
        assert_eq!(effective(FilterChoice::Index(0), &filters), FilterChoice::Index(0));
    }
}
