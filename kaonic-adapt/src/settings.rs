//! What the admin sets for a band's adaptation. Saved with the band's other settings; what
//! adaptation then does with them is never saved.

use serde::{Deserialize, Serialize};

/// The lowest busy threshold adaptation goes to, dBm: below it a distant node's frame would
/// already hold transmissions back.
pub const CCA_FLOOR_DBM: i8 = -95;

/// A band's adaptation as the admin configured it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Adapt this band at all; off, it runs as configured.
    pub enabled: bool,
    /// Busy threshold adaptation.
    pub cca: CcaSettings,
    /// TX power adaptation.
    pub power: PowerSettings,
    /// Let the transceiver bypass the external LNA on strong signals (boards that can).
    pub bypass: bool,
    /// Changes allowed per minute, all parts together.
    pub max_changes_per_min: u8,
}

/// How the busy threshold follows the measured noise floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CcaSettings {
    /// Adapt the busy threshold.
    pub enabled: bool,
    /// The threshold is the noise floor plus this, dB.
    pub offset_db: u8,
    /// The highest threshold, dBm; the band's legal limit applies below it.
    pub max_dbm: i8,
}

/// How TX power steps down while every neighbour hears us well, and back up when one does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerSettings {
    /// Adapt the TX power.
    pub enabled: bool,
    /// Lowest TX power register value; the configured power is the highest. If above the
    /// configured power, the power is never stepped down.
    pub min: u8,
    /// Step down when every neighbour hears us with more margin than this, dB.
    pub down_margin_db: u8,
    /// Step up when any neighbour's margin falls below this, dB.
    pub up_margin_db: u8,
    /// At most one step down this often, seconds.
    pub down_every_secs: u16,
    /// A step up, register units (about 1 dB each).
    pub up_step: u8,
    /// How long a step down is watched before the next, seconds.
    pub watch_secs: u16,
    /// A neighbour unheard this long no longer counts, minutes.
    pub keep_mins: u16,
    /// Back to the configured power when no neighbour is heard this long, seconds.
    pub alone_secs: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            cca: CcaSettings { enabled: true, offset_db: 10, max_dbm: -65 },
            power: PowerSettings {
                enabled: true,
                min: 5,
                down_margin_db: 20,
                up_margin_db: 12,
                down_every_secs: 30,
                up_step: 3,
                watch_secs: 60,
                keep_mins: 10,
                alone_secs: 30,
            },
            bypass: true,
            max_changes_per_min: 6,
        }
    }
}

fn flag(value: bool) -> String {
    if value { "1" } else { "0" }.to_owned()
}

impl Settings {
    /// `key=value` pairs for the band's saved record.
    pub fn pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            ("adapt/enable", flag(self.enabled)),
            ("adapt/cca", flag(self.cca.enabled)),
            ("adapt/cca_offset", self.cca.offset_db.to_string()),
            ("adapt/cca_max", self.cca.max_dbm.to_string()),
            ("adapt/power", flag(self.power.enabled)),
            ("adapt/power_min", self.power.min.to_string()),
            ("adapt/power_down_margin", self.power.down_margin_db.to_string()),
            ("adapt/power_up_margin", self.power.up_margin_db.to_string()),
            ("adapt/power_down_every", self.power.down_every_secs.to_string()),
            ("adapt/power_up_step", self.power.up_step.to_string()),
            ("adapt/power_watch", self.power.watch_secs.to_string()),
            ("adapt/power_keep", self.power.keep_mins.to_string()),
            ("adapt/power_alone", self.power.alone_secs.to_string()),
            ("adapt/bypass", flag(self.bypass)),
            ("adapt/max_changes", self.max_changes_per_min.to_string()),
        ]
    }

    /// From a record's pairs; a key missing or unreadable keeps its default, so records saved
    /// before adaptation read as off.
    pub fn from_lookup(get: &dyn Fn(&str) -> Option<String>) -> Self {
        fn read<T: std::str::FromStr>(get: &dyn Fn(&str) -> Option<String>, key: &str, default: T) -> T {
            get(key).and_then(|text| text.trim().parse().ok()).unwrap_or(default)
        }
        let on = |key: &str, default: bool| read::<u8>(get, key, u8::from(default)) != 0;
        let d = Self::default();
        Self {
            enabled: on("adapt/enable", d.enabled),
            cca: CcaSettings {
                enabled: on("adapt/cca", d.cca.enabled),
                offset_db: read(get, "adapt/cca_offset", d.cca.offset_db),
                max_dbm: read(get, "adapt/cca_max", d.cca.max_dbm),
            },
            power: PowerSettings {
                enabled: on("adapt/power", d.power.enabled),
                min: read(get, "adapt/power_min", d.power.min),
                down_margin_db: read(get, "adapt/power_down_margin", d.power.down_margin_db),
                up_margin_db: read(get, "adapt/power_up_margin", d.power.up_margin_db),
                down_every_secs: read(get, "adapt/power_down_every", d.power.down_every_secs),
                up_step: read(get, "adapt/power_up_step", d.power.up_step),
                watch_secs: read(get, "adapt/power_watch", d.power.watch_secs),
                keep_mins: read(get, "adapt/power_keep", d.power.keep_mins),
                alone_secs: read(get, "adapt/power_alone", d.power.alone_secs),
            },
            bypass: on("adapt/bypass", d.bypass),
            max_changes_per_min: read(get, "adapt/max_changes", d.max_changes_per_min),
        }
    }

    /// Problems by field (as the API names them), empty when the settings can run.
    pub fn validate(&self) -> Vec<(&'static str, String)> {
        let mut problems = Vec::new();
        if !(1..=30).contains(&self.cca.offset_db) {
            problems.push(("adaptation.cca.offset_db", "Use 1 to 30 dB.".to_owned()));
        }
        if !(CCA_FLOOR_DBM..=4).contains(&self.cca.max_dbm) {
            problems.push(("adaptation.cca.max_dbm", format!("Use {CCA_FLOOR_DBM} to 4 dBm.")));
        }
        let power = &self.power;
        if power.up_margin_db >= power.down_margin_db {
            problems.push(("adaptation.power.up_margin_db", "Use less than the margin for stepping down, so the power cannot flap.".to_owned()));
        }
        if !(1..=10).contains(&power.up_step) {
            problems.push(("adaptation.power.up_step", "Use 1 to 10.".to_owned()));
        }
        for (field, value, low, high) in [
            ("adaptation.power.down_every_secs", power.down_every_secs, 10, 600),
            ("adaptation.power.watch_secs", power.watch_secs, 10, 600),
            ("adaptation.power.keep_mins", power.keep_mins, 1, 120),
            ("adaptation.power.alone_secs", power.alone_secs, 10, 600),
        ] {
            if !(low..=high).contains(&value) {
                problems.push((field, format!("Use {low} to {high}.")));
            }
        }
        if !(1..=60).contains(&self.max_changes_per_min) {
            problems.push(("adaptation.max_changes_per_min", "Use 1 to 60.".to_owned()));
        }
        problems
    }
}

/// The highest busy threshold the band may use by law, dBm, where a limit applies: in
/// 863–870 MHz, EN 300 220-1 allows 15 dB above the noise of a 200 kHz receiver (−79 dBm).
pub fn legal_cca_max(centre_hz: u64) -> Option<i8> {
    (863_000_000..=870_000_000).contains(&centre_hz).then_some(-79)
}

/// Signal to noise MR-OFDM needs by MCS (0–6), dB: an estimate, the margins are counted above
/// it. Other modulations take the middle value.
pub fn required_snr_db(ofdm_mcs: Option<u8>) -> i32 {
    const OFDM: [i32; 7] = [-2, 1, 4, 7, 10, 13, 16];
    ofdm_mcs.and_then(|mcs| OFDM.get(usize::from(mcs)).copied()).unwrap_or(7)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_reads_back_and_an_old_one_is_off() {
        let d = Settings::default();
        let settings = Settings { enabled: true, cca: CcaSettings { max_dbm: -70, ..d.cca }, power: PowerSettings { min: 8, ..d.power }, ..d };
        let pairs = settings.pairs();
        let get = |key: &str| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone());
        assert_eq!(Settings::from_lookup(&get), settings);
        assert_eq!(Settings::from_lookup(&|_| None), Settings::default());
        assert!(!Settings::from_lookup(&|_| None).enabled);
    }

    #[test]
    fn settings_that_could_flap_or_exceed_the_band_are_refused() {
        assert!(Settings::default().validate().is_empty());
        let mut settings = Settings::default();
        settings.power.up_margin_db = 20;
        settings.power.min = 31;
        let fields: Vec<&str> = settings.validate().into_iter().map(|(field, _)| field).collect();
        assert_eq!(fields, ["adaptation.power.up_margin_db"]);
    }

    #[test]
    fn the_legal_limit_applies_in_the_868_band_only() {
        assert_eq!(legal_cca_max(869_535_000), Some(-79));
        assert_eq!(legal_cca_max(433_920_000), None);
        assert_eq!(legal_cca_max(915_000_000), None);
    }
}
