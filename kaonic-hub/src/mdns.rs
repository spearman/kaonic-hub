//! Bonjour/mDNS: announces this device on its local networks through avahi's service files.
//!
//! One file, `kaonic-hub.service`, holds a service group named "Kaonic <codename>" ("Kaonic
//! <serial suffix>" before setup) with `_kaonic._tcp` (the hub, with public facts in TXT),
//! `_https._tcp` (the web UI) and `_device-info._tcp` (the icon macOS shows). avahi reloads the
//! directory when a file changes, so the file is rewritten only when its content does.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::response::Response;
use kaonic_store::settings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::api::{Json, no_store};
use crate::app::App;
use crate::auth::{Admin, Viewer};
use crate::clock;
use crate::error::ApiResult;

/// The setting: announce this device on local networks (on unless set to `false`).
pub const DISCOVERABLE: &str = "network.discoverable";
/// The service file the hub writes; files starting with [`OWNED_PREFIX`] are the hub's.
pub const FILE: &str = "kaonic-hub.service";
pub const OWNED_PREFIX: &str = "kaonic-hub";
/// The `_device-info._tcp` model: macOS shows its server icon for it.
pub const DEVICE_INFO_MODEL: &str = "Xserve";
/// Written first, then renamed over [`FILE`]; avahi loads only `*.service`.
const TEMP: &str = ".kaonic-hub.service.tmp";
/// How often codename, role and identity are checked for changes.
const REFRESH: Duration = Duration::from_secs(15);
/// A DNS-SD TXT string and an instance name are at most this long.
const TXT_MAX: usize = 255;
const NAME_MAX: usize = 63;

/// What is announced, all of it public: names, hashes of public keys, versions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The full serial number (also in the hostname).
    pub serial: String,
    pub codename: String,
    /// For people, e.g. `Kaonic 1S r30`.
    pub model: String,
    pub hub_version: String,
    /// `admin`, `member` or `setup`.
    pub role: &'static str,
    /// The node's identity hash, hex.
    pub identity: Option<String>,
    /// The node's Reticulum destination (`kaonic.node`), hex.
    pub destination: Option<String>,
    /// The network's admin identity hash, hex; None before provisioning.
    pub admin: Option<String>,
    /// The HTTPS port of the web UI and the API.
    pub port: u16,
}

impl Facts {
    /// "Kaonic <codename>", or "Kaonic <serial suffix>" (as the hotspot names it) before setup.
    pub fn instance_name(&self) -> String {
        let label = if self.role == "setup" || self.codename.is_empty() { short_serial(&self.serial) } else { self.codename.clone() };
        truncate(&format!("Kaonic {label}"), NAME_MAX)
    }

    /// The `_kaonic._tcp` TXT pairs, in order; any pair over 255 bytes is left out.
    pub fn txt(&self) -> Vec<String> {
        let mut pairs = vec![("serial", self.serial.clone())];
        pairs.extend(self.destination.clone().map(|hex| ("rns", hex)));
        pairs.extend(self.identity.clone().map(|hex| ("id", hex)));
        pairs.push(("codename", self.codename.clone()));
        pairs.push(("model", self.model.clone()));
        pairs.push(("hub", self.hub_version.clone()));
        pairs.push(("role", self.role.to_owned()));
        if self.role != "setup" {
            // A prefix of the admin's identity hash, which every announce carries.
            pairs.extend(self.admin.as_deref().map(|hex| ("net", hex.chars().take(8).collect())));
        }
        pairs.push(("api", "/api/v1".to_owned()));
        pairs
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .filter(|pair| pair.len() <= TXT_MAX)
            .collect()
    }

    /// The avahi service file.
    pub fn render(&self) -> String {
        let mut xml = String::from(
            "<?xml version=\"1.0\" standalone='no'?>\n<!DOCTYPE service-group SYSTEM \"avahi-service.dtd\">\n<!-- Written by kaonic-hub; changes are overwritten. -->\n<service-group>\n",
        );
        xml.push_str(&format!("  <name replace-wildcards=\"no\">{}</name>\n", escape(&self.instance_name())));
        let mut service = |kind: &str, port: u16, txt: &[String]| {
            xml.push_str(&format!("  <service>\n    <type>{kind}</type>\n    <port>{port}</port>\n"));
            for pair in txt {
                xml.push_str(&format!("    <txt-record>{}</txt-record>\n", escape(pair)));
            }
            xml.push_str("  </service>\n");
        };
        service("_kaonic._tcp", self.port, &self.txt());
        service("_https._tcp", self.port, &["path=/".to_owned()]);
        service("_device-info._tcp", 0, &[format!("model={DEVICE_INFO_MODEL}")]);
        xml.push_str("</service-group>\n");
        xml
    }
}

/// The first four characters of the serial's last part, in capitals.
fn short_serial(serial: &str) -> String {
    serial.rsplit('-').next().unwrap_or(serial).chars().take(4).collect::<String>().to_uppercase()
}

fn truncate(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Control characters are dropped: TXT values are text, and XML forbids most of them.
    for c in text.chars().filter(|c| !c.is_control()) {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The Reticulum destination hash of `kaonic.node` for an identity hash (16 bytes, hex):
/// the first 16 bytes of SHA-256 over the name hash and the identity hash.
pub fn destination_hash(identity_hash_hex: &str) -> Option<String> {
    let identity = kaonic_pki::IdentityHash::from_hex(identity_hash_hex)?.0;
    let name = kaonic_mesh::reticulum::destination::DestinationName::new(kaonic_mesh::node::APP_NAME, kaonic_mesh::node::ASPECT);
    let digest = Sha256::new().chain_update(name.as_name_hash_slice()).chain_update(identity).finalize();
    Some(crate::random::hex(&digest[..16]))
}

/// Brings `dir` in line: the hub's file with `content`, or none of the hub's files for None.
/// Other services' files are left alone. Answers whether anything changed.
pub fn sync(dir: &Path, content: Option<&str>) -> std::io::Result<bool> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let mut changed = false;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let ours = name.starts_with(OWNED_PREFIX) && name.ends_with(".service");
        if ours && (content.is_none() || name != FILE) {
            std::fs::remove_file(entry.path())?;
            changed = true;
        }
    }
    let Some(content) = content else { return Ok(changed) };
    let target = dir.join(FILE);
    if std::fs::read_to_string(&target).ok().as_deref() == Some(content) {
        return Ok(changed);
    }
    let temp = dir.join(TEMP);
    let mut file = std::fs::File::create(&temp)?;
    // avahi reads it after dropping root.
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temp, &target)?;
    Ok(true)
}

/// Whether this device is discoverable (the setting, on by default).
pub async fn discoverable(app: &App) -> ApiResult<bool> {
    Ok(app.store.call(|c| settings::get_bool(c, DISCOVERABLE, true)).await?)
}

/// This device's facts as announced; Err when they cannot be read now (nothing is changed then).
pub async fn facts(app: &App, port: u16) -> ApiResult<Facts> {
    let info = crate::api::node_info(app).await?;
    let set_up = crate::api::is_set_up(app).await?;
    let role = match set_up {
        false => "setup",
        // Devices set up before roles were saved have none: the trust state says.
        true if info.is_admin || crate::provision::is_admin_device(app).await => "admin",
        true => "member",
    };
    // The identity the mesh speaks as; an admin's changes at setup and the mesh takes it up at
    // its next start. Without a mesh, the stored one, and no Reticulum address.
    let (identity, destination) = match &app.mesh {
        Some(mesh) => (Some(mesh.identity_hash().to_owned()), destination_hash(mesh.identity_hash())),
        None => (crate::provision::own_identity(app).await.map(|identity| identity.public().hash().to_hex()), None),
    };
    Ok(Facts {
        serial: app.device.serial(),
        codename: info.codename,
        model: app.device.model(),
        hub_version: env!("CARGO_PKG_VERSION").to_owned(),
        role,
        identity,
        destination,
        admin: info.admin_id.map(|id| crate::random::hex(&id)),
        port,
    })
}

struct Publisher {
    wake: Notify,
    published: AtomicBool,
}

static PUBLISHER: OnceLock<Publisher> = OnceLock::new();

/// Keeps avahi's service file for this device in `dir` (`/etc/avahi/services`) up to date.
/// Does nothing where avahi is not installed.
pub fn spawn(app: &App, dir: PathBuf, port: u16) {
    if !dir.is_dir() {
        log::info!("mdns: no {}, not announcing on local networks", dir.display());
        return;
    }
    let publisher = PUBLISHER.get_or_init(|| Publisher { wake: Notify::new(), published: AtomicBool::new(false) });
    let app = app.clone();
    tokio::spawn(async move {
        let mut failed = false;
        loop {
            let content = match discoverable(&app).await {
                Ok(true) => facts(&app, port).await.map(|facts| Some(facts.render())),
                Ok(false) => Ok(None),
                Err(error) => Err(error),
            };
            if let Ok(content) = content {
                let on = content.is_some();
                let sync_dir = dir.clone();
                match tokio::task::spawn_blocking(move || sync(&sync_dir, content.as_deref())).await {
                    Ok(Ok(changed)) => {
                        failed = false;
                        publisher.published.store(on, Ordering::Relaxed);
                        if changed {
                            log::info!("mdns: {}", if on { "announcing this device on local networks" } else { "not announcing this device" });
                        }
                    }
                    Ok(Err(error)) if !failed => {
                        failed = true;
                        log::warn!("mdns: cannot write {}: {error}", dir.display());
                    }
                    _ => {}
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(REFRESH) => {}
                _ = publisher.wake.notified() => {}
            }
        }
    });
}

#[derive(Serialize)]
struct DiscoveryView {
    /// The setting.
    discoverable: bool,
    /// The service file is in place (false where avahi is missing or the file cannot be written).
    published: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryBody {
    discoverable: Option<bool>,
}

async fn view(app: &App) -> ApiResult<DiscoveryView> {
    let published = PUBLISHER.get().is_some_and(|publisher| publisher.published.load(Ordering::Relaxed));
    Ok(DiscoveryView { discoverable: discoverable(app).await?, published })
}

/// `GET /system/discovery`.
pub async fn get(State(app): State<App>, _: Viewer) -> ApiResult<Response> {
    Ok(no_store(axum::Json(view(&app).await?)))
}

/// `PATCH /system/discovery`: turns announcing on local networks on or off.
pub async fn patch(State(app): State<App>, _: Admin, Json(body): Json<DiscoveryBody>) -> ApiResult<Response> {
    if let Some(on) = body.discoverable {
        let now = clock::now();
        app.store
            .call(move |c| {
                settings::set_bool(c, DISCOVERABLE, on)?;
                kaonic_store::audit::record(c, now, "admin", "system.discovery", if on { "on" } else { "off" })
            })
            .await?;
        if let Some(publisher) = PUBLISHER.get() {
            publisher.wake.notify_one();
        }
    }
    Ok(no_store(axum::Json(view(&app).await?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            serial: "N43S4ZK5IGBSO7D5".into(),
            codename: "savj8q5e".into(),
            model: "Kaonic 1S r30".into(),
            hub_version: "0.4.1".into(),
            role: "member",
            identity: Some("00112233445566778899aabbccddeeff".into()),
            destination: Some("ffeeddccbbaa99887766554433221100".into()),
            admin: Some("0123456789abcdef0123456789abcdef".into()),
            port: 443,
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kh-mdns-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn renders_the_three_services_with_public_txt() {
        let xml = facts().render();
        assert!(xml.contains("<name replace-wildcards=\"no\">Kaonic savj8q5e</name>"));
        assert!(xml.contains("<type>_kaonic._tcp</type>\n    <port>443</port>"));
        assert!(xml.contains("<type>_https._tcp</type>\n    <port>443</port>\n    <txt-record>path=/</txt-record>"));
        assert!(xml.contains("<type>_device-info._tcp</type>\n    <port>0</port>\n    <txt-record>model=Xserve</txt-record>"));
        let keys: Vec<String> = facts().txt().iter().map(|pair| pair.split('=').next().unwrap().to_owned()).collect();
        assert_eq!(keys, ["serial", "rns", "id", "codename", "model", "hub", "role", "net", "api"]);
        assert!(xml.contains("<txt-record>serial=N43S4ZK5IGBSO7D5</txt-record>"));
        assert!(xml.contains("<txt-record>rns=ffeeddccbbaa99887766554433221100</txt-record>"));
        assert!(xml.contains("<txt-record>net=01234567</txt-record>"));
        assert!(xml.contains("<txt-record>api=/api/v1</txt-record>"));
    }

    #[test]
    fn before_setup_it_is_named_by_serial_without_a_network() {
        let facts = Facts { role: "setup", ..facts() };
        assert_eq!(facts.instance_name(), "Kaonic N43S");
        assert!(facts.txt().iter().all(|pair| !pair.starts_with("net=")));
        assert!(facts.txt().contains(&"role=setup".to_owned()));
        let dated = Facts { serial: "20260101-ab12cd".into(), ..facts };
        assert_eq!(dated.instance_name(), "Kaonic AB12");
    }

    #[test]
    fn xml_is_escaped_and_control_characters_dropped() {
        let facts = Facts { codename: "a&b<c>\"d'\u{7}e".into(), model: "x</txt-record><evil/>".into(), ..facts() };
        let xml = facts.render();
        assert!(xml.contains("Kaonic a&amp;b&lt;c&gt;&quot;d&apos;e</name>"));
        assert!(xml.contains("<txt-record>model=x&lt;/txt-record&gt;&lt;evil/&gt;</txt-record>"));
        assert!(!xml.contains('\u{7}'));
        assert!(!xml.contains("<evil/>"));
    }

    #[test]
    fn long_values_are_left_out_and_names_cut_at_63_bytes() {
        let facts = Facts { model: "m".repeat(300), codename: "é".repeat(40), ..facts() };
        assert!(facts.txt().iter().all(|pair| pair.len() <= TXT_MAX));
        assert!(facts.txt().iter().all(|pair| !pair.starts_with("model=")));
        let name = facts.instance_name();
        assert!(name.len() <= NAME_MAX && name.starts_with("Kaonic é"));
        let edge = Facts { model: "m".repeat(TXT_MAX - "model=".len()), ..Default::default() };
        assert!(edge.txt().iter().any(|pair| pair.len() == TXT_MAX));
    }

    #[test]
    fn nothing_secret_is_announced() {
        let identity = crate::identity::NodeIdentity::from_bytes(&[7; 64]);
        let public = identity.public();
        let hash = public.hash().to_hex();
        let facts = Facts { identity: Some(hash.clone()), destination: destination_hash(&hash), ..facts() };
        let xml = facts.render();
        let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        // Neither the private keys nor the public keys, only hashes of them.
        assert!(!xml.contains(&hex(&[7; 8])));
        assert!(!xml.contains(&hex(&public.x25519[..8])));
        assert!(!xml.contains(&hex(&public.ed25519[..8])));
        assert!(xml.contains(&format!("id={hash}")));
    }

    #[test]
    fn the_destination_is_the_one_reticulum_computes() {
        use kaonic_mesh::reticulum::destination::{DestinationName, SingleInputDestination};
        let identity = crate::identity::NodeIdentity::from_bytes(&[9; 64]);
        let reticulum = SingleInputDestination::new(identity.to_reticulum(), DestinationName::new(kaonic_mesh::node::APP_NAME, kaonic_mesh::node::ASPECT));
        let hash = identity.public().hash().to_hex();
        assert_eq!(hash, identity.to_reticulum().address_hash().to_hex_string());
        let destination = destination_hash(&hash).unwrap();
        assert_eq!(destination, reticulum.desc.address_hash.to_hex_string());
        assert_ne!(destination, hash);
        assert_eq!(destination_hash("00"), None);
        assert_eq!(destination_hash("zz112233445566778899aabbccddeeff"), None);
    }

    #[test]
    fn sync_writes_updates_and_removes_only_the_hubs_files() {
        let dir = temp_dir("sync");
        std::fs::write(dir.join("ssh.service"), "other").unwrap();
        std::fs::write(dir.join("kaonic-hub-old.service"), "stale").unwrap();

        let first = facts().render();
        assert!(sync(&dir, Some(&first)).unwrap());
        assert_eq!(std::fs::read_to_string(dir.join(FILE)).unwrap(), first);
        assert!(!dir.join("kaonic-hub-old.service").exists());
        assert!(!dir.join(TEMP).exists());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join(FILE)).unwrap().permissions().mode() & 0o777, 0o644);

        // Unchanged: not rewritten, so avahi does not re-announce.
        assert!(!sync(&dir, Some(&first)).unwrap());

        let renamed = Facts { codename: "newname1".into(), role: "admin", ..facts() }.render();
        assert!(sync(&dir, Some(&renamed)).unwrap());
        let written = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(written.contains("Kaonic newname1") && written.contains("role=admin"));

        // Not discoverable: the hub's files go, others stay.
        assert!(sync(&dir, None).unwrap());
        assert!(!dir.join(FILE).exists());
        assert_eq!(std::fs::read_to_string(dir.join("ssh.service")).unwrap(), "other");
        assert!(!sync(&dir, None).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
