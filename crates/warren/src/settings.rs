//! What `warren up` remembers on this device, and where it keeps it.

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use warren_proto::Exit;

use crate::egress::Policy;
use crate::node::LinkConfig;

/// Port devices connect to when an address doesn't name one.
pub const HUB_PORT: u16 = 7000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Should the link be up? `warren down` clears it, across reboots too.
    pub up: bool,
    /// The hub, host:port.
    pub hub: Option<String>,
    /// From a join code; dropped once the hub knows this device.
    pub token: Option<String>,
    pub tls: bool,
    pub fingerprint: Option<String>,
    pub name: String,
    /// Picked from the hostname rather than given, so it may be changed to one
    /// that isn't taken.
    pub auto_name: bool,
    pub share: bool,
    pub shields_up: bool,
    pub auto_update: bool,
    /// Send this computer's traffic through another device or proxy.
    pub exit: Option<Exit>,
    /// This device's address on the network, once it had one.
    pub address: Option<Ipv4Addr>,
    /// The user who may control warren without being root.
    pub operator: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            up: false,
            hub: None,
            token: None,
            tls: true,
            fingerprint: None,
            name: device_name(),
            auto_name: true,
            share: true,
            shields_up: false,
            auto_update: false,
            exit: None,
            address: None,
            operator: None,
        }
    }
}

impl Settings {
    /// What the link should be doing. None when it should be down.
    pub fn link(&self) -> Option<LinkConfig> {
        let hub = self.hub.clone().filter(|_| self.up)?;
        Some(LinkConfig {
            hub,
            token: self.token.clone(),
            tls: self.tls,
            fingerprint: self.fingerprint.clone(),
            insecure: false,
            name: self.name.clone(),
            policy: Policy {
                share: self.share,
                shields_up: self.shields_up,
            },
            auto_update: self.auto_update,
            managed: true,
        })
    }

    /// This device's address, if all its traffic is to go through an exit now.
    pub fn exit_address(&self) -> Option<Ipv4Addr> {
        self.address.filter(|_| self.up && self.exit.is_some())
    }

    pub fn apply(&mut self, change: Change) {
        if let Some(join) = change.join {
            if self.hub.as_deref() != Some(&join.hub) {
                // A different network: nothing learned about the last one holds.
                self.fingerprint = None;
                self.exit = None;
                self.address = None;
            }
            self.hub = Some(join.hub);
            self.tls = join.tls;
            self.token = join.token;
            if join.fingerprint.is_some() || !join.tls {
                self.fingerprint = join.fingerprint;
            }
        }
        if let Some(name) = change.name {
            self.name = name;
            self.auto_name = false;
        }
        self.share = change.share.unwrap_or(self.share);
        self.shields_up = change.shields_up.unwrap_or(self.shields_up);
        self.auto_update = change.auto_update.unwrap_or(self.auto_update);
        if change.operator.is_some() {
            self.operator = change.operator;
        }
        self.up = true;
    }

    pub fn load(path: &Path) -> Result<Settings> {
        match std::fs::read(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("read {}", path.display()))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec_pretty(self)?;
        write_private(path, &json).with_context(|| format!("write {}", path.display()))
    }
}

/// What a `warren up` command asks to change. Anything left out stays as it was.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Change {
    pub join: Option<Join>,
    pub name: Option<String>,
    pub share: Option<bool>,
    pub shields_up: Option<bool>,
    pub auto_update: Option<bool>,
    pub operator: Option<String>,
}

/// A hub to join.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Join {
    pub hub: String,
    pub token: Option<String>,
    pub tls: bool,
    pub fingerprint: Option<String>,
}

impl Join {
    /// Accept whatever identifies a hub: a join code, an address with or without
    /// a port, or the address of its dashboard.
    pub fn parse(text: &str, tls: bool) -> Result<Join> {
        let text = text.trim();
        if text.starts_with("warren1.") {
            let code = crate::joincode::decode(text)?;
            return Ok(Join {
                hub: code.hub,
                token: code.token,
                tls: code.tls,
                fingerprint: code.fingerprint,
            });
        }
        let url = text
            .strip_prefix("https://")
            .or_else(|| text.strip_prefix("http://"));
        let address = url.unwrap_or(text);
        let address = address.split(['/', '#', '?']).next().unwrap_or_default();
        // A URL's port is the dashboard's, not the one devices use.
        let (host, port) = match split_port(address) {
            Some((host, port)) if url.is_none() => (host, port),
            Some((host, _)) => (host, HUB_PORT),
            None => (address, HUB_PORT),
        };
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let valid = if bare.contains(':') {
            bare.parse::<std::net::Ipv6Addr>().is_ok()
        } else {
            !bare.is_empty()
                && bare
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        };
        if !valid {
            anyhow::bail!("'{text}' is not a hub address or join code");
        }
        let hub = if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{bare}:{port}")
        };
        Ok(Join {
            hub,
            token: None,
            tls,
            fingerprint: None,
        })
    }
}

/// Split off a port, not mistaking the last group of an IPv6 address for one.
fn split_port(address: &str) -> Option<(&str, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    if host.contains(':') && !host.ends_with(']') {
        return None;
    }
    Some((host, port.parse().ok()?))
}

/// Write a file only its owner can read, replacing it in one step so a crash
/// can't leave half of it.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let temp = path.with_extension("new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)
}

/// Files of one warren service on this device. The service is system-wide when
/// it runs as root, otherwise it belongs to the user who started it.
#[derive(Clone, Debug)]
pub struct Paths {
    pub dir: PathBuf,
    /// Unix: the control socket. Windows: a file saying how to reach it.
    pub socket: PathBuf,
    pub system: bool,
}

impl Paths {
    pub fn system() -> Paths {
        #[cfg(windows)]
        {
            let data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
            let dir = PathBuf::from(data).join("warren");
            Paths {
                socket: dir.join("control.json"),
                dir,
                system: true,
            }
        }
        #[cfg(not(windows))]
        {
            // Not $HOME: sudo may or may not change it, and services may not
            // have it. This is where `sudo warren node install` kept its key.
            let home = if cfg!(target_os = "macos") {
                "/var/root"
            } else {
                "/root"
            };
            Paths {
                dir: PathBuf::from(home).join(".warren"),
                socket: "/var/run/warren.sock".into(),
                system: true,
            }
        }
    }

    pub fn user() -> Paths {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".into());
        let dir = PathBuf::from(home).join(".warren");
        Paths {
            socket: dir.join(if cfg!(windows) {
                "control.json"
            } else {
                "control.sock"
            }),
            dir,
            system: false,
        }
    }

    /// The service this process would run.
    pub fn own() -> Paths {
        if crate::service::is_admin() {
            Paths::system()
        } else {
            Paths::user()
        }
    }

    pub fn settings(&self) -> PathBuf {
        self.dir.join("device.json")
    }

    pub fn key(&self) -> PathBuf {
        self.dir.join("node.key")
    }

    pub fn create(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("create {}", self.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

/// A name for this device that works as a hostname label.
pub fn device_name() -> String {
    let name = crate::peers::label(&system_name().unwrap_or_default());
    match name.as_str() {
        "" | "localhost" => "device".into(),
        _ => name,
    }
}

fn system_name() -> Option<String> {
    // Android phones are all called "localhost"; go by the model.
    if std::env::var("PREFIX").is_ok_and(|p| p.contains("com.termux")) {
        let output = std::process::Command::new("getprop")
            .arg("ro.product.model")
            .output()
            .ok()?;
        return String::from_utf8(output.stdout).ok();
    }
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the pointer and length describe `buf`.
        if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
            return None;
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..end]).into_owned();
        // "Annas-MacBook.local" is called Annas-MacBook.
        Some(name.split('.').next().unwrap_or_default().to_string())
    }
    #[cfg(not(unix))]
    std::env::var("COMPUTERNAME").ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub(text: &str) -> String {
        Join::parse(text, true).unwrap().hub
    }

    #[test]
    fn accepts_whatever_names_a_hub() {
        assert_eq!(hub("hub.example.com"), "hub.example.com:7000");
        assert_eq!(hub(" hub.example.com:7100 "), "hub.example.com:7100");
        assert_eq!(hub("http://1.2.3.4:9000/#key=x"), "1.2.3.4:7000");
        assert_eq!(hub("https://hub.example.com/"), "hub.example.com:7000");
        assert_eq!(hub("::1"), "[::1]:7000");
        assert_eq!(hub("[2001:db8::1]:7100"), "[2001:db8::1]:7100");
        for bad in [
            "",
            "http://",
            "my hub",
            "hub;reboot",
            "-",
            "hub.example.com:x",
        ] {
            if bad != "-" {
                assert!(Join::parse(bad, true).is_err(), "{bad}");
            }
        }
        let code = crate::joincode::encode("h:1", true, Some("ab"), Some("t"));
        let join = Join::parse(&code, false).unwrap();
        assert!(join.tls);
        assert_eq!(
            (join.hub.as_str(), join.token.as_deref()),
            ("h:1", Some("t"))
        );
    }

    #[test]
    fn joining_again_keeps_what_is_known_about_the_same_hub() {
        let mut settings = Settings::default();
        let change = |text: &str| Change {
            join: Some(Join::parse(text, true).unwrap()),
            ..Default::default()
        };
        settings.apply(change("hub.example.com"));
        assert!(settings.up);
        settings.fingerprint = Some("ab".into());
        settings.exit = Some(Exit::Any);
        settings.apply(change("hub.example.com:7000"));
        assert_eq!(settings.fingerprint.as_deref(), Some("ab"));
        assert_eq!(settings.exit, Some(Exit::Any));
        settings.apply(change("other.example.com"));
        assert_eq!(settings.fingerprint, None);
        assert_eq!(settings.exit, None);

        settings.apply(Change {
            name: Some("nas".into()),
            share: Some(false),
            ..Default::default()
        });
        assert_eq!(settings.hub.as_deref(), Some("other.example.com:7000"));
        assert_eq!((settings.name.as_str(), settings.auto_name), ("nas", false));
        assert!(!settings.share);
    }

    #[test]
    fn settings_survive_a_round_trip_and_missing_fields() {
        let path = std::env::temp_dir().join(format!("warren-settings-{}", std::process::id()));
        assert_eq!(Settings::load(&path).unwrap().hub, None);
        let settings = Settings {
            hub: Some("h:7000".into()),
            exit: Some(Exit::Region("Japan".into())),
            ..Default::default()
        };
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), settings);
        std::fs::write(&path, r#"{"hub":"h:7000","from_the_future":1}"#).unwrap();
        let loaded = Settings::load(&path).unwrap();
        assert!(loaded.tls && loaded.share && !loaded.up);
        std::fs::remove_file(&path).unwrap();
    }
}
