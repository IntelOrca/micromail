use crate::error::{Error, Result};
use crate::secret::Secret;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SYSTEM_CONFIG_DIR: &str = "/etc/micromail";

/// User config dir, e.g. ~/.config/micromail (XDG_CONFIG_HOME aware).
pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .map(|p| p.join("micromail"))
        .unwrap_or_else(|| PathBuf::from(SYSTEM_CONFIG_DIR))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Log level (trace, debug, info, warn, error).
    pub log: String,
    /// Hostname used in the SMTP greeting and EHLO, for both the server and
    /// outbound delivery.
    pub hostname: String,
    /// Maximum size in bytes of a single message accepted by the SMTP server.
    pub max_message_size: usize,
    /// Maximum number of recipients per message (SMTP + REST).
    pub max_recipients: usize,
    /// Default DKIM selector used when a domain has no `selector` file.
    pub dkim_selector_default: String,

    pub smtp: SmtpConfig,
    pub api: ApiConfig,
    pub delivery: DeliveryConfig,
    pub retry: RetryConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpConfig {
    /// Serve the SMTP submission endpoint.
    pub enabled: bool,
    /// Address to bind for plain + STARTTLS submission (usually :587).
    pub listen: String,
    /// Address to bind for implicit-TLS submission (usually :465).
    /// Only used when a certificate is configured.
    pub tls_listen: String,
    /// TLS certificate file. Defaults to <config dir>/tls/cert.pem.
    pub cert: Option<PathBuf>,
    /// TLS private key file. Defaults to <config dir>/tls/key.pem.
    pub key: Option<PathBuf>,
    /// Authentication users allowed to submit mail.
    pub users: Vec<SmtpUser>,
    /// Allow SMTP AUTH on plaintext connections. Credentials then cross the
    /// network unencrypted; enable only for trusted networks. When false
    /// (the default), AUTH requires STARTTLS or implicit TLS.
    pub allow_auth_insecure: bool,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        SmtpConfig {
            enabled: false,
            listen: "0.0.0.0:587".into(),
            tls_listen: "0.0.0.0:465".into(),
            cert: None,
            key: None,
            users: Vec::new(),
            allow_auth_insecure: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpUser {
    pub username: String,
    /// Credential with storage scheme prefix: `literal:pw` or `argon2:<PHC>`.
    pub password: Secret,
}

/// A named REST API bearer token. `name` identifies the token holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    pub name: String,
    /// Credential with storage scheme prefix: `literal:tok` or `argon2:<PHC>`.
    pub token: Secret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Serve the REST API.
    pub enabled: bool,
    /// Address to bind for the REST API (usually :8080).
    pub listen: String,
    /// Bearer tokens accepted by the REST API.
    pub tokens: Vec<ApiToken>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            enabled: false,
            listen: "0.0.0.0:8080".into(),
            tokens: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryConfig {
    /// Optional SMTP relay host, e.g. "smtp.provider.com:587".
    /// When unset, mail is delivered directly to the recipient's MX.
    pub relay: Option<String>,
    /// Optional username for relay authentication.
    pub relay_username: Option<String>,
    /// Optional password for relay authentication. Only `literal:` is valid
    /// here: the password must be sent to the remote relay, so an Argon2
    /// hash (which cannot be reversed) is rejected at load time.
    pub relay_password: Option<Secret>,
    /// TLS mode for the relay: "auto", "starttls", "tls" or "plain".
    /// "auto" uses implicit TLS for port 465 and STARTTLS elsewhere,
    /// falling back to plaintext when STARTTLS is not advertised.
    pub relay_tls: String,
    /// TLS policy for direct MX delivery (no relay): "verify" or
    /// "opportunistic". "verify" (the default) uses STARTTLS when offered and
    /// requires a certificate valid for the MX host name, so a server with a
    /// mismatched, expired or self-signed certificate cannot be delivered to.
    /// "opportunistic" uses STARTTLS when offered without checking the
    /// certificate (RFC 7435), and reconnects to the same address without TLS
    /// when the STARTTLS command is refused or the handshake fails or times
    /// out. Either way mail goes out unencrypted when the server does not
    /// offer STARTTLS.
    pub mx_tls: String,
    /// Outbound timeout in seconds.
    pub timeout_secs: u64,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        DeliveryConfig {
            relay: None,
            relay_username: None,
            relay_password: None,
            relay_tls: "auto".into(),
            mx_tls: "verify".into(),
            timeout_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RetryConfig {
    /// Maximum delivery attempts before a message is marked failed.
    pub max_attempts: usize,
    /// Delay before the first retry, in seconds.
    pub initial_delay_secs: u64,
    /// Multiplier applied to the delay on each retry.
    pub backoff_factor: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_attempts: 5,
            initial_delay_secs: 60,
            backoff_factor: 2,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            log: "info".into(),
            hostname: "localhost".into(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            dkim_selector_default: "default".into(),
            smtp: SmtpConfig::default(),
            api: ApiConfig::default(),
            delivery: DeliveryConfig::default(),
            retry: RetryConfig::default(),
        }
    }
}

impl Config {
    /// Load configuration from a directory. When `dir` is the default user
    /// config dir (`~/.config/micromail`), merges `SYSTEM_CONFIG_DIR`
    /// (`/etc/micromail`) as base with user dir overlaying (user wins).
    /// Otherwise loads solely from `dir`. A `config.toml` inside each dir is
    /// optional; when absent defaults are used.
    pub fn load(dir: &Path) -> Result<Config> {
        let system = PathBuf::from(SYSTEM_CONFIG_DIR);
        let default_user = default_config_dir();
        let use_merge = dir == default_user && dir != system;

        if use_merge {
            return Self::load_merged(&system, dir);
        }

        // Single-dir mode (tests, explicit -c)
        Self::load_single(dir)
    }

    fn load_single(dir: &Path) -> Result<Config> {
        let path = dir.join("config.toml");
        let mut config = match std::fs::read(&path) {
            Ok(bytes) => toml::from_slice(&bytes)
                .map_err(|e| Error::Config(format!("invalid {}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
            Err(e) => {
                return Err(Error::Config(format!(
                    "cannot read {}: {e}",
                    path.display()
                )))
            }
        };
        config.resolve_paths(dir);
        config.validate()?;
        Ok(config)
    }

    fn load_merged(system_dir: &Path, user_dir: &Path) -> Result<Config> {
        let mut base_table: toml::Table = match std::fs::read(system_dir.join("config.toml")) {
            Ok(bytes) => toml::from_slice(&bytes).map_err(|e| {
                Error::Config(format!(
                    "invalid {}: {e}",
                    system_dir.join("config.toml").display()
                ))
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
            Err(e) => {
                return Err(Error::Config(format!(
                    "cannot read {}: {e}",
                    system_dir.join("config.toml").display()
                )))
            }
        };
        let overlay_table: Option<toml::Table> = match std::fs::read(user_dir.join("config.toml")) {
            Ok(bytes) => Some(toml::from_slice(&bytes).map_err(|e| {
                Error::Config(format!(
                    "invalid {}: {e}",
                    user_dir.join("config.toml").display()
                ))
            })?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(Error::Config(format!(
                    "cannot read {}: {e}",
                    user_dir.join("config.toml").display()
                )))
            }
        };

        let mut config = if base_table.is_empty() && overlay_table.is_none() {
            Config::default()
        } else if let Some(overlay) = overlay_table {
            merge_tables(&mut base_table, overlay);
            base_table
                .try_into()
                .map_err(|e| Error::Config(format!("invalid merged config: {e}")))?
        } else {
            base_table.try_into().map_err(|e| {
                Error::Config(format!(
                    "invalid {}: {e}",
                    system_dir.join("config.toml").display()
                ))
            })?
        };

        config.resolve_paths_merged(user_dir, system_dir);
        config.validate()?;
        Ok(config)
    }

    /// Reject semantically invalid credential combinations.
    pub(crate) fn validate(&self) -> Result<()> {
        crate::send::MxTls::from_str(&self.delivery.mx_tls)?;
        if matches!(&self.delivery.relay_password, Some(Secret::Argon2(_))) {
            return Err(Error::Config(
                "delivery.relay_password cannot use \"argon2:\": the password must be \
                 sent to the remote relay and therefore has to be recoverable; \
                 use \"literal:\""
                    .into(),
            ));
        }
        Ok(())
    }

    /// Resolve TLS certificate paths from the config dir when not set.
    fn resolve_paths(&mut self, dir: &Path) {
        if self.smtp.cert.is_none() {
            for candidate in [dir.join("tls/cert.pem"), dir.join("cert.pem")] {
                if candidate.exists() {
                    self.smtp.cert = Some(candidate);
                    break;
                }
            }
        }
        if self.smtp.key.is_none() {
            for candidate in [dir.join("tls/key.pem"), dir.join("key.pem")] {
                if candidate.exists() {
                    self.smtp.key = Some(candidate);
                    break;
                }
            }
        }
    }

    /// Merged resolve: try user dir first, then system dir.
    fn resolve_paths_merged(&mut self, user_dir: &Path, system_dir: &Path) {
        if self.smtp.cert.is_none() {
            for candidate in [
                user_dir.join("tls/cert.pem"),
                user_dir.join("cert.pem"),
                system_dir.join("tls/cert.pem"),
                system_dir.join("cert.pem"),
            ] {
                if candidate.exists() {
                    self.smtp.cert = Some(candidate);
                    break;
                }
            }
        }
        if self.smtp.key.is_none() {
            for candidate in [
                user_dir.join("tls/key.pem"),
                user_dir.join("key.pem"),
                system_dir.join("tls/key.pem"),
                system_dir.join("key.pem"),
            ] {
                if candidate.exists() {
                    self.smtp.key = Some(candidate);
                    break;
                }
            }
        }
    }

    /// True when the SMTP submission server should present TLS.
    pub fn smtp_tls_enabled(&self) -> bool {
        self.smtp_tls_paths().is_some()
    }

    /// Certificate and key paths when both are configured, `None` otherwise.
    pub fn smtp_tls_paths(&self) -> Option<(&Path, &Path)> {
        match (&self.smtp.cert, &self.smtp.key) {
            (Some(cert), Some(key)) => Some((cert.as_path(), key.as_path())),
            _ => None,
        }
    }

    /// Directory holding per-domain DKIM keys: `<config dir>/dkim`.
    pub fn dkim_dir(&self, dir: &Path) -> PathBuf {
        dir.join("dkim")
    }

    /// Directory holding the on-disk delivery spool: `<config dir>/spool`.
    pub fn spool_dir(&self, dir: &Path) -> PathBuf {
        dir.join("spool")
    }

    /// Directory where permanently failed messages are parked.
    pub fn failed_dir(&self, dir: &Path) -> PathBuf {
        dir.join("spool").join("failed")
    }
}

fn merge_tables(base: &mut toml::Table, overlay: toml::Table) {
    for (k, v) in overlay {
        let is_table_merge = matches!(base.get(&k), Some(toml::Value::Table(_)))
            && matches!(&v, toml::Value::Table(_));
        if is_table_merge {
            if let Some(toml::Value::Table(base_tbl)) = base.get_mut(&k) {
                if let toml::Value::Table(overlay_tbl) = v {
                    merge_tables(base_tbl, overlay_tbl);
                    continue;
                }
            }
        }
        base.insert(k, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::load(dir.path()).unwrap();
        assert_eq!(config.hostname, "localhost");
        assert!(!config.smtp.enabled);
        assert!(!config.api.enabled);
        assert_eq!(config.retry.max_attempts, 5);
    }

    #[test]
    fn parses_full_config() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            r#"
hostname = "mail.example.com"
max_recipients = 25

[smtp]
enabled = true
listen = "0.0.0.0:2525"

[[smtp.users]]
username = "app"
password = "literal:hunter2"

[api]
enabled = true

[[api.tokens]]
name = "ci"
token = "literal:tok-1"

[[api.tokens]]
name = "deploy"
token = "literal:tok-2"

[delivery]
relay = "smtp.provider.com:587"
relay_username = "u"
relay_password = "literal:p"

[retry]
max_attempts = 3
initial_delay_secs = 5
backoff_factor = 3
"#,
        )
        .unwrap();

        let config = Config::load(dir.path()).unwrap();
        assert_eq!(config.hostname, "mail.example.com");
        assert_eq!(config.max_recipients, 25);
        assert!(config.smtp.enabled);
        assert_eq!(config.smtp.listen, "0.0.0.0:2525");
        assert_eq!(config.smtp.users.len(), 1);
        assert_eq!(config.smtp.users[0].username, "app");
        assert_eq!(
            config.smtp.users[0].password,
            crate::secret::Secret::Literal("hunter2".into())
        );
        assert!(config.api.enabled);
        assert_eq!(config.api.tokens.len(), 2);
        assert_eq!(config.api.tokens[0].name, "ci");
        assert_eq!(
            config.api.tokens[0].token,
            crate::secret::Secret::Literal("tok-1".into())
        );
        assert_eq!(config.api.tokens[1].name, "deploy");
        assert_eq!(
            config.delivery.relay.as_deref(),
            Some("smtp.provider.com:587")
        );
        assert_eq!(config.retry.max_attempts, 3);
        assert_eq!(config.retry.backoff_factor, 3);
    }

    #[test]
    fn rejects_unprefixed_password() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            r#"
[smtp]
enabled = true

[[smtp.users]]
username = "app"
password = "hunter2"
"#,
        )
        .unwrap();
        let err = Config::load(dir.path()).unwrap_err().to_string();
        assert!(err.contains("literal:"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_argon2_relay_password() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            r#"
[delivery]
relay = "smtp.provider.com:587"
relay_username = "u"
relay_password = "argon2:$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$aGFzaA"
"#,
        )
        .unwrap();
        let err = Config::load(dir.path()).unwrap_err().to_string();
        assert!(err.contains("relay_password"), "unexpected error: {err}");
        assert!(err.contains("literal:"), "unexpected error: {err}");
    }

    #[test]
    fn detects_tls_certs_in_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tls")).unwrap();
        std::fs::write(dir.path().join("tls/cert.pem"), "cert").unwrap();
        std::fs::write(dir.path().join("tls/key.pem"), "key").unwrap();
        let config = Config::load(dir.path()).unwrap();
        assert!(config.smtp_tls_enabled());
    }

    #[test]
    fn merges_system_and_user_configs() {
        let sys = tempfile::tempdir().unwrap();
        let usr = tempfile::tempdir().unwrap();
        std::fs::write(
            sys.path().join("config.toml"),
            r#"hostname = "system.example.com""#,
        )
        .unwrap();
        std::fs::write(usr.path().join("config.toml"), r#"log = "debug""#).unwrap();
        let cfg = Config::load_merged(sys.path(), usr.path()).unwrap();
        assert_eq!(cfg.hostname, "system.example.com");
        assert_eq!(cfg.log, "debug");
    }

    #[test]
    fn user_overrides_system() {
        let sys = tempfile::tempdir().unwrap();
        let usr = tempfile::tempdir().unwrap();
        std::fs::write(
            sys.path().join("config.toml"),
            r#"hostname = "system.example.com"
log = "info""#,
        )
        .unwrap();
        std::fs::write(
            usr.path().join("config.toml"),
            r#"hostname = "user.example.com""#,
        )
        .unwrap();
        let cfg = Config::load_merged(sys.path(), usr.path()).unwrap();
        assert_eq!(cfg.hostname, "user.example.com");
        assert_eq!(cfg.log, "info");
    }

    #[test]
    fn default_config_dir_ends_with_micromail() {
        let dir = default_config_dir();
        assert!(dir.ends_with("micromail"));
    }

    #[test]
    fn example_config_parses() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.toml.example");
        let bytes = std::fs::read(&path).unwrap();
        let config: Config = toml::from_slice(&bytes).unwrap();
        assert_eq!(config.hostname, "mail.example.com");
        assert_eq!(config.dkim_selector_default, "default");
        assert!(config.smtp.enabled);
        assert!(config.api.enabled);
        assert_eq!(config.delivery.relay_tls, "auto");
        assert_eq!(config.delivery.mx_tls, "verify");
        assert_eq!(config.retry.max_attempts, 5);
    }
}
