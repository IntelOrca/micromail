use crate::config::Config;
use crate::dkim::{headers_to_sign, DkimManager, DkimSigner};
use crate::error::{Error, Result};
use mail_send::smtp::message::Message;
use mail_send::smtp::tls::build_tls_connector;
use mail_send::smtp::AssertReply;
use mail_send::{Credentials, SmtpClient, SmtpClientBuilder};
use smtp_proto::{EhloResponse, EXT_START_TLS};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

pub(crate) trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

pub(crate) type DynStream = Box<dyn AsyncReadWrite + Send + Sync + Unpin>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    Auto,
    Starttls,
    Tls,
    Plain,
}

impl TlsMode {
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(TlsMode::Auto),
            "starttls" => Ok(TlsMode::Starttls),
            "tls" => Ok(TlsMode::Tls),
            "plain" => Ok(TlsMode::Plain),
            other => Err(Error::Config(format!(
                "invalid delivery.relay_tls value {other:?}; expected auto, starttls, tls or plain"
            ))),
        }
    }
}

/// TLS policy for direct MX delivery (`delivery.mx_tls`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MxTls {
    /// STARTTLS when offered, with the certificate checked against the MX
    /// host name. A failed handshake fails the attempt.
    Verify,
    /// STARTTLS when offered, without checking the certificate. When STARTTLS
    /// is refused or the handshake fails, reconnect and deliver without TLS.
    Opportunistic,
}

impl MxTls {
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "verify" => Ok(MxTls::Verify),
            "opportunistic" => Ok(MxTls::Opportunistic),
            other => Err(Error::Config(format!(
                "invalid delivery.mx_tls value {other:?}; expected verify or opportunistic"
            ))),
        }
    }
}

#[derive(Clone)]
struct Relay {
    host: String,
    port: u16,
    tls: TlsMode,
    username: Option<String>,
    password: Option<String>,
}

/// Outbound delivery engine: MX resolution, TLS, DKIM signing and SMTP send.
pub struct Delivery {
    dkim: Arc<DkimManager>,
    relay: Option<Relay>,
    /// TLS policy for direct MX delivery.
    mx_tls: MxTls,
    timeout: Duration,
    /// Hostname announced in the outbound SMTP EHLO.
    hostname: String,
    /// Shared DNS resolver (re-reads resolv.conf only once, at construction).
    resolver: hickory_resolver::TokioResolver,
}

impl Delivery {
    pub fn from_config(config: &Config, config_dir: &std::path::Path) -> Result<Self> {
        let user_dkim = config.dkim_dir(config_dir);
        let system_dkim = std::path::PathBuf::from(crate::config::SYSTEM_CONFIG_DIR).join("dkim");
        let default_user = crate::config::default_config_dir();
        let dkim = if config_dir == default_user
            && config_dir != std::path::Path::new(crate::config::SYSTEM_CONFIG_DIR)
        {
            Arc::new(DkimManager::load_merged(
                &system_dkim,
                &user_dkim,
                &config.dkim_selector_default,
            )?)
        } else {
            Arc::new(DkimManager::load(
                &user_dkim,
                &config.dkim_selector_default,
            )?)
        };

        let relay = match &config.delivery.relay {
            Some(addr) => {
                let (host, port) = parse_host_port(addr)
                    .ok_or_else(|| Error::Config(format!("invalid delivery.relay {addr:?}")))?;
                let password = match &config.delivery.relay_password {
                    None => None,
                    // Guarded by Config::validate; error rather than
                    // silently skipping relay authentication.
                    Some(secret) => match secret.literal() {
                        Some(pw) => Some(pw.to_string()),
                        None => {
                            return Err(Error::Config(
                                "delivery.relay_password cannot use \"argon2:\": the password \
                                 must be sent to the remote relay; use \"literal:\""
                                    .into(),
                            ));
                        }
                    },
                };
                Some(Relay {
                    host,
                    port,
                    tls: TlsMode::from_str(&config.delivery.relay_tls)?,
                    username: config.delivery.relay_username.clone(),
                    password,
                })
            }
            None => None,
        };

        let mx_tls = MxTls::from_str(&config.delivery.mx_tls)?;
        let resolver = build_resolver()?;

        Ok(Delivery {
            dkim,
            relay,
            mx_tls,
            timeout: Duration::from_secs(config.delivery.timeout_secs.max(1)),
            hostname: config.hostname.clone(),
            resolver,
        })
    }

    pub fn dkim(&self) -> &DkimManager {
        &self.dkim
    }

    /// Delivery stub for tests: always fails fast against a closed port.
    #[cfg(test)]
    pub fn unused_for_tests() -> Self {
        Delivery {
            dkim: Arc::new(DkimManager::load(&std::path::PathBuf::new(), "default").unwrap()),
            relay: Some(Relay {
                host: "127.0.0.1".into(),
                port: 1,
                tls: TlsMode::Plain,
                username: None,
                password: None,
            }),
            mx_tls: MxTls::Verify,
            timeout: Duration::from_secs(1),
            hostname: "localhost".into(),
            resolver: build_resolver().expect("test resolver"),
        }
    }

    /// Deliver a message synchronously (single attempt).
    ///
    /// `from` is the envelope sender, `to` the envelope recipients and `body`
    /// the raw RFC 5322 message (headers + body).
    pub async fn deliver(&self, from: &str, to: &[String], body: &[u8]) -> Result<()> {
        if from.trim().is_empty() {
            return Err(Error::InvalidInput("empty envelope sender".into()));
        }
        if to.is_empty() {
            return Err(Error::InvalidInput("no recipients".into()));
        }

        let from_domain = email_domain(from).ok_or_else(|| {
            Error::InvalidInput(format!("invalid envelope sender address {from:?}"))
        })?;

        let signer = if self.dkim.has_signer(&from_domain) {
            let headers = headers_to_sign(body);
            if headers.is_empty() {
                tracing::warn!(domain = %from_domain, "DKIM key present but no signable headers found");
                None
            } else {
                Some(self.dkim.build_signer(&from_domain, &headers)?)
            }
        } else {
            None
        };
        let signer = signer.as_ref();

        if let Some(relay) = &self.relay {
            tracing::info!(
                relay = %relay.host,
                port = relay.port,
                tls = ?relay.tls,
                "delivering via relay"
            );
            let message_body = sign_message_if_needed(body, signer)?;
            let message = Message::new(from.to_string(), to.iter().cloned(), message_body);
            let mut client = self
                .connect_target(
                    &relay.host,
                    relay.port,
                    relay.tls,
                    relay.username.as_deref(),
                    relay.password.as_deref(),
                )
                .await?;
            return self.send_message(&mut client, message).await;
        }

        self.deliver_direct(from, to, body, signer).await
    }

    /// Deliver directly to the recipient MX servers. Recipients are grouped by
    /// domain and each group is sent over a connection to that domain's MX.
    ///
    /// A failed domain does not abort the remaining domains: when at least one
    /// group succeeded, [`Error::PartialDelivery`] reports which recipients
    /// still need (re)delivery so retries never duplicate delivered mail.
    async fn deliver_direct(
        &self,
        from: &str,
        to: &[String],
        body: &[u8],
        signer: Option<&DkimSigner>,
    ) -> Result<()> {
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for rcpt in to {
            let domain = email_domain(rcpt).ok_or_else(|| {
                Error::InvalidInput(format!("invalid recipient address {rcpt:?}"))
            })?;
            match groups.iter_mut().find(|(d, _)| *d == domain) {
                Some((_, list)) => list.push(rcpt.clone()),
                None => groups.push((domain, vec![rcpt.clone()])),
            }
        }

        let mut delivered: Vec<String> = Vec::new();
        let mut remaining: Vec<String> = Vec::new();
        let mut first_err: Option<Error> = None;

        for (domain, rcpts) in &groups {
            match self
                .deliver_domain_group(from, domain, rcpts, body, signer)
                .await
            {
                Ok(()) => delivered.extend(rcpts.iter().cloned()),
                Err(e) => {
                    tracing::warn!(domain = %domain, err = %e, "domain delivery failed");
                    remaining.extend(rcpts.iter().cloned());
                    first_err.get_or_insert(e);
                }
            }
        }

        match first_err {
            None => Ok(()),
            Some(source) => Err(Error::PartialDelivery {
                delivered,
                remaining,
                source: Box::new(source),
            }),
        }
    }

    /// Deliver one per-domain recipient group over a connection to its MX.
    async fn deliver_domain_group(
        &self,
        from: &str,
        domain: &str,
        rcpts: &[String],
        body: &[u8],
        signer: Option<&DkimSigner>,
    ) -> Result<()> {
        let hosts = self.resolve_mx(domain).await?;
        tracing::debug!(domain = %domain, hosts = ?hosts, "resolved MX hosts");

        let mut last_err = None;
        let mut client = None;
        for host in &hosts {
            match self.connect_mx(host, 25).await {
                Ok(c) => {
                    client = Some(c);
                    break;
                }
                Err(e) => {
                    // warn, not debug: only the last host's error reaches the
                    // caller, so this is the only record of the others.
                    tracing::warn!(host = %host, err = %e, "MX connection failed; trying next");
                    last_err = Some(e);
                }
            }
        }
        let Some(mut client) = client else {
            return Err(last_err
                .unwrap_or_else(|| Error::Dns(format!("no reachable MX host for {domain}"))));
        };

        tracing::info!(domain = %domain, rcpts = rcpts.len(), "delivering to domain MX");
        let message_body = sign_message_if_needed(body, signer)?;
        let message = Message::new(from.to_string(), rcpts.iter().cloned(), message_body);
        self.send_message(&mut client, message).await
    }

    /// Resolve the MX hosts for a domain, sorted by preference (lowest first).
    /// Falls back to the domain itself when no MX records exist.
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<String>> {
        let resolver = &self.resolver;

        tracing::debug!(domain = %domain, "resolving MX records");

        match resolver.mx_lookup(domain).await {
            Ok(lookup) => {
                let mut hosts: Vec<(u16, String)> = lookup
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        hickory_resolver::proto::rr::RData::MX(mx) => {
                            let host = mx.exchange.to_string().trim_end_matches('.').to_string();
                            if host.is_empty() {
                                // Null MX (RFC 7505, e.g. example.com "0 .") — no mail.
                                None
                            } else {
                                Some((mx.preference, host))
                            }
                        }
                        _ => None,
                    })
                    .collect();
                if hosts.is_empty() {
                    // No usable MX (including Null MX 0 .): do not fall back to A
                    // per RFC 7505 — fail rather than delivering to the apex A record.
                    return Err(Error::Dns(format!(
                        "domain {domain} has no mail exchanger (null MX)"
                    )));
                }
                hosts.sort_by_key(|(pref, _)| *pref);
                Ok(hosts.into_iter().map(|(_, host)| host).collect())
            }
            Err(_) => {
                // No MX record: fall back to an A/AAAA lookup of the domain itself.
                match resolver.lookup_ip(domain).await {
                    Ok(_) => Ok(vec![domain.to_string()]),
                    Err(_) => Err(Error::Dns(format!("cannot resolve mail host for {domain}"))),
                }
            }
        }
    }

    /// Connect to one MX host according to the `delivery.mx_tls` policy.
    async fn connect_mx(&self, host: &str, port: u16) -> Result<SmtpClient<DynStream>> {
        match self.mx_tls {
            MxTls::Verify => {
                self.connect_target(host, port, TlsMode::Auto, None, None)
                    .await
            }
            MxTls::Opportunistic => self.connect_mx_opportunistic(host, port).await,
        }
    }

    /// Opportunistic STARTTLS (RFC 7435): encrypt when the server offers it,
    /// without checking its certificate, and fall back to a fresh plaintext
    /// connection only when the STARTTLS step itself fails. Failures before
    /// that (connect, greeting, EHLO) fail the attempt as usual.
    async fn connect_mx_opportunistic(
        &self,
        host: &str,
        port: u16,
    ) -> Result<SmtpClient<DynStream>> {
        let (client, ehlo) = self.open_plain_session(host, port).await?;
        if !ehlo.has_capability(EXT_START_TLS) {
            return Ok(box_client(client));
        }
        match self.start_tls_unverified(client, host).await {
            Ok(client) => Ok(box_client(client)),
            Err(e) => {
                tracing::warn!(host = %host, err = %e, "STARTTLS failed; retrying without TLS");
                let (client, _) = self.open_plain_session(host, port).await?;
                Ok(box_client(client))
            }
        }
    }

    /// Connect, read the greeting and send EHLO, without TLS.
    async fn open_plain_session(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(SmtpClient<TcpStream>, EhloResponse<String>)> {
        let stream = tokio::time::timeout(self.timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| mail_send::Error::Timeout)?
            .map_err(mail_send::Error::Io)?;
        let mut client = SmtpClient {
            stream,
            timeout: self.timeout,
        };
        client.read().await?.assert_positive_completion()?;
        let ehlo = client.ehlo(&self.hostname).await?;
        Ok((client, ehlo))
    }

    /// Upgrade with STARTTLS, accepting any certificate, then repeat EHLO
    /// (RFC 3207 section 4.2: the server forgets the pre-TLS session).
    async fn start_tls_unverified(
        &self,
        client: SmtpClient<TcpStream>,
        host: &str,
    ) -> Result<SmtpClient<TlsStream<TcpStream>>> {
        let connector = build_tls_connector(true).map_err(Error::Tls)?;
        let mut client = client.start_tls(&connector, host).await?;
        client.ehlo(&self.hostname).await?;
        Ok(client)
    }

    async fn send_message<'x>(
        &self,
        client: &mut SmtpClient<DynStream>,
        message: Message<'x>,
    ) -> Result<()> {
        client.send(message).await?;
        Ok(())
    }

    async fn connect_target(
        &self,
        host: &str,
        port: u16,
        tls: TlsMode,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Result<SmtpClient<DynStream>> {
        tracing::debug!(host = %host, port, tls = ?tls, "connecting to SMTP server");
        match tls {
            TlsMode::Plain => {
                let client =
                    make_builder(host, port, self.timeout, username, password, &self.hostname)?
                        .connect_plain()
                        .await?;
                Ok(box_client(client))
            }
            TlsMode::Tls => {
                let client =
                    make_builder(host, port, self.timeout, username, password, &self.hostname)?
                        .implicit_tls(true)
                        .connect()
                        .await?;
                Ok(box_client(client))
            }
            TlsMode::Starttls => {
                let client =
                    make_builder(host, port, self.timeout, username, password, &self.hostname)?
                        .implicit_tls(false)
                        .connect()
                        .await?;
                Ok(box_client(client))
            }
            TlsMode::Auto => {
                if port == 465 {
                    let client =
                        make_builder(host, port, self.timeout, username, password, &self.hostname)?
                            .implicit_tls(true)
                            .connect()
                            .await?;
                    Ok(box_client(client))
                } else {
                    match make_builder(
                        host,
                        port,
                        self.timeout,
                        username,
                        password,
                        &self.hostname,
                    )?
                    .implicit_tls(false)
                    .connect()
                    .await
                    {
                        Ok(client) => Ok(box_client(client)),
                        Err(mail_send::Error::MissingStartTls) => {
                            let client = make_builder(
                                host,
                                port,
                                self.timeout,
                                username,
                                password,
                                &self.hostname,
                            )?
                            .connect_plain()
                            .await?;
                            Ok(box_client(client))
                        }
                        Err(e) => Err(e.into()),
                    }
                }
            }
        }
    }
}

fn sign_message_if_needed(body: &[u8], signer: Option<&DkimSigner>) -> Result<Vec<u8>> {
    if let Some(signer) = signer {
        let dkim_header = signer.sign(body)?;
        Ok(insert_dkim_header(body, &dkim_header))
    } else {
        Ok(body.to_vec())
    }
}

fn insert_dkim_header(original: &[u8], dkim_header: &str) -> Vec<u8> {
    let header_bytes = dkim_header.as_bytes();
    // Find header/body split
    if let Some(pos) = original.windows(4).position(|w| w == b"\r\n\r\n") {
        let mut out = Vec::with_capacity(original.len() + header_bytes.len() + 2);
        out.extend_from_slice(&original[..pos]);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(header_bytes);
        out.extend_from_slice(&original[pos..]);
        out
    } else if let Some(pos) = original.windows(2).position(|w| w == b"\n\n") {
        let mut out = Vec::with_capacity(original.len() + header_bytes.len() + 2);
        out.extend_from_slice(&original[..pos]);
        out.extend_from_slice(b"\n");
        out.extend_from_slice(header_bytes);
        out.extend_from_slice(&original[pos..]);
        out
    } else {
        // No body, just append
        let mut out = Vec::with_capacity(original.len() + header_bytes.len() + 2);
        out.extend_from_slice(header_bytes);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(original);
        out
    }
}

fn make_builder<'a>(
    host: &'a str,
    port: u16,
    timeout: Duration,
    username: Option<&'a str>,
    password: Option<&'a str>,
    helo_host: &str,
) -> Result<SmtpClientBuilder<&'a str>> {
    let mut builder = SmtpClientBuilder::new(host, port)
        .map_err(Error::Send)?
        .timeout(timeout)
        .helo_host(helo_host);
    if let (Some(u), Some(p)) = (username, password) {
        builder = builder.credentials(Credentials::Plain {
            username: u,
            secret: p,
        });
    }
    Ok(builder)
}

fn box_client<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
    client: SmtpClient<T>,
) -> SmtpClient<DynStream> {
    SmtpClient {
        stream: Box::new(client.stream),
        timeout: client.timeout,
    }
}

/// Build the shared DNS resolver used for MX lookups.
fn build_resolver() -> Result<hickory_resolver::TokioResolver> {
    // rustls 0.23 requires a process-wide crypto provider; hickory's resolver
    // depends on rustls. Install one on first use (idempotent — later calls
    // just hit the already-set default).
    let _ =
        rustls::crypto::CryptoProvider::install_default(rustls::crypto::ring::default_provider());
    hickory_resolver::TokioResolver::builder_tokio()
        .map_err(|e| Error::Dns(e.to_string()))?
        .build()
        .map_err(|e| Error::Dns(e.to_string()))
}

/// Extract the domain part of an email address, lowercased.
pub fn email_domain(address: &str) -> Option<String> {
    let address = address.trim();
    let at = address.rfind('@')?;
    let domain = address[at + 1..].trim();
    if domain.is_empty() || domain.contains(' ') {
        return None;
    }
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        None
    } else {
        Some(domain.to_lowercase())
    }
}

/// Split a "host:port" string. Port defaults to 25 when omitted.
pub fn parse_host_port(addr: &str) -> Option<(String, u16)> {
    let addr = addr.trim();
    if addr.is_empty() {
        return None;
    }
    if let Some((host, port)) = addr.rsplit_once(':') {
        if host.is_empty() || host.contains(' ') {
            return None;
        }
        let port: u16 = port.trim().parse().ok()?;
        Some((host.to_string(), port))
    } else {
        Some((addr.to_string(), 25))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port() {
        assert_eq!(
            parse_host_port("smtp.example.com:587"),
            Some(("smtp.example.com".to_string(), 587))
        );
        assert_eq!(
            parse_host_port("smtp.example.com"),
            Some(("smtp.example.com".to_string(), 25))
        );
        assert_eq!(parse_host_port(""), None);
        assert_eq!(parse_host_port(":bad"), None);
    }

    #[test]
    fn extracts_email_domain() {
        assert_eq!(email_domain("user@Example.COM"), Some("example.com".into()));
        assert_eq!(
            email_domain("user@example.com."),
            Some("example.com".into())
        );
        assert_eq!(email_domain("no-at-sign"), None);
        assert_eq!(email_domain("user@"), None);
    }

    #[test]
    fn tls_mode_parsing() {
        assert_eq!(TlsMode::from_str("auto").unwrap(), TlsMode::Auto);
        assert_eq!(TlsMode::from_str("STARTTLS").unwrap(), TlsMode::Starttls);
        assert!(TlsMode::from_str("bogus").is_err());
    }

    #[test]
    fn inserts_dkim_header() {
        let msg = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Hi\r\n\r\nbody\r\n";
        let dkim = "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=test; bh=abc; b=def";
        let out = insert_dkim_header(msg, dkim);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("DKIM-Signature:"));
        assert!(s.contains("From: a@example.com"));
        // DKIM should be between existing headers and body
        let dkim_pos = s.find("DKIM-Signature:").unwrap();
        let from_pos = s.find("From:").unwrap();
        let body_pos = s.find("\r\n\r\n").unwrap();
        assert!(dkim_pos > from_pos && dkim_pos < body_pos);
    }

    #[tokio::test]
    async fn outbound_ehlo_uses_configured_hostname() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            stream.write_all(b"220 test ESMTP\r\n").unwrap();
            let mut ehlo = String::new();
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let command = line.trim_end();
                if command.starts_with("EHLO ") {
                    ehlo = command.to_string();
                    stream.write_all(b"250-test\r\n250 OK\r\n").unwrap();
                } else if command == "DATA" {
                    stream
                        .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        .unwrap();
                    loop {
                        let mut data = String::new();
                        match reader.read_line(&mut data) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        if data.trim_end() == "." {
                            break;
                        }
                    }
                    stream.write_all(b"250 OK queued\r\n").unwrap();
                } else if command == "QUIT" {
                    stream.write_all(b"221 Bye\r\n").unwrap();
                    break;
                } else {
                    stream.write_all(b"250 OK\r\n").unwrap();
                }
            }
            ehlo
        });

        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            hostname: "helo.example".into(),
            delivery: crate::config::DeliveryConfig {
                relay: Some(format!("127.0.0.1:{port}")),
                relay_tls: "plain".into(),
                ..Default::default()
            },
            ..Default::default()
        };

        let delivery = Delivery::from_config(&config, dir.path()).unwrap();
        delivery
            .deliver(
                "sender@example.com",
                &["rcpt@example.com".to_string()],
                b"From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: test\r\n\r\nbody\r\n",
            )
            .await
            .unwrap();

        assert_eq!(server.join().unwrap(), "EHLO helo.example");
    }

    #[test]
    fn mx_tls_parsing() {
        assert_eq!(MxTls::from_str("verify").unwrap(), MxTls::Verify);
        assert_eq!(
            MxTls::from_str("Opportunistic").unwrap(),
            MxTls::Opportunistic
        );
        assert!(MxTls::from_str("none").is_err());
    }

    /// How the fake MX server treats STARTTLS.
    enum FakeStartTls {
        NotOffered,
        Refused,
        Accepted(tokio_rustls::TlsAcceptor),
        /// Says 220 to STARTTLS, then sends bytes that are not TLS.
        BrokenHandshake,
    }

    #[derive(Debug, Default, Clone, PartialEq)]
    struct FakeConn {
        starttls: bool,
        tls: bool,
        delivered: bool,
    }

    /// Serve SMTP commands until QUIT/EOF, or until STARTTLS is accepted
    /// (returns true, with the stream ready for the TLS handshake).
    async fn fake_smtp_commands<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        offer_starttls: bool,
        refuse_starttls: bool,
        conn: &mut FakeConn,
    ) -> (bool, S) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let mut reader = BufReader::new(stream);
        let mut in_data = false;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return (false, reader.into_inner()),
                Ok(_) => {}
            }
            let command = line.trim_end();
            let reply: &[u8] = if in_data {
                if command != "." {
                    continue;
                }
                in_data = false;
                conn.delivered = true;
                b"250 OK queued\r\n"
            } else if command.starts_with("EHLO ") {
                if offer_starttls {
                    b"250-test\r\n250-STARTTLS\r\n250 OK\r\n"
                } else {
                    b"250-test\r\n250 OK\r\n"
                }
            } else if command == "STARTTLS" {
                conn.starttls = true;
                if refuse_starttls {
                    b"454 4.7.0 TLS not available\r\n"
                } else {
                    let mut stream = reader.into_inner();
                    stream
                        .write_all(b"220 Ready to start TLS\r\n")
                        .await
                        .unwrap();
                    return (true, stream);
                }
            } else if command == "DATA" {
                in_data = true;
                b"354 End data with <CR><LF>.<CR><LF>\r\n"
            } else if command == "QUIT" {
                let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                return (false, reader.into_inner());
            } else {
                b"250 OK\r\n"
            };
            if reader.get_mut().write_all(reply).await.is_err() {
                return (false, reader.into_inner());
            }
        }
    }

    /// Accept up to `max_conns` connections (stopping early once a message is
    /// delivered) and report what happened on each.
    async fn run_fake_mx(
        listener: tokio::net::TcpListener,
        mode: FakeStartTls,
        max_conns: usize,
    ) -> Vec<FakeConn> {
        use tokio::io::AsyncWriteExt;
        let mut conns = Vec::new();
        while conns.len() < max_conns {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(b"220 test ESMTP\r\n").await.unwrap();
            let mut conn = FakeConn::default();
            let offer = !matches!(mode, FakeStartTls::NotOffered);
            let refuse = matches!(mode, FakeStartTls::Refused);
            let (upgrade, mut tcp) = fake_smtp_commands(tcp, offer, refuse, &mut conn).await;
            if upgrade {
                match &mode {
                    FakeStartTls::Accepted(acceptor) => {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            conn.tls = true;
                            fake_smtp_commands(tls, false, false, &mut conn).await;
                        }
                    }
                    FakeStartTls::BrokenHandshake => {
                        let _ = tcp.write_all(b"this is not a TLS record\r\n").await;
                    }
                    _ => unreachable!(),
                }
            }
            let delivered = conn.delivered;
            conns.push(conn);
            if delivered {
                break;
            }
        }
        conns
    }

    /// Acceptor whose self-signed certificate names a different host, so it
    /// fails verification both for its name and for its issuer.
    fn mismatched_cert_acceptor() -> tokio_rustls::TlsAcceptor {
        let _ = rustls::crypto::CryptoProvider::install_default(
            rustls::crypto::ring::default_provider(),
        );
        let certified =
            rcgen::generate_simple_self_signed(vec!["mx.other.example".into()]).unwrap();
        let key =
            rustls_pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    /// Run one MX delivery against a fake server. Returns the client result
    /// and what the server saw.
    async fn deliver_to_fake_mx(
        mx_tls: &str,
        mode: FakeStartTls,
        max_conns: usize,
    ) -> (Result<()>, Vec<FakeConn>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(run_fake_mx(listener, mode, max_conns));

        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            hostname: "helo.example".into(),
            delivery: crate::config::DeliveryConfig {
                mx_tls: mx_tls.into(),
                timeout_secs: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let delivery = Delivery::from_config(&config, dir.path()).unwrap();
        let result = async {
            let mut client = delivery.connect_mx("127.0.0.1", port).await?;
            let message = Message::new(
                "sender@example.com",
                ["rcpt@example.com"],
                &b"Subject: test\r\n\r\nbody\r\n"[..],
            );
            delivery.send_message(&mut client, message).await
        }
        .await;

        let conns = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        (result, conns)
    }

    #[tokio::test]
    async fn opportunistic_mx_tls_accepts_mismatched_certificate() {
        let (result, conns) = deliver_to_fake_mx(
            "opportunistic",
            FakeStartTls::Accepted(mismatched_cert_acceptor()),
            1,
        )
        .await;
        result.unwrap();
        assert_eq!(
            conns,
            vec![FakeConn {
                starttls: true,
                tls: true,
                delivered: true
            }]
        );
    }

    #[tokio::test]
    async fn verify_mx_tls_rejects_mismatched_certificate() {
        let (result, conns) = deliver_to_fake_mx(
            "verify",
            FakeStartTls::Accepted(mismatched_cert_acceptor()),
            1,
        )
        .await;
        let err = result.unwrap_err().to_string();
        assert!(err.contains("certificate"), "{err}");
        assert!(!conns[0].delivered);
    }

    #[tokio::test]
    async fn opportunistic_mx_tls_falls_back_when_handshake_fails() {
        let (result, conns) =
            deliver_to_fake_mx("opportunistic", FakeStartTls::BrokenHandshake, 2).await;
        result.unwrap();
        assert_eq!(
            conns,
            vec![
                FakeConn {
                    starttls: true,
                    tls: false,
                    delivered: false
                },
                FakeConn {
                    starttls: false,
                    tls: false,
                    delivered: true
                },
            ]
        );
    }

    #[tokio::test]
    async fn opportunistic_mx_tls_falls_back_when_starttls_refused() {
        let (result, conns) = deliver_to_fake_mx("opportunistic", FakeStartTls::Refused, 2).await;
        result.unwrap();
        assert_eq!(conns.len(), 2);
        assert!(conns[0].starttls && !conns[0].delivered);
        assert!(!conns[1].starttls && !conns[1].tls && conns[1].delivered);
    }

    #[tokio::test]
    async fn opportunistic_mx_tls_sends_plain_when_starttls_not_offered() {
        let (result, conns) =
            deliver_to_fake_mx("opportunistic", FakeStartTls::NotOffered, 1).await;
        result.unwrap();
        assert_eq!(
            conns,
            vec![FakeConn {
                starttls: false,
                tls: false,
                delivered: true
            }]
        );
    }
}
