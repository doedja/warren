//! Parsing and client handshakes for external proxy exits.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::{fmt, io, net::IpAddr, str::FromStr, time::Duration};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{lookup_host, TcpSocket, TcpStream},
    time::timeout,
};
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
    TlsConnector,
};

use crate::files;

const MAX_HTTP_HEAD: usize = 16 * 1024;

/// Why a client can't use an external proxy right now. It isn't the proxy's fault.
pub const FULL: &str = "the hub has too many connections open";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks4a => "socks4a",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }
}

impl AsRef<str> for Scheme {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scheme {
    type Err = ParseError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "https" => Ok(Self::Https),
            "socks4" => Ok(Self::Socks4),
            "socks4a" => Ok(Self::Socks4a),
            "socks5" | "socks" => Ok(Self::Socks5),
            "socks5h" => Ok(Self::Socks5h),
            _ => Err(ParseError::UnsupportedScheme),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamSpec {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl fmt::Debug for UpstreamSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamSpec")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .finish()
    }
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("empty proxy line")]
    Empty,
    #[error("unsupported proxy scheme")]
    UnsupportedScheme,
    #[error("invalid proxy host or port")]
    InvalidHostOrPort,
    #[error("proxy port must be between 1 and 65535")]
    InvalidPort,
    #[error("paths, queries, and fragments are not allowed")]
    UnexpectedUrlPart,
    #[error("control characters are not allowed")]
    ControlCharacter,
    #[error("invalid percent-encoding in proxy credentials")]
    InvalidPercentEncoding,
    #[error("proxy credentials are not valid UTF-8")]
    InvalidCredentialEncoding,
    #[error("socks4/socks4a do not support a password; use socks5 or socks5h")]
    Socks4Password,
    #[error("ambiguous proxy line; write it as user:pass@host:port")]
    AmbiguousLayout,
}

impl UpstreamSpec {
    /// Render an import-safe proxy URL, optionally replacing the password.
    pub fn to_url(&self, redact: bool) -> String {
        let auth = match (&self.username, &self.password) {
            (Some(username), Some(_)) if redact => {
                format!("{}:***@", encode_component(username))
            }
            (Some(username), Some(password)) => format!(
                "{}:{}@",
                encode_component(username),
                encode_component(password)
            ),
            (Some(username), None) => format!("{}@", encode_component(username)),
            _ => String::new(),
        };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{}{}:{}", self.scheme, auth, host, self.port)
    }

    /// What makes two proxies the same one, whatever their passwords. The host's
    /// case doesn't matter.
    pub fn endpoint(&self) -> (Scheme, String, u16, Option<String>) {
        let host = self.host.to_ascii_lowercase();
        (self.scheme, host, self.port, self.username.clone())
    }

    /// Return a selector-safe base name. Callers importing multiple rows should
    /// append `-2`, `-3`, etc. when this name is already taken (we reserve 2 chars).
    pub fn default_name(&self) -> String {
        // Reserve 2 chars for potential -2, -3 suffixes (e.g., max 61 chars)
        let scheme_part = self.scheme.as_str();
        let port_part = format!("-{}", self.port);
        let prefix = format!("{}-", scheme_part);
        let mut sanitized: String = self
            .host
            .chars()
            .map(|c| match c {
                '.' | ':' => '-',
                c if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') => c,
                _ => '-',
            })
            .collect();
        // Scrub routing markers that would break user+NAME pinning
        for marker in ["-session-", "-region-", "-group-", "-type-"] {
            sanitized = sanitized.replace(marker, "-");
        }
        // Reserve 2 chars for suffix like -2, -3
        let total_fixed = prefix.len() + port_part.len() + 2;
        let room = 63usize.saturating_sub(total_fixed);
        format!(
            "{}{}{}",
            prefix,
            sanitized.chars().take(room).collect::<String>(),
            port_part
        )
    }
}

/// Parse one proxy-list entry. Blank lines and comments are skipped by
/// [`parse_list`]; direct callers receive an `Empty` error for those lines.
pub fn parse_line<S: AsRef<str>>(
    line: &str,
    default_scheme: S,
) -> std::result::Result<UpstreamSpec, ParseError> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Err(ParseError::Empty);
    }
    if line.chars().any(char::is_control) {
        return Err(ParseError::ControlCharacter);
    }

    let (scheme, rest) = if let Some((scheme_text, rest)) = line.split_once("://") {
        let scheme = Scheme::from_str(scheme_text)?;
        (scheme, rest)
    } else {
        (Scheme::from_str(default_scheme.as_ref())?, line)
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(ParseError::UnexpectedUrlPart);
    }

    let (auth, endpoint) = match rest.rsplit_once('@') {
        Some((auth, endpoint)) => (Some(auth), endpoint),
        None => (None, rest),
    };

    if let Some((host, port)) = parse_host_port(endpoint)? {
        let (username, password) = match auth {
            Some(auth) => parse_userinfo(auth)?,
            None => (None, None),
        };
        reject_socks4_password(scheme, password.as_deref())?;
        let spec = UpstreamSpec {
            scheme,
            host,
            port,
            username,
            password,
        };
        // If the input also parses as host:port:user:pass with @ in the credentials,
        // it's ambiguous (e.g., alice@corp.com:1234@198.51.100.4:8080).
        if auth.is_some()
            && rest.matches(':').count() >= 3
            && try_four_field_parse(rest, scheme).is_ok()
        {
            return Err(ParseError::AmbiguousLayout);
        }
        return Ok(spec);
    }

    // If @ was present but endpoint wasn't valid host:port, the @ might be
    // part of the credentials in a four-field format, so try that.
    try_four_field_parse(rest, scheme)
}

fn try_four_field_parse(
    rest: &str,
    scheme: Scheme,
) -> std::result::Result<UpstreamSpec, ParseError> {
    // Four-colon-delimited formats:
    // 1. host:port:user:pass (including [ipv6]:port:user:pass)
    // 2. user:pass:host:port (including user:pass:[ipv6]:port)
    // Accept whichever has exactly one valid host:port interpretation.

    // Try prefix parse: host:port at the start, then :user:pass
    let prefix_result = if let Some((hp_part, creds_part)) = split_prefix_host_port(rest) {
        if let Some((host, port)) = parse_host_port(hp_part)? {
            if let Some((username, password)) = creds_part.split_once(':') {
                Some((host, port, username, Some(password)))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Try suffix parse: user:pass: at the start, then host:port
    let suffix_result = if let Some((creds_part, hp_part)) = split_suffix_host_port(rest) {
        if let Some((host, port)) = parse_host_port(hp_part)? {
            if let Some((username, password)) = creds_part.split_once(':') {
                Some((host, port, username, Some(password)))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let chosen = match (prefix_result, suffix_result) {
        (Some(_), Some(_)) => return Err(ParseError::AmbiguousLayout),
        (Some(value), None) | (None, Some(value)) => value,
        (None, None) => return Err(ParseError::InvalidHostOrPort),
    };

    let (host, port, username, password) = chosen;
    reject_socks4_password(scheme, password)?;
    Ok(UpstreamSpec {
        scheme,
        host,
        port,
        username: Some(username.to_string()),
        password: password.map(str::to_string),
    })
}

/// Split `input` into (host:port, user:pass_tail) treating the first valid host:port
/// as the boundary. Returns None if no valid host:port prefix exists.
fn split_prefix_host_port(input: &str) -> Option<(&str, &str)> {
    // For IPv6, the bracketed part always ends at the matching ].
    if input.starts_with('[') {
        let close = input.find(']')?;
        // Expect [ipv6]:port:...
        let port_start = input[close + 1..].strip_prefix(':')?;
        let port_end = port_start.find(':')?;
        Some((
            &input[..close + 1 + 1 + port_end],
            &port_start[port_end + 1..],
        ))
    } else {
        // For non-IPv6, find the second colon (hostname:port:...)
        let first_colon = input.find(':')?;
        let second_colon = input[first_colon + 1..].find(':')?;
        let hp_end = first_colon + 1 + second_colon;
        Some((&input[..hp_end], &input[hp_end + 1..]))
    }
}

/// Split `input` into (user:pass, host:port) treating the last valid host:port
/// as the boundary. Returns None if no valid host:port suffix exists.
fn split_suffix_host_port(input: &str) -> Option<(&str, &str)> {
    // For IPv6 at the end, we need user:pass:[ipv6]:port
    if let Some(bracket_start) = input.rfind(":[") {
        // Everything before :[ is creds, everything from :[ is host:port
        return Some((&input[..bracket_start], &input[bracket_start + 1..]));
    }
    // For non-IPv6, the last two colons bound host:port
    let last_colon = input.rfind(':')?;
    let second_last = input[..last_colon].rfind(':')?;
    Some((&input[..second_last], &input[second_last + 1..]))
}

/// Parse a list, retaining physical line numbers and omitting blank/comment rows.
pub fn parse_list<S: AsRef<str>>(
    text: &str,
    default_scheme: S,
) -> Vec<(usize, std::result::Result<UpstreamSpec, ParseError>)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                None
            } else {
                Some((index + 1, parse_line(line, default_scheme.as_ref())))
            }
        })
        .collect()
}

fn reject_socks4_password(
    scheme: Scheme,
    password: Option<&str>,
) -> std::result::Result<(), ParseError> {
    if matches!(scheme, Scheme::Socks4 | Scheme::Socks4a) && password.is_some_and(|p| !p.is_empty())
    {
        Err(ParseError::Socks4Password)
    } else {
        Ok(())
    }
}

fn parse_userinfo(
    input: &str,
) -> std::result::Result<(Option<String>, Option<String>), ParseError> {
    let (username, password) = match input.split_once(':') {
        Some((username, password)) => (username, Some(password)),
        None => (input, None),
    };
    Ok((
        Some(decode_component(username)?),
        password.map(decode_component).transpose()?,
    ))
}

fn decode_component(input: &str) -> std::result::Result<String, ParseError> {
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(ParseError::InvalidPercentEncoding);
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    let decoded = percent_decode_str(input)
        .decode_utf8()
        .map_err(|_| ParseError::InvalidCredentialEncoding)?;
    if decoded.chars().any(char::is_control) {
        return Err(ParseError::ControlCharacter);
    }
    Ok(decoded.into_owned())
}

fn encode_component(input: &str) -> String {
    let mut encoded = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            use fmt::Write;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn parse_host_port(input: &str) -> std::result::Result<Option<(String, u16)>, ParseError> {
    if let Some(rest) = input.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Ok(None);
        };
        let host = &rest[..close];
        let Some(port_text) = rest[close + 1..].strip_prefix(':') else {
            return Ok(None);
        };
        let ipv6 = match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => ip,
            Err(_) => return Ok(None),
        };
        // Canonicalize IPv6 to avoid duplicate rows
        let canonical = ipv6.to_string();
        return parse_direct_host_port_pair(&canonical, port_text);
    }
    let Some((host, port)) = input.rsplit_once(':') else {
        return Ok(None);
    };
    if host.contains(':') {
        return Ok(None);
    }
    parse_direct_host_port_pair(host, port)
}

fn parse_direct_host_port_pair(
    host: &str,
    port: &str,
) -> std::result::Result<Option<(String, u16)>, ParseError> {
    // Reject non-digit ports (including leading +)
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let Some(port_number) = port.parse::<u32>().ok() else {
        return Ok(None);
    };
    if port_number == 0 || port_number > u16::MAX as u32 {
        return Err(ParseError::InvalidPort);
    }
    if !valid_host(host) {
        return Ok(None);
    }
    Ok(Some((host.to_string(), port_number as u16)))
}

fn valid_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    // Reject hostnames whose last label is all-numeric (avoid IPv6 misparse)
    if let Some(last_label) = labels.last() {
        if !last_label.is_empty() && last_label.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

pub type Conn = Box<dyn AsyncReadWrite + Send + Unpin>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

/// Establish a target tunnel through an external proxy. The deadline covers
/// DNS, TCP, TLS, and the full proxy handshake as one operation.
pub async fn dial(spec: &UpstreamSpec, host: &str, port: u16, deadline: Duration) -> Result<Conn> {
    timeout(deadline, dial_inner(spec, host, port, false))
        .await
        .map_err(|_| anyhow!("upstream dial timed out"))?
}

/// The same for a client. Fails with [`FULL`] if only the files are left that the
/// hub keeps for itself.
pub async fn dial_for_client(
    spec: &UpstreamSpec,
    host: &str,
    port: u16,
    deadline: Duration,
) -> Result<Conn> {
    timeout(deadline, dial_inner(spec, host, port, true))
        .await
        .map_err(|_| anyhow!("upstream dial timed out"))?
}

/// Without a free file it never came to asking the proxy: [`FULL`].
fn not_connected(error: io::Error) -> anyhow::Error {
    if files::none_left(&error) {
        return anyhow!(FULL);
    }
    anyhow::Error::new(error).context("connect to upstream proxy")
}

async fn connect(spec: &UpstreamSpec, for_client: bool) -> Result<TcpStream> {
    let addrs = lookup_host((spec.host.as_str(), spec.port)).await;
    let addrs = addrs.map_err(|error| {
        // Looking up a name takes a file too. Without one the answer may be that
        // there is no such name.
        let full = TcpSocket::new_v4().err().filter(files::none_left);
        not_connected(full.unwrap_or(error))
    })?;
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for addr in addrs {
        let socket = match addr.ip() {
            IpAddr::V4(_) => TcpSocket::new_v4(),
            IpAddr::V6(_) => TcpSocket::new_v6(),
        };
        // Before it connects: a proxy that doesn't answer takes a while.
        if for_client && socket.as_ref().is_ok_and(files::few_left) {
            bail!(FULL);
        }
        let connected = match socket {
            Ok(socket) => socket.connect(addr).await,
            Err(error) => Err(error),
        };
        match connected {
            Ok(stream) => {
                let _ = stream.set_nodelay(true); // proxied bytes: no Nagle stalls
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(not_connected(last))
}

async fn dial_inner(spec: &UpstreamSpec, host: &str, port: u16, for_client: bool) -> Result<Conn> {
    validate_target(host, port)?;
    if matches!(spec.scheme, Scheme::Socks4 | Scheme::Socks4a) {
        return socks4_dial(spec, host, port, for_client).await;
    }
    if matches!(spec.scheme, Scheme::Socks5 | Scheme::Socks5h) {
        return socks5_dial(spec, host, port, for_client).await;
    }

    let stream = connect(spec, for_client).await?;
    if spec.scheme == Scheme::Https {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        crate::tls::init_crypto();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = match spec.host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(spec.host.clone())
                .map_err(|_| anyhow!("invalid upstream TLS hostname"))?,
        };
        let tls = TlsConnector::from(std::sync::Arc::new(config))
            .connect(server_name, stream)
            .await
            .context("TLS to upstream proxy failed")?;
        return connect_tunnel(tls, spec, host, port).await;
    }
    connect_tunnel(stream, spec, host, port).await
}

fn validate_target(host: &str, port: u16) -> Result<()> {
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        bail!("invalid target host");
    }
    if port == 0 {
        bail!("invalid target port");
    }
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        bail!("invalid target host");
    }
    Ok(())
}

fn authority(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn connect_tunnel<S>(
    mut stream: S,
    spec: &UpstreamSpec,
    host: &str,
    port: u16,
) -> Result<Conn>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target = authority(host, port);
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(username) = &spec.username {
        let password = spec.password.as_deref().unwrap_or("");
        if username
            .chars()
            .chain(password.chars())
            .any(char::is_control)
        {
            bail!("control character in upstream credentials");
        }
        let credentials = format!("{username}:{password}");
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&base64::engine::general_purpose::STANDARD.encode(credentials));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(head_len) = find_header_end(&response) {
            if head_len > MAX_HTTP_HEAD {
                bail!("upstream response header is too large");
            }
            let mut headers = [httparse::EMPTY_HEADER; 128];
            let mut parsed = httparse::Response::new(&mut headers);
            match parsed.parse(&response[..head_len])? {
                httparse::Status::Complete(consumed) if consumed == head_len => {}
                _ => bail!("invalid upstream response header"),
            }
            let status = parsed
                .code
                .ok_or_else(|| anyhow!("invalid upstream response status"))?;
            if !(200..300).contains(&status) {
                bail!("upstream CONNECT rejected with status {status}");
            }
            let prefix = response[head_len..].to_vec();
            return Ok(Box::new(PrefixedStream {
                prefix,
                offset: 0,
                inner: stream,
            }));
        }
        if response.len() >= MAX_HTTP_HEAD {
            bail!("upstream response header is too large");
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            bail!("upstream closed during CONNECT");
        }
        response.extend_from_slice(&chunk[..read]);
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let count = (this.prefix.len() - this.offset).min(buf.remaining());
            buf.put_slice(&this.prefix[this.offset..this.offset + count]);
            this.offset += count;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn socks4_dial(spec: &UpstreamSpec, host: &str, port: u16, for_client: bool) -> Result<Conn> {
    if spec.password.as_deref().is_some_and(|p| !p.is_empty()) {
        bail!("socks4/socks4a do not support a password; use socks5 or socks5h");
    }
    let user = spec.username.as_deref().unwrap_or("").as_bytes();
    if user.contains(&0) {
        bail!("invalid SOCKS4 username");
    }

    let target_ip = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Some(ip),
        Ok(IpAddr::V6(_)) if spec.scheme == Scheme::Socks4 => {
            bail!("socks4 requires an IPv4 target")
        }
        Ok(IpAddr::V6(_)) => None,
        Err(_) => None,
    };
    let (address, hostname) = if let Some(ip) = target_ip {
        (ip.octets(), None)
    } else if spec.scheme == Scheme::Socks4 {
        let mut addrs = tokio::net::lookup_host((host, port)).await?;
        let ipv4 = addrs
            .find_map(|addr| match addr.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| anyhow!("socks4 could not resolve an IPv4 target"))?;
        (ipv4.octets(), None)
    } else {
        if host.parse::<IpAddr>().is_ok() {
            bail!("socks4a cannot connect to an IPv6 literal")
        }
        ([0, 0, 0, 1], Some(host.as_bytes()))
    };

    let mut stream = connect(spec, for_client).await?;
    let mut request = vec![4, 1];
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&address);
    request.extend_from_slice(user);
    request.push(0);
    if let Some(hostname) = hostname {
        request.extend_from_slice(hostname);
        request.push(0);
    }
    stream.write_all(&request).await?;
    let mut reply = [0u8; 8];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0 || reply[1] != 90 {
        bail!("SOCKS4 CONNECT rejected");
    }
    Ok(Box::new(stream))
}

async fn socks5_dial(spec: &UpstreamSpec, host: &str, port: u16, for_client: bool) -> Result<Conn> {
    let mut stream = connect(spec, for_client).await?;

    // RFC 1929 auth requires both username and a non-empty password
    let has_valid_credentials = spec
        .username
        .as_ref()
        .is_some_and(|u| !u.is_empty() && spec.password.as_ref().is_some_and(|p| !p.is_empty()));

    if has_valid_credentials {
        stream.write_all(&[5, 2, 0, 2]).await?;
    } else {
        stream.write_all(&[5, 1, 0]).await?;
    }
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method[0] != 5 {
        bail!("invalid SOCKS5 method response");
    }
    match method[1] {
        0 => {}
        2 if has_valid_credentials => {
            let username = spec.username.as_deref().unwrap().as_bytes();
            let password = spec.password.as_deref().unwrap().as_bytes();
            if username.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
                bail!("SOCKS5 credentials must be 1 to 255 bytes");
            }
            // Each message goes out in one piece. A proxy answers only a whole
            // one, so every extra packet can cost another round trip.
            let mut login = vec![1, username.len() as u8];
            login.extend_from_slice(username);
            login.push(password.len() as u8);
            login.extend_from_slice(password);
            stream.write_all(&login).await?;
            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply != [1, 0] {
                bail!("SOCKS5 authentication failed");
            }
        }
        0xff => bail!("SOCKS5 proxy has no acceptable authentication method"),
        _ => bail!("SOCKS5 proxy selected an unsupported authentication method"),
    }

    let ip = match host.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) if spec.scheme == Scheme::Socks5h => None,
        Err(_) => {
            let mut addrs = tokio::net::lookup_host((host, port)).await?;
            let addr = addrs
                .next()
                .ok_or_else(|| anyhow!("SOCKS5 could not resolve target host"))?;
            Some(addr.ip())
        }
    };
    let mut request = vec![5, 1, 0];
    match ip {
        Some(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        None => {
            let hostname = host.as_bytes();
            if hostname.is_empty() || hostname.len() > u8::MAX as usize {
                bail!("SOCKS5 target hostname must be 1 to 255 bytes");
            }
            request.extend_from_slice(&[3, hostname.len() as u8]);
            request.extend_from_slice(hostname);
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 5 || reply[1] != 0 {
        bail!("SOCKS5 CONNECT rejected");
    }
    let address_len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        _ => bail!("invalid SOCKS5 bound address type"),
    };
    let mut bound = vec![0u8; address_len + 2];
    stream.read_exact(&mut bound).await?;
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn spec(scheme: Scheme, addr: std::net::SocketAddr) -> UpstreamSpec {
        UpstreamSpec {
            scheme,
            host: addr.ip().to_string(),
            port: addr.port(),
            username: None,
            password: None,
        }
    }

    #[test]
    fn a_hub_without_a_free_file_does_not_blame_the_proxy() {
        #[cfg(unix)]
        let (full, others) = (
            [libc::EMFILE, libc::ENFILE],
            [libc::EAFNOSUPPORT, libc::ECONNREFUSED],
        );
        #[cfg(windows)]
        let (full, others) = ([10024], [10047, 10061]);
        let why = |number| not_connected(io::Error::from_raw_os_error(number)).to_string();
        for number in full {
            assert_eq!(why(number), FULL);
        }
        for number in others {
            assert_eq!(why(number), "connect to upstream proxy");
        }
    }

    #[test]
    fn parses_supported_lines_and_defaults() {
        for (line, scheme, username, password) in [
            ("http://host.example:80", Scheme::Http, None, None),
            (
                "https://u:p@host.example:443",
                Scheme::Https,
                Some("u"),
                Some("p"),
            ),
            ("socks://host.example:1080", Scheme::Socks5, None, None),
            (
                "socks5h://u@host.example:1080",
                Scheme::Socks5h,
                Some("u"),
                None,
            ),
            ("host.example:8080", Scheme::Http, None, None),
            ("u@host.example:8080", Scheme::Socks4a, Some("u"), None),
            (
                "host.example:8080:u:p",
                Scheme::Socks5,
                Some("u"),
                Some("p"),
            ),
            (
                "u:p:host.example:8080",
                Scheme::Socks5h,
                Some("u"),
                Some("p"),
            ),
        ] {
            let parsed = parse_line(line, scheme).unwrap();
            assert_eq!(parsed.scheme, scheme);
            assert_eq!(parsed.username.as_deref(), username);
            assert_eq!(parsed.password.as_deref(), password);
        }
    }

    #[test]
    fn parses_ipv6_and_url_credentials_once() {
        let parsed = parse_line(
            "socks5h://u%40name:p%3A%2525@[2001:db8::1]:1080",
            Scheme::Http,
        )
        .unwrap();
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.username.as_deref(), Some("u@name"));
        assert_eq!(parsed.password.as_deref(), Some("p:%25"));
        assert_eq!(
            parsed.to_url(false),
            "socks5h://u%40name:p%3A%2525@[2001:db8::1]:1080"
        );
        assert_eq!(
            parsed.to_url(true),
            "socks5h://u%40name:***@[2001:db8::1]:1080"
        );
    }

    #[test]
    fn rejects_bad_and_ambiguous_lines_without_echoing_secrets() {
        assert!(matches!(
            parse_line("host:0", Scheme::Http),
            Err(ParseError::InvalidPort)
        ));
        assert!(parse_line("http://host:80/path", Scheme::Http).is_err());
        assert!(parse_line("host:80?query", Scheme::Http).is_err());
        assert!(parse_line("[2001:db8::1:1080", Scheme::Http).is_err());
        assert!(parse_line("u%GG:p@host:80", Scheme::Http).is_err());
        let error = parse_line("a:1:b:2", Scheme::Http).unwrap_err();
        assert!(matches!(error, ParseError::AmbiguousLayout));
        assert!(!error.to_string().contains("a:1:b:2"));
        assert!(matches!(
            parse_line("socks4://u:p@host:1080", Scheme::Http),
            Err(ParseError::Socks4Password)
        ));
    }

    #[test]
    fn skips_blank_and_comment_lines_and_keeps_physical_numbers() {
        let rows = parse_list("\r\n # comment\r\nhost:80\r\ninvalid", Scheme::Http);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, 3);
        assert_eq!(rows[1].0, 4);
        assert!(rows[0].1.is_ok());
        assert!(rows[1].1.is_err());
    }

    #[test]
    fn default_names_are_sanitized_and_bounded() {
        let short = parse_line("socks5h://[2001:db8::1]:1080", Scheme::Http).unwrap();
        assert_eq!(short.default_name(), "socks5h-2001-db8--1-1080");
        let long = parse_line(
            &format!("https://{}.{}.example:443", "a".repeat(60), "b".repeat(60)),
            Scheme::Http,
        )
        .unwrap();
        // Should be <= 61 to leave room for -2, -3 suffixes
        assert!(long.default_name().len() <= 61);
        assert!(long
            .default_name()
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')));
    }

    #[tokio::test]
    async fn http_connect_preserves_early_tunnel_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            assert!(String::from_utf8_lossy(&request).starts_with("CONNECT example.com:443 "));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nhello")
                .await
                .unwrap();
        });
        let mut conn = dial(
            &spec(Scheme::Http, addr),
            "example.com",
            443,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let mut early = [0; 5];
        conn.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"hello");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_sends_basic_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let mut upstream = spec(Scheme::Http, addr);
        upstream.username = Some("user".into());
        upstream.password = Some("pass".into());
        let _conn = dial(&upstream, "example.com", 80, Duration::from_secs(2))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn https_rejects_an_untrusted_proxy_certificate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (acceptor, _) = crate::tls::server_acceptor().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.is_err()
        });

        let result = dial(
            &spec(Scheme::Https, addr),
            "example.com",
            443,
            Duration::from_secs(2),
        )
        .await;
        assert!(result.is_err());
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn socks5_no_auth_supports_domain_and_ip_and_consumes_reply() {
        for (scheme, target, expected_type) in [
            (Scheme::Socks5h, "target.example", 3u8),
            (Scheme::Socks5, "127.0.0.1", 1u8),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [5, 1, 0, expected_type]);
                match expected_type {
                    1 => {
                        let mut rest = [0; 6];
                        stream.read_exact(&mut rest).await.unwrap();
                        assert_eq!(&rest[..4], &[127, 0, 0, 1]);
                    }
                    3 => {
                        let mut len = [0; 1];
                        stream.read_exact(&mut len).await.unwrap();
                        let mut rest = vec![0; len[0] as usize + 2];
                        stream.read_exact(&mut rest).await.unwrap();
                        assert_eq!(&rest[..len[0] as usize], b"target.example");
                    }
                    _ => unreachable!(),
                }
                // Domain-form BND.ADDR exercises complete variable-length reply parsing.
                stream
                    .write_all(&[5, 0, 0, 3, 3, b'b', b'n', b'd', 0, 1])
                    .await
                    .unwrap();
                stream.write_all(b"ready").await.unwrap();
            });
            let mut conn = dial(&spec(scheme, addr), target, 80, Duration::from_secs(2))
                .await
                .unwrap();
            let mut data = [0; 5];
            conn.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ready");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn socks5_username_password_authenticates() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 4];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 2, 0, 2]);
            stream.write_all(&[5, 2]).await.unwrap();
            let mut auth_head = [0; 2];
            stream.read_exact(&mut auth_head).await.unwrap();
            let mut username = vec![0; auth_head[1] as usize];
            stream.read_exact(&mut username).await.unwrap();
            let mut pass_len = [0; 1];
            stream.read_exact(&mut pass_len).await.unwrap();
            let mut password = vec![0; pass_len[0] as usize];
            stream.read_exact(&mut password).await.unwrap();
            assert_eq!(username, b"u");
            assert_eq!(password, b"p");
            stream.write_all(&[1, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request[..4], [5, 1, 0, 1]);
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let mut upstream = spec(Scheme::Socks5, addr);
        upstream.username = Some("u".into());
        upstream.password = Some("p".into());
        let _conn = dial(&upstream, "127.0.0.1", 80, Duration::from_secs(2))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn each_socks5_message_arrives_in_one_piece() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut upstream = spec(Scheme::Socks5h, listener.local_addr().unwrap());
        upstream.username = Some("user".into());
        upstream.password = Some("secret".into());
        assert!(connect(&upstream, false).await.unwrap().nodelay().unwrap());
        drop(listener.accept().await.unwrap());

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 512];
            for (message, answer) in [
                (GREETING, &[5, 2][..]),
                (LOGIN, &[1, 0]),
                (REQUEST, CONNECTED),
            ] {
                let n = stream.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], message);
                stream.write_all(answer).await.unwrap();
            }
        });
        dial(&upstream, "target.example", 443, Duration::from_secs(2))
            .await
            .unwrap();
        server.await.unwrap();
    }

    const GREETING: &[u8] = b"\x05\x02\x00\x02";
    const LOGIN: &[u8] = b"\x01\x04user\x06secret";
    const REQUEST: &[u8] = b"\x05\x01\x00\x03\x0etarget.example\x01\xbb";
    const CONNECTED: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    /// Dial through a SOCKS5 proxy, with a login. It gives these answers, each
    /// after a whole message from us, a byte at a time if `slowly`, and then
    /// hangs up. Returns the outcome and all it was told.
    async fn dial_socks5_with_login(
        answers: &[&[u8]],
        slowly: bool,
    ) -> (Result<(), String>, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut upstream = spec(Scheme::Socks5h, listener.local_addr().unwrap());
        upstream.username = Some("user".into());
        upstream.password = Some("secret".into());
        let messages = match answers[0] {
            [5, 0] => vec![GREETING, REQUEST],
            _ => vec![GREETING, LOGIN, REQUEST],
        };
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.set_nodelay(true).unwrap();
            let mut told = Vec::new();
            for (message, answer) in messages.iter().zip(answers) {
                let start = told.len();
                told.resize(start + message.len(), 0);
                stream.read_exact(&mut told[start..]).await.unwrap();
                for part in answer.chunks(if slowly { 1 } else { 64 }) {
                    stream.write_all(part).await.unwrap();
                    if slowly {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
            }
            stream.shutdown().await.unwrap();
            stream.read_to_end(&mut told).await.unwrap();
            told
        };
        let dial = async {
            dial(&upstream, "target.example", 443, Duration::from_secs(2))
                .await
                .map(drop)
                .map_err(|error| error.to_string())
        };
        tokio::join!(dial, server)
    }

    #[tokio::test]
    async fn socks5_answers_may_arrive_a_byte_at_a_time() {
        let (result, told) = dial_socks5_with_login(&[&[5, 2], &[1, 0], CONNECTED], true).await;
        assert_eq!(result, Ok(()));
        assert_eq!(told, [GREETING, LOGIN, REQUEST].concat());
    }

    #[tokio::test]
    async fn the_password_is_only_for_a_proxy_that_asks() {
        // It takes anyone, wants something we can't do, or answers nonsense.
        let (result, told) = dial_socks5_with_login(&[&[5, 0], CONNECTED], false).await;
        assert_eq!(result, Ok(()));
        assert_eq!(told, [GREETING, REQUEST].concat());
        for (answer, reason) in [
            (
                [5, 0xff],
                "SOCKS5 proxy has no acceptable authentication method",
            ),
            (
                [5, 1],
                "SOCKS5 proxy selected an unsupported authentication method",
            ),
            ([4, 2], "invalid SOCKS5 method response"),
        ] {
            let (result, told) = dial_socks5_with_login(&[&answer], false).await;
            assert_eq!(result, Err(reason.to_string()));
            assert_eq!(told, GREETING);
        }
    }

    #[tokio::test]
    async fn a_socks5_proxy_may_refuse_or_hang_up() {
        let cases: [(&[&[u8]], &str, usize); 7] = [
            (&[&[5, 2], &[1, 1]], "SOCKS5 authentication failed", 2),
            (
                &[&[5, 2], &[1, 0], &[5, 5, 0, 1]],
                "SOCKS5 CONNECT rejected",
                3,
            ),
            // Gone in the middle of each answer.
            (&[&[]], "early eof", 1),
            (&[&[5]], "early eof", 1),
            (&[&[5, 2], &[1]], "early eof", 2),
            (&[&[5, 2], &[1, 0], &[5, 0]], "early eof", 3),
            (&[&[5, 2], &[1, 0], &[5, 0, 0, 1, 0]], "early eof", 3),
        ];
        for (answers, reason, messages) in cases {
            let (result, told) = dial_socks5_with_login(answers, false).await;
            assert_eq!(result, Err(reason.to_string()), "{answers:?}");
            assert_eq!(told, [GREETING, LOGIN, REQUEST][..messages].concat());
        }
    }

    #[tokio::test]
    async fn socks4_and_socks4a_handshake() {
        for (scheme, target, expected_ip) in [
            (Scheme::Socks4, "127.0.0.1", [127, 0, 0, 1]),
            (Scheme::Socks4a, "target.example", [0, 0, 0, 1]),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = [0; 8];
                stream.read_exact(&mut head).await.unwrap();
                assert_eq!(&head[..2], &[4, 1]);
                assert_eq!(&head[4..], &expected_ip);
                let mut user = [0; 1];
                stream.read_exact(&mut user).await.unwrap();
                assert_eq!(user, [0]);
                if expected_ip == [0, 0, 0, 1] {
                    let mut hostname = Vec::new();
                    let mut byte = [0; 1];
                    loop {
                        stream.read_exact(&mut byte).await.unwrap();
                        if byte[0] == 0 {
                            break;
                        }
                        hostname.push(byte[0]);
                    }
                    assert_eq!(hostname, b"target.example");
                }
                stream.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
            });
            let _conn = dial(&spec(scheme, addr), target, 80, Duration::from_secs(2))
                .await
                .unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dial_deadline_covers_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let result = dial(
            &spec(Scheme::Http, addr),
            "example.com",
            80,
            Duration::from_millis(30),
        )
        .await;
        assert!(match result {
            Err(error) => error.to_string().contains("timed out"),
            Ok(_) => false,
        });
        server.abort();
    }

    // --- Additional edge case tests from code review ---

    #[test]
    fn parses_uppercase_schemes() {
        assert!(parse_line("HTTP://host.example:80", Scheme::Http).is_ok());
        assert!(parse_line("SOCKS5H://host.example:1080", Scheme::Http).is_ok());
    }

    #[test]
    fn parses_lines_with_trailing_whitespace() {
        assert!(parse_line("  host.example:8080  ", Scheme::Http).is_ok());
        assert!(parse_line("host.example:8080\t", Scheme::Http).is_ok());
    }

    #[test]
    fn parses_host_port_user_pass_with_special_chars() {
        // Colon in password
        let spec = parse_line("host.example:8080:alice:pa:ss", Scheme::Http).unwrap();
        assert_eq!(spec.username.as_deref(), Some("alice"));
        assert_eq!(spec.password.as_deref(), Some("pa:ss"));

        // @ in password
        let spec = parse_line("198.51.100.4:8080:alice:p@ss", Scheme::Http).unwrap();
        assert_eq!(spec.host, "198.51.100.4");
        assert_eq!(spec.username.as_deref(), Some("alice"));
        assert_eq!(spec.password.as_deref(), Some("p@ss"));

        // Email-style username
        let spec = parse_line("198.51.100.4:8080:alice@corp.com:secret", Scheme::Http).unwrap();
        assert_eq!(spec.host, "198.51.100.4");
        assert_eq!(spec.username.as_deref(), Some("alice@corp.com"));
        assert_eq!(spec.password.as_deref(), Some("secret"));

        // @ in username using @ form
        let spec = parse_line("alice@corp.com:pass@proxy.example:8080", Scheme::Http).unwrap();
        assert_eq!(spec.host, "proxy.example");
        assert_eq!(spec.username.as_deref(), Some("alice@corp.com"));
        assert_eq!(spec.password.as_deref(), Some("pass"));
    }

    #[test]
    fn parses_user_pass_with_hyphen() {
        let spec = parse_line("my-user:my-pass@host.example:8080", Scheme::Http).unwrap();
        assert_eq!(spec.username.as_deref(), Some("my-user"));
        assert_eq!(spec.password.as_deref(), Some("my-pass"));
    }

    #[test]
    fn parses_numeric_user_and_password() {
        // Numeric user ID and PIN should not be ambiguous
        let spec = parse_line("host.example:8080:5001:9001", Scheme::Http).unwrap();
        assert_eq!(spec.host, "host.example");
        assert_eq!(spec.port, 8080);
        assert_eq!(spec.username.as_deref(), Some("5001"));
        assert_eq!(spec.password.as_deref(), Some("9001"));
    }

    #[test]
    fn parses_bracketed_ipv6_in_four_field_format() {
        let spec = parse_line("[2001:db8::1]:1080:alice:pass", Scheme::Http).unwrap();
        assert_eq!(spec.host, "2001:db8::1");
        assert_eq!(spec.port, 1080);
        assert_eq!(spec.username.as_deref(), Some("alice"));
        assert_eq!(spec.password.as_deref(), Some("pass"));

        let spec = parse_line("alice:pass:[2001:db8::1]:1080", Scheme::Http).unwrap();
        assert_eq!(spec.host, "2001:db8::1");
        assert_eq!(spec.port, 1080);
        assert_eq!(spec.username.as_deref(), Some("alice"));
        assert_eq!(spec.password.as_deref(), Some("pass"));
    }

    #[test]
    fn rejects_unbracketed_ipv6() {
        // Unbracketed IPv6 like ::1:1080 should be rejected, not silently misparsed
        assert!(parse_line("::1:1080", Scheme::Http).is_err());
        assert!(parse_line("2001:db8::1:1080", Scheme::Http).is_err());
    }

    #[test]
    fn rejects_invalid_numeric_ip() {
        assert!(parse_line("999.999.999.999:80", Scheme::Http).is_err());
    }

    #[test]
    fn rejects_port_with_plus_sign() {
        assert!(parse_line("host.example:+80", Scheme::Http).is_err());
    }

    #[test]
    fn rejects_socks4a_password() {
        assert!(matches!(
            parse_line("socks4a://u:p@host:1080", Scheme::Http),
            Err(ParseError::Socks4Password)
        ));
        assert!(parse_line("socks4a://u@host:1080", Scheme::Http).is_ok());
    }

    #[test]
    fn canonical_ipv6_for_dedupe() {
        let spec1 = parse_line("socks5://[2001:0db8::1]:1080", Scheme::Http).unwrap();
        let spec2 = parse_line("socks5://[2001:db8::1]:1080", Scheme::Http).unwrap();
        // Both should canonicalize to the same form
        assert_eq!(spec1.host, spec2.host);
        assert_eq!(spec1.host, "2001:db8::1");
    }

    #[test]
    fn to_url_without_bogus_password_marker() {
        let spec = parse_line("socks4://alice@1.2.3.4:1080", Scheme::Http).unwrap();
        assert_eq!(spec.to_url(false), "socks4://alice@1.2.3.4:1080");
        assert_eq!(spec.to_url(true), "socks4://alice@1.2.3.4:1080");
    }

    #[test]
    fn default_name_leaves_room_for_suffix() {
        // Create a long but valid hostname (labels max 63 chars, total max 253 chars)
        let long_host = format!("{}.{}.example", "a".repeat(60), "b".repeat(60));
        let spec = parse_line(&format!("http://{}:8080", long_host), Scheme::Http).unwrap();
        let name = spec.default_name();
        assert!(name.len() <= 63);
        // Should have room for -2, -3, etc.
        assert!(name.len() <= 61);
    }

    #[test]
    fn default_name_scrubs_routing_markers() {
        let spec = parse_line("http://us.region.vendor.com:8080", Scheme::Http).unwrap();
        let name = spec.default_name();
        assert!(!name.contains("-region-"));
        assert!(!name.contains("-session-"));
        assert!(!name.contains("-group-"));
        assert!(!name.contains("-type-"));
    }

    #[test]
    fn debug_redacts_password() {
        let spec = parse_line("http://user:secret123@host.example:8080", Scheme::Http).unwrap();
        let debug_output = format!("{:?}", spec);
        assert!(!debug_output.contains("secret123"));
        assert!(debug_output.contains("***"));
        assert!(debug_output.contains("user"));
    }

    #[tokio::test]
    async fn http_connect_rejects_non_2xx_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });
        let result = dial(
            &spec(Scheme::Http, addr),
            "example.com",
            80,
            Duration::from_secs(2),
        )
        .await;
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("407"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_rejects_oversized_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            // Send a header larger than 16 KiB
            stream.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            stream
                .write_all(format!("X-Large: {}\r\n", "A".repeat(20000)).as_bytes())
                .await
                .unwrap();
            stream.write_all(b"\r\n").await.unwrap();
        });
        let result = dial(
            &spec(Scheme::Http, addr),
            "example.com",
            80,
            Duration::from_secs(2),
        )
        .await;
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("too large"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_handles_split_header_delimiter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            // Send \r\n\r\n split across writes
            stream.write_all(b"HTTP/1.1 200 OK\r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            stream.write_all(b"\n\r\n").await.unwrap();
        });
        let result = dial(
            &spec(Scheme::Http, addr),
            "example.com",
            80,
            Duration::from_secs(2),
        )
        .await;
        assert!(result.is_ok());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks4_sends_non_empty_userid() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = [0; 8];
            stream.read_exact(&mut head).await.unwrap();
            let mut userid = Vec::new();
            let mut byte = [0; 1];
            loop {
                stream.read_exact(&mut byte).await.unwrap();
                if byte[0] == 0 {
                    break;
                }
                userid.push(byte[0]);
            }
            assert_eq!(userid, b"alice");
            stream.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let mut upstream = spec(Scheme::Socks4, addr);
        upstream.username = Some("alice".into());
        let _conn = dial(&upstream, "127.0.0.1", 80, Duration::from_secs(2))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_handles_ipv6_target_and_bnd_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 4]); // IPv6
            let mut ipv6 = [0; 16];
            stream.read_exact(&mut ipv6).await.unwrap();
            let mut port = [0; 2];
            stream.read_exact(&mut port).await.unwrap();
            // Reply with IPv6 BND.ADDR
            stream.write_all(&[5, 0, 0, 4]).await.unwrap();
            stream.write_all(&[0; 16]).await.unwrap(); // ::0
            stream.write_all(&[0, 0]).await.unwrap();
        });
        let _conn = dial(
            &spec(Scheme::Socks5, addr),
            "::1",
            80,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_auth_failure_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 4];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 2]).await.unwrap(); // Choose auth
            let mut auth_head = [0; 2];
            stream.read_exact(&mut auth_head).await.unwrap();
            let mut username = vec![0; auth_head[1] as usize];
            stream.read_exact(&mut username).await.unwrap();
            let mut pass_len = [0; 1];
            stream.read_exact(&mut pass_len).await.unwrap();
            let mut password = vec![0; pass_len[0] as usize];
            stream.read_exact(&mut password).await.unwrap();
            stream.write_all(&[1, 1]).await.unwrap(); // Auth failed
        });
        let mut upstream = spec(Scheme::Socks5, addr);
        upstream.username = Some("u".into());
        upstream.password = Some("p".into());
        let result = dial(&upstream, "127.0.0.1", 80, Duration::from_secs(2)).await;
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("authentication failed"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_no_acceptable_method() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0xff]).await.unwrap(); // No acceptable method
        });
        let result = dial(
            &spec(Scheme::Socks5, addr),
            "127.0.0.1",
            80,
            Duration::from_secs(2),
        )
        .await;
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("no acceptable"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_non_zero_rep_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap(); // REP=1 (failure)
        });
        let result = dial(
            &spec(Scheme::Socks5, addr),
            "127.0.0.1",
            80,
            Duration::from_secs(2),
        )
        .await;
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("rejected"));
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_passwordless_does_not_offer_auth() {
        // socks5://u@host:1080 (no password) should not advertise method 0x02
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            // Should only offer method 0 (no auth)
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let mut upstream = spec(Scheme::Socks5, addr);
        upstream.username = Some("u".into());
        upstream.password = None;
        let _conn = dial(&upstream, "127.0.0.1", 80, Duration::from_secs(2))
            .await
            .unwrap();
        server.await.unwrap();
    }
}
