//! Parsing and client handshakes for external proxy exits.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::{fmt, net::IpAddr, str::FromStr, time::Duration};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
    TlsConnector,
};

const MAX_HTTP_HEAD: usize = 16 * 1024;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamSpec {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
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
    #[error("socks4 does not support a password; use socks4a or socks5")]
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
            (Some(username), None) if redact => format!("{}:***@", encode_component(username)),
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

    /// Return a selector-safe base name. Callers importing multiple rows should
    /// append `-2`, `-3`, etc. when this name is already taken.
    pub fn default_name(&self) -> String {
        let scheme = self.scheme.as_str();
        let suffix = format!("-{}", self.port);
        let prefix = format!("{}-", scheme);
        let host: String = self
            .host
            .chars()
            .map(|c| match c {
                '.' | ':' => '-',
                c if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') => c,
                _ => '-',
            })
            .collect();
        let room = 63usize.saturating_sub(prefix.len() + suffix.len());
        format!(
            "{}{}{}",
            prefix,
            host.chars().take(room).collect::<String>(),
            suffix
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

    let (auth, endpoint) = match rest.split_once('@') {
        Some((auth, endpoint)) if !endpoint.contains('@') => (Some(auth), endpoint),
        Some(_) => return Err(ParseError::InvalidHostOrPort),
        None => (None, rest),
    };

    if let Some((host, port)) = parse_host_port(endpoint)? {
        let (username, password) = match auth {
            Some(auth) => parse_userinfo(auth)?,
            None => (None, None),
        };
        reject_socks4_password(scheme, password.as_deref())?;
        return Ok(UpstreamSpec {
            scheme,
            host,
            port,
            username,
            password,
        });
    }

    if auth.is_some() {
        return Err(ParseError::InvalidHostOrPort);
    }
    let fields: Vec<&str> = rest.split(':').collect();
    if fields.len() == 4 {
        // Legacy four-field rows have two possible layouts. Do not guess when
        // both pairs look like a host and numeric port.
        let host_port_user_pass = parse_host_port_pair(fields[0], fields[1])
            .map(|(host, port)| (host, port, fields[2], Some(fields[3])));
        let user_pass_host_port = parse_host_port_pair(fields[2], fields[3])
            .map(|(host, port)| (host, port, fields[0], Some(fields[1])));
        let chosen = match (host_port_user_pass, user_pass_host_port) {
            (Some(_), Some(_)) => return Err(ParseError::AmbiguousLayout),
            (Some(value), None) | (None, Some(value)) => value,
            (None, None) => return Err(ParseError::InvalidHostOrPort),
        };
        let (host, port, username, password) = chosen;
        reject_socks4_password(scheme, password)?;
        return Ok(UpstreamSpec {
            scheme,
            host,
            port,
            username: Some(username.to_string()),
            password: password.map(str::to_string),
        });
    }

    Err(ParseError::InvalidHostOrPort)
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
    if scheme == Scheme::Socks4 && password.is_some() {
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
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Ok(None);
        }
        return parse_direct_host_port_pair(host, port_text);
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

fn parse_host_port_pair(host: &str, port: &str) -> Option<(String, u16)> {
    let port = port.parse::<u32>().ok()?;
    if port == 0 || port > u16::MAX as u32 || !valid_host(host) {
        return None;
    }
    Some((host.to_string(), port as u16))
}

fn valid_host(host: &str) -> bool {
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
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
    timeout(deadline, dial_inner(spec, host, port))
        .await
        .map_err(|_| anyhow!("upstream dial timed out"))?
}

async fn dial_inner(spec: &UpstreamSpec, host: &str, port: u16) -> Result<Conn> {
    validate_target(host, port)?;
    if matches!(spec.scheme, Scheme::Socks4 | Scheme::Socks4a) {
        return socks4_dial(spec, host, port).await;
    }
    if matches!(spec.scheme, Scheme::Socks5 | Scheme::Socks5h) {
        return socks5_dial(spec, host, port).await;
    }

    let stream = TcpStream::connect((spec.host.as_str(), spec.port))
        .await
        .context("connect to upstream proxy")?;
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

async fn socks4_dial(spec: &UpstreamSpec, host: &str, port: u16) -> Result<Conn> {
    if spec.scheme == Scheme::Socks4 && spec.password.as_deref().is_some_and(|p| !p.is_empty()) {
        bail!("socks4 does not support a password; use socks4a or socks5");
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

    let mut stream = TcpStream::connect((spec.host.as_str(), spec.port))
        .await
        .context("connect to upstream proxy")?;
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

async fn socks5_dial(spec: &UpstreamSpec, host: &str, port: u16) -> Result<Conn> {
    let mut stream = TcpStream::connect((spec.host.as_str(), spec.port))
        .await
        .context("connect to upstream proxy")?;
    let has_credentials = spec.username.is_some();
    if has_credentials {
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
        2 if has_credentials => {
            let username = spec.username.as_deref().unwrap_or("").as_bytes();
            let password = spec.password.as_deref().unwrap_or("").as_bytes();
            if username.is_empty()
                || password.is_empty()
                || username.len() > u8::MAX as usize
                || password.len() > u8::MAX as usize
            {
                bail!("SOCKS5 credentials must be 1 to 255 bytes");
            }
            stream.write_all(&[1, username.len() as u8]).await?;
            stream.write_all(username).await?;
            stream.write_all(&[password.len() as u8]).await?;
            stream.write_all(password).await?;
            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply != [1, 0] {
                bail!("SOCKS5 authentication failed");
            }
        }
        0xff => bail!("SOCKS5 proxy has no acceptable authentication method"),
        _ => bail!("SOCKS5 proxy selected an unsupported authentication method"),
    }

    stream.write_all(&[5, 1, 0]).await?;
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            stream.write_all(&[1]).await?;
            stream.write_all(&ip.octets()).await?;
        }
        Ok(IpAddr::V6(ip)) => {
            stream.write_all(&[4]).await?;
            stream.write_all(&ip.octets()).await?;
        }
        Err(_) if spec.scheme == Scheme::Socks5h => {
            let hostname = host.as_bytes();
            if hostname.is_empty() || hostname.len() > u8::MAX as usize {
                bail!("SOCKS5 target hostname must be 1 to 255 bytes");
            }
            stream.write_all(&[3, hostname.len() as u8]).await?;
            stream.write_all(hostname).await?;
        }
        Err(_) => {
            let mut addrs = tokio::net::lookup_host((host, port)).await?;
            let ip = addrs
                .next()
                .ok_or_else(|| anyhow!("SOCKS5 could not resolve target host"))?
                .ip();
            match ip {
                IpAddr::V4(ip) => {
                    stream.write_all(&[1]).await?;
                    stream.write_all(&ip.octets()).await?;
                }
                IpAddr::V6(ip) => {
                    stream.write_all(&[4]).await?;
                    stream.write_all(&ip.octets()).await?;
                }
            }
        }
    }
    stream.write_all(&port.to_be_bytes()).await?;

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
            (
                "u:p@host.example:8080",
                Scheme::Socks4a,
                Some("u"),
                Some("p"),
            ),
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
        assert_eq!(long.default_name().len(), 63);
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
}
