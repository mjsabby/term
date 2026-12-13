//! Minimal HTTPS/1.1 client for the ACME API.
//!
//! One request per connection (`Connection: close`); responses must be
//! `Content-Length`- or `chunked`-delimited so a truncated body is always
//! detected. Enough for RFC 8555 without pulling an HTTP-client crate into
//! the hub.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Per-request deadline (connect + TLS + request + response).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// ACME responses (JSON, PEM chains) are a few KiB.
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const USER_AGENT: &str = concat!("term-hub/", env!("CARGO_PKG_VERSION"));

pub struct Response {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[derive(Clone)]
pub struct HttpClient {
    tls: tokio_rustls::TlsConnector,
}

impl HttpClient {
    /// HTTPS client trusting `roots`. Offers hybrid ML-KEM key exchange
    /// first, with classical fallback (the ACME server isn't ours).
    pub fn new(roots: rustls::RootCertStore) -> Result<Self> {
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("ACME client TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            tls: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
        })
    }

    /// Send `method url` with an optional `(content_type, body)`.
    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<(&str, &[u8])>,
    ) -> Result<Response> {
        timeout(REQUEST_TIMEOUT, self.send(method, url, body))
            .await
            .map_err(|_| anyhow!("timed out"))
            .and_then(|r| r)
            .with_context(|| format!("{method} {url}"))
    }

    async fn send(&self, method: &str, url: &str, body: Option<(&str, &[u8])>) -> Result<Response> {
        let url = url::Url::parse(url)?;
        if url.scheme() != "https" {
            bail!("ACME URLs must be https");
        }
        let port = url.port_or_known_default().unwrap_or(443);
        let (connect_host, name) = match url.host() {
            Some(url::Host::Domain(d)) => (
                d.to_string(),
                ServerName::try_from(d.to_string()).map_err(|e| anyhow!("{e}"))?,
            ),
            Some(url::Host::Ipv4(ip)) => {
                (ip.to_string(), ServerName::from(std::net::IpAddr::V4(ip)))
            }
            Some(url::Host::Ipv6(ip)) => {
                (ip.to_string(), ServerName::from(std::net::IpAddr::V6(ip)))
            }
            None => bail!("URL has no host"),
        };
        let tcp = TcpStream::connect((connect_host.as_str(), port)).await?;
        tcp.set_nodelay(true).ok();
        let mut tls = self.tls.connect(name, tcp).await?;

        let mut target = url.path().to_string();
        if let Some(q) = url.query() {
            target.push('?');
            target.push_str(q);
        }
        // `host_str` keeps the brackets an IPv6 Host header needs.
        let host = url.host_str().unwrap_or_default();
        let host = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n\
             Accept: */*\r\nConnection: close\r\n"
        );
        if let Some((content_type, bytes)) = body {
            head.push_str(&format!(
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                bytes.len()
            ));
        }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes()).await?;
        if let Some((_, bytes)) = body {
            tls.write_all(bytes).await?;
        }
        tls.flush().await?;

        let raw = read_until_close(&mut tls).await?;
        parse_response(&raw, method == "HEAD")
    }
}

async fn read_until_close<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > MAX_RESPONSE_BYTES {
                    bail!("response larger than {MAX_RESPONSE_BYTES} bytes");
                }
            }
            // Servers often drop the connection without a TLS close_notify
            // after `Connection: close`. Truncation is still caught by the
            // mandatory length / chunk framing in `parse_response`.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

fn parse_response(raw: &[u8], head_request: bool) -> Result<Response> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("incomplete HTTP response header"))?;
    let head = std::str::from_utf8(&raw[..split]).context("non-UTF-8 HTTP header")?;
    let rest = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        bail!("bad HTTP status line {status_line:?}");
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("bad HTTP status line {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("bad HTTP header line {line:?}"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let mut response = Response {
        status,
        headers,
        body: Vec::new(),
    };
    if head_request || status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(response);
    }
    if response
        .header("Transfer-Encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"))
    {
        response.body = decode_chunked(rest)?;
    } else if let Some(len) = response.header("Content-Length") {
        let len: usize = len.parse().context("bad Content-Length")?;
        if rest.len() < len {
            bail!("truncated HTTP body ({} of {len} bytes)", rest.len());
        }
        response.body = rest[..len].to_vec();
    } else {
        bail!("HTTP response has neither Content-Length nor chunked encoding");
    }
    Ok(response)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunked body"))?;
        let size_line = std::str::from_utf8(&data[..eol]).context("bad chunk size")?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16).context("bad chunk size")?;
        data = &data[eol + 2..];
        if size == 0 {
            return Ok(out); // trailers (if any) are ignored
        }
        // Bounding `size` first also rules out overflow in `size + 2`.
        if size > MAX_RESPONSE_BYTES - out.len() {
            bail!("response larger than {MAX_RESPONSE_BYTES} bytes");
        }
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            bail!("truncated chunked body");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_body() {
        let r = parse_response(
            b"HTTP/1.1 201 Created\r\nLocation: https://x/acct/1\r\nContent-Length: 2\r\n\r\n{}",
            false,
        )
        .unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.header("location"), Some("https://x/acct/1"));
        assert_eq!(r.body, b"{}");
    }

    #[test]
    fn chunked_body_with_extension_and_trailer() {
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nWiki\r\n5\r\npedia\r\n0\r\nT: v\r\n\r\n",
            false,
        )
        .unwrap();
        assert_eq!(r.body, b"Wikipedia");
    }

    #[test]
    fn head_has_no_body() {
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nReplay-Nonce: abc\r\nContent-Length: 10\r\n\r\n",
            true,
        )
        .unwrap();
        assert_eq!(r.header("Replay-Nonce"), Some("abc"));
        assert!(r.body.is_empty());
    }

    #[test]
    fn truncation_is_detected() {
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab", false).is_err());
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
                false
            )
            .is_err()
        );
        // Missing final 0-chunk.
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n",
                false
            )
            .is_err()
        );
        // Hostile chunk sizes must be an error, not an overflow panic.
        for size in ["ffffffffffffffff", "fffffffffffffffe", "100001"] {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\nab\r\n0\r\n\r\n"
            );
            assert!(parse_response(raw.as_bytes(), false).is_err(), "{size}");
        }
        // Close-delimited bodies can't be told apart from truncation.
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\nbody", false).is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Le", false).is_err());
    }
}
