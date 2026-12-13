//! WebSocket *client* dial path: lets the agent reach the hub through an
//! HTTP/WS-only perimeter (e.g. a Microsoft Dev Tunnel) instead of a raw
//! TCP connection to `agent_bind`. Selected when `hub` is a `ws://` or
//! `wss://` URL.
//!
//! The WebSocket is only a pipe (`term_common::ws_io`): inside it the
//! agent runs the *same* post-quantum mTLS handshake as on the raw path
//! (TLS 1.3, SecP384r1MLKEM1024, ML-DSA-87, hub pinned to the agent CA),
//! then the length-delimited frame mux. The perimeter only ever sees
//! ciphertext of that inner session, and its own (outer) TLS may be
//! classical — Dev Tunnels only negotiates X25519 — without weakening
//! the hub link.
//!
//! The upgrade request carries the perimeter token header
//! (`X-Tunnel-Authorization: tunnel <token>` by default) so the tunnel
//! lets the dial through.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::client_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tracing::{debug, info};

use term_common::transport::{ByteStreamRecv, ByteStreamSend};
use term_common::ws_io::{MAX_WS_MESSAGE, WsByteStream, WsIn};

use crate::ResolvedConfig;

/// Dial `cfg.hub` (a ws/wss URL), run the hub-link mTLS inside the
/// WebSocket, and run the agent mux over it. `sessions` is the
/// process-wide session manager (owned by `main`), shared across
/// reconnects so shells persist.
pub async fn run_ws(
    cfg: Arc<ResolvedConfig>,
    sessions: Arc<crate::session::SessionManager>,
) -> Result<()> {
    let url = url::Url::parse(&cfg.hub).with_context(|| format!("parse hub url {}", cfg.hub))?;
    let secure = match url.scheme() {
        "wss" => true,
        "ws" => false,
        other => {
            return Err(anyhow!(
                "unsupported hub url scheme {other:?} (want ws/wss)"
            ));
        }
    };
    let host_for_tcp = url
        .host_str()
        .ok_or_else(|| anyhow!("hub url {} has no host", cfg.hub))?
        .to_string();
    let port = url
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });
    let link = crate::build_link_connector(&cfg)?;

    // Build the WS upgrade request (Host/Upgrade/Sec-WebSocket-* are
    // filled in by `into_client_request`) and attach the perimeter
    // token header, read fresh on every reconnect so a rotated token
    // is used.
    let mut request = cfg
        .hub
        .as_str()
        .into_client_request()
        .context("build ws upgrade request")?;
    if let Some((name, value)) = tunnel_auth_header(&cfg)? {
        request.headers_mut().insert(name, value);
        debug!("attached perimeter auth header to ws upgrade");
    }
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE))
        .max_frame_size(Some(MAX_WS_MESSAGE));

    debug!("dialing {} (websocket, outer tls={})", cfg.hub, secure);
    let tcp = TcpStream::connect((host_for_tcp.as_str(), port))
        .await
        .with_context(|| format!("tcp connect {host_for_tcp}:{port}"))?;
    tcp.set_nodelay(true).ok();

    if secure {
        let outer = crate::build_outer_connector(&cfg)?;
        let sn = ServerName::try_from(cfg.server_name.clone())
            .context("server_name must be a valid DNS name")?;
        let tls_stream = outer
            .connect(sn, tcp)
            .await
            .context("outer tls handshake")?;
        let (ws, _resp) = client_async_with_config(request, tls_stream, Some(ws_config))
            .await
            .context("websocket handshake")?;
        info!(host = %cfg.server_name, "websocket to hub open (wss)");
        drive(ws, &link, sessions).await
    } else {
        let (ws, _resp) = client_async_with_config(request, tcp, Some(ws_config))
            .await
            .context("websocket handshake")?;
        info!(host = %host_for_tcp, "websocket to hub open (ws)");
        drive(ws, &link, sessions).await
    }
}

async fn drive<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    link: &tokio_rustls::TlsConnector,
    sessions: Arc<crate::session::SessionManager>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = WsByteStream::new(ws, classify, Message::Binary);
    let tls = crate::connect_link(link, io).await?;
    let (r, w) = tokio::io::split(tls);
    crate::run_session(sessions, ByteStreamRecv(r), ByteStreamSend(w)).await
}

fn classify(m: Message) -> WsIn {
    match m {
        Message::Binary(b) => WsIn::Data(b),
        Message::Close(_) => WsIn::Close,
        Message::Text(_) => WsIn::Invalid,
        // tungstenite answers pings itself; raw frames never surface
        // from a client stream.
        Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => WsIn::Skip,
    }
}

/// Cached perimeter token + its parsed expiry.
pub(crate) struct CachedToken {
    raw: String,
    expires_at: SystemTime,
}

/// Refresh the token this long before its `exp`, so we never hand the
/// perimeter a token that lapses mid-handshake (and to absorb clock skew).
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Resolve the perimeter auth header from `tunnel_token_file`. Returns
/// `None` (no header) when no file is configured — fine for an anonymous
/// tunnel.
fn tunnel_auth_header(cfg: &ResolvedConfig) -> Result<Option<(HeaderName, HeaderValue)>> {
    let Some(path) = cfg.tunnel_token_file.as_deref() else {
        return Ok(None);
    };
    let token = current_token(cfg, path)?;
    if token.is_empty() {
        return Ok(None);
    }
    let value = if cfg.tunnel_auth_scheme.is_empty() {
        token
    } else {
        format!("{} {}", cfg.tunnel_auth_scheme, token)
    };
    let name = HeaderName::from_bytes(cfg.tunnel_auth_header.as_bytes())
        .with_context(|| format!("invalid tunnel_auth_header {:?}", cfg.tunnel_auth_header))?;
    let value =
        HeaderValue::from_str(&value).context("tunnel token produced an invalid header value")?;
    Ok(Some((name, value)))
}

/// Return the current perimeter token, reusing the in-memory cache while
/// it's still valid and only re-reading `path` when the cached token is
/// near expiry. A token whose `exp` we can't parse (not a JWT) is not
/// cached, so it's re-read on every reconnect — the safe fallback.
fn current_token(cfg: &ResolvedConfig, path: &str) -> Result<String> {
    let now = SystemTime::now();
    if let Some(c) = cfg.tunnel_token_cache.lock().unwrap().as_ref()
        && c.expires_at > now + TOKEN_REFRESH_MARGIN
    {
        return Ok(c.raw.clone());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read tunnel_token_file {path}"))?
        .trim()
        .to_string();
    *cfg.tunnel_token_cache.lock().unwrap() = jwt_exp(&raw).map(|expires_at| CachedToken {
        raw: raw.clone(),
        expires_at,
    });
    Ok(raw)
}

/// Best-effort parse of a JWT's `exp` (unix seconds) from its payload
/// segment. `None` for anything that isn't a 3-segment JWT with a numeric
/// `exp` — callers treat that as "expiry unknown" and don't cache.
fn jwt_exp(token: &str) -> Option<SystemTime> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    parts.next()?; // signature segment must exist (JWT shape)
    if parts.next().is_some() {
        return None; // more than 3 segments -> not a JWT
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let exp = v.get("exp")?.as_u64()?;
    Some(UNIX_EPOCH + Duration::from_secs(exp))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Build a structurally-valid JWT (`header.payload.sig`) whose payload
    /// carries the given `exp`. The signature is bogus — we never verify
    /// it, only read `exp`.
    fn make_jwt(exp_secs: u64) -> String {
        let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let header = enc(br#"{"alg":"none"}"#);
        let payload = enc(format!(r#"{{"exp":{exp_secs}}}"#).as_bytes());
        format!("{header}.{payload}.sig")
    }

    fn test_cfg(token_file: Option<String>) -> ResolvedConfig {
        ResolvedConfig {
            hub: "wss://example.test/agent/connect".into(),
            server_name: "example.test".into(),
            shell: "/bin/sh".into(),
            limits: crate::Limits::default(),
            tunnel_token_file: token_file,
            tunnel_auth_header: "X-Tunnel-Authorization".into(),
            tunnel_auth_scheme: "tunnel".into(),
            tunnel_token_cache: std::sync::Mutex::new(None),
            cert_chain: vec![],
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(Vec::new().into()),
            ca_path: "agent-ca.crt".into(),
            hub_ca_path: None,
        }
    }

    #[test]
    fn jwt_exp_parses_and_rejects() {
        let exp = unix_now() + 3600;
        let got = jwt_exp(&make_jwt(exp)).unwrap();
        assert_eq!(got.duration_since(UNIX_EPOCH).unwrap().as_secs(), exp);
        // Not a JWT / wrong segment count / no exp -> None.
        assert!(jwt_exp("not-a-jwt").is_none());
        assert!(jwt_exp("only.two").is_none());
        assert!(jwt_exp("a.b.c.d").is_none());
    }

    #[test]
    fn token_cache_reuses_until_expiry() {
        let path = std::env::temp_dir().join(format!("term-tok-reuse-{}.jwt", std::process::id()));
        std::fs::write(&path, make_jwt(unix_now() + 3600)).unwrap();
        let cfg = test_cfg(Some(path.to_string_lossy().into_owned()));

        let t1 = current_token(&cfg, path.to_str().unwrap()).unwrap();
        // A still-valid cache must serve the token without touching disk:
        // delete the file and confirm the next call still succeeds.
        std::fs::remove_file(&path).unwrap();
        let t2 = current_token(&cfg, path.to_str().unwrap()).unwrap();
        assert_eq!(t1, t2);
    }

    #[test]
    fn token_cache_refreshes_when_expired() {
        let now = unix_now();
        let path = std::env::temp_dir().join(format!("term-tok-exp-{}.jwt", std::process::id()));
        std::fs::write(&path, make_jwt(now.saturating_sub(10))).unwrap(); // already expired
        let cfg = test_cfg(Some(path.to_string_lossy().into_owned()));
        let _ = current_token(&cfg, path.to_str().unwrap()).unwrap();

        // Rotator writes a fresh token; an expired cache must re-read it.
        let fresh = make_jwt(now + 3600);
        std::fs::write(&path, &fresh).unwrap();
        let got = current_token(&cfg, path.to_str().unwrap()).unwrap();
        assert_eq!(got, fresh);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn non_jwt_token_is_not_cached() {
        let path = std::env::temp_dir().join(format!("term-tok-opaque-{}.jwt", std::process::id()));
        std::fs::write(&path, "opaque-token-v1").unwrap();
        let cfg = test_cfg(Some(path.to_string_lossy().into_owned()));
        assert_eq!(
            current_token(&cfg, path.to_str().unwrap()).unwrap(),
            "opaque-token-v1"
        );
        // Expiry unknown -> nothing cached, so a rotated file is picked up.
        std::fs::write(&path, "opaque-token-v2").unwrap();
        assert_eq!(
            current_token(&cfg, path.to_str().unwrap()).unwrap(),
            "opaque-token-v2"
        );
        let _ = std::fs::remove_file(&path);
    }
}
