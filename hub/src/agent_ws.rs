//! `GET /agent/connect` — the agent ↔ hub link through an HTTP /
//! WebSocket-only perimeter (e.g. a Microsoft Dev Tunnel, an SSO
//! reverse proxy), for agents that can't reach `agent_bind` directly.
//!
//! The WebSocket is only a pipe ([`term_common::ws_io`]): the agent runs
//! the *same* post-quantum mTLS handshake inside it as on the raw
//! `agent_bind` listener (TLS 1.3, SecP384r1MLKEM1024, ML-DSA-87 certs
//! checked by the same `AgentClientVerifier`), then the length-delimited
//! frame mux on top. Consequences:
//!
//! - One authentication path for both transports; nothing to verify at
//!   the HTTP layer. An agent that fails the handshake is dropped
//!   before any application byte flows.
//! - Terminal traffic is end-to-end post-quantum encrypted between agent
//!   and hub even when the perimeter's own TLS is classical (Dev
//!   Tunnels only negotiates X25519). The perimeter sees ciphertext.
//!
//! The perimeter's own access control (e.g. the tunnel token the agent
//! sends) still gates who can reach this route at all.

use axum::extract::State;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::Response;
use tracing::warn;

use term_common::ws_io::{MAX_WS_MESSAGE, WsByteStream, WsIn};

use crate::agent_link::accept_and_serve;
use crate::state::AppState;

pub async fn connect(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let peer = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| format!("ws:{s}"))
        .unwrap_or_else(|| "ws".to_string());

    ws.max_message_size(MAX_WS_MESSAGE)
        .max_frame_size(MAX_WS_MESSAGE)
        .on_upgrade(move |socket| async move {
            let io = WsByteStream::new(socket, classify, Message::Binary);
            if let Err(e) = accept_and_serve(state, io, peer.clone()).await {
                warn!(peer = %peer, error = format!("{e:#}"), "agent ws connection failed");
            }
        })
}

fn classify(m: Message) -> WsIn {
    match m {
        Message::Binary(b) => WsIn::Data(b),
        // axum answers pings itself.
        Message::Ping(_) | Message::Pong(_) => WsIn::Skip,
        Message::Close(_) => WsIn::Close,
        Message::Text(_) => WsIn::Invalid,
    }
}

#[cfg(test)]
mod tests {
    //! End-to-end over loopback: a real axum `/agent/connect` route, a
    //! tokio-tungstenite client, and the post-quantum mTLS session
    //! running inside the WebSocket.

    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;
    use rustls::pki_types::ServerName;
    use tokio_tungstenite::tungstenite::Message as TMessage;

    use term_common::agent_pki::{self, ca};
    use term_common::agent_tls;
    use term_common::frame::{Frame, HELLO_VERSION, HelloPayload};
    use term_common::issued_certs::{IssuedCertEntry, IssuedCertStore};
    use term_common::transport::{ByteStreamSend, FrameSend};
    use term_common::ws_io::{WsByteStream, WsIn};

    use crate::config::{HubConfig, MachineConfig, TlsMode, TlsPq};
    use crate::state::AppState;

    fn test_cfg() -> HubConfig {
        HubConfig {
            domain: "hub.example.com".into(),
            rp_id: "example.com".into(),
            rp_name: "term".into(),
            tls: TlsMode::Off,
            acme_email: None,
            acme_production: false,
            acme_directory: None,
            acme_ca_path: None,
            cert_path: None,
            key_path: None,
            tls_reload_interval_secs: None,
            tls_pq: TlsPq::Require,
            data_dir: std::env::temp_dir(),
            bind: None,
            agent_bind: "[::]:0".into(),
            public_origin: Some("http://hub.example.com".into()),
            no_auth: None,
            machines: vec![MachineConfig {
                id: "alpha".into(),
                label: "alpha".into(),
            }],
        }
    }

    struct Fixture {
        state: AppState,
        ca: ca::CaSigner,
        addr: std::net::SocketAddr,
    }

    async fn serve(tag: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("term-aws-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = ca::init_ca(&dir, 365).unwrap();
        let hub = ca::issue_hub_cert(&ca, &[], 30).unwrap();
        let chain = agent_pki::load_pem_cert_chain(hub.cert_pem.as_bytes()).unwrap();
        let key = agent_pki::load_pem_private_key(hub.key_pem.as_bytes()).unwrap();
        let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        let resolver = Arc::new(rustls::sign::SingleCertAndKey::from(
            rustls::sign::CertifiedKey::new(chain, signing),
        ));
        let issued = Arc::new(RwLock::new(IssuedCertStore::default()));
        let server_cfg =
            crate::agent_tls::agent_server_config(ca.cert_der.clone(), issued.clone(), resolver)
                .unwrap();
        let state = AppState::new(Arc::new(test_cfg()), [0u8; 32], issued, server_cfg);

        let app = Router::new()
            .route("/agent/connect", get(super::connect))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Fixture { state, ca, addr }
    }

    fn issue(f: &Fixture, id: &str, allow: bool) -> rustls::ClientConfig {
        let issued = ca::issue_machine_cert(&f.ca, id, 30).unwrap();
        if allow {
            f.state
                .issued_certs
                .write()
                .unwrap()
                .certs
                .push(IssuedCertEntry {
                    machine_id: id.into(),
                    fingerprint: issued.fingerprint.clone(),
                    serial_hex: issued.serial_hex.clone(),
                    issued_at: "2026-01-01T00:00:00Z".into(),
                    not_after_unix: issued.not_after_unix,
                    label: None,
                });
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(f.ca.cert_der.clone()).unwrap();
        rustls::ClientConfig::builder_with_provider(agent_tls::provider())
            .with_protocol_versions(agent_tls::PROTOCOL_VERSIONS)
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                agent_pki::load_pem_cert_chain(issued.cert_pem.as_bytes()).unwrap(),
                agent_pki::load_pem_private_key(issued.key_pem.as_bytes()).unwrap(),
            )
            .unwrap()
    }

    fn classify(m: TMessage) -> WsIn {
        match m {
            TMessage::Binary(b) => WsIn::Data(b),
            TMessage::Close(_) => WsIn::Close,
            TMessage::Text(_) => WsIn::Invalid,
            _ => WsIn::Skip,
        }
    }

    /// Dial `/agent/connect`, run the inner mTLS handshake, send Hello.
    async fn dial(f: &Fixture, client: rustls::ClientConfig) -> anyhow::Result<()> {
        let tcp = tokio::net::TcpStream::connect(f.addr).await?;
        let (ws, _) =
            tokio_tungstenite::client_async(format!("ws://{}/agent/connect", f.addr), tcp).await?;
        let io = WsByteStream::new(ws, classify, TMessage::Binary);
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from(agent_tls::HUB_TLS_NAME)?, io)
            .await?;
        let (_r, w) = tokio::io::split(tls);
        let mut send = ByteStreamSend(w);
        let hello = serde_json::to_vec(&HelloPayload {
            version: HELLO_VERSION,
        })?;
        send.send(Frame::hello(hello).encode()).await?;
        // Keep the session open long enough for the hub to register it.
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok(())
    }

    #[tokio::test]
    async fn agent_registers_over_tls_inside_websocket() {
        let f = serve("ok").await;
        let client = issue(&f, "alpha", true);
        let state = f.state.clone();
        let dialer = tokio::spawn(async move { dial(&f, client).await });
        let mut registered = false;
        for _ in 0..50 {
            if state.agents.lock().await.contains_key("alpha") {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(registered, "agent never registered over /agent/connect");
        dialer.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn unlisted_cert_is_refused_in_handshake() {
        let f = serve("unlisted").await;
        let client = issue(&f, "alpha", false);
        // The hub aborts the inner handshake; depending on timing the
        // client sees the alert during connect or on its first write.
        let _ = dial(&f, client).await;
        assert!(!f.state.agents.lock().await.contains_key("alpha"));
    }
}
