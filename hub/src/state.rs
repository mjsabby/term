//! Process-wide state shared by all axum handlers.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::Mutex;

use crate::agent_link::AgentLink;
use crate::config::HubConfig;
use term_common::issued_certs::IssuedCertStore;
use term_common::webauthn::Challenge;

/// Bearer-token lifetime (no refresh; user re-auths via passkey).
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);

/// How long a `/login/start` challenge is valid for before the matching
/// `/login/finish` must arrive.
pub const PENDING_LOGIN_TTL: Duration = Duration::from_secs(5 * 60);

/// Hard cap on concurrently-pending login ceremonies. `/login/start` is
/// reachable without a bearer (and curl-style callers send no `Origin`,
/// so the edge check doesn't gate them), so an unauthenticated flood
/// could otherwise grow `pending_logins` unbounded within the TTL
/// window. Each entry is tiny; this is just a backstop. Far above any
/// realistic number of humans logging in at once.
pub const MAX_PENDING_LOGINS: usize = 1024;

#[derive(Clone)]
pub struct AppState(pub Arc<AppStateInner>);

pub struct AppStateInner {
    pub cfg: Arc<HubConfig>,
    pub secret: [u8; 32],
    /// Process-start time. Used by /metrics for `term_hub_uptime_seconds`.
    pub start_time: Instant,
    pub pending_logins: Mutex<HashMap<String, PendingLogin>>,
    pub sessions: Mutex<HashMap<String, Session>>,
    /// Currently-connected agents, keyed by `machine_id`. Replaced atomically
    /// on reconnect: if an agent reconnects while a previous link is still
    /// "alive" from the hub's view, the new link takes over and the old
    /// streams are dropped.
    pub agents: Mutex<HashMap<String, Arc<AgentLink>>>,
    /// Per-fingerprint allowlist of issued certs. Owned by hub-admin;
    /// the hub re-reads `issued-certs.json` periodically and swaps a
    /// fresh snapshot in here. Read on every TLS handshake.
    pub issued_certs: Arc<RwLock<IssuedCertStore>>,
    /// Post-quantum mTLS acceptor for the agent link (see
    /// `crate::agent_tls`). Shared by the raw `agent_bind` listener and
    /// the TLS session inside `/agent/connect`.
    pub agent_tls: tokio_rustls::TlsAcceptor,
}

pub struct PendingLogin {
    pub challenge: Challenge,
    /// Raw credential ids we offered in `allowCredentials`. Used to
    /// narrow the lookup in `login_finish` to credentials known at
    /// `login_start` time, so a stale assertion against a removed
    /// credential can't succeed.
    pub allowed_ids: Vec<Vec<u8>>,
    pub expires_at: SystemTime,
}

pub struct Session {
    pub expires_at: SystemTime,
}

impl AppState {
    pub fn new(
        cfg: Arc<HubConfig>,
        secret: [u8; 32],
        issued_certs: Arc<RwLock<IssuedCertStore>>,
        agent_tls: Arc<rustls::ServerConfig>,
    ) -> Self {
        AppState(Arc::new(AppStateInner {
            cfg,
            secret,
            start_time: Instant::now(),
            pending_logins: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            agents: Mutex::new(HashMap::new()),
            issued_certs,
            agent_tls: tokio_rustls::TlsAcceptor::from(agent_tls),
        }))
    }
}

impl std::ops::Deref for AppState {
    type Target = AppStateInner;
    fn deref(&self) -> &AppStateInner {
        &self.0
    }
}

/// Remove expired entries from a `HashMap<K, V>` based on a closure that
/// extracts the expiry from V.
pub fn gc<K, V, F>(map: &mut HashMap<K, V>, expiry: F)
where
    F: Fn(&V) -> SystemTime,
{
    let now = SystemTime::now();
    map.retain(|_, v| expiry(v) > now);
}
