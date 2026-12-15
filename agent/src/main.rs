//! term-agent (push mode)
//!
//! Dials the hub on `hub` (raw `host:port`, or a `ws[s]://` URL through
//! an HTTP perimeter) and authenticates with its ML-DSA-87 client cert
//! in a post-quantum mTLS handshake (`term_common::agent_tls`) — over
//! TCP directly, or inside the WebSocket — then runs the multiplex
//! demuxer. Each `Open` frame on a new stream
//! attaches to (or spawns) a [`session::Session`] whose stdout flows
//! back as `Data` frames on the same stream. Reconnects with
//! exponential backoff on any failure.

mod pty;
mod session;
#[cfg(feature = "ssh")]
mod ssh;
mod wsdial;

use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use term_common::agent_tls::{self, HUB_TLS_NAME};
use term_common::frame::{
    Body, CONTROLLER_STATUS_NONE, CONTROLLER_STATUS_OTHER, CONTROLLER_STATUS_SELF, Frame,
    FrameType, HELLO_VERSION, HelloPayload, MAX_DATA_LEN, MAX_PASTE_TOTAL_BYTES,
    PASTE_REJECT_DUPLICATE_PASTE, PASTE_REJECT_GROUP_OVERSIZE, PASTE_REJECT_NOT_CONTROLLER,
    PASTE_REJECT_OPEN_FAILED, PASTE_REJECT_REGISTRY_FULL, PASTE_REJECT_SIZE_MISMATCH,
    PASTE_REJECT_WRITE_FAILED, PASTE_STATUS_CANCEL,
};
use term_common::prio::{ItemPrioRx, ItemPrioTx, PrioTx, item_prio_channel, prio_channel};
use term_common::transport::{ByteStreamRecv, ByteStreamSend, FrameRecv, FrameSend};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

#[derive(Debug, Deserialize)]
struct AgentConfig {
    /// "host:port" of the hub's agent_bind (raw mTLS path), OR
    /// `wss://<host>/agent/connect` (perimeter path).
    hub: String,
    /// Path to the agent's PEM cert chain. Issue with
    /// `hub-admin issue-cert --id <machine_id>`. The cert's
    /// `urn:term-agent:<machine_id>` SAN URN authoritatively names
    /// the agent.
    cert_path: PathBuf,
    /// Path to the agent's PEM private key (PKCS#8 from rcgen, 0600).
    key_path: PathBuf,
    /// Path to the hub's agent CA cert (`agent-ca.crt`, written next to
    /// the cert by `hub-admin issue-cert`, or `hub-admin show-ca`). The
    /// only trust anchor for the hub's agent-link identity.
    ca_path: PathBuf,
    /// `wss://` hubs only: PEM CA(s) for the *outer* HTTPS cert of the
    /// URL being dialed (a perimeter or the hub's browser listener).
    /// Default: webpki-roots. Not used for raw `host:port` hubs.
    #[serde(default)]
    hub_ca_path: Option<PathBuf>,
    /// "on" (default). The hub link is always TLS; "off" is ignored
    /// with a warning.
    #[serde(default = "default_tls")]
    tls: String,
    /// `wss://` hubs only: SNI / cert-verification target for the
    /// outer HTTPS connection. Defaults to the URL host.
    #[serde(default)]
    server_name: Option<String>,
    /// Shell program spawned in a fresh PTY by the in-agent session
    /// manager. Defaults to $SHELL or /bin/sh.
    #[serde(default)]
    shell: Option<String>,

    /// WebSocket transport only (i.e. `hub = "wss://…"`). File the agent
    /// reads the perimeter (e.g. Dev Tunnel) access token from. The token
    /// is cached in memory and only re-read when it's near expiry —
    /// parsed from the token's JWT `exp` — so an external rotator can
    /// refresh the file out-of-band (tunnel tokens typically lapse hourly)
    /// without restarting the agent. Sent as `<tunnel_auth_header>:
    /// <tunnel_auth_scheme> <token>` on the WS upgrade. Omit for an
    /// anonymous tunnel. Ignored for the raw `host:port` transport.
    #[serde(default)]
    tunnel_token_file: Option<String>,
    /// Header carrying the tunnel token. Default "X-Tunnel-Authorization"
    /// (Microsoft Dev Tunnel). Change for a different perimeter.
    #[serde(default = "default_tunnel_auth_header")]
    tunnel_auth_header: String,
    /// Scheme prefix for the token value: sent as `<scheme> <token>`.
    /// Default "tunnel"; set empty to send the bare token (e.g. a proxy
    /// expecting `Authorization: Bearer …` would use header
    /// "Authorization" + scheme "Bearer").
    #[serde(default = "default_tunnel_auth_scheme")]
    tunnel_auth_scheme: String,

    /// Resource limits. All fields optional; defaults below match the
    /// values that were hardcoded before this knob existed.
    #[serde(default)]
    limits: ConfigLimits,

    /// Optional embedded SSH server (builds with the `ssh` feature): every
    /// SSH login becomes a term session, reachable from the web UI too.
    #[serde(default)]
    ssh: Option<ConfigSsh>,

    /// **Deprecated, ignored as of Phase 4.2** — the agent now manages
    /// sessions in-process and no longer wraps in tmux. Kept here so
    /// old `agent.toml` files still parse.
    #[serde(default, rename = "tmux")]
    _legacy_tmux: Option<String>,
}
fn default_tls() -> String {
    "on".into()
}
fn default_tunnel_auth_header() -> String {
    "X-Tunnel-Authorization".into()
}
fn default_tunnel_auth_scheme() -> String {
    "tunnel".into()
}

/// Per-agent resource limits, all optional in `agent.toml`. Resolved
/// into a `Limits` struct at startup with the defaults below.
#[derive(Debug, Default, Deserialize)]
struct ConfigLimits {
    /// Per-session scrollback ring size, in bytes. Bigger = more
    /// replay history at the cost of RAM. Default 8 MiB.
    #[serde(default)]
    scrollback_cap_bytes: Option<usize>,
    /// How long a session with zero attached clients survives before
    /// the GC sweeper kills the shell. In seconds. Default 86400 (24 h).
    #[serde(default)]
    idle_ttl_secs: Option<u64>,
    /// Cap on in-flight chunked-paste uploads per stream. Each holds
    /// an open tempfile FD plus a buffer; this caps malicious-browser
    /// FD usage. Default 32.
    #[serde(default)]
    max_pending_pastes_per_stream: Option<usize>,
    /// Cap on distinct in-flight paste groups per stream. A group =
    /// one "paste action" (e.g. Ctrl-V on a multi-file clipboard).
    /// Default 32.
    #[serde(default)]
    max_pending_groups_per_stream: Option<usize>,
    /// Cap on the number of live sessions (shells) this agent will
    /// spawn at once. Attaching to an already-running session is always
    /// allowed; only brand-new sessions count against this. Default 64.
    #[serde(default)]
    max_sessions: Option<usize>,
}

/// `[ssh]` in agent.toml: the embedded SSH server (`ssh` feature).
#[derive(Debug, Deserialize)]
#[cfg_attr(not(feature = "ssh"), allow(dead_code))]
pub(crate) struct ConfigSsh {
    /// Listen address, e.g. "[::]:2222".
    pub bind: String,
    /// OpenSSH authorized_keys file; only `ecdsa-sha2-nistp384` keys
    /// without options are used. Default: `~/.ssh/authorized_keys` of the
    /// agent's user.
    #[serde(default)]
    pub authorized_keys: Option<PathBuf>,
    /// P-384 host key (96 hex digits, tinysshd's format), generated on
    /// first start. Default: `$STATE_DIRECTORY/ssh_host_key` under
    /// systemd, else `%LOCALAPPDATA%\term-agent\ssh_host_key` (Windows) or
    /// `~/.local/state/term-agent/ssh_host_key`.
    #[serde(default)]
    pub host_key: Option<PathBuf>,
    /// Simultaneous SSH connections. Default 16.
    #[serde(default)]
    pub max_connections: Option<usize>,
}

/// Resolved limits — same fields as [`ConfigLimits`] but with defaults
/// applied so the rest of the agent sees a single concrete value.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub scrollback_cap_bytes: usize,
    pub idle_ttl: Duration,
    pub max_pending_pastes_per_stream: usize,
    pub max_pending_groups_per_stream: usize,
    pub max_sessions: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            scrollback_cap_bytes: session::DEFAULT_SCROLLBACK_CAP_BYTES,
            idle_ttl: session::DEFAULT_IDLE_TTL,
            max_pending_pastes_per_stream: DEFAULT_MAX_PENDING_PASTES,
            max_pending_groups_per_stream: DEFAULT_MAX_PENDING_GROUPS,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

impl ConfigLimits {
    fn resolve(self) -> Limits {
        let d = Limits::default();
        Limits {
            scrollback_cap_bytes: self.scrollback_cap_bytes.unwrap_or(d.scrollback_cap_bytes),
            idle_ttl: self
                .idle_ttl_secs
                .map(Duration::from_secs)
                .unwrap_or(d.idle_ttl),
            max_pending_pastes_per_stream: self
                .max_pending_pastes_per_stream
                .unwrap_or(d.max_pending_pastes_per_stream),
            max_pending_groups_per_stream: self
                .max_pending_groups_per_stream
                .unwrap_or(d.max_pending_groups_per_stream),
            max_sessions: self.max_sessions.unwrap_or(d.max_sessions),
        }
    }
}

const WRITE_HI_BYTES: usize = 4 * 1024 * 1024;
const WRITE_LO_BYTES: usize = 16 * 1024 * 1024;
/// Per-stream hi-priority queue (Data, Resize, Close). Keystrokes /
/// resizes are tiny. Sized with headroom (64) so a legitimate burst —
/// e.g. many Resize frames during a window drag — never trips the
/// head-of-line backpressure guard in the reader loop, which resets a
/// stream only when its queue stays full (a genuinely stuck consumer).
const STREAM_HI_CAP: usize = 64;
/// Per-stream lo-priority queue (PasteBegin/Chunk/End). PasteChunk
/// holds up to 1 MiB; 16 items ≈ 16 MiB worst case per active paste
/// stream, matching the browser's 16-chunk send high-water mark so a
/// fast paste isn't falsely reset.
const STREAM_LO_CAP: usize = 16;
const PING_INTERVAL: Duration = Duration::from_secs(30);
const IDLE_DEADLINE: Duration = Duration::from_secs(90);
const RECONNECT_INITIAL: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(60);
/// A connection that lasted at least this long is considered "healthy"
/// — a clean close after this is treated as a normal disconnect (fast
/// reset of backoff). Anything shorter is treated as a likely rejection
/// (the hub `bail!`s during hello on auth / version / unknown
/// machine_id and just shuts the socket — the agent sees a clean EOF
/// with no error frame, so we cannot distinguish the two by the
/// returned `Result` alone). Without this guard, a misconfigured agent
/// reconnects ~4x/second forever and spams both logs.
const HEALTHY_SESSION: Duration = Duration::from_secs(30);

/// Default for `limits.max_pending_pastes_per_stream`.
const DEFAULT_MAX_PENDING_PASTES: usize = 32;
/// Default for `limits.max_pending_groups_per_stream`.
const DEFAULT_MAX_PENDING_GROUPS: usize = 32;
/// Default for `limits.max_sessions` — the per-agent live-shell cap.
const DEFAULT_MAX_SESSIONS: usize = 64;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Process-default rustls provider (no default with
    // default-features=off). Every config below names its provider
    // explicitly; this only covers incidental users.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow!("install rustls crypto provider"))?;

    let cfg_path = std::env::var("TERM_AGENT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_config_path());
    let cfg: AgentConfig = {
        let s = std::fs::read_to_string(&cfg_path)
            .with_context(|| format!("reading {}", cfg_path.display()))?;
        toml::from_str(&s).with_context(|| format!("parsing {}", cfg_path.display()))?
    };

    let shell = cfg
        .shell
        .clone()
        .or_else(|| std::env::var("SHELL").ok())
        .unwrap_or_else(default_shell);

    let is_ws = is_ws_url(&cfg.hub);
    // Outer-TLS name for a `wss://host[:port]/path` hub: the URL host.
    // (The hub link itself is always verified as HUB_TLS_NAME.)
    let server_name = cfg.server_name.clone().unwrap_or_else(|| {
        url::Url::parse(&cfg.hub)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default()
    });
    if !is_ws && (cfg.server_name.is_some() || cfg.hub_ca_path.is_some()) {
        warn!(
            "server_name / hub_ca_path only apply to wss:// hubs; the raw hub link pins \
             ca_path and verifies the hub as {HUB_TLS_NAME}"
        );
    }

    match cfg.tls.as_str() {
        "on" | "true" => {}
        "off" | "false" => {
            warn!("tls = \"off\" is ignored — the hub link is always post-quantum mTLS")
        }
        other => bail!("invalid tls = {other:?}; use \"on\""),
    }

    // Load the agent's cert + key (handed to rustls as-is; the hub
    // names us via the cert's SAN URN).
    let (cert_chain, key) = term_common::agent_pki::load_cert_files(&cfg.cert_path, &cfg.key_path)
        .with_context(|| {
            format!(
                "load agent cert {:?} + key {:?}",
                cfg.cert_path, cfg.key_path
            )
        })?;
    // Fail fast on unusable CA material / a pre-PQ (ECDSA) cert rather
    // than in a reconnect loop.
    build_link_connector_from(&cfg.ca_path, &cert_chain, &key)
        .context("agent cert/key + ca_path are not usable for the post-quantum hub link")?;

    let ssh_cfg = cfg.ssh;
    let resolved = Arc::new(ResolvedConfig {
        hub: cfg.hub,
        server_name,
        shell,
        limits: cfg.limits.resolve(),
        tunnel_token_file: cfg.tunnel_token_file,
        tunnel_auth_header: cfg.tunnel_auth_header,
        tunnel_auth_scheme: cfg.tunnel_auth_scheme,
        tunnel_token_cache: std::sync::Mutex::new(None),
        cert_chain,
        key,
        ca_path: cfg.ca_path,
        hub_ca_path: cfg.hub_ca_path,
    });

    info!(
        "term-agent: hub={} transport={} shell={} cert={} \
         scrollback_cap={} idle_ttl={:?} max_pastes={} max_groups={} max_sessions={}",
        resolved.hub,
        if is_ws { "mTLS-in-websocket" } else { "mTLS" },
        resolved.shell,
        cfg.cert_path.display(),
        resolved.limits.scrollback_cap_bytes,
        resolved.limits.idle_ttl,
        resolved.limits.max_pending_pastes_per_stream,
        resolved.limits.max_pending_groups_per_stream,
        resolved.limits.max_sessions,
    );

    // The in-agent session manager owns PTYs + scrollback + controller
    // state and MUST outlive any single hub connection. A transient
    // agent↔hub drop (hub redeploy, network blip, idle timeout) tears
    // down `run_session`, but the user's shells have to survive so a
    // reconnect REATTACHES them instead of spawning fresh duplicates and
    // leaking the originals (whose PTY reader tasks would otherwise keep
    // the shells alive forever, unreachable and un-GC'd). Created once
    // here, shared across every reconnect.
    let sessions = session::SessionManager::new(resolved.shell.clone(), resolved.limits);

    // Idle/exit sweeper: periodically drops sessions whose shells have
    // exited OR which have been detached longer than idle_ttl. Owned by
    // the process (not a single connection) so it keeps running — and
    // keeps the persistent session set bounded — across reconnects.
    {
        let gc_sessions = sessions.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await; // skip the immediate first tick
            loop {
                tick.tick().await;
                gc_sessions.gc_pass().await;
            }
        });
    }

    // Independent of the hub link: SSH keeps working while the hub is down.
    if let Some(ssh_cfg) = ssh_cfg {
        start_ssh(ssh_cfg, sessions.clone());
    }

    // TLS connectors are rebuilt on every reconnect so a replaced
    // `ca_path` / `hub_ca_path` is picked up without a restart.
    let mut backoff = RECONNECT_INITIAL;
    loop {
        let started = std::time::Instant::now();
        let result = run_once(resolved.clone(), sessions.clone()).await;
        let lasted = started.elapsed();
        match result {
            Ok(()) if lasted >= HEALTHY_SESSION => {
                info!(
                    "hub closed connection cleanly after {:?}; reconnecting",
                    lasted
                );
                backoff = RECONNECT_INITIAL;
                sleep(Duration::from_millis(250)).await;
            }
            Ok(()) => {
                warn!(
                    "hub closed connection cleanly after only {:?} (likely rejection); backoff {:?}",
                    lasted, backoff
                );
                sleep(backoff).await;
                backoff = (backoff * 2).min(RECONNECT_MAX);
            }
            Err(e) => {
                warn!(
                    error = format!("{e:#}"),
                    "connection failed; backoff {:?}", backoff
                );
                sleep(backoff).await;
                backoff = (backoff * 2).min(RECONNECT_MAX);
            }
        }
    }
}

pub(crate) struct ResolvedConfig {
    pub hub: String,
    /// Outer-TLS server name for `wss://` hubs.
    pub server_name: String,
    pub shell: String,
    pub limits: Limits,
    pub tunnel_token_file: Option<String>,
    pub tunnel_auth_header: String,
    pub tunnel_auth_scheme: String,
    /// In-memory cache of the perimeter token + its parsed expiry, so the
    /// WS dial path only re-reads `tunnel_token_file` when the token is
    /// near expiry rather than on every reconnect.
    pub tunnel_token_cache: std::sync::Mutex<Option<wsdial::CachedToken>>,
    /// Agent client cert chain (leaf first) loaded from `cert_path`,
    /// presented in the hub-link mTLS handshake.
    pub cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// Private key for the leaf cert (ML-DSA-87, PKCS#8).
    pub key: rustls::pki_types::PrivateKeyDer<'static>,
    /// Agent CA cert: sole trust anchor for the hub-link identity.
    pub ca_path: PathBuf,
    /// `wss://` only: CA(s) for the outer HTTPS cert. Default:
    /// webpki-roots.
    pub hub_ca_path: Option<PathBuf>,
}

pub(crate) fn is_ws_url(hub: &str) -> bool {
    hub.starts_with("ws://") || hub.starts_with("wss://")
}

/// Start the embedded SSH server. A broken `[ssh]` section is logged, not
/// fatal: the hub link matters more.
#[cfg(feature = "ssh")]
fn start_ssh(cfg: ConfigSsh, sessions: Arc<session::SessionManager>) {
    if let Err(e) = ssh::start(cfg, sessions) {
        tracing::error!(error = format!("{e:#}"), "ssh server not started");
    }
}

#[cfg(not(feature = "ssh"))]
fn start_ssh(cfg: ConfigSsh, _sessions: Arc<session::SessionManager>) {
    tracing::error!(
        bind = %cfg.bind,
        "agent.toml has [ssh], but this term-agent was built without SSH support; \
         install a term-agent-ssh-* release binary"
    );
}

fn load_roots(path: &Path, what: &str) -> Result<rustls::RootCertStore> {
    let pem = std::fs::read(path).with_context(|| format!("read {what} {}", path.display()))?;
    let certs = term_common::agent_pki::load_pem_cert_chain(&pem)
        .with_context(|| format!("parse {what} {}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .with_context(|| format!("install root from {}", path.display()))?;
    }
    Ok(roots)
}

/// Connector for the hub link itself: post-quantum-only policy
/// (`term_common::agent_tls`), the agent CA as the only trust anchor,
/// and the agent's client cert. Dial with [`HUB_TLS_NAME`].
pub(crate) fn build_link_connector(cfg: &ResolvedConfig) -> Result<tokio_rustls::TlsConnector> {
    build_link_connector_from(&cfg.ca_path, &cfg.cert_chain, &cfg.key)
}

fn build_link_connector_from(
    ca_path: &Path,
    cert_chain: &[rustls::pki_types::CertificateDer<'static>],
    key: &rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<tokio_rustls::TlsConnector> {
    let roots = load_roots(ca_path, "ca_path")?;
    let signer =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(key).context("load agent key")?;
    if signer
        .choose_scheme(&[rustls::SignatureScheme::ML_DSA_87])
        .is_none()
    {
        bail!(
            "agent key is not ML-DSA-87 (a pre-post-quantum cert?) — re-issue it with \
             `hub-admin issue-cert`"
        );
    }
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(agent_tls::provider())
        .with_protocol_versions(agent_tls::PROTOCOL_VERSIONS)
        .context("hub-link TLS protocol versions")?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain.to_vec(), key.clone_key())
        .context("install agent client cert (must be ML-DSA-87 — re-issue with hub-admin)")?;
    // The hub never resumes agent-link sessions; don't keep tickets.
    client_cfg.resumption = rustls::client::Resumption::disabled();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
}

/// Connector for the *outer* HTTPS hop of a `wss://` hub (perimeter or
/// the hub's browser listener). No client cert — authentication happens
/// in the inner hub-link TLS. Offers hybrid ML-KEM first but falls back
/// to classical key exchange, since the perimeter isn't ours (Microsoft
/// Dev Tunnels only negotiates X25519); confidentiality of the hub link
/// rests on the inner post-quantum session either way.
pub(crate) fn build_outer_connector(cfg: &ResolvedConfig) -> Result<tokio_rustls::TlsConnector> {
    let roots = match &cfg.hub_ca_path {
        Some(path) => load_roots(path, "hub_ca_path")?,
        None => rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("select safe TLS protocol versions")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
}

/// Default path for `agent.toml` when `TERM_AGENT_CONFIG` isn't set.
/// Linux:   `/etc/term-agent/agent.toml`
/// Windows: `%PROGRAMDATA%\term-agent\agent.toml`
///          (falls back to `C:\ProgramData\term-agent\agent.toml`)
fn default_config_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = std::env::var_os("PROGRAMDATA") {
            return PathBuf::from(p).join("term-agent").join("agent.toml");
        }
        PathBuf::from(r"C:\ProgramData\term-agent\agent.toml")
    }
    #[cfg(unix)]
    {
        PathBuf::from("/etc/term-agent/agent.toml")
    }
}

/// Fallback shell when `agent.toml` doesn't set `shell` and `$SHELL`
/// isn't in the environment. On Windows we prefer `%ComSpec%` so we
/// pick up custom shells configured by the user, falling back to the
/// well-known `cmd.exe` location.
fn default_shell() -> String {
    #[cfg(windows)]
    {
        if let Some(c) = std::env::var_os("ComSpec") {
            return c.to_string_lossy().into_owned();
        }
        r"C:\Windows\System32\cmd.exe".into()
    }
    #[cfg(unix)]
    {
        "/bin/sh".into()
    }
}

async fn run_once(cfg: Arc<ResolvedConfig>, sessions: Arc<session::SessionManager>) -> Result<()> {
    // WebSocket transport (through an HTTP/WS perimeter such as a Dev
    // Tunnel) when `hub` is a ws[s] URL; raw TCP to `host:port`
    // otherwise. Either way the hub link is the same mTLS session.
    if is_ws_url(&cfg.hub) {
        return wsdial::run_ws(cfg, sessions).await;
    }

    let link = build_link_connector(&cfg)?;
    debug!("dialing {}", cfg.hub);
    let tcp = TcpStream::connect(&cfg.hub)
        .await
        .with_context(|| format!("dial {}", cfg.hub))?;
    tcp.set_nodelay(true).ok();
    let tls = connect_link(&link, tcp).await?;
    let (r, w) = tokio::io::split(tls);
    run_session(sessions, ByteStreamRecv(r), ByteStreamSend(w)).await
}

/// Run the hub-link mTLS handshake over `io` (TCP, or the WebSocket
/// byte stream), bounded by `agent_tls::HANDSHAKE_TIMEOUT`.
pub(crate) async fn connect_link<IO>(
    link: &tokio_rustls::TlsConnector,
    io: IO,
) -> Result<tokio_rustls::client::TlsStream<IO>>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let sn = ServerName::try_from(HUB_TLS_NAME).context("HUB_TLS_NAME")?;
    let tls = timeout(agent_tls::HANDSHAKE_TIMEOUT, link.connect(sn, io))
        .await
        .map_err(|_| anyhow!("hub-link tls handshake timeout"))?
        .context("hub-link tls handshake")?;
    let (_, sess) = tls.get_ref();
    info!(
        kx = ?sess.negotiated_key_exchange_group().map(|g| g.name()),
        suite = ?sess.negotiated_cipher_suite().map(|s| s.suite()),
        "hub link established"
    );
    Ok(tls)
}

/// Run the agent mux over the hub-link byte stream. `reader`/`writer`
/// come from whichever transport [`run_once`] / [`wsdial::run_ws`]
/// selected.
pub(crate) async fn run_session<FR, FW>(
    sessions: Arc<session::SessionManager>,
    mut reader: FR,
    mut writer: FW,
) -> Result<()>
where
    FR: FrameRecv + Send,
    FW: FrameSend + Send + 'static,
{
    // Build writer mpsc + spawn writer task.
    //
    // The agent → hub writer is split into hi/lo priority halves so a
    // long download (1 MiB DownloadChunk frames) can't queue ahead of
    // interactive PTY Data or control frames. Routing is by frame type
    // — see `send_frame_to_hub`. Byte budgets mirror the hub side.
    let (write_tx, mut write_rx) = prio_channel(WRITE_HI_BYTES, WRITE_LO_BYTES);
    let writer_task = tokio::spawn(async move {
        while let Some(bytes) = write_rx.recv().await {
            if writer.send(bytes).await.is_err() {
                break;
            }
        }
        writer.close().await;
    });

    // Send Hello (version-only payload; auth is at the transport layer).
    let hello = HelloPayload {
        version: HELLO_VERSION,
    };
    let hello_bytes = serde_json::to_vec(&hello).context("serialize hello")?;
    send_frame_to_hub(&write_tx, Frame::hello(hello_bytes))
        .await
        .map_err(|_| anyhow!("writer closed before hello"))?;

    // The in-agent session manager (`sessions`) is owned by `main` and
    // shared across reconnects, so sessions survive a transient hub
    // disconnect. The idle/exit GC sweeper lives there too.

    // Per-stream registry. Each stream gets a priority channel so
    // interactive Data/Resize never sit behind 1 MiB PasteChunks.
    let streams: Arc<Mutex<HashMap<u32, ItemPrioTx<Body>>>> = Arc::new(Mutex::new(HashMap::new()));

    // Pinger.
    let ping_writer = write_tx.clone();
    let pinger = tokio::spawn(async move {
        let mut tick = tokio::time::interval(PING_INTERVAL);
        tick.tick().await; // skip the immediate first tick
        loop {
            tick.tick().await;
            if send_frame_to_hub(&ping_writer, Frame::ping(vec![]))
                .await
                .is_err()
            {
                return;
            }
        }
    });

    // Reader loop. Returns on any unrecoverable error.
    let read_result: Result<()> = async {
        loop {
            let f = match timeout(IDLE_DEADLINE, reader.recv()).await {
                Ok(Ok(Some((f, _)))) => f,
                Ok(Ok(None))    => return Ok(()),
                Ok(Err(e))      => return Err(e.into()),
                Err(_)          => bail!("idle timeout (>{IDLE_DEADLINE:?})"),
            };
            match (f.stream_id, f.body) {
                (0, Body::Ping(p))  => { let _ = send_frame_to_hub(&write_tx, Frame::pong(p)).await; }
                (0, Body::Pong(_))  => {}
                (0, Body::Hello(_)) => bail!("hub sent hello (protocol error)"),
                (0, Body::ListSessions { request_id }) => {
                    let sessions = sessions.clone();
                    let writer = write_tx.clone();
                    tokio::spawn(async move {
                        let json = build_session_list_json(&sessions).await;
                        let _ = send_frame_to_hub(
                            &writer, Frame::session_list(request_id, json),
                        ).await;
                    });
                }
                (0, Body::KillSession { request_id, session_id }) => {
                    let sessions = sessions.clone();
                    let writer = write_tx.clone();
                    tokio::spawn(async move {
                        let killed = match sessions.remove(&session_id).await {
                            Some(s) => { s.kill().await; true }
                            None    => false,
                        };
                        let status = if killed {
                            term_common::frame::KILL_STATUS_OK
                        } else {
                            term_common::frame::KILL_STATUS_NOT_FOUND
                        };
                        info!(session = %session_id, killed, "kill_session ack");
                        let _ = send_frame_to_hub(
                            &writer, Frame::kill_session_ack(request_id, status),
                        ).await;
                    });
                }
                (0, _)              => bail!("unexpected control-stream frame"),
                (sid, Body::Open { .. }) if sid >= session::LOCAL_ATTACH_BASE => {
                    // Reserved for the agent's own (SSH) attachments.
                    warn!(sid, "hub opened a stream in the agent-local id range; refusing it");
                    let _ = send_frame_to_hub(&write_tx, Frame::close(sid)).await;
                }
                (sid, Body::Open { session_id, initial_size }) => {
                    // Spawn a per-stream task that attaches to (or
                    // spawns) the session and pumps frames.
                    let (s_tx, s_rx) = item_prio_channel::<Body>(STREAM_HI_CAP, STREAM_LO_CAP);
                    streams.lock().await.insert(sid, s_tx);
                    let sessions = sessions.clone();
                    let writer = write_tx.clone();
                    let streams = streams.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_session_stream(
                            sessions, sid, session_id.clone(), initial_size, s_rx, writer.clone()
                        ).await {
                            warn!(stream_id = sid, session = %session_id, error = %e, "session ended with error");
                        }
                        // Best-effort: tell hub the stream is done and
                        // remove ourselves from the registry.
                        let _ = send_frame_to_hub(&writer, Frame::close(sid)).await;
                        streams.lock().await.remove(&sid);
                    });
                }
                (sid, body) => {
                    // Route by body type: bulk paste chunks go through
                    // the lo channel; everything else (Data, Resize,
                    // Close) takes the hi channel so keystrokes are
                    // never blocked by an in-flight large paste.
                    let half_lo = matches!(body,
                        Body::PasteBegin { .. } |
                        Body::PasteChunk { .. } |
                        Body::PasteEnd   { .. });
                    let tx = { streams.lock().await.get(&sid).cloned() };
                    if let Some(tx) = tx {
                        let ch = if half_lo { &tx.lo } else { &tx.hi };
                        // Non-blocking: a single stuck stream (e.g. PTY
                        // input backpressure from a program not reading
                        // stdin) must NOT block this shared reader and thus
                        // every other stream + control frame (Ping/Pong,
                        // admin RPCs) on the agent link. On overflow reset
                        // just this stream; the browser reconnects and
                        // replays scrollback.
                        if let Err(e) = ch.try_send(body) {
                            use tokio::sync::mpsc::error::TrySendError;
                            if matches!(e, TrySendError::Full(_)) {
                                warn!(sid, "stream input backlogged; resetting it (head-of-line guard)");
                            }
                            // Drop our sender so the per-stream task observes
                            // EOF on its input channel and winds down (detach
                            // + Close to hub). Its keystroke/Data writes to the
                            // PTY are non-blocking (Session::write_input_from
                            // drops input when a program has stopped reading
                            // stdin), so a flood can't park the task mid-write —
                            // the wind-down is prompt, not deferred until the
                            // PTY drains.
                            streams.lock().await.remove(&sid);
                        }
                    } else {
                        debug!(sid, "frame for unknown stream; ignoring");
                    }
                }
            }
        }
    }
    .await;

    // Tear down everything for THIS connection. Note we intentionally do
    // NOT touch `sessions`: the shells outlive the connection so a
    // reconnect reattaches them. Clearing the per-stream registry drops
    // the per-stream senders, so each per-stream task ends and detaches
    // its stream from its session (the session itself stays alive).
    streams.lock().await.clear();
    pinger.abort();
    drop(write_tx);
    let _ = writer_task.await;

    read_result
}

/// One paste that is mid-transfer. Lives inside the per-stream task.
struct PendingPaste {
    file: fs::File,
    path: PathBuf,
    total_size: u64,
    written: u64,
    group_id: u32,
}

/// One paste group that is mid-transfer: the set of `group_size` files
/// the browser is currently uploading as one logical paste action.
/// Finished paths are buffered here until all `group_size` pastes
/// complete, then injected into the PTY in one bracketed-paste block.
struct PendingGroup {
    group_size: u32,
    finished: Vec<PathBuf>,
    /// Sum of `total_size` declared by every PasteBegin in this group.
    /// Bounded by `MAX_PASTE_TOTAL_BYTES`: a single paste action cannot
    /// claim more than 4 GiB of aggregate file bytes, even split across
    /// many files.
    total_declared: u64,
}

/// Per-stream task: attach to the session, replay scrollback, pump
/// frames in both directions. The PTY, OSC scanner, scrollback, and
/// download stream all live inside the shared [`session::Session`] —
/// this function only handles wire-side concerns (paste uploads,
/// controller frames, broadcast → writer fan-out for THIS stream's
/// sid).
async fn run_session_stream(
    sessions: Arc<session::SessionManager>,
    sid: u32,
    session_id: String,
    initial_size: (u16, u16),
    mut rx: ItemPrioRx<Body>,
    writer: PrioTx,
) -> Result<()> {
    // Look up or spawn the underlying session. A failure here is almost
    // always the per-agent session cap; surface it to the browser as a
    // one-line message on the stream, then close cleanly rather than
    // logging it as an unexpected error and reconnect-looping silently.
    let session = match sessions.lookup_or_spawn(&session_id, initial_size).await {
        Ok(s) => s,
        Err(e) => {
            warn!(stream_id = sid, session = %session_id, error = %e,
                  "refusing to open session");
            let _ = send_frame_to_hub(
                &writer,
                Frame::data(sid, format!("\r\nterm-agent: {e}\r\n").into_bytes()),
            )
            .await;
            return Ok(());
        }
    };
    let attach = session.attach(sid, initial_size).await;
    info!(stream_id = sid, session = %session_id,
          became_controller = attach.became_controller,
          "attached to session");

    // Replay scrollback as Data frames before live output resumes. Cap
    // each frame at MAX_DATA_LEN so the wire is well-formed.
    for chunk in attach.scrollback.chunks(MAX_DATA_LEN as usize) {
        if send_frame_to_hub(&writer, Frame::data(sid, chunk.to_vec()))
            .await
            .is_err()
        {
            // Writer gone (connection tearing down). Stop replaying, but
            // do NOT early-return: we must still reach `session.detach(sid)`
            // below. With the session manager now persistent across
            // reconnects, an early return here would leak this stream in
            // the session's `attached` set (and possibly leave it as a
            // stale controller, wedging control hand-off). Falling through
            // to the select! is safe — the dead writer makes `outbound`
            // return immediately, which completes the select! and runs
            // detach + cleanup.
            break;
        }
    }
    // Tell this browser who the current controller is, in *its own*
    // reference frame (it doesn't know its hub-allocated sid).
    let initial_status = match attach.current_controller {
        None => CONTROLLER_STATUS_NONE,
        Some(c) if c == sid => CONTROLLER_STATUS_SELF,
        _ => CONTROLLER_STATUS_OTHER,
    };
    let _ = send_frame_to_hub(&writer, Frame::controller_changed(sid, initial_status)).await;

    // Per-stream paste state (PasteBegin/Chunk/End handlers buffer
    // chunks here; on PasteEnd the path is typed into the shared PTY
    // via session.write_internal()).
    let pending_pastes: Arc<tokio::sync::Mutex<HashMap<u32, PendingPaste>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let pending_groups: Arc<tokio::sync::Mutex<HashMap<u32, PendingGroup>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    // Outbound: forward session events to our writer. Terminal/control
    // events and download events ride two separate broadcast channels
    // (downloads are kept off the 1024-deep terminal channel so their
    // 1 MiB chunks can't balloon a stalled subscriber's retained memory).
    let outbound = {
        let writer = writer.clone();
        let mut event_rx = attach.event_rx;
        let mut download_rx = attach.download_rx;
        async move {
            use session::{DownloadEvent, SessionEvent};
            use tokio::sync::broadcast::error::RecvError;
            loop {
                tokio::select! {
                    ev = event_rx.recv() => match ev {
                        Ok(SessionEvent::Data(bytes)) => {
                            for chunk in bytes.chunks(MAX_DATA_LEN as usize) {
                                if send_frame_to_hub(&writer, Frame::data(sid, chunk.to_vec()))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                        Ok(SessionEvent::ControllerChanged { controller }) => {
                            let status = if controller
                                == term_common::frame::CONTROLLER_NONE_STREAM_ID
                            {
                                CONTROLLER_STATUS_NONE
                            } else if controller == sid {
                                CONTROLLER_STATUS_SELF
                            } else {
                                CONTROLLER_STATUS_OTHER
                            };
                            if send_frame_to_hub(&writer, Frame::controller_changed(sid, status))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Ok(SessionEvent::Closed) => {
                            // Flush any download frames already queued — e.g. a
                            // DownloadEnd for a transfer that finished at the
                            // same instant the shell exited — before tearing the
                            // stream down. The terminal/control and download
                            // channels are separate, so without this drain the
                            // Close could race ahead of a ready DownloadEnd on
                            // the other channel and the browser would never see
                            // it (a fully-received file that never saves).
                            loop {
                                match download_rx.try_recv() {
                                    Ok(DownloadEvent::Begin {
                                        id,
                                        total_size,
                                        name,
                                    }) => {
                                        let _ = send_frame_to_hub(
                                            &writer,
                                            Frame::download_begin(sid, id, total_size, name),
                                        )
                                        .await;
                                    }
                                    Ok(DownloadEvent::Chunk { id, bytes }) => {
                                        let encoded = term_common::frame::encode_download_chunk(
                                            sid, id, &bytes,
                                        );
                                        let _ = writer.lo.send(encoded).await;
                                    }
                                    Ok(DownloadEvent::End { id, status }) => {
                                        let _ = send_frame_to_hub(
                                            &writer,
                                            Frame::download_end(sid, id, status),
                                        )
                                        .await;
                                    }
                                    // Empty / Closed / Lagged: nothing (more)
                                    // readily flushable — stop and tear down.
                                    Err(_) => break,
                                }
                            }
                            let _ = send_frame_to_hub(&writer, Frame::close(sid)).await;
                            return;
                        }
                        Err(RecvError::Lagged(n)) => {
                            warn!(stream_id = sid, lagged = n, "terminal broadcast lagged");
                        }
                        Err(RecvError::Closed) => return,
                    },
                    dl = download_rx.recv() => match dl {
                        Ok(DownloadEvent::Begin { id, total_size, name }) => {
                            if send_frame_to_hub(
                                &writer,
                                Frame::download_begin(sid, id, total_size, name),
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                        }
                        Ok(DownloadEvent::Chunk { id, bytes }) => {
                            // Encode straight from the shared Arc (all three
                            // download frame types route to the lo half, so
                            // bypassing send_frame_to_hub here keeps ordering)
                            // — avoids the extra 1 MiB Vec clone Frame would
                            // force on this per-stream fan-out.
                            let encoded =
                                term_common::frame::encode_download_chunk(sid, id, &bytes);
                            if writer.lo.send(encoded).await.is_err() {
                                return;
                            }
                        }
                        Ok(DownloadEvent::End { id, status }) => {
                            if send_frame_to_hub(&writer, Frame::download_end(sid, id, status))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(RecvError::Lagged(n)) => {
                            warn!(stream_id = sid, lagged = n,
                                  "download broadcast lagged; client will see a short download and discard it");
                        }
                        Err(RecvError::Closed) => return,
                    },
                }
            }
        }
    };

    // Inbound: forward rx frames to the session.
    let inbound = {
        let session = session.clone();
        let pending_pastes = pending_pastes.clone();
        let pending_groups = pending_groups.clone();
        let writer = writer.clone();
        let limits = sessions.limits;
        async move {
            while let Some(body) = rx.recv().await {
                match body {
                    Body::Data(b) => session.write_input_from(sid, &b).await,
                    Body::Resize { rows, cols } => session.resize_for(sid, rows, cols).await,
                    Body::AcquireControl => {
                        session.acquire_control(sid).await;
                    }
                    Body::ReleaseControl => {
                        session.release_control(sid).await;
                    }
                    Body::TakeControl => {
                        session.take_control(sid).await;
                    }
                    Body::PasteBegin {
                        paste_id,
                        total_size,
                        group_id,
                        group_size,
                        name,
                    } => {
                        // Pasting saves a file and types its path into
                        // the shared PTY — an input action. Gate it on
                        // the control lease like keystrokes/resize;
                        // viewers get a PasteReject instead of silently
                        // injecting into the controller's shell.
                        if session.is_controller(sid).await {
                            handle_paste_begin(
                                sid,
                                paste_id,
                                total_size,
                                group_id,
                                group_size,
                                name,
                                &pending_pastes,
                                &pending_groups,
                                &writer,
                                limits,
                            )
                            .await;
                        } else {
                            send_paste_reject(&writer, sid, paste_id, PASTE_REJECT_NOT_CONTROLLER)
                                .await;
                        }
                    }
                    Body::PasteChunk { paste_id, bytes } => {
                        handle_paste_chunk(sid, paste_id, &bytes, &pending_pastes, &writer).await;
                    }
                    Body::PasteEnd { paste_id, status } => {
                        handle_paste_end(
                            sid,
                            paste_id,
                            status,
                            &pending_pastes,
                            &pending_groups,
                            &session,
                            &writer,
                        )
                        .await;
                    }
                    Body::Close => break,
                    _ => debug!("ignored body on session stream"),
                }
            }
        }
    };

    tokio::select! {
        _ = outbound => {}
        _ = inbound  => {}
    }

    // Detach (releases controller slot if we held it; broadcasts
    // ControllerChanged(none) to the remaining viewers).
    session.detach(sid).await;

    // Clean up any in-flight pastes for this stream.
    {
        let mut pp = pending_pastes.lock().await;
        for (_, p) in pp.drain() {
            let _ = fs::remove_file(&p.path).await;
        }
    }
    {
        let mut pg = pending_groups.lock().await;
        for (_, g) in pg.drain() {
            for path in g.finished {
                let _ = fs::remove_file(&path).await;
            }
        }
    }

    Ok(())
}

/// Send a frame to the hub via the priority writer, routing by frame
/// type: bulk Paste and Download frames go through `lo` so they never
/// queue ahead of interactive PTY Data or control frames. All three of
/// {DownloadBegin, DownloadChunk, DownloadEnd} **must** ride the same
/// half — otherwise a small DownloadEnd in `hi` could overtake a
/// 1 MiB DownloadChunk waiting in `lo` and arrive at the browser
/// before the chunk it terminates, which the browser then drops as a
/// truncated transfer. Same reasoning for PasteBegin/Chunk/End on the
/// hub→agent side. Mirrors `hub/src/agent_link.rs::AgentLink::send_frame`.
async fn send_frame_to_hub(w: &PrioTx, f: Frame) -> Result<(), Vec<u8>> {
    let half = match f.ty() {
        FrameType::DownloadBegin | FrameType::DownloadChunk | FrameType::DownloadEnd => &w.lo,
        _ => &w.hi,
    };
    half.send(f.encode()).await
}

/// Build the JSON payload the agent sends in a `SessionList` response.
/// Walks every live session, snapshots its current attached count +
/// idle time + controller presence, returns the same JSON shape the
/// hub forwards to the browser.
async fn build_session_list_json(sessions: &Arc<session::SessionManager>) -> Vec<u8> {
    use serde::Serialize;

    #[derive(Serialize)]
    struct Info {
        id: String,
        idle_secs: u64,
        age_ms: u64,
        attached: usize,
        has_controller: bool,
    }
    #[derive(Serialize)]
    struct Envelope {
        sessions: Vec<Info>,
    }

    let now = std::time::Instant::now();
    let live = sessions.list().await;
    let mut out = Vec::with_capacity(live.len());
    for s in live {
        out.push(Info {
            id: s.id.clone(),
            idle_secs: now
                .saturating_duration_since(s.last_attached_at().await)
                .as_secs(),
            age_ms: u64::try_from(now.saturating_duration_since(s.created_at).as_millis())
                .unwrap_or(u64::MAX),
            attached: s.attached_count().await,
            has_controller: s.controller().await.is_some(),
        });
    }
    serde_json::to_vec(&Envelope { sessions: out })
        .unwrap_or_else(|_| br#"{"sessions":[]}"#.to_vec())
}

/// Send a PasteReject(paste_id, reason) frame back to the hub on this
/// stream. Best-effort: silent failure on a closed writer is fine
/// because the stream is dying anyway.
async fn send_paste_reject(writer: &PrioTx, sid: u32, paste_id: u32, reason: u8) {
    let _ = send_frame_to_hub(writer, Frame::paste_reject(sid, paste_id, reason)).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_paste_begin(
    sid: u32,
    paste_id: u32,
    total_size: u64,
    group_id: u32,
    group_size: u32,
    name: String,
    pending_pastes: &tokio::sync::Mutex<HashMap<u32, PendingPaste>>,
    pending_groups: &tokio::sync::Mutex<HashMap<u32, PendingGroup>>,
    writer: &PrioTx,
    limits: Limits,
) {
    let mut pp = pending_pastes.lock().await;
    if pp.len() >= limits.max_pending_pastes_per_stream {
        warn!(
            stream_id = sid,
            paste_id, "too many concurrent pastes; rejecting"
        );
        drop(pp);
        send_paste_reject(writer, sid, paste_id, PASTE_REJECT_REGISTRY_FULL).await;
        return;
    }
    if pp.contains_key(&paste_id) {
        warn!(stream_id = sid, paste_id, "duplicate paste_id; rejecting");
        drop(pp);
        send_paste_reject(writer, sid, paste_id, PASTE_REJECT_DUPLICATE_PASTE).await;
        return;
    }
    // Reserve / extend the group slot, enforcing the per-group
    // aggregate cap. If the group already exists and adding total_size
    // would push past MAX_PASTE_TOTAL_BYTES, reject this Begin and
    // cancel the whole group.
    {
        let mut pg = pending_groups.lock().await;
        if let Some(g) = pg.get_mut(&group_id) {
            if g.total_declared.saturating_add(total_size) > MAX_PASTE_TOTAL_BYTES {
                warn!(
                    stream_id = sid,
                    paste_id,
                    group_id,
                    declared = g.total_declared,
                    adding = total_size,
                    "group aggregate would exceed 4 GiB; rejecting and cancelling group"
                );
                let to_drop = pg.remove(&group_id).unwrap().finished;
                drop(pg);
                drop(pp);
                for path in to_drop {
                    let _ = fs::remove_file(&path).await;
                }
                send_paste_reject(writer, sid, paste_id, PASTE_REJECT_GROUP_OVERSIZE).await;
                return;
            }
            g.total_declared = g.total_declared.saturating_add(total_size);
        } else {
            if pg.len() >= limits.max_pending_groups_per_stream {
                warn!(
                    stream_id = sid,
                    group_id, "too many concurrent paste groups; rejecting begin"
                );
                drop(pg);
                drop(pp);
                send_paste_reject(writer, sid, paste_id, PASTE_REJECT_REGISTRY_FULL).await;
                return;
            }
            if total_size > MAX_PASTE_TOTAL_BYTES {
                warn!(
                    stream_id = sid,
                    paste_id, total_size, "single file exceeds 4 GiB; rejecting"
                );
                drop(pg);
                drop(pp);
                send_paste_reject(writer, sid, paste_id, PASTE_REJECT_GROUP_OVERSIZE).await;
                return;
            }
            pg.insert(
                group_id,
                PendingGroup {
                    group_size,
                    finished: Vec::new(),
                    total_declared: total_size,
                },
            );
        }
    }
    match open_paste_file(&name).await {
        Ok((file, path)) => {
            info!(
                stream_id = sid, paste_id,
                name = %name, total_size, group_id, group_size,
                path = %path.display(),
                "paste begin"
            );
            pp.insert(
                paste_id,
                PendingPaste {
                    file,
                    path,
                    total_size,
                    written: 0,
                    group_id,
                },
            );
        }
        Err(e) => {
            warn!(error = %e, "paste begin: open file failed");
            // Roll back the group bookkeeping we just did.
            {
                let mut pg = pending_groups.lock().await;
                if let Some(g) = pg.get_mut(&group_id) {
                    g.total_declared = g.total_declared.saturating_sub(total_size);
                }
            }
            drop(pp);
            send_paste_reject(writer, sid, paste_id, PASTE_REJECT_OPEN_FAILED).await;
        }
    }
}

async fn handle_paste_chunk(
    sid: u32,
    paste_id: u32,
    bytes: &[u8],
    pending_pastes: &tokio::sync::Mutex<HashMap<u32, PendingPaste>>,
    writer: &PrioTx,
) {
    let mut pp = pending_pastes.lock().await;
    let Some(p) = pp.get_mut(&paste_id) else {
        debug!(stream_id = sid, paste_id, "chunk for unknown paste_id");
        return;
    };
    if p.written.saturating_add(bytes.len() as u64) > p.total_size {
        warn!(
            stream_id = sid,
            paste_id, "chunk exceeds total_size; cancelling paste"
        );
        if let Some(p) = pp.remove(&paste_id) {
            drop(pp);
            let _ = fs::remove_file(&p.path).await;
            send_paste_reject(writer, sid, paste_id, PASTE_REJECT_SIZE_MISMATCH).await;
        }
        return;
    }
    if let Err(e) = p.file.write_all(bytes).await {
        warn!(error = %e, "chunk write failed; cancelling paste");
        if let Some(p) = pp.remove(&paste_id) {
            drop(pp);
            let _ = fs::remove_file(&p.path).await;
            send_paste_reject(writer, sid, paste_id, PASTE_REJECT_WRITE_FAILED).await;
        }
        return;
    }
    p.written += bytes.len() as u64;
}

#[allow(clippy::too_many_arguments)]
async fn handle_paste_end(
    sid: u32,
    paste_id: u32,
    status: u8,
    pending_pastes: &tokio::sync::Mutex<HashMap<u32, PendingPaste>>,
    pending_groups: &tokio::sync::Mutex<HashMap<u32, PendingGroup>>,
    session: &Arc<session::Session>,
    writer: &PrioTx,
) {
    let mut pp = pending_pastes.lock().await;
    let Some(mut p) = pp.remove(&paste_id) else {
        debug!(stream_id = sid, paste_id, "end for unknown paste_id");
        return;
    };
    let group_id = p.group_id;
    drop(pp); // release before any await

    if status == PASTE_STATUS_CANCEL {
        let _ = fs::remove_file(&p.path).await;
        info!(stream_id = sid, paste_id, "paste cancelled");
        // Cancel implicitly drops the whole group: the browser is
        // unlikely to commit some files while cancelling others, and
        // even if it does, we'd rather inject nothing than a partial
        // batch. Wipe whatever already-finished paths this group had.
        let removed = pending_groups.lock().await.remove(&group_id);
        if let Some(g) = removed {
            for path in g.finished {
                let _ = fs::remove_file(&path).await;
            }
        }
        return;
    }
    // PASTE_STATUS_OK
    if p.written != p.total_size {
        warn!(
            stream_id = sid,
            paste_id,
            written = p.written,
            expected = p.total_size,
            "paste size mismatch; dropping"
        );
        let _ = fs::remove_file(&p.path).await;
        send_paste_reject(writer, sid, paste_id, PASTE_REJECT_SIZE_MISMATCH).await;
        // Treat as group cancel for the same reason as above.
        let removed = pending_groups.lock().await.remove(&group_id);
        if let Some(g) = removed {
            for path in g.finished {
                let _ = fs::remove_file(&path).await;
            }
        }
        return;
    }
    if let Err(e) = p.file.flush().await {
        warn!(error = %e, "paste flush failed");
    }
    drop(p.file);
    info!(stream_id = sid, paste_id, path = %p.path.display(), "paste committed");

    // Stage this path into its group; if the group is now full, drain
    // and inject in one bracketed-paste block.
    let to_inject: Option<Vec<PathBuf>> = {
        let mut pg = pending_groups.lock().await;
        if let Some(g) = pg.get_mut(&group_id) {
            g.finished.push(p.path);
            if g.finished.len() as u32 >= g.group_size {
                let g = pg.remove(&group_id).unwrap();
                Some(g.finished)
            } else {
                None
            }
        } else {
            // Shouldn't happen — handle_paste_begin would have created
            // the group. Be conservative and inject this one path
            // standalone rather than leaking it.
            Some(vec![p.path])
        }
    };

    if let Some(paths) = to_inject {
        inject_paste_paths(sid, paths, session).await;
    }
}

/// Inject the just-pasted file paths into the shared PTY. How depends
/// on `session.paste_style`:
///
/// - **Bracketed** (`bash`, `zsh`, `pwsh`+PSReadLine, vim, …): wrap
///   in `ESC[200~ … ESC[201~` so the shell knows it's literal text
///   and doesn't expand globs or run readline bindings on it.
/// - **Plain** (`cmd.exe`): space-separate; double-quote paths that
///   contain spaces. cmd.exe doesn't understand bracketed paste —
///   it would just display `^[[200~` and friends as literal chars.
///
/// In both cases the resulting line is written to the shared PTY via
/// the Session, so all attached viewers see the typed paths.
async fn inject_paste_paths(sid: u32, paths: Vec<PathBuf>, session: &Arc<session::Session>) {
    // Belt to the PasteBegin suspenders: if control moved to a different
    // stream while this paste was uploading, don't type the paths into
    // someone else's PTY. Drop the now-orphaned tempfiles.
    if !session.is_controller(sid).await {
        warn!(
            stream_id = sid,
            "no longer controller at paste injection; dropping {} path(s)",
            paths.len(),
        );
        for p in &paths {
            let _ = fs::remove_file(p).await;
        }
        return;
    }
    let cap: usize = paths.iter().map(|p| p.as_os_str().len() + 3).sum::<usize>() + 16;
    let mut seq = Vec::with_capacity(cap);

    match session.paste_style {
        session::PasteStyle::Bracketed => {
            seq.extend_from_slice(b"\x1b[200~");
            for (i, p) in paths.iter().enumerate() {
                if i > 0 {
                    seq.push(b' ');
                }
                seq.extend_from_slice(p.as_os_str().as_encoded_bytes());
            }
            seq.extend_from_slice(b" \x1b[201~");
        }
        session::PasteStyle::Plain => {
            for (i, p) in paths.iter().enumerate() {
                if i > 0 {
                    seq.push(b' ');
                }
                let bytes = p.as_os_str().as_encoded_bytes();
                // Quote if the path contains whitespace so cmd.exe
                // treats it as a single arg. cmd.exe doesn't have a
                // good way to escape an embedded `"`; in practice
                // filenames don't contain it.
                if bytes.iter().any(|b| matches!(b, b' ' | b'\t')) {
                    seq.push(b'"');
                    seq.extend_from_slice(bytes);
                    seq.push(b'"');
                } else {
                    seq.extend_from_slice(bytes);
                }
            }
            // Trailing space so the user can keep typing without a
            // gap — matches the Bracketed branch's UX.
            seq.push(b' ');
        }
    }

    if let Err(e) = session.write_internal(&seq).await {
        warn!(stream_id = sid, error = %e, "pty write of pasted paths failed");
    }
}

/// Returns the path used for pasted screenshots (does NOT create it; use
/// [`ensure_paste_dir`]).
///
/// Per-platform:
///
/// - Unix: prefer `$XDG_RUNTIME_DIR/term-agent/paste` (systemd sets it
///   on a per-uid tmpfs that is wiped on session/service exit). If the
///   service runs as a system user with no XDG_RUNTIME_DIR, fall back
///   to `/tmp/term-agent-<euid>/paste`.
/// - Windows: use `%LOCALAPPDATA%\term-agent\paste` (per-user, ACL'd
///   to that user by the OS). Falls back to `%TEMP%\term-agent\paste`
///   when LOCALAPPDATA isn't set (uncommon — only Windows safe-mode /
///   broken profiles).
fn paste_root() -> &'static Path {
    static PASTE_ROOT: OnceLock<PathBuf> = OnceLock::new();
    PASTE_ROOT.get_or_init(|| {
        #[cfg(windows)]
        {
            if let Some(lad) = std::env::var_os("LOCALAPPDATA") {
                return PathBuf::from(lad).join("term-agent").join("paste");
            }
            if let Some(tmp) = std::env::var_os("TEMP") {
                return PathBuf::from(tmp).join("term-agent").join("paste");
            }
            PathBuf::from(r"C:\Windows\Temp\term-agent\paste")
        }
        #[cfg(unix)]
        {
            if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
                PathBuf::from(rt).join("term-agent").join("paste")
            } else {
                // SAFETY: geteuid() is documented as always successful.
                let uid = unsafe { libc::geteuid() };
                PathBuf::from(format!("/tmp/term-agent-{uid}")).join("paste")
            }
        }
    })
}

/// Create the paste dir (and its parent) idempotently with 0700, and
/// best-effort sweep any pasted files older than 1 hour. Returns an
/// error if the directory cannot be created or its permissions cannot
/// be enforced — better to fail the paste than to silently leak files
/// into a world-readable location.
///
/// On Windows we skip the explicit 0700 chmod: `%LOCALAPPDATA%` is
/// already per-user (ACL'd to the owning user + SYSTEM + Administrators
/// by default), and subdirectories inherit that ACL.
///
/// The hot path runs this every paste because `save_paste_file` cannot
/// assume the dir survived since the previous call (PrivateTmp, manual
/// wipes, etc). Cost on the steady-state happy path is one stat + one
/// chmod syscall, which is negligible compared to writing megabytes of
/// image bytes.
async fn ensure_paste_dir() -> Result<&'static Path> {
    let dir = paste_root();

    // For the /tmp/term-agent-<uid> fallback the parent path component
    // (/tmp/term-agent-<uid>) is owned by us; refuse to follow a symlink
    // there so a hostile local user who pre-creates the path cannot
    // redirect our writes. XDG_RUNTIME_DIR is per-uid and tmpfs-backed,
    // so the same defense is not necessary on that path. Windows
    // LOCALAPPDATA is per-user too, but we still reject reparse points
    // (junctions, symlinks) on the parent for the same belt-and-braces
    // reason.
    if let Some(parent) = dir.parent() {
        match std::fs::symlink_metadata(parent) {
            Ok(md) if md.file_type().is_symlink() => {
                bail!("paste parent {} is a symlink; refusing", parent.display());
            }
            Ok(md) if !md.file_type().is_dir() => {
                bail!(
                    "paste parent {} exists and is not a directory",
                    parent.display()
                );
            }
            _ => {} // missing-or-dir: fine, create_dir_all will handle it
        }
    }

    fs::create_dir_all(dir)
        .await
        .with_context(|| format!("create_dir_all {}", dir.display()))?;
    #[cfg(unix)]
    {
        // Re-apply perms unconditionally (umask may have left them
        // looser, or the dir may have been recreated by something else
        // with 0755).
        fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .await
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }

    // Best-effort: prune any pasted files older than 1 hour. Runs once
    // per save, but a single readdir/<N stats> is cheap and bounds long-
    // term accumulation without needing a background sweeper task.
    sweep_old_paste_files(dir).await;

    Ok(dir)
}

async fn sweep_old_paste_files(dir: &Path) {
    const TTL: Duration = Duration::from_secs(60 * 60);
    let mut rd = match fs::read_dir(dir).await {
        Ok(r) => r,
        Err(_) => return,
    };
    let now = SystemTime::now();
    loop {
        let entry = match rd.next_entry().await {
            Ok(Some(e)) => e,
            _ => return,
        };
        let name = entry.file_name();
        let name_s = match name.to_str() {
            Some(s) if s.starts_with("term-paste-") => s.to_owned(),
            _ => continue,
        };
        let md = match entry.metadata().await {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !md.is_file() {
            continue;
        }
        let mtime = match md.modified() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if now.duration_since(mtime).map(|d| d > TTL).unwrap_or(false) {
            let _ = fs::remove_file(dir.join(name_s)).await;
        }
    }
}

/// Sanitize a browser-supplied filename into something safe to drop in
/// the agent's paste dir and type into the PTY: take the basename only
/// (defeats `../foo` traversal), restrict to `[A-Za-z0-9._-]`, strip
/// leading dots/dashes, truncate to 200 bytes. Empty input or input
/// that collapses to nothing yields a generated `term-paste-<nanos>`
/// name with no extension.
fn sanitize_paste_name(input: &str) -> String {
    // file_name() strips any directory components and returns the last
    // component, so `../etc/passwd`, `/etc/passwd`, and `foo/bar.png`
    // all return their basename. Trailing slashes return None.
    let basename = std::path::Path::new(input)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let cleaned: String = basename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // Don't allow leading '.' (hidden file) or '-' (looks like a CLI
    // flag if pasted into a `cat`/`rm` invocation).
    let trimmed = cleaned.trim_start_matches(['.', '-']);
    let truncated: String = trimmed.chars().take(200).collect();
    if truncated.is_empty() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        format!("term-paste-{nanos:016x}")
    } else {
        truncated
    }
}

/// Split `"file.tar.gz"` into `("file.tar", "gz")`; `"foo"` into
/// `("foo", "")`; `".hidden"` into `(".hidden", "")`.
fn split_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, ext),
        _ => (name, ""),
    }
}

/// Open a fresh paste tempfile keyed off the (sanitized) `name`. Tries
/// `<name>` first, then `<stem>-1.<ext>`, `<stem>-2.<ext>`, ... up to
/// 1024 attempts; finally falls back to a nanos-suffixed name. The file
/// is opened with `O_EXCL | O_CREAT | O_WRONLY` at mode 0600.
async fn open_paste_file(name: &str) -> Result<(fs::File, PathBuf)> {
    let dir = ensure_paste_dir().await?;
    let base = sanitize_paste_name(name);
    let (stem, ext) = split_ext(&base);
    let stem = stem.to_owned();
    let ext = ext.to_owned();

    for i in 0..1024 {
        let candidate = if i == 0 {
            base.clone()
        } else if ext.is_empty() {
            format!("{stem}-{i}")
        } else {
            format!("{stem}-{i}.{ext}")
        };
        let path = dir.join(&candidate);

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        match opts.open(&path).await {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(anyhow!("creating {}: {e}", path.display())),
        }
    }
    // Fallback: nanos suffix essentially guarantees uniqueness.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let candidate = if ext.is_empty() {
        format!("{stem}-{nanos:016x}")
    } else {
        format!("{stem}-{nanos:016x}.{ext}")
    };
    let path = dir.join(&candidate);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let f = opts
        .open(&path)
        .await
        .with_context(|| format!("creating fallback paste file {}", path.display()))?;
    Ok((f, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use term_common::frame::{Body, Frame};
    use term_common::prio::prio_channel;

    /// Regression: DownloadBegin / DownloadChunk / DownloadEnd for one
    /// download must arrive at the hub in send order. Routing them
    /// through different priority halves (Begin/End → hi, Chunk → lo)
    /// causes the writer's biased select to drain End from hi before
    /// the still-queued Chunk in lo, so the browser sees Begin → End
    /// (with zero bytes received) and drops the entire download as
    /// truncated, then receives the Chunk for an already-finalized
    /// download_id and silently discards it. See agent/src/main.rs::
    /// send_frame_to_hub for the routing dispatch this test guards.
    #[tokio::test]
    async fn download_frames_preserve_order() {
        let (tx, mut rx) = prio_channel(1024 * 1024, 16 * 1024 * 1024);

        // A realistic large download: one ~200 KiB chunk in between a
        // small Begin and a 5-byte End. Without the same-half routing
        // fix this orders as Begin → End → Chunk.
        send_frame_to_hub(&tx, Frame::download_begin(1, 42, 200_000, "x.bin".into()))
            .await
            .unwrap();
        send_frame_to_hub(&tx, Frame::download_chunk(1, 42, vec![0u8; 200_000]))
            .await
            .unwrap();
        send_frame_to_hub(&tx, Frame::download_end(1, 42, 0))
            .await
            .unwrap();
        drop(tx);

        let mut types = Vec::new();
        while let Some(bytes) = rx.recv().await {
            // Re-parse so we don't depend on encode internals.
            let stream_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let ty_byte = bytes[4];
            let len = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
            let (ty, _) = Frame::validate_header(stream_id, ty_byte, len).unwrap();
            let payload = bytes[term_common::frame::HEADER_LEN..].to_vec();
            let f = Frame::from_payload(stream_id, ty, payload).unwrap();
            types.push(match f.body {
                Body::DownloadBegin { .. } => "Begin",
                Body::DownloadChunk { .. } => "Chunk",
                Body::DownloadEnd { .. } => "End",
                _ => "Other",
            });
        }
        assert_eq!(types, vec!["Begin", "Chunk", "End"]);
    }

    /// The session list carries each session's age so the browser can
    /// restore tabs in the order they were opened.
    #[cfg(unix)]
    #[tokio::test]
    async fn session_list_reports_age_in_creation_order() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let limits = Limits {
            scrollback_cap_bytes: 64 * 1024,
            idle_ttl: Duration::from_secs(3600),
            max_pending_pastes_per_stream: 4,
            max_pending_groups_per_stream: 4,
            max_sessions: 8,
        };
        let mgr = session::SessionManager::new("/bin/sh".into(), limits);
        // Ids sort opposite to creation order.
        mgr.lookup_or_spawn(&"zz-older".into(), (24, 80))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        mgr.lookup_or_spawn(&"aa-newer".into(), (24, 80))
            .await
            .unwrap();

        let list: serde_json::Value =
            serde_json::from_slice(&build_session_list_json(&mgr).await).unwrap();
        let age = |id: &str| {
            list["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == id)
                .unwrap()["age_ms"]
                .as_u64()
                .unwrap()
        };
        assert!(age("zz-older") >= age("aa-newer") + 20);

        for id in ["zz-older", "aa-newer"] {
            if let Some(s) = mgr.remove(&id.into()).await {
                s.kill().await;
            }
        }
    }
}
