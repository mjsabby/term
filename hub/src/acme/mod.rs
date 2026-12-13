//! Built-in ACME client for `tls = "acme"` (replaces rustls-acme).
//!
//! - **Keys:** the ACME account key and every certificate key are ECDSA
//!   P-384 (Let's Encrypt's recommendation); requests are signed ES384.
//!   Protocol code adapted from certupdater ([`protocol`]).
//! - **Validation:** TLS-ALPN-01 (RFC 8737), answered by the hub's own
//!   browser listener. [`AcmeAcceptor`] peeks at each ClientHello: one
//!   that offers only the `acme-tls/1` ALPN gets the self-signed challenge
//!   cert through a permissive TLS config (the CA's validator may not do
//!   post-quantum key exchange) and is closed right after the handshake —
//!   no HTTP is served on it. Everything else gets the browser config.
//! - **State:** `<data_dir>/acme/account.key` (PKCS#8 PEM) and one
//!   `<acme-server-host>.pem` (certificate key + chain) per ACME server,
//!   both 0600. A cached certificate is served immediately at startup.
//! - **Renewal:** when a third of the certificate's lifetime remains (or
//!   it doesn't cover `domain`); failures retry with exponential backoff.

pub mod http;
mod protocol;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, KeyPair, PKCS_ECDSA_P384_SHA384,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tracing::{error, info, warn};

use protocol::{AccountKey, Acme};

pub use http::HttpClient;

pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// ALPN protocol id of TLS-ALPN-01 validation handshakes (RFC 8737 §6.2).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

const ACCOUNT_KEY_FILE: &str = "account.key";
/// Deadline for one complete order (account → validation → issuance).
const ISSUE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Re-evaluate renewal at least this often (absorbs clock jumps).
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const RETRY_MIN: Duration = Duration::from_secs(5 * 60);
const RETRY_MAX: Duration = Duration::from_secs(6 * 60 * 60);
/// TLS handshake deadline on the browser listener.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What to obtain, from where.
pub struct Settings {
    pub directory_url: String,
    pub contact: Option<String>,
    pub domain: String,
    pub cache_dir: PathBuf,
    /// Trust anchors for the ACME server's HTTPS API.
    pub roots: rustls::RootCertStore,
}

impl Settings {
    /// `<cache_dir>/<acme server host[_port]>.pem`, so staging and
    /// production certificates never mix.
    fn cert_path(&self) -> PathBuf {
        let host = url::Url::parse(&self.directory_url)
            .ok()
            .map(|u| match (u.host_str(), u.port()) {
                (Some(h), Some(p)) => format!("{h}_{p}"),
                (Some(h), None) => h.to_string(),
                _ => "acme".into(),
            })
            .unwrap_or_else(|| "acme".into());
        let safe: String = host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.cache_dir.join(format!("{safe}.pem"))
    }
}

/// Serves the current certificate, or the TLS-ALPN-01 challenge
/// certificate for `acme-tls/1` handshakes.
#[derive(Debug, Default)]
pub struct AcmeResolver {
    cert: RwLock<Option<Arc<CertifiedKey>>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl AcmeResolver {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.cert.read().ok()?.clone()
    }

    fn set_cert(&self, ck: Arc<CertifiedKey>) {
        if let Ok(mut c) = self.cert.write() {
            *c = Some(ck);
        }
    }

    fn set_challenge(&self, domain: &str, ck: Arc<CertifiedKey>) {
        if let Ok(mut m) = self.challenges.write() {
            m.insert(domain.to_ascii_lowercase(), ck);
        }
    }

    fn clear_challenge(&self, domain: &str) {
        if let Ok(mut m) = self.challenges.write() {
            m.remove(&domain.to_ascii_lowercase());
        }
    }
}

impl ResolvesServerCert for AcmeResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if is_tls_alpn_challenge(&hello) {
            let name = hello.server_name()?.to_ascii_lowercase();
            return self.challenges.read().ok()?.get(&name).cloned();
        }
        self.current()
    }
}

/// A TLS-ALPN-01 validation handshake offers exactly `acme-tls/1`.
pub fn is_tls_alpn_challenge(hello: &ClientHello<'_>) -> bool {
    hello
        .alpn()
        .is_some_and(|mut alpn| alpn.next() == Some(ACME_TLS_ALPN) && alpn.next().is_none())
}

/// axum-server acceptor for the ACME browser listener (see module docs).
#[derive(Clone)]
pub struct AcmeAcceptor {
    browser: Arc<ServerConfig>,
    challenge: Arc<ServerConfig>,
}

impl AcmeAcceptor {
    pub fn new(browser: Arc<ServerConfig>, resolver: Arc<AcmeResolver>) -> Result<Self> {
        let mut challenge =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .context("ACME challenge TLS protocol versions")?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
        challenge.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        Ok(Self {
            browser,
            challenge: Arc::new(challenge),
        })
    }
}

impl<I, S> axum_server::accept::Accept<I, S> for AcmeAcceptor
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = tokio_rustls::server::TlsStream<I>;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let browser = self.browser.clone();
        let challenge = self.challenge.clone();
        Box::pin(async move {
            let handshake = async {
                let start = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await?;
                if is_tls_alpn_challenge(&start.client_hello()) {
                    let mut tls = start.into_stream(challenge).await?;
                    let _ = tls.shutdown().await;
                    return Err(io::Error::other("TLS-ALPN-01 validation handshake served"));
                }
                start.into_stream(browser).await
            };
            let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))??;
            Ok((tls, service))
        })
    }
}

/// Load (or create) the account key and any cached certificate, then
/// keep the certificate issued and renewed in the background.
pub fn start(settings: Settings, resolver: Arc<AcmeResolver>) -> Result<()> {
    std::fs::create_dir_all(&settings.cache_dir)
        .with_context(|| format!("create {}", settings.cache_dir.display()))?;
    let account = load_or_create_account(&settings.cache_dir)?;
    let cert_path = settings.cert_path();
    match std::fs::read(&cert_path) {
        Ok(pem) => match certified_key_from_pem(&pem) {
            Ok(ck) => {
                log_cert("loaded cached certificate", &ck);
                resolver.set_cert(ck);
            }
            Err(e) => warn!(path = %cert_path.display(), error = format!("{e:#}"),
                "acme: ignoring unusable cached certificate"),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            warn!(path = %cert_path.display(), error = %e, "acme: cannot read cached certificate")
        }
    }
    tokio::spawn(supervise(Arc::new(settings), resolver, Arc::new(account)));
    Ok(())
}

/// Keep [`manage`] running: a panic in it would otherwise end renewal
/// silently and let the certificate expire.
async fn supervise(settings: Arc<Settings>, resolver: Arc<AcmeResolver>, account: Arc<AccountKey>) {
    loop {
        let task = tokio::spawn(manage(settings.clone(), resolver.clone(), account.clone()));
        match task.await {
            Ok(()) => return,
            Err(e) => {
                error!(error = %e, "acme: renewal task crashed; restarting in {RETRY_MIN:?}");
                tokio::time::sleep(RETRY_MIN).await;
            }
        }
    }
}

async fn manage(settings: Arc<Settings>, resolver: Arc<AcmeResolver>, account: Arc<AccountKey>) {
    let mut backoff = RETRY_MIN;
    loop {
        let wait = resolver
            .current()
            .and_then(|ck| renew_in(&ck, &settings.domain, SystemTime::now()).ok())
            .unwrap_or(Duration::ZERO);
        if !wait.is_zero() {
            tokio::time::sleep(wait.min(CHECK_INTERVAL)).await;
            continue;
        }
        info!(domain = %settings.domain, directory = %settings.directory_url,
            "acme: ordering certificate (P-384, TLS-ALPN-01)");
        let result = tokio::time::timeout(ISSUE_TIMEOUT, issue(&settings, &resolver, &account))
            .await
            .unwrap_or_else(|_| Err(anyhow!("timed out after {ISSUE_TIMEOUT:?}")));
        match result {
            Ok((ck, pem)) => {
                let path = settings.cert_path();
                if let Err(e) = write_private(&path, pem.as_bytes()) {
                    // Still serve it; it will just be re-ordered after a restart.
                    error!(path = %path.display(), error = format!("{e:#}"),
                        "acme: could not cache the issued certificate");
                }
                log_cert("certificate issued", &ck);
                resolver.set_cert(ck);
                backoff = RETRY_MIN;
            }
            Err(e) => {
                error!(
                    error = format!("{e:#}"),
                    "acme: certificate order failed; retrying in {backoff:?}"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(RETRY_MAX);
            }
        }
    }
}

/// Run one order to completion. Returns the certificate and its PEM
/// (key + chain) for the cache.
async fn issue(
    settings: &Settings,
    resolver: &AcmeResolver,
    account: &AccountKey,
) -> Result<(Arc<CertifiedKey>, String)> {
    let http = HttpClient::new(settings.roots.clone())?;
    let mut acme = Acme::connect(http, &settings.directory_url, account).await?;
    acme.register(settings.contact.as_deref()).await?;
    let (order_url, order) = acme.new_order(&settings.domain).await?;
    for authz_url in &order.authorizations {
        let authz = acme.authorization(authz_url).await?;
        if authz.status == "valid" {
            continue;
        }
        let challenge = authz
            .tls_alpn_01()
            .ok_or_else(|| anyhow!("no tls-alpn-01 challenge offered for {}", authz.identifier))?;
        let cert = challenge_cert(
            &authz.identifier,
            &account.key_authorization(&challenge.token),
        )?;
        resolver.set_challenge(&authz.identifier, cert);
        let validated = acme.validate(authz_url, &challenge.url).await;
        resolver.clear_challenge(&authz.identifier);
        validated?;
    }

    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).context("generate P-384 cert key")?;
    let mut params = CertificateParams::new(vec![settings.domain.clone()])?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).context("build CSR")?;
    let cert_url = acme
        .finalize(&order_url, &order.finalize, csr.der())
        .await?;
    let chain = acme.certificate(&cert_url).await?;
    let pem = format!("{}{}", key.serialize_pem(), chain);
    let ck = certified_key_from_pem(pem.as_bytes()).context("issued certificate")?;
    Ok((ck, pem))
}

/// Self-signed TLS-ALPN-01 certificate for `domain`: SAN = domain and a
/// critical id-pe-acmeIdentifier extension holding
/// SHA-256(key authorization) (RFC 8737 §3).
fn challenge_cert(domain: &str, key_authorization: &str) -> Result<Arc<CertifiedKey>> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let mut params = CertificateParams::new(vec![domain.to_string()])?;
    params.distinguished_name = DistinguishedName::new();
    params.custom_extensions = vec![CustomExtension::new_acme_identifier(&digest)];
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let cert = params.self_signed(&key)?;
    let signing =
        aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key.serialize_der().into()))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signing,
    )))
}

/// Parse a cached / issued `PRIVATE KEY` + `CERTIFICATE` chain PEM.
fn certified_key_from_pem(pem: &[u8]) -> Result<Arc<CertifiedKey>> {
    let chain = term_common::agent_pki::load_pem_cert_chain(pem)?;
    let key = term_common::agent_pki::load_pem_private_key(pem)?;
    let signing = aws_lc_rs::sign::any_supported_type(&key).context("load certificate key")?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()
        .context("certificate does not match its key")?;
    Ok(Arc::new(ck))
}

/// Time until renewal is due (zero if due now): once a third of the
/// lifetime remains, or immediately if the cert doesn't cover `domain`.
fn renew_in(ck: &CertifiedKey, domain: &str, now: SystemTime) -> Result<Duration> {
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer;

    let leaf = ck.end_entity_cert().map_err(|e| anyhow!("{e}"))?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| anyhow!("parse certificate: {e}"))?;
    let covers = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .is_some_and(|san| {
            san.value
                .general_names
                .iter()
                .any(|n| matches!(n, GeneralName::DNSName(d) if d.eq_ignore_ascii_case(domain)))
        });
    if !covers {
        return Ok(Duration::ZERO);
    }
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let renew_at = not_after - (not_after - not_before) / 3;
    let now = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(Duration::from_secs(
        u64::try_from(renew_at - now).unwrap_or(0),
    ))
}

fn log_cert(what: &str, ck: &CertifiedKey) {
    use x509_parser::prelude::FromDer;
    let not_after = ck
        .end_entity_cert()
        .ok()
        .and_then(|leaf| x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).ok())
        .map(|(_, c)| c.validity().not_after.to_string())
        .unwrap_or_default();
    info!(not_after = %not_after, key = ?ck.key.algorithm(), "acme: {what}");
}

fn load_or_create_account(dir: &Path) -> Result<AccountKey> {
    let path = dir.join(ACCOUNT_KEY_FILE);
    match std::fs::read(&path) {
        Ok(pem) => {
            let key = term_common::agent_pki::load_pem_private_key(&pem)
                .with_context(|| format!("parse {}", path.display()))?;
            match key {
                PrivateKeyDer::Pkcs8(der) => AccountKey::from_pkcs8(der.secret_pkcs8_der())
                    .with_context(|| format!("load {}", path.display())),
                _ => bail!("{} is not a PKCS#8 key", path.display()),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let (key, der) = AccountKey::generate()?;
            write_private(&path, pem_encode("PRIVATE KEY", &der).as_bytes())?;
            info!(path = %path.display(), "acme: created P-384 account key");
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Atomically write a secret file, mode 0600 on Unix.
fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, NamedGroup};

    fn self_signed(domain: &str, days_valid: i64, days_ago: i64) -> Arc<CertifiedKey> {
        let mut params = CertificateParams::new(vec![domain.to_string()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(days_ago);
        params.not_after = params.not_before + time::Duration::days(days_valid);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = params.self_signed(&key).unwrap();
        certified_key_from_pem(format!("{}{}", key.serialize_pem(), cert.pem()).as_bytes()).unwrap()
    }

    #[test]
    fn renews_with_a_third_of_the_lifetime_left() {
        let now = SystemTime::now();
        // 90-day cert issued 10 days ago: renew at day 60 -> ~50 days out.
        let fresh = self_signed("term.example.com", 90, 10);
        let wait = renew_in(&fresh, "term.example.com", now).unwrap();
        assert!(
            (49 * 86_400..=51 * 86_400).contains(&wait.as_secs()),
            "{wait:?}"
        );
        // Issued 70 days ago: past the 2/3 mark.
        let old = self_signed("term.example.com", 90, 70);
        assert_eq!(
            renew_in(&old, "term.example.com", now).unwrap(),
            Duration::ZERO
        );
        // Wrong domain: renew now.
        assert_eq!(
            renew_in(&fresh, "other.example.com", now).unwrap(),
            Duration::ZERO
        );
    }

    #[test]
    fn challenge_cert_carries_critical_acme_identifier() {
        use x509_parser::prelude::FromDer;
        let ck = challenge_cert("term.example.com", "tok.thumb").unwrap();
        let leaf = ck.end_entity_cert().unwrap();
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).unwrap();
        let ext = cert
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("id-pe-acmeIdentifier");
        assert!(ext.critical);
        // OCTET STRING (0x04, len 32) wrapping SHA-256(key authorization).
        let digest = Sha256::digest(b"tok.thumb");
        assert_eq!(&ext.value[..2], &[0x04, 0x20]);
        assert_eq!(&ext.value[2..], digest.as_slice());
        assert!(renew_in(&ck, "term.example.com", SystemTime::now()).is_ok());
    }

    #[test]
    fn cert_path_separates_acme_servers() {
        let s = |url: &str| Settings {
            directory_url: url.into(),
            contact: None,
            domain: "d".into(),
            cache_dir: PathBuf::from("/c"),
            roots: rustls::RootCertStore::empty(),
        };
        assert_eq!(
            s(LETS_ENCRYPT_PRODUCTION).cert_path(),
            PathBuf::from("/c/acme-v02.api.letsencrypt.org.pem")
        );
        assert_eq!(
            s(LETS_ENCRYPT_STAGING).cert_path(),
            PathBuf::from("/c/acme-staging-v02.api.letsencrypt.org.pem")
        );
        assert_eq!(
            s("https://localhost:14000/dir").cert_path(),
            PathBuf::from("/c/localhost_14000.pem")
        );
    }

    /// The acceptor answers `acme-tls/1` handshakes with the challenge cert
    /// even from a classical-only client (as a CA validator may be), while
    /// ordinary clients still get the browser policy.
    #[tokio::test]
    async fn acceptor_routes_validation_handshakes() {
        use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
        use axum_server::accept::Accept as _;

        let resolver = Arc::new(AcmeResolver::default());
        let site = self_signed("term.example.com", 90, 0);
        resolver.set_cert(site.clone());
        let challenge = challenge_cert("term.example.com", "tok.thumb").unwrap();
        resolver.set_challenge("term.example.com", challenge.clone());
        let browser = crate::agent_tls::browser_server_config(
            resolver.clone(),
            crate::config::TlsPq::Require,
        )
        .unwrap();
        let acceptor = AcmeAcceptor::new(browser, resolver).unwrap();

        // Accept any server cert; this test checks routing, not trust.
        #[derive(Debug)]
        struct AnyCert;
        impl rustls::client::danger::ServerCertVerifier for AnyCert {
            fn verify_server_cert(
                &self,
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &[rustls::pki_types::CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let client = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
                      alpn: Option<&[u8]>| {
            let mut c =
                ClientConfig::builder_with_provider(Arc::new(rustls::crypto::CryptoProvider {
                    kx_groups: groups,
                    ..aws_lc_rs::default_provider()
                }))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCert))
                .with_no_client_auth();
            if let Some(a) = alpn {
                c.alpn_protocols = vec![a.to_vec()];
            }
            Arc::new(c)
        };

        // Returns the leaf the server presented (or the error).
        async fn dial(
            acceptor: &AcmeAcceptor,
            cfg: Arc<ClientConfig>,
        ) -> Result<(Vec<u8>, Option<NamedGroup>, Option<Vec<u8>>), String> {
            let (c, s) = tokio::io::duplex(64 * 1024);
            let server = acceptor.accept(s, ());
            let name = ServerName::try_from("term.example.com").unwrap();
            let client = tokio_rustls::TlsConnector::from(cfg).connect(name, c);
            let (srv, cli) = tokio::join!(server, client);
            let _ = srv;
            let cli = cli.map_err(|e| e.to_string())?;
            let (_, conn) = cli.get_ref();
            Ok((
                conn.peer_certificates().unwrap()[0].to_vec(),
                conn.negotiated_key_exchange_group().map(|g| g.name()),
                conn.alpn_protocol().map(<[u8]>::to_vec),
            ))
        }

        // Validator: classical-only + acme-tls/1 -> challenge cert.
        let (leaf, _, alpn) = dial(
            &acceptor,
            client(vec![X25519, SECP256R1], Some(ACME_TLS_ALPN)),
        )
        .await
        .unwrap();
        assert_eq!(leaf, challenge.cert[0].to_vec());
        assert_eq!(alpn.as_deref(), Some(ACME_TLS_ALPN));
        // Classical-only browser -> refused under `require`.
        assert!(
            dial(&acceptor, client(vec![X25519, SECP256R1], None))
                .await
                .is_err()
        );
        // Modern browser -> site cert over X25519MLKEM768.
        let (leaf, kx, _) = dial(&acceptor, client(vec![X25519MLKEM768, X25519], None))
            .await
            .unwrap();
        assert_eq!(leaf, site.cert[0].to_vec());
        assert_eq!(kx, Some(NamedGroup::X25519MLKEM768));
    }
}
