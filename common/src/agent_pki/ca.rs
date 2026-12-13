//! Hub-side mTLS primitives: CA generation, leaf / hub cert issuance,
//! algorithm checks, and peer cert SAN extraction.
//!
//! Compiled only when the `hub` feature is on (i.e. into `term-hub`
//! and `hub-admin`; not into the lean `term-agent` binary). Brings
//! in `rcgen` + `x509-parser`.
//!
//! Every key and signature in this PKI is ML-DSA-87 (FIPS 204,
//! security category 5). The hub link only accepts ML-DSA-87 (see
//! [`crate::agent_tls`]), so [`load_ca_cert`] / [`load_ca_signer`]
//! refuse a CA of any other algorithm (e.g. a pre-PQ ECDSA CA) with a
//! pointer to `hub-admin init-ca --rotate`.
//!
//! ## Layout on disk
//!
//! - `<data_dir>/agent-ca.crt` — PEM, 0644. Loaded by the hub at
//!   startup ([`load_ca_cert`]).
//! - `<data_dir>/agent-ca.key` — PEM, 0600. Loaded by hub-admin only
//!   ([`load_ca_signer`]). The hub service user must NOT have read
//!   access.
//! - `<data_dir>/hub-agent.crt` + `hub-agent.key` — the hub's
//!   agent-link server cert ([`issue_hub_cert`]), served on
//!   `agent_bind` and inside `/agent/connect`. Readable by the hub.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ML_DSA_87, SanType, SerialNumber, SignatureAlgorithm, string::Ia5String,
};
use rustls_pki_types::CertificateDer;
use time::OffsetDateTime;

use super::{MACHINE_URN_PREFIX, cert_fingerprint};
use crate::agent_tls::HUB_TLS_NAME;

pub const AGENT_CA_CERT_FILE: &str = "agent-ca.crt";
pub const AGENT_CA_KEY_FILE: &str = "agent-ca.key";
pub const HUB_AGENT_CERT_FILE: &str = "hub-agent.crt";
pub const HUB_AGENT_KEY_FILE: &str = "hub-agent.key";

/// Signature algorithm for every key in the agent PKI.
static PKI_ALG: &SignatureAlgorithm = &PKCS_ML_DSA_87;
/// id-ml-dsa-87 (NIST CSOR, RFC 9881): both the SPKI algorithm and the
/// certificate signature algorithm of every cert in the agent PKI.
pub const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";

/// Default CA validity (10 years). The CA outlives every leaf it'll
/// ever sign; rotation = re-init + re-issue everything.
pub const DEFAULT_CA_DAYS: u64 = 365 * 10;
/// Default per-machine leaf validity (1 year). Tune via
/// `hub-admin issue-cert --days`.
pub const DEFAULT_LEAF_DAYS: u64 = 365;
/// Default hub agent-link cert validity (1 year). Renew with
/// `hub-admin issue-hub-cert`; the hub hot-reloads it.
pub const DEFAULT_HUB_CERT_DAYS: u64 = 365;

pub fn agent_ca_cert_path(data_dir: &Path) -> PathBuf {
    data_dir.join(AGENT_CA_CERT_FILE)
}
pub fn agent_ca_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(AGENT_CA_KEY_FILE)
}
pub fn hub_agent_cert_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HUB_AGENT_CERT_FILE)
}
pub fn hub_agent_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HUB_AGENT_KEY_FILE)
}

/// Result of [`init_ca`] / [`load_ca_signer`].
pub struct CaSigner {
    /// The CA cert (DER).
    pub cert_der: CertificateDer<'static>,
    /// rcgen-side CA issuer, ready to sign leaves with [`issue_machine_cert`].
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for CaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Don't print the issuer_key: it's the CA's signing material.
        f.debug_struct("CaSigner")
            .field("cert_der_len", &self.cert_der.as_ref().len())
            .finish_non_exhaustive()
    }
}

/// Result of [`issue_machine_cert`].
pub struct IssuedCert {
    pub cert_pem: String,
    pub key_pem: String,
    /// SHA-256 of the leaf DER (URL-safe base64, no padding). Stable
    /// identifier used by `issued-certs.json` and the in-memory
    /// allowlist.
    pub fingerprint: String,
    /// Hex-encoded serial (big-endian). Stable identifier suitable
    /// for `hub-admin revoke-cert --serial <hex>`.
    pub serial_hex: String,
    /// The machine_id baked into the cert's SAN URN.
    pub machine_id: String,
    /// Unix-secs notAfter of the leaf, for `issued-certs.json`.
    pub not_after_unix: u64,
}

/// Result of [`issue_hub_cert`].
pub struct IssuedHubCert {
    pub cert_pem: String,
    pub key_pem: String,
    /// DNS SANs baked into the cert ([`HUB_TLS_NAME`] first).
    pub dns_names: Vec<String>,
    /// Unix-secs notAfter.
    pub not_after_unix: u64,
}

/// Create the agent CA at `<data_dir>/agent-ca.{crt,key}`. Refuses to
/// overwrite an existing cert or key. Generates ML-DSA-87.
///
/// Permissions: cert 0644, key 0600 on Unix. Both files end up
/// owned by whoever runs `hub-admin init-ca` (typically root); the
/// hub service user reads only the cert.
pub fn init_ca(data_dir: &Path, validity_days: u64) -> Result<CaSigner> {
    let cert_path = agent_ca_cert_path(data_dir);
    let key_path = agent_ca_key_path(data_dir);
    if cert_path.exists() {
        bail!(
            "{} already exists; refusing to overwrite",
            cert_path.display()
        );
    }
    if key_path.exists() {
        bail!(
            "{} already exists; refusing to overwrite",
            key_path.display()
        );
    }
    fs::create_dir_all(data_dir)
        .with_context(|| format!("create data_dir {}", data_dir.display()))?;

    let key = KeyPair::generate_for(PKI_ALG).context("generate CA keypair")?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let (nb, na) = clock_window(validity_days)?;
    params.not_before = nb;
    params.not_after = na;
    params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, "term-agent root CA");
        dn
    };
    params.serial_number = Some(random_serial());

    let cert = params.clone().self_signed(&key).context("self-sign CA")?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let issuer = Issuer::from_ca_cert_der(cert.der(), key).context("create CA issuer")?;

    write_atomic(&cert_path, cert_pem.as_bytes(), 0o644)
        .with_context(|| format!("write {}", cert_path.display()))?;
    write_atomic(&key_path, key_pem.as_bytes(), 0o600)
        .with_context(|| format!("write {}", key_path.display()))?;

    Ok(CaSigner {
        cert_der: cert.der().clone(),
        issuer,
    })
}

/// Replace the agent CA: move the current CA cert + key, the
/// issued-certs allowlist, and the hub agent-link cert aside as
/// `<name>.<unix_secs>.bak`, then [`init_ca`] a fresh ML-DSA-87 CA.
/// Every agent cert (and the hub agent-link cert) must be re-issued
/// afterwards. Returns the new CA plus the backup paths created.
pub fn rotate_ca(data_dir: &Path, validity_days: u64) -> Result<(CaSigner, Vec<PathBuf>)> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("clock before unix epoch")?
        .as_secs();
    let mut backups = Vec::new();
    for path in [
        agent_ca_cert_path(data_dir),
        agent_ca_key_path(data_dir),
        crate::issued_certs::issued_certs_path(data_dir),
        hub_agent_cert_path(data_dir),
        hub_agent_key_path(data_dir),
    ] {
        if !path.exists() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("non-UTF-8 path {}", path.display()))?;
        let bak = path.with_file_name(format!("{name}.{stamp}.bak"));
        fs::rename(&path, &bak)
            .with_context(|| format!("move {} -> {}", path.display(), bak.display()))?;
        backups.push(bak);
    }
    let ca = init_ca(data_dir, validity_days)?;
    Ok((ca, backups))
}

/// Require `cert_der` to be an ML-DSA-87 cert (SPKI and signature).
/// `what` names the cert in the error.
pub fn ensure_ml_dsa_87(cert_der: &[u8], what: &str) -> Result<()> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow!("parse {what}: {e}"))?;
    let spki_alg = cert
        .tbs_certificate
        .subject_pki
        .algorithm
        .algorithm
        .to_id_string();
    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();
    if spki_alg != ML_DSA_87_OID || sig_alg != ML_DSA_87_OID {
        bail!(
            "{what} is not ML-DSA-87 (key {spki_alg}, signature {sig_alg}); the agent link \
             is post-quantum only — run `hub-admin init-ca --rotate`, then re-issue every \
             agent cert"
        );
    }
    Ok(())
}

/// Load the CA cert (PEM) only. Used by the hub at startup; never
/// touches the private key. Refuses a non-ML-DSA-87 CA.
pub fn load_ca_cert(data_dir: &Path) -> Result<CertificateDer<'static>> {
    let path = agent_ca_cert_path(data_dir);
    let pem = fs::read(&path)
        .with_context(|| format!("read {} (run `hub-admin init-ca` first?)", path.display()))?;
    let mut chain =
        super::load_pem_cert_chain(&pem).with_context(|| format!("parse {}", path.display()))?;
    if chain.len() != 1 {
        bail!(
            "{} should contain exactly one CERTIFICATE entry (found {})",
            path.display(),
            chain.len()
        );
    }
    let cert = chain.remove(0);
    ensure_ml_dsa_87(cert.as_ref(), &format!("agent CA {}", path.display()))?;
    Ok(cert)
}

/// Load the CA cert + private key, ready to sign new leaves. Used by
/// hub-admin only.
pub fn load_ca_signer(data_dir: &Path) -> Result<CaSigner> {
    let cert_path = agent_ca_cert_path(data_dir);
    let key_path = agent_ca_key_path(data_dir);
    let cert_pem =
        fs::read_to_string(&cert_path).with_context(|| format!("read {}", cert_path.display()))?;
    let key_pem =
        fs::read_to_string(&key_path).with_context(|| format!("read {}", key_path.display()))?;
    let issuer_key = KeyPair::from_pem(&key_pem)
        .with_context(|| format!("parse CA key {}", key_path.display()))?;
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, issuer_key)
        .with_context(|| format!("parse CA cert {}", cert_path.display()))?;
    let chain = super::load_pem_cert_chain(cert_pem.as_bytes())
        .with_context(|| format!("decode {}", cert_path.display()))?;
    let cert_der = chain
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("{} has no CERTIFICATE", cert_path.display()))?;
    ensure_ml_dsa_87(
        cert_der.as_ref(),
        &format!("agent CA {}", cert_path.display()),
    )?;
    Ok(CaSigner { cert_der, issuer })
}

/// Issue a new ML-DSA-87 leaf cert for `machine_id`, signed by `ca`.
/// The cert carries `urn:term-agent:<machine_id>` as a URI SAN — this
/// is the canonical identity bound by the hub at TLS handshake.
pub fn issue_machine_cert(
    ca: &CaSigner,
    machine_id: &str,
    validity_days: u64,
) -> Result<IssuedCert> {
    validate_machine_id(machine_id)?;

    let urn = format!("{MACHINE_URN_PREFIX}{machine_id}");
    let urn_ia5 = Ia5String::try_from(urn).map_err(|e| anyhow!("URN not IA5: {e}"))?;

    let leaf_key = KeyPair::generate_for(PKI_ALG).context("generate leaf keypair")?;

    let mut params = CertificateParams::default();
    let (nb, na) = clock_window(validity_days)?;
    params.not_before = nb;
    params.not_after = na;
    params.is_ca = IsCa::ExplicitNoCa;
    params.subject_alt_names = vec![SanType::URI(urn_ia5)];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        // CN is informational only (the hub binds to the SAN URI);
        // setting it to machine_id keeps logs / `openssl x509` output
        // human-readable.
        dn.push(DnType::CommonName, machine_id);
        dn
    };
    let serial = random_serial();
    let serial_hex = serial_hex(&serial);
    params.serial_number = Some(serial);

    let cert = params
        .signed_by(&leaf_key, &ca.issuer)
        .context("sign leaf with CA")?;

    let cert_der = cert.der();
    let fingerprint = cert_fingerprint(cert_der.as_ref());
    let not_after_unix = u64::try_from(na.unix_timestamp().max(0)).unwrap_or(0);

    Ok(IssuedCert {
        cert_pem: cert.pem(),
        key_pem: leaf_key.serialize_pem(),
        fingerprint,
        serial_hex,
        machine_id: machine_id.to_string(),
        not_after_unix,
    })
}

/// Issue the hub's agent-link server cert (ML-DSA-87, EKU serverAuth),
/// signed by `ca`. SANs: [`HUB_TLS_NAME`] (what agents verify) plus
/// `extra_dns` (informational, e.g. the hub's public domain).
pub fn issue_hub_cert(
    ca: &CaSigner,
    extra_dns: &[String],
    validity_days: u64,
) -> Result<IssuedHubCert> {
    let mut dns_names = vec![HUB_TLS_NAME.to_string()];
    for name in extra_dns {
        if !dns_names.contains(name) {
            dns_names.push(name.clone());
        }
    }
    let mut sans = Vec::with_capacity(dns_names.len());
    for name in &dns_names {
        let ia5 = Ia5String::try_from(name.as_str())
            .map_err(|e| anyhow!("DNS name {name:?} not IA5: {e}"))?;
        sans.push(SanType::DnsName(ia5));
    }

    let key = KeyPair::generate_for(PKI_ALG).context("generate hub keypair")?;
    let mut params = CertificateParams::default();
    let (nb, na) = clock_window(validity_days)?;
    params.not_before = nb;
    params.not_after = na;
    params.is_ca = IsCa::ExplicitNoCa;
    params.subject_alt_names = sans;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(DnType::CommonName, "term-hub agent link");
        dn
    };
    params.serial_number = Some(random_serial());

    let cert = params
        .signed_by(&key, &ca.issuer)
        .context("sign hub cert with CA")?;
    Ok(IssuedHubCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        dns_names,
        not_after_unix: u64::try_from(na.unix_timestamp().max(0)).unwrap_or(0),
    })
}

/// Extract the canonical `urn:term-agent:<machine_id>` from a cert's
/// Subject Alternative Name. Requires exactly one matching URI SAN
/// (multiple, missing, or wrong-prefix are all errors); the inner
/// machine_id must also match [`validate_machine_id`].
pub fn extract_machine_id_from_san(cert_der: &[u8]) -> Result<String> {
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer;

    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| anyhow!("parse cert: {e}"))?;
    let san_ext = cert
        .subject_alternative_name()
        .map_err(|e| anyhow!("read SAN: {e}"))?
        .ok_or_else(|| anyhow!("cert has no Subject Alternative Name"))?;

    let mut found: Option<String> = None;
    for name in &san_ext.value.general_names {
        if let GeneralName::URI(uri) = name
            && let Some(rest) = uri.strip_prefix(MACHINE_URN_PREFIX)
        {
            if found.is_some() {
                bail!("cert has multiple {MACHINE_URN_PREFIX}* SAN URIs");
            }
            found = Some(rest.to_string());
        }
    }
    let id =
        found.ok_or_else(|| anyhow!("cert SAN does not include {MACHINE_URN_PREFIX}<id> URI"))?;
    validate_machine_id(&id)?;
    Ok(id)
}

fn random_serial() -> SerialNumber {
    // RFC 5280 limits serials to 20 bytes; 16 bytes is plenty and
    // matches the size of common UUID-derived serials. The high bit
    // of the first byte must be 0 so the encoded INTEGER is positive.
    let mut bytes = [0u8; 16];
    crate::random::fill(&mut bytes);
    bytes[0] &= 0x7f;
    SerialNumber::from_slice(&bytes)
}

fn serial_hex(s: &SerialNumber) -> String {
    let mut out = String::with_capacity(s.as_ref().len() * 2);
    for b in s.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn clock_window(days: u64) -> Result<(OffsetDateTime, OffsetDateTime)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("clock before unix epoch")?;
    let nb = OffsetDateTime::from_unix_timestamp(now.as_secs() as i64 - 60)
        .map_err(|e| anyhow!("not_before out of range: {e}"))?;
    let na = OffsetDateTime::from_unix_timestamp(
        (now + Duration::from_secs(days * 86_400)).as_secs() as i64,
    )
    .map_err(|e| anyhow!("not_after out of range: {e}"))?;
    Ok((nb, na))
}

/// Mirror of `is_valid_machine_id` from `hub::config` — duplicated
/// here so common can validate machine IDs without depending on the
/// hub crate.
pub fn validate_machine_id(id: &str) -> Result<()> {
    let n = id.len();
    if n == 0 || n > 32 {
        bail!("machine_id length {n} not in 1..=32");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("machine_id {id:?} contains chars outside [A-Za-z0-9_-]");
    }
    Ok(())
}

fn write_atomic(path: &Path, contents: &[u8], _mode: u32) -> io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp")
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(_mode)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    // POSIX rename is atomic; on Windows it's "atomic enough" for
    // this use (single-writer, no concurrent reader-mid-rename).
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("term-mtls-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn init_and_issue_round_trip() {
        let dir = temp_dir("init");
        let _ca = init_ca(&dir, 365).unwrap();
        // Reload from disk (simulates hub-admin issue-cert workflow).
        let ca = load_ca_signer(&dir).unwrap();
        let issued = issue_machine_cert(&ca, "alpha", 30).unwrap();
        assert_eq!(issued.machine_id, "alpha");
        assert!(!issued.fingerprint.is_empty());
        assert_eq!(issued.serial_hex.len(), 32, "16-byte serial = 32 hex chars");
        // Parse the freshly-issued PEM back and check the SAN.
        let chain = super::super::load_pem_cert_chain(issued.cert_pem.as_bytes()).unwrap();
        let id = extract_machine_id_from_san(chain[0].as_ref()).unwrap();
        assert_eq!(id, "alpha");
    }

    #[test]
    fn init_refuses_overwrite() {
        let dir = temp_dir("init-twice");
        let _ = init_ca(&dir, 365).unwrap();
        let err = init_ca(&dir, 365).unwrap_err();
        assert!(err.to_string().contains("already exists"));
    }

    #[test]
    fn load_ca_cert_errors_when_missing() {
        let dir = temp_dir("missing");
        let err = load_ca_cert(&dir).unwrap_err();
        assert!(err.to_string().contains("hub-admin init-ca"));
    }

    #[test]
    fn extract_machine_id_rejects_certs_without_san() {
        let dir = temp_dir("nosan");
        let _ = init_ca(&dir, 365).unwrap();
        let ca_pem = std::fs::read(agent_ca_cert_path(&dir)).unwrap();
        let ca_chain = super::super::load_pem_cert_chain(&ca_pem).unwrap();
        // CA cert has no SAN at all.
        let err = extract_machine_id_from_san(ca_chain[0].as_ref()).unwrap_err();
        assert!(err.to_string().contains("Subject Alternative Name"));
    }

    #[test]
    fn validate_machine_id_rules() {
        assert!(validate_machine_id("abc-123_XYZ").is_ok());
        assert!(validate_machine_id("").is_err());
        assert!(validate_machine_id(&"x".repeat(33)).is_err());
        assert!(validate_machine_id("bad name").is_err());
        assert!(validate_machine_id("bad/name").is_err());
    }

    #[test]
    fn pki_is_ml_dsa_87() {
        let dir = temp_dir("mldsa");
        let ca = init_ca(&dir, 365).unwrap();
        ensure_ml_dsa_87(ca.cert_der.as_ref(), "CA").unwrap();
        let issued = issue_machine_cert(&ca, "alpha", 30).unwrap();
        let leaf = super::super::load_pem_cert_chain(issued.cert_pem.as_bytes()).unwrap();
        ensure_ml_dsa_87(leaf[0].as_ref(), "leaf").unwrap();
        // rustls must be able to load the issued private key (it's
        // what the agent presents on the hub link).
        let key = super::super::load_pem_private_key(issued.key_pem.as_bytes()).unwrap();
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
    }

    #[test]
    fn hub_cert_has_fixed_name_and_server_auth() {
        use x509_parser::extensions::GeneralName;
        use x509_parser::prelude::FromDer;

        let dir = temp_dir("hubcert");
        let ca = init_ca(&dir, 365).unwrap();
        let hub = issue_hub_cert(&ca, &["term.example.com".into()], 30).unwrap();
        assert_eq!(hub.dns_names, vec![HUB_TLS_NAME, "term.example.com"]);
        let chain = super::super::load_pem_cert_chain(hub.cert_pem.as_bytes()).unwrap();
        ensure_ml_dsa_87(chain[0].as_ref(), "hub cert").unwrap();
        let (_, cert) =
            x509_parser::certificate::X509Certificate::from_der(chain[0].as_ref()).unwrap();
        let sans: Vec<String> = cert
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .filter_map(|n| match n {
                GeneralName::DNSName(d) => Some(d.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(sans, vec![HUB_TLS_NAME, "term.example.com"]);
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth && !eku.client_auth);
        // Bad DNS names are rejected rather than silently dropped.
        assert!(issue_hub_cert(&ca, &["bad\u{e9}name".into()], 30).is_err());
    }

    #[test]
    fn legacy_ecdsa_ca_is_refused() {
        let dir = temp_dir("legacy");
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        fs::write(agent_ca_cert_path(&dir), cert.pem()).unwrap();
        fs::write(agent_ca_key_path(&dir), key.serialize_pem()).unwrap();

        let err = load_ca_cert(&dir).unwrap_err();
        assert!(format!("{err:#}").contains("init-ca --rotate"), "{err:#}");
        let err = load_ca_signer(&dir).unwrap_err();
        assert!(format!("{err:#}").contains("init-ca --rotate"), "{err:#}");
    }

    #[test]
    fn rotate_moves_old_material_aside() {
        let dir = temp_dir("rotate");
        let old = init_ca(&dir, 365).unwrap();
        fs::write(crate::issued_certs::issued_certs_path(&dir), "{}").unwrap();
        fs::write(hub_agent_cert_path(&dir), "old").unwrap();

        let (new, backups) = rotate_ca(&dir, 365).unwrap();
        assert_ne!(old.cert_der, new.cert_der);
        // CA cert + key + issued-certs + hub cert (no hub key existed).
        assert_eq!(backups.len(), 4, "{backups:?}");
        assert!(backups.iter().all(|b| b.exists()));
        assert!(!crate::issued_certs::issued_certs_path(&dir).exists());
        assert!(!hub_agent_cert_path(&dir).exists());
        assert_eq!(load_ca_cert(&dir).unwrap(), new.cert_der);
    }
}
