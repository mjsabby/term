//! Agent ↔ hub mutual-TLS primitives shared by `term-agent`,
//! `term-hub`, and `hub-admin`.
//!
//! The hub maintains a private ML-DSA-87 CA at `<data_dir>/agent-ca.crt`
//! (cert) and `<data_dir>/agent-ca.key` (private key, hub-admin only —
//! the hub service NEVER reads the key). `hub-admin issue-cert` signs a
//! per-machine ML-DSA-87 leaf cert whose Subject Alternative Name
//! carries `urn:term-agent:<machine_id>`; the hub verifies that URI at
//! TLS-handshake time and uses it as the agent's identity. The same CA
//! also signs the hub's agent-link server cert (`hub-admin
//! issue-hub-cert`), which agents pin via `ca_path`.
//!
//! The handshake itself always uses the post-quantum policy in
//! [`crate::agent_tls`] — over raw TCP (`agent_bind`) or tunnelled
//! inside the `/agent/connect` WebSocket — so there is a single
//! authentication path for both transports.
//!
//! Module split:
//!
//! - This file ([`mod.rs`]): always-built helpers (PEM loading,
//!   machine_id URN encoding, fingerprinting). Compiled into the agent
//!   so it can load its own cert files.
//! - [`ca`]: hub-side primitives (CA generation, leaf / hub cert
//!   issuance, algorithm checks, peer-cert SAN extraction). Gated
//!   behind the `hub` feature so the agent doesn't pull in `rcgen` /
//!   `x509-parser`.

#[cfg(feature = "hub")]
pub mod ca;

use std::fs;
use std::io;
use std::path::Path;

use base64::Engine;
pub use rustls_pemfile::Item as PemItem;

/// Re-export so callers don't need a direct `rustls-pki-types` dep
/// just to name the return type of [`load_pem_cert_chain`] /
/// [`load_pem_private_key`].
pub mod pki {
    pub use rustls_pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
}

/// SAN URI prefix encoding the machine_id. The full URI shape is
/// `urn:term-agent:<machine_id>`. Issuance ([`ca::issue_machine_cert`])
/// embeds it; verification ([`ca::extract_machine_id_from_san`])
/// requires exactly one matching URI SAN.
pub const MACHINE_URN_PREFIX: &str = "urn:term-agent:";

/// Encode `machine_id` as the canonical SAN URN.
pub fn machine_urn(machine_id: &str) -> String {
    format!("{MACHINE_URN_PREFIX}{machine_id}")
}

/// Parse a PEM blob containing one or more `CERTIFICATE` entries and
/// return them in order. The leaf MUST be first (matching every
/// `cert_path = "..."` produced by `hub-admin issue-cert`).
pub fn load_pem_cert_chain(pem: &[u8]) -> io::Result<Vec<pki::CertificateDer<'static>>> {
    let mut out = Vec::new();
    let mut rest = pem;
    for item in rustls_pemfile::certs(&mut rest) {
        let item = item.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        out.push(item);
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no CERTIFICATE entries in PEM",
        ));
    }
    Ok(out)
}

/// Parse a PEM blob containing one private key (PKCS#8 / PKCS#1 / SEC1).
/// Returns the rustls native key enum so callers can pass it straight
/// to `rustls::ClientConfig::with_client_auth_cert`.
pub fn load_pem_private_key(pem: &[u8]) -> io::Result<pki::PrivateKeyDer<'static>> {
    let mut rest = pem;
    let key = rustls_pemfile::private_key(&mut rest)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no PRIVATE KEY entry in PEM"))?;
    Ok(key)
}

/// Read PEM cert chain + private key from disk in one shot. Used by
/// the agent at startup and by hub-admin tests.
pub fn load_cert_files(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<(
    Vec<pki::CertificateDer<'static>>,
    pki::PrivateKeyDer<'static>,
)> {
    let cert_bytes = fs::read(cert_path)?;
    let key_bytes = fs::read(key_path)?;
    let chain = load_pem_cert_chain(&cert_bytes)?;
    let key = load_pem_private_key(&key_bytes)?;
    Ok((chain, key))
}

/// SHA-256 fingerprint of `cert_der`, base64-no-pad (URL-safe). Used
/// as the stable identifier for an issued cert in `issued-certs.json`
/// and in the in-memory replay cache.
pub fn cert_fingerprint(cert_der: &[u8]) -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(cert_der);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_urn_round_trip() {
        let u = machine_urn("alpha-1");
        assert!(u.starts_with(MACHINE_URN_PREFIX));
        assert_eq!(&u[MACHINE_URN_PREFIX.len()..], "alpha-1");
    }

    #[test]
    fn fingerprint_is_stable_and_base64url() {
        let fp = cert_fingerprint(b"hello");
        // sha256("hello") = 2cf24d... base64url-no-pad =
        // "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ"
        assert_eq!(fp, "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ");
        // No padding, no +/, only URL-safe alphabet.
        assert!(!fp.contains('='));
        assert!(!fp.contains('+'));
        assert!(!fp.contains('/'));
    }

    #[test]
    fn load_pem_cert_chain_rejects_empty() {
        let r =
            load_pem_cert_chain(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n");
        assert!(r.is_err());
    }
}
