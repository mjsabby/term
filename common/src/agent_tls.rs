//! TLS policy for the agent ↔ hub link.
//!
//! Applies to the raw `agent_bind` listener and to the TLS session the
//! agent runs *inside* the `/agent/connect` WebSocket. We control both
//! ends, so the policy pins the strongest post-quantum settings rustls
//! offers and refuses everything else (no downgrade path):
//!
//! - TLS 1.3 only.
//! - Key exchange: `SecP384r1MLKEM1024` only — hybrid P-384 ECDH +
//!   ML-KEM-1024 (FIPS 203, CNSA 2.0 level). Confidentiality holds as
//!   long as either component is unbroken.
//! - Cipher suite: `TLS13_AES_256_GCM_SHA384` only.
//! - Signatures (certificate chains + CertificateVerify): ML-DSA-87
//!   (FIPS 204) only. The agent CA, every agent leaf, and the hub's
//!   agent-link server cert are all ML-DSA-87.
//!
//! The hub's agent-link server cert is issued by the private agent CA
//! (never a public CA) and always carries [`HUB_TLS_NAME`] as a DNS SAN;
//! agents verify the hub against that name with the agent CA as the
//! only trust anchor.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::SupportedProtocolVersion;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};

/// DNS SAN every hub agent-link cert carries, and the server name
/// agents verify on the hub link. Private-use name: the agent CA is
/// the only trust anchor, so the public DNS name of the hub (which may
/// be a Dev Tunnel host or an IP) doesn't matter.
pub const HUB_TLS_NAME: &str = "hub.term-agent.internal";

/// Protocol versions for the hub link.
pub static PROTOCOL_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Hub-link handshake deadline. Covers the TCP-level stall a hostile or
/// broken peer could otherwise hold a task/socket open with.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

static ML_DSA_87_ONLY: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ML_DSA_87],
    mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
};

/// The rustls crypto provider for the hub link (see module docs).
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024],
        signature_verification_algorithms: ML_DSA_87_ONLY,
        ..aws_lc_rs::default_provider()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn provider_is_pq_only() {
        let p = provider();
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![NamedGroup::secp384r1MLKEM1024]);
        assert_eq!(p.cipher_suites.len(), 1);
        assert_eq!(
            p.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        let schemes: Vec<SignatureScheme> = p
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|(s, _)| *s)
            .collect();
        assert_eq!(schemes, vec![SignatureScheme::ML_DSA_87]);
    }
}
