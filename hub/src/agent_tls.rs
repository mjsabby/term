//! Hub TLS configurations:
//!
//! - the **browser listener** (`tls = "acme"` / `"files"`): TLS 1.3
//!   only, hybrid ML-KEM key exchange per [`TlsPq`];
//! - the **agent link** (raw `agent_bind` and the TLS session inside
//!   `/agent/connect`): the post-quantum-only policy from
//!   [`term_common::agent_tls`], mandatory ML-DSA-87 client certs
//!   checked by [`AgentClientVerifier`], and the hub's own ML-DSA-87
//!   agent-link cert (`<data_dir>/hub-agent.{crt,key}`, issued by the
//!   private agent CA — never the public browser cert).

use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rustls::ServerConfig;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::server::ResolvesServerCert;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use term_common::agent_pki::ca;
use term_common::agent_tls;
use term_common::issued_certs::IssuedCertStore;

use crate::client_verifier::AgentClientVerifier;
use crate::config::TlsPq;
use crate::tls_files::{self, DynamicResolver};

/// Browser-listener crypto provider. Hybrid ML-KEM groups first (the
/// server picks a PQ group whenever the browser offers one); classical
/// groups only under [`TlsPq::Prefer`].
pub fn browser_provider(policy: TlsPq) -> Arc<CryptoProvider> {
    use aws_lc_rs::kx_group::{
        SECP256R1, SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, X25519, X25519MLKEM768,
    };
    let mut kx_groups = vec![X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];
    if policy == TlsPq::Prefer {
        kx_groups.extend([X25519, SECP384R1, SECP256R1]);
    }
    Arc::new(CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    })
}

/// TLS 1.3-only, no-client-auth `ServerConfig` for the browser listener.
pub fn browser_server_config(
    resolver: Arc<dyn ResolvesServerCert>,
    policy: TlsPq,
) -> Result<Arc<ServerConfig>> {
    Ok(Arc::new(
        ServerConfig::builder_with_provider(browser_provider(policy))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("browser TLS protocol versions")?
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    ))
}

/// `ServerConfig` for the agent link.
pub fn agent_server_config(
    agent_ca: CertificateDer<'static>,
    issued_certs: Arc<RwLock<IssuedCertStore>>,
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<Arc<ServerConfig>> {
    let verifier = AgentClientVerifier::new(agent_ca, issued_certs)
        .map_err(|e| anyhow!("build AgentClientVerifier: {e:?}"))?;
    let mut cfg = ServerConfig::builder_with_provider(agent_tls::provider())
        .with_protocol_versions(agent_tls::PROTOCOL_VERSIONS)
        .context("agent-link TLS protocol versions")?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    // No session resumption: a resumed TLS 1.3 handshake reuses the
    // cached client cert without running `AgentClientVerifier`, which
    // would let a revoked or expired agent cert back in. Agent links
    // are long-lived, so resumption buys nothing here.
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(cfg))
}

/// Load the hub's agent-link cert + key from `data_dir`, check it is a
/// valid ML-DSA-87 server cert for [`agent_tls::HUB_TLS_NAME`] issued
/// by `agent_ca`, and re-read it every `reload` so `hub-admin
/// issue-hub-cert` renewals apply without a restart.
pub fn load_hub_link_resolver(
    data_dir: &Path,
    agent_ca: &CertificateDer<'_>,
    reload: Duration,
) -> Result<Arc<DynamicResolver>> {
    let cert_path = ca::hub_agent_cert_path(data_dir);
    let key_path = ca::hub_agent_key_path(data_dir);
    let resolver = DynamicResolver::load(&cert_path, &key_path).with_context(|| {
        format!(
            "load hub agent-link cert {} (run `hub-admin issue-hub-cert`)",
            cert_path.display()
        )
    })?;
    let leaf = resolver
        .current()
        .cert
        .first()
        .cloned()
        .ok_or_else(|| anyhow!("{} has no certificate", cert_path.display()))?;
    verify_hub_link_cert(agent_ca, &leaf)
        .with_context(|| format!("check {}", cert_path.display()))?;
    tls_files::spawn_reloader(resolver.clone(), cert_path, key_path, reload);
    Ok(resolver)
}

/// `leaf` must be an ML-DSA-87 serverAuth cert for
/// [`agent_tls::HUB_TLS_NAME`], currently valid and issued by
/// `agent_ca` — i.e. exactly what agents will accept.
pub fn verify_hub_link_cert(
    agent_ca: &CertificateDer<'_>,
    leaf: &CertificateDer<'_>,
) -> Result<()> {
    ca::ensure_ml_dsa_87(leaf.as_ref(), "hub agent-link cert")?;
    let anchor = webpki::anchor_from_trusted_cert(agent_ca)
        .map_err(|e| anyhow!("agent CA is not a valid trust anchor: {e:?}"))?;
    let ee = webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| anyhow!("decode hub agent-link cert: {e:?}"))?;
    ee.verify_for_usage(
        &[webpki::aws_lc_rs::ML_DSA_87],
        &[anchor],
        &[],
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| {
        anyhow!(
            "hub agent-link cert is expired or not issued by the current agent CA ({e:?}); \
             run `hub-admin issue-hub-cert`"
        )
    })?;
    let name =
        ServerName::try_from(agent_tls::HUB_TLS_NAME).map_err(|e| anyhow!("HUB_TLS_NAME: {e}"))?;
    ee.verify_is_valid_for_subject_name(&name).map_err(|e| {
        anyhow!(
            "hub agent-link cert lacks SAN {} ({e:?}); run `hub-admin issue-hub-cert`",
            agent_tls::HUB_TLS_NAME
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Real rustls handshakes (in memory) against the configs the hub
    //! actually serves.

    use super::*;
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConnection};
    use term_common::agent_pki::{self, ca::issue_hub_cert, ca::issue_machine_cert};
    use term_common::issued_certs::IssuedCertEntry;

    struct Pki {
        ca: ca::CaSigner,
        hub_chain: Vec<CertificateDer<'static>>,
        hub_key: PrivateKeyDer<'static>,
        issued_certs: Arc<RwLock<IssuedCertStore>>,
    }

    fn pki(tag: &str) -> Pki {
        let dir = std::env::temp_dir().join(format!("term-hub-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = ca::init_ca(&dir, 365).unwrap();
        let hub = issue_hub_cert(&ca, &[], 30).unwrap();
        Pki {
            hub_chain: agent_pki::load_pem_cert_chain(hub.cert_pem.as_bytes()).unwrap(),
            hub_key: agent_pki::load_pem_private_key(hub.key_pem.as_bytes()).unwrap(),
            ca,
            issued_certs: Arc::new(RwLock::new(IssuedCertStore::default())),
        }
    }

    /// Issue + allowlist an agent cert; returns (chain, key).
    fn agent_cert(p: &Pki, id: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let issued = issue_machine_cert(&p.ca, id, 30).unwrap();
        p.issued_certs.write().unwrap().certs.push(IssuedCertEntry {
            machine_id: id.into(),
            fingerprint: issued.fingerprint.clone(),
            serial_hex: issued.serial_hex.clone(),
            issued_at: "2026-01-01T00:00:00Z".into(),
            not_after_unix: issued.not_after_unix,
            label: None,
        });
        (
            agent_pki::load_pem_cert_chain(issued.cert_pem.as_bytes()).unwrap(),
            agent_pki::load_pem_private_key(issued.key_pem.as_bytes()).unwrap(),
        )
    }

    fn single_cert(p: &Pki) -> Arc<dyn ResolvesServerCert> {
        let key = aws_lc_rs::sign::any_supported_type(&p.hub_key).unwrap();
        Arc::new(rustls::sign::SingleCertAndKey::from(
            rustls::sign::CertifiedKey::new(p.hub_chain.clone(), key),
        ))
    }

    /// Drive a handshake to completion; returns the server connection.
    fn handshake(
        client: ClientConfig,
        server: Arc<ServerConfig>,
        name: &str,
    ) -> Result<ServerConnection, String> {
        handshake_arc(Arc::new(client), server, name)
    }

    fn handshake_arc(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
        name: &str,
    ) -> Result<ServerConnection, String> {
        let mut c =
            ClientConnection::new(client, ServerName::try_from(name.to_string()).unwrap()).unwrap();
        let mut s = ServerConnection::new(server).unwrap();
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
                s.process_new_packets()
                    .map_err(|e| format!("server: {e}"))?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
                c.process_new_packets()
                    .map_err(|e| format!("client: {e}"))?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(s);
            }
        }
        Err("handshake did not complete".into())
    }

    fn roots(p: &Pki) -> rustls::RootCertStore {
        let mut r = rustls::RootCertStore::empty();
        r.add(p.ca.cert_der.clone()).unwrap();
        r
    }

    fn agent_client(
        p: &Pki,
        provider: Arc<CryptoProvider>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        id: &str,
    ) -> ClientConfig {
        let (chain, key) = agent_cert(p, id);
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots(p))
            .with_client_auth_cert(chain, key)
            .unwrap()
    }

    #[test]
    fn agent_link_is_pq_only_with_ml_dsa_both_ways() {
        let p = pki("link");
        let server = agent_server_config(
            p.ca.cert_der.clone(),
            p.issued_certs.clone(),
            single_cert(&p),
        )
        .unwrap();
        let client = agent_client(
            &p,
            agent_tls::provider(),
            agent_tls::PROTOCOL_VERSIONS,
            "alpha",
        );
        let s = handshake(client, server, agent_tls::HUB_TLS_NAME).unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::secp384r1MLKEM1024)
        );
        assert_eq!(
            s.negotiated_cipher_suite().map(|c| c.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        let peer = &s.peer_certificates().unwrap()[0];
        assert_eq!(
            ca::extract_machine_id_from_san(peer.as_ref()).unwrap(),
            "alpha"
        );
    }

    #[test]
    fn agent_link_refuses_classical_key_exchange_and_tls12() {
        let p = pki("classical");
        let server = agent_server_config(
            p.ca.cert_der.clone(),
            p.issued_certs.clone(),
            single_cert(&p),
        )
        .unwrap();
        // Classical-only key exchange (full default provider otherwise).
        let classical = Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP384R1],
            ..aws_lc_rs::default_provider()
        });
        let client = agent_client(&p, classical, &[&rustls::version::TLS13], "alpha");
        let err = handshake(client, server.clone(), agent_tls::HUB_TLS_NAME).unwrap_err();
        assert!(err.contains("NoKxGroupsInCommon"), "{err}");

        let tls12 = agent_client(
            &p,
            Arc::new(aws_lc_rs::default_provider()),
            &[&rustls::version::TLS12],
            "beta",
        );
        assert!(handshake(tls12, server, agent_tls::HUB_TLS_NAME).is_err());
    }

    #[test]
    fn agent_link_refuses_unlisted_client_cert() {
        let p = pki("unlisted");
        let server = agent_server_config(
            p.ca.cert_der.clone(),
            p.issued_certs.clone(),
            single_cert(&p),
        )
        .unwrap();
        let client = agent_client(
            &p,
            agent_tls::provider(),
            agent_tls::PROTOCOL_VERSIONS,
            "alpha",
        );
        p.issued_certs.write().unwrap().certs.clear(); // revoked
        assert!(handshake(client, server, agent_tls::HUB_TLS_NAME).is_err());
    }

    /// A revoked cert must not get back in by resuming an earlier session
    /// (resumption would skip `AgentClientVerifier`).
    #[test]
    fn revoked_agent_cannot_resume_session() {
        let p = pki("resume");
        let server = agent_server_config(
            p.ca.cert_der.clone(),
            p.issued_certs.clone(),
            single_cert(&p),
        )
        .unwrap();
        // One ClientConfig (and thus one session cache) across both dials,
        // with resumption left at rustls' default, as an attacker would.
        let client = Arc::new(agent_client(
            &p,
            agent_tls::provider(),
            agent_tls::PROTOCOL_VERSIONS,
            "alpha",
        ));
        handshake_arc(client.clone(), server.clone(), agent_tls::HUB_TLS_NAME).unwrap();
        p.issued_certs.write().unwrap().certs.clear(); // revoke
        assert!(handshake_arc(client, server, agent_tls::HUB_TLS_NAME).is_err());
    }

    #[test]
    fn hub_link_cert_check() {
        let p = pki("check");
        verify_hub_link_cert(&p.ca.cert_der, &p.hub_chain[0]).unwrap();
        // An agent (clientAuth) cert is not a hub cert.
        let (agent_chain, _) = agent_cert(&p, "alpha");
        assert!(verify_hub_link_cert(&p.ca.cert_der, &agent_chain[0]).is_err());
        // A hub cert from a different CA is rejected.
        let other = pki("check-other");
        assert!(verify_hub_link_cert(&other.ca.cert_der, &p.hub_chain[0]).is_err());
    }

    fn browser_client(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        p: &Pki,
    ) -> ClientConfig {
        ClientConfig::builder_with_provider(Arc::new(CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        }))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(p))
        .with_no_client_auth()
    }

    #[test]
    fn browser_require_negotiates_hybrid_and_refuses_classical() {
        use aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
        let p = pki("browser-require");
        let server = browser_server_config(single_cert(&p), TlsPq::Require).unwrap();
        // A modern browser offers X25519MLKEM768 + X25519.
        let s = handshake(
            browser_client(vec![X25519MLKEM768, X25519], &p),
            server.clone(),
            agent_tls::HUB_TLS_NAME,
        )
        .unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        let err = handshake(
            browser_client(vec![X25519, SECP256R1], &p),
            server,
            agent_tls::HUB_TLS_NAME,
        )
        .unwrap_err();
        assert!(err.contains("NoKxGroupsInCommon"), "{err}");
    }

    #[test]
    fn browser_prefer_allows_classical_fallback_but_not_tls12() {
        use aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
        let p = pki("browser-prefer");
        let server = browser_server_config(single_cert(&p), TlsPq::Prefer).unwrap();
        let s = handshake(
            browser_client(vec![X25519], &p),
            server.clone(),
            agent_tls::HUB_TLS_NAME,
        )
        .unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
        // Still prefers hybrid when offered (even listed second).
        let s = handshake(
            browser_client(vec![X25519, X25519MLKEM768], &p),
            server.clone(),
            agent_tls::HUB_TLS_NAME,
        )
        .unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        let tls12 = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots(&p))
            .with_no_client_auth();
        assert!(handshake(tls12, server, agent_tls::HUB_TLS_NAME).is_err());
    }
}
