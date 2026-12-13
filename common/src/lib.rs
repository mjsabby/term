//! Shared types for the term hub/agent system.
//!
//! Module set varies by feature / target:
//!
//! - [`frame`], [`osc`], [`prio`], [`random`], [`transport`],
//!   [`agent_pki`], [`agent_tls`], [`ws_io`]: always available. Used by
//!   both the agent and the hub. `agent_pki` covers cert-file loading;
//!   `agent_tls` is the post-quantum TLS policy both ends of the hub
//!   link use; `ws_io` lets that TLS session run inside the
//!   `/agent/connect` WebSocket. The heavier CA / issuance helpers live
//!   in `agent_pki::ca`, gated by the `hub` feature so the agent
//!   binary stays small.
//! - [`webauthn`], [`creds`], [`envelope`], [`issued_certs`]: gated
//!   behind the `hub` feature (default-on). Used by hub + hub-admin.
//!   The agent disables the feature so it doesn't drag in `p256` /
//!   `rcgen` / `x509-parser`.
//! - [`flock`]: gated behind `cfg(unix)`. Used by hub + hub-admin to
//!   serialize concurrent `credentials.json` / `issued-certs.json`
//!   writes. The agent doesn't touch either, so the Windows agent
//!   build doesn't need a Windows file-lock impl.

pub mod agent_pki;
pub mod agent_tls;
#[cfg(feature = "hub")]
pub mod creds;
#[cfg(feature = "hub")]
pub mod envelope;
#[cfg(feature = "hub")]
pub mod flock;
pub mod frame;
#[cfg(feature = "hub")]
pub mod issued_certs;
pub mod osc;
pub mod prio;
pub mod random;
pub mod transport;
#[cfg(feature = "hub")]
pub mod webauthn;
pub mod ws_io;
