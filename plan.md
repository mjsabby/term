# Plan

## 📐 Phase 5 — SSH gateway via tinyssh (design, not started)

Goal: `ssh` to any machine *through the hub* and land in the same
persistent agent sessions the browser uses, so a session moves freely
between SSH clients and browser tabs — start in a terminal, continue in
the browser, or rerun the same `ssh` command after a dropped connection.

### Why it fits

- The agent already is the session server (PTY + scrollback ring +
  controller/viewer model), and the hub already maps one client to one
  mux stream: `AgentLink::open_stream()` → `StreamSink`/`StreamSource`;
  dropping them sends `Close`, which *detaches* (the shell keeps
  running).
- [mjsabby/tinyssh](https://github.com/mjsabby/tinyssh) has a sans-IO
  core: the driver feeds socket bytes in and gets
  `Event::Spawn(SpawnRequest { user, command, pty })`,
  `Event::Resize(WinSize)` and `Event::Hangup`, plus `stdin()` /
  `output()` / `exited()`. Instead of spawning a process, the driver
  attaches the channel to a term session.

### Shape

New `hub/src/ssh/` behind a cargo feature `ssh`; one tokio task per
connection driving tinyssh's `Arena` + `Connection`.

```toml
[ssh]
bind = "[::]:2222"
```

| tinyssh | agent stream |
|---|---|
| `Spawn { pty: Some(p) }` | `open_stream()`, `Open(session, p.size.rows, p.size.cols)`, `TakeControl` |
| `stdin()` | `Data` (≤ 64 KiB/frame), then `stdin_consumed(n)` |
| agent `Data` | `output(false, …)` within `output_room()`; stop reading the stream while full |
| `Resize(ws)` | `Resize(rows, cols)` |
| agent `ControllerChanged(OTHER)` | OSC 2 title: "viewing — type to take control" |
| `Hangup`, EOF, error | drop sink + source → `Close` (detach) |
| agent `Close` (shell exited) | `exited(0)`, close the channel |
| `Paste*` / `Download*` | ignored (browser-only) |

The per-agent stream cap (`MAX_STREAMS_PER_AGENT`) is shared with
browser tabs. SSH attaches count in `attached`, so the SPA's restore bar
won't offer sessions an SSH client is using.

### Addressing

SSH user name = machine id, optionally `+session` (`+` is outside both
id alphabets, `[A-Za-z0-9_-]`, so parsing is unambiguous):

- `ssh -p 2222 threadripper@term.muks.dev` — new session with a random
  id, announced once on connect: `term: threadripper session 3f9c2a1b —
  resume with ssh -p 2222 threadripper+3f9c2a1b@term.muks.dev`.
- `ssh -p 2222 threadripper+build@term.muks.dev` — attach to `build`,
  creating it if missing (`Open`'s existing semantics).
- `exec` without a pty: `ls` (live sessions, as in the sessions panel)
  and `kill <id>`.
- `~/.ssh/config`: `Host tr` / `HostName term.muks.dev` / `Port 2222` /
  `User threadripper`, then `ssh tr`.

### Auth and keys

- User keys are `ssh-ed25519` only (tinyssh). `<data_dir>/ssh-keys.json`
  is managed by `hub-admin add-ssh-key --label laptop [--machines a,b]
  '<authorized_keys line>'`, `list-ssh-keys` and `remove-ssh-key`, with
  the issued-certs pattern (flock, atomic write, fchown to the data_dir
  owner). The hub re-reads it periodically, so removals apply without a
  restart. tinyssh's `Authorizer` closure checks the key; the per-key
  machine allowlist is checked once the user name is parsed.
- Host key: 32-byte seed in `<data_dir>/ssh-host.key` (0600, hub user),
  generated on first start; `hub-admin ssh-host-key` prints the
  `known_hosts` line to pin.
- Log key label + fingerprint, peer, machine, session, attach/detach.

### Controller model

SSH has no pill UI: attaching sends `TakeControl`; when another client
takes control the bridge updates the terminal title, and the next
keystroke takes control back before it is forwarded. The browser keeps
its explicit take/release. (Alternative: a read-only `view` command.)

### Constraints and risks

1. **Not post-quantum** on the client ↔ hub hop: tinyssh only offers
   `curve25519-sha256`, while the rest of term is PQ (browser hybrid
   ML-KEM, agent link SecP384r1MLKEM1024 + ML-DSA-87). Fix in tinyssh:
   add `mlkem768x25519-sha256` (OpenSSH 9.9+, the default since 10.0).
2. **Weaker auth than passkeys**: file-based Ed25519 keys without user
   verification. Mitigate with per-key machine allowlists; later add
   `sk-ssh-ed25519@openssh.com` (FIDO2) to tinyssh so hardware keys and
   passkey providers work for SSH too.
3. **CPU**: tinyssh is x86-64 only and requires VAES, VPCLMULQDQ,
   SHA-NI and ADX at compile time (global `RUSTFLAGS`, no run-time
   fallback). Ship SSH as extra x86-64 hub artifacts
   (`term-hub-ssh-…`); the default artifacts stay generic and aarch64
   stays SSH-less.
4. **Feature subset**: interactive shells only — no port or agent
   forwarding, SFTP or `scp`; files keep using paste / `term-dl`.
5. **Replay size**: attach replays up to 8 MiB of scrollback, which is
   slow over a poor link; an `Open` variant with a replay cap would help.
6. Existing OpenSSH (`sshd`) sessions can't be moved in; only sessions
   started through the gateway are movable.
7. New internet-facing port: tinyssh bounds connections, auth attempts
   and login time; add per-IP rate limiting and `term_ssh_*` metrics.

### Later

- The same bridge inside the agent (`ssh_bind` in `agent.toml`) for
  direct LAN access, attaching in-process to `SessionManager`.
- Carry the shell's exit status in `Close` for an accurate
  `exit-status`.

### Open questions

- Port 2222, or 22 on a dedicated address? Is `machine+session` the
  right user-name syntax?
- Take control on keystroke, or an explicit escape sequence?
- Which tinyssh additions first: ML-KEM key exchange or FIDO2 keys?

## ✅ Phase 4.9 — Restore detached sessions; hub install fixes (just shipped)

- SPA: a visit without a `#…` fragment asks every connected agent for
  its sessions and shows a `restore` bar for the ones no tab is attached
  to anywhere; it reopens them oldest-first. The sessions panel gains
  `open` and shows each session's age; its styles now apply (selectors
  said `.machines`, the list is `#machines`).
- Agent session list adds `age_ms`; the hub field is optional, so older
  agents still work (restore falls back to id order).
- `hub-admin` writes `credentials.json`, `issued-certs.json` and their
  lock files owned by the data_dir owner (fchown before rename). Under
  sudo they used to be root-only, so the hub couldn't start after
  `issue-cert` or read passkeys added with `add-passkey`.
- `install-hub.sh` re-runs chown only the data_dir itself, not its
  contents: the old `chown -R` handed `agent-ca.key` to the hub user.
- `install-agent.ps1`: fixed a line continuation that made every run
  fail with "user … does not exist".
- Verified with Playwright against a local hub + agent: restore offered,
  ordered by creation (ids sorting the other way) with scrollback;
  sessions attached elsewhere not offered; panel `open` reattaches.

## ✅ Phase 4.8 — Built-in ACME client, P-384 (shipped)

- `rustls-acme` dropped (−48 crates in Cargo.lock, nothing added). New
  `hub/src/acme/`: protocol (RFC 8555) adapted from certupdater — P-384
  account key, ES384 JWS, POST-as-GET, `badNonce` retry, `tlsserver`
  profile when offered; a minimal HTTPS/1.1 client (`http.rs`); and
  TLS-ALPN-01 (RFC 8737) answered by `AcmeAcceptor`, which routes
  `acme-tls/1`-only ClientHellos to a permissive challenge config and
  everything else to the PQ browser config.
- Fresh P-384 certificate key per order; cache in
  `<data_dir>/acme/{account.key,<acme-host>.pem}` (0600); renew at 1/3
  remaining lifetime; backoff 5 min → 6 h.
- New knobs: `acme_directory`, `acme_ca_path` (private CAs / Pebble).
- Verified end-to-end against Pebble v2.10.3 (`-strict`, 30% nonce
  rejection): issuance, restart from cache, readable failure on an
  unresolvable domain.

## ✅ Phase 4.7 — Post-quantum crypto (shipped)

Wire- AND on-disk-incompatible with Phase 4.6 installs (hard cutover:
`hub-admin init-ca --rotate`, re-issue every agent cert, add
`ca_path` to agent.toml).

- **Agent link** (`common/src/agent_tls.rs`, shared by hub + agent):
  TLS 1.3 only, SecP384r1MLKEM1024 only, AES-256-GCM only, ML-DSA-87
  only. Agent switched from `ring` (no ML-KEM / ML-DSA) to aws-lc-rs.
- **Agent PKI**: CA, agent leaves, and a new hub agent-link server cert
  (`hub-agent.{crt,key}`, SAN `hub.term-agent.internal`) are all
  ML-DSA-87 (rcgen `aws_lc_rs_unstable`). `agent_bind` no longer
  reuses the browser (ACME) cert; agents pin the agent CA (`ca_path`)
  instead of webpki-roots. Hub/hub-admin refuse an ECDSA CA.
  `hub-admin init-ca` also issues the hub cert; `init-ca --rotate`
  and `issue-hub-cert` added; `issue-cert` also writes `agent-ca.crt`.
- **`/agent/connect`**: the WebSocket is now a byte pipe
  (`common/src/ws_io.rs`) carrying the same mTLS session as
  `agent_bind`. `X-Agent-Cert` / `X-Agent-Auth`, the replay cache and
  the ±5-minute clock-skew requirement are gone. Motivation: ML-DSA
  certs/signatures (~10 KB + ~6 KB base64) blow past common 8 KB
  proxy header limits, and Microsoft Dev Tunnels only negotiates
  classical X25519 — tunnelled agents now get end-to-end PQ anyway.
- **Browser listener**: TLS 1.3 only; hybrid ML-KEM groups
  (X25519MLKEM768 first). `tls_pq = "require"` (default) refuses
  classical-only browsers; `"prefer"` allows fallback. ACME
  TLS-ALPN-01 validation handshakes are exempt. Cert stays ECDSA (no
  browser/public-CA ML-DSA support; Let's Encrypt MTCs ~2027).
- Agent link has TLS session resumption disabled (a resumed TLS 1.3
  handshake skips `AgentClientVerifier`, so revoked certs could get
  back in). `hub-admin` hands `hub-agent.*` to the data_dir owner via
  `fchown` on the tmp file before the rename (no chown-by-path in a
  hub-user-writable dir).
- Tests: in-memory rustls handshakes for both configs (PQ negotiated,
  classical / TLS 1.2 / unlisted / revoked-then-resumed certs refused)
  and a loopback `/agent/connect` end-to-end test (axum +
  tokio-tungstenite).

## ✅ Phase 4.6 — Drop PSK auth, switch agent ↔ hub to client certs over TLS (shipped)

Wire- AND on-disk-incompatible with PSK installs. Old `hub.toml`
files with `psk = "..."` fail to parse (`#[serde(deny_unknown_fields)]`
on `MachineConfig`); old agents fail at the TLS handshake (no client
cert) or HTTP upgrade (no `X-Agent-Cert` header).

### Clean-install support (just shipped)

- `scripts/uninstall-{agent,hub}.{sh,ps1}` — idempotent uninstall:
  stops + removes the systemd unit / Scheduled Task, removes
  binaries, **preserves** config + data by default so re-installs
  reuse them. Opt-in flags (`--purge-config`, `--purge-data`,
  `--remove-user` / `-PurgeConfig`, `-PurgeData`) wipe state when
  the operator really wants a fresh slate.
- `--clean` / `-Clean` flag on all four install scripts: invokes
  the matching uninstall script first, propagating the purge flags.
- README has a dedicated "Uninstall / clean reinstall" section
  before the security notes.

### New CA + cert flow

- `hub-admin init-ca` — explicit one-shot: writes
  `<data_dir>/agent-ca.crt` (0644) + `agent-ca.key` (0600, root-only).
  The hub service user never holds the CA key, so a hub-process
  compromise cannot mint new agent certs.
- `hub-admin issue-cert --id <machine_id>` — mints an ECDSA-P256 leaf
  cert with `urn:term-agent:<machine_id>` SAN URN, writes
  `<id>.crt` + `<id>.key`, AND appends an entry to
  `<data_dir>/issued-certs.json` (flock-protected) so the hub will
  allow this fingerprint.
- `hub-admin list-certs` / `revoke-cert --serial <hex>` / `--id <id>`.
- `hub-admin show-ca` — print agent-ca.crt to stdout.
- Hub re-reads `issued-certs.json` every 30s, so revocations take
  effect without a restart.

### Custom rustls `ClientCertVerifier`

`hub/src/client_verifier.rs` wraps the stock `WebPkiClientVerifier`
and adds (a) fingerprint allow-list check against `issued-certs.json`
and (b) SAN URN extraction + match against the entry's `machine_id`.
All three checks run during the TLS handshake — a mismatch tears
down the TCP connection at the TLS layer, before any application
bytes flow. `handle_connection` only sees connections that already
passed verification.

### WSS-perimeter auth (X-Agent-Cert + X-Agent-Auth) — superseded in 4.7

On `wss://…/agent/connect` the perimeter terminates TLS, so the hub
can't see the client cert. The agent attaches two HTTP upgrade
headers carrying the equivalent assertion:

- `X-Agent-Cert: <base64-no-pad of leaf cert DER>`
- `X-Agent-Auth: <unix_secs>.<nonce_b64u>.<ECDSA-P256 sig>`

Signed payload is domain-separated and includes the `Host:` header
(defeats cross-hub replay). Hub keeps a 10-minute
`(fingerprint, nonce)` cache (defeats same-hub replay within the
±5-minute clock skew window).

### Hello payload

Bumped `HELLO_VERSION` to 2; payload is now just `{ "version": 2 }`.
Identity is bound entirely at the transport layer.

### Deps

- `common`: `rcgen 0.13` (CA + leaf issuance, aws_lc_rs feature) +
  `x509-parser 0.16` (SAN extraction). Both gated behind the `hub`
  feature so the agent doesn't pull them in.
- `hub`: `rustls-webpki` + `rustls-pki-types` for the WS-path chain
  verification.
- `agent`: explicit `ring 0.17` for the WS-path signature.

### Test coverage

192 tests pass workspace-wide:
- `common::agent_pki` — init CA, issue cert, extract SAN, parse +
  verify WS auth header (ring-sign / p256-verify round trip).
- `common::issued_certs` — store load/save/find/remove.
- `hub::client_verifier` — fingerprint allow-list gating, SAN /
  machine_id mismatch rejection.
- `hub::agent_ws` — happy path, missing header, stale ts, replayed
  nonce, host mismatch, fingerprint-not-in-allowlist, replay-cache GC.
- `agent::wsdial` — token cache (unchanged).

---

## ✅ Phases 1–3 — paste + download + polish (shipped)
## ✅ Phase 4.2 — drop tmux, in-agent session manager, controller model (shipped)
## ✅ Phase 4.2.1 — Session admin (ListSessions / KillSession) (shipped)
## ✅ Phase 4.1 — Cross-platform PTY abstraction  (shipped)
## ✅ Phase 4.3 — Windows binary + install  (shipped)
## ✅ Phase 4.4 — Drop webauthn-rs + openssl, hand-roll ES256 WebAuthn  (shipped)
## ✅ Phase 4.5 — CI + security + UX + ops batch  (shipped)

Nine deferred items + GitHub Actions CI for four targets.

### `.github/workflows/ci.yml` — matrix across windows-x64, windows-arm64, linux-x64, linux-arm64

Each runner: `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, `cargo build --workspace --release`, upload
binaries as `term-${target}` artifacts (14-day retention). Separate
`lint` job runs `rustfmt --check` and a `cargo tree | grep
openssl|webauthn-rs` guard that fails the build if either ever
reappears in the dep graph.

### `dl-token` — per-session TERM_DL_TOKEN gate (security fix)

- `term-common::random` module with `os_random_bytes` (Unix:
  `/dev/urandom`, Windows: `BCryptGenRandom`). Shared by webauthn
  challenges, the HMAC secret, and the new session token.
- `Session::dl_token`: 16 random bytes → 22 base64url chars,
  generated at spawn, set as `TERM_DL_TOKEN` env in the shell.
- OSC wire change: `\x1b]5111;dl;<token>;<path>\x07` (was just
  `dl;<path>`). Token check happens in the agent's PTY reader; a
  hostile `cat /etc/motd` on an untrusted host can no longer trick
  the agent into exfiltrating files because the token isn't in the
  PTY output stream.
- `term-dl` reads `TERM_DL_TOKEN`, refuses to emit OSCs without it.

### `paste-cmd` — Windows paste-path injection (UX fix)

- `PasteStyle::{Bracketed, Plain}` chosen at `Session::spawn` from
  the shell name. cmd.exe → Plain (no `\x1b[200~` wrapper, quote
  paths containing spaces); everything else → Bracketed.

### `toml-limits` — resource limits in `agent.toml`

- New optional `[limits]` table with `scrollback_cap_bytes`,
  `idle_ttl_secs`, `max_pending_pastes_per_stream`,
  `max_pending_groups_per_stream`. Defaults preserve pre-Phase-4.5
  behavior.
- Plumbed through `Limits` → `ResolvedConfig` → `SessionManager`
  → `Session::spawn` (scrollback cap) + `handle_paste_begin`
  (paste caps) + `gc_pass` (idle TTL).

### `install-dl` + `install-hub-ps1` — install scripts

- `scripts/install-term-dl.sh` — minimal: copies binary to a
  PATH directory; tries unprivileged install first, falls back to
  sudo.
- `scripts/install-hub.ps1` — Windows hub installer. Copies hub
  binaries to `%ProgramFiles%\term-hub\`, writes config to
  `%ProgramData%\term-hub\hub.toml` (ACL: SYSTEM + Admins only),
  generates a PSK per `-Machines <id:label>` arg, registers a
  Scheduled Task that runs at system boot as SYSTEM.

### `metrics` — `/metrics` Prometheus endpoint

- Bearer-token gated. Exposes: `term_hub_uptime_seconds`,
  `term_hub_active_bearer_tokens`, `term_hub_pending_logins`,
  `term_hub_active_agents`, plus per-agent counters:
  `active_streams`, `agent_bytes_in_total`, `agent_bytes_out_total`,
  `agent_frames_in_total`, `agent_frames_out_total`.
- `AgentLink` gained 4 `AtomicU64` counters incremented in the
  reader/writer hot path; `AppState::start_time` for uptime.

### `spa-progress` + `spa-hints` — SPA UX polish

- Per-tab transfer overlay (bottom-right of pane): one row per
  in-flight paste (↑) / download (↓) with name + progress bar +
  bytes/total. Driven by `setTransfer`/`updateTransfer`/`clearTransfer`
  hooked into the existing paste-send loop and download-receive
  handlers.
- Per-tab hints overlay (top-left of pane): three tips for new
  users (drag-drop, Ctrl-V, `term-dl <path>`). Shown on first
  activation, dismissable via × button, auto-fades after 12 s.

### `agent-tests` — agent integration tests

Four new `#[cfg(unix)] #[tokio::test]`s in `session::tests` that
spawn `/bin/sh` and exercise:

1. `session_attach_writes_and_reads` — controller writes flow to
   PTY, output flows back as `Data` events.
2. `session_dl_token_mismatch_silently_drops` — OSC with wrong
   token does NOT trigger a `DownloadBegin`; same OSC with the
   right token does, end-to-end including `DownloadEnd(OK)`.
3. `session_reattach_replays_scrollback` — second attach sees
   prior session output in `scrollback`.
4. `session_manager_respects_custom_idle_ttl` — `Limits` plumbing
   sanity check.

### Verification

- `cargo test --workspace` on Windows: **145 pass** (was 145 after
  4.4 too — the 4 unix-only integration tests are gated out on
  Windows and only run in CI on the linux runners).
- `cargo clippy --workspace --all-targets --no-deps`: clean.
- Release binaries unchanged in size apart from term-hub (+36 KiB
  for the metrics module): 9.2 / 3.8 / 0.68 / 0.14 MiB.
- Live hub smoke-test: `/metrics` returns 401 unauthorized without
  bearer (correct) and the existing /webauthn endpoints continue
  to return the right JSON shapes.

---

## 🪲 Deferred / known issues

1. **hub-admin migrate** — read pre-Phase-4.4 `credentials.json` and
   convert SecurityKey blobs to our new SEC1 format.
2. **End-to-end real-Yubikey WebAuthn verification** — current
   tests use synthetic signatures.
3. **Browser streaming-to-disk** for big downloads (raises 256 MiB
   browser cap back to 4 GiB wire cap).
4. **Aggregate paste-action 4 GiB cap** (currently per-file).
5. **Resume across reconnect** (PasteBegin/DownloadBegin carry
   `resume_offset`).
6. **Agent CA key lives in the hub-owned data_dir.** The hub user can
   rename `agent-ca.key`, so any root tool that chowns by file name can
   be tricked into handing it over, and systemd's `StateDirectory=`
   re-chowns the whole tree to the hub user whenever the top-level owner
   differs (the README's by-hand install, where `hub-admin init-ca`
   creates the directory as root). Move the CA key to a root-only
   directory outside data_dir.

## Open questions

- Phase 4.6? The remaining list is mostly UX polish + nice-to-haves
  rather than load-bearing work.

Full workspace now compiles + runs on Windows. `term-hub.exe` works
end-to-end (TLS=off mode smoke-tested; /webauthn/register/start
returns the expected JSON shape, /webauthn/login/start 412s before
any credentials are registered). Zero `openssl-sys` anywhere in
`cargo tree --workspace`.

### `common/src/webauthn/` (new, ~700 LOC including tests)

Hand-rolled minimal WebAuthn:

- `cbor.rs` — tiny scanner for the rigid CBOR shapes WebAuthn hands
  us. Supports major types 0..5; no indefinite-length, no tagged.
  ~200 LOC + 12 unit tests.
- `cose.rs` — ES256 COSE key parser. Decodes the 5-entry CBOR map
  `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` to SEC1-uncompressed 65
  bytes. Tolerates extra fields. ~100 LOC + 5 tests.
- `authdata.rs` — parses
  `rpIdHash | flags | signCount | aaguid? | credIdLen? | credId? | cose-key?`.
  Tolerates trailing ED extension blocks. ~150 LOC + 5 tests.
- `client_data.rs` — JSON parse + validate
  type/challenge/origin. Constant-time challenge compare; tolerates
  unknown fields. ~120 LOC + 6 tests.
- `challenge.rs` — 32 random bytes via `/dev/urandom` on Unix,
  `BCryptGenRandom` on Windows. Base64url-no-pad helpers.
  ~100 LOC + 4 tests.
- `mod.rs` — public API: `PublicKeyCredentialCreationOptions::build`,
  `PublicKeyCredentialRequestOptions::build`, `finish_register`,
  `finish_authenticate`. ECDSA verify via `p256` (well-audited
  RustCrypto, pure Rust, no FFI). ~450 LOC + 6 end-to-end tests
  including a signing/verifying round-trip with a generated key.

### Hub + hub-admin rewrites

- `hub/src/webauthn_routes.rs`: 200 LOC, no webauthn-rs types.
- `hub/src/main.rs`: drops `WebauthnBuilder`; only a `url::Url::parse`
  sanity check remains for the configured origin.
- `hub/src/state.rs`: `PendingLogin` now carries the raw `Challenge`
  + the `allowed_ids` list (stale assertions against removed
  credentials get rejected up front).
- `hub-admin/src/main.rs`: `cmd_add` is one `webauthn::finish_register`
  call followed by a CredentialStore append. No envelope-state
  unwrapping.

### Envelope + creds shrink

- `common/src/envelope.rs`: `EnvelopeInner` carries
  `{rp_id, origin, issued_at, challenge_b64u}` instead of
  `SecurityKeyRegistration`. Same HMAC + TTL semantics.
- `common/src/creds.rs`: `StoredCredential` is now plain fields —
  `credential_id_b64`, `credential_public_key_b64` (65-byte SEC1),
  `sign_count`. No opaque `SecurityKey` blob.

### Cross-platform flock

`common/src/flock.rs` ports cleanly to Windows: `LockFileEx` /
`UnlockFileEx` over the whole file with a hand-rolled `OVERLAPPED`
struct. ~120 LOC, no `windows-sys` dep — just two `#[link(name =
"kernel32")]` FFI declarations.

### What this unlocks

- **No `openssl-sys`** anywhere in the dep tree. Windows MSVC build
  needs zero system libraries beyond what ships with Rust.
- **Hub + hub-admin build on Windows.** Verified end-to-end:
  `scripts/build.ps1` now builds all four binaries; `term-hub.exe`
  starts cleanly, responds to `/webauthn/register/start` with the
  expected JSON shape, and 412s on `/webauthn/login/start` when no
  credentials are registered.
- **Faster compile.** Workspace cold build dropped from ~3 minutes
  to ~1 minute on Windows.
- **Smaller hub binary.** 9.2 MiB now vs ~15 MiB before (webauthn-rs
  pulled in nom + a x509 parser + a TPM attestation parser + a fido
  metadata service client + ...).

### Wire / on-disk migration

This phase is **wire-incompatible** with old paste blobs (the envelope
now carries `{challenge_b64u}` instead of a `SecurityKeyRegistration`)
**and on-disk incompatible** with old `credentials.json`. Migration
path for an existing deployment:

1. Upgrade the hub.
2. `hub-admin remove <each-old-cred>` (or rm + restart with empty
   credentials).
3. Re-register passkeys via the SPA.

Since registration takes ~10 seconds per key, this is fine for the
expected deployment size. If we ever need a non-disruptive upgrade
we can add a `hub-admin migrate` subcommand that reads the old
webauthn-rs SecurityKey JSON and extracts the SEC1 pubkey.

### Verification

- `cargo test --workspace`: **140 pass** on Windows (14 agent + 126
  common; the others have no tests yet).
- `cargo clippy --workspace --no-deps`: clean.
- `cargo build --workspace --release`: clean. Binary sizes:
  - `term-hub.exe`    9,159 KiB
  - `term-agent.exe`  3,843 KiB
  - `hub-admin.exe`     681 KiB
  - `term-dl.exe`       143 KiB
- Smoke test: live hub binary on Windows answers `/webauthn/register/
  start` with the exact JSON shape the SPA expects (verified field by
  field against `prepCreateOptions` in `hub/static/app.js`).
- `cargo tree --workspace | grep -E 'openssl|webauthn'`: empty.

---
