//! Embedded SSH server (`ssh` feature, built on tinyssh). Every SSH login
//! is a session owned by the agent: it shows up in the web UI, survives
//! the SSH connection, and `attach` takes over a session a browser opened.
//! Configured by `[ssh]` in agent.toml.

mod bridge;
mod command;
mod keys;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::net::TcpListener;
use tracing::{debug, error, info};

use crate::ConfigSsh;
use crate::session::SessionManager;

const DEFAULT_MAX_CONNECTIONS: usize = 16;

/// Loads the keys, then listens in the background.
pub fn start(cfg: ConfigSsh, sessions: Arc<SessionManager>) -> Result<()> {
    let host_key_path = cfg
        .host_key
        .or_else(keys::default_host_key_path)
        .ok_or_else(|| anyhow!("no default location for the host key; set [ssh] host_key"))?;
    let host_key = keys::load_or_create_host_key(&host_key_path)?;
    let public = host_key.public_key();
    let authorized_path = cfg
        .authorized_keys
        .or_else(keys::default_authorized_keys_path)
        .ok_or_else(|| anyhow!("no home directory; set [ssh] authorized_keys"))?;
    let authorized = keys::AuthorizedKeysFile::open(authorized_path)?;
    let mut config = tinyssh::Config::new(host_key, authorized);
    config.max_connections = cfg
        .max_connections
        .unwrap_or(DEFAULT_MAX_CONNECTIONS)
        .max(1);
    let config: &'static tinyssh::Config = Box::leak(Box::new(config));
    info!(
        path = %host_key_path.display(),
        fingerprint = %keys::fingerprint(&public),
        key = %keys::openssh_public(&public),
        "ssh host key"
    );
    let bind = cfg.bind;
    tokio::spawn(async move {
        let listener = match bind_listener(&bind).await {
            Ok(listener) => listener,
            Err(e) => return error!(%bind, error = %e, "ssh server not started: bind failed"),
        };
        serve(listener, config, sessions).await;
    });
    Ok(())
}

/// Binds `addr`. An unspecified IPv6 address (`[::]`) takes IPv4 too:
/// Windows makes IPv6 sockets IPv6-only by default.
async fn bind_listener(addr: &str) -> std::io::Result<TcpListener> {
    let addr = tokio::net::lookup_host(addr).await?.next().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address to bind")
    })?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// Accepts connections forever, at most `config.max_connections` at a time.
async fn serve(
    listener: TcpListener,
    config: &'static tinyssh::Config,
    sessions: Arc<SessionManager>,
) {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
    info!(addr = ?listener.local_addr().ok(), "ssh server listening");
    let ctx = Arc::new(bridge::Ctx {
        sessions,
        config,
        port,
    });
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                debug!(error = %e, "ssh accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(admission) = config.admit() else {
            debug!(%peer, "ssh connection refused: connection limit reached");
            continue;
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _admission = admission;
            match bridge::serve(stream, peer, &ctx).await {
                Ok(()) => debug!(%peer, "ssh connection closed"),
                Err(e) => info!(%peer, error = %e, "ssh connection ended"),
            }
        });
    }
}

/// End to end with the system OpenSSH client (skipped when it, or
/// `ssh-keygen`, isn't installed).
#[cfg(all(test, unix))]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::process::{Child, Command};

    use super::*;

    struct Fixture {
        dir: PathBuf,
        port: u16,
        sessions: Arc<SessionManager>,
    }

    impl Fixture {
        /// `options` go first, so `-v` wins over `LogLevel=ERROR`.
        fn ssh(&self, key: &str, options: &[&str], command: &[&str]) -> Command {
            let mut cmd = Command::new("ssh");
            cmd.args(["-F", "/dev/null"])
                .args(options)
                .arg("-i")
                .arg(self.dir.join(key))
                .args(["-p", &self.port.to_string()])
                .args([
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                ])
                .args(["-o", "BatchMode=yes", "-o", "LogLevel=ERROR"])
                .arg("tester@127.0.0.1")
                .args(command)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            cmd
        }

        async fn run(&self, command: &[&str]) -> (i32, String) {
            let out = self.ssh("id", &["-T"], command).output().await.unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            (out.status.code().unwrap_or(-1), text)
        }
    }

    fn keygen(path: &Path) -> bool {
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", "384", "-N", "", "-f"])
            .arg(path)
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Reads `child`'s stdout until `needle` shows up (or 10 s pass).
    async fn read_until(child: &mut Child, seen: &mut String, needle: &str) -> bool {
        let stdout = child.stdout.as_mut().unwrap();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !seen.contains(needle) {
            match tokio::time::timeout_at(deadline, stdout.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => seen.push_str(&String::from_utf8_lossy(&buf[..n])),
                _ => return false,
            }
        }
        true
    }

    async fn until<F: AsyncFn() -> bool>(check: F) -> bool {
        for _ in 0..100 {
            if check().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    async fn fixture() -> Option<Fixture> {
        let dir = std::env::temp_dir().join(format!("term-ssh-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if !keygen(&dir.join("id")) || !keygen(&dir.join("other")) {
            eprintln!("ssh-keygen unavailable; skipping");
            return None;
        }
        std::fs::copy(dir.join("id.pub"), dir.join("authorized_keys")).unwrap();
        let host_key = keys::load_or_create_host_key(&dir.join("host_key")).unwrap();
        let authorized = keys::AuthorizedKeysFile::open(dir.join("authorized_keys")).unwrap();
        let mut config = tinyssh::Config::new(host_key, authorized);
        config.max_connections = 4;
        let config: &'static tinyssh::Config = Box::leak(Box::new(config));
        let sessions = SessionManager::new("/bin/sh".into(), crate::Limits::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(serve(listener, config, sessions.clone()));
        Some(Fixture {
            dir,
            port,
            sessions,
        })
    }

    #[tokio::test]
    async fn sessions_move_between_ssh_and_other_clients() {
        if std::process::Command::new("ssh")
            .arg("-V")
            .output()
            .is_err()
        {
            eprintln!("ssh unavailable; skipping");
            return;
        }
        let Some(fx) = fixture().await else { return };

        // Only authorized keys get in.
        let refused = fx.ssh("other", &["-T"], &["ls"]).output().await.unwrap();
        assert_eq!(
            refused.status.code(),
            Some(255),
            "an unlisted key must be refused"
        );
        assert_eq!(fx.run(&["ls"]).await, (0, "no sessions\n".into()));

        // Clients that offer the post-quantum hybrid (OpenSSH 9.9+) get it.
        let kex = std::process::Command::new("ssh")
            .args(["-Q", "kex"])
            .output()
            .unwrap();
        if String::from_utf8_lossy(&kex.stdout)
            .lines()
            .any(|m| m == "mlkem768x25519-sha256")
        {
            let out = fx.ssh("id", &["-v", "-T"], &["ls"]).output().await.unwrap();
            let log = String::from_utf8_lossy(&out.stderr);
            assert!(
                log.contains("kex: algorithm: mlkem768x25519-sha256"),
                "{log}"
            );
        }

        // A session a browser tab started (hub stream 1) and left.
        let web = fx
            .sessions
            .lookup_or_spawn(&"web-1".into(), (24, 80))
            .await
            .unwrap();
        web.attach(1, (24, 80)).await;
        web.write_input_from(1, b"echo from-web-$((6*7))\n").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        web.detach(1).await;

        // ssh takes it over: scrollback first, then live input.
        let mut child = fx
            .ssh("id", &["-tt"], &["attach", "web-1"])
            .spawn()
            .unwrap();
        let mut seen = String::new();
        assert!(
            read_until(&mut child, &mut seen, "from-web-42").await,
            "{seen}"
        );
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"echo via-ssh-$((5*5))\n").await.unwrap();
        assert!(
            read_until(&mut child, &mut seen, "via-ssh-25").await,
            "{seen}"
        );
        assert!(until(async || web.attached_count().await == 1).await);
        let ssh_controls = web.controller().await;
        assert!(ssh_controls.is_some_and(|c| c >= crate::session::LOCAL_ATTACH_BASE));

        // The browser takes over. Terminal replies and focus reports from
        // the ssh side (now a viewer) leave control alone; a keystroke
        // takes it back.
        web.attach(1, (24, 80)).await;
        web.take_control(1).await;
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"\x1b[I\x1b[24;80R").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(web.controller().await, Some(1));
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"echo retake-$((9*9))\n").await.unwrap();
        assert!(
            read_until(&mut child, &mut seen, "retake-81").await,
            "{seen}"
        );
        let ssh_controls = web.controller().await;
        assert!(ssh_controls.is_some_and(|c| c >= crate::session::LOCAL_ATTACH_BASE));
        web.detach(1).await;

        // Hanging up detaches; the session lives on for the web UI.
        child.kill().await.unwrap();
        assert!(until(async || web.attached_count().await == 0).await);
        assert!(fx.sessions.get("web-1").await.is_some());

        // `attach` without an id picks the most recently detached session.
        let mut child = fx.ssh("id", &["-tt"], &["attach"]).spawn().unwrap();
        let mut seen = String::new();
        assert!(
            read_until(&mut child, &mut seen, "via-ssh-25").await,
            "{seen}"
        );
        child.kill().await.unwrap();

        let (code, listing) = fx.run(&["ls"]).await;
        assert_eq!(code, 0);
        assert!(
            listing.starts_with("ID") && listing.contains("web-1"),
            "{listing}"
        );
        assert_eq!(
            fx.run(&["kill", "web-1"]).await,
            (0, "killed web-1\n".into())
        );
        assert!(fx.sessions.get("web-1").await.is_none());
        assert_eq!(fx.run(&["attach", "web-1"]).await.0, 1);
        assert_eq!(fx.run(&["uptime"]).await.0, 2);

        // A plain login starts a new session; exiting the shell ends ssh.
        let mut child = fx.ssh("id", &["-tt"], &[]).spawn().unwrap();
        let mut seen = String::new();
        assert!(
            read_until(&mut child, &mut seen, "term: session ssh-").await,
            "{seen}"
        );
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"exit\n").await.unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        assert!(matches!(status, Ok(Ok(s)) if s.success()), "{status:?}");

        let _ = std::fs::remove_dir_all(&fx.dir);
    }
}
