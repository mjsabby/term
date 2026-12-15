//! Key material for the embedded SSH server: the P-384 host key file, the
//! OpenSSH `authorized_keys` file (re-read when it changes), and
//! OpenSSH-style formatting for the logs.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};
use tinyssh::{HostKey, PublicKey};
use tracing::{info, warn};

/// The only key type tinyssh accepts.
pub const KEY_TYPE: &str = "ecdsa-sha2-nistp384";
const CURVE: &str = "nistp384";
const POINT_LEN: usize = 97;
const SCALAR_LEN: usize = 48;

/// SSH wire encoding: string type, string curve, string point.
fn key_blob(key: &PublicKey) -> Vec<u8> {
    let point: &[u8] = key.as_bytes();
    let mut blob = Vec::new();
    for part in [KEY_TYPE.as_bytes(), CURVE.as_bytes(), point] {
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        blob.extend_from_slice(&len.to_be_bytes());
        blob.extend_from_slice(part);
    }
    blob
}

/// `ecdsa-sha2-nistp384 AAAA…`, as in a `.pub` or `known_hosts` file.
pub fn openssh_public(key: &PublicKey) -> String {
    format!("{KEY_TYPE} {}", STANDARD.encode(key_blob(key)))
}

/// `SHA256:…`, the fingerprint `ssh` shows when it first connects.
pub fn fingerprint(key: &PublicKey) -> String {
    format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(key_blob(key)))
    )
}

/// The next SSH `string` in `buf`.
fn take_string<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = buf.split_first_chunk::<4>()?;
    let (value, rest) = rest.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
    *buf = rest;
    Some(value)
}

/// A P-384 public key from its OpenSSH blob.
fn parse_blob(mut blob: &[u8]) -> Option<PublicKey> {
    if take_string(&mut blob)? != KEY_TYPE.as_bytes() || take_string(&mut blob)? != CURVE.as_bytes()
    {
        return None;
    }
    let point = <&[u8; POINT_LEN]>::try_from(take_string(&mut blob)?).ok()?;
    if !blob.is_empty() {
        return None;
    }
    PublicKey::from_bytes(point)
}

/// The usable keys in `authorized_keys` text, and how many lines were
/// skipped. Only `ecdsa-sha2-nistp384` lines without options count:
/// options such as `command=` or `from=` restrict a key in ways this
/// server can't enforce, so those keys get nothing rather than a shell.
pub fn parse_authorized_keys(text: &str) -> (Vec<PublicKey>, usize) {
    let mut keys = Vec::new();
    let mut skipped = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let key = match (fields.next(), fields.next()) {
            (Some(KEY_TYPE), Some(b64)) => {
                STANDARD.decode(b64).ok().and_then(|blob| parse_blob(&blob))
            }
            _ => None,
        };
        match key {
            Some(key) => keys.push(key),
            None => skipped += 1,
        }
    }
    (keys, skipped)
}

/// The `authorized_keys` file as a tinyssh [`tinyssh::Authorizer`]. It is
/// re-read whenever its size or modification time changes, so added and
/// removed keys apply without a restart; an unreadable file authorizes
/// nobody.
pub struct AuthorizedKeysFile {
    path: PathBuf,
    state: Mutex<Loaded>,
}

struct Loaded {
    stamp: Option<(SystemTime, u64)>,
    keys: Vec<PublicKey>,
}

impl AuthorizedKeysFile {
    pub fn open(path: PathBuf) -> Result<Self> {
        let stamp = stamp(&path);
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let (keys, skipped) = parse_authorized_keys(&text);
        log_keys(&path, keys.len(), skipped);
        Ok(Self {
            path,
            state: Mutex::new(Loaded { stamp, keys }),
        })
    }

    fn allows(&self, key: &PublicKey) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = stamp(&self.path);
        if now != state.stamp {
            let (keys, skipped) = std::fs::read_to_string(&self.path)
                .map(|text| parse_authorized_keys(&text))
                .unwrap_or_default();
            log_keys(&self.path, keys.len(), skipped);
            *state = Loaded { stamp: now, keys };
        }
        state.keys.contains(key)
    }
}

impl tinyssh::Authorizer for AuthorizedKeysFile {
    fn authorize(&self, _user: &str, key: &PublicKey) -> bool {
        self.allows(key)
    }
}

fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn log_keys(path: &Path, usable: usize, skipped: usize) {
    if usable == 0 {
        warn!(path = %path.display(), skipped, "ssh: no usable {KEY_TYPE} keys in authorized_keys");
    } else {
        info!(path = %path.display(), keys = usable, skipped, "ssh: authorized keys loaded");
    }
}

/// The host key in `path` (96 hex digits, as tinysshd writes it),
/// generated with mode 0600 on first start.
pub fn load_or_create_host_key(path: &Path) -> Result<HostKey> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_hex::<SCALAR_LEN>(text.trim())
            .and_then(|bytes| HostKey::from_bytes(&bytes))
            .ok_or_else(|| {
                anyhow!(
                    "{}: expected a P-384 private key (96 hex digits)",
                    path.display()
                )
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = HostKey::generate().map_err(|e| anyhow!("generate ssh host key: {e}"))?;
            if let Some(dir) = path.parent() {
                create_private_dir(dir).with_context(|| format!("create {}", dir.display()))?;
            }
            write_private(path, format!("{}\n", hex(&key.to_bytes())).as_bytes())
                .with_context(|| format!("write {}", path.display()))?;
            info!(path = %path.display(), "ssh: generated host key");
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    std::io::Write::write_all(&mut options.open(path)?, contents)
}

/// Exactly `N` bytes written as `2N` hex digits.
fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.as_bytes();
    if digits.len() != 2 * N || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Default host key location; see `ConfigSsh::host_key`.
pub fn default_host_key_path() -> Option<PathBuf> {
    if let Some(dirs) = std::env::var_os("STATE_DIRECTORY") {
        // systemd's StateDirectory= (a list if the unit names several).
        return std::env::split_paths(&dirs)
            .next()
            .map(|dir| dir.join("ssh_host_key"));
    }
    #[cfg(windows)]
    let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("term-agent");
    #[cfg(not(windows))]
    let dir = home_dir()?.join(".local").join("state").join("term-agent");
    Some(dir.join("ssh_host_key"))
}

/// `~/.ssh/authorized_keys` of the agent's user.
pub fn default_authorized_keys_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".ssh").join("authorized_keys"))
}

fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    // `ssh-keygen -t ecdsa -b 384`, and `ssh-keygen -lf` of it.
    const PUB: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBCv7fYbxFvyl/hoz5DVHpzkg0c4zj4i/4rG0J7GjmRBWoUa6bHEYH5pKI/a1Zu5NyjlSUJdEvhqjDGUSHDZTACC40FmT4Al+FBavSbXWmHc9qPo4CySkpXcWuhy5ZsOAEA==";
    const FINGERPRINT: &str = "SHA256:/bPaIbGrJhCxz9GifznamTaJj7/AHmXdxAeQvG7XpXc";

    #[test]
    fn matches_openssh_encoding_and_fingerprint() {
        let (keys, skipped) = parse_authorized_keys(&format!("{PUB} user@host\n"));
        assert_eq!((keys.len(), skipped), (1, 0));
        assert_eq!(openssh_public(&keys[0]), PUB);
        assert_eq!(fingerprint(&keys[0]), FINGERPRINT);
    }

    #[test]
    fn skips_other_types_options_and_junk() {
        let text = format!(
            "# comment\n\n\
             ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ1oD1oSZk1sxrRFnNhP1Dcv5H6U9mfGLA3mUMnEmVc4 x\n\
             command=\"true\" {PUB}\n\
             {KEY_TYPE} not-base64\n\
             {KEY_TYPE} {}\n\
             {PUB}\n",
            STANDARD.encode(b"short")
        );
        let (keys, skipped) = parse_authorized_keys(&text);
        assert_eq!((keys.len(), skipped), (1, 4));
    }

    #[test]
    fn host_key_is_generated_once_then_reloaded() {
        let dir = std::env::temp_dir().join(format!("term-ssh-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state").join("ssh_host_key");
        let first = load_or_create_host_key(&path).unwrap().public_key();
        let again = load_or_create_host_key(&path).unwrap().public_key();
        assert_eq!(first, again);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "zz").unwrap();
        assert!(load_or_create_host_key(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
