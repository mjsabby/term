//! What an SSH client can ask for (`ssh HOST [COMMAND]`), and the session
//! lookups behind it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use term_common::frame::MAX_SESSION_ID_LEN;

use crate::session::{Session, SessionManager};

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// A new session, named or `ssh-<random>` (also: no command at all).
    New(Option<String>),
    /// Reattach to a session, or to the most recently detached one.
    Attach(Option<String>),
    List,
    Kill(String),
    Help,
}

pub const USAGE: &str = "\
usage: ssh [-t] HOST [COMMAND]
  (none), new [ID]  start a session, named ID or ssh-<random>
  attach [ID]       reattach to ID, or to the most recently detached session
  ls                list sessions
  kill ID           end a session
Sessions keep running when ssh disconnects; reopen them here or in the web UI.
";

pub fn parse(command: Option<&[u8]>) -> Result<Command, String> {
    let Some(raw) = command else {
        return Ok(Command::New(None));
    };
    let text = std::str::from_utf8(raw).map_err(|_| "the command is not UTF-8".to_string())?;
    let mut words = text.split_ascii_whitespace();
    let (verb, arg) = (words.next(), words.next());
    if words.next().is_some() {
        return Err(format!("too many arguments: {text}"));
    }
    Ok(match (verb, arg) {
        (None, _) | (Some("new"), None) => Command::New(None),
        (Some("new"), Some(id)) => Command::New(Some(session_id(id)?)),
        (Some("attach"), id) => Command::Attach(id.map(session_id).transpose()?),
        (Some("ls"), None) => Command::List,
        (Some("kill"), Some(id)) => Command::Kill(session_id(id)?),
        (Some("help"), None) => Command::Help,
        _ => return Err(format!("unknown command: {text}")),
    })
}

/// Ids the web UI can open too: 1–64 of `[A-Za-z0-9_-]`.
fn session_id(id: &str) -> Result<String, String> {
    let max = usize::try_from(MAX_SESSION_ID_LEN).unwrap_or(usize::MAX);
    let valid = (1..=max).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid {
        Ok(id.to_owned())
    } else {
        Err(format!(
            "invalid session id {id:?} (1-{max} of A-Z a-z 0-9 _ -)"
        ))
    }
}

/// A fresh `ssh-xxxxxxxx` id.
pub fn random_id() -> String {
    let mut bytes = [0u8; 4];
    term_common::random::fill(&mut bytes);
    let mut id = String::from("ssh-");
    for b in bytes {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

/// The live session detached most recently, if any.
pub async fn most_recent_detached(sessions: &SessionManager) -> Option<Arc<Session>> {
    let mut best: Option<(Instant, Arc<Session>)> = None;
    for s in sessions.list().await {
        if s.exited().await || s.attached_count().await > 0 {
            continue;
        }
        let at = s.last_attached_at().await;
        if best.as_ref().is_none_or(|(t, _)| at > *t) {
            best = Some((at, s));
        }
    }
    best.map(|(_, s)| s)
}

/// `ls` output, oldest session first.
pub async fn list(sessions: &SessionManager, eol: &str) -> String {
    let now = Instant::now();
    let mut rows = Vec::new();
    for s in sessions.list().await {
        if s.exited().await {
            continue;
        }
        let idle = now.saturating_duration_since(s.last_attached_at().await);
        rows.push((s.created_at, s.id.clone(), s.attached_count().await, idle));
    }
    if rows.is_empty() {
        return format!("no sessions{eol}");
    }
    rows.sort_by_key(|row| row.0);
    let width = rows.iter().map(|row| row.1.len()).max().unwrap_or(0).max(2);
    let mut out = format!("{:width$}  ATTACHED  IDLE  AGE{eol}", "ID");
    for (created, id, attached, idle) in rows {
        let age = now.saturating_duration_since(created);
        out.push_str(&format!(
            "{id:width$}  {attached:>8}  {:>4}  {:>3}{eol}",
            short(idle),
            short(age)
        ));
    }
    out
}

/// 42s / 5m / 3h / 2d, as the web UI shows durations.
fn short(d: Duration) -> String {
    match d.as_secs() {
        s @ 0..60 => format!("{s}s"),
        s @ 60..3600 => format!("{}m", s / 60),
        s @ 3600..86400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Command, String> {
        parse(Some(s.as_bytes()))
    }

    #[test]
    fn parses_commands() {
        assert_eq!(parse(None), Ok(Command::New(None)));
        assert_eq!(p(""), Ok(Command::New(None)));
        assert_eq!(p("new"), Ok(Command::New(None)));
        assert_eq!(p("new build"), Ok(Command::New(Some("build".into()))));
        assert_eq!(p("attach"), Ok(Command::Attach(None)));
        assert_eq!(
            p(" attach  ab12_cd-34 "),
            Ok(Command::Attach(Some("ab12_cd-34".into())))
        );
        assert_eq!(p("ls"), Ok(Command::List));
        assert_eq!(p("kill x"), Ok(Command::Kill("x".into())));
        assert_eq!(p("help"), Ok(Command::Help));
    }

    #[test]
    fn rejects_bad_commands_and_ids() {
        for bad in [
            "kill",
            "ls -l",
            "uptime",
            "attach a b",
            "attach ../x",
            "new a;b",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
        assert!(p(&format!("attach {}", "x".repeat(65))).is_err());
        assert!(p(&format!("attach {}", "x".repeat(64))).is_ok());
        assert!(parse(Some(&[0xff])).is_err());
    }

    #[test]
    fn random_ids_are_valid() {
        let id = random_id();
        assert!(id.starts_with("ssh-") && id.len() == 12);
        assert_eq!(session_id(&id), Ok(id.clone()));
    }

    #[test]
    fn short_durations() {
        assert_eq!(short(Duration::from_secs(59)), "59s");
        assert_eq!(short(Duration::from_secs(60)), "1m");
        assert_eq!(short(Duration::from_secs(7200)), "2h");
        assert_eq!(short(Duration::from_secs(3 * 86400)), "3d");
    }
}
