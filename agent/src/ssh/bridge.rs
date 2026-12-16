//! One SSH connection. Driven like tinyssh's own server loop, but the
//! channel is wired to an agent session instead of a child process: the
//! client is one more attachment of a persistent session, so hanging up
//! only detaches it, and the web UI (or another ssh) can take it over.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tinyssh::{Arena, Connection, Error, Event, WinSize};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{info, warn};

use super::command::{self, Command};
use crate::session::{LOCAL_ATTACH_BASE, Session, SessionEvent, SessionManager, StreamId};

const ESC: u8 = 0x1b;

/// Shared by every connection.
pub struct Ctx {
    pub sessions: Arc<SessionManager>,
    pub config: &'static tinyssh::Config,
    /// The listening port, for the "reattach with" hint.
    pub port: u16,
}

/// Serves one client until it disconnects. Its session (if any) is
/// detached, never killed.
pub async fn serve(stream: TcpStream, peer: SocketAddr, ctx: &Ctx) -> Result<(), Error> {
    // TCP_NODELAY, and keepalive: a client that vanished without closing
    // (sleep, an expired NAT entry) is dropped, freeing its slot and
    // detaching its session.
    tinyssh::configure_stream(&stream)?;
    let mut arena = Arena::new(ctx.config);
    let (memory, _) = arena.split();
    let mut conn = Connection::new(ctx.config, memory)?;
    let mut link = Link::default();
    let deadline = Instant::now().checked_add(ctx.config.login_timeout);
    let result = drive(&stream, peer, &mut conn, &mut link, ctx, deadline).await;
    link.detach().await;
    // Best effort: deliver a final DISCONNECT, if any.
    let _ = timeout(Duration::from_secs(1), flush(&stream, &mut conn)).await;
    match result {
        Err(Error::Disconnected) => Ok(()),
        other => other,
    }
}

/// The server side of the client's session channel.
#[derive(Default)]
struct Link {
    attachment: Option<Attachment>,
    /// Bytes for the client, sent as its window allows.
    out: Outbox,
    /// Exit status to report once `out` is empty.
    exit: Option<u32>,
}

struct Attachment {
    session: Arc<Session>,
    id: StreamId,
    events: broadcast::Receiver<SessionEvent>,
}

impl Link {
    async fn detach(&mut self) {
        if let Some(a) = self.attachment.take() {
            a.session.detach(a.id).await;
            info!(session = %a.session.id, "ssh client detached");
        }
    }

    /// Prints `text`, then ends the channel with `code`.
    fn finish(&mut self, text: String, code: u32) {
        self.out.push(text.into_bytes());
        self.exit = Some(code);
    }
}

/// Output chunks: the scrollback replay, then live session output.
#[derive(Default)]
struct Outbox {
    chunks: VecDeque<Arc<Vec<u8>>>,
    /// Bytes of the front chunk already sent.
    sent: usize,
}

impl Outbox {
    fn push(&mut self, bytes: impl Into<Arc<Vec<u8>>>) {
        let bytes = bytes.into();
        if !bytes.is_empty() {
            self.chunks.push_back(bytes);
        }
    }

    fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    fn front(&self) -> &[u8] {
        self.chunks
            .front()
            .and_then(|c| c.get(self.sent..))
            .unwrap_or_default()
    }

    fn advance(&mut self, n: usize) {
        self.sent = self.sent.saturating_add(n);
        if self.chunks.front().is_some_and(|c| self.sent >= c.len()) {
            self.chunks.pop_front();
            self.sent = 0;
        }
    }

    fn clear(&mut self) {
        self.chunks.clear();
        self.sent = 0;
    }
}

/// An event from the connection, copied out of its buffers.
enum Request {
    Start {
        command: Option<Vec<u8>>,
        size: Option<WinSize>,
    },
    Resize(WinSize),
    Hangup,
}

enum Wake {
    Readable(io::Result<()>),
    Writable(io::Result<()>),
    Session(Result<SessionEvent, RecvError>),
    Timeout,
    Stalled,
}

async fn drive(
    stream: &TcpStream,
    peer: SocketAddr,
    conn: &mut Connection<'_>,
    link: &mut Link,
    ctx: &Ctx,
    deadline: Option<Instant>,
) -> Result<(), Error> {
    let mut logged_in = false;
    loop {
        // Gives way to other tasks now and then: a peer that keeps the
        // socket busy must not monopolize the runtime.
        tokio::task::coop::consume_budget().await;
        loop {
            let request = match conn.poll()? {
                None => break,
                Some(Event::Spawn(r)) => Request::Start {
                    command: r.command.map(<[u8]>::to_vec),
                    size: r.pty.map(|p| p.size),
                },
                Some(Event::Resize(size)) => Request::Resize(size),
                Some(Event::Hangup) => Request::Hangup,
            };
            match request {
                Request::Start { command, size } => {
                    start(link, ctx, command.as_deref(), size).await
                }
                Request::Resize(size) => {
                    if let Some(a) = &link.attachment {
                        let (rows, cols) = dims(size);
                        a.session.resize_for(a.id, rows, cols).await;
                    }
                }
                Request::Hangup => {
                    link.detach().await;
                    link.out.clear();
                    link.exit = None;
                }
            }
        }
        if !logged_in && conn.is_authenticated() {
            logged_in = true;
            info!(%peer, user = conn.user().unwrap_or_default(), "ssh login");
        }

        // Output, as far as the client's window allows.
        loop {
            let n = link.out.front().len().min(conn.output_room());
            if n == 0 {
                break;
            }
            conn.output(false, link.out.front().get(..n).unwrap_or_default())?;
            link.out.advance(n);
        }
        // The shell exited, or a one-shot command is done: say so once
        // all of the output is out.
        if link.out.is_empty()
            && let Some(code) = link.exit.take()
        {
            link.detach().await;
            conn.exited(code)?;
            continue;
        }

        // Keystrokes go to the session, and typing takes control back from
        // a browser tab that took it. Input starting with ESC doesn't take
        // control and is dropped while viewing: a viewer's terminal answers
        // the session's queries (cursor position, device attributes,
        // colors) and reports focus and mouse events by itself, and those
        // must neither steal control nor reach the program twice.
        while !conn.stdin().is_empty() {
            let input = conn.stdin();
            let n = input.len();
            if let Some(a) = &link.attachment {
                let mut controls = a.session.is_controller(a.id).await;
                if !controls && input.first() != Some(&ESC) {
                    controls = a.session.take_control(a.id).await;
                }
                if controls {
                    a.session.write_input_from(a.id, input).await;
                }
            }
            conn.stdin_consumed(n)?;
        }

        if conn.is_closed() {
            return Ok(());
        }

        let want_write = !conn.write_buf().is_empty();
        let want_read = conn.wants_read();
        let want_timeout = !conn.is_authenticated() && deadline.is_some();
        // Checked here as well: a busy connection can delay the timer.
        if want_timeout && deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::Timeout);
        }
        // Session output is taken only once the last of it was sent, so a
        // slow client falls behind the session (and skips ahead, as a
        // browser does) instead of buffering without bound.
        let want_event = link.out.is_empty() && link.exit.is_none() && link.attachment.is_some();
        let events = link.attachment.as_mut().map(|a| &mut a.events);
        let wake = tokio::select! {
            biased;
            () = sleep_until(deadline.unwrap_or_else(Instant::now)), if want_timeout => Wake::Timeout,
            r = stream.writable(), if want_write => Wake::Writable(r),
            r = stream.readable(), if want_read => Wake::Readable(r),
            ev = next_event(events), if want_event => Wake::Session(ev),
            else => Wake::Stalled,
        };

        match wake {
            Wake::Writable(ready) => {
                ready?;
                match stream.try_write(conn.write_buf()) {
                    Ok(n) => conn.write_done(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Wake::Readable(ready) => {
                ready?;
                match stream.try_read(conn.read_buf()) {
                    Ok(0) => return Err(Error::Disconnected),
                    Ok(n) => conn.read_done(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Wake::Session(Ok(SessionEvent::Data(bytes))) => link.out.push(bytes),
            Wake::Session(Ok(SessionEvent::ControllerChanged { .. })) => {}
            // The shell exited. Its status isn't tracked; report success.
            Wake::Session(Ok(SessionEvent::Closed) | Err(RecvError::Closed)) => {
                link.exit = Some(0);
            }
            Wake::Session(Err(RecvError::Lagged(n))) => {
                warn!(lagged = n, "ssh client fell behind the session output");
            }
            Wake::Timeout => return Err(Error::Timeout),
            Wake::Stalled => return Err(Error::Protocol("connection stalled")),
        }
    }
}

/// Handles a session request: runs a one-shot command, or attaches the
/// channel to a (new or existing) session.
async fn start(link: &mut Link, ctx: &Ctx, command: Option<&[u8]>, size: Option<WinSize>) {
    // One channel at a time: a new request replaces the previous one.
    link.detach().await;
    link.out.clear();
    link.exit = None;
    // With a pty the client's terminal is raw, so lines need CR LF.
    let eol = if size.is_some() { "\r\n" } else { "\n" };
    let usage = || command::USAGE.replace('\n', eol);
    let cmd = match command::parse(command) {
        Ok(cmd) => cmd,
        Err(e) => return link.finish(format!("term-agent: {e}{eol}{}", usage()), 2),
    };
    let sessions = &ctx.sessions;
    let dims = size.map(dims).unwrap_or((24, 80));
    let (session, fresh) = match cmd {
        Command::Help => return link.finish(usage(), 0),
        Command::List => return link.finish(command::list(sessions, eol).await, 0),
        Command::Kill(id) => return kill(link, sessions, &id, eol).await,
        Command::New(_) | Command::Attach(_) if size.is_none() => {
            let msg = format!("term-agent: a session needs a terminal; use ssh -t{eol}");
            return link.finish(msg, 1);
        }
        Command::New(id) => {
            let id = match id {
                Some(id) if sessions.get(&id).await.is_some() => {
                    let msg = format!("term-agent: session {id} exists; use attach {id}{eol}");
                    return link.finish(msg, 1);
                }
                Some(id) => id,
                None => command::random_id(),
            };
            match sessions.lookup_or_spawn(&id, dims).await {
                Ok(session) => (session, true),
                Err(e) => return link.finish(format!("term-agent: {e}{eol}"), 1),
            }
        }
        Command::Attach(Some(id)) => match sessions.get(&id).await {
            Some(session) => (session, false),
            None => {
                let msg = format!("term-agent: no session {id}; `ls` lists them{eol}");
                return link.finish(msg, 1);
            }
        },
        Command::Attach(None) => match command::most_recent_detached(sessions).await {
            Some(session) => (session, false),
            None => {
                let msg = format!("term-agent: no detached session; `ls` lists them{eol}");
                return link.finish(msg, 1);
            }
        },
    };

    let id = next_attach_id();
    let attached = session.attach(id, dims).await;
    if !attached.became_controller {
        session.take_control(id).await;
    }
    info!(session = %session.id, fresh, "ssh client attached");
    if fresh {
        let sid = &session.id;
        link.out.push(
            format!(
                "term: session {sid} keeps running if ssh disconnects; reopen it in the web UI \
                 or with: ssh -t -p {} <host> attach {sid}\r\n",
                ctx.port
            )
            .into_bytes(),
        );
    }
    link.out.push(attached.scrollback);
    link.attachment = Some(Attachment {
        session,
        id,
        events: attached.event_rx,
    });
}

async fn kill(link: &mut Link, sessions: &SessionManager, id: &str, eol: &str) {
    match sessions.remove(&id.to_owned()).await {
        Some(session) => {
            session.kill().await;
            info!(session = %id, "session killed over ssh");
            link.finish(format!("killed {id}{eol}"), 0);
        }
        None => link.finish(format!("term-agent: no session {id}{eol}"), 1),
    }
}

/// Rows and columns for the PTY; zero (unspecified) falls back to 24 × 80.
fn dims(size: WinSize) -> (u16, u16) {
    let pick = |value: u16, default: u16| if value == 0 { default } else { value };
    (pick(size.rows, 24), pick(size.cols, 80))
}

/// An attach id in the agent-local range ([`LOCAL_ATTACH_BASE`]).
fn next_attach_id() -> StreamId {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    LOCAL_ATTACH_BASE | (NEXT.fetch_add(1, Ordering::Relaxed) & !LOCAL_ATTACH_BASE)
}

async fn next_event(
    events: Option<&mut broadcast::Receiver<SessionEvent>>,
) -> Result<SessionEvent, RecvError> {
    match events {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn flush(stream: &TcpStream, conn: &mut Connection<'_>) -> io::Result<()> {
    while !conn.write_buf().is_empty() {
        stream.writable().await?;
        match stream.try_write(conn.write_buf()) {
            Ok(n) => conn.write_done(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
