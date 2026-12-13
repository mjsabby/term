//! Byte-stream adapter over a WebSocket, so the hub-link TLS session
//! can run *inside* `/agent/connect` exactly as it runs over raw TCP.
//!
//! The WebSocket is just a pipe: every `poll_write` becomes one binary
//! message and incoming binary messages are concatenated back into a
//! byte stream. A TLS-terminating perimeter (e.g. a Microsoft Dev
//! Tunnel) therefore only ever sees ciphertext of the inner,
//! post-quantum TLS session (see [`crate::agent_tls`]).
//!
//! Generic over the WebSocket message type: the caller passes two
//! conversion functions, so the hub (axum) and the agent
//! (tokio-tungstenite) share one adapter.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use futures_core::Stream;
use futures_sink::Sink;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Largest payload put into a single WebSocket message. TLS records
/// are ≤ ~16 KiB, so in practice each message carries one or a few.
pub const MAX_WS_WRITE: usize = 64 * 1024;

/// Upper bound the receiving side should configure for one WebSocket
/// message on the hub link (comfortably above [`MAX_WS_WRITE`]).
pub const MAX_WS_MESSAGE: usize = 256 * 1024;

/// How the adapter treats an incoming WebSocket message.
pub enum WsIn {
    /// Payload bytes of a binary message.
    Data(Bytes),
    /// Control frame (ping/pong) — the WebSocket library answers pings itself.
    Skip,
    /// Peer closed the WebSocket.
    Close,
    /// Message type the hub link never uses (e.g. text).
    Invalid,
}

/// `AsyncRead + AsyncWrite` over a WebSocket (`Stream` of messages +
/// `Sink` of messages). Writers must `flush` to push data out — the
/// WebSocket sinks buffer until flushed.
pub struct WsByteStream<S, M> {
    inner: S,
    classify: fn(M) -> WsIn,
    binary: fn(Bytes) -> M,
    pending: Bytes,
    eof: bool,
}

impl<S, M> WsByteStream<S, M> {
    /// `classify` maps an incoming message; `binary` builds an outgoing
    /// binary message.
    pub fn new(inner: S, classify: fn(M) -> WsIn, binary: fn(Bytes) -> M) -> Self {
        Self {
            inner,
            classify,
            binary,
            pending: Bytes::new(),
            eof: false,
        }
    }
}

impl<S, M, E> AsyncRead for WsByteStream<S, M>
where
    S: Stream<Item = Result<M, E>> + Unpin,
    E: std::fmt::Display,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let n = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending[..n]);
                self.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.inner).poll_next(cx)) {
                Some(Ok(msg)) => match (self.classify)(msg) {
                    WsIn::Data(b) => self.pending = b,
                    WsIn::Skip => {}
                    WsIn::Close => self.eof = true,
                    WsIn::Invalid => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected non-binary websocket message on hub link",
                        )));
                    }
                },
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
                None => self.eof = true,
            }
        }
    }
}

impl<S, M> AsyncWrite for WsByteStream<S, M>
where
    S: Sink<M> + Unpin,
    S::Error: std::fmt::Display,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(Pin::new(&mut self.inner).poll_ready(cx)).map_err(sink_err)?;
        let n = buf.len().min(MAX_WS_WRITE);
        let msg = (self.binary)(Bytes::copy_from_slice(&buf[..n]));
        Pin::new(&mut self.inner)
            .start_send(msg)
            .map_err(sink_err)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(sink_err)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx).map_err(sink_err)
    }
}

fn sink_err<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    enum Msg {
        Bin(Bytes),
        Ping,
        Text,
        Close,
    }

    fn classify(m: Msg) -> WsIn {
        match m {
            Msg::Bin(b) => WsIn::Data(b),
            Msg::Ping => WsIn::Skip,
            Msg::Text => WsIn::Invalid,
            Msg::Close => WsIn::Close,
        }
    }

    fn stream(fake: Fake) -> WsByteStream<Fake, Msg> {
        WsByteStream::new(fake, classify, Msg::Bin)
    }

    /// In-memory WebSocket: yields `incoming`, records sent messages.
    #[derive(Default)]
    struct Fake {
        incoming: VecDeque<Msg>,
        sent: Vec<Bytes>,
        flushed: usize,
    }

    impl Stream for Fake {
        type Item = Result<Msg, String>;
        fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.incoming.pop_front().map(Ok))
        }
    }

    impl Sink<Msg> for Fake {
        type Error = String;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), String>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(mut self: Pin<&mut Self>, item: Msg) -> Result<(), String> {
            match item {
                Msg::Bin(b) => self.sent.push(b),
                _ => return Err("non-binary".into()),
            }
            Ok(())
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), String>> {
            self.flushed += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), String>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn reads_concatenate_binary_messages_and_skip_control() {
        let fake = Fake {
            incoming: VecDeque::from([
                Msg::Bin(Bytes::from_static(b"hel")),
                Msg::Ping,
                Msg::Bin(Bytes::new()),
                Msg::Bin(Bytes::from_static(b"lo")),
                Msg::Close,
                Msg::Bin(Bytes::from_static(b"after-close")),
            ]),
            ..Default::default()
        };
        let mut s = stream(fake);
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello");
    }

    #[tokio::test]
    async fn text_message_is_an_error() {
        let fake = Fake {
            incoming: VecDeque::from([Msg::Text]),
            ..Default::default()
        };
        let mut s = stream(fake);
        let mut out = [0u8; 8];
        let err = s.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn writes_are_chunked_into_messages_and_flush_reaches_sink() {
        let mut s = stream(Fake::default());
        let big = vec![7u8; MAX_WS_WRITE + 10];
        s.write_all(&big).await.unwrap();
        s.flush().await.unwrap();
        let sent: Vec<usize> = s.inner.sent.iter().map(|b| b.len()).collect();
        assert_eq!(sent, vec![MAX_WS_WRITE, 10]);
        assert_eq!(s.inner.flushed, 1);
    }
}
