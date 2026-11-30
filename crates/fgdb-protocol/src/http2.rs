//! One bounded HTTP/2 request stream carrying the unchanged native FGP bytes.
//!
//! The foundation owns HTTP/2 framing, HPACK, connection/stream state and flow
//! control. This adapter admits one POST /v1/fgp with application/fgp, then maps
//! its DATA to the ordinary FGP byte stream. HTTP 200 and END_STREAM are transport
//! events: neither acknowledges a result nor releases a durable result owner.
//!
//! The preface and request headers are read lazily, so the ordinary FGP owner's
//! establishment deadline covers the complete HTTP/2 and FGP handshake.
//!
//! Use the cancellation-resumable FGP FrameReader/FrameWriter. Server writes
//! and flushes remain under the FrameWriter's fresh authorization guard. A
//! partial DATA frame retains its exact unacknowledged input suffix. The
//! adapter's read pump never writes or flushes pending application output; a
//! server's lower TLS read lane must preserve the same fence. Client transports
//! retain the ordinary Client cancellation contract and may service their own
//! TLS buffers while reading; they do not supply server authority guards.
//! A guarded write may flush at a DATA boundary to service HTTP/2 controls and
//! avoid a bidirectional flow-control deadlock.

use crate::transport::DuplexIo;
use asupersync::Cx;
use asupersync::bytes::{Bytes, BytesMut};
use asupersync::codec::{Decoder, Encoder};
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame};
use asupersync::http::h2::frame::WindowUpdateFrame;
use asupersync::http::h2::{Connection, ErrorCode, Frame, FrameCodec, Header, Settings};
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, ErrorKind};
use std::net::Ipv6Addr;

const FRAME_BYTES: usize = 16 * 1024;
const FRAME_HEADER_BYTES: usize = 9;
const READ_AHEAD: usize = 4096;
const INPUT_BYTES: usize = FRAME_BYTES + FRAME_HEADER_BYTES + READ_AHEAD;
const RECEIVE_BYTES: usize = 65_535;
const HEADER_BYTES: u32 = 8 * 1024;
const HEADER_COUNT: usize = 128;
const CONTROL_FRAMES: usize = 32;
const FRAMES_PER_POLL: usize = 16;

/// Explicit authority policy for the native FGP HTTP/2 endpoint.
///
/// Hosts have no port; IPv6 literals include brackets. Request authorities may
/// add a valid numeric port. Matching is ASCII case-insensitive and admits no
/// wildcard, userinfo, escaped hostname or path. This is envelope admission;
// all database selection and authorization still belong to native FGP.
#[derive(Clone, Debug)]
pub struct Http2Config {
    hosts: Vec<String>,
}

impl Http2Config {
    pub fn new(allowed_hosts: Vec<String>) -> io::Result<Self> {
        if allowed_hosts.is_empty()
            || allowed_hosts
                .iter()
                .any(|host| authority_host(host) != Some(host.as_str()))
        {
            return Err(refusal(ErrorKind::InvalidInput));
        }
        Ok(Self {
            hosts: allowed_hosts,
        })
    }

    fn admits(&self, headers: &[Header], secure: bool) -> bool {
        if !admissible_headers(headers) {
            return false;
        }
        let field = |name| {
            headers
                .iter()
                .find(|header| header.name == name)
                .map(|header| header.value.as_str())
        };
        let Some(authority) = field(":authority") else {
            return false;
        };
        let Some(host) = authority_host(authority) else {
            return false;
        };
        field(":method") == Some("POST")
            && field(":path") == Some("/v1/fgp")
            && field(":scheme") == Some(if secure { "https" } else { "http" })
            && field("content-type") == Some("application/fgp")
            && field("host").is_none_or(|value| value.eq_ignore_ascii_case(authority))
            && self
                .hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }
}

fn admissible_headers(headers: &[Header]) -> bool {
    if headers.len() > HEADER_COUNT {
        return false;
    }
    let mut names = BTreeSet::new();
    headers.iter().all(|header| {
        names.insert(header.name.as_str())
            && header.value.bytes().all(|byte| (32..=126).contains(&byte))
            && !matches!(
                header.name.as_str(),
                "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-length"
                    | "content-encoding"
                    | "te"
                    | "trailer"
                    | "origin"
                    | "expect"
            )
    })
}

fn admits_response(headers: &[Header]) -> bool {
    admissible_headers(headers)
        && headers
            .iter()
            .any(|header| header.name == ":status" && header.value == "200")
        && headers
            .iter()
            .any(|header| header.name == "content-type" && header.value == "application/fgp")
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn authority_host(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')? + 1;
        authority[1..end].parse::<Ipv6Addr>().ok()?;
        let suffix = &authority[end + 1..];
        if !suffix.is_empty() && !suffix.strip_prefix(':').is_some_and(valid_port) {
            return None;
        }
        return Some(&authority[..=end]);
    }
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || port.is_some_and(|port| !valid_port(port))
    {
        return None;
    }
    Some(host)
}

struct DataWrite {
    wire: BytesMut,
    payload: Bytes,
    written: usize,
    accepted: usize,
}

struct ControlWrite {
    wire: BytesMut,
    written: usize,
    response: bool,
}

enum Endpoint {
    Server { config: Http2Config, secure: bool },
    Client,
}

/// A single admitted HTTP/2 stream as an asynchronous native FGP transport.
///
/// Receive DATA is bounded by the 65,535-byte stream window. Application bytes
/// replenish stream credit only when returned by poll_read. The foundation's
/// connection-level updates are held until matching bytes have been consumed;
/// discarded padding counts as consumed immediately. Empty DATA has no retained
/// queue entry. HTTP/2 controls have a separate fixed queue ceiling.
///
/// Only one application DATA frame, at most 16 KiB, is pending for output. A
/// window-starved write continues parsing bounded incoming traffic, including
/// WINDOW_UPDATE, without admitting an unbounded application queue. Reset is
/// terminal. A peer END_STREAM closes only the input half after retained bytes;
/// a normal GOAWAY allows the already admitted request to finish.
///
/// Additional request streams, request trailers, content encodings, explicit
/// Content-Length and Origin are outside this dedicated full-duplex profile.
/// A server's underlying stream must not flush buffered application ciphertext
/// from its read implementation. Client streams retain their native TLS I/O
/// behavior and do not claim the server's fresh-authorization output fence.
pub struct Http2Io<T> {
    io: T,
    cx: Cx,
    endpoint: Endpoint,
    codec: FrameCodec,
    connection: Connection,
    preface_at: usize,
    input: BytesMut,
    stream: Option<u32>,
    headers_received: bool,
    response_sent: bool,
    received: VecDeque<u8>,
    received_bytes: usize,
    peer_ended: bool,
    data: Option<DataWrite>,
    application_dirty: bool,
    control: Option<ControlWrite>,
    controls: VecDeque<Frame>,
    connection_credit_pending: u32,
    connection_credit_released: u32,
    stream_credit_pending: u32,
    shutting_down: bool,
    failed: Option<ErrorKind>,
}

impl<T: DuplexIo> Http2Io<T> {
    /// Wrap a dedicated cleartext prior-knowledge or TLS HTTP/2 connection.
    ///
    /// The host must select HTTP/2 before calling this constructor. No HTTP/1
    /// upgrade or protocol sniffing occurs. The secure flag must describe the
    /// actual transport and fixes the only admitted :scheme.
    pub fn server(cx: &Cx, io: T, config: Http2Config, secure: bool) -> io::Result<Self> {
        Self::new(cx, io, Endpoint::Server { config, secure })
    }

    /// Establish one full-duplex native FGP request on a caller-owned stream.
    ///
    /// No application bytes are accepted until the request is flushed and the
    /// peer supplies the exact successful response profile. A secure stream
    /// must already have verified its TLS identity and negotiated h2. The host
    /// owns the establishment deadline; the native Client bounds this operation
    /// together with FGP authentication. Redirects and informational responses
    /// are refused, and no request is retried.
    pub async fn client(cx: &Cx, io: T, authority: &str, secure: bool) -> io::Result<Self> {
        let mut stream = Self::client_start(cx, io, authority, secure)?;
        core::future::poll_fn(|task| stream.poll_admission(task)).await?;
        Ok(stream)
    }

    fn client_start(cx: &Cx, io: T, authority: &str, secure: bool) -> io::Result<Self> {
        if !crate::client::valid_authority(authority) {
            return Err(refusal(ErrorKind::InvalidInput));
        }
        let mut stream = Self::new(cx, io, Endpoint::Client)?;
        stream.connection.queue_initial_settings();
        let id = stream
            .connection
            .open_stream(
                vec![
                    Header::new(":method", "POST"),
                    Header::new(":scheme", if secure { "https" } else { "http" }),
                    Header::new(":path", "/v1/fgp"),
                    Header::new(":authority", authority),
                    Header::new("content-type", "application/fgp"),
                ],
                false,
            )
            .map_err(|_| refusal(ErrorKind::InvalidData))?;
        stream.stream = Some(id);
        stream.collect_controls()?;
        stream.control = Some(ControlWrite {
            wire: BytesMut::from(CLIENT_PREFACE),
            written: 0,
            response: false,
        });
        Ok(stream)
    }

    fn new(cx: &Cx, io: T, endpoint: Endpoint) -> io::Result<Self> {
        cx.checkpoint()
            .map_err(|_| refusal(ErrorKind::ConnectionAborted))?;
        let client = matches!(endpoint, Endpoint::Client);
        let settings = Settings {
            header_table_size: 4096,
            enable_push: false,
            max_concurrent_streams: 1,
            initial_window_size: RECEIVE_BYTES as u32,
            max_frame_size: FRAME_BYTES as u32,
            max_header_list_size: HEADER_BYTES,
            ..if client {
                Settings::client()
            } else {
                Settings::server()
            }
        };
        let mut codec = FrameCodec::new();
        codec.set_max_frame_size(FRAME_BYTES as u32);
        Ok(Self {
            io,
            cx: cx.clone(),
            endpoint,
            codec,
            connection: if client {
                Connection::client(settings)
            } else {
                Connection::server(settings)
            },
            preface_at: if client { CLIENT_PREFACE.len() } else { 0 },
            input: BytesMut::new(),
            stream: None,
            headers_received: false,
            response_sent: false,
            received: VecDeque::with_capacity(RECEIVE_BYTES),
            received_bytes: 0,
            peer_ended: false,
            data: None,
            application_dirty: false,
            control: None,
            controls: VecDeque::new(),
            connection_credit_pending: 0,
            connection_credit_released: 0,
            stream_credit_pending: 0,
            shutting_down: false,
            failed: None,
        })
    }

    fn poll_admission(&mut self, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.check() {
            return Poll::Ready(Err(error));
        }
        // Emit at most one lower write or flush, just as the established
        // carrier does. Reading can still progress while request output waits.
        if let Poll::Ready(Err(error)) = self.poll_control(task) {
            return Poll::Ready(Err(error));
        }
        let mut read_attempted = false;
        for _ in 0..FRAMES_PER_POLL {
            if self.response_sent && !self.has_control() {
                return Poll::Ready(Ok(()));
            }
            match self.poll_incoming(task, &mut read_attempted) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    if self.has_control() {
                        task.waker().wake_by_ref();
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }

    fn fail(&mut self, kind: ErrorKind) -> io::Error {
        if kind != ErrorKind::Interrupted {
            self.failed = Some(kind);
        }
        refusal(kind)
    }

    fn check(&mut self) -> io::Result<()> {
        if let Some(kind) = self.failed {
            return Err(refusal(kind));
        }
        if self.cx.checkpoint().is_err() {
            return Err(self.fail(ErrorKind::ConnectionAborted));
        }
        Ok(())
    }

    fn protected_output_pending(&self) -> bool {
        self.data.is_some() || self.application_dirty
    }

    fn has_control(&self) -> bool {
        self.control.is_some()
            || !self.controls.is_empty()
            || self.stream_credit_pending != 0
            || (self.connection_credit_pending != 0 && self.connection_credit_released != 0)
    }

    /// Drain after EVERY processed frame, even when it produces no event.
    /// The foundation's queue must never become a second unbounded queue.
    fn collect_controls(&mut self) -> io::Result<()> {
        while let Some(frame) = self.connection.next_frame() {
            match frame {
                Frame::WindowUpdate(update) if update.stream_id == 0 => {
                    self.connection_credit_pending = self
                        .connection_credit_pending
                        .checked_add(update.increment)
                        .ok_or_else(|| self.fail(ErrorKind::InvalidData))?;
                }
                Frame::WindowUpdate(update) if Some(update.stream_id) == self.stream => {
                    self.stream_credit_pending = self
                        .stream_credit_pending
                        .checked_add(update.increment)
                        .ok_or_else(|| self.fail(ErrorKind::InvalidData))?;
                }
                Frame::Data(data) if !data.data.is_empty() => {
                    // Application DATA is extracted synchronously by poll_write.
                    return Err(self.fail(ErrorKind::InvalidData));
                }
                frame => {
                    if self.controls.len() == CONTROL_FRAMES {
                        return Err(self.fail(ErrorKind::InvalidData));
                    }
                    self.controls.push_back(frame);
                }
            }
        }
        Ok(())
    }

    fn next_control(&mut self) -> Option<Frame> {
        if let Some(frame) = self.controls.pop_front() {
            return Some(frame);
        }
        if self.stream_credit_pending != 0 {
            let stream = self.stream?;
            let increment = core::mem::take(&mut self.stream_credit_pending);
            return Some(Frame::WindowUpdate(WindowUpdateFrame::new(
                stream, increment,
            )));
        }
        let increment = self
            .connection_credit_pending
            .min(self.connection_credit_released);
        if increment != 0 {
            self.connection_credit_pending -= increment;
            self.connection_credit_released -= increment;
            return Some(Frame::WindowUpdate(WindowUpdateFrame::new(0, increment)));
        }
        None
    }

    /// Called only with a clean application-output boundary. Each invocation
    /// makes at most ONE lower write OR flush, never both.
    fn poll_control(&mut self, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.protected_output_pending() || self.preface_at != CLIENT_PREFACE.len() {
            return Poll::Ready(Ok(()));
        }
        if self.control.is_none() {
            let Some(frame) = self.next_control() else {
                return Poll::Ready(Ok(()));
            };
            let response = matches!(self.endpoint, Endpoint::Server { .. })
                && matches!(&frame, Frame::Headers(_));
            let mut wire = BytesMut::new();
            if self.codec.encode(frame, &mut wire).is_err() {
                return Poll::Ready(Err(self.fail(ErrorKind::InvalidData)));
            }
            self.control = Some(ControlWrite {
                wire,
                written: 0,
                response,
            });
        }
        let Some(pending) = self.control.as_mut() else {
            return Poll::Ready(Err(self.fail(ErrorKind::InvalidData)));
        };
        if pending.written < pending.wire.len() {
            let remaining = &pending.wire[pending.written..];
            match Pin::new(&mut self.io).poll_write(task, remaining) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(error.kind()))),
                Poll::Ready(Ok(count)) if count != 0 && count <= remaining.len() => {
                    pending.written += count;
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Ok(_)) => Poll::Ready(Err(self.fail(ErrorKind::WriteZero))),
            }
        } else {
            match Pin::new(&mut self.io).poll_flush(task) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(error.kind()))),
                Poll::Ready(Ok(())) => {
                    self.response_sent |= pending.response;
                    self.control = None;
                    if self.has_control() {
                        task.waker().wake_by_ref();
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    fn receive(&mut self, frame: Frame) -> io::Result<()> {
        let padding = match &frame {
            Frame::Data(data) => {
                if !self.headers_received
                    || Some(data.stream_id) != self.stream
                    || data.data.len() > RECEIVE_BYTES.saturating_sub(self.received_bytes)
                {
                    return Err(self.fail(ErrorKind::InvalidData));
                }
                data.flow_controlled_len
                    .checked_sub(data.data.len() as u32)
                    .ok_or_else(|| self.fail(ErrorKind::InvalidData))?
            }
            // The initial header block may have CONTINUATION fragments, but
            // no second header block is admitted on this dedicated connection.
            Frame::Headers(_) if self.headers_received => {
                return Err(self.fail(ErrorKind::InvalidData));
            }
            _ => 0,
        };
        let event = self
            .connection
            .process_frame(frame)
            .map_err(|_| self.fail(ErrorKind::InvalidData))?;
        self.connection_credit_released = self
            .connection_credit_released
            .checked_add(padding)
            .ok_or_else(|| self.fail(ErrorKind::InvalidData))?;
        match event {
            Some(ReceivedFrame::Headers {
                stream_id,
                headers,
                end_stream,
            }) => {
                let admitted = match &self.endpoint {
                    Endpoint::Server { config, secure } => {
                        self.stream.is_none() && config.admits(&headers, *secure)
                    }
                    Endpoint::Client => self.stream == Some(stream_id) && admits_response(&headers),
                };
                if self.headers_received || end_stream || !admitted {
                    return Err(self.fail(ErrorKind::InvalidData));
                }
                self.headers_received = true;
                self.stream = Some(stream_id);
                self.connection
                    .defer_stream_receive_window(stream_id)
                    .map_err(|_| self.fail(ErrorKind::InvalidData))?;
                if matches!(self.endpoint, Endpoint::Client) {
                    self.response_sent = true;
                } else {
                    self.connection
                        .send_headers(
                            stream_id,
                            vec![
                                Header::new(":status", "200"),
                                Header::new("content-type", "application/fgp"),
                            ],
                            false,
                        )
                        .map_err(|_| self.fail(ErrorKind::InvalidData))?;
                }
            }
            Some(ReceivedFrame::Data {
                stream_id,
                data,
                end_stream,
            }) => {
                if Some(stream_id) != self.stream || self.peer_ended {
                    return Err(self.fail(ErrorKind::InvalidData));
                }
                self.received_bytes += data.len();
                if !data.is_empty() {
                    self.received.extend(data.iter().copied());
                }
                self.peer_ended = end_stream;
            }
            Some(ReceivedFrame::Reset { .. }) | Some(ReceivedFrame::PushPromise { .. }) => {
                return Err(self.fail(ErrorKind::ConnectionAborted));
            }
            Some(ReceivedFrame::GoAway {
                last_stream_id,
                error_code,
                ..
            }) => {
                // GOAWAY only excludes locally initiated streams above its
                // last accepted ID. A server's request is peer-initiated; a
                // client's request must be explicitly covered by that limit.
                if error_code != ErrorCode::NoError
                    || self.stream.is_none()
                    || (matches!(self.endpoint, Endpoint::Client)
                        && self.stream.is_some_and(|id| id > last_stream_id))
                {
                    return Err(self.fail(ErrorKind::ConnectionAborted));
                }
            }
            None => {}
        }
        self.collect_controls()
    }

    /// Parse one peer frame without ever writing or flushing. The supplied flag
    /// limits each caller's pump to one lower read, independently of its frame cap.
    fn poll_incoming(
        &mut self,
        task: &mut Context<'_>,
        read_attempted: &mut bool,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.preface_at != CLIENT_PREFACE.len() {
                let count = self.input.len().min(CLIENT_PREFACE.len() - self.preface_at);
                if self.input[..count] != CLIENT_PREFACE[self.preface_at..self.preface_at + count] {
                    return Poll::Ready(Err(self.fail(ErrorKind::InvalidData)));
                }
                self.input.advance(count);
                self.preface_at += count;
                if self.preface_at == CLIENT_PREFACE.len() {
                    self.connection.queue_initial_settings();
                    if let Err(error) = self.collect_controls() {
                        return Poll::Ready(Err(error));
                    }
                    task.waker().wake_by_ref();
                }
            }
            if self.preface_at == CLIENT_PREFACE.len() {
                match self.codec.decode(&mut self.input) {
                    Ok(Some(frame)) => return Poll::Ready(self.receive(frame)),
                    Err(_) => return Poll::Ready(Err(self.fail(ErrorKind::InvalidData))),
                    Ok(None) => {}
                }
            }
            if *read_attempted {
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
            *read_attempted = true;
            let mut scratch = [0; READ_AHEAD];
            let mut buffer = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.io).poll_read(task, &mut buffer) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.fail(error.kind()))),
                Poll::Ready(Ok(())) if buffer.filled().is_empty() => {
                    return Poll::Ready(Err(self.fail(ErrorKind::UnexpectedEof)));
                }
                Poll::Ready(Ok(())) => {
                    if buffer.filled().len() > INPUT_BYTES.saturating_sub(self.input.len()) {
                        return Poll::Ready(Err(self.fail(ErrorKind::InvalidData)));
                    }
                    self.input.put_slice(buffer.filled());
                }
            }
        }
    }

    fn deliver(&mut self, output: &mut ReadBuf<'_>) -> io::Result<bool> {
        if !self.response_sent {
            return Ok(false);
        }
        let (front, _) = self.received.as_slices();
        if front.is_empty() {
            return Ok(false);
        }
        let count = output.remaining().min(front.len());
        output.put_slice(&front[..count]);
        drop(self.received.drain(..count));
        self.received_bytes -= count;
        let Some(stream) = self.stream else {
            return Err(self.fail(ErrorKind::InvalidData));
        };
        self.connection
            .release_stream_receive_capacity(stream, count as u32)
            .map_err(|_| self.fail(ErrorKind::InvalidData))?;
        self.connection_credit_released = self
            .connection_credit_released
            .checked_add(count as u32)
            .ok_or_else(|| self.fail(ErrorKind::InvalidData))?;
        self.collect_controls()?;
        Ok(true)
    }

    /// Freshly guarded flush at a complete HTTP/2 DATA boundary. A successful
    /// flush clears only the transport fence; it is never an FGP result ACK.
    fn poll_guarded_boundary(&mut self, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        debug_assert!(self.data.is_none());
        match Pin::new(&mut self.io).poll_flush(task) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(error.kind()))),
            Poll::Ready(Ok(())) => {
                self.application_dirty = false;
                task.waker().wake_by_ref();
                Poll::Ready(Ok(()))
            }
        }
    }

    /// The ordinary FGP owner awaits its send without concurrently polling a
    /// reader. A blocked lower write must therefore still drain peer input:
    /// both sides may have filled a small duplex buffer halfway through DATA.
    /// This helper attempts at most one read and one complete incoming frame,
    /// never writes or flushes, and never advances the pending output suffix.
    /// Progress schedules a new poll with a fresh FGP send guard. With no
    /// progress, readiness remains the responsibility of the underlying I/O.
    fn poll_blocked_input<U>(&mut self, task: &mut Context<'_>) -> Poll<io::Result<U>> {
        let mut read_attempted = false;
        match self.poll_incoming(task, &mut read_attempted) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                task.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn refusal(kind: ErrorKind) -> io::Error {
    io::Error::new(kind, "HTTP/2 byte transport refused")
}

impl<T: DuplexIo> AsyncRead for Http2Io<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        if this.shutting_down {
            return Poll::Ready(Ok(()));
        }
        if !this.protected_output_pending() {
            if let Poll::Ready(Err(error)) = this.poll_control(task) {
                return Poll::Ready(Err(error));
            }
        }
        let mut read_attempted = false;
        for _ in 0..FRAMES_PER_POLL {
            if let Err(error) = this.check() {
                return Poll::Ready(Err(error));
            }
            match this.deliver(output) {
                Ok(true) => {
                    if this.has_control() {
                        task.waker().wake_by_ref();
                    }
                    return Poll::Ready(Ok(()));
                }
                Err(error) => return Poll::Ready(Err(error)),
                Ok(false) => {}
            }
            if this.peer_ended && this.response_sent {
                return Poll::Ready(Ok(()));
            }
            // Keep draining peer input even during a partial outgoing DATA
            // frame: two small duplex buffers can otherwise block each other.
            // The underlying read lane must never write/flush; the server's
            // fenced TLS wrapper defers such work until a guarded write poll.
            match this.poll_incoming(task, &mut read_attempted) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    if this.has_control() {
                        task.waker().wake_by_ref();
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        task.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<T: DuplexIo> AsyncWrite for Http2Io<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        if this.shutting_down {
            return Poll::Ready(Err(this.fail(ErrorKind::BrokenPipe)));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(stream) = this.stream.filter(|_| this.response_sent) else {
            return Poll::Ready(Err(this.fail(ErrorKind::InvalidInput)));
        };
        if this.data.is_none() {
            if this.application_dirty
                && (this.has_control() || this.connection.available_send_capacity(stream) == 0)
            {
                return match this.poll_guarded_boundary(task) {
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => Poll::Pending,
                    Poll::Pending => this.poll_blocked_input(task),
                };
            }
            if !this.application_dirty && this.has_control() {
                return match this.poll_control(task) {
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        task.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Pending => this.poll_blocked_input(task),
                };
            }
            let mut read_attempted = false;
            for _ in 0..FRAMES_PER_POLL {
                let capacity = this
                    .connection
                    .available_send_capacity(stream)
                    .min(FRAME_BYTES);
                if capacity != 0 {
                    let count = bytes.len().min(capacity);
                    let payload = Bytes::from(bytes[..count].to_vec());
                    if this
                        .connection
                        .send_data(stream, payload.clone(), false)
                        .is_err()
                    {
                        return Poll::Ready(Err(this.fail(ErrorKind::InvalidData)));
                    }
                    let Some(Frame::Data(frame)) = this.connection.next_frame() else {
                        return Poll::Ready(Err(this.fail(ErrorKind::InvalidData)));
                    };
                    if frame.data.len() != count {
                        return Poll::Ready(Err(this.fail(ErrorKind::InvalidData)));
                    }
                    let mut wire = BytesMut::new();
                    if this.codec.encode(Frame::Data(frame), &mut wire).is_err() {
                        return Poll::Ready(Err(this.fail(ErrorKind::InvalidData)));
                    }
                    this.data = Some(DataWrite {
                        wire,
                        payload,
                        written: 0,
                        accepted: 0,
                    });
                    break;
                }
                match this.poll_incoming(task, &mut read_attempted) {
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        if this.has_control() {
                            task.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            if this.data.is_none() {
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let Some(pending) = this.data.as_mut() else {
            return Poll::Ready(Err(this.fail(ErrorKind::InvalidData)));
        };
        if !bytes.starts_with(&pending.payload[pending.accepted..]) {
            return Poll::Ready(Err(this.fail(ErrorKind::InvalidInput)));
        }
        // Even Pending may have retained TLS ciphertext. Reads cannot clear
        // this fence, and no control may interleave into this partial frame.
        this.application_dirty = true;
        let remaining = &pending.wire[pending.written..];
        match Pin::new(&mut this.io).poll_write(task, remaining) {
            Poll::Pending => this.poll_blocked_input(task),
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.fail(error.kind()))),
            Poll::Ready(Ok(count)) if count != 0 && count <= remaining.len() => {
                pending.written += count;
                let accepted = pending.written.saturating_sub(FRAME_HEADER_BYTES);
                let payload_count = accepted - pending.accepted;
                pending.accepted = accepted;
                if pending.written == pending.wire.len() {
                    this.data = None;
                }
                if payload_count == 0 {
                    task.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(payload_count))
                }
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(this.fail(ErrorKind::WriteZero))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        if this.protected_output_pending() {
            // A flush may advance only bytes already accepted by the lower
            // transport, never the retained unacknowledged DATA suffix.
            return match Pin::new(&mut this.io).poll_flush(task) {
                Poll::Pending => this.poll_blocked_input(task),
                Poll::Ready(Err(error)) => Poll::Ready(Err(this.fail(error.kind()))),
                Poll::Ready(Ok(())) => {
                    if this.data.is_none() {
                        this.application_dirty = false;
                    }
                    Poll::Ready(Ok(()))
                }
            };
        }
        if this.has_control() {
            return match this.poll_control(task) {
                Poll::Ready(Ok(())) if this.has_control() => {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Pending => this.poll_blocked_input(task),
                result => result,
            };
        }
        match Pin::new(&mut this.io).poll_flush(task) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.fail(error.kind()))),
            Poll::Pending => this.poll_blocked_input(task),
            result => result,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        if this.protected_output_pending() {
            return Poll::Ready(Err(refusal(ErrorKind::InvalidInput)));
        }
        if !this.shutting_down {
            let Some(stream) = this.stream.filter(|_| this.response_sent) else {
                return Poll::Ready(Err(this.fail(ErrorKind::InvalidInput)));
            };
            this.shutting_down = true;
            if this
                .connection
                .send_data(stream, Bytes::new(), true)
                .is_err()
            {
                return Poll::Ready(Err(this.fail(ErrorKind::InvalidData)));
            }
            this.connection.goaway(ErrorCode::NoError, Bytes::new());
            if let Err(error) = this.collect_controls() {
                return Poll::Ready(Err(error));
            }
        }
        if this.has_control() {
            return match this.poll_control(task) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Pending => this.poll_blocked_input(task),
            };
        }
        match Pin::new(&mut this.io).poll_shutdown(task) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.fail(error.kind()))),
            Poll::Pending => this.poll_blocked_input(task),
            result => result,
        }
    }
}

#[cfg(test)]
mod tests;
