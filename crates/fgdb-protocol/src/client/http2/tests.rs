use super::*;
use crate::body::{Auth, AuthOk, Body, Credential, HelloAck};
use crate::client::CLIENT_MAX_FRAME;
use crate::transport::TransportError;
use crate::{Binding, Decoder, Frame, FrameKind, FrameLimits, SessionBinding, StreamId};
use asupersync::Budget;
use asupersync::bytes::{Bytes, BytesMut};
use asupersync::codec::{Decoder as _, Encoder as _};
use asupersync::http::h2::connection::CLIENT_PREFACE;
use asupersync::http::h2::{Connection, Frame as H2Frame, FrameCodec, Header, Settings};
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::{TimerDriverHandle, VirtualClock};
use asupersync::types::{CancelKind, Time};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};

struct WireState {
    input: VecDeque<u8>,
    output: Vec<u8>,
    read_step: usize,
    write_step: usize,
    flushes: usize,
    blocked_write: bool,
    blocked_flush: bool,
    dropped: bool,
}

struct Wire(Arc<Mutex<WireState>>);

fn wire() -> (Wire, Arc<Mutex<WireState>>) {
    let state = Arc::new(Mutex::new(WireState {
        input: VecDeque::new(),
        output: Vec::new(),
        read_step: usize::MAX,
        write_step: usize::MAX,
        flushes: 0,
        blocked_write: false,
        blocked_flush: false,
        dropped: false,
    }));
    (Wire(Arc::clone(&state)), state)
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.0.lock().unwrap().dropped = true;
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.input.is_empty() {
            return Poll::Pending;
        }
        let count = buffer
            .remaining()
            .min(state.input.len())
            .min(state.read_step);
        for _ in 0..count {
            buffer.put_slice(&[state.input.pop_front().unwrap()]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        if state.blocked_write {
            return Poll::Pending;
        }
        let count = bytes.len().min(state.write_step);
        state.output.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if state.blocked_flush {
            return Poll::Pending;
        }
        state.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn with_clock(test: impl FnOnce(&Cx, &VirtualClock, &TimerDriverHandle)) {
    let clock = Arc::new(VirtualClock::new());
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let runtime = RuntimeBuilder::current_thread()
        .with_timer_driver(timer.clone())
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on(async { test(&cx, &clock, &timer) });
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn request<F: Future>(mut operation: Pin<&mut F>, state: &Arc<Mutex<WireState>>) -> Vec<u8> {
    let mut task = Context::from_waker(Waker::noop());
    for _ in 0..4096 {
        assert!(operation.as_mut().poll(&mut task).is_pending());
        let state = state.lock().unwrap();
        // The preface, initial SETTINGS and request HEADERS each flush once.
        if state.flushes >= 3 {
            assert!(state.output.starts_with(CLIENT_PREFACE));
            return state.output.clone();
        }
    }
    panic!("client did not flush the bounded request");
}

fn response(request: &[u8], headers: Vec<Header>, end_stream: bool, payload: Vec<u8>) -> Vec<u8> {
    let mut peer = Connection::server(Settings::server());
    peer.queue_initial_settings();
    let mut codec = FrameCodec::new();
    let mut input = BytesMut::from(&request[CLIENT_PREFACE.len()..]);
    let mut request_seen = false;
    while let Some(frame) = codec.decode(&mut input).unwrap() {
        if let Some(asupersync::http::h2::connection::ReceivedFrame::Headers {
            stream_id,
            headers,
            end_stream,
        }) = peer.process_frame(frame).unwrap()
        {
            assert_eq!(stream_id, 1);
            assert!(!end_stream);
            assert!(
                headers
                    .iter()
                    .any(|h| h.name == ":path" && h.value == "/v1/fgp")
            );
            assert!(
                !headers
                    .iter()
                    .any(|h| h.name == "authorization" || h.name == "origin")
            );
            request_seen = true;
        }
    }
    assert!(input.is_empty());
    assert!(request_seen);
    peer.send_headers(1, headers, end_stream).unwrap();
    if !payload.is_empty() {
        peer.send_data(1, Bytes::from(payload), false).unwrap();
    }
    let mut bytes = BytesMut::new();
    while let Some(frame) = peer.next_frame() {
        codec.encode(frame, &mut bytes).unwrap();
    }
    bytes.to_vec()
}

fn admitted_headers() -> Vec<Header> {
    vec![
        Header::new(":status", "200"),
        Header::new("content-type", "application/fgp"),
    ]
}

fn fgp(kind: FrameKind, request: u64, body: impl Body) -> Vec<u8> {
    let limits = FrameLimits::new(CLIENT_MAX_FRAME as usize).unwrap();
    Frame::new(
        kind,
        request,
        StreamId::CONTROL,
        Binding::Transport,
        body.encode().unwrap(),
        limits,
    )
    .unwrap()
    .encode(limits)
    .unwrap()
}

fn hello_ack() -> Vec<u8> {
    fgp(
        FrameKind::HelloAck,
        1,
        HelloAck {
            version: crate::PROTOCOL_VERSION,
            server_nonce: [0x42; 32],
            max_frame_len: CLIENT_MAX_FRAME,
            initial_window_bytes: 65_536,
            initial_window_rows: 2,
        },
    )
}

fn assert_no_application_bytes(bytes: &[u8]) {
    assert!(bytes.starts_with(CLIENT_PREFACE));
    let mut rest = &bytes[CLIENT_PREFACE.len()..];
    while !rest.is_empty() {
        assert!(rest.len() >= 9, "partial HTTP/2 frame escaped refusal");
        let length =
            (usize::from(rest[0]) << 16) | (usize::from(rest[1]) << 8) | usize::from(rest[2]);
        assert_ne!(rest[3], 0, "DATA prefix escaped refused admission");
        assert!(rest.len() >= 9 + length, "partial control frame in fixture");
        rest = &rest[9 + length..];
    }
}

fn written_fgp(bytes: &[u8]) -> Vec<Frame> {
    assert!(bytes.starts_with(CLIENT_PREFACE));
    let mut codec = FrameCodec::new();
    let mut input = BytesMut::from(&bytes[CLIENT_PREFACE.len()..]);
    let mut payload = Vec::new();
    while let Some(frame) = codec.decode(&mut input).unwrap() {
        if let H2Frame::Data(data) = frame {
            assert_eq!(data.stream_id, 1);
            payload.extend_from_slice(&data.data);
        }
    }
    assert!(input.is_empty(), "incomplete HTTP/2 transcript");
    let mut decoder = Decoder::new(FrameLimits::new(CLIENT_MAX_FRAME as usize).unwrap());
    let mut rest = payload.as_slice();
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let step = decoder.decode(rest, |_| Ok(())).unwrap();
        assert!(step.consumed > 0);
        rest = &rest[step.consumed..];
        if let Some(frame) = step.frame {
            frames.push(frame);
        }
    }
    frames
}

fn finish<T>(mut operation: Pin<&mut impl Future<Output = T>>) -> T {
    let mut task = Context::from_waker(Waker::noop());
    for _ in 0..4096 {
        if let Poll::Ready(result) = operation.as_mut().poll(&mut task) {
            return result;
        }
    }
    panic!("finite scripted HTTP/2 exchange did not finish");
}

#[test]
fn http2_target_rejects_urls_credentials_and_unbounded_authorities() {
    for authority in ["localhost", "DB.Example.", "127.0.0.1:8791", "[::1]:443"] {
        assert_eq!(
            Http2Target::new(authority.into()).unwrap().authority(),
            authority
        );
    }
    for authority in [
        "",
        "https://localhost",
        "user@localhost",
        "localhost/v1/fgp",
        "localhost?token=secret",
        "localhost\r\nAuthorization: secret",
        "localhost:0",
        "localhost:65536",
        "::1",
        "[::1]extra",
        "*.example",
    ] {
        assert!(Http2Target::new(authority.into()).is_err(), "{authority:?}");
    }
    assert!(Http2Target::new("a".repeat(260)).is_err());
}

#[test]
fn rejected_response_never_sends_hello_or_authentication() {
    for case in 0..14 {
        with_clock(|cx, _, timer| {
            let target = Http2Target::new("localhost:8791".into()).unwrap();
            let (io, state) = wire();
            let mut connection = Box::pin(Client::connect_http2_stream(
                cx,
                &target,
                io,
                b"must-never-cross-refused-http2".to_vec(),
                false,
            ));
            let request = request(connection.as_mut(), &state);
            let mut headers = admitted_headers();
            let mut end_stream = false;
            match case {
                0 => headers[0].value = "301".into(),
                1 => headers[0].value = "403".into(),
                2 => headers[0].value = "204".into(),
                3 => headers[0].value = "100".into(),
                4 => headers[1].value = "application/json".into(),
                5 => {
                    headers.pop();
                }
                6 => headers.push(Header::new("content-type", "application/fgp")),
                7 => headers.push(Header::new("content-length", "0")),
                8 => headers.push(Header::new("content-encoding", "gzip")),
                9 => headers.push(Header::new("trailer", "grpc-status")),
                10 => headers.push(Header::new("origin", "https://example.test")),
                11 => end_stream = true,
                12 => headers.push(Header::new("x-too-large", "x".repeat(8192))),
                13 => {
                    for index in 0..128 {
                        headers.push(Header::new(format!("x-{index}"), "value"));
                    }
                }
                _ => unreachable!(),
            }
            let reply = response(&request, headers, end_stream, Vec::new());
            state.lock().unwrap().input.extend(reply);
            assert!(finish(connection.as_mut()).is_err(), "case {case}");
            drop(connection);
            let state = state.lock().unwrap();
            assert_no_application_bytes(&state.output);
            assert!(state.dropped);
            assert_eq!(timer.pending_count(), 0);
        });
    }
}

#[test]
fn admitted_http2_preserves_fragmented_handshake_and_read_ahead() {
    for fragmented in [false, true] {
        with_clock(|cx, clock, timer| {
            let target = Http2Target::new("[::1]:8791".into()).unwrap();
            let (io, state) = wire();
            if fragmented {
                let mut state = state.lock().unwrap();
                state.read_step = 1;
                state.write_step = 3;
            }
            let token = b"authenticated-inside-fgp".to_vec();
            let mut connection = Box::pin(Client::connect_http2_stream(
                cx,
                &target,
                io,
                token.clone(),
                true,
            ));
            let request = request(connection.as_mut(), &state);
            let session = SessionBinding {
                transcript: [0x91; 32],
                auth_generation: 1,
            };
            let mut payload = hello_ack();
            payload.extend(fgp(FrameKind::AuthOk, 2, AuthOk { session }));
            state.lock().unwrap().input.extend(response(
                &request,
                admitted_headers(),
                false,
                payload,
            ));
            let client = finish(connection.as_mut()).unwrap();
            assert_eq!(client.binding, Binding::Session(session));
            drop(connection);
            let frames = written_fgp(&state.lock().unwrap().output);
            assert_eq!(frames.len(), 2);
            assert_eq!(frames[0].header().kind(), FrameKind::Hello);
            assert_eq!(frames[1].header().kind(), FrameKind::Auth);
            assert_eq!(
                Auth::decode(frames[1].payload()).unwrap().credential,
                Credential::WardenCapability(token),
            );
            assert_eq!(timer.pending_count(), 0);
            clock.advance_to(Time::from_secs(60));
            assert_eq!(timer.process_timers(), 0);
            assert!(!state.lock().unwrap().dropped);
            drop(client);
            assert!(state.lock().unwrap().dropped);
        });
    }
}

#[test]
fn late_response_does_not_restart_the_authentication_deadline() {
    with_clock(|cx, clock, timer| {
        let target = Http2Target::new("localhost".into()).unwrap();
        let (io, state) = wire();
        let mut connection = Box::pin(Client::connect_http2_stream(
            cx,
            &target,
            io,
            b"token".to_vec(),
            false,
        ));
        let request = request(connection.as_mut(), &state);
        assert_eq!(timer.pending_count(), 1);
        clock.advance_to(Time::from_secs(29));
        state.lock().unwrap().input.extend(response(
            &request,
            admitted_headers(),
            false,
            hello_ack(),
        ));
        let mut task = Context::from_waker(Waker::noop());
        for _ in 0..128 {
            assert!(connection.as_mut().poll(&mut task).is_pending());
            if written_fgp(&state.lock().unwrap().output).len() == 2 {
                break;
            }
        }
        let frames = written_fgp(&state.lock().unwrap().output);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].header().kind(), FrameKind::Auth);
        assert_eq!(timer.pending_count(), 1);
        clock.advance_to(Time::from_secs(30));
        assert_eq!(timer.process_timers(), 1);
        assert!(matches!(
            connection.as_mut().poll(&mut task),
            Poll::Ready(Err(ClientError::Io(io::ErrorKind::TimedOut)))
        ));
        drop(connection);
        assert!(state.lock().unwrap().dropped);
        assert_eq!(timer.pending_count(), 0);
    });
}

#[test]
fn cancellation_and_deadline_wake_blocked_preface_flush_or_response() {
    for cancelled in [false, true] {
        for blocked in 0..3 {
            with_clock(|cx, clock, timer| {
                let target = Http2Target::new("localhost".into()).unwrap();
                let (io, state) = wire();
                {
                    let mut state = state.lock().unwrap();
                    state.blocked_write = blocked == 0;
                    state.blocked_flush = blocked == 1;
                }
                let mut connection = Box::pin(Client::connect_http2_stream(
                    cx,
                    &target,
                    io,
                    b"unwritten-token".to_vec(),
                    false,
                ));
                let wakes = Arc::new(WakeCount::default());
                let waker = Waker::from(Arc::clone(&wakes));
                let mut task = Context::from_waker(&waker);
                for _ in 0..16 {
                    assert!(connection.as_mut().poll(&mut task).is_pending());
                }
                let before = wakes.0.load(Ordering::Relaxed);
                let output = state.lock().unwrap().output.clone();
                if cancelled {
                    cx.cancel_fast(CancelKind::User);
                    assert!(matches!(
                        connection.as_mut().poll(&mut task),
                        Poll::Ready(Err(ClientError::Transport(TransportError::ContextStopped)))
                    ));
                } else {
                    clock.advance_to(Time::from_secs(30));
                    assert_eq!(timer.process_timers(), 1);
                    assert!(matches!(
                        connection.as_mut().poll(&mut task),
                        Poll::Ready(Err(ClientError::Io(io::ErrorKind::TimedOut)))
                    ));
                }
                assert!(wakes.0.load(Ordering::Relaxed) > before);
                drop(connection);
                let state = state.lock().unwrap();
                assert_eq!(state.output, output);
                assert!(state.dropped);
                assert_eq!(timer.pending_count(), 0);
            });
        }
    }
}
