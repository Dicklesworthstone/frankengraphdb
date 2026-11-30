use super::*;
use asupersync::http::h2::frame::{
    DataFrame, GoAwayFrame, HeadersFrame, PingFrame, RstStreamFrame, Setting, SettingsFrame,
};
use asupersync::{Budget, runtime::RuntimeBuilder};
use std::sync::{Arc, Mutex};
use std::task::Waker;

#[derive(Default)]
struct WireState {
    input: VecDeque<u8>,
    output: Vec<u8>,
    buffered: Vec<u8>,
    read_step: usize,
    write_step: usize,
    buffer_writes: bool,
    fence_buffered_reads: bool,
    fenced_read_attempts: usize,
    write_requires_empty_input: bool,
    write_waiter: Option<Waker>,
    write_blocked: bool,
    flush_blocked: bool,
    eof: bool,
    reads: usize,
    writes: usize,
    flushes: usize,
    shutdowns: usize,
}

struct Wire(Arc<Mutex<WireState>>);

fn wire(input: Vec<u8>) -> (Wire, Arc<Mutex<WireState>>) {
    let state = Arc::new(Mutex::new(WireState {
        input: input.into(),
        read_step: READ_AHEAD,
        write_step: usize::MAX,
        ..WireState::default()
    }));
    (Wire(Arc::clone(&state)), state)
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.reads += 1;
        if state.input.is_empty() {
            if state.fence_buffered_reads && !state.buffered.is_empty() {
                state.fenced_read_attempts += 1;
                return Poll::Pending;
            }
            return if state.eof {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            };
        }
        let count = output
            .remaining()
            .min(state.read_step)
            .min(state.input.len());
        for _ in 0..count {
            output.put_slice(&[state.input.pop_front().unwrap()]);
        }
        let waiter = state
            .input
            .is_empty()
            .then(|| state.write_waiter.take())
            .flatten();
        drop(state);
        if let Some(waiter) = waiter {
            waiter.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        state.writes += 1;
        if state.write_blocked || (state.write_requires_empty_input && !state.input.is_empty()) {
            state.write_waiter = Some(task.waker().clone());
            return Poll::Pending;
        }
        let count = bytes.len().min(state.write_step);
        if state.buffer_writes {
            // Like TLS, a subsequent write can drain earlier ciphertext.
            let previous = core::mem::take(&mut state.buffered);
            state.output.extend_from_slice(&previous);
            state.buffered.extend_from_slice(&bytes[..count]);
        } else {
            state.output.extend_from_slice(&bytes[..count]);
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.flushes += 1;
        if state.flush_blocked || (state.write_requires_empty_input && !state.input.is_empty()) {
            state.write_waiter = Some(task.waker().clone());
            return Poll::Pending;
        }
        let bytes = core::mem::take(&mut state.buffered);
        state.output.extend_from_slice(&bytes);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.shutdowns += 1;
        let bytes = core::mem::take(&mut state.buffered);
        state.output.extend_from_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

fn with_context(test: impl FnOnce(&Cx)) {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    test(&cx);
}

fn headers() -> Vec<Header> {
    vec![
        Header::new(":method", "POST"),
        Header::new(":scheme", "http"),
        Header::new(":path", "/v1/fgp"),
        Header::new(":authority", "localhost:7878"),
        Header::new("content-type", "application/fgp"),
    ]
}

fn encode(frames: impl IntoIterator<Item = Frame>) -> Vec<u8> {
    let mut codec = FrameCodec::new();
    let mut bytes = BytesMut::new();
    for frame in frames {
        codec.encode(frame, &mut bytes).unwrap();
    }
    bytes.to_vec()
}

fn decode(bytes: &[u8]) -> Vec<Frame> {
    let mut codec = FrameCodec::new();
    let mut input = BytesMut::from(bytes);
    let mut frames = Vec::new();
    while let Some(frame) = codec.decode(&mut input).unwrap() {
        frames.push(frame);
    }
    assert!(input.is_empty());
    frames
}

fn request(request_headers: Vec<Header>) -> Vec<u8> {
    let mut client = Connection::client(Settings::client());
    client.queue_initial_settings();
    assert_eq!(client.open_stream(request_headers, false).unwrap(), 1);
    let mut frames = Vec::new();
    while let Some(frame) = client.next_frame() {
        frames.push(frame);
    }
    let mut bytes = CLIENT_PREFACE.to_vec();
    bytes.extend(encode(frames));
    bytes
}

fn append(state: &Arc<Mutex<WireState>>, frames: impl IntoIterator<Item = Frame>) {
    state.lock().unwrap().input.extend(encode(frames));
}

fn read_once(io: &mut Http2Io<Wire>, size: usize) -> Poll<io::Result<Vec<u8>>> {
    let mut bytes = vec![0; size];
    let mut buffer = ReadBuf::new(&mut bytes);
    let mut task = Context::from_waker(Waker::noop());
    match Pin::new(io).poll_read(&mut task, &mut buffer) {
        Poll::Ready(Ok(())) => Poll::Ready(Ok(buffer.filled().to_vec())),
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

fn write_once(io: &mut Http2Io<Wire>, bytes: &[u8]) -> Poll<io::Result<usize>> {
    let mut task = Context::from_waker(Waker::noop());
    Pin::new(io).poll_write(&mut task, bytes)
}

fn write_all(io: &mut Http2Io<Wire>, state: &Arc<Mutex<WireState>>, bytes: &[u8]) {
    let mut accepted = 0;
    for _ in 0..100_000 {
        let before = {
            let state = state.lock().unwrap();
            state.writes + state.flushes
        };
        let result = write_once(io, &bytes[accepted..]);
        let after = {
            let state = state.lock().unwrap();
            state.writes + state.flushes
        };
        assert!(
            after - before <= 1,
            "one fresh guard cannot cover two lower writes/flushes"
        );
        match result {
            Poll::Ready(Ok(count)) => {
                assert!(count != 0);
                accepted += count;
                if accepted == bytes.len() {
                    return;
                }
            }
            Poll::Ready(Err(error)) => panic!("write refused: {error}"),
            Poll::Pending => {}
        }
    }
    panic!("write did not finish within the bounded fixture");
}

fn flush(io: &mut Http2Io<Wire>) {
    let state = Arc::clone(&io.io.0);
    for _ in 0..1000 {
        let mut task = Context::from_waker(Waker::noop());
        let before = {
            let state = state.lock().unwrap();
            state.writes + state.flushes
        };
        let result = Pin::new(&mut *io).poll_flush(&mut task);
        let after = {
            let state = state.lock().unwrap();
            state.writes + state.flushes
        };
        assert!(
            after - before <= 1,
            "a guarded flush attempted output twice"
        );
        match result {
            Poll::Ready(Ok(())) => return,
            Poll::Ready(Err(error)) => panic!("flush refused: {error}"),
            Poll::Pending => {}
        }
    }
    panic!("flush did not finish");
}

fn admitted(cx: &Cx) -> (Http2Io<Wire>, Arc<Mutex<WireState>>) {
    let (wire, state) = wire(request(headers()));
    let config = Http2Config::new(vec!["localhost".into()]).unwrap();
    let mut io = Http2Io::server(cx, wire, config, false).unwrap();
    for _ in 0..1000 {
        assert!(read_once(&mut io, 1).is_pending());
        if io.response_sent {
            assert!(io.stream.is_some());
            return (io, state);
        }
    }
    panic!("request headers were not admitted");
}

#[test]
fn fragmented_preface_data_and_normal_client_goaway_preserve_bytes_and_half_close() {
    with_context(|cx| {
        let mut input = request(headers());
        input.extend(encode([
            Frame::Data(DataFrame::new(1, Bytes::from(b"abc".to_vec()), false)),
            Frame::Ping(PingFrame::new(*b"12345678")),
            Frame::Data(DataFrame::new(1, Bytes::new(), false)),
            Frame::GoAway(GoAwayFrame::new(0, ErrorCode::NoError)),
            Frame::Data(DataFrame::new(1, Bytes::from(b"defgh".to_vec()), true)),
        ]));
        let (wire, state) = wire(input);
        {
            let mut state = state.lock().unwrap();
            state.read_step = 1;
            state.write_step = 2;
        }
        let mut io = Http2Io::server(
            cx,
            wire,
            Http2Config::new(vec!["LOCALHOST".into()]).unwrap(),
            false,
        )
        .unwrap();
        let mut bytes = Vec::new();
        let mut eof = false;
        for _ in 0..10_000 {
            match read_once(&mut io, 2) {
                Poll::Ready(Ok(chunk)) if chunk.is_empty() => {
                    eof = true;
                    break;
                }
                Poll::Ready(Ok(chunk)) => bytes.extend(chunk),
                Poll::Ready(Err(error)) => panic!("read refused: {error}"),
                Poll::Pending => {}
            }
        }
        assert!(eof);
        assert_eq!(bytes, b"abcdefgh");
        // END_STREAM closes only the request half. The response remains usable.
        write_all(&mut io, &state, b"last response");
        flush(&mut io);
        let payload: Vec<u8> = decode(&state.lock().unwrap().output)
            .into_iter()
            .filter_map(|frame| match frame {
                Frame::Data(data) => Some(data.data.to_vec()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(payload, b"last response");
    });
}

#[test]
fn envelope_policy_refuses_ambiguous_authorities_headers_and_unsupported_bodies() {
    assert!(Http2Config::new(Vec::new()).is_err());
    for host in ["*", "localhost:80", "user@localhost", "a/b", "a%2eb", "::1"] {
        assert!(Http2Config::new(vec![host.into()]).is_err());
    }
    let config = Http2Config::new(vec!["localhost".into(), "[::1]".into()]).unwrap();
    assert!(config.admits(&headers(), false));
    assert!(!config.admits(&headers(), true));
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/other"),
        (":authority", "example.com"),
        (":authority", "localhost:65536"),
        (":authority", "localhost@elsewhere"),
        ("content-type", "application/json"),
    ] {
        let mut changed = headers();
        changed
            .iter_mut()
            .find(|header| header.name == name)
            .unwrap()
            .value = value.into();
        assert!(!config.admits(&changed, false));
    }
    for (name, value) in [
        ("content-type", "application/fgp"),
        ("host", "elsewhere"),
        ("content-length", "1"),
        ("origin", "https://localhost"),
        ("connection", "keep-alive"),
        ("transfer-encoding", "chunked"),
        ("content-encoding", "gzip"),
        ("te", "trailers"),
    ] {
        let mut changed = headers();
        changed.push(Header::new(name, value));
        assert!(!config.admits(&changed, false));
    }
    with_context(|cx| {
        let mut invalid = headers();
        invalid[0].value = "GET".into();
        let (wire, state) = wire(request(invalid));
        let mut io = Http2Io::server(cx, wire, config, false).unwrap();
        let mut refused = false;
        for _ in 0..100 {
            if let Poll::Ready(Err(error)) = read_once(&mut io, 16) {
                assert_eq!(error.kind(), ErrorKind::InvalidData);
                refused = true;
                break;
            }
        }
        assert!(refused);
        assert!(!io.response_sent);
        assert!(
            !decode(&state.lock().unwrap().output)
                .iter()
                .any(|frame| matches!(frame, Frame::Headers(_) | Frame::Data(_)))
        );
    });
}

#[test]
fn partial_application_write_retains_exact_suffix_and_reader_cannot_flush_it() {
    with_context(|cx| {
        let (mut io, state) = admitted(cx);
        {
            let mut state = state.lock().unwrap();
            state.output.clear();
            state.buffer_writes = true;
            state.write_step = 3;
        }
        // Exactly the nine-byte DATA header is accepted by the lower stream.
        for _ in 0..3 {
            assert!(write_once(&mut io, b"secret").is_pending());
        }
        assert!(matches!(write_once(&mut io, b"secret"), Poll::Ready(Ok(3))));
        append(
            &state,
            [
                Frame::Ping(PingFrame::new(*b"abcdefgh")),
                Frame::Data(DataFrame::new(1, Bytes::from(b"incoming".to_vec()), false)),
            ],
        );
        let before = {
            let state = state.lock().unwrap();
            (
                state.writes,
                state.flushes,
                state.shutdowns,
                state.output.clone(),
            )
        };
        let mut input = Vec::new();
        for _ in 0..100 {
            if let Poll::Ready(result) = read_once(&mut io, 8) {
                input.extend(result.unwrap());
                if input.len() == 8 {
                    break;
                }
            }
        }
        assert_eq!(input, b"incoming");
        let mut task = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut io).poll_shutdown(&mut task),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::InvalidInput
        ));
        let after = {
            let state = state.lock().unwrap();
            (
                state.writes,
                state.flushes,
                state.shutdowns,
                state.output.clone(),
            )
        };
        assert_eq!(before, after);
        // A dropped caller future resumes at exactly the acknowledged suffix.
        write_all(&mut io, &state, b"ret");
        flush(&mut io);
        let payload: Vec<u8> = decode(&state.lock().unwrap().output)
            .into_iter()
            .filter_map(|frame| match frame {
                Frame::Data(data) => Some(data.data.to_vec()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(payload, b"secret");
    });
}

#[test]
fn abandoned_partial_write_cannot_be_replaced_and_pending_tls_bytes_stay_fenced() {
    with_context(|cx| {
        let (mut io, state) = admitted(cx);
        {
            let mut state = state.lock().unwrap();
            state.write_step = FRAME_HEADER_BYTES + 1;
        }
        assert!(matches!(write_once(&mut io, b"abcdef"), Poll::Ready(Ok(1))));
        let before = state.lock().unwrap().writes;
        assert!(matches!(
            write_once(&mut io, b"different"),
            Poll::Ready(Err(error)) if error.kind() == ErrorKind::InvalidInput
        ));
        assert_eq!(state.lock().unwrap().writes, before);
        assert!(matches!(read_once(&mut io, 1), Poll::Ready(Err(_))));

        let (mut io, state) = admitted(cx);
        {
            let mut state = state.lock().unwrap();
            state.write_blocked = true;
        }
        assert!(write_once(&mut io, b"pending").is_pending());
        assert!(io.application_dirty);
        let before = {
            let state = state.lock().unwrap();
            (state.writes, state.flushes)
        };
        assert!(read_once(&mut io, 1).is_pending());
        let state = state.lock().unwrap();
        assert_eq!((state.writes, state.flushes), before);
    });
}

#[test]
fn exhausted_send_window_pumps_peer_credit_and_guarded_boundary_flushes_controls() {
    with_context(|cx| {
        let (mut io, state) = admitted(cx);
        state.lock().unwrap().buffer_writes = true;
        write_all(&mut io, &state, &vec![7; RECEIVE_BYTES]);
        assert_eq!(io.connection.available_send_capacity(1), 0);
        assert!(io.application_dirty);
        append(
            &state,
            [
                Frame::Data(DataFrame::new(1, Bytes::from(b"peer".to_vec()), false)),
                Frame::WindowUpdate(WindowUpdateFrame::new(0, 100)),
                Frame::WindowUpdate(WindowUpdateFrame::new(1, 100)),
            ],
        );
        let before = {
            let state = state.lock().unwrap();
            (state.writes, state.flushes)
        };
        assert!(write_once(&mut io, b"next").is_pending());
        let after = {
            let state = state.lock().unwrap();
            (state.writes, state.flushes)
        };
        assert_eq!(after, (before.0, before.1 + 1));
        assert!(!io.application_dirty);
        write_all(&mut io, &state, b"next");
        assert!(io.application_dirty);
        assert!(matches!(read_once(&mut io, 4), Poll::Ready(Ok(bytes)) if bytes == b"peer"));
        assert_eq!(io.stream_credit_pending, 4);
        // This fresh guarded write flushes protected bytes before allowing
        // pending receive credit onto the lower stream. It does not deadlock.
        write_all(&mut io, &state, b"!");
        flush(&mut io);
        let frames = decode(&state.lock().unwrap().output);
        let payload: Vec<u8> = frames
            .iter()
            .filter_map(|frame| match frame {
                Frame::Data(data) => Some(data.data.iter().copied()),
                _ => None,
            })
            .flatten()
            .collect();
        let mut expected = vec![7; RECEIVE_BYTES];
        expected.extend_from_slice(b"next!");
        assert_eq!(payload, expected);
        assert!(frames.iter().any(|frame| matches!(
            frame, Frame::WindowUpdate(update) if update.stream_id == 1 && update.increment == 4
        )));
    });
}

#[test]
fn inbound_window_is_bounded_and_no_receive_credit_precedes_consumption() {
    with_context(|cx| {
        let (mut io, state) = admitted(cx);
        state.lock().unwrap().output.clear();
        let payload = vec![8; FRAME_BYTES];
        for _ in 0..3 {
            io.receive(Frame::Data(DataFrame::new(
                1,
                Bytes::from(payload.clone()),
                false,
            )))
            .unwrap();
        }
        assert_eq!(io.received_bytes, 3 * FRAME_BYTES);
        assert!(io.connection_credit_pending > 0);
        assert_eq!(io.connection_credit_released, 0);
        assert_eq!(io.stream_credit_pending, 0);
        flush(&mut io);
        assert!(state.lock().unwrap().output.is_empty());
        assert!(matches!(read_once(&mut io, 19), Poll::Ready(Ok(bytes)) if bytes == vec![8; 19]));
        assert_eq!(io.received_bytes, 3 * FRAME_BYTES - 19);
        assert_eq!(io.stream_credit_pending, 19);
        flush(&mut io);
        let frames = decode(&state.lock().unwrap().output);
        for stream in [0, 1] {
            let released: u32 = frames
                .iter()
                .filter_map(|frame| match frame {
                    Frame::WindowUpdate(update) if update.stream_id == stream => {
                        Some(update.increment)
                    }
                    _ => None,
                })
                .sum();
            assert_eq!(released, 19);
        }
        // The remaining unconsumed DATA cannot mint additional peer credit.
        assert_eq!(io.connection_credit_released, 0);

        let (mut io, _) = admitted(cx);
        for _ in 0..3 {
            io.receive(Frame::Data(DataFrame::new(
                1,
                Bytes::from(payload.clone()),
                false,
            )))
            .unwrap();
        }
        io.receive(Frame::Data(DataFrame::new(
            1,
            Bytes::from(vec![0; FRAME_BYTES - 1]),
            false,
        )))
        .unwrap();
        assert_eq!(io.received_bytes, RECEIVE_BYTES);
        assert!(
            io.receive(Frame::Data(DataFrame::new(1, Bytes::from(vec![1]), false)))
                .is_err()
        );
        assert_eq!(io.received_bytes, RECEIVE_BYTES);
    });
}

#[test]
fn control_flood_additional_stream_reset_trailers_and_oversized_frame_fail_closed() {
    with_context(|cx| {
        let (mut io, _) = admitted(cx);
        for _ in 0..CONTROL_FRAMES {
            io.receive(Frame::Ping(PingFrame::new(*b"12345678")))
                .unwrap();
        }
        assert!(
            io.receive(Frame::Ping(PingFrame::new(*b"12345678")))
                .is_err()
        );
        assert!(io.controls.len() <= CONTROL_FRAMES);

        let mut encoded_headers = BytesMut::new();
        asupersync::http::h2::HpackEncoder::new().encode(&headers(), &mut encoded_headers);
        for stream in [1, 3] {
            let (mut io, _) = admitted(cx);
            assert!(
                io.receive(Frame::Headers(HeadersFrame::new(
                    stream,
                    encoded_headers.clone().freeze(),
                    false,
                    true
                )))
                .is_err()
            );
        }
        let (mut io, _) = admitted(cx);
        assert!(
            io.receive(Frame::RstStream(RstStreamFrame::new(1, ErrorCode::Cancel)))
                .is_err()
        );

        let (mut io, state) = admitted(cx);
        append(
            &state,
            [Frame::Data(DataFrame::new(
                1,
                Bytes::from(vec![0; FRAME_BYTES + 1]),
                false,
            ))],
        );
        let mut refused = false;
        for _ in 0..100 {
            if let Poll::Ready(Err(error)) = read_once(&mut io, 1) {
                assert_eq!(error.kind(), ErrorKind::InvalidData);
                refused = true;
                break;
            }
        }
        assert!(refused);
        assert_eq!(io.received_bytes, 0);
    });
}

#[test]
fn empty_data_does_not_grow_application_queue_and_padded_credit_is_not_double_released() {
    with_context(|cx| {
        let (mut io, _) = admitted(cx);
        for _ in 0..1000 {
            io.receive(Frame::Data(DataFrame::new(1, Bytes::new(), false)))
                .unwrap();
        }
        assert!(io.received.is_empty());
        let mut padded = DataFrame::new(1, Bytes::from(b"abc".to_vec()), false);
        padded.flow_controlled_len = 11;
        io.receive(Frame::Data(padded)).unwrap();
        assert_eq!(io.received_bytes, 3);
        assert_eq!(io.connection_credit_released, 8);
        assert_eq!(io.stream_credit_pending, 8);
        assert!(matches!(read_once(&mut io, 3), Poll::Ready(Ok(bytes)) if bytes == b"abc"));
        assert_eq!(io.connection_credit_released, 11);
        // poll_read may have started sending the eight bytes of padding credit.
        let in_flight = io.control.as_ref().map_or(0, |_| 8);
        assert_eq!(io.stream_credit_pending + in_flight, 11);
    });
}

#[test]
fn smaller_peer_window_and_settings_ack_do_not_accept_unwritable_application_bytes() {
    with_context(|cx| {
        let (mut io, state) = admitted(cx);
        io.receive(Frame::Settings(SettingsFrame::new(vec![
            Setting::InitialWindowSize(0),
        ])))
        .unwrap();
        flush(&mut io);
        let before = state.lock().unwrap().output.clone();
        for _ in 0..4 {
            assert!(write_once(&mut io, b"protected").is_pending());
        }
        assert!(io.data.is_none());
        assert_eq!(state.lock().unwrap().output, before);
        append(&state, [Frame::WindowUpdate(WindowUpdateFrame::new(1, 9))]);
        write_all(&mut io, &state, b"protected");
        flush(&mut io);
        assert_eq!(io.connection.available_send_capacity(1), 0);
    });
}

#[test]
fn public_controls_with_fenced_tls_reads_complete_without_read_lane_writes() {
    with_context(|cx| {
        let (wire, state) = wire(request(headers()));
        {
            let mut state = state.lock().unwrap();
            state.buffer_writes = true;
            state.fence_buffered_reads = true;
            state.write_step = 3;
        }
        let mut io = Http2Io::server(
            cx,
            wire,
            Http2Config::new(vec!["localhost".into()]).unwrap(),
            false,
        )
        .unwrap();
        for _ in 0..1000 {
            assert!(read_once(&mut io, 1).is_pending());
            if io.response_sent {
                break;
            }
        }
        assert!(io.response_sent);
        append(&state, [Frame::Ping(PingFrame::new(*b"tls-safe"))]);
        for _ in 0..100 {
            assert!(read_once(&mut io, 1).is_pending());
        }
        assert!(io.control.is_none());
        assert!(state.lock().unwrap().buffered.is_empty());
        assert!(state.lock().unwrap().fenced_read_attempts > 0);
        assert!(
            decode(&state.lock().unwrap().output)
                .iter()
                .any(|frame| matches!(frame, Frame::Ping(ping) if ping.ack))
        );
    });
}

#[test]
fn crossing_partial_data_writes_progress_without_read_side_output() {
    with_context(|cx| {
        let (mut io, state) = admitted(cx);
        {
            let mut state = state.lock().unwrap();
            state.output.clear();
            state.buffer_writes = true;
            state.fence_buffered_reads = true;
            state.write_step = FRAME_HEADER_BYTES + 1;
            state.read_step = 3;
            state.write_requires_empty_input = true;
        }
        let response = b"one exact protected response";
        assert!(matches!(write_once(&mut io, response), Poll::Ready(Ok(1))));
        append(
            &state,
            [Frame::Data(DataFrame::new(
                1,
                Bytes::from(b"peer fills the other small pipe".to_vec()),
                false,
            ))],
        );
        // The outgoing pipe will not accept another byte until the incoming
        // pipe is drained. Deferring reads while dirty deadlocks this fixture.
        assert!(write_once(&mut io, &response[1..]).is_pending());
        let before = {
            let state = state.lock().unwrap();
            (
                state.writes,
                state.flushes,
                state.output.clone(),
                state.buffered.clone(),
            )
        };
        let mut incoming = Vec::new();
        for _ in 0..1000 {
            if let Poll::Ready(result) = read_once(&mut io, 7) {
                incoming.extend(result.unwrap());
                if incoming.len() == b"peer fills the other small pipe".len() {
                    break;
                }
            }
        }
        assert_eq!(incoming, b"peer fills the other small pipe");
        let after = {
            let state = state.lock().unwrap();
            (
                state.writes,
                state.flushes,
                state.output.clone(),
                state.buffered.clone(),
            )
        };
        assert_eq!(before, after);
        assert!(io.data.is_some());
        assert!(io.application_dirty);
        write_all(&mut io, &state, &response[1..]);
        flush(&mut io);
        let payload: Vec<u8> = decode(&state.lock().unwrap().output)
            .into_iter()
            .filter_map(|frame| match frame {
                Frame::Data(data) => Some(data.data.to_vec()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(payload, response);
    });
}

#[test]
fn writer_only_owner_drains_crossing_input_during_data_control_and_flush_backpressure() {
    with_context(|cx| {
        for phase in ["partial data", "control", "flush"] {
            let (mut io, state) = admitted(cx);
            {
                let mut state = state.lock().unwrap();
                state.output.clear();
                state.buffer_writes = true;
                state.fence_buffered_reads = true;
                state.write_requires_empty_input = true;
                state.read_step = 3;
                if phase != "flush" {
                    state.write_step = FRAME_HEADER_BYTES + 1;
                }
            }
            let response = b"protected writer-only response";
            let accepted = match phase {
                "partial data" => {
                    assert!(matches!(write_once(&mut io, response), Poll::Ready(Ok(1))));
                    1
                }
                "control" => {
                    io.receive(Frame::Ping(PingFrame::new(*b"crossing")))
                        .unwrap();
                    0
                }
                "flush" => {
                    assert!(
                        matches!(write_once(&mut io, response), Poll::Ready(Ok(n)) if n == response.len())
                    );
                    response.len()
                }
                _ => unreachable!(),
            };
            append(
                &state,
                [Frame::Data(DataFrame::new(
                    1,
                    Bytes::from(b"peer must be drained first".to_vec()),
                    false,
                ))],
            );
            // Like Lane::write_frame, the owner only polls the writer until
            // its send finishes. It never separately polls an FGP reader here.
            if accepted < response.len() {
                write_all(&mut io, &state, &response[accepted..]);
            }
            flush(&mut io);
            assert!(state.lock().unwrap().input.is_empty(), "{phase}");
            assert_eq!(
                io.received_bytes,
                b"peer must be drained first".len(),
                "{phase}"
            );
            assert!(
                matches!(read_once(&mut io, 64), Poll::Ready(Ok(bytes)) if bytes == b"peer must be drained first")
            );
            let payload: Vec<u8> = decode(&state.lock().unwrap().output)
                .into_iter()
                .filter_map(|frame| match frame {
                    Frame::Data(data) => Some(data.data.to_vec()),
                    _ => None,
                })
                .flatten()
                .collect();
            assert_eq!(payload, response, "{phase}");
        }
    });
}

#[test]
fn client_goaway_must_cover_its_request_stream() {
    for last_stream_id in [0, 1] {
        with_context(|cx| {
            let mut peer = Connection::server(Settings::server());
            peer.queue_initial_settings();
            let request = request(headers());
            for frame in decode(&request[CLIENT_PREFACE.len()..]) {
                peer.process_frame(frame).unwrap();
            }
            peer.send_headers(
                1,
                vec![
                    Header::new(":status", "200"),
                    Header::new("content-type", "application/fgp"),
                ],
                false,
            )
            .unwrap();
            let mut frames = Vec::new();
            while let Some(frame) = peer.next_frame() {
                frames.push(frame);
            }
            let (wire, state) = wire(encode(frames));
            let mut io = Http2Io::client_start(cx, wire, "localhost:7878", false).unwrap();
            let mut ready = false;
            for _ in 0..128 {
                match io.poll_admission(&mut Context::from_waker(Waker::noop())) {
                    Poll::Ready(Ok(())) => {
                        ready = true;
                        break;
                    }
                    Poll::Ready(Err(error)) => panic!("carrier admission: {error}"),
                    Poll::Pending => {}
                }
            }
            assert!(ready, "client did not finish carrier admission");
            append(
                &state,
                [
                    Frame::GoAway(GoAwayFrame::new(last_stream_id, ErrorCode::NoError)),
                    Frame::Data(DataFrame::new(1, Bytes::from(b"final".to_vec()), true)),
                ],
            );
            if last_stream_id == 0 {
                assert!(matches!(
                    read_once(&mut io, 16),
                    Poll::Ready(Err(error)) if error.kind() == ErrorKind::ConnectionAborted
                ));
            } else {
                assert!(matches!(
                    read_once(&mut io, 16),
                    Poll::Ready(Ok(bytes)) if bytes == b"final"
                ));
                assert!(matches!(
                    read_once(&mut io, 16),
                    Poll::Ready(Ok(bytes)) if bytes.is_empty()
                ));
            }
        });
    }
}
