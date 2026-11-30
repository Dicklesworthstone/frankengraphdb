//! Independent HTTP/2 peers and the production client carry authenticated FGP.
//! The independent peer uses the foundation's HTTP/2 codec directly, never the
//! product carrier. A native TCP observer witnesses publication and rollback.

use asupersync::bytes::{Bytes, BytesMut};
use asupersync::codec::Decoder;
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame};
use asupersync::http::h2::{Connection, Frame, FrameCodec, Header, Settings};
use asupersync::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::security::key::AuthKey;
use asupersync::tls::{Certificate, TlsConnector, TlsConnectorBuilder};
use asupersync::{Budget, Cx};
use fgdb::{Database, DatabaseKeys};
use fgdb_delta_types::{LabelId, PropertyKeyId};
use fgdb_gql::GraphSymbolKind;
use fgdb_protocol::body::{ErrorCode, Execute, ExecuteMode, Outcome, PreparedReadMode, WireValue};
use fgdb_protocol::client::{Change, Client, ClientError, Http2Target};
use fgdb_protocol::transport::DuplexIo;
use fgdb_server::{
    DatabaseConfig, Http2Config, Server, ServerLimits, Shutdown, Symbols, TlsConfig, issue_token,
    issuer,
};
use fgdb_types::{DatabaseSecurityNamespaceId, PurposeContexts};
use fgdb_warden::{Grant, QueryLimits, Rights, Scope};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

#[derive(Debug, Default)]
struct PeerStats {
    sent_data_frames: AtomicUsize,
    sent_data_bytes: AtomicUsize,
    received_data_bytes: AtomicUsize,
    sent_window_updates: AtomicUsize,
}

/// A test-only duplex stream over one independently driven HTTP/2 connection.
/// Its 256-byte response window forces HTTP/2 credit to turn over even for the
/// small semantic fixture; the native FGP result window separately holds two rows.
struct Peer {
    socket: Box<dyn DuplexIo>,
    connection: Connection,
    codec: FrameCodec,
    input: BytesMut,
    output: Vec<u8>,
    output_at: usize,
    application: Vec<u8>,
    application_at: usize,
    ended: bool,
    shutdown_sent: bool,
    stream: u32,
    stats: Arc<PeerStats>,
}

fn h2_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn request(address: SocketAddr) -> Vec<Header> {
    vec![
        Header::new(":method", "POST"),
        Header::new(":scheme", "http"),
        Header::new(":authority", address.to_string()),
        Header::new(":path", "/v1/fgp"),
        Header::new("content-type", "application/fgp"),
    ]
}

impl Peer {
    async fn open(address: SocketAddr, headers: Vec<Header>, end_stream: bool) -> io::Result<Self> {
        Self::open_stream(
            Box::new(TcpStream::connect(address).await?),
            headers,
            end_stream,
        )
        .await
    }

    async fn open_stream(
        mut socket: Box<dyn DuplexIo>,
        headers: Vec<Header>,
        end_stream: bool,
    ) -> io::Result<Self> {
        // Fragment the preface independently from the HTTP/2 frame boundaries.
        for chunk in CLIENT_PREFACE.chunks(3) {
            socket.write_all(chunk).await?;
        }
        let mut connection = Connection::client(Settings {
            initial_window_size: 256,
            ..Settings::client()
        });
        connection.queue_initial_settings();
        let stream = connection
            .open_stream(headers, end_stream)
            .map_err(h2_error)?;
        assert_eq!(stream, 1);
        let mut peer = Self {
            socket,
            connection,
            codec: FrameCodec::new(),
            input: BytesMut::new(),
            output: Vec::new(),
            output_at: 0,
            application: Vec::new(),
            application_at: 0,
            ended: false,
            shutdown_sent: end_stream,
            stream,
            stats: Arc::new(PeerStats::default()),
        };
        poll_fn(|cx| peer.poll_output(cx)).await?;
        peer.socket.flush().await?;
        Ok(peer)
    }

    fn poll_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        for _ in 0..128 {
            if self.output_at < self.output.len() {
                match Pin::new(&mut self.socket).poll_write(cx, &self.output[self.output_at..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(count)) => self.output_at += count,
                }
                continue;
            }
            self.output.clear();
            self.output_at = 0;
            let Some(frame) = self.connection.next_frame() else {
                return Pin::new(&mut self.socket).poll_flush(cx);
            };
            match &frame {
                Frame::Data(frame) => {
                    self.stats.sent_data_frames.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .sent_data_bytes
                        .fetch_add(frame.data.len(), Ordering::Relaxed);
                }
                Frame::WindowUpdate(_) => {
                    self.stats
                        .sent_window_updates
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            let mut bytes = BytesMut::new();
            frame.encode(&mut bytes).map_err(h2_error)?;
            self.output.extend_from_slice(&bytes);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<ReceivedFrame>>> {
        for _ in 0..128 {
            match self.poll_output(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            if let Some(frame) = self.codec.decode(&mut self.input).map_err(h2_error)? {
                if let Some(event) = self.connection.process_frame(frame).map_err(h2_error)? {
                    return Poll::Ready(Ok(Some(event)));
                }
                // A control frame may replenish the writer's window. Return
                // to its capacity check instead of waiting for application DATA.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut bytes = [0_u8; 4096];
            let mut buffer = ReadBuf::new(&mut bytes);
            match Pin::new(&mut self.socket).poll_read(cx, &mut buffer) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) if buffer.filled().is_empty() => {
                    return Poll::Ready(Ok(None));
                }
                Poll::Ready(Ok(())) => self.input.extend_from_slice(buffer.filled()),
            }
            assert!(self.input.len() <= 32 * 1024, "bounded HTTP/2 frame input");
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    async fn event(&mut self) -> io::Result<Option<ReceivedFrame>> {
        poll_fn(|cx| self.poll_event(cx)).await
    }

    fn retain_event(&mut self, event: Option<ReceivedFrame>) -> io::Result<()> {
        match event {
            Some(ReceivedFrame::Data {
                stream_id,
                data,
                end_stream,
            }) if stream_id == self.stream => {
                self.stats
                    .received_data_bytes
                    .fetch_add(data.len(), Ordering::Relaxed);
                assert!(
                    self.application.len() - self.application_at + data.len() <= 65_535,
                    "the independent peer never accumulates an unbounded response"
                );
                if self.application_at != 0 {
                    self.application.drain(..self.application_at);
                    self.application_at = 0;
                }
                self.application.extend_from_slice(&data);
                self.ended |= end_stream;
                Ok(())
            }
            None => {
                self.ended = true;
                Ok(())
            }
            Some(ReceivedFrame::Reset { .. } | ReceivedFrame::GoAway { .. }) => {
                Err(io::ErrorKind::ConnectionReset.into())
            }
            _ => Err(h2_error(
                "unexpected HTTP/2 event after the response headers",
            )),
        }
    }
}

impl AsyncRead for Peer {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.application_at < this.application.len() {
                let count = out
                    .remaining()
                    .min(this.application.len() - this.application_at);
                out.put_slice(&this.application[this.application_at..this.application_at + count]);
                this.application_at += count;
                return Poll::Ready(Ok(()));
            }
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            let event = match this.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            };
            this.retain_event(event)?;
        }
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match this.poll_output(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            if this.ended || this.shutdown_sent {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let capacity = this.connection.available_send_capacity(this.stream);
            if capacity != 0 {
                // FGP headers and bodies cross unrelated DATA boundaries.
                let fragments = [1, 7, 23, 4096];
                let fragment = fragments
                    [this.stats.sent_data_frames.load(Ordering::Relaxed) % fragments.len()];
                let count = bytes.len().min(capacity).min(fragment);
                this.connection
                    .send_data(this.stream, Bytes::copy_from_slice(&bytes[..count]), false)
                    .map_err(h2_error)?;
                return Poll::Ready(Ok(count));
            }
            let event = match this.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            };
            this.retain_event(event)?;
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_output(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.socket).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.connection
                .send_data(this.stream, Bytes::new(), true)
                .map_err(h2_error)?;
            this.shutdown_sent = true;
        }
        match this.poll_output(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.socket).poll_shutdown(cx),
        }
    }
}

fn keys() -> DatabaseKeys {
    DatabaseKeys::new([91; 32], DatabaseSecurityNamespaceId([92; 32]), [93; 32])
}

fn grant(rights: Rights) -> Grant {
    Grant {
        branch: fgdb_server::TRUNK.into(),
        labels: Scope::All,
        relations: Scope::All,
        properties: Scope::All,
        rights,
        limits: QueryLimits {
            max_nodes: 100_000,
            max_work: 10_000_000,
            max_rows: 100_000,
        },
        expires_at_ms: u64::MAX / 2,
    }
}

fn token(grant: &Grant) -> Vec<u8> {
    issue_token(
        &issuer(AuthKey::from_seed(6801), &keys(), 1).unwrap(),
        grant,
    )
    .unwrap()
}

fn run(test: impl AsyncFnOnce(&Cx)) {
    let runtime = fgdb::runtime_builder().build().unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on(test(&cx));
}

async fn start(
    cx: &Cx,
    name: &str,
) -> (
    SocketAddr,
    SocketAddr,
    Shutdown,
    Vec<asupersync::runtime::TaskHandle<()>>,
) {
    start_configured(cx, name, None).await
}

async fn start_configured(
    cx: &Cx,
    name: &str,
    tls: Option<TlsConfig>,
) -> (
    SocketAddr,
    SocketAddr,
    Shutdown,
    Vec<asupersync::runtime::TaskHandle<()>>,
) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "fgdb-http2-{}-{epoch}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    let contexts = PurposeContexts::narrow_runtime_root(cx);
    drop(
        Database::create(&contexts.commit(), &path, keys())
            .await
            .unwrap(),
    );
    let mut server = Server::new(
        cx,
        ServerLimits {
            max_frame_len: 131_072,
            initial_window_bytes: 262_144,
            initial_window_rows: 2,
            max_window_bytes: 1 << 20,
            max_window_rows: 1024,
            max_connections: 16,
        },
    )
    .unwrap();
    if let Some(tls) = tls {
        server.enable_tls(tls);
    }
    let mut symbols = Symbols::new();
    for (kind, name, id) in [
        (GraphSymbolKind::Label, "Person", 1),
        (GraphSymbolKind::Label, "Secret", 2),
        (GraphSymbolKind::Property, "name", 1),
        (GraphSymbolKind::Property, "age", 2),
        (GraphSymbolKind::Property, "secret", 3),
    ] {
        symbols.bind(kind, name, id).unwrap();
    }
    let mut config = DatabaseConfig::new("social", keys(), AuthKey::from_seed(6801));
    config.symbols = symbols;
    server.open_database(cx, &path, config).await.unwrap();
    let server = Arc::new(server);
    let shutdown = server.shutdown();
    let http2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http2_address = http2.local_addr().unwrap();
    let tcp_address = tcp.local_addr().unwrap();
    let http2_server = Arc::clone(&server);
    let config = Http2Config::new(vec!["127.0.0.1".into()]).unwrap();
    let http2_task = cx
        .spawn(move |child| async move {
            http2_server
                .serve_http2(&child, http2, config)
                .await
                .unwrap();
        })
        .unwrap();
    let tcp_task = cx
        .spawn(move |child| async move {
            server.serve(&child, tcp).await.unwrap();
        })
        .unwrap();
    (
        http2_address,
        tcp_address,
        shutdown,
        vec![http2_task, tcp_task],
    )
}

async fn connect(cx: &Cx, address: SocketAddr, scope: &Grant) -> (Client, Arc<PeerStats>) {
    let peer = Peer::open(address, request(address), false).await.unwrap();
    connect_peer(cx, peer, scope).await
}

async fn connect_peer(cx: &Cx, mut peer: Peer, scope: &Grant) -> (Client, Arc<PeerStats>) {
    let Some(ReceivedFrame::Headers {
        stream_id,
        headers,
        end_stream,
    }) = peer.event().await.unwrap()
    else {
        panic!("a valid HTTP/2 carrier must receive response headers");
    };
    assert_eq!(stream_id, 1);
    assert!(!end_stream, "the response remains a full-duplex FGP stream");
    assert_eq!(
        headers
            .iter()
            .filter(|header| header.name == ":status")
            .count(),
        1
    );
    assert!(
        headers
            .iter()
            .any(|header| header.name == ":status" && header.value == "200")
    );
    assert!(
        headers
            .iter()
            .any(|header| header.name == "content-type" && header.value == "application/fgp")
    );
    let stats = Arc::clone(&peer.stats);
    let mut client = Client::connect_stream(cx, peer, token(scope))
        .await
        .unwrap();
    client.select(cx, "social").await.unwrap();
    (client, stats)
}

fn statement(mode: ExecuteMode, text: &str) -> Execute {
    Execute {
        mode,
        statement: text.into(),
        parameters: Vec::new(),
    }
}

async fn count(cx: &Cx, client: &mut Client) -> (Vec<Vec<WireValue>>, Outcome) {
    let answer = client
        .execute(
            cx,
            ExecuteMode::Read,
            "MATCH (n) RETURN count(*) AS n",
            Vec::new(),
        )
        .await
        .unwrap();
    (answer.rows, answer.outcome)
}

#[test]
fn http2_preserves_native_transactions_prepared_streams_and_cancellation() {
    run(async |cx| {
        let (address, tcp_address, shutdown, tasks) = start(cx, "execution").await;
        let (mut writer, writer_stats) = connect(cx, address, &grant(Rights::ReadWrite)).await;
        let mut observer = Client::connect(cx, tcp_address, token(&grant(Rights::Read)))
            .await
            .unwrap();
        observer.select(cx, "social").await.unwrap();
        let begun = writer.begin_transaction(cx).await.unwrap();
        assert_eq!(begun.basis, 0);
        for text in [
            "UNWIND range(1,6) AS age CREATE (:Person {name:'public',age:age,secret:'hidden'})",
            "CREATE (:Secret {name:'private',age:999,secret:'private'})",
        ] {
            writer
                .execute_transaction(cx, begun.handle, &statement(ExecuteMode::Write, text))
                .await
                .unwrap();
        }
        let staged = writer
            .execute_transaction(
                cx,
                begun.handle,
                &statement(ExecuteMode::Read, "MATCH (n) RETURN count(*) AS n"),
            )
            .await
            .unwrap();
        assert_eq!(staged.rows, [vec![WireValue::Count(7)]]);
        assert_eq!(
            count(cx, &mut observer).await,
            (vec![vec![WireValue::Count(0)]], Outcome::Rows { seq: 0 })
        );
        assert_eq!(
            writer.commit_transaction(cx, begun.handle).await.unwrap(),
            Outcome::WriteCommitted {
                seq: 1,
                statements: 3
            },
        );
        assert_eq!(
            count(cx, &mut observer).await,
            (vec![vec![WireValue::Count(7)]], Outcome::Rows { seq: 1 })
        );

        let mut scope = grant(Rights::Read);
        scope.labels = Scope::only([LabelId(1)]);
        scope.properties = Scope::only([PropertyKeyId(1), PropertyKeyId(2)]);
        let (mut reader, reader_stats) = connect(cx, address, &scope).await;
        let prepared = reader
            .prepare_read(
                cx,
                "MATCH (n) RETURN n AS id,n.name AS name,n.age AS age,n.secret AS secret",
                Vec::new(),
            )
            .await
            .unwrap();
        let mut ages = Vec::new();
        let outcome = reader
            .execute_prepared_streaming(
                cx,
                PreparedReadMode::SourceStream,
                prepared,
                Vec::new(),
                |columns| {
                    assert_eq!(columns, ["id", "name", "age", "secret"]);
                    Ok(())
                },
                |row| {
                    assert!(matches!(row.first(), Some(WireValue::Vertex(_))));
                    assert_eq!(row[1], WireValue::Text("public".into()));
                    assert_eq!(row[3], WireValue::Null);
                    let WireValue::Int(age) = &row[2] else {
                        panic!("integer age")
                    };
                    ages.push(*age);
                    Ok(())
                },
            )
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Rows { seq: 1 });
        ages.sort_unstable();
        assert_eq!(ages, [1, 2, 3, 4, 5, 6]);
        assert!(reader_stats.sent_window_updates.load(Ordering::Relaxed) > 0);

        let mut callbacks = 0;
        let error = reader
            .execute_prepared_streaming(
                cx,
                PreparedReadMode::SourceStream,
                prepared,
                Vec::new(),
                |_| Ok(()),
                |_| {
                    callbacks += 1;
                    Err(ClientError::Protocol("stop after one HTTP/2 row"))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Protocol("stop after one HTTP/2 row")
        ));
        assert_eq!(callbacks, 1);
        reader.ping(cx, 6801).await.unwrap();
        reader.release_prepared(cx, prepared).await.unwrap();
        let error = reader
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Person {age:1000})",
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::Server {
                code: ErrorCode::PermissionDenied,
                ..
            }
        ));

        let rolled_back = writer.begin_transaction(cx).await.unwrap();
        writer
            .execute_transaction(
                cx,
                rolled_back.handle,
                &statement(ExecuteMode::Write, "MATCH (n:Person) SET n.age=99"),
            )
            .await
            .unwrap();
        writer
            .rollback_transaction(cx, rolled_back.handle)
            .await
            .unwrap();
        let unchanged = observer
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.age AS age ORDER BY age",
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(
            unchanged.rows,
            (1..=6)
                .map(|age| vec![WireValue::Int(age)])
                .collect::<Vec<_>>()
        );
        assert_eq!(unchanged.outcome, Outcome::Rows { seq: 1 });

        let abandoned = writer.begin_transaction(cx).await.unwrap();
        writer
            .execute_transaction(
                cx,
                abandoned.handle,
                &statement(ExecuteMode::Write, "CREATE (:Person {age:1234})"),
            )
            .await
            .unwrap();
        assert!(writer_stats.sent_data_frames.load(Ordering::Relaxed) > 20);
        drop(writer);
        assert_eq!(
            count(cx, &mut observer).await,
            (vec![vec![WireValue::Count(7)]], Outcome::Rows { seq: 1 })
        );
        reader.close(cx).await.unwrap();
        observer.close(cx).await.unwrap();
        shutdown.trigger();
        for mut task in tasks {
            task.join(cx).await.unwrap();
        }
    });
}

#[test]
fn http2_upload_and_result_exceed_the_connection_window_without_truncation() {
    run(async |cx| {
        let (address, tcp_address, shutdown, tasks) = start(cx, "large-values").await;
        let (mut client, stats) = connect(cx, address, &grant(Rights::ReadWrite)).await;
        let payload = "graph-value-".repeat(7000);
        assert!(payload.len() > 65_535);
        let write = client
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Person {name:$payload,age:1})",
                vec![("payload".into(), WireValue::Text(payload.clone()))],
            )
            .await
            .unwrap();
        assert!(matches!(
            write.outcome,
            Outcome::WriteCommitted { seq: 1, .. }
        ));
        let read = client
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.name AS name",
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(read.rows, [vec![WireValue::Text(payload.clone())]]);
        assert_eq!(read.outcome, Outcome::Rows { seq: 1 });
        assert!(stats.sent_data_bytes.load(Ordering::Relaxed) > 65_535);
        assert!(stats.received_data_bytes.load(Ordering::Relaxed) > 65_535);
        assert!(stats.sent_window_updates.load(Ordering::Relaxed) > 100);

        let mut observer = Client::connect(cx, tcp_address, token(&grant(Rights::Read)))
            .await
            .unwrap();
        observer.select(cx, "social").await.unwrap();
        let observed = observer
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.name AS name",
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(observed.rows, [vec![WireValue::Text(payload)]]);
        client.close(cx).await.unwrap();
        observer.close(cx).await.unwrap();
        shutdown.trigger();
        for mut task in tasks {
            task.join(cx).await.unwrap();
        }
    });
}

#[test]
fn native_http2_client_preserves_transactions_large_values_and_stream_credit() {
    run(async |cx| {
        let (address, tcp_address, shutdown, tasks) = start(cx, "native-client").await;
        let target = Http2Target::new(address.to_string()).unwrap();
        assert!(
            Client::connect_http2(cx, &target, address, vec![0; 32])
                .await
                .is_err(),
            "carrier admission does not replace native FGP authentication"
        );
        let mut client =
            Client::connect_http2(cx, &target, address, token(&grant(Rights::ReadWrite)))
                .await
                .unwrap();
        client.select(cx, "social").await.unwrap();
        let mut observer = Client::connect(cx, tcp_address, token(&grant(Rights::Read)))
            .await
            .unwrap();
        observer.select(cx, "social").await.unwrap();

        let abandoned = client.begin_transaction(cx).await.unwrap();
        client
            .execute_transaction(
                cx,
                abandoned.handle,
                &statement(ExecuteMode::Write, "CREATE (:Person {age:99})"),
            )
            .await
            .unwrap();
        assert_eq!(
            count(cx, &mut observer).await,
            (vec![vec![WireValue::Count(0)]], Outcome::Rows { seq: 0 })
        );
        client
            .rollback_transaction(cx, abandoned.handle)
            .await
            .unwrap();

        let transaction = client.begin_transaction(cx).await.unwrap();
        client
            .execute_transaction(
                cx,
                transaction.handle,
                &statement(
                    ExecuteMode::Write,
                    "UNWIND range(1,4) AS age CREATE (:Person {age:age})",
                ),
            )
            .await
            .unwrap();
        let staged = client
            .execute_transaction(
                cx,
                transaction.handle,
                &statement(ExecuteMode::Read, "MATCH (n:Person) RETURN count(*) AS n"),
            )
            .await
            .unwrap();
        assert_eq!(staged.rows, [vec![WireValue::Count(4)]]);
        assert_eq!(
            client
                .commit_transaction(cx, transaction.handle)
                .await
                .unwrap(),
            Outcome::WriteCommitted {
                seq: 1,
                statements: 2
            }
        );
        assert_eq!(
            count(cx, &mut observer).await,
            (vec![vec![WireValue::Count(4)]], Outcome::Rows { seq: 1 })
        );

        // One request and one returned scalar each cross the initial HTTP/2
        // connection window. The ordinary client's writer must pump peer credit.
        let payload = "native-http2-value-".repeat(5000);
        assert!(payload.len() > 65_535);
        let written = client
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Secret {name:$payload})",
                vec![("payload".into(), WireValue::Text(payload.clone()))],
            )
            .await
            .unwrap();
        assert!(matches!(
            written.outcome,
            Outcome::WriteCommitted { seq: 2, .. }
        ));
        let received = client
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Secret) RETURN n.name AS name",
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(received.rows, [vec![WireValue::Text(payload)]]);
        assert_eq!(received.outcome, Outcome::Rows { seq: 2 });

        let prepared = client
            .prepare_read(cx, "MATCH (n:Person) RETURN n.age AS age", Vec::new())
            .await
            .unwrap();
        let mut ages = Vec::new();
        let outcome = client
            .execute_prepared_streaming(
                cx,
                PreparedReadMode::SourceStream,
                prepared,
                Vec::new(),
                |columns| {
                    assert_eq!(columns, ["age"]);
                    Ok(())
                },
                |row| {
                    let [WireValue::Int(age)] = row.as_slice() else {
                        panic!("one integer age");
                    };
                    ages.push(*age);
                    Ok(())
                },
            )
            .await
            .unwrap();
        ages.sort_unstable();
        assert_eq!(ages, [1, 2, 3, 4]);
        assert_eq!(outcome, Outcome::Rows { seq: 2 });
        client.release_prepared(cx, prepared).await.unwrap();

        // The native two-row window delivers a four-row baseline, followed by
        // a live committed delta. The subscription cancels on its second batch.
        let changes: Arc<Mutex<Vec<Change>>> = Arc::default();
        let seen = Arc::clone(&changes);
        let mut subscriber = cx
            .spawn(move |child| async move {
                let target = Http2Target::new(address.to_string()).unwrap();
                let mut reader =
                    Client::connect_http2(&child, &target, address, token(&grant(Rights::Read)))
                        .await
                        .unwrap();
                reader.select(&child, "social").await.unwrap();
                let frontier = reader
                    .subscribe(
                        &child,
                        "SUBSCRIBE TO MATCH (n:Person) RETURN n.age AS age",
                        Vec::new(),
                        |columns| assert_eq!(columns, ["age"]),
                        |change| {
                            let mut changes = seen.lock().unwrap();
                            changes.push(change);
                            Ok(changes.len() < 2)
                        },
                    )
                    .await
                    .unwrap();
                reader.ping(&child, 896).await.unwrap();
                reader.close(&child).await.unwrap();
                frontier
            })
            .unwrap();
        for attempt in 0..2000 {
            if !changes.lock().unwrap().is_empty() {
                break;
            }
            assert!(attempt < 1999, "HTTP/2 baseline did not arrive");
            asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
        }
        {
            let changes = changes.lock().unwrap();
            assert_eq!(changes.len(), 1);
            assert!(changes[0].snapshot);
            assert_eq!(changes[0].frontier, 2);
            let mut baseline: Vec<_> = changes[0]
                .entries
                .iter()
                .map(|(weight, row)| {
                    assert_eq!(*weight, 1);
                    let [WireValue::Int(age)] = row.as_slice() else {
                        panic!("one subscription age");
                    };
                    *age
                })
                .collect();
            baseline.sort_unstable();
            assert_eq!(baseline, [1, 2, 3, 4]);
        }
        let update = client
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Person {age:5})",
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(matches!(
            update.outcome,
            Outcome::WriteCommitted { seq: 3, .. }
        ));
        assert_eq!(subscriber.join(cx).await.unwrap(), 3);
        {
            let changes = changes.lock().unwrap();
            assert_eq!(changes.len(), 2);
            assert!(!changes[1].snapshot);
            assert_eq!(changes[1].frontier, 3);
            assert_eq!(changes[1].entries, [(1, vec![WireValue::Int(5)])]);
        }
        assert_eq!(
            count(cx, &mut observer).await,
            (vec![vec![WireValue::Count(6)]], Outcome::Rows { seq: 3 })
        );

        client.close(cx).await.unwrap();
        observer.close(cx).await.unwrap();
        shutdown.trigger();
        for mut task in tasks {
            task.join(cx).await.unwrap();
        }
    });
}

#[test]
fn http2_rejects_ambiguous_or_foreign_carriers_before_fgp_authentication() {
    run(async |cx| {
        let (address, _, shutdown, tasks) = start(cx, "header-refusals").await;
        let valid = request(address);
        let mut cases = Vec::new();
        for (name, field, replacement) in [
            ("foreign authority", ":authority", "attacker.example"),
            ("wrong method", ":method", "GET"),
            ("query credential", ":path", "/v1/fgp?token=forbidden"),
            ("wrong path", ":path", "/query"),
            ("wrong scheme", ":scheme", "https"),
            ("wrong media type", "content-type", "application/json"),
        ] {
            let mut headers = valid.clone();
            headers
                .iter_mut()
                .find(|header| header.name == field)
                .unwrap()
                .value = replacement.into();
            cases.push((name, headers, false));
        }
        for (name, field) in [
            ("missing authority", ":authority"),
            ("missing media type", "content-type"),
        ] {
            let mut headers = valid.clone();
            headers.retain(|header| header.name != field);
            cases.push((name, headers, false));
        }
        let mut duplicate_authority = valid.clone();
        duplicate_authority.insert(3, Header::new(":authority", address.to_string()));
        cases.push(("duplicate authority", duplicate_authority, false));
        for (name, field, value) in [
            ("duplicate media type", "content-type", "application/fgp"),
            ("content length", "content-length", "0"),
            ("browser origin", "origin", "https://attacker.example"),
            ("connection header", "connection", "keep-alive"),
            ("trailer declaration", "trailer", "x-fgp"),
        ] {
            let mut headers = valid.clone();
            headers.push(Header::new(field, value));
            cases.push((name, headers, false));
        }
        cases.push(("closed request body", valid, true));
        for (name, headers, end_stream) in cases {
            let mut peer = Peer::open(address, headers, end_stream).await.unwrap();
            loop {
                match peer.event().await {
                    Ok(Some(ReceivedFrame::Headers {
                        headers,
                        end_stream,
                        ..
                    })) => {
                        assert!(
                            headers
                                .iter()
                                .all(|header| header.name != ":status" || header.value != "200"),
                            "{name}: invalid carrier was admitted"
                        );
                        assert!(
                            headers
                                .iter()
                                .all(|header| !header.value.contains("social")),
                            "{name}"
                        );
                        if end_stream {
                            break;
                        }
                    }
                    Ok(Some(ReceivedFrame::Data {
                        data, end_stream, ..
                    })) => {
                        assert!(
                            data.is_empty(),
                            "{name}: bytes escaped before FGP authentication"
                        );
                        if end_stream {
                            break;
                        }
                    }
                    Ok(Some(ReceivedFrame::Reset { .. } | ReceivedFrame::GoAway { .. }))
                    | Ok(None) => break,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        break;
                    }
                    other => panic!("{name}: unexpected refusal response {other:?}"),
                }
            }
        }
        // Refused carrier headers must not impair a subsequent valid session.
        let (mut client, _) = connect(cx, address, &grant(Rights::Read)).await;
        let read = client
            .execute(cx, ExecuteMode::Read, "RETURN 7 AS value", Vec::new())
            .await
            .unwrap();
        assert_eq!(read.rows, [vec![WireValue::Int(7)]]);
        client.close(cx).await.unwrap();
        shutdown.trigger();
        for mut task in tasks {
            task.join(cx).await.unwrap();
        }
    });
}

// Public synthetic identities shared with the TLS integration fixture.
const CA: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBdDCCARqgAwIBAgICE4kwCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjRnJhbmtl
bkdyYXBoREIgdGVzdCBmaXh0dXJlIENBIG9ubHkwIBcNMjAwMTAxMDAwMDAwWhgP
MjEyMDAxMDEwMDAwMDBaMC4xLDAqBgNVBAMMI0ZyYW5rZW5HcmFwaERCIHRlc3Qg
Zml4dHVyZSBDQSBvbmx5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENlNXR+u9
u2VU1q9jsv/E1eRq+0f+Zh2ru9nYOZfJCastw2JtROElpDnb78istal2nx6aZloW
XudGkEOmP+XzzqMmMCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMC
AYYwCgYIKoZIzj0EAwIDSAAwRQIgd2c3ee/jya3d5QhTnj+0voGC8Ll1f4qBsRTD
e5grddcCIQDaMN3IFKk+QQ91YorO566mJl+GSW+DOH7Hym/+weMHiQ==
-----END CERTIFICATE-----
"#;
const CHAIN: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBhTCCASugAwIBAgICE4owCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjRnJhbmtl
bkdyYXBoREIgdGVzdCBmaXh0dXJlIENBIG9ubHkwIBcNMjAwMTAxMDAwMDAwWhgP
MjEyMDAxMDEwMDAwMDBaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABMUCMDbAhZ4+1+Ns1Y+Y0Cp65mVHbnPHCq17EfgruU3+
KXwv9LWPghQx3zMJ43/fRK6nBIjsUo6Y1DOfrdyrgxSjUTBPMAwGA1UdEwEB/wQC
MAAwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNIADBFAiEA2ef+LpleZCce
zbwngpzt8VLMIcSzXNw5ATapKIxZPGECIFBLyNNiRV/J9qVTs0oUk77/OINqvVeQ
t9Q/+V1f/yq+
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBdDCCARqgAwIBAgICE4kwCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjRnJhbmtl
bkdyYXBoREIgdGVzdCBmaXh0dXJlIENBIG9ubHkwIBcNMjAwMTAxMDAwMDAwWhgP
MjEyMDAxMDEwMDAwMDBaMC4xLDAqBgNVBAMMI0ZyYW5rZW5HcmFwaERCIHRlc3Qg
Zml4dHVyZSBDQSBvbmx5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENlNXR+u9
u2VU1q9jsv/E1eRq+0f+Zh2ru9nYOZfJCastw2JtROElpDnb78istal2nx6aZloW
XudGkEOmP+XzzqMmMCQwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMC
AYYwCgYIKoZIzj0EAwIDSAAwRQIgd2c3ee/jya3d5QhTnj+0voGC8Ll1f4qBsRTD
e5grddcCIQDaMN3IFKk+QQ91YorO566mJl+GSW+DOH7Hym/+weMHiQ==
-----END CERTIFICATE-----
"#;
const KEY: &[u8] = br#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMvL2pEw7WJS90yku
fqqCHSfRUdxOql39jNXrqGIDBWShRANCAATFAjA2wIWePtfjbNWPmNAqeuZlR25z
xwqtexH4K7lN/il8L/S1j4IUMd8zCeN/30SupwSI7FKOmNQzn63cq4MU
-----END PRIVATE KEY-----
"#;

fn tls_connector(alpn: &[u8]) -> TlsConnector {
    TlsConnectorBuilder::new()
        .add_root_certificates(Certificate::from_pem(CA).unwrap())
        .min_protocol_version(0x0304_u16.into())
        .max_protocol_version(0x0304_u16.into())
        .enable_early_data(false)
        .handshake_timeout(Duration::from_secs(3))
        .alpn_protocols_required(vec![alpn.to_vec()])
        .build()
        .unwrap()
}

#[test]
fn http2_tls_requires_h2_before_native_authentication_and_query() {
    run(async |cx| {
        let tls = TlsConfig::from_pem(cx, CHAIN, KEY).unwrap();
        let (address, _, shutdown, tasks) = start_configured(cx, "tls", Some(tls)).await;
        for alpn in [b"http/1.1".as_slice(), b"fgp/1".as_slice()] {
            assert!(
                tls_connector(alpn)
                    .connect("localhost", TcpStream::connect(address).await.unwrap())
                    .await
                    .is_err(),
                "a different application protocol must not enter the HTTP/2 listener"
            );
        }
        let stream = tls_connector(b"h2")
            .connect("localhost", TcpStream::connect(address).await.unwrap())
            .await
            .unwrap();
        let mut headers = request(address);
        headers
            .iter_mut()
            .find(|header| header.name == ":scheme")
            .unwrap()
            .value = "https".into();
        let peer = Peer::open_stream(Box::new(stream), headers, false)
            .await
            .unwrap();
        let (mut client, _) = connect_peer(cx, peer, &grant(Rights::Read)).await;
        let answer = client
            .execute(cx, ExecuteMode::Read, "RETURN 7 AS value", Vec::new())
            .await
            .unwrap();
        assert_eq!(answer.rows, [vec![WireValue::Int(7)]]);
        assert_eq!(answer.outcome, Outcome::Rows { seq: 0 });
        client.close(cx).await.unwrap();

        // The production client uses the same established, verified TLS stream
        // as the independent peer above, with the HTTPS carrier scheme.
        let stream = tls_connector(b"h2")
            .connect("localhost", TcpStream::connect(address).await.unwrap())
            .await
            .unwrap();
        let target = Http2Target::new(address.to_string()).unwrap();
        let mut client = Client::connect_http2_stream(
            cx,
            &target,
            stream,
            token(&grant(Rights::ReadWrite)),
            true,
        )
        .await
        .unwrap();
        client.select(cx, "social").await.unwrap();
        let committed = client
            .execute(
                cx,
                ExecuteMode::Write,
                "CREATE (:Person {age:7})",
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(matches!(
            committed.outcome,
            Outcome::WriteCommitted { seq: 1, .. }
        ));
        let answer = client
            .execute(
                cx,
                ExecuteMode::Read,
                "MATCH (n:Person) RETURN n.age AS age",
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(answer.rows, [vec![WireValue::Int(7)]]);
        assert_eq!(answer.outcome, Outcome::Rows { seq: 1 });
        client.close(cx).await.unwrap();
        shutdown.trigger();
        for mut task in tasks {
            task.join(cx).await.unwrap();
        }
    });
}
