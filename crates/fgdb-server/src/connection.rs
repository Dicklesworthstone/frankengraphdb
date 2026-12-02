//! One FGP connection: the handshake, statement dispatch, result streaming
//! under flow credit, and drain.
//!
//! The connection is strictly sequential: one admitted statement at a time
//! (Appendix D's v1 serialized profile). While a result stream waits for
//! credit, the connection keeps reading frames, so WINDOW_UPDATE,
//! QUERY_CANCEL, PING and DRAIN are never starved by the data they control.

use crate::commits::CommitWatcher;
#[cfg(test)]
use crate::execute::run_prepared;
use crate::execute::{
    Answer, PreparedDefinition, Refusal, poll, prepare_statement, read, run_prepared_batch,
    run_prepared_framed, subscribe, write_batch, write_framed, write_if_current_framed,
    write_if_head_framed,
};
use crate::recovery::{Generation, Unavailable};
use crate::shutdown::Waiter;
use crate::{Served, Server};
use asupersync::Cx;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::Poll;
use fgdb_protocol::body::{
    Auth, AuthOk, AuthRefresh, AuthRefreshed, Body, Credential, Empty, ErrorBody, ErrorCode,
    Execute, ExecuteBatch, ExecuteConditionalWrite, ExecuteDiff, ExecuteHeadWrite, ExecuteMode,
    ExecutePrepared, ExecutePreparedBatch, ExecutePreparedDiff, ExecutePreparedReadBatch,
    ExecuteReadStatements, Hello, HelloAck, MAX_ROWS_PER_CHUNK, MAX_VALUE_NODES, Outcome, Ping,
    Prepare, Prepared, PreparedExecutionMode, PreparedHandle, Ready, ReleasePrepared, ResultChunk,
    ResultEnd, SelectDatabase, WindowUpdate, WireValue,
};
use fgdb_protocol::transport::{
    AbandonedSend, DuplexIo, DuplexReader, DuplexWriter, FrameReader, FrameWriter, split_duplex,
};
use fgdb_protocol::{
    Binding, ChildKind, ChildTerminus, Connection, CreditUpdate, FlowWindow, Frame, FrameKind,
    FrameLimits, Header, MAX_HEADER_LEN, Posture, ProtocolError, SendCost, SendTerminus,
    SessionBinding, StreamId,
};
use fgdb_warden::{Authority, CapabilityToken, VerifiedCapability};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

mod difference;
mod ordered_stream;
mod read_batch;
mod source_stream;
mod transaction;

/// Finished child streams whose late WINDOW_UPDATE/QUERY_CANCEL is benign: a
/// client may grant credit for a stream the server has just ended.
const RECENTLY_FINISHED: usize = 64;
/// Bytes a chunk body spends besides its rows: the column-presence byte and
/// the row count (the column list is measured exactly).
const CHUNK_OVERHEAD: usize = 1 + 4;

/// These cap retained templates and original source bytes, not total compiler
/// allocations. Native parser limits and signed preparation work still apply.
const MAX_PREPARED_STATEMENTS: usize = 64;
const MAX_PREPARED_SOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct PreparedStatements {
    entries: BTreeMap<PreparedHandle, Arc<PreparedDefinition>>,
    source_bytes: usize,
}

impl PreparedStatements {
    fn prune(&mut self) {
        self.entries
            .retain(|_, entry| entry.generation().check().is_ok());
        self.source_bytes = self
            .entries
            .values()
            .map(|entry| entry.source_bytes())
            .sum();
    }

    fn insert(
        &mut self,
        cx: &Cx,
        definition: impl Into<PreparedDefinition>,
    ) -> Result<(PreparedHandle, Generation), Refusal> {
        self.prune();
        let definition = definition.into();
        definition.generation().check().map_err(Refusal::from)?;
        let next = self.source_bytes.checked_add(definition.source_bytes());
        let next_templates = (self.entries.len() as u64).saturating_add(1);
        let ceiling = fgdb_resource::ResourceCeiling::new(fgdb_resource::ResourceVector {
            cpu_micros: u64::MAX,
            memory_bytes: MAX_PREPARED_SOURCE_BYTES as u64,
            io_bytes: u64::MAX,
            io_ops: MAX_PREPARED_STATEMENTS as u64,
            network_bytes: u64::MAX,
        });
        let admitted = next.and_then(|bytes| {
            u64::try_from(bytes).ok().and_then(|memory_bytes| {
                let mut requested = fgdb_resource::ResourceVector::ZERO;
                requested.memory_bytes = memory_bytes;
                requested.io_ops = next_templates;
                ceiling.admit(requested).ok().map(|_| bytes)
            })
        });
        let Some(next_bytes) = admitted else {
            return Err(Refusal::new(
                ErrorCode::Budget,
                "this connection's prepared statement allowance is exhausted; release a template",
            ));
        };
        let handle = loop {
            let mut bytes = [0; 16];
            cx.random_bytes(&mut bytes);
            let handle = PreparedHandle(bytes);
            if bytes != [0; 16] && !self.entries.contains_key(&handle) {
                break handle;
            }
        };
        let generation = definition.generation().clone();
        self.source_bytes = next_bytes;
        self.entries.insert(handle, Arc::new(definition));
        Ok((handle, generation))
    }

    fn get(&mut self, handle: PreparedHandle) -> Result<Arc<PreparedDefinition>, Refusal> {
        self.prune();
        self.entries.get(&handle).cloned().ok_or_else(|| {
            Refusal::new(
                ErrorCode::Statement,
                "prepared statement not available on this connection; prepare it again",
            )
        })
    }

    fn release(&mut self, handle: PreparedHandle) {
        if let Some(entry) = self.entries.remove(&handle) {
            self.source_bytes -= entry.source_bytes();
        }
    }
}

enum Statement {
    Native(Execute),
    Batch(ExecuteBatch),
    ReadBatch(ExecuteBatch),
    ReadStatements(ExecuteReadStatements),
    ConditionalWrite(ExecuteConditionalWrite),
    HeadWrite(ExecuteHeadWrite),
    Difference(ExecuteDiff),
    PreparedDifference {
        definition: Result<Arc<PreparedDefinition>, Refusal>,
        request: ExecutePreparedDiff,
    },
    Prepared {
        definition: Result<Arc<PreparedDefinition>, Refusal>,
        mode: PreparedExecutionMode,
        parameters: Vec<(String, WireValue)>,
    },
    PreparedBatch {
        definition: Result<Arc<PreparedDefinition>, Refusal>,
        argument_sets: Vec<Vec<(String, WireValue)>>,
    },
    PreparedReadBatch {
        definition: Result<Arc<PreparedDefinition>, Refusal>,
        argument_sets: Vec<Vec<(String, WireValue)>>,
    },
}

enum Inbound {
    Frame(Box<Frame>),
    Closed,
    Shutdown,
}

/// What woke a caught-up subscription.
enum Idle {
    Commit,
    Frame(Box<Frame>),
    Closed,
    Shutdown,
    Recovery(Unavailable),
}

/// Why a result stream stopped before its END.
enum Stop {
    /// The transport failed; nothing more can be sent.
    Transport,
    /// The client cancelled; an ERROR has been sent on the stream.
    Cancelled,
    /// The client asked to drain, or the server is shutting down.
    Drain,
    /// The old generation stopped at a complete physical-frame boundary.
    Recovery(Unavailable),
}

struct Lane {
    reader: FrameReader<DuplexReader<Box<dyn DuplexIo>>>,
    writer: FrameWriter<DuplexWriter<Box<dyn DuplexIo>>>,
    conn: Connection,
    /// Never larger than the server's limit or the client's HELLO limit.
    send_limits: FrameLimits,
    /// Initial and maximum (bytes, rows) credit of every result stream.
    initial_window: SendCost,
    maximum_window: SendCost,
    finished: VecDeque<StreamId>,
    /// The selected issuer and bearer credential remain live while output can
    /// wait for credit or socket readiness. A Ready binding is not authority.
    send_authority: Option<(Arc<Served>, CapabilityToken)>,
    send_generation: Option<Generation>,
}

/// Prove Send once before a listener task captures the connection state.
/// One allocation per connection bounds the downstream task's future type;
/// row pulls retain their native allocation and polling behavior.
pub(crate) fn run<'a>(
    cx: &'a Cx,
    server: &'a Server,
    stream: Box<dyn DuplexIo>,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let establishment = crate::tls::Establishment::default();
        establishment
            .serve(
                cx,
                &server.shutdown,
                Box::pin(run_inner(cx, server, stream, &establishment)),
            )
            .await;
    })
}

pub(crate) async fn run_inner(
    cx: &Cx,
    server: &Server,
    stream: Box<dyn DuplexIo>,
    establishment: &crate::tls::Establishment,
) {
    let limits = FrameLimits::new(server.limits.max_frame_len as usize)
        .expect("server limits were validated at construction");
    let Ok((read, write)) = split_duplex(cx, stream) else {
        return;
    };
    let Ok(conn) = Connection::new(1, 64) else {
        return;
    };
    let mut lane = Lane {
        reader: FrameReader::new(read, limits),
        writer: FrameWriter::new(write, limits),
        conn,
        send_limits: limits,
        initial_window: SendCost {
            bytes: server.limits.initial_window_bytes,
            rows: server.limits.initial_window_rows,
        },
        maximum_window: SendCost {
            bytes: server.limits.max_window_bytes,
            rows: server.limits.max_window_rows,
        },
        finished: VecDeque::new(),
        send_authority: None,
        send_generation: None,
    };
    let waiter = server.shutdown.waiter();
    let mut transcript: Option<[u8; 32]> = None;
    let mut token: Option<CapabilityToken> = None;
    let mut selected: Option<Arc<Served>> = None;
    let mut prepared_statements = PreparedStatements::default();
    let mut active_transaction: Option<transaction::ActiveTransaction<'_>> = None;
    loop {
        let inbound = match active_transaction.as_ref() {
            Some(transaction) => {
                lane.receive_transaction(cx, &waiter, transaction.generation())
                    .await
            }
            None => lane.receive(cx, &waiter).await,
        };
        let frame = match inbound {
            Inbound::Frame(frame) => frame,
            Inbound::Closed => return,
            Inbound::Shutdown => {
                lane.goodbye(cx).await;
                return;
            }
        };
        let header = *frame.header();
        let request = header.request_id();
        // An explicit transaction owns one native signed allowance. Ordinary
        // requests cannot interleave a fresh autocommit session or replace its
        // authority; the owner remains available for explicit completion.
        if active_transaction.is_some()
            && !matches!(
                header.kind(),
                FrameKind::ExecuteTransaction
                    | FrameKind::CommitTransaction
                    | FrameKind::RollbackTransaction
                    | FrameKind::Ping
                    | FrameKind::Drain
                    | FrameKind::WindowUpdate
                    | FrameKind::QueryCancel
            )
        {
            let binding = lane.conn.binding();
            if lane
                .refuse(
                    cx,
                    request,
                    StreamId::CONTROL,
                    binding,
                    ErrorCode::Busy,
                    "an explicit transaction is active; commit or roll it back first",
                )
                .await
                .is_err()
            {
                return;
            }
            continue;
        }
        match header.kind() {
            FrameKind::Hello => {
                let Ok(hello) = Hello::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed HELLO")
                        .await;
                };
                if hello.min_version > crate::SERVED_VERSION
                    || hello.max_version < crate::SERVED_VERSION
                {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::UnsupportedVersion,
                            "no common protocol version",
                        )
                        .await;
                }
                let peer = hello.max_frame_len as usize;
                if peer < MAX_HEADER_LEN + 1024 {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "HELLO frame limit too small",
                        )
                        .await;
                }
                let Ok(send_limits) =
                    FrameLimits::new(peer.min(server.limits.max_frame_len as usize))
                else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "invalid HELLO frame limit",
                        )
                        .await;
                };
                lane.send_limits = send_limits;
                let mut server_nonce = [0u8; 32];
                cx.random_bytes(&mut server_nonce);
                let ack = HelloAck {
                    version: crate::SERVED_VERSION,
                    server_nonce,
                    max_frame_len: server.limits.max_frame_len,
                    initial_window_bytes: server.limits.initial_window_bytes,
                    initial_window_rows: server.limits.initial_window_rows,
                };
                let Ok(ack_bytes) = ack.encode() else { return };
                // Freeze the HELLO/HELLO_ACK transcript before the transition.
                let mut input = b"fgdb-server:hello:v1".to_vec();
                input.extend_from_slice(&(frame.payload().len() as u64).to_be_bytes());
                input.extend_from_slice(frame.payload());
                input.extend_from_slice(&ack_bytes);
                transcript = Some(fgdb_crypto::hash(&input).0);
                if lane.conn.negotiated().is_err() {
                    return;
                }
                if !lane
                    .send_bytes(
                        cx,
                        FrameKind::HelloAck,
                        request,
                        StreamId::CONTROL,
                        Binding::Transport,
                        ack_bytes,
                    )
                    .await
                {
                    return;
                }
            }
            FrameKind::Auth => {
                let Ok(auth) = Auth::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed AUTH")
                        .await;
                };
                let Credential::WardenCapability(bytes) = auth.credential;
                // One uniform failure: a malformed token, a bad signature and
                // a token no served database accepts look the same.
                let admitted = CapabilityToken::decode(&bytes)
                    .ok()
                    .filter(|token| server.databases.values().any(|db| db.admits(token)));
                let (Some(admitted), Some(hello)) = (admitted, transcript) else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Unauthenticated,
                            "credential not accepted",
                        )
                        .await;
                };
                let mut input = b"fgdb-server:session:v1".to_vec();
                input.extend_from_slice(&hello);
                input.extend_from_slice(&fgdb_crypto::hash(frame.payload()).0);
                let session = SessionBinding {
                    transcript: fgdb_crypto::keyed_hash(&server.secret, &input).0,
                    auth_generation: 1,
                };
                // The binding is derived before AUTH_OK is encoded.
                if lane.conn.authenticated(session).is_err() {
                    return;
                }
                token = Some(admitted);
                if !lane
                    .send(
                        cx,
                        FrameKind::AuthOk,
                        request,
                        StreamId::CONTROL,
                        Binding::Transport,
                        &AuthOk { session },
                    )
                    .await
                {
                    return;
                }
            }
            FrameKind::AuthRefresh => {
                let Ok(refresh) = AuthRefresh::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed AUTH_REFRESH")
                        .await;
                };
                let Some(current) = token.as_ref() else {
                    return;
                };
                // Only this quiescent dispatch point may replace authority.
                // Active children receive Busy in control(), retaining their
                // original permits and charged work through completion.
                if lane.conn.children_in_flight() != 0 || lane.conn.sends_in_flight() != 0 {
                    return;
                }
                let Credential::WardenCapability(bytes) = refresh.credential;
                let replacement = CapabilityToken::decode(&bytes).ok();
                let now = crate::unix_millis();
                let chosen = replacement.as_ref().and_then(|replacement| {
                    let accepts = |db: &&Arc<Served>| {
                        let binding_matches = match lane.conn.binding() {
                            Binding::Ready(ready) => {
                                ready.namespace == db.namespace
                                    && ready.incarnation == db.incarnation
                                    && ready.service_epoch == 1
                                    && ready.posture == Posture::Local
                                    && ready.authority_commitment == db.authority_commitment
                            }
                            Binding::Session(_) => true,
                            Binding::Transport => false,
                        };
                        binding_matches
                            && db
                                .authority
                                .verify_narrowing_at(current, replacement, crate::TRUNK, now)
                                .is_ok()
                    };
                    match selected.as_ref() {
                        Some(db) => Some(db).filter(accepts).cloned(),
                        None => server.databases.values().find(accepts).cloned(),
                    }
                });
                let (Some(chosen), Some(replacement)) = (chosen, replacement) else {
                    let refusal = ErrorBody {
                        code: ErrorCode::Unauthenticated,
                        message: "replacement credential not accepted".into(),
                    };
                    let binding = lane.conn.binding();
                    if !lane
                        .send(
                            cx,
                            FrameKind::Error,
                            request,
                            StreamId::CONTROL,
                            binding,
                            &refusal,
                        )
                        .await
                    {
                        return;
                    }
                    continue;
                };
                let Ok(session) = lane.conn.authority_narrowed() else {
                    return;
                };
                lane.send_authority = Some((chosen, replacement.clone()));
                token = Some(replacement);
                // No compiled template crosses an authorization generation.
                prepared_statements = PreparedStatements::default();
                let binding = lane.conn.binding();
                if !lane
                    .send(
                        cx,
                        FrameKind::AuthRefreshed,
                        request,
                        StreamId::CONTROL,
                        binding,
                        &AuthRefreshed { session },
                    )
                    .await
                {
                    return;
                }
            }
            FrameKind::SelectDatabase => {
                let Ok(select) = SelectDatabase::decode(frame.payload()) else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed SELECT_DATABASE",
                        )
                        .await;
                };
                let (Some(token), Some(session)) = (token.as_ref(), lane.conn.binding().session())
                else {
                    return;
                };
                let binding = Binding::Session(session);
                let chosen = server
                    .databases
                    .get(&select.name)
                    .filter(|db| db.admits(token))
                    .cloned();
                let Some(chosen) = chosen else {
                    // Nonexistent and unauthorized share this exact reply.
                    let refusal = ErrorBody {
                        code: ErrorCode::NotFoundOrUnauthorized,
                        message: "database not found or not authorized".into(),
                    };
                    if !lane
                        .send(
                            cx,
                            FrameKind::Error,
                            request,
                            StreamId::CONTROL,
                            binding,
                            &refusal,
                        )
                        .await
                    {
                        return;
                    }
                    continue;
                };
                lane.send_authority = Some((Arc::clone(&chosen), token.clone()));
                // Selection is read admission too: a fresh connection must
                // not wait behind the writer's publication I/O just to learn
                // its last published frontier. Pin that frontier together
                // with its recovery fence, as ordinary read sessions do.
                let (frontier, generation) = match chosen.db.selected_frontier(cx).await {
                    Ok((frontier, generation)) => (frontier.0, generation),
                    Err(error) => {
                        let refusal = ErrorBody {
                            code: error.code(),
                            message: error.message().into(),
                        };
                        if !lane
                            .send(
                                cx,
                                FrameKind::Error,
                                request,
                                StreamId::CONTROL,
                                binding,
                                &refusal,
                            )
                            .await
                        {
                            return;
                        }
                        continue;
                    }
                };
                let ready = Ready {
                    namespace: chosen.namespace,
                    incarnation: chosen.incarnation,
                    service_epoch: 1,
                    posture: Posture::Local,
                    authority_commitment: chosen.authority_commitment,
                    frontier,
                };
                if lane.conn.selected(ready.binding(session)).is_err() {
                    return;
                }
                selected = Some(chosen);
                let Ok(payload) = ready.encode() else { return };
                let Ok(frame) = Frame::new(
                    FrameKind::Ready,
                    request,
                    StreamId::CONTROL,
                    binding,
                    payload,
                    lane.send_limits,
                ) else {
                    return;
                };
                lane.send_generation = Some(generation);
                if lane.send_generation_frame(cx, &frame).await.is_err() {
                    return;
                }
                lane.send_generation = None;
                establishment.complete();
            }
            FrameKind::BeginTransaction
            | FrameKind::BeginHeadTransaction
            | FrameKind::BeginReadTransaction
            | FrameKind::ExecuteTransaction
            | FrameKind::CommitTransaction
            | FrameKind::RollbackTransaction => {
                let (Some(selected), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                // Borrow the server's permanent database map, not the local
                // Arc clone: the retained native owner borrows its issuer.
                let Some(db) = server
                    .databases
                    .values()
                    .find(|db| Arc::ptr_eq(db, selected))
                else {
                    return;
                };
                match lane
                    .transaction_request(cx, &waiter, db, token, &mut active_transaction, &frame)
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::Prepare => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(prepare) = Prepare::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed PREPARE")
                        .await;
                };
                let outcome = prepare_statement(cx, db, token, &prepare)
                    .await
                    .and_then(|definition| prepared_statements.insert(cx, definition));
                let binding = lane.conn.binding();
                let delivered = match outcome {
                    Ok((handle, generation)) => {
                        let Ok(payload) = (Prepared { handle }).encode() else {
                            return;
                        };
                        let Ok(frame) = Frame::new(
                            FrameKind::Prepared,
                            request,
                            StreamId::CONTROL,
                            binding,
                            payload,
                            lane.send_limits,
                        ) else {
                            return;
                        };
                        match lane.write_frame(cx, &frame, Some(generation)).await {
                            Err(Stop::Recovery(error)) => {
                                prepared_statements.release(handle);
                                lane.refuse(
                                    cx,
                                    request,
                                    StreamId::CONTROL,
                                    binding,
                                    error.code(),
                                    error.message(),
                                )
                                .await
                            }
                            result => result,
                        }
                    }
                    Err(refusal) => {
                        lane.refuse(
                            cx,
                            request,
                            StreamId::CONTROL,
                            binding,
                            refusal.code,
                            &refusal.message,
                        )
                        .await
                    }
                };
                if delivered.is_err() {
                    return;
                }
            }
            FrameKind::ReleasePrepared => {
                let Ok(release) = ReleasePrepared::decode(frame.payload()) else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed RELEASE_PREPARED",
                        )
                        .await;
                };
                // Uniform, idempotent release reveals no existence or owner.
                prepared_statements.release(release.handle);
                let binding = lane.conn.binding();
                if !lane
                    .send(
                        cx,
                        FrameKind::PreparedReleased,
                        request,
                        StreamId::CONTROL,
                        binding,
                        &release,
                    )
                    .await
                {
                    return;
                }
            }
            FrameKind::GetBranchHead => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                if Empty::decode(frame.payload()).is_err() {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed GET_BRANCH_HEAD",
                        )
                        .await;
                }
                let binding = lane.conn.binding();
                match crate::execute::current_write_head(cx, db, token).await {
                    Ok((head, generation)) => {
                        let Ok(payload) = head.encode() else { return };
                        let Ok(reply) = Frame::new(
                            FrameKind::BranchHead,
                            request,
                            StreamId::CONTROL,
                            binding,
                            payload,
                            lane.send_limits,
                        ) else {
                            return;
                        };
                        lane.send_generation = Some(generation);
                        let sent = lane.send_generation_frame(cx, &reply).await;
                        lane.send_generation = None;
                        if sent.is_err() {
                            return;
                        }
                    }
                    Err(refusal) => {
                        if lane
                            .refuse(
                                cx,
                                request,
                                StreamId::CONTROL,
                                binding,
                                refusal.code,
                                &refusal.message,
                            )
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            FrameKind::ExecuteConditionalWrite | FrameKind::ExecuteHeadWrite => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let statement = if frame.header().kind() == FrameKind::ExecuteHeadWrite {
                    ExecuteHeadWrite::decode(frame.payload()).map(Statement::HeadWrite)
                } else {
                    ExecuteConditionalWrite::decode(frame.payload())
                        .map(Statement::ConditionalWrite)
                };
                let Ok(statement) = statement else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed EXECUTE_CONDITIONAL_WRITE",
                        )
                        .await;
                };
                match lane
                    .execute_statement(cx, &waiter, db, token, request, statement)
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::ExecuteDiff => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(statement) = ExecuteDiff::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed EXECUTE_DIFF")
                        .await;
                };
                match lane
                    .execute_statement(
                        cx,
                        &waiter,
                        db,
                        token,
                        request,
                        Statement::Difference(statement),
                    )
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::ExecutePreparedDiff => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(statement) = ExecutePreparedDiff::decode(frame.payload()) else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed EXECUTE_PREPARED_DIFF",
                        )
                        .await;
                };
                let statement = Statement::PreparedDifference {
                    definition: prepared_statements.get(statement.handle),
                    request: statement,
                };
                match lane
                    .execute_statement(cx, &waiter, db, token, request, statement)
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::ExecutePrepared => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(statement) = ExecutePrepared::decode(frame.payload()) else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed EXECUTE_PREPARED",
                        )
                        .await;
                };
                let statement = Statement::Prepared {
                    definition: prepared_statements.get(statement.handle),
                    mode: statement.mode,
                    parameters: statement.parameters,
                };
                match lane
                    .execute_statement(cx, &waiter, db, token, request, statement)
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::ExecutePreparedBatch => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(statement) = ExecutePreparedBatch::decode(frame.payload()) else {
                    return lane
                        .fatal(
                            cx,
                            request,
                            ErrorCode::Protocol,
                            "malformed EXECUTE_PREPARED_BATCH",
                        )
                        .await;
                };
                let statement = Statement::PreparedBatch {
                    definition: prepared_statements.get(statement.handle),
                    argument_sets: statement.argument_sets,
                };
                match lane
                    .execute_statement(cx, &waiter, db, token, request, statement)
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::ExecuteReadBatch
            | FrameKind::ExecuteReadStatements
            | FrameKind::ExecutePreparedReadBatch => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let (statement, malformed) = match header.kind() {
                    FrameKind::ExecuteReadBatch => (
                        ExecuteBatch::decode(frame.payload()).map(Statement::ReadBatch),
                        "malformed EXECUTE_READ_BATCH",
                    ),
                    FrameKind::ExecuteReadStatements => (
                        ExecuteReadStatements::decode(frame.payload())
                            .map(Statement::ReadStatements),
                        "malformed EXECUTE_READ_STATEMENTS",
                    ),
                    FrameKind::ExecutePreparedReadBatch => (
                        ExecutePreparedReadBatch::decode(frame.payload()).map(|statement| {
                            Statement::PreparedReadBatch {
                                definition: prepared_statements.get(statement.handle),
                                argument_sets: statement.argument_sets,
                            }
                        }),
                        "malformed EXECUTE_PREPARED_READ_BATCH",
                    ),
                    _ => unreachable!("read batch request selected"),
                };
                let Ok(statement) = statement else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, malformed)
                        .await;
                };
                match lane
                    .execute_statement(cx, &waiter, db, token, request, statement)
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::ExecuteBatch => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(statement) = ExecuteBatch::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed EXECUTE_BATCH")
                        .await;
                };
                match lane
                    .execute_statement(cx, &waiter, db, token, request, Statement::Batch(statement))
                    .await
                {
                    Ok(()) | Err(Stop::Cancelled) => {}
                    Err(Stop::Transport | Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::Execute => {
                let (Some(db), Some(token)) = (selected.as_ref(), token.as_ref()) else {
                    return;
                };
                let Ok(statement) = Execute::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed EXECUTE")
                        .await;
                };
                match lane
                    .execute(cx, &waiter, db, token, request, statement)
                    .await
                {
                    Ok(()) => {}
                    Err(Stop::Cancelled) => {}
                    Err(Stop::Transport) => return,
                    Err(Stop::Recovery(_)) => return,
                    Err(Stop::Drain) => {
                        lane.goodbye(cx).await;
                        return;
                    }
                }
            }
            FrameKind::Ping => {
                let Ok(ping) = Ping::decode(frame.payload()) else {
                    return lane
                        .fatal(cx, request, ErrorCode::Protocol, "malformed PING")
                        .await;
                };
                let binding = lane.conn.binding();
                if !lane
                    .send(
                        cx,
                        FrameKind::Pong,
                        request,
                        StreamId::CONTROL,
                        binding,
                        &ping,
                    )
                    .await
                {
                    return;
                }
            }
            FrameKind::Drain => {
                lane.goodbye(cx).await;
                return;
            }
            // Credit for a finished stream is moot. A late cancellation of
            // the latest provisional statement is not: its END may have fit
            // the initial window before the client's callback rejected a row.
            // TCP ordering places that cancellation before its next request.
            FrameKind::WindowUpdate | FrameKind::QueryCancel => {
                if header.kind() == FrameKind::QueryCancel
                    && active_transaction.as_ref().is_some_and(|transaction| {
                        transaction.last_stream == Some(header.stream_id())
                    })
                {
                    if Empty::decode(frame.payload()).is_err() {
                        return lane
                            .fatal(cx, request, ErrorCode::Protocol, "malformed QUERY_CANCEL")
                            .await;
                    }
                    active_transaction = None;
                }
            }
            FrameKind::ResultAck | FrameKind::ResultRelease => {
                let refusal = ErrorBody {
                    code: ErrorCode::Protocol,
                    message: "this server serves ephemeral results without durable ACK/release"
                        .into(),
                };
                let binding = lane.conn.binding();
                if !lane
                    .send(
                        cx,
                        FrameKind::Error,
                        request,
                        StreamId::CONTROL,
                        binding,
                        &refusal,
                    )
                    .await
                {
                    return;
                }
            }
            // Header validation admits no server-to-client kind.
            _ => return,
        }
    }
}

impl Lane {
    async fn receive(&mut self, cx: &Cx, waiter: &Waiter) -> Inbound {
        let Self {
            reader,
            conn,
            finished,
            ..
        } = self;
        poll_fn(|task| {
            if waiter.poll_triggered(task) {
                return Poll::Ready(Inbound::Shutdown);
            }
            reader
                .poll_receive(cx, task, |header| validate(conn, finished, header))
                .map(|received| match received {
                    Ok(Some(frame)) => Inbound::Frame(Box::new(frame)),
                    Ok(None) | Err(_) => Inbound::Closed,
                })
        })
        .await
    }

    /// Queue, guard and write one frame. The exact selected issuer verifies
    /// the bearer once here, then expiry and retirement are rechecked before
    /// every physical write/flush attempt, including a resumed partial write.
    /// An invalidated output closes delivery; it cannot undo a decided commit.
    async fn send_frame(&mut self, cx: &Cx, frame: &Frame) -> bool {
        self.write_frame(cx, frame, None).await.is_ok()
    }

    async fn send_generation_frame(&mut self, cx: &Cx, frame: &Frame) -> Result<(), Stop> {
        let generation = self.send_generation.clone().ok_or(Stop::Transport)?;
        self.write_frame(cx, frame, Some(generation)).await
    }

    /// Terminal controls retain Warden authority but need no generation: in
    /// particular the write that caused recovery still owes OutcomeUnknown.
    /// An invalidated data frame may be replaced only before its first byte.
    async fn write_frame(
        &mut self,
        cx: &Cx,
        frame: &Frame,
        generation: Option<Generation>,
    ) -> Result<(), Stop> {
        let authority = self
            .send_authority
            .as_ref()
            .map(|(database, token)| (&database.authority, token));
        let Ok(authorization) =
            OutputGuard::new(self.conn.binding(), authority, crate::unix_millis())
        else {
            return Err(Stop::Transport);
        };
        let Ok(ticket) = self.conn.queue_send() else {
            return Err(Stop::Transport);
        };
        if self.writer.queue(cx, frame).is_err() {
            let _ = self
                .conn
                .send_terminal(&ticket, SendTerminus::CancelledBeforeWrite);
            return Err(Stop::Transport);
        }
        let mut watcher = generation.as_ref().map(Generation::watcher);
        let result = poll_fn(|task| {
            // Register before the generation check. An epoch transition while
            // the socket is Pending must wake this task without client input.
            while watcher
                .as_mut()
                .is_some_and(|watcher| watcher.poll_changed(task))
            {}
            let mut send = || {
                self.writer.poll_send(cx, task, |header| {
                    authorization.authorize(header, crate::unix_millis())
                })
            };
            let progress = match generation.as_ref() {
                Some(generation) => generation.with_current(send),
                None => Ok(send()),
            };
            match progress {
                Ok(progress) => {
                    progress.map(|result| result.map(|_| ()).map_err(|_| Stop::Transport))
                }
                Err(error) => {
                    // Framing/TLS may have emitted a prefix even when no
                    // FGP payload bytes were acknowledged. Only the writer's
                    // no-attempt verdict permits a recovery reply on this stream.
                    Poll::Ready(Err(match self.writer.abandon(cx) {
                        Ok(AbandonedSend::CancelledBeforeWrite) => Stop::Recovery(error),
                        _ => Stop::Transport,
                    }))
                }
            }
        })
        .await;
        let terminus = match &result {
            Ok(()) => SendTerminus::Sent,
            Err(Stop::Recovery(_)) => SendTerminus::CancelledBeforeWrite,
            Err(_) => SendTerminus::Failed,
        };
        let _ = self.conn.send_terminal(&ticket, terminus);
        result
    }

    async fn send_bytes(
        &mut self,
        cx: &Cx,
        kind: FrameKind,
        request: u64,
        stream: StreamId,
        binding: Binding,
        payload: Vec<u8>,
    ) -> bool {
        match Frame::new(kind, request, stream, binding, payload, self.send_limits) {
            Ok(frame) => self.send_frame(cx, &frame).await,
            Err(_) => false,
        }
    }

    async fn send(
        &mut self,
        cx: &Cx,
        kind: FrameKind,
        request: u64,
        stream: StreamId,
        binding: Binding,
        body: &impl Body,
    ) -> bool {
        match body.encode() {
            Ok(payload) => {
                self.send_bytes(cx, kind, request, stream, binding, payload)
                    .await
            }
            Err(_) => false,
        }
    }

    /// Report a connection-fatal refusal on the control stream, then close.
    async fn fatal(&mut self, cx: &Cx, request: u64, code: ErrorCode, message: &str) {
        let body = ErrorBody {
            code,
            message: message.into(),
        };
        let binding = self.conn.binding();
        let _ = self
            .send(
                cx,
                FrameKind::Error,
                request,
                StreamId::CONTROL,
                binding,
                &body,
            )
            .await;
    }

    /// Drain: no child is in flight between statements, so the connection
    /// can close at once. Closing first is what authorizes GOODBYE; the frame
    /// is then the connection's last write and owes no tracked obligation.
    async fn goodbye(&mut self, cx: &Cx) {
        let binding = self.conn.binding();
        if self.conn.begin_drain().is_err() || self.conn.complete_drain().is_err() {
            return;
        }
        let Ok(payload) = Empty.encode() else { return };
        let Ok(frame) = Frame::new(
            FrameKind::Goodbye,
            0,
            StreamId::CONTROL,
            binding,
            payload,
            self.send_limits,
        ) else {
            return;
        };
        if self.writer.queue(cx, &frame).is_ok() {
            let _ = self.writer.send(cx, |header| guard(header, binding)).await;
        }
    }

    async fn execute(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        db: &Served,
        token: &CapabilityToken,
        request: u64,
        statement: Execute,
    ) -> Result<(), Stop> {
        self.execute_statement(cx, waiter, db, token, request, Statement::Native(statement))
            .await
    }

    // Keep the statement future out of the connection's frame across every
    // dispatch arm. The connection owns at most one admitted statement.
    fn execute_statement<'a>(
        &'a mut self,
        cx: &'a Cx,
        waiter: &'a Waiter,
        db: &'a Served,
        token: &'a CapabilityToken,
        request: u64,
        statement: Statement,
    ) -> Pin<Box<dyn Future<Output = Result<(), Stop>> + Send + 'a>> {
        Box::pin(self.run_statement(cx, waiter, db, token, request, statement))
    }

    async fn run_statement(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        db: &Served,
        token: &CapabilityToken,
        request: u64,
        statement: Statement,
    ) -> Result<(), Stop> {
        self.send_generation = None;
        let binding = self.conn.binding();
        let stream = loop {
            let mut id = [0u8; 16];
            cx.random_bytes(&mut id);
            let candidate = StreamId(id);
            if !candidate.is_control() && !self.finished.contains(&candidate) {
                break candidate;
            }
        };
        let kind = if matches!(
            &statement,
            Statement::Native(Execute {
                mode: ExecuteMode::Subscribe,
                ..
            })
        ) {
            ChildKind::Subscription
        } else {
            ChildKind::Query
        };
        let Ok(generation) = self.conn.admit_child(stream, kind) else {
            let busy = ErrorBody {
                code: ErrorCode::Busy,
                message: "a statement is already in flight on this connection".into(),
            };
            return if self
                .send(
                    cx,
                    FrameKind::Error,
                    request,
                    StreamId::CONTROL,
                    binding,
                    &busy,
                )
                .await
            {
                Ok(())
            } else {
                Err(Stop::Transport)
            };
        };
        if let Statement::Native(statement) = &statement
            && statement.mode == ExecuteMode::Subscribe
        {
            let delivered = self
                .subscription(cx, waiter, db, token, request, stream, binding, statement)
                .await;
            let _ = self
                .conn
                .child_terminal(stream, generation, ChildTerminus::EphemeralCompleted);
            self.finish(stream);
            self.send_generation = None;
            return delivered;
        }
        let read_batch = match &statement {
            Statement::ReadBatch(statement) => {
                Some(read_batch::ReadBatchStatement::Parameterized(statement))
            }
            Statement::ReadStatements(statement) => Some(
                read_batch::ReadBatchStatement::Statements(&statement.statements),
            ),
            Statement::PreparedReadBatch {
                definition,
                argument_sets,
            } => Some(read_batch::ReadBatchStatement::Prepared {
                definition: match definition {
                    Ok(definition) => definition.read().ok_or_else(|| {
                        Refusal::new(
                            ErrorCode::Statement,
                            "a prepared read batch requires a read handle",
                        )
                    }),
                    Err(error) => Err(Refusal::new(error.code, error.message.clone())),
                },
                arguments: argument_sets,
            }),
            _ => None,
        };
        if let Some(statement) = read_batch {
            let delivered = self
                .read_batch(cx, waiter, db, token, request, stream, binding, statement)
                .await;
            let delivered = match delivered {
                Err(Stop::Recovery(error)) => {
                    self.refuse(cx, request, stream, binding, error.code(), error.message())
                        .await
                }
                other => other,
            };
            let _ = self
                .conn
                .child_terminal(stream, generation, ChildTerminus::EphemeralCompleted);
            self.finish(stream);
            self.send_generation = None;
            return delivered;
        }
        let difference = match &statement {
            Statement::Difference(request) => Some((
                Ok(source_stream::SourceStatement::Text(
                    request.statement.as_str(),
                )),
                request.mode,
                request.parameters.as_slice(),
                request.before,
                request.after,
            )),
            Statement::PreparedDifference {
                definition,
                request,
            } => Some((
                match definition {
                    Ok(definition) => definition
                        .read()
                        .map(source_stream::SourceStatement::Prepared)
                        .ok_or_else(|| {
                            Refusal::new(
                                ErrorCode::Statement,
                                "query differences require a prepared read handle",
                            )
                        }),
                    Err(refusal) => Err(Refusal::new(refusal.code, refusal.message.clone())),
                },
                request.mode,
                request.parameters.as_slice(),
                request.before,
                request.after,
            )),
            _ => None,
        };
        if let Some((source, mode, parameters, before, after)) = difference {
            // Missing, released and write-only handles cannot expose a
            // different refusal surface before this operation's read rights.
            let admitted = crate::execute::ordered::ordered_generation(db, token).and(source);
            let delivered = match admitted {
                Ok(source) => {
                    self.difference(
                        cx, waiter, db, token, request, stream, binding, source, parameters, mode,
                        before, after,
                    )
                    .await
                }
                Err(refusal) => {
                    self.refuse(cx, request, stream, binding, refusal.code, &refusal.message)
                        .await
                }
            };
            let delivered = match delivered {
                Err(Stop::Recovery(error)) => {
                    self.refuse(cx, request, stream, binding, error.code(), error.message())
                        .await
                }
                other => other,
            };
            let _ = self
                .conn
                .child_terminal(stream, generation, ChildTerminus::EphemeralCompleted);
            self.finish(stream);
            self.send_generation = None;
            return delivered;
        }
        let ordered = match &statement {
            Statement::Native(statement) if statement.mode == ExecuteMode::ReadOrdered => Some((
                source_stream::SourceStatement::Text(statement.statement.as_str()),
                statement.parameters.as_slice(),
            )),
            Statement::Prepared {
                definition: Ok(definition),
                mode: PreparedExecutionMode::OrderedStream,
                parameters,
            } => definition.read().map(|definition| {
                (
                    source_stream::SourceStatement::Prepared(definition),
                    parameters.as_slice(),
                )
            }),
            _ => None,
        };
        if let Some((statement, parameters)) = ordered {
            let delivered = self
                .ordered_read(
                    cx, waiter, db, token, request, stream, binding, statement, parameters,
                )
                .await;
            let delivered = match delivered {
                Err(Stop::Recovery(error)) => {
                    self.refuse(cx, request, stream, binding, error.code(), error.message())
                        .await
                }
                other => other,
            };
            let _ = self
                .conn
                .child_terminal(stream, generation, ChildTerminus::EphemeralCompleted);
            self.finish(stream);
            self.send_generation = None;
            return delivered;
        }
        let source = match &statement {
            Statement::Native(statement) if statement.mode == ExecuteMode::ReadStream => Some((
                source_stream::SourceStatement::Text(statement.statement.as_str()),
                statement.parameters.as_slice(),
            )),
            Statement::Prepared {
                definition: Ok(definition),
                mode: PreparedExecutionMode::SourceStream,
                parameters,
            } => definition.read().map(|definition| {
                (
                    source_stream::SourceStatement::Prepared(definition),
                    parameters.as_slice(),
                )
            }),
            _ => None,
        };
        if let Some((source, parameters)) = source {
            let delivered = self
                .source_read(
                    cx, waiter, db, token, request, stream, binding, source, parameters,
                )
                .await;
            let delivered = match delivered {
                Err(Stop::Recovery(error)) => {
                    self.refuse(cx, request, stream, binding, error.code(), error.message())
                        .await
                }
                other => other,
            };
            let _ = self
                .conn
                .child_terminal(stream, generation, ChildTerminus::EphemeralCompleted);
            self.finish(stream);
            self.send_generation = None;
            return delivered;
        }
        // Deterministic output representability belongs to the private write
        // workspace, before its sole completion. Schema and rows may occupy
        // separate frames; current flow credit does not constrain admission.
        let frame_budget = self.send_limits.max_frame_len() - binding.header_len() - CHUNK_OVERHEAD;
        let answer = match statement {
            Statement::Native(statement) => match statement.mode {
                ExecuteMode::Read => read(cx, db, token, &statement).await,
                ExecuteMode::Write => write_framed(cx, db, token, &statement, frame_budget).await,
                ExecuteMode::Subscribe | ExecuteMode::ReadStream | ExecuteMode::ReadOrdered => {
                    unreachable!("stream dispatched above")
                }
            },
            Statement::Batch(statement) => write_batch(cx, db, token, &statement).await,
            Statement::ReadBatch(_)
            | Statement::ReadStatements(_)
            | Statement::PreparedReadBatch { .. } => {
                unreachable!("read batch dispatched above")
            }
            Statement::HeadWrite(statement) => {
                write_if_head_framed(cx, db, token, &statement, frame_budget).await
            }
            Statement::ConditionalWrite(statement) => {
                write_if_current_framed(cx, db, token, &statement, frame_budget).await
            }
            Statement::Prepared {
                definition,
                parameters,
                mode,
            } => match definition {
                Ok(definition) => {
                    run_prepared_framed(cx, db, token, &definition, mode, &parameters, frame_budget)
                        .await
                }
                Err(refusal) => Err(refusal),
            },
            Statement::PreparedBatch {
                definition,
                argument_sets,
            } => match definition {
                Ok(definition) => {
                    run_prepared_batch(cx, db, token, &definition, &argument_sets).await
                }
                Err(refusal) => Err(refusal),
            },
            Statement::Difference(_) | Statement::PreparedDifference { .. } => {
                unreachable!("difference dispatched above")
            }
        };
        let committed = matches!(
            answer,
            Ok(Answer {
                outcome: Outcome::WriteCommitted { .. },
                ..
            })
        );
        let delivered = match answer {
            Ok(answer) => {
                self.stream(cx, waiter, request, stream, binding, answer)
                    .await
            }
            Err(refusal) => {
                let body = ErrorBody {
                    code: refusal.code,
                    message: refusal.message,
                };
                if self
                    .send(cx, FrameKind::Error, request, stream, binding, &body)
                    .await
                {
                    Ok(())
                } else {
                    Err(Stop::Transport)
                }
            }
        };
        let delivered = match delivered {
            Err(Stop::Recovery(error)) => {
                let (code, message) = if committed {
                    (
                        ErrorCode::OutcomeUnknown,
                        "write completed before database recovery, but its result was not fully delivered; do not replay the write",
                    )
                } else {
                    (error.code(), error.message())
                };
                self.refuse(cx, request, stream, binding, code, message)
                    .await
            }
            result => result,
        };
        self.send_generation = None;
        // A committed write's semantic terminal is durable whether or not its
        // END reached the client; an ephemeral read simply ends.
        let terminus = if committed {
            ChildTerminus::SemanticTerminalDurable
        } else {
            ChildTerminus::EphemeralCompleted
        };
        let _ = self.conn.child_terminal(stream, generation, terminus);
        self.finish(stream);
        delivered
    }

    fn finish(&mut self, stream: StreamId) {
        if self.finished.len() == RECENTLY_FINISHED {
            self.finished.pop_front();
        }
        self.finished.push_back(stream);
    }

    /// Register a subscription and push its baseline, then one delta batch
    /// per change, until the client cancels (answered with END at the last
    /// delivered frontier), drains, or the capability lapses. Each batch is
    /// acknowledged to the engine only after its last frame is written, and
    /// the next delta always starts at the last acknowledged frontier. The
    /// operator's per-database policy selects atomic ticks (the default) or
    /// bounded net catch-up for slow subscribers. The wire format describes
    /// both as one exact bag transition between consecutive delivered cuts.
    #[allow(clippy::too_many_arguments)]
    async fn subscription(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        db: &Served,
        token: &CapabilityToken,
        request: u64,
        stream: StreamId,
        binding: Binding,
        statement: &Execute,
    ) -> Result<(), Stop> {
        let mut subscription = match subscribe(cx, db, token, statement).await {
            Ok(subscription) => subscription,
            Err(refusal) => {
                return self
                    .refuse(cx, request, stream, binding, refusal.code, &refusal.message)
                    .await;
            }
        };
        let mut window = FlowWindow::new(self.initial_window, self.maximum_window)
            .map_err(|_| Stop::Transport)?;
        self.send_generation = Some(subscription.generation.clone());
        let mut columns = Some(core::mem::take(&mut subscription.columns));
        let mut watcher = db.commits.watcher();
        let mut delivered = None;
        let result = loop {
            let batch = match poll(cx, db, token, &mut subscription).await {
                Ok(batch) => batch,
                Err(refusal) => {
                    if let Err(error) = subscription.generation.check() {
                        break Err(Stop::Recovery(error));
                    }
                    break self
                        .refuse(cx, request, stream, binding, refusal.code, &refusal.message)
                        .await;
                }
            };
            if let Some(delivery) = batch {
                let batch = delivery.batch;
                let entries = delivery.entries;
                let frontier = batch.frontier().0;
                if let Err(stop) = self
                    .send_batch(
                        cx,
                        waiter,
                        &mut window,
                        request,
                        stream,
                        binding,
                        frontier,
                        batch.is_snapshot(),
                        &mut columns,
                        entries,
                    )
                    .await
                {
                    break Err(stop);
                }
                delivered = Some(frontier);
                if subscription.consumer.acknowledge(batch.receipt()).is_err() {
                    break self
                        .refuse(
                            cx,
                            request,
                            stream,
                            binding,
                            ErrorCode::Execution,
                            "subscription acknowledgement refused",
                        )
                        .await;
                }
                continue;
            }
            match self.idle(cx, waiter, &mut watcher).await {
                Idle::Commit => {}
                Idle::Recovery(error) => break Err(Stop::Recovery(error)),
                Idle::Closed => break Err(Stop::Transport),
                Idle::Shutdown => {
                    let _ = self
                        .end(
                            cx,
                            &mut window,
                            request,
                            stream,
                            binding,
                            delivered.unwrap_or(0),
                        )
                        .await;
                    break Err(Stop::Drain);
                }
                Idle::Frame(frame) => {
                    let header = *frame.header();
                    match header.kind() {
                        FrameKind::QueryCancel if header.stream_id() == stream => {
                            break self
                                .end(
                                    cx,
                                    &mut window,
                                    request,
                                    stream,
                                    binding,
                                    delivered.unwrap_or(0),
                                )
                                .await;
                        }
                        FrameKind::WindowUpdate if header.stream_id() == stream => {
                            let Ok(update) = WindowUpdate::decode(frame.payload()) else {
                                break Err(Stop::Transport);
                            };
                            let grant = CreditUpdate {
                                sequence: update.sequence,
                                bytes: update.bytes,
                                rows: update.rows,
                            };
                            if window.grant(grant).is_err() {
                                let _ = self
                                    .refuse(
                                        cx,
                                        request,
                                        stream,
                                        binding,
                                        ErrorCode::Protocol,
                                        "invalid flow-credit update",
                                    )
                                    .await;
                                break Err(Stop::Transport);
                            }
                        }
                        FrameKind::Drain => {
                            let _ = self
                                .end(
                                    cx,
                                    &mut window,
                                    request,
                                    stream,
                                    binding,
                                    delivered.unwrap_or(0),
                                )
                                .await;
                            break Err(Stop::Drain);
                        }
                        _ => {
                            if let Err(stop) = self.interleaved(cx, &frame).await {
                                break Err(stop);
                            }
                        }
                    }
                }
            }
        };
        subscription.consumer.close();
        match result {
            Err(Stop::Recovery(_)) => {
                let reset = fgdb_protocol::body::SubscriptionReset {
                    last_delivered_seq: delivered,
                };
                if self
                    .send(
                        cx,
                        FrameKind::SubscriptionReset,
                        request,
                        stream,
                        binding,
                        &reset,
                    )
                    .await
                {
                    Ok(())
                } else {
                    Err(Stop::Transport)
                }
            }
            result => result,
        }
    }

    /// One subscription batch, split across frames sized to the stream's
    /// credit and the frame limit; only the final frame sets `last`.
    #[allow(clippy::too_many_arguments)]
    async fn send_batch(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        window: &mut FlowWindow,
        request: u64,
        stream: StreamId,
        binding: Binding,
        frontier: u64,
        snapshot: bool,
        columns: &mut Option<Vec<String>>,
        entries: Vec<(i128, Vec<WireValue>)>,
    ) -> Result<(), Stop> {
        // frontier, snapshot, last, column presence and the entry count.
        let framing = binding.header_len() + 8 + 1 + 1 + 1 + 4;
        let frame_budget = self.send_limits.max_frame_len() - framing;
        let mut entries = entries.into_iter().peekable();
        loop {
            let available = window.available();
            let byte_room = usize::try_from(available.bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(framing)
                .min(frame_budget);
            let row_room = usize::try_from(available.rows)
                .unwrap_or(usize::MAX)
                .min(MAX_ROWS_PER_CHUNK);
            let mut size = columns.as_ref().map_or(0, |names| {
                4 + names.iter().map(|name| 4 + name.len()).sum::<usize>()
            });
            if size > frame_budget {
                return self
                    .refuse(
                        cx,
                        request,
                        stream,
                        binding,
                        ErrorCode::Execution,
                        "the column list exceeds the negotiated frame limit",
                    )
                    .await
                    .and(Err(Stop::Cancelled));
            }
            let mut part = Vec::new();
            let mut nodes = 0;
            if size <= byte_room {
                while part.len() < row_room {
                    let Some((_, row)) = entries.peek() else {
                        break;
                    };
                    let Ok((len, entry_nodes)) =
                        fgdb_protocol::body::SubscriptionBatch::entry_cost(row)
                    else {
                        return self
                            .refuse(
                                cx,
                                request,
                                stream,
                                binding,
                                ErrorCode::Execution,
                                "a change value exceeds the wire bounds",
                            )
                            .await
                            .and(Err(Stop::Cancelled));
                    };
                    // A schema and the first entry can each fit alone even
                    // when their sum does not. Send a schema-only fragment,
                    // then retry that entry without inventing a refusal.
                    if len > frame_budget {
                        return self
                            .refuse(
                                cx,
                                request,
                                stream,
                                binding,
                                ErrorCode::Execution,
                                "a change row exceeds the negotiated frame limit",
                            )
                            .await
                            .and(Err(Stop::Cancelled));
                    }
                    if len > byte_room - size || entry_nodes > MAX_VALUE_NODES - nodes {
                        break;
                    }
                    size += len;
                    nodes += entry_nodes;
                    part.extend(entries.next());
                }
            }
            let last = entries.peek().is_none();
            // A frame that carries nothing new (no columns, no entries, more to
            // come) waits for credit instead of spending it.
            if size > byte_room || (part.is_empty() && columns.is_none() && !last) {
                self.await_credit(cx, waiter, window, stream, request, binding)
                    .await?;
                continue;
            }
            let count = part.len() as u64;
            let body = fgdb_protocol::body::SubscriptionBatch {
                frontier,
                snapshot,
                last,
                columns: columns.take(),
                entries: part,
            };
            let payload = body.encode().map_err(|_| Stop::Transport)?;
            let frame = Frame::new(
                FrameKind::SubscriptionBatch,
                request,
                stream,
                binding,
                payload,
                self.send_limits,
            )
            .map_err(|_| Stop::Transport)?;
            self.credited(cx, waiter, window, stream, &frame, count)
                .await?;
            if last {
                return Ok(());
            }
        }
    }

    /// END a subscription at the last frontier it delivered.
    async fn end(
        &mut self,
        cx: &Cx,
        window: &mut FlowWindow,
        request: u64,
        stream: StreamId,
        binding: Binding,
        delivered: u64,
    ) -> Result<(), Stop> {
        let end = ResultEnd {
            outcome: Outcome::Rows { seq: delivered },
            rows: 0,
        };
        let payload = end.encode().map_err(|_| Stop::Transport)?;
        let frame = Frame::new(
            FrameKind::SnapshotResultEnd,
            request,
            stream,
            binding,
            payload,
            self.send_limits,
        )
        .map_err(|_| Stop::Transport)?;
        // END is a control-sized frame; it is not withheld for credit here,
        // because a cancelled stream may have none left and must still end.
        let _ = window;
        self.send_generation_frame(cx, &frame).await
    }

    /// Wait while a subscription is caught up: for a commit, a client frame,
    /// the connection closing, or the drain signal.
    async fn idle(&mut self, cx: &Cx, waiter: &Waiter, watcher: &mut CommitWatcher) -> Idle {
        let generation = self.send_generation.clone();
        let Self {
            reader,
            conn,
            finished,
            ..
        } = self;
        poll_fn(|task| {
            if let Some(generation) = &generation
                && let Err(error) = generation.check()
            {
                return Poll::Ready(Idle::Recovery(error));
            }
            if waiter.poll_triggered(task) {
                return Poll::Ready(Idle::Shutdown);
            }
            if watcher.poll_changed(task) {
                return Poll::Ready(Idle::Commit);
            }
            reader
                .poll_receive(cx, task, |header| validate(conn, finished, header))
                .map(|received| match received {
                    Ok(Some(frame)) => Idle::Frame(Box::new(frame)),
                    Ok(None) | Err(_) => Idle::Closed,
                })
        })
        .await
    }

    /// Answer a frame that arrives while a stream is open but does not
    /// address it: PING is answered, a second EXECUTE is refused as busy,
    /// late credit or cancel for a finished stream is ignored, and anything
    /// else ends the connection.
    async fn interleaved(&mut self, cx: &Cx, frame: &Frame) -> Result<(), Stop> {
        let header = *frame.header();
        let current = self.conn.binding();
        match header.kind() {
            FrameKind::Ping => {
                let Ok(ping) = Ping::decode(frame.payload()) else {
                    return Err(Stop::Transport);
                };
                if self
                    .send(
                        cx,
                        FrameKind::Pong,
                        header.request_id(),
                        StreamId::CONTROL,
                        current,
                        &ping,
                    )
                    .await
                {
                    Ok(())
                } else {
                    Err(Stop::Transport)
                }
            }
            FrameKind::BeginTransaction
            | FrameKind::BeginHeadTransaction
            | FrameKind::BeginReadTransaction
            | FrameKind::ExecuteTransaction
            | FrameKind::CommitTransaction
            | FrameKind::RollbackTransaction
            | FrameKind::Execute
            | FrameKind::ExecuteBatch
            | FrameKind::ExecuteReadBatch
            | FrameKind::ExecuteReadStatements
            | FrameKind::ExecutePreparedReadBatch
            | FrameKind::GetBranchHead
            | FrameKind::ExecuteHeadWrite
            | FrameKind::ExecuteConditionalWrite
            | FrameKind::Prepare
            | FrameKind::ExecutePrepared
            | FrameKind::ExecutePreparedBatch
            | FrameKind::ExecuteDiff
            | FrameKind::ExecutePreparedDiff
            | FrameKind::ReleasePrepared
            | FrameKind::AuthRefresh => {
                let busy = ErrorBody {
                    code: ErrorCode::Busy,
                    message: "a statement is already in flight on this connection".into(),
                };
                if self
                    .send(
                        cx,
                        FrameKind::Error,
                        header.request_id(),
                        StreamId::CONTROL,
                        current,
                        &busy,
                    )
                    .await
                {
                    Ok(())
                } else {
                    Err(Stop::Transport)
                }
            }
            FrameKind::WindowUpdate | FrameKind::QueryCancel => Ok(()),
            _ => {
                let refusal = ErrorBody {
                    code: ErrorCode::Protocol,
                    message: "frame not legal while a result streams".into(),
                };
                let _ = self
                    .send(
                        cx,
                        FrameKind::Error,
                        header.request_id(),
                        StreamId::CONTROL,
                        current,
                        &refusal,
                    )
                    .await;
                Err(Stop::Transport)
            }
        }
    }

    /// Send the answer as chunks under the stream's flow credit, then END.
    /// Every chunk is sized to the credit available when it is assembled
    /// (rows and bytes, header included), so the server never waits on a
    /// grant the client could only send after receiving that very chunk.
    async fn stream(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        request: u64,
        stream: StreamId,
        binding: Binding,
        answer: Answer,
    ) -> Result<(), Stop> {
        self.stream_with_transaction(cx, waiter, request, stream, binding, answer, None)
            .await
            .map(|_| ())
    }

    /// A provisional statement shares ordinary flow control and live guards,
    /// but carries transaction identity instead of a committed/snapshot claim.
    /// Only a fully delivered END returns true; a typed result refusal is false.
    #[allow(clippy::too_many_arguments)]
    async fn stream_with_transaction(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        request: u64,
        stream: StreamId,
        binding: Binding,
        answer: Answer,
        transaction: Option<(fgdb_protocol::body::TransactionHandle, u64)>,
    ) -> Result<bool, Stop> {
        let _retained = answer.retained;
        let committed = matches!(&answer.outcome, Outcome::WriteCommitted { .. });
        self.send_generation = Some(answer.generation);
        let mut window = FlowWindow::new(self.initial_window, self.maximum_window)
            .map_err(|_| Stop::Transport)?;
        let framing = binding.header_len() + CHUNK_OVERHEAD;
        let frame_budget = self.send_limits.max_frame_len() - framing;
        let mut columns = Some(answer.columns);
        let mut rows = answer.rows.into_iter().peekable();
        let mut delivered = 0u64;
        while columns.is_some() || rows.peek().is_some() {
            let available = window.available();
            let byte_room = usize::try_from(available.bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(framing)
                .min(frame_budget);
            let row_room = usize::try_from(available.rows)
                .unwrap_or(usize::MAX)
                .min(MAX_ROWS_PER_CHUNK);
            let mut size = columns.as_ref().map_or(0, |names| {
                4 + names.iter().map(|name| 4 + name.len()).sum::<usize>()
            });
            if size > frame_budget {
                return self
                    .refuse_result(
                        cx,
                        request,
                        stream,
                        binding,
                        committed,
                        "the column list exceeds the negotiated frame limit",
                    )
                    .await
                    .map(|()| false);
            }
            let mut chunk_rows = Vec::new();
            let mut nodes = 0;
            if size <= byte_room {
                while chunk_rows.len() < row_room {
                    let Some(row) = rows.peek() else { break };
                    let Ok((len, row_nodes)) = ResultChunk::row_cost(row) else {
                        return self
                            .refuse_result(
                                cx,
                                request,
                                stream,
                                binding,
                                committed,
                                "a result value exceeds the wire bounds",
                            )
                            .await
                            .map(|()| false);
                    };
                    if len > frame_budget.saturating_sub(size)
                        && chunk_rows.is_empty()
                        && columns.is_none()
                    {
                        return self
                            .refuse_result(
                                cx,
                                request,
                                stream,
                                binding,
                                committed,
                                "a result row exceeds the negotiated frame limit",
                            )
                            .await
                            .map(|()| false);
                    }
                    if len > byte_room - size || row_nodes > MAX_VALUE_NODES - nodes {
                        break;
                    }
                    size += len;
                    nodes += row_nodes;
                    chunk_rows.extend(rows.next());
                }
            }
            // Nothing fits the current credit: wait for a grant and retry.
            if size > byte_room || (chunk_rows.is_empty() && columns.is_none()) {
                self.await_credit(cx, waiter, &mut window, stream, request, binding)
                    .await?;
                continue;
            }
            let count = chunk_rows.len() as u64;
            let chunk = ResultChunk {
                columns: columns.take(),
                rows: chunk_rows,
            };
            let Ok(payload) = chunk.encode() else {
                return self
                    .refuse_result(
                        cx,
                        request,
                        stream,
                        binding,
                        committed,
                        "a result value exceeds the wire bounds",
                    )
                    .await
                    .map(|()| false);
            };
            let frame = Frame::new(
                if transaction.is_some() {
                    FrameKind::TransactionResultChunk
                } else {
                    FrameKind::SnapshotResultChunk
                },
                request,
                stream,
                binding,
                payload,
                self.send_limits,
            )
            .map_err(|_| Stop::Transport)?;
            self.credited(cx, waiter, &mut window, stream, &frame, count)
                .await?;
            delivered += count;
        }
        let (kind, payload) = match transaction {
            Some((handle, statement)) => {
                let end = fgdb_protocol::body::TransactionResultEnd {
                    handle,
                    statement,
                    rows: delivered,
                };
                (
                    FrameKind::TransactionResultEnd,
                    end.encode().map_err(|_| Stop::Transport)?,
                )
            }
            None => {
                let end = ResultEnd {
                    outcome: answer.outcome,
                    rows: delivered,
                };
                (
                    FrameKind::SnapshotResultEnd,
                    end.encode().map_err(|_| Stop::Transport)?,
                )
            }
        };
        let frame = Frame::new(kind, request, stream, binding, payload, self.send_limits)
            .map_err(|_| Stop::Transport)?;
        self.credited(cx, waiter, &mut window, stream, &frame, 0)
            .await
            .map(|()| true)
    }

    /// Native writes preflight deterministic framing before completion. If a
    /// later invariant or codec refusal still prevents delivery, a committed
    /// effect must never look like a statement failure safe to retry.
    async fn refuse_result(
        &mut self,
        cx: &Cx,
        request: u64,
        stream: StreamId,
        binding: Binding,
        committed: bool,
        message: &str,
    ) -> Result<(), Stop> {
        let (code, message) = if committed {
            (
                ErrorCode::OutcomeUnknown,
                "write completed, but its result could not be fully delivered; do not replay the write",
            )
        } else {
            (ErrorCode::Execution, message)
        };
        self.refuse(cx, request, stream, binding, code, message)
            .await
    }

    async fn refuse(
        &mut self,
        cx: &Cx,
        request: u64,
        stream: StreamId,
        binding: Binding,
        code: ErrorCode,
        message: &str,
    ) -> Result<(), Stop> {
        let body = ErrorBody {
            code,
            message: message.into(),
        };
        if self
            .send(cx, FrameKind::Error, request, stream, binding, &body)
            .await
        {
            Ok(())
        } else {
            Err(Stop::Transport)
        }
    }

    /// Reserve credit for `frame` (waiting for WINDOW_UPDATE while the window
    /// is short), then write it.
    async fn credited(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        window: &mut FlowWindow,
        stream: StreamId,
        frame: &Frame,
        rows: u64,
    ) -> Result<(), Stop> {
        let cost = SendCost {
            bytes: frame.header().frame_len() as u64,
            rows,
        };
        loop {
            let available = window.available();
            if cost.bytes > available.bytes || cost.rows > available.rows {
                let header = frame.header();
                self.await_credit(
                    cx,
                    waiter,
                    window,
                    stream,
                    header.request_id(),
                    header.binding(),
                )
                .await?;
                continue;
            }
            let mut reservation = window.reserve(cost).map_err(|_| Stop::Transport)?;
            reservation.begin_write().map_err(|_| Stop::Transport)?;
            return match self.send_generation_frame(cx, frame).await {
                Ok(()) => reservation.sent().map_err(|_| Stop::Transport),
                Err(stop) => {
                    let _ = reservation.failed();
                    Err(stop)
                }
            };
        }
    }

    /// Process exactly one inbound frame while a stream waits for credit.
    /// Reading continues while waiting, so cancel, ping and drain still get
    /// through, and a second EXECUTE is refused as busy rather than queued.
    async fn await_credit(
        &mut self,
        cx: &Cx,
        waiter: &Waiter,
        window: &mut FlowWindow,
        stream: StreamId,
        request: u64,
        binding: Binding,
    ) -> Result<(), Stop> {
        let generation = self.send_generation.clone().ok_or(Stop::Transport)?;
        let mut watcher = generation.watcher();
        let inbound = loop {
            generation.check().map_err(Stop::Recovery)?;
            match self.idle(cx, waiter, &mut watcher).await {
                Idle::Frame(inbound) => break inbound,
                Idle::Closed => return Err(Stop::Transport),
                Idle::Shutdown => return Err(Stop::Drain),
                Idle::Recovery(error) => return Err(Stop::Recovery(error)),
                Idle::Commit => {}
            }
        };
        self.stream_control(cx, window, stream, request, binding, &inbound)
            .await
    }

    /// The same control handler serves credit waits and in-flight ordered
    /// I/O. The caller retains its one source future while this handles PING,
    /// grants or a refusal; cancellation drops that future exactly once.
    async fn stream_control(
        &mut self,
        cx: &Cx,
        window: &mut FlowWindow,
        stream: StreamId,
        request: u64,
        binding: Binding,
        inbound: &Frame,
    ) -> Result<(), Stop> {
        let header = *inbound.header();
        match header.kind() {
            FrameKind::WindowUpdate if header.stream_id() == stream => {
                let Ok(update) = WindowUpdate::decode(inbound.payload()) else {
                    return Err(Stop::Transport);
                };
                let grant = CreditUpdate {
                    sequence: update.sequence,
                    bytes: update.bytes,
                    rows: update.rows,
                };
                if window.grant(grant).is_err() {
                    let _ = self
                        .refuse(
                            cx,
                            request,
                            stream,
                            binding,
                            ErrorCode::Protocol,
                            "invalid flow-credit update",
                        )
                        .await;
                    return Err(Stop::Transport);
                }
                Ok(())
            }
            FrameKind::QueryCancel if header.stream_id() == stream => {
                self.refuse(
                    cx,
                    request,
                    stream,
                    binding,
                    ErrorCode::Cancelled,
                    "cancelled by the client",
                )
                .await?;
                Err(Stop::Cancelled)
            }
            FrameKind::Ping => {
                let Ok(ping) = Ping::decode(inbound.payload()) else {
                    return Err(Stop::Transport);
                };
                let current = self.conn.binding();
                if self
                    .send(
                        cx,
                        FrameKind::Pong,
                        header.request_id(),
                        StreamId::CONTROL,
                        current,
                        &ping,
                    )
                    .await
                {
                    Ok(())
                } else {
                    Err(Stop::Transport)
                }
            }
            FrameKind::Drain => {
                let _ = self
                    .refuse(
                        cx,
                        request,
                        stream,
                        binding,
                        ErrorCode::Draining,
                        "the connection is draining",
                    )
                    .await;
                Err(Stop::Drain)
            }
            FrameKind::BeginTransaction
            | FrameKind::BeginHeadTransaction
            | FrameKind::BeginReadTransaction
            | FrameKind::ExecuteTransaction
            | FrameKind::CommitTransaction
            | FrameKind::RollbackTransaction
            | FrameKind::Execute
            | FrameKind::ExecuteBatch
            | FrameKind::ExecuteReadBatch
            | FrameKind::ExecuteReadStatements
            | FrameKind::ExecutePreparedReadBatch
            | FrameKind::GetBranchHead
            | FrameKind::ExecuteHeadWrite
            | FrameKind::ExecuteConditionalWrite
            | FrameKind::Prepare
            | FrameKind::ExecutePrepared
            | FrameKind::ExecutePreparedBatch
            | FrameKind::ExecuteDiff
            | FrameKind::ExecutePreparedDiff
            | FrameKind::ReleasePrepared
            | FrameKind::AuthRefresh => {
                let busy = ErrorBody {
                    code: ErrorCode::Busy,
                    message: "a statement is already in flight on this connection".into(),
                };
                let current = self.conn.binding();
                if self
                    .send(
                        cx,
                        FrameKind::Error,
                        header.request_id(),
                        StreamId::CONTROL,
                        current,
                        &busy,
                    )
                    .await
                {
                    Ok(())
                } else {
                    Err(Stop::Transport)
                }
            }
            // Late credit or cancel for an earlier, finished stream.
            FrameKind::WindowUpdate | FrameKind::QueryCancel => Ok(()),
            _ => {
                let refusal = ErrorBody {
                    code: ErrorCode::Protocol,
                    message: "frame not legal while a result streams".into(),
                };
                let current = self.conn.binding();
                let _ = self
                    .send(
                        cx,
                        FrameKind::Error,
                        header.request_id(),
                        StreamId::CONTROL,
                        current,
                        &refusal,
                    )
                    .await;
                Err(Stop::Transport)
            }
        }
    }
}

/// The receive-side header check: the protocol crate's validation, widened
/// only for credit/cancel that races the END of a just-finished stream.
fn validate(
    conn: &Connection,
    finished: &VecDeque<StreamId>,
    header: &Header,
) -> Result<(), ProtocolError> {
    match conn.validate_client_header(header) {
        Err(ProtocolError::InvalidStream)
            if matches!(
                header.kind(),
                FrameKind::WindowUpdate | FrameKind::QueryCancel
            ) && header.binding() == conn.binding()
                && finished.contains(&header.stream_id()) =>
        {
            Ok(())
        }
        other => other,
    }
}

/// The send guard: a frame goes out only under the binding the connection
/// holds at the moment of the write, except for the handshake replies whose
/// binding the client cannot know yet: HELLO_ACK and AUTH_OK travel on the
/// transport header, READY on the session header it completes.
fn guard(header: &Header, current: Binding) -> Result<(), ProtocolError> {
    let expected = match (header.kind(), current) {
        (FrameKind::HelloAck | FrameKind::AuthOk, _) => Binding::Transport,
        (FrameKind::Ready, Binding::Ready(ready)) => Binding::Session(ready.session),
        _ => current,
    };
    if header.binding() == expected {
        Ok(())
    } else {
        Err(ProtocolError::InvalidBinding)
    }
}

/// One frame's live authority, independent of how long framing or flow control
/// took. The callback clock is sampled at each I/O attempt, never at queue time.
/// This implements Warden's cooperative expiry/retirement fence, not the
/// unimplemented durable audit visibility or time-authority evidence machinery.
struct OutputGuard<'a> {
    binding: Binding,
    authority: Option<(&'a Authority, VerifiedCapability<'a>)>,
}

#[cfg(test)]
mod prepared_tests;

#[cfg(test)]
mod recovery_tests;

impl<'a> OutputGuard<'a> {
    fn new(
        binding: Binding,
        authority: Option<(&'a Authority, &CapabilityToken)>,
        now_ms: u64,
    ) -> Result<Self, ProtocolError> {
        let authority = if let Some((issuer, token)) = authority {
            let verified = issuer
                .verify_at(token, crate::TRUNK, now_ms)
                .map_err(|_| ProtocolError::InvalidBinding)?;
            Some((issuer, verified))
        } else if matches!(binding, Binding::Ready(_)) {
            return Err(ProtocolError::InvalidBinding);
        } else {
            None
        };
        Ok(Self { binding, authority })
    }

    fn authorize(&self, header: &Header, now_ms: u64) -> Result<(), ProtocolError> {
        guard(header, self.binding)?;
        if let Some((issuer, verified)) = &self.authority {
            issuer
                .recheck_at(verified, crate::TRUNK, now_ms)
                .map_err(|_| ProtocolError::InvalidBinding)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod output_guard_tests {
    use super::*;
    use asupersync::io::AsyncWrite;
    use asupersync::security::key::AuthKey;
    use asupersync::{Budget, runtime::RuntimeBuilder};
    use fgdb_delta_types::SchemaEpoch;
    use fgdb_protocol::ReadyBinding;
    use fgdb_protocol::transport::{SendCompletion, TransportError};
    use fgdb_types::DatabaseSecurityNamespaceId;
    use fgdb_warden::{Grant, QueryLimits};
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Waker};

    const START: u64 = 100;
    const EXPIRES: u64 = 1000;

    fn authority(seed: u64) -> Authority {
        Authority::new(
            AuthKey::from_seed(seed),
            DatabaseSecurityNamespaceId([7; 32]),
            crate::GRAPH_NAME,
            SchemaEpoch(0),
            1,
        )
        .unwrap()
    }

    fn token(issuer: &Authority) -> CapabilityToken {
        issuer
            .issue_at(
                &Grant::read_only(
                    crate::TRUNK,
                    EXPIRES,
                    QueryLimits {
                        max_nodes: 100,
                        max_work: 1000,
                        max_rows: 100,
                    },
                ),
                START,
            )
            .unwrap()
    }

    fn binding() -> Binding {
        Binding::Ready(ReadyBinding {
            session: SessionBinding {
                transcript: [1; 32],
                auth_generation: 1,
            },
            namespace: [7; 32],
            incarnation: [2; 32],
            service_epoch: 1,
            posture: Posture::Local,
            authority_commitment: [3; 32],
        })
    }

    fn limits() -> FrameLimits {
        FrameLimits::new(4096).unwrap()
    }

    fn frame(kind: FrameKind) -> Frame {
        let current = binding();
        let header_binding = if kind == FrameKind::Ready {
            Binding::Session(current.session().unwrap())
        } else {
            current
        };
        Frame::new(
            kind,
            1,
            if kind == FrameKind::Ready {
                StreamId::CONTROL
            } else {
                StreamId([5; 16])
            },
            header_binding,
            b"protected result bytes".to_vec(),
            limits(),
        )
        .unwrap()
    }

    struct Writer {
        accepted: Rc<RefCell<Vec<u8>>>,
        chunks: VecDeque<usize>,
        flush_pending: bool,
        flushes: Rc<Cell<usize>>,
    }

    impl AsyncWrite for Writer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = self.chunks.pop_front().unwrap_or(usize::MAX);
            if count == 0 {
                task.waker().wake_by_ref();
                return Poll::Pending;
            }
            let count = count.min(bytes.len());
            self.accepted
                .borrow_mut()
                .extend_from_slice(&bytes[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(mut self: Pin<&mut Self>, task: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes.set(self.flushes.get() + 1);
            if self.flush_pending {
                self.flush_pending = false;
                task.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Fixture {
        writer: FrameWriter<Writer>,
        accepted: Rc<RefCell<Vec<u8>>>,
        flushes: Rc<Cell<usize>>,
    }

    impl Fixture {
        fn new(chunks: impl IntoIterator<Item = usize>, flush_pending: bool) -> Self {
            let accepted = Rc::new(RefCell::new(Vec::new()));
            let flushes = Rc::new(Cell::new(0));
            Self {
                writer: FrameWriter::new(
                    Writer {
                        accepted: Rc::clone(&accepted),
                        chunks: chunks.into_iter().collect(),
                        flush_pending,
                        flushes: Rc::clone(&flushes),
                    },
                    limits(),
                ),
                accepted,
                flushes,
            }
        }

        fn poll(
            &mut self,
            cx: &Cx,
            guard: &OutputGuard<'_>,
            now: u64,
        ) -> Poll<Result<SendCompletion, TransportError>> {
            let mut task = Context::from_waker(Waker::noop());
            self.writer
                .poll_send(cx, &mut task, |header| guard.authorize(header, now))
        }
    }

    fn with_cx(test: impl FnOnce(&Cx)) {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        test(&cx);
    }

    fn denied(result: Poll<Result<SendCompletion, TransportError>>) {
        assert_eq!(
            result,
            Poll::Ready(Err(TransportError::Protocol(ProtocolError::InvalidBinding)))
        );
    }

    #[test]
    fn selected_output_including_ready_uses_live_exact_issuer() {
        with_cx(|cx| {
            let issuer = authority(41);
            let credential = token(&issuer);
            let guard = OutputGuard::new(binding(), Some((&issuer, &credential)), START).unwrap();
            for kind in [
                FrameKind::Ready,
                FrameKind::SnapshotResultChunk,
                FrameKind::SnapshotResultEnd,
                FrameKind::ReadBatchResultChunk,
                FrameKind::ReadBatchResultEnd,
                FrameKind::SubscriptionBatch,
                FrameKind::Error,
            ] {
                let frame = frame(kind);
                let mut io = Fixture::new([3, 0, 7, 0], true);
                io.writer.queue(cx, &frame).unwrap();
                let mut completion = None;
                for _ in 0..8 {
                    if let Poll::Ready(result) = io.poll(cx, &guard, EXPIRES - 1) {
                        completion = Some(result.unwrap());
                        break;
                    }
                }
                let completion = completion.expect("bounded partial writes complete");
                let expected = frame.encode(limits()).unwrap();
                assert_eq!(*io.accepted.borrow(), expected);
                assert_eq!(completion.encoded_bytes, expected.len());
                assert_eq!(io.flushes.get(), 2);
            }
            assert!(OutputGuard::new(binding(), None, START).is_err());
            let foreign = authority(42);
            assert!(OutputGuard::new(binding(), Some((&foreign, &credential)), START).is_err());
            assert!(OutputGuard::new(binding(), Some((&issuer, &credential)), EXPIRES).is_err());
        });
    }

    #[test]
    fn credit_granted_after_expiry_cannot_release_buffered_output() {
        with_cx(|cx| {
            let issuer = authority(41);
            let credential = token(&issuer);
            let guard = OutputGuard::new(binding(), Some((&issuer, &credential)), START).unwrap();
            for kind in [
                FrameKind::SnapshotResultChunk,
                FrameKind::SnapshotResultEnd,
                FrameKind::ReadBatchResultChunk,
                FrameKind::ReadBatchResultEnd,
                FrameKind::SubscriptionBatch,
            ] {
                let frame = frame(kind);
                let cost = SendCost {
                    bytes: frame.header().frame_len() as u64,
                    rows: 1,
                };
                let mut window = FlowWindow::new(SendCost { bytes: 0, rows: 0 }, cost).unwrap();
                assert!(matches!(
                    window.reserve(cost),
                    Err(ProtocolError::CreditExceeded)
                ));
                let mut io = Fixture::new([], false);
                io.writer.queue(cx, &frame).unwrap();
                // Credit arrives at the exact expiry boundary. A previously
                // verified/queued frame has no cached permission to send.
                window
                    .grant(CreditUpdate {
                        sequence: 1,
                        bytes: cost.bytes,
                        rows: cost.rows,
                    })
                    .unwrap();
                let mut reservation = window.reserve(cost).unwrap();
                reservation.begin_write().unwrap();
                denied(io.poll(cx, &guard, EXPIRES));
                reservation.failed().unwrap();
                assert!(io.accepted.borrow().is_empty());
                assert_eq!(io.flushes.get(), 0);
                assert_eq!(window.sent(), SendCost { bytes: 0, rows: 0 });
                assert_eq!(window.failed_after_write(), 1);
            }
        });
    }

    #[test]
    fn expiry_while_socket_pending_before_first_byte_is_terminal() {
        with_cx(|cx| {
            let issuer = authority(41);
            let credential = token(&issuer);
            let guard = OutputGuard::new(binding(), Some((&issuer, &credential)), START).unwrap();
            let mut io = Fixture::new([0], false);
            io.writer
                .queue(cx, &frame(FrameKind::SnapshotResultChunk))
                .unwrap();
            assert!(io.poll(cx, &guard, START).is_pending());
            assert!(io.accepted.borrow().is_empty());
            denied(io.poll(cx, &guard, EXPIRES));
            assert!(io.accepted.borrow().is_empty());
            // Neither retry nor a backwards clock can resurrect this lane.
            assert_eq!(
                io.poll(cx, &guard, START),
                Poll::Ready(Err(TransportError::Closed))
            );
        });
    }

    #[test]
    fn retirement_after_partial_write_never_sends_the_suffix() {
        with_cx(|cx| {
            let issuer = authority(41);
            let credential = token(&issuer);
            let guard = OutputGuard::new(binding(), Some((&issuer, &credential)), START).unwrap();
            let mut io = Fixture::new([7, 0], false);
            io.writer
                .queue(cx, &frame(FrameKind::SubscriptionBatch))
                .unwrap();
            assert!(io.poll(cx, &guard, START).is_pending());
            let prefix = io.accepted.borrow().clone();
            assert_eq!(prefix.len(), 7);
            assert!(issuer.retire());
            denied(io.poll(cx, &guard, START));
            assert_eq!(*io.accepted.borrow(), prefix);
            assert_eq!(io.flushes.get(), 0);
            assert_eq!(
                io.poll(cx, &guard, START),
                Poll::Ready(Err(TransportError::Closed))
            );
        });
    }

    #[test]
    fn resumed_flush_rechecks_expiry_and_retirement_before_completion() {
        with_cx(|cx| {
            for retire in [false, true] {
                let issuer = authority(41);
                let credential = token(&issuer);
                let guard =
                    OutputGuard::new(binding(), Some((&issuer, &credential)), START).unwrap();
                let frame = frame(FrameKind::SnapshotResultEnd);
                let mut io = Fixture::new([], true);
                io.writer.queue(cx, &frame).unwrap();
                assert!(io.poll(cx, &guard, START).is_pending());
                let bytes = io.accepted.borrow().clone();
                assert_eq!(bytes, frame.encode(limits()).unwrap());
                assert_eq!(io.flushes.get(), 1);
                let now = if retire {
                    issuer.retire();
                    START
                } else {
                    EXPIRES
                };
                denied(io.poll(cx, &guard, now));
                assert_eq!(*io.accepted.borrow(), bytes);
                assert_eq!(io.flushes.get(), 1, "no flush after invalidation");
            }
        });
    }

    #[test]
    fn refreshed_reply_rechecks_the_new_credential_even_before_database_selection() {
        with_cx(|cx| {
            for selected in [false, true] {
                for retire in [false, true] {
                    let issuer = authority(41);
                    let credential = token(&issuer);
                    let binding = if selected {
                        binding()
                    } else {
                        Binding::Session(binding().session().unwrap())
                    };
                    let guard =
                        OutputGuard::new(binding, Some((&issuer, &credential)), START).unwrap();
                    let frame = Frame::new(
                        FrameKind::AuthRefreshed,
                        3,
                        StreamId::CONTROL,
                        binding,
                        AuthRefreshed {
                            session: binding.session().unwrap(),
                        }
                        .encode()
                        .unwrap(),
                        limits(),
                    )
                    .unwrap();
                    let mut io = Fixture::new([7, 0], false);
                    io.writer.queue(cx, &frame).unwrap();
                    assert!(io.poll(cx, &guard, START).is_pending());
                    let prefix = io.accepted.borrow().clone();
                    assert_eq!(prefix.len(), 7);
                    let now = if retire {
                        issuer.retire();
                        START
                    } else {
                        EXPIRES
                    };
                    denied(io.poll(cx, &guard, now));
                    assert_eq!(*io.accepted.borrow(), prefix);
                    assert_eq!(io.flushes.get(), 0);
                }
            }
        });
    }

    #[test]
    fn preselection_errors_keep_their_uniform_session_binding() {
        let session = binding().session().unwrap();
        let guard = OutputGuard::new(Binding::Session(session), None, EXPIRES).unwrap();
        let refusal = Frame::new(
            FrameKind::Error,
            1,
            StreamId::CONTROL,
            Binding::Session(session),
            b"database not found or not authorized".to_vec(),
            limits(),
        )
        .unwrap();
        assert_eq!(guard.authorize(refusal.header(), EXPIRES), Ok(()));
        let protected = frame(FrameKind::SnapshotResultChunk);
        assert_eq!(
            guard.authorize(protected.header(), START),
            Err(ProtocolError::InvalidBinding)
        );
    }
}
