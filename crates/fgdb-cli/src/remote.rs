//! `fgdb remote`: run a statement against an `fgdbd` server over FGP.
//! A query argument file reuses one prepared read on one connection, with
//! independently completed answers in file order and each execution's cut.
//!
//! Output is the local `query`/`write` contract: robot `columns`, `row` and
//! `result` records with the same cell encoding (kinds `rows` and `written`),
//! or the human table. The server's error classes map onto the CLI's exit
//! codes: refused statements, permissions and budgets are query failures (3),
//! authentication and database selection are open failures (4), and
//! transport failures or an unknown commit outcome are I/O failures (5).

mod batch;
mod diff;
use crate::export_file as export;
mod prepared_writes;
mod transaction;

use super::refusal::Code;
use super::{Failure, emit, float_text, hex, render_row_body_iter, render_rows_iter};
use crate::load::{Json, parse_json};
use asupersync::Budget;
use asupersync::io::AsyncReadExt;
use asupersync::net::TcpStream;
use asupersync::tls::{Certificate, TlsConnector, TlsConnectorBuilder};
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use fgdb_protocol::body::{
    BranchHead, ErrorCode, ExecuteMode, Outcome, WireTimestamp, WireValue, WireZone,
};
use fgdb_protocol::client::{Client, ClientError, Http2Target, WebSocketTarget};
use fgdb_protocol::json::{argument, cell};
use fgdb_types::CanonicalScalar;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

const MAX_TOKEN_FILE_BYTES: u64 = 65_536;
const MAX_TLS_CA_BYTES: usize = 1 << 20;
use fgdb_protocol::json::{
    ARGUMENT_JSON_TOKEN_BYTES as MAX_JSON_TOKEN_BYTES, ARGUMENT_JSON_VALUES as MAX_JSON_VALUES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteCondition {
    Frontier(u64),
    Head(BranchHead),
}

struct RemoteOptions {
    addr: SocketAddr,
    token_file: PathBuf,
    database: String,
    mode: ExecuteMode,
    statement: String,
    parameters: Vec<(String, WireValue)>,
    param_files: Vec<(String, PathBuf)>,
    /// `subscribe` stops after this many batches (default: until interrupted).
    max_batches: Option<u64>,
    tls: Option<RemoteTls>,
    /// Upgrade the selected transport before sending any FGP frame.
    websocket: Option<WebSocketTarget>,
    /// Admit the dedicated HTTP/2 byte stream before sending any FGP frame.
    http2: Option<Http2Target>,
    /// A complete typed argument file: one atomic write batch, or repeated
    /// prepared reads with one completed result block per argument set.
    rows_file: Option<PathBuf>,
    /// Complete statement input for a consistent read batch or one explicit
    /// transaction. Every record retains its own text and typed arguments.
    statements_file: Option<PathBuf>,
    /// The statements file is an explicit transaction script.
    transaction: bool,
    /// Pin a native read owner instead of opening a writer for the script.
    read_only_transaction: bool,
    rollback_transaction: bool,
    /// Admit every parameter set against one pinned read session and share its
    /// execution allowance. The batch has one successful terminal record.
    consistent_batch: bool,
    /// Reuse one prepared template in a consistent buffered read batch.
    /// The first argument set fixes structural operand types.
    prepared_batch: bool,
    /// Explicit CSV column types; absent means the typed JSON file format.
    csv_types: Option<batch::CsvSchema>,
    /// Typed JSONL input, one fresh prepared autocommit per physical record.
    prepared_jsonl: Option<PathBuf>,
    /// Explicit prepared write output profile; each record still commits once.
    write_mode: prepared_writes::WriteMode,
    /// A finite after-minus-before comparison at two explicit revisions.
    difference: Option<diff::Options>,
    /// A single text write may require the selected database's current cut.
    condition: Option<WriteCondition>,
    branch_head: bool,
    export_path: Option<PathBuf>,
}

struct RemoteTls {
    server_name: String,
    ca_file: PathBuf,
}

fn parse(args: &[String]) -> Result<RemoteOptions, Failure> {
    let mut addr = None;
    let mut token_file = None;
    let mut database = None;
    let mut positional = Vec::new();
    let mut parameters: Vec<(String, WireValue)> = Vec::new();
    let mut param_files = Vec::new();
    let mut max_batches = None;
    let mut read_mode = None;
    let mut export_path = None;
    let mut tls_server_name = None;
    let mut tls_ca_file = None;
    let mut websocket = false;
    let mut websocket_host = None;
    let mut http2 = false;
    let mut http2_host = None;
    let mut rows_file = None;
    let mut statements_file = None;
    let mut read_only_transaction = false;
    let mut rollback_transaction = false;
    let mut consistent_batch = false;
    let mut prepared_batch = false;
    let mut csv_types = None;
    let mut prepared_jsonl = None;
    let mut write_mode = None;
    let mut before = None;
    let mut after = None;
    let mut stream = false;
    let mut condition = None;
    let mut at = 0;
    while at < args.len() {
        let flag = args[at].as_str();
        let mut value = || {
            at += 1;
            args.get(at)
                .cloned()
                .ok_or_else(|| Failure::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--addr" if addr.is_none() => {
                addr = Some(
                    value()?
                        .parse::<SocketAddr>()
                        .map_err(|_| Failure::usage("--addr needs <ip>:<port>"))?,
                );
            }
            "--token-file" if token_file.is_none() => token_file = Some(PathBuf::from(value()?)),
            "--output" if export_path.is_none() => export_path = Some(PathBuf::from(value()?)),
            "--database" if database.is_none() => database = Some(value()?),
            "--websocket" if !websocket => websocket = true,
            "--websocket-host" if websocket_host.is_none() => websocket_host = Some(value()?),
            "--http2" if !http2 => http2 = true,
            "--http2-host" if http2_host.is_none() => http2_host = Some(value()?),
            "--before" if before.is_none() => before = Some(diff::parse_cut(&value()?, flag)?),
            "--after" if after.is_none() => after = Some(diff::parse_cut(&value()?, flag)?),
            "--stream" if !stream => stream = true,
            "--if-current" if condition.is_none() => {
                condition = Some(WriteCondition::Frontier(diff::parse_cut(&value()?, flag)?));
            }
            "--if-head" if condition.is_none() => {
                let expected = match super::history::BranchGuard::parse(&value()?)? {
                    super::history::BranchGuard::Empty => BranchHead::Empty,
                    super::history::BranchGuard::At(marker) => BranchHead::Recorded {
                        seq: core::num::NonZeroU64::new(marker.commit_seq.0).ok_or_else(|| {
                            Failure::usage("branch-head sequence must be positive")
                        })?,
                        chain_hash: marker.marker_oid.0,
                    },
                };
                condition = Some(WriteCondition::Head(expected));
            }
            "--rows-file" if rows_file.is_none() => rows_file = Some(PathBuf::from(value()?)),
            "--statements-file" if statements_file.is_none() => {
                statements_file = Some(PathBuf::from(value()?));
            }
            "--read-only" if !read_only_transaction => read_only_transaction = true,
            "--rollback" if !rollback_transaction => rollback_transaction = true,
            "--consistent-batch" if !consistent_batch => consistent_batch = true,
            "--prepared-batch" if !prepared_batch => prepared_batch = true,
            "--prepared-jsonl" if prepared_jsonl.is_none() => {
                prepared_jsonl = Some(PathBuf::from(value()?));
            }
            "--write-mode" if write_mode.is_none() => {
                write_mode = Some(match value()?.as_str() {
                    "stats" => prepared_writes::WriteMode::Stats,
                    "returning" => prepared_writes::WriteMode::Returning,
                    _ => return Err(Failure::usage("--write-mode needs stats or returning")),
                });
            }
            "--csv-types" if csv_types.is_none() => {
                csv_types = Some(batch::CsvSchema::parse(&value()?)?);
            }
            "--tls-server-name" if tls_server_name.is_none() => {
                let name = value()?;
                if name.is_empty() || name.chars().any(char::is_whitespace) {
                    return Err(Failure::usage(
                        "--tls-server-name needs a DNS name or IP address",
                    ));
                }
                tls_server_name = Some(name);
            }
            "--tls-ca-file" if tls_ca_file.is_none() => {
                tls_ca_file = Some(PathBuf::from(value()?));
            }
            "--read-mode" if read_mode.is_none() => {
                read_mode = Some(match value()?.as_str() {
                    "buffered" => ExecuteMode::Read,
                    "source" => ExecuteMode::ReadStream,
                    "ordered" => ExecuteMode::ReadOrdered,
                    _ => {
                        return Err(Failure::usage(
                            "--read-mode needs buffered, source or ordered",
                        ));
                    }
                });
            }
            "--max-batches" if max_batches.is_none() => {
                let raw = value()?;
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Failure::usage("--max-batches needs a decimal number"));
                }
                max_batches = Some(
                    raw.parse::<u64>()
                        .map_err(|_| Failure::usage("--max-batches is out of range"))?,
                );
            }
            "--param" => {
                let raw = value()?;
                let (name, typed) = raw
                    .split_once('=')
                    .ok_or_else(|| Failure::usage("--param needs name=type:value"))?;
                if parameters.iter().any(|(existing, _)| existing == name) {
                    return Err(Failure::usage("duplicate --param name"));
                }
                parameters.push((name.to_owned(), parameter(typed)?));
            }
            "--param-file" => param_files.push(super::parameter_file::parse(&value()?)?),
            other if other.starts_with("--") => {
                return Err(Failure::usage(format!("unknown or duplicate flag {other}")));
            }
            _ => positional.push(args[at].clone()),
        }
        at += 1;
    }
    let (verb, statement) = match positional.as_slice() {
        [verb] if matches!(verb.as_str(), "query-batch" | "transaction" | "branch-head") => {
            (verb.as_str(), String::new())
        }
        [verb, statement]
            if !matches!(verb.as_str(), "query-batch" | "transaction" | "branch-head") =>
        {
            (verb.as_str(), statement.clone())
        }
        _ => {
            return Err(Failure::usage(
                "remote needs query|export|write|subscribe|diff and one statement, query-batch|transaction --statements-file, or branch-head",
            ));
        }
    };
    let mode = match verb {
        "query" | "export" => read_mode.unwrap_or(ExecuteMode::Read),
        "query-batch" | "branch-head" => ExecuteMode::Read,
        "write" | "transaction" => ExecuteMode::Write,
        "subscribe" => ExecuteMode::Subscribe,
        "diff" => ExecuteMode::Read,
        _ => {
            return Err(Failure::usage(
                "remote needs query, export, query-batch, transaction, write, subscribe, diff or branch-head",
            ));
        }
    };
    let difference = if verb == "diff" {
        Some(diff::Options {
            before: before.ok_or_else(|| Failure::usage("remote diff needs --before"))?,
            after: after.ok_or_else(|| Failure::usage("remote diff needs --after"))?,
            mode: if stream {
                fgdb_protocol::body::DiffMode::OrderedStream
            } else {
                fgdb_protocol::body::DiffMode::Buffered
            },
        })
    } else {
        if before.is_some() || after.is_some() || stream {
            return Err(Failure::usage(
                "--before, --after and --stream apply only to remote diff",
            ));
        }
        None
    };
    if (verb == "export") != export_path.is_some() {
        return Err(Failure::usage("--output is required by and applies only to remote export"));
    }
    if read_mode.is_some() && !matches!(verb, "query" | "export") {
        return Err(Failure::usage("--read-mode applies only to query or export"));
    }
    if rollback_transaction && verb != "transaction" {
        return Err(Failure::usage(
            "--rollback applies only to remote transaction",
        ));
    }
    if read_only_transaction && verb != "transaction" {
        return Err(Failure::usage(
            "--read-only applies only to remote transaction",
        ));
    }
    if max_batches.is_some() && mode != ExecuteMode::Subscribe {
        return Err(Failure::usage("--max-batches applies only to subscribe"));
    }
    if rows_file.is_some()
        && (!matches!(verb, "query" | "write") || !parameters.is_empty() || !param_files.is_empty())
    {
        return Err(Failure::usage(
            "--rows-file applies only to query or write and cannot be combined with --param or --param-file",
        ));
    }
    if matches!(verb, "query-batch" | "transaction") != statements_file.is_some() {
        return Err(Failure::usage(
            "--statements-file is required by and applies only to remote query-batch or transaction",
        ));
    }
    if statements_file.is_some()
        && (rows_file.is_some()
            || csv_types.is_some()
            || prepared_jsonl.is_some()
            || consistent_batch
            || prepared_batch
            || !parameters.is_empty()
            || !param_files.is_empty())
    {
        return Err(Failure::usage(
            "--statements-file supplies every statement and its parameters; it cannot combine with argument-file, parameter or batch-mode options",
        ));
    }
    if csv_types.is_some() && rows_file.is_none() {
        return Err(Failure::usage("--csv-types requires --rows-file"));
    }
    if consistent_batch && (verb != "query" || mode != ExecuteMode::Read || rows_file.is_none()) {
        return Err(Failure::usage(
            "--consistent-batch requires remote query --rows-file with --read-mode buffered",
        ));
    }
    if prepared_batch && (verb != "query" || mode != ExecuteMode::Read || rows_file.is_none()) {
        return Err(Failure::usage(
            "--prepared-batch requires remote query --rows-file with --read-mode buffered",
        ));
    }
    if prepared_batch && consistent_batch {
        return Err(Failure::usage(
            "choose either --prepared-batch or --consistent-batch",
        ));
    }
    if prepared_jsonl.is_some()
        && (mode != ExecuteMode::Write
            || rows_file.is_some()
            || csv_types.is_some()
            || !parameters.is_empty()
            || !param_files.is_empty())
    {
        return Err(Failure::usage(
            "--prepared-jsonl applies only to write and cannot combine with --rows-file, --csv-types, --param or --param-file",
        ));
    }
    if write_mode.is_some() && (mode != ExecuteMode::Write || prepared_jsonl.is_none()) {
        return Err(Failure::usage(
            "--write-mode requires remote write --prepared-jsonl",
        ));
    }
    if verb == "branch-head" && (!parameters.is_empty() || !param_files.is_empty()) {
        return Err(Failure::usage(
            "remote branch-head does not take statement parameters",
        ));
    }
    let guarded_transaction = verb == "transaction"
        && !read_only_transaction
        && matches!(condition, Some(WriteCondition::Head(_)));
    if condition.is_some()
        && !guarded_transaction
        && (verb != "write" || rows_file.is_some() || prepared_jsonl.is_some())
    {
        return Err(Failure::usage(
            "choose a single text write, or use --if-head with a write transaction",
        ));
    }
    let tls = match (tls_server_name, tls_ca_file) {
        (Some(server_name), Some(ca_file)) => Some(RemoteTls {
            server_name,
            ca_file,
        }),
        (None, None) => None,
        _ => {
            return Err(Failure::usage(
                "TLS needs both --tls-server-name and --tls-ca-file",
            ));
        }
    };
    let addr = addr.ok_or_else(|| Failure::usage("remote needs --addr"))?;
    if http2 && websocket {
        return Err(Failure::usage(
            "--http2 and --websocket are mutually exclusive",
        ));
    }
    if http2_host.is_some() && !http2 {
        return Err(Failure::usage("--http2-host requires --http2"));
    }
    let http2 = if http2 {
        Some(
            Http2Target::new(http2_host.unwrap_or_else(|| addr.to_string()))
                .map_err(|_| {
                    Failure::usage("--http2-host needs a hostname or bracketed IPv6 address, optionally followed by a numeric port")
                })?,
        )
    } else {
        None
    };
    if websocket_host.is_some() && !websocket {
        return Err(Failure::usage("--websocket-host requires --websocket"));
    }
    let websocket = if websocket {
        Some(
            WebSocketTarget::new(websocket_host.unwrap_or_else(|| addr.to_string()))
                .map_err(|_| {
                    Failure::usage("--websocket-host needs a hostname or bracketed IPv6 address, optionally followed by a numeric port")
                })?,
        )
    } else {
        None
    };
    // `subscribe` takes the read itself; the SUBSCRIBE TO header is optional.
    let statement = if mode == ExecuteMode::Subscribe
        && !statement
            .trim_start()
            .get(..9)
            .is_some_and(|head| head.eq_ignore_ascii_case("SUBSCRIBE"))
    {
        format!("SUBSCRIBE TO {statement}")
    } else {
        statement
    };
    super::parameter_file::validate_names(
        &param_files,
        parameters.iter().map(|(name, _)| name.as_str()),
    )?;
    Ok(RemoteOptions {
        addr,
        token_file: token_file.ok_or_else(|| Failure::usage("remote needs --token-file"))?,
        database: database.ok_or_else(|| Failure::usage("remote needs --database"))?,
        mode,
        statement,
        parameters,
        param_files,
        max_batches,
        tls,
        websocket,
        http2,
        rows_file,
        statements_file,
        transaction: verb == "transaction",
        read_only_transaction,
        rollback_transaction,
        consistent_batch,
        prepared_batch,
        csv_types,
        prepared_jsonl,
        write_mode: write_mode.unwrap_or_default(),
        difference,
        condition,
        branch_head: verb == "branch-head",
        export_path,
    })
}

/// Use only the explicitly supplied trust roots. The foundation validates
/// both the chain and peer name before the FGP client receives the stream.
fn tls_connector(pem: &[u8], alpn: &[u8]) -> Result<TlsConnector, Failure> {
    if pem.len() > MAX_TLS_CA_BYTES {
        return Err(Failure::open("TLS CA file exceeds 1048576 bytes"));
    }
    let roots = Certificate::from_pem(pem)
        .map_err(|_| Failure::open("TLS CA file contains no valid PEM certificates"))?;
    TlsConnectorBuilder::new()
        .add_root_certificates(roots)
        .min_protocol_version(0x0304_u16.into())
        .max_protocol_version(0x0304_u16.into())
        .alpn_protocols_required(vec![alpn.to_vec()])
        .enable_early_data(false)
        .handshake_timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|_| Failure::open("TLS CA file cannot establish a verified client configuration"))
}

async fn read_tls_connector(
    cx: &asupersync::Cx,
    path: &std::path::Path,
    alpn: &[u8],
) -> Result<TlsConnector, Failure> {
    cx.checkpoint()
        .map_err(|_| Failure::open("TLS setup cancelled"))?;
    let mut file = asupersync::fs::File::open(path)
        .await
        .map_err(|_| Failure::open("cannot open TLS CA file"))?;
    let metadata = file
        .metadata()
        .await
        .map_err(|_| Failure::open("cannot inspect TLS CA file"))?;
    if !metadata.is_file() || metadata.len() > MAX_TLS_CA_BYTES as u64 {
        return Err(Failure::open(
            "TLS CA file must be a regular file of at most 1048576 bytes",
        ));
    }
    // Bound the read itself, including growth after the metadata check. File
    // and metadata refer to the same open handle, not two pathname lookups.
    let mut pem = Vec::with_capacity(metadata.len() as usize);
    let mut buffer = [0u8; 8192];
    loop {
        cx.checkpoint()
            .map_err(|_| Failure::open("TLS setup cancelled"))?;
        let remaining = (MAX_TLS_CA_BYTES - pem.len() + 1).min(buffer.len());
        let count = file
            .read(&mut buffer[..remaining])
            .await
            .map_err(|_| Failure::open("cannot read TLS CA file"))?;
        if count == 0 {
            break;
        }
        if count > MAX_TLS_CA_BYTES - pem.len() {
            return Err(Failure::open("TLS CA file exceeds 1048576 bytes"));
        }
        pem.extend_from_slice(&buffer[..count]);
    }
    tls_connector(&pem, alpn)
}

async fn connect(cx: &asupersync::Cx, options: &RemoteOptions) -> Result<Client, Failure> {
    let token = read_token(&options.token_file).await?;
    let Some(tls) = &options.tls else {
        return match (&options.http2, &options.websocket) {
            (Some(target), _) => Client::connect_http2(cx, target, options.addr, token).await,
            (None, Some(target)) => {
                Client::connect_websocket(cx, target, options.addr, token).await
            }
            (None, None) => Client::connect(cx, options.addr, token).await,
        }
        .map_err(failure);
    };
    let alpn: &[u8] = if options.http2.is_some() {
        b"h2"
    } else if options.websocket.is_some() {
        b"http/1.1"
    } else {
        b"fgp/1"
    };
    let connector = read_tls_connector(cx, &tls.ca_file, alpn).await?;
    let stream = TcpStream::connect(options.addr)
        .await
        .map_err(Failure::open)?;
    let _ = stream.set_nodelay(true);
    let mut handshake = pin!(connector.connect(&tls.server_name, stream));
    let stream = poll_fn(|task| {
        if cx.checkpoint().is_err() {
            return Poll::Ready(Err(Failure::open("TLS handshake cancelled")));
        }
        handshake.as_mut().poll(task).map(|result| {
            result.map_err(|error| Failure::open(format!("TLS handshake failed: {error}")))
        })
    })
    .await?;
    // Cancellation or a TLS error drops the transport. In particular, there
    // is no retry that could send the credential or a write over plaintext.
    match (&options.http2, &options.websocket) {
        (Some(target), _) => Client::connect_http2_stream(cx, target, stream, token, true).await,
        (None, Some(target)) => Client::connect_websocket_stream(cx, target, stream, token).await,
        (None, None) => Client::connect_stream(cx, stream, token).await,
    }
    .map_err(failure)
}

fn wire_scalar(scalar: &CanonicalScalar) -> WireValue {
    match scalar {
        CanonicalScalar::Null => WireValue::Null,
        CanonicalScalar::Bool(v) => WireValue::Bool(*v),
        CanonicalScalar::Int(v) => WireValue::Int(*v),
        CanonicalScalar::Decimal(v) => WireValue::Decimal(v.to_string()),
        CanonicalScalar::Float(v) => WireValue::Float(v.get()),
        CanonicalScalar::Text(v) => WireValue::Text(v.as_str().to_owned()),
        CanonicalScalar::Timestamp(v) => WireValue::Timestamp(WireTimestamp {
            instant_utc_nanos: v.instant_utc_nanos(),
            utc_offset_seconds: v.utc_offset_seconds(),
            zone: v.zone().map(|zone| WireZone {
                identifier: zone.identifier().to_owned(),
                tzdb_oid: zone.tzdb_oid().0,
            }),
        }),
        CanonicalScalar::Bytes(v) => WireValue::Bytes(v.as_slice().to_vec()),
        CanonicalScalar::Date(v) => WireValue::Date(v.to_string()),
        CanonicalScalar::LocalTime(v) => WireValue::LocalTime(v.to_string()),
        CanonicalScalar::Time(v) => WireValue::Time(v.to_string()),
        CanonicalScalar::LocalDateTime(v) => WireValue::LocalDateTime(v.to_string()),
        CanonicalScalar::Duration(v) => WireValue::Duration(v.to_string()),
    }
}

/// Parse one CLI operand into its native FGP value before connecting.
fn parameter(raw: &str) -> Result<WireValue, Failure> {
    use crate::binding_control::{BindingControl, ControlledError};
    if let Some((kind, value)) = crate::typed_scalar::operand(raw) {
        let mut poll = || Ok::<(), core::convert::Infallible>(());
        let parsed = crate::typed_scalar::parse(
            kind,
            value,
            &mut BindingControl::new(&mut poll),
            |instant, offset, zone, oid| {
                fgdb_types::CanonicalTimestamp::from_stored_zoned(instant, offset, zone, oid)
                    .map_err(Failure::invalid_value)
            },
        );
        return match parsed {
            Ok(scalar) => Ok(wire_scalar(&scalar)),
            Err(ControlledError::Invalid(error)) => Err(error),
            Err(ControlledError::Interrupted(never)) => match never {},
        };
    }
    if let Some(value) = raw.strip_prefix("uint:") {
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Failure::usage("invalid uint parameter"));
        }
        return value
            .parse()
            .map(WireValue::Count)
            .map_err(|_| Failure::usage("uint parameter exceeds u64"));
    }
    if let Some(value) = raw.strip_prefix("int:") {
        return value
            .parse()
            .map(WireValue::Int)
            .map_err(|_| Failure::usage("invalid int parameter"));
    }
    if let Some(value) = raw.strip_prefix("float:") {
        let value: f64 = value
            .parse()
            .map_err(|_| Failure::usage("invalid float parameter"))?;
        if !value.is_finite() {
            return Err(Failure::usage("a float parameter must be finite"));
        }
        return Ok(WireValue::Float(value));
    }
    if let Some(value) = raw.strip_prefix("text:") {
        return Ok(WireValue::Text(value.to_owned()));
    }
    if let Some(value) = raw.strip_prefix("bytes:") {
        return fgdb_protocol::json::bytes_from_hex(value)
            .map(WireValue::Bytes)
            .map_err(Failure::usage);
    }
    if let Some(value) = raw.strip_prefix("vector:") {
        return packed_vector(value).map(WireValue::Bytes);
    }
    if let Some(value) = raw.strip_prefix("json:") {
        let json = parse_json(value, MAX_JSON_VALUES, MAX_JSON_TOKEN_BYTES)
            .map_err(|error| Failure::usage(format!("invalid json parameter: {error}")))?;
        if !matches!(json, Json::Array(_) | Json::Object(_)) {
            return Err(Failure::usage(
                "invalid json parameter: expected a JSON array or object",
            ));
        }
        return argument(&json)
            .map_err(|error| Failure::usage(format!("invalid json parameter: {error}")));
    }
    match raw {
        "bool:true" => Ok(WireValue::Bool(true)),
        "bool:false" => Ok(WireValue::Bool(false)),
        "null" => Ok(WireValue::Null),
        _ => Err(Failure::usage("invalid parameter type or value")),
    }
}

/// A bearer token is a credential: an owner-only file of hex text.
async fn read_token(path: &std::path::Path) -> Result<Vec<u8>, Failure> {
    let unreadable = |_| Failure::open("cannot read token file");
    let metadata = asupersync::fs::metadata(path).await.map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(Failure::open("token file must be a regular file"));
    }
    #[cfg(unix)]
    {
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Failure::open(
                "token file must not be accessible to group or others (chmod 600)",
            ));
        }
    }
    if metadata.len() > MAX_TOKEN_FILE_BYTES {
        return Err(Failure::open("token file exceeds 65536 bytes"));
    }
    let text = asupersync::fs::read_to_string(path)
        .await
        .map_err(unreadable)?;
    let text = text.trim();
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure::open("token file must hold one hexadecimal token"));
    }
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b.to_ascii_lowercase() - b'a' + 10
                }
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect())
}

fn failure(error: ClientError) -> Failure {
    match error {
        ClientError::Server { code, message } => {
            let message = format!("{}: {message}", code.name());
            // The server's own vocabulary, which does not split a statement
            // refusal further; local refusals of the same text do.
            let refused = |refusal| Failure::coded(refusal, &message);
            match code {
                ErrorCode::Statement => refused(Code::Statement),
                ErrorCode::PermissionDenied => refused(Code::Permission),
                ErrorCode::Budget => refused(Code::Budget),
                ErrorCode::Conflict => refused(Code::Conflict),
                ErrorCode::Execution | ErrorCode::Busy | ErrorCode::Cancelled => {
                    refused(Code::Execution)
                }
                ErrorCode::Unauthenticated
                | ErrorCode::NotFoundOrUnauthorized
                | ErrorCode::UnsupportedVersion => Failure::open(message),
                ErrorCode::Protocol
                | ErrorCode::OutcomeUnknown
                | ErrorCode::Draining
                | ErrorCode::DatabaseRecovering
                | ErrorCode::DatabaseUnavailable => Failure::io(message),
            }
        }
        ClientError::Io(_) => Failure::open(error),
        other => Failure::io(other),
    }
}

/// Choose the conditional wire operation before sending any statement. A
/// refusal is returned unchanged; no stale write is retried unconditionally.
async fn execute_statement(
    cx: &asupersync::Cx,
    client: &mut Client,
    mode: ExecuteMode,
    condition: Option<WriteCondition>,
    statement: &str,
    parameters: Vec<(String, WireValue)>,
) -> Result<fgdb_protocol::client::Answer, ClientError> {
    match condition {
        Some(WriteCondition::Head(expected)) if mode == ExecuteMode::Write => {
            client
                .execute_write_if_head(cx, expected, statement, parameters)
                .await
        }
        Some(WriteCondition::Frontier(expected)) if mode == ExecuteMode::Write => {
            client
                .execute_write_if_current(cx, expected, statement, parameters)
                .await
        }
        Some(_) => Err(ClientError::Protocol(
            "a conditional operation requires write mode",
        )),
        None => client.execute(cx, mode, statement, parameters).await,
    }
}

pub(crate) fn run(args: &[String], robot: bool, out: &mut impl Write) -> Result<(), Failure> {
    let mut options = parse(args)?;
    let runtime = fgdb::runtime_builder().build().map_err(Failure::io)?;
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    if !options.param_files.is_empty() {
        let contexts = fgdb_types::PurposeContexts::narrow_runtime_root(&cx);
        let mut remaining = super::parameter_file::MAX_INPUT_BYTES;
        let loaded = runtime.block_on(super::parameter_file::load(
            &contexts.query(),
            &options.param_files,
            options.parameters.iter().map(|(name, _)| name.as_str()),
            &mut remaining,
        ))?;
        // Fully decode all parameters before credentials or a connection can
        // be opened. Every remote mode shares the ordinary wire value binder.
        let decoded = loaded
            .into_iter()
            .map(|(name, raw)| Ok((name, parameter(&raw)?)))
            .collect::<Result<Vec<_>, Failure>>()?;
        options.parameters.extend(decoded);
    }
    if let Some(path) = options.export_path.take() {
        let mut destination = export::Destination::new(&path).map_err(Failure::io)?;
        let receipt = runtime.block_on(async {
            let mut client = connect(&cx, &options).await?;
            client.select(&cx, &options.database).await.map_err(failure)?;
            let receipt = client.export_jsonl(
                &cx, options.mode, &options.statement, options.parameters,
                destination.writer(),
            ).await.map_err(|error| match error {
                fgdb_protocol::client::ExportError::Client(error) => failure(error),
                fgdb_protocol::client::ExportError::Parameter(message) => Failure::query(message),
                fgdb_protocol::client::ExportError::Output(error) => Failure::io(error),
            })?;
            let _ = client.close(&cx).await;
            Ok::<_, Failure>(receipt)
        })?;
        cx.checkpoint().map_err(Failure::query)?;
        destination.publish(&path).map_err(Failure::io)?;
        let fgdb_protocol::client::ExportedRows { seq, count } = receipt;
        let summary = if robot {
            format!(r#"{{"v":1,"event":"result","kind":"exported","seq":{seq},"count":{count}}}"#)
        } else {
            format!("exported {count} row(s) at seq {seq}")
        };
        emit(out, &summary)?;
        return out.flush().map_err(Failure::io);
    }
    if options.branch_head {
        let head = runtime.block_on(async {
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            let head = client.current_branch_head(&cx).await.map_err(failure)?;
            let _ = client.close(&cx).await;
            Ok::<_, Failure>(head)
        })?;
        let published = match head {
            BranchHead::Empty => fgdb::PublishedBranchHead::Empty,
            BranchHead::Recorded { seq, chain_hash } => {
                fgdb::PublishedBranchHead::Recorded(fgdb_types::MarkerRef {
                    commit_seq: fgdb_types::CommitSeq(seq.get()),
                    marker_oid: fgdb_types::ObjectId(chain_hash),
                })
            }
        };
        return super::history::head::render(published, robot, out);
    }
    if let Some(path) = &options.prepared_jsonl {
        return runtime.block_on(async {
            // Invalid or empty first input cannot read credentials or connect.
            // Later records follow each confirmed, fully flushed completion.
            let writes = prepared_writes::PreparedWrites::open(
                &cx,
                path,
                &options.statement,
                options.write_mode,
            )
            .await?;
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            writes.execute(&cx, &mut client, robot, out).await?;
            let _ = client.close(&cx).await;
            Ok(())
        });
    }
    if let Some(path) = &options.statements_file
        && options.transaction
    {
        return runtime.block_on(async {
            // Admit every step before credentials, connection or BEGIN. The
            // shared client driver owns provisional delivery and final commit.
            let mut script =
                transaction::TransactionScript::read(&cx, path, options.read_only_transaction)
                    .await?;
            script.rollback = options.rollback_transaction;
            if let Some(WriteCondition::Head(expected)) = options.condition {
                script.expected_head = Some(expected);
            }
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            script.execute(&cx, &mut client, robot, out).await?;
            let _ = client.close(&cx).await;
            Ok(())
        });
    }
    if let Some(path) = &options.statements_file {
        return runtime.block_on(async {
            // Decode and admit the whole request before reading credentials.
            // A malformed later statement never submits an earlier prefix.
            let batch = batch::ReadStatements::read(&cx, path).await?;
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            batch.execute(&cx, &mut client, robot, out).await?;
            let _ = client.close(&cx).await;
            Ok(())
        });
    }
    if let Some(path) = &options.rows_file {
        return runtime.block_on(async {
            // Complete file/value/wire admission precedes credential access
            // and connection. Nothing ever sends a successfully decoded prefix.
            let batch = batch::PreparedBatch::read(
                &cx,
                path,
                &options.statement,
                options.csv_types.as_ref(),
            )
            .await?;
            if options.prepared_batch {
                batch.admit_prepared_reads()?;
            }
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            if options.mode == ExecuteMode::Write {
                batch.execute(&cx, &mut client, robot, out).await?;
            } else if options.prepared_batch {
                batch
                    .execute_prepared_reads(&cx, &mut client, robot, out)
                    .await?;
            } else if options.consistent_batch {
                batch
                    .execute_consistent_reads(&cx, &mut client, robot, out)
                    .await?;
            } else {
                batch
                    .execute_reads(&cx, &mut client, options.mode, robot, out)
                    .await?;
            }
            let _ = client.close(&cx).await;
            Ok(())
        });
    }
    if options.mode == ExecuteMode::Subscribe {
        return runtime.block_on(subscribe(&cx, options, robot, out));
    }
    if let Some(difference) = options.difference {
        return runtime.block_on(async {
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            diff::execute(
                &cx,
                &mut client,
                difference,
                &options.statement,
                options.parameters,
                robot,
                out,
            )
            .await?;
            let _ = client.close(&cx).await;
            Ok(())
        });
    }
    if matches!(
        options.mode,
        ExecuteMode::ReadStream | ExecuteMode::ReadOrdered
    ) {
        return runtime.block_on(async {
            let mut client = connect(&cx, &options).await?;
            client
                .select(&cx, &options.database)
                .await
                .map_err(failure)?;
            stream_read(
                &cx,
                &mut client,
                options.mode,
                &options.statement,
                options.parameters,
                robot,
                out,
            )
            .await?;
            let _ = client.close(&cx).await;
            Ok(())
        });
    }
    let answer = runtime.block_on(async {
        let mut client = connect(&cx, &options).await?;
        client
            .select(&cx, &options.database)
            .await
            .map_err(failure)?;
        let answer = execute_statement(
            &cx,
            &mut client,
            options.mode,
            options.condition,
            &options.statement,
            options.parameters,
        )
        .await
        .map_err(failure)?;
        // The answer is complete; a failed DRAIN cannot change it.
        let _ = client.close(&cx).await;
        Ok::<_, Failure>(answer)
    })?;
    render_answer(&answer, robot, out)
}

fn render_answer(
    answer: &fgdb_protocol::client::Answer,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let rendered = answer.rows.iter().map(|row| {
        row.iter()
            .map(|value| if robot { cell(value) } else { human(value) })
            .collect::<Vec<_>>()
    });
    if let Outcome::Rows { seq } = answer.outcome {
        return render_rows_iter(&answer.columns, rendered, seq, "rows", robot, out);
    }
    let count = (!answer.columns.is_empty()).then_some(answer.rows.len());
    if count.is_some() {
        render_row_body_iter(&answer.columns, rendered, robot, out)
            .map_err(|error| undelivered_write(answer.outcome, error))?;
    }
    render_write_completion(answer.outcome, count, None, robot, out)
}

fn undelivered_write(outcome: Outcome, error: Failure) -> Failure {
    let completion = match outcome {
        Outcome::WriteCommitted { seq, .. } => format!("write committed at seq {seq}"),
        Outcome::ReadClosed { seq, .. } => format!("write completed without changes at seq {seq}"),
        Outcome::Rows { .. } => return error,
    };
    Failure::io(format!(
        "{completion}, but output delivery failed; do not replay: {}",
        error.message
    ))
}

fn render_write_completion(
    outcome: Outcome,
    count: Option<usize>,
    records: Option<usize>,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let (tag, description, seq, statements) = match outcome {
        Outcome::WriteCommitted { seq, statements } => {
            ("write_committed", "committed", seq, statements)
        }
        Outcome::ReadClosed { seq, statements } => {
            ("read_closed", "completed without changes", seq, statements)
        }
        Outcome::Rows { .. } => {
            return Err(Failure::io(
                "unexpected write outcome; do not replay automatically",
            ));
        }
    };
    let line = if robot {
        let count = count.map_or_else(String::new, |n| format!(r#","count":{n}"#));
        let records = records.map_or_else(String::new, |n| format!(r#","records":{n}"#));
        format!(
            r#"{{"v":1,"event":"result","kind":"written","outcome":"{tag}","seq":{seq}{count},"statements":{statements}{records}}}"#
        )
    } else {
        let prefix = if let Some(records) = records {
            format!("{records} argument set(s), {statements} statement(s), ")
        } else {
            count.map_or_else(String::new, |n| format!("{n} row(s), "))
        };
        format!("{prefix}{description} at seq {seq}")
    };
    emit(out, &line)
        .and_then(|()| out.flush().map_err(Failure::io))
        .map_err(|error| undelivered_write(outcome, error))
}

/// Adapt one native remote read to the local incremental output contract.
/// The wire client owns at most one decoded frame. This adapter retains only
/// schema width and a delivery count between callbacks, never a result bag.
async fn stream_read(
    cx: &asupersync::Cx,
    client: &mut Client,
    mode: ExecuteMode,
    statement: &str,
    parameters: Vec<(String, WireValue)>,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    // Both callbacks write through one sink across the read's awaits. A Mutex
    // keeps that future Send for a Send writer; it is never contended, and a
    // panicking callback has already ended the read.
    let sink = std::sync::Mutex::new(ReadOutput {
        out,
        robot,
        width: None,
        sent: 0,
        failed: None,
    });
    let lock = || {
        sink.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let result = client
        .execute_streaming(
            cx,
            mode,
            statement,
            parameters,
            |columns| lock().columns(cx, columns),
            |row| lock().row(cx, &row),
        )
        .await;
    sink.into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .finish(result)
}

struct ReadOutput<'a, W> {
    out: &'a mut W,
    robot: bool,
    width: Option<usize>,
    sent: u64,
    failed: Option<Failure>,
}
impl<W: Write> ReadOutput<'_, W> {
    fn capture(&mut self, result: Result<(), Failure>) -> Result<(), ClientError> {
        if let Err(error) = result {
            self.failed.get_or_insert(error);
            // Keep the original CLI error and exit class. This marker only
            // asks the wire client to cancel and drain its one active stream.
            Err(ClientError::Io(std::io::ErrorKind::BrokenPipe))
        } else {
            Ok(())
        }
    }
    fn columns(&mut self, cx: &asupersync::Cx, columns: &[String]) -> Result<(), ClientError> {
        let result = (|| {
            cx.checkpoint().map_err(Failure::query)?;
            // FGP reports the query's effective snapshot in END. SELECT's
            // frontier is not the cut of a later or historical statement.
            let line = if self.robot {
                format!(
                    r#"{{"v":1,"event":"columns","stream":true,"columns":[{}]}}"#,
                    columns
                        .iter()
                        .map(|name| fgdb_protocol::json::quote(name))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            } else {
                columns
                    .iter()
                    .map(|name| {
                        name.chars()
                            .flat_map(char::escape_default)
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
                    .join("\t")
            };
            emit(self.out, &line)?;
            self.out.flush().map_err(Failure::io)?;
            self.width = Some(columns.len());
            Ok(())
        })();
        self.capture(result)
    }
    fn row(&mut self, cx: &asupersync::Cx, row: &[WireValue]) -> Result<(), ClientError> {
        let result = (|| {
            cx.checkpoint().map_err(Failure::query)?;
            if self.width != Some(row.len()) {
                return Err(Failure::io("remote row width does not match its columns"));
            }
            let sent = self
                .sent
                .checked_add(1)
                .ok_or_else(|| Failure::query("stream delivery counter overflow"))?;
            let line = super::stream::row_line(&WireRow(row), self.robot, &mut || {
                cx.checkpoint().map_err(Failure::query)
            })?;
            emit(self.out, &line)?;
            self.out.flush().map_err(Failure::io)?;
            self.sent = sent;
            Ok(())
        })();
        self.capture(result)
    }
    fn finish(self, result: Result<Outcome, ClientError>) -> Result<(), Failure> {
        if let Some(error) = self.failed {
            return Err(super::stream::incomplete(error, self.sent));
        }
        let result = (|| {
            let seq = match result.map_err(failure)? {
                Outcome::Rows { seq } => seq,
                _ => return Err(Failure::io("remote read returned a write outcome")),
            };
            emit(
                self.out,
                &super::stream::summary_line(seq, self.sent, self.robot),
            )?;
            self.out.flush().map_err(Failure::io)
        })();
        result.map_err(|error| super::stream::incomplete(error, self.sent))
    }
}
struct WireRow<'a>(&'a [WireValue]);
impl super::stream::DeliveryRow for WireRow<'_> {
    fn width(&self) -> usize {
        self.0.len()
    }
    fn encode(&self, column: usize, robot: bool) -> Result<String, Failure> {
        let value = self
            .0
            .get(column)
            .ok_or_else(|| Failure::io("remote row column is absent"))?;
        Ok(if robot { cell(value) } else { human(value) })
    }
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn export_is_a_read_and_round_trips_the_bulk_writer_parameter_decoder() {
        let args = ["--addr", "127.0.0.1:1", "--token-file", "token", "--database", "source",
            "export", "--output", "data.jsonl", "--read-mode", "source", "RETURN 1 AS x"];
        let strings = |args: &[&str]| args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let options = parse(&strings(&args)).unwrap();
        assert_eq!(options.mode, ExecuteMode::ReadStream);
        assert_eq!(options.export_path, Some(PathBuf::from("data.jsonl")));
        let mut invalid = args;
        invalid[6] = "write";
        assert!(parse(&strings(&invalid)).is_err());
        let mut missing = args.to_vec();
        missing.drain(7..9);
        assert!(parse(&strings(&missing)).is_err());

        let names = ["text", "list", "int", "count", "bool", "bytes", "null", "float"];
        let values = vec![
            WireValue::Text("a\nb".into()),
            WireValue::List(vec![WireValue::Date("2024-02-29".into()), WireValue::Float(3.0)]),
            WireValue::Int(-1), WireValue::Count(u64::MAX), WireValue::Bool(true),
            WireValue::Bytes(vec![0, 255]), WireValue::Null, WireValue::Float(-0.0),
        ];
        let encoded = fgdb_protocol::json::ParameterColumns::new(&strings(&names)).unwrap()
            .record(values.clone(), 1 << 20).unwrap();
        let document = parse_json(&encoded, MAX_JSON_VALUES, MAX_JSON_TOKEN_BYTES).unwrap();
        let imported = batch::parameters(document, 1, &mut || Ok(())).unwrap();
        let mut expected = strings(&names).into_iter().zip(values).collect::<Vec<_>>();
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(imported, expected);
    }
}

#[cfg(test)]
#[path = "remote/stream_tests.rs"]
mod stream_tests;

/// Stream a subscription: the columns once, then per batch one `change`
/// record per entry (its signed multiplicity change; a baseline's weights are
/// multiplicities) and one `progress` record carrying the batch's entry count
/// and frontier. Each frame is flushed as it arrives; its changes remain
/// provisional until the batch's progress record. With --max-batches the
/// subscription is cancelled after that many batches and a final `result`
/// record (kind `rows`, the last delivered frontier, the total change count)
/// marks a complete stream; without it the stream runs until interrupted.
async fn subscribe(
    cx: &asupersync::Cx,
    options: RemoteOptions,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let mut client = connect(cx, &options).await?;
    client
        .select(cx, &options.database)
        .await
        .map_err(failure)?;
    stream_subscription(
        cx,
        &mut client,
        &options.statement,
        options.parameters,
        options.max_batches,
        robot,
        out,
    )
    .await?;
    let _ = client.close(cx).await;
    Ok(())
}

/// Only counters and schema width survive a callback. No baseline or delta
/// bag accumulates in the CLI, even when it spans many credit windows.
async fn stream_subscription(
    cx: &asupersync::Cx,
    client: &mut Client,
    statement: &str,
    parameters: Vec<(String, WireValue)>,
    max_batches: Option<u64>,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let sink = std::sync::Mutex::new(SubscriptionOutput {
        out,
        robot,
        width: None,
        pending_rows: 0,
        batches: 0,
        changes: 0,
        max_batches,
        failed: None,
    });
    let lock = || {
        sink.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let result = client
        .subscribe_streaming(
            cx,
            statement,
            parameters,
            |columns| lock().columns(cx, columns),
            |chunk| lock().chunk(cx, chunk),
        )
        .await;
    sink.into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .finish(result)
}

struct SubscriptionOutput<'a, W> {
    out: &'a mut W,
    robot: bool,
    width: Option<usize>,
    pending_rows: u64,
    batches: u64,
    changes: u64,
    max_batches: Option<u64>,
    failed: Option<Failure>,
}

impl<W: Write> SubscriptionOutput<'_, W> {
    fn capture<T>(&mut self, result: Result<T, Failure>) -> Result<T, ClientError> {
        result.map_err(|error| {
            self.failed.get_or_insert(error);
            ClientError::Io(std::io::ErrorKind::BrokenPipe)
        })
    }

    fn columns(&mut self, cx: &asupersync::Cx, columns: &[String]) -> Result<(), ClientError> {
        let result = (|| {
            cx.checkpoint().map_err(Failure::query)?;
            let line = if self.robot {
                format!(
                    r#"{{"v":1,"event":"columns","columns":[{}]}}"#,
                    columns
                        .iter()
                        .map(|name| fgdb_protocol::json::quote(name))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            } else {
                format!("weight | {}", columns.join(" | "))
            };
            emit(self.out, &line)?;
            self.out.flush().map_err(Failure::io)?;
            self.width = Some(columns.len());
            Ok(())
        })();
        self.capture(result)
    }

    fn chunk(
        &mut self,
        cx: &asupersync::Cx,
        chunk: fgdb_protocol::client::ChangeChunk,
    ) -> Result<bool, ClientError> {
        let result = (|| {
            cx.checkpoint().map_err(Failure::query)?;
            let rows = self
                .pending_rows
                .checked_add(chunk.entries.len() as u64)
                .ok_or_else(|| Failure::query("subscription change counter overflow"))?;
            let changes = self
                .changes
                .checked_add(rows)
                .ok_or_else(|| Failure::query("subscription change counter overflow"))?;
            let batches = self
                .batches
                .checked_add(u64::from(chunk.last))
                .ok_or_else(|| Failure::query("subscription batch counter overflow"))?;
            for (weight, row) in &chunk.entries {
                cx.checkpoint().map_err(Failure::query)?;
                if self.width != Some(row.len()) {
                    return Err(Failure::io(
                        "remote change width does not match its columns",
                    ));
                }
                let line = if self.robot {
                    format!(
                        r#"{{"v":1,"event":"change","weight":"{weight}","cells":[{}]}}"#,
                        row.iter().map(cell).collect::<Vec<_>>().join(",")
                    )
                } else {
                    format!(
                        "{weight:+} | {}",
                        row.iter().map(human).collect::<Vec<_>>().join(" | ")
                    )
                };
                emit(self.out, &line)?;
            }
            if chunk.last {
                let line = if self.robot {
                    format!(
                        r#"{{"v":1,"event":"progress","rows":{rows},"seq":{}}}"#,
                        chunk.frontier
                    )
                } else {
                    let kind = if chunk.snapshot { "baseline" } else { "delta" };
                    format!("-- {kind} at seq {} ({rows} change(s))", chunk.frontier)
                };
                emit(self.out, &line)?;
            }
            // Backpressure reaches the network before another frame is read.
            // Even an empty final chunk completes only after its flush succeeds.
            self.out.flush().map_err(Failure::io)?;
            if chunk.last {
                self.changes = changes;
                self.batches = batches;
                self.pending_rows = 0;
            } else {
                self.pending_rows = rows;
            }
            Ok(!chunk.last || self.max_batches.is_none_or(|limit| batches < limit))
        })();
        self.capture(result)
    }

    fn finish(self, result: Result<u64, ClientError>) -> Result<(), Failure> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let seq = match result {
            Ok(seq) => seq,
            Err(error @ ClientError::SubscriptionReset { last_delivered_seq }) => {
                emit(
                    self.out,
                    &subscription_reset_record(last_delivered_seq, self.robot),
                )?;
                self.out.flush().map_err(Failure::io)?;
                return Err(failure(error));
            }
            Err(error) => return Err(failure(error)),
        };
        let line = if self.robot {
            format!(
                r#"{{"v":1,"event":"result","kind":"rows","seq":{seq},"count":{}}}"#,
                self.changes
            )
        } else {
            format!("{} change(s) through seq {seq}", self.changes)
        };
        emit(self.out, &line)?;
        self.out.flush().map_err(Failure::io)
    }
}

fn subscription_reset_record(last_delivered_seq: Option<u64>, robot: bool) -> String {
    if robot {
        let seq = last_delivered_seq.map_or_else(|| "null".to_owned(), |seq| seq.to_string());
        format!(
            r#"{{"v":1,"event":"subscription_reset","resubscribe_required":true,"last_delivered_seq":{seq}}}"#
        )
    } else {
        let seq = last_delivered_seq.map_or_else(
            || "no complete baseline".to_owned(),
            |seq| format!("seq {seq}"),
        );
        format!("subscription reset after {seq}; resubscribe for a replacement baseline")
    }
}

fn human(value: &WireValue) -> String {
    let ids = |ids: &[u128]| {
        ids.iter()
            .map(u128::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    match value {
        WireValue::Null => "NULL".into(),
        WireValue::Bool(v) => v.to_string(),
        WireValue::Int(v) => v.to_string(),
        WireValue::Text(v) => v.chars().flat_map(char::escape_default).collect(),
        WireValue::Decimal(v)
        | WireValue::Date(v)
        | WireValue::LocalTime(v)
        | WireValue::Time(v)
        | WireValue::LocalDateTime(v)
        | WireValue::Duration(v) => v.clone(),
        WireValue::Float(v) => float_text(*v),
        WireValue::Timestamp(_) => cell(value),
        WireValue::Bytes(v) => format!("0x{}", hex(v)),
        WireValue::Vertex(v) => format!("vertex {v}"),
        WireValue::Edge(v) => format!("edge {v}"),
        WireValue::Path { start, steps } => {
            let mut text = format!("path({start}");
            for (edge, vertex) in steps {
                text.push_str(&format!(" -{edge}-> {vertex}"));
            }
            text.push(')');
            text
        }
        WireValue::Vertices(v) => format!("vertices({})", ids(v)),
        WireValue::Edges(v) => format!("edges({})", ids(v)),
        WireValue::List(items) => format!(
            "[{}]",
            items.iter().map(human).collect::<Vec<_>>().join(", ")
        ),
        WireValue::Map(entries) => format!(
            "{{{}}}",
            entries
                .iter()
                .map(|(key, value)| {
                    let key: String = key.chars().flat_map(char::escape_default).collect();
                    format!("{key}: {}", human(value))
                })
                .collect::<Vec<_>>()
                .join(", ")
        ),
        WireValue::Count(v) => v.to_string(),
        WireValue::WideInt(v) => v.to_string(),
        WireValue::Average {
            numerator,
            denominator,
        } => format!("{numerator}/{denominator}"),
    }
}

/// `x,y,...` as packed little-endian f32 bytes, each coordinate finite.
pub(crate) fn packed_vector(text: &str) -> Result<Vec<u8>, Failure> {
    use crate::binding_control::{BindingControl, ControlledError};
    let mut poll = || Ok::<(), std::convert::Infallible>(());
    match packed_vector_controlled(text, &mut BindingControl::new(&mut poll)) {
        Ok(bytes) => Ok(bytes),
        Err(ControlledError::Invalid(error)) => Err(error),
        Err(ControlledError::Interrupted(never)) => match never {},
    }
}

pub(crate) fn packed_vector_controlled<C>(
    text: &str,
    control: &mut crate::binding_control::BindingControl<'_, C>,
) -> Result<Vec<u8>, crate::binding_control::ControlledError<Failure, C>> {
    crate::binding_control::packed_vector(text, control)
        .map_err(|error| error.map_invalid(Failure::usage))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_read_files_require_their_own_command_and_no_competing_input() {
        let base = [
            "--addr",
            "127.0.0.1:7688",
            "--token-file",
            "token.hex",
            "--database",
            "social",
        ];
        let parse_batch = |extra: &[&str]| {
            let mut args = base.to_vec();
            args.extend(["query-batch", "--statements-file", "reads.json"]);
            args.extend_from_slice(extra);
            parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
        };
        let options = parse_batch(&[]).unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(options.statements_file, Some(PathBuf::from("reads.json")));
        assert_eq!(options.mode, ExecuteMode::Read);
        assert!(options.statement.is_empty());
        assert!(
            parse_batch(&["--tls-server-name", "db.example", "--tls-ca-file", "ca.pem"]).is_ok()
        );
        for flags in [
            vec!["RETURN 1"],
            vec!["--statements-file", "again.json"],
            vec!["--rows-file", "rows.json"],
            vec!["--csv-types", "id=int64"],
            vec!["--prepared-jsonl", "writes.jsonl"],
            vec!["--consistent-batch"],
            vec!["--param", "id=int:1"],
            vec!["--param-file", "ids=ids.json"],
            vec!["--read-mode", "buffered"],
            vec!["--read-mode", "source"],
            vec!["--if-current", "1"],
            vec!["--max-batches", "1"],
            vec!["--before", "1"],
            vec!["--stream"],
            vec!["--write-mode", "stats"],
        ] {
            assert_eq!(
                parse_batch(&flags)
                    .err()
                    .expect("competing input refused")
                    .code,
                2,
                "{flags:?}"
            );
        }
        let mut args = base.to_vec();
        args.push("query-batch");
        assert!(parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err());
        for verb in ["query", "write", "subscribe"] {
            assert!(self::options(verb, &["--statements-file", "reads.json"]).is_err());
        }
    }

    #[test]
    fn transaction_scripts_require_one_file_and_reject_unrelated_execution_flags() {
        let base = [
            "--addr",
            "127.0.0.1:7688",
            "--token-file",
            "token.hex",
            "--database",
            "social",
        ];
        let script = |extra: &[&str]| {
            let mut args = base.to_vec();
            args.extend(["transaction", "--statements-file", "steps.json"]);
            args.extend_from_slice(extra);
            parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
        };
        let options = script(&[]).unwrap_or_else(|error| panic!("{}", error.message));
        assert!(options.transaction);
        assert!(!options.read_only_transaction);
        assert!(!options.rollback_transaction);
        for flags in [vec!["--rollback"], vec!["--read-only", "--rollback"]] {
            let preview = script(&flags).unwrap_or_else(|error| panic!("{}", error.message));
            assert!(preview.rollback_transaction);
        }
        assert_eq!(options.statements_file, Some(PathBuf::from("steps.json")));
        assert_eq!(options.mode, ExecuteMode::Write);
        assert!(options.statement.is_empty());
        let read_only =
            script(&["--read-only"]).unwrap_or_else(|error| panic!("{}", error.message));
        assert!(read_only.transaction);
        assert!(read_only.read_only_transaction);
        assert_eq!(read_only.statements_file, Some(PathBuf::from("steps.json")));
        assert!(
            script(&[
                "--read-only",
                "--tls-server-name",
                "db.example",
                "--tls-ca-file",
                "ca.pem",
            ])
            .is_ok()
        );
        for verb in ["query", "write", "subscribe"] {
            assert_eq!(
                self::options(verb, &["--rollback"])
                    .err()
                    .expect("rollback preview requires a transaction")
                    .code,
                2
            );
            assert_eq!(
                self::options(verb, &["--read-only"])
                    .err()
                    .expect("read-only transaction flag has one owner")
                    .code,
                2
            );
        }
        assert!(script(&["--tls-server-name", "db.example", "--tls-ca-file", "ca.pem"]).is_ok());
        for flags in [
            vec!["RETURN 1"],
            vec!["--statements-file", "again.json"],
            vec!["--read-only", "--read-only"],
            vec!["--rollback", "--rollback"],
            vec!["--rows-file", "rows.json"],
            vec!["--csv-types", "id=int64"],
            vec!["--prepared-jsonl", "writes.jsonl"],
            vec!["--consistent-batch"],
            vec!["--prepared-batch"],
            vec!["--param", "id=int:1"],
            vec!["--param-file", "ids=ids.json"],
            vec!["--read-mode", "buffered"],
            vec!["--read-mode", "source"],
            vec!["--if-current", "1"],
            vec!["--max-batches", "1"],
            vec!["--before", "1"],
            vec!["--after", "1"],
            vec!["--stream"],
            vec!["--write-mode", "stats"],
        ] {
            assert_eq!(
                script(&flags).err().expect("unrelated input refused").code,
                2,
                "{flags:?}"
            );
        }
        let mut args = base.to_vec();
        args.push("transaction");
        assert!(parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn subscription_reset_is_a_terminal_with_an_optional_complete_checkpoint() {
        assert_eq!(
            subscription_reset_record(None, true),
            r#"{"v":1,"event":"subscription_reset","resubscribe_required":true,"last_delivered_seq":null}"#
        );
        assert_eq!(
            subscription_reset_record(Some(42), true),
            r#"{"v":1,"event":"subscription_reset","resubscribe_required":true,"last_delivered_seq":42}"#
        );
        assert!(subscription_reset_record(None, false).contains("no complete baseline"));
        assert_eq!(
            failure(ClientError::SubscriptionReset {
                last_delivered_seq: Some(42)
            })
            .code,
            5
        );
    }

    fn options(verb: &str, flags: &[&str]) -> Result<RemoteOptions, Failure> {
        let mut args = vec![
            "--addr",
            "127.0.0.1:7688",
            "--token-file",
            "token.hex",
            "--database",
            "social",
            verb,
            "MATCH (n) RETURN n",
        ];
        args.extend_from_slice(flags);
        parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn tls_requires_one_explicit_name_and_trust_file_for_every_remote_mode() {
        for verb in ["query", "write", "subscribe"] {
            let plain = options(verb, &[]).unwrap_or_else(|error| panic!("{}", error.message));
            assert!(plain.tls.is_none());
            let encrypted = options(
                verb,
                &[
                    "--tls-server-name",
                    "db.example.test",
                    "--tls-ca-file",
                    "ca.pem",
                ],
            )
            .unwrap_or_else(|error| panic!("{}", error.message));
            let tls = encrypted.tls.expect("explicit encrypted connection");
            assert_eq!(tls.server_name, "db.example.test");
            assert_eq!(tls.ca_file, PathBuf::from("ca.pem"));
            for flags in [
                vec!["--tls-server-name", "db.example.test"],
                vec!["--tls-ca-file", "ca.pem"],
                vec!["--tls-server-name", "", "--tls-ca-file", "ca.pem"],
                vec!["--tls-server-name", "db example", "--tls-ca-file", "ca.pem"],
                vec![
                    "--tls-server-name",
                    "db.example.test",
                    "--tls-ca-file",
                    "ca.pem",
                    "--tls-ca-file",
                    "other.pem",
                ],
                vec!["--tls-insecure"],
            ] {
                let failure = options(verb, &flags)
                    .err()
                    .expect("invalid TLS flags refuse");
                assert_eq!(failure.code, 2);
            }
        }
    }

    #[test]
    fn websocket_transport_is_explicit_and_validates_host_before_credentials() {
        for verb in ["query", "write", "subscribe"] {
            assert!(options(verb, &[]).unwrap().websocket.is_none());
            let native = options(verb, &["--websocket"]).unwrap();
            assert_eq!(native.websocket.unwrap().authority(), "127.0.0.1:7688");
            assert!(native.tls.is_none());
            let encrypted = options(
                verb,
                &[
                    "--websocket",
                    "--websocket-host",
                    "graph.example:8443",
                    "--tls-server-name",
                    "graph.example",
                    "--tls-ca-file",
                    "ca.pem",
                ],
            )
            .unwrap();
            assert_eq!(
                encrypted.websocket.unwrap().authority(),
                "graph.example:8443"
            );
            assert_eq!(encrypted.tls.unwrap().server_name, "graph.example");
            for flags in [
                vec!["--websocket", "--websocket"],
                vec!["--websocket-host", "graph.example"],
                vec!["--websocket", "--websocket-host", ""],
                vec!["--websocket", "--websocket-host", "ws://graph.example"],
                vec!["--websocket", "--websocket-host", "graph.example/v1/fgp"],
                vec!["--websocket", "--websocket-host", "user@graph.example"],
                vec!["--websocket", "--websocket-host", "graph.example?token=x"],
                vec!["--websocket", "--websocket-host", "graph.example:65536"],
                vec![
                    "--websocket",
                    "--websocket-host",
                    "graph.example\r\nOrigin: bad",
                ],
                vec![
                    "--websocket",
                    "--websocket-host",
                    "graph.example",
                    "--websocket-host",
                    "other.example",
                ],
            ] {
                assert_eq!(
                    options(verb, &flags)
                        .err()
                        .expect("invalid WebSocket options")
                        .code,
                    2
                );
            }
        }
        let ipv6 = options("query", &["--websocket", "--websocket-host", "[::1]:8789"]).unwrap();
        assert_eq!(ipv6.websocket.unwrap().authority(), "[::1]:8789");
    }

    #[test]
    fn http2_transport_is_explicit_exclusive_and_validates_authority() {
        for verb in ["query", "write", "subscribe"] {
            assert!(options(verb, &[]).unwrap().http2.is_none());
            let cleartext = options(verb, &["--http2"]).unwrap();
            assert_eq!(cleartext.http2.unwrap().authority(), "127.0.0.1:7688");
            assert!(cleartext.websocket.is_none());
            assert!(cleartext.tls.is_none());
            let encrypted = options(
                verb,
                &[
                    "--http2",
                    "--http2-host",
                    "graph.example:8443",
                    "--tls-server-name",
                    "graph.example",
                    "--tls-ca-file",
                    "ca.pem",
                ],
            )
            .unwrap();
            assert_eq!(encrypted.http2.unwrap().authority(), "graph.example:8443");
            assert_eq!(encrypted.tls.unwrap().server_name, "graph.example");
            for flags in [
                vec!["--http2", "--http2"],
                vec!["--http2", "--websocket"],
                vec!["--websocket", "--http2"],
                vec!["--http2-host", "graph.example"],
                vec!["--http2", "--websocket-host", "graph.example"],
                vec!["--websocket", "--http2-host", "graph.example"],
                vec!["--http2", "--http2-host"],
                vec!["--http2", "--http2-host", ""],
                vec!["--http2", "--http2-host", "https://graph.example"],
                vec!["--http2", "--http2-host", "graph.example/v1/fgp"],
                vec!["--http2", "--http2-host", "user@graph.example"],
                vec!["--http2", "--http2-host", "graph.example?token=x"],
                vec!["--http2", "--http2-host", "graph.example:65536"],
                vec!["--http2", "--http2-host", "graph.example:0"],
                vec![
                    "--http2",
                    "--http2-host",
                    "graph.example",
                    "--http2-host",
                    "other",
                ],
            ] {
                assert_eq!(
                    options(verb, &flags)
                        .err()
                        .expect("invalid HTTP/2 options")
                        .code,
                    2,
                    "{flags:?}"
                );
            }
        }
        let ipv6 = options("query", &["--http2", "--http2-host", "[::1]:8791"]).unwrap();
        assert_eq!(ipv6.http2.unwrap().authority(), "[::1]:8791");
    }

    #[test]
    fn prepared_batches_require_one_buffered_query_argument_file() {
        for flags in [
            vec!["--prepared-batch", "--rows-file", "rows.json"],
            vec![
                "--rows-file",
                "rows.csv",
                "--csv-types",
                "name=text",
                "--prepared-batch",
            ],
            vec![
                "--prepared-batch",
                "--rows-file",
                "rows.json",
                "--read-mode",
                "buffered",
            ],
        ] {
            let parsed =
                options("query", &flags).unwrap_or_else(|error| panic!("{}", error.message));
            assert!(parsed.prepared_batch);
            assert!(!parsed.consistent_batch);
            assert_eq!(parsed.mode, ExecuteMode::Read);
        }
        assert!(
            !options("query", &["--rows-file", "rows.json"])
                .unwrap_or_else(|error| panic!("{}", error.message))
                .prepared_batch
        );
        for (verb, flags) in [
            ("query", vec!["--prepared-batch"]),
            (
                "write",
                vec!["--prepared-batch", "--rows-file", "rows.json"],
            ),
            (
                "subscribe",
                vec!["--prepared-batch", "--rows-file", "rows.json"],
            ),
            (
                "query",
                vec![
                    "--prepared-batch",
                    "--rows-file",
                    "rows.json",
                    "--read-mode",
                    "source",
                ],
            ),
            (
                "query",
                vec![
                    "--prepared-batch",
                    "--rows-file",
                    "rows.json",
                    "--read-mode",
                    "ordered",
                ],
            ),
            (
                "query",
                vec![
                    "--prepared-batch",
                    "--prepared-batch",
                    "--rows-file",
                    "rows.json",
                ],
            ),
            (
                "query",
                vec![
                    "--prepared-batch",
                    "--consistent-batch",
                    "--rows-file",
                    "rows.json",
                ],
            ),
            (
                "query",
                vec![
                    "--prepared-batch",
                    "--rows-file",
                    "rows.json",
                    "--param",
                    "name=text:Ada",
                ],
            ),
            (
                "query",
                vec![
                    "--prepared-batch",
                    "--rows-file",
                    "rows.json",
                    "--statements-file",
                    "reads.json",
                ],
            ),
        ] {
            assert_eq!(
                options(verb, &flags)
                    .err()
                    .expect("invalid prepared batch flags")
                    .code,
                2
            );
        }
    }

    #[test]
    fn consistent_batches_require_an_explicit_buffered_query_argument_file() {
        for flags in [
            vec!["--consistent-batch", "--rows-file", "rows.json"],
            vec![
                "--rows-file",
                "rows.csv",
                "--csv-types",
                "name=text",
                "--consistent-batch",
            ],
            vec![
                "--consistent-batch",
                "--rows-file",
                "rows.json",
                "--read-mode",
                "buffered",
            ],
        ] {
            let parsed =
                options("query", &flags).unwrap_or_else(|error| panic!("{}", error.message));
            assert!(parsed.consistent_batch);
            assert_eq!(parsed.mode, ExecuteMode::Read);
        }
        assert!(
            !options("query", &["--rows-file", "rows.json"])
                .unwrap_or_else(|error| panic!("{}", error.message))
                .consistent_batch
        );
        for (verb, flags) in [
            ("query", vec!["--consistent-batch"]),
            (
                "write",
                vec!["--consistent-batch", "--rows-file", "rows.json"],
            ),
            (
                "subscribe",
                vec!["--consistent-batch", "--rows-file", "rows.json"],
            ),
            (
                "query",
                vec![
                    "--consistent-batch",
                    "--rows-file",
                    "rows.json",
                    "--read-mode",
                    "source",
                ],
            ),
            (
                "query",
                vec![
                    "--consistent-batch",
                    "--rows-file",
                    "rows.json",
                    "--read-mode",
                    "ordered",
                ],
            ),
            (
                "query",
                vec![
                    "--consistent-batch",
                    "--consistent-batch",
                    "--rows-file",
                    "rows.json",
                ],
            ),
        ] {
            assert_eq!(
                options(verb, &flags)
                    .err()
                    .expect("invalid batch flags")
                    .code,
                2
            );
        }
    }

    #[test]
    fn tls_trust_configuration_fails_closed_before_connecting() {
        for pem in [
            Vec::new(),
            b"not a certificate".to_vec(),
            vec![b'x'; MAX_TLS_CA_BYTES + 1],
        ] {
            let error =
                tls_connector(&pem, b"fgp/1").expect_err("untrusted configuration must refuse");
            assert_eq!(error.code, 4);
        }
    }

    #[test]
    fn remote_json_parameters_accept_nested_objects_without_coercion() {
        let value =
            parameter(r#"json:{"name":"Ada","nested":{"active":true},"scores":[2,null,3.5]}"#)
                .unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(
            value,
            WireValue::Map(vec![
                ("name".into(), WireValue::Text("Ada".into())),
                (
                    "nested".into(),
                    WireValue::Map(vec![("active".into(), WireValue::Bool(true))])
                ),
                (
                    "scores".into(),
                    WireValue::List(vec![
                        WireValue::Int(2),
                        WireValue::Null,
                        WireValue::Float(3.5)
                    ])
                ),
            ])
        );
        assert!(parameter("json:42").is_err());
        assert!(parameter(r#"json:{"a":1,"a":2}"#).is_err());
    }
}
