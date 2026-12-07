//! Bolt connection framing: version negotiation, chunked message transport,
//! and the typed request and response messages of Bolt 5.0 through 5.4.

use crate::packstream::{self, DecodeError, Value, get};

/// The four bytes a Bolt client sends before its version proposals.
pub const MAGIC: [u8; 4] = [0x60, 0x60, 0xB0, 0x17];

/// A negotiated protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

impl Version {
    pub const V5_0: Self = Self { major: 5, minor: 0 };
    pub const V5_1: Self = Self { major: 5, minor: 1 };

    pub const V5_2: Self = Self { major: 5, minor: 2 };
    pub const V5_3: Self = Self { major: 5, minor: 3 };
    pub const V5_4: Self = Self { major: 5, minor: 4 };

    /// The four response bytes that accept this version.
    #[must_use]
    pub fn response(self) -> [u8; 4] {
        [0, 0, self.minor, self.major]
    }
}

/// Advertise the preferred version first in a manifest offer.
pub const SUPPORTED: [Version; 5] = [
    Version::V5_4, Version::V5_3, Version::V5_2, Version::V5_1, Version::V5_0,
];

/// Selector for handshake manifest version 1 (independent of the Bolt message version).
pub const MANIFEST_V1: [u8; 4] = [0, 0, 1, 0xff];

/// The first negotiation method shared by the client and server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handshake {
    Direct(Version),
    ManifestV1,
}

fn direct_version(proposal: &[u8; 4]) -> Option<Version> {
    let [reserved, range, minor, major] = *proposal;
    if reserved != 0 {
        return None;
    }
    let lowest = minor.checked_sub(range)?;
    SUPPORTED
        .iter()
        .copied()
        .filter(|v| v.major == major && (lowest..=minor).contains(&v.minor))
        .max()
}

/// Select a direct protocol version for callers implementing the original handshake.
#[must_use]
pub fn negotiate(proposals: &[u8; 16]) -> Option<Version> {
    proposals.as_chunks::<4>().0.iter().find_map(direct_version)
}

impl Handshake {
    /// Honor proposal order, including an exact manifest selector.
    #[must_use]
    pub fn select(proposals: &[u8; 16]) -> Option<Self> {
        proposals.as_chunks::<4>().0.iter().find_map(|proposal| {
            if *proposal == MANIFEST_V1 {
                Some(Self::ManifestV1)
            } else {
                direct_version(proposal).map(Self::Direct)
            }
        })
    }

    /// Encode the entire server offer. The manifest advertises only implemented
    /// message versions and currently offers no capability extensions.
    pub fn write_offer(self, out: &mut Vec<u8>) {
        match self {
            Self::Direct(version) => out.extend_from_slice(&version.response()),
            Self::ManifestV1 => {
                const { assert!(SUPPORTED.len() < 128) }
                out.extend_from_slice(&MANIFEST_V1);
                out.push(SUPPORTED.len() as u8);
                for version in SUPPORTED {
                    out.extend_from_slice(&version.response());
                }
                out.push(0);
            }
        }
    }
}

/// An exact version followed by a capability VarInt of at most ten bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestSelection {
    Incomplete,
    Selected(Version),
    Invalid,
}

impl ManifestSelection {
    pub const MAX_BYTES: usize = 4 + 10;

    /// Decode just the selection, excluding any following chunk-framed messages.
    /// An unsupported bit is terminal as soon as it arrives. Accept a zero
    /// encoded with continuation groups within the unsigned 64-bit wire bound.
    pub fn decode(bytes: &[u8]) -> Self {
        let Some((version_bytes, caps)) = bytes.split_first_chunk::<4>() else {
            return Self::Incomplete;
        };
        let Some(version) = SUPPORTED.iter().find(|v| v.response() == *version_bytes) else {
            return Self::Invalid;
        };
        for (i, byte) in caps.iter().copied().enumerate() {
            match byte {
                0 if i + 1 == caps.len() && i < 10 => return Self::Selected(*version),
                0x80 if i < 9 => {}
                _ => return Self::Invalid,
            }
        }
        Self::Incomplete
    }
}

/// Largest payload of one chunk.
pub const MAX_CHUNK: usize = 0xFFFF;

/// Append `message` as chunks of at most [`MAX_CHUNK`] bytes and the
/// zero-length chunk that ends it.
pub fn frame(message: &[u8], out: &mut Vec<u8>) {
    for chunk in message.chunks(MAX_CHUNK) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&[0, 0]);
}

/// Reassembles messages from received bytes. A zero chunk with no data
/// before it is a keep-alive (NOOP) and yields nothing.
/// An oversized chunk header permanently fails this decoder, before waiting
/// for its payload. Further input is ignored; create a new decoder only for
/// a new connection. Callers must bound individual pushes and drain messages
/// between reads; the message limit is not a cap on a caller's pipelined input.
#[derive(Debug)]
pub struct Dechunker {
    pending: Vec<u8>,
    head: usize,
    message: Vec<u8>,
    max_message: usize,
    failed: bool,
}

/// A message larger than the bound the server accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageTooLarge {
    pub limit: usize,
}

impl Dechunker {
    #[must_use]
    pub fn new(max_message: usize) -> Self {
        Self {
            pending: Vec::new(),
            head: 0,
            message: Vec::new(),
            max_message,
            failed: false,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.failed {
            return;
        }
        // Retire a consumed prefix only when at least as many bytes were
        // consumed as must be moved. Pipelined message pulls never move the
        // remaining tail, and compaction work is amortized over consumed input.
        if self.head == self.pending.len() {
            self.pending.clear();
            self.head = 0;
        } else if self.head >= self.pending.len() - self.head {
            self.pending.drain(..self.head);
            self.head = 0;
        }
        self.pending.extend_from_slice(bytes);
    }

    /// The next complete message, if the received bytes hold one.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, MessageTooLarge> {
        if self.failed {
            return Err(MessageTooLarge {
                limit: self.max_message,
            });
        }
        loop {
            let available = &self.pending[self.head..];
            let Some(header) = available.get(..2) else {
                if self.head == self.pending.len() {
                    self.pending.clear();
                    self.head = 0;
                }
                return Ok(None);
            };
            let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if len == 0 {
                self.head += 2;
                if self.message.is_empty() {
                    continue;
                }
                return Ok(Some(core::mem::take(&mut self.message)));
            }
            // The length itself proves refusal. Do not retain/read a body
            // that cannot be admitted, or resynchronize onto a later request.
            if len > self.max_message.saturating_sub(self.message.len()) {
                self.failed = true;
                self.pending = Vec::new();
                self.message = Vec::new();
                self.head = 0;
                return Err(MessageTooLarge {
                    limit: self.max_message,
                });
            }
            let Some(chunk) = available.get(2..2 + len) else {
                return Ok(None);
            };
            self.message.extend_from_slice(chunk);
            self.head += 2 + len;
        }
    }
}

pub type Map = Vec<(String, Value)>;

/// A client request of the negotiated Bolt version.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    Hello {
        extra: Map,
    },
    Logon {
        auth: Map,
    },
    Logoff,
    Telemetry { api: i64 },
    Goodbye,
    Reset,
    Run {
        query: String,
        parameters: Map,
        extra: Map,
    },
    Begin {
        extra: Map,
    },
    Commit,
    Rollback,
    Discard {
        n: i64,
        qid: i64,
    },
    Pull {
        n: i64,
        qid: i64,
    },
    Route {
        routing: Map,
        bookmarks: Vec<String>,
        extra: Map,
    },
}

impl Request {
    /// The message name, for logs and refusals.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "HELLO",
            Self::Logon { .. } => "LOGON",
            Self::Logoff => "LOGOFF",
            Self::Telemetry { .. } => "TELEMETRY",
            Self::Goodbye => "GOODBYE",
            Self::Reset => "RESET",
            Self::Run { .. } => "RUN",
            Self::Begin { .. } => "BEGIN",
            Self::Commit => "COMMIT",
            Self::Rollback => "ROLLBACK",
            Self::Discard { .. } => "DISCARD",
            Self::Pull { .. } => "PULL",
            Self::Route { .. } => "ROUTE",
        }
    }
}

/// Why a message is not a request this protocol version defines.
#[derive(Clone, Debug, PartialEq)]
pub enum RequestError {
    Decode(DecodeError),
    /// Not a structure.
    NotAMessage,
    /// A structure tag this version has no request for.
    UnknownTag(u8),
    /// A known request with the wrong fields.
    Malformed(&'static str),
}

impl core::fmt::Display for RequestError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Decode(error) => error.fmt(f),
            Self::NotAMessage => f.write_str("a Bolt message must be a structure"),
            Self::UnknownTag(tag) => write!(f, "unsupported Bolt message 0x{tag:02X}"),
            Self::Malformed(what) => write!(f, "malformed {what} message"),
        }
    }
}
impl core::error::Error for RequestError {}

fn map(value: Value, what: &'static str) -> Result<Map, RequestError> {
    match value {
        // PackStream checks unique keys for every dictionary, including nested
        // ones, under one shared budget. Do not build the same index twice.
        Value::Map(entries) => Ok(entries),
        _ => Err(RequestError::Malformed(what)),
    }
}

/// `n` is mandatory; only an absent `qid` defaults to the last query.
/// Wrongly typed values must not become -1: consuming a queued autocommit
/// result can execute a write, even when no records are requested back.
fn stream_window(extra: &Map, what: &'static str) -> Result<(i64, i64), RequestError> {
    let n = match get(extra, "n") {
        Some(Value::Int(n)) if *n == -1 || *n > 0 => *n,
        _ => return Err(RequestError::Malformed(what)),
    };
    let qid = match get(extra, "qid") {
        None => -1,
        Some(Value::Int(qid)) if *qid >= -1 => *qid,
        _ => return Err(RequestError::Malformed(what)),
    };
    Ok((n, qid))
}

/// Decode one dechunked Bolt 5.0 message.
pub fn decode_request(message: &[u8]) -> Result<Request, RequestError> {
    decode_request_for(Version::V5_0, message)
}

/// Decode one dechunked message using the negotiated protocol grammar.
pub fn decode_request_for(version: Version, message: &[u8]) -> Result<Request, RequestError> {
    let Value::Struct { tag, fields } =
        packstream::decode(message).map_err(RequestError::Decode)?
    else {
        return Err(RequestError::NotAMessage);
    };
    // Bolt 5 requires explicit stream windows, unlike the older PULL_ALL
    // dialect. Check complete structure arity before interpreting effects;
    // in particular COMMIT/ROLLBACK/RESET may not hide ignored extra fields.
    let (name, arity) = match tag {
        0x01 => ("HELLO", 1),
        0x6A if (Version::V5_1..=Version::V5_4).contains(&version) => ("LOGON", 1),
        0x6B if (Version::V5_1..=Version::V5_4).contains(&version) => ("LOGOFF", 0),
        0x54 if version == Version::V5_4 => ("TELEMETRY", 1),
        0x02 => ("GOODBYE", 0),
        0x0F => ("RESET", 0),
        0x10 => ("RUN", 3),
        0x11 => ("BEGIN", 1),
        0x12 => ("COMMIT", 0),
        0x13 => ("ROLLBACK", 0),
        0x2F => ("DISCARD", 1),
        0x3F => ("PULL", 1),
        0x66 => ("ROUTE", 3),
        other => return Err(RequestError::UnknownTag(other)),
    };
    if fields.len() != arity {
        return Err(RequestError::Malformed(name));
    }
    let mut fields = fields.into_iter();
    let mut next = || fields.next();
    let request = match tag {
        0x01 => Request::Hello {
            extra: map(next().ok_or(RequestError::Malformed("HELLO"))?, "HELLO")?,
        },
        0x6A => Request::Logon {
            auth: map(next().ok_or(RequestError::Malformed("LOGON"))?, "LOGON")?,
        },
        0x6B => Request::Logoff,
        0x54 => {
            let Some(Value::Int(api)) = next() else {
                return Err(RequestError::Malformed("TELEMETRY"));
            };
            Request::Telemetry { api }
        }
        0x02 => Request::Goodbye,
        0x0F => Request::Reset,
        0x10 => {
            let Some(Value::String(query)) = next() else {
                return Err(RequestError::Malformed("RUN"));
            };
            let parameters = map(next().ok_or(RequestError::Malformed("RUN"))?, "RUN")?;
            let extra = map(next().ok_or(RequestError::Malformed("RUN"))?, "RUN")?;
            Request::Run {
                query,
                parameters,
                extra,
            }
        }
        0x11 => Request::Begin {
            extra: map(next().ok_or(RequestError::Malformed("BEGIN"))?, "BEGIN")?,
        },
        0x12 => Request::Commit,
        0x13 => Request::Rollback,
        0x2F | 0x3F => {
            let extra = map(next().ok_or(RequestError::Malformed(name))?, name)?;
            let (n, qid) = stream_window(&extra, name)?;
            if tag == 0x2F {
                Request::Discard { n, qid }
            } else {
                Request::Pull { n, qid }
            }
        }
        0x66 => {
            let routing = map(next().ok_or(RequestError::Malformed("ROUTE"))?, "ROUTE")?;
            let bookmarks = match next() {
                Some(Value::List(items)) => items
                    .into_iter()
                    .map(|item| match item {
                        Value::String(text) => Ok(text),
                        _ => Err(RequestError::Malformed("ROUTE")),
                    })
                    .collect::<Result<_, _>>()?,
                _ => return Err(RequestError::Malformed("ROUTE")),
            };
            let extra = map(next().ok_or(RequestError::Malformed("ROUTE"))?, "ROUTE")?;
            Request::Route {
                routing,
                bookmarks,
                extra,
            }
        }
        other => return Err(RequestError::UnknownTag(other)),
    };
    Ok(request)
}

/// A server response.
#[derive(Clone, Debug, PartialEq)]
pub enum Response {
    Success(Map),
    Record(Vec<Value>),
    Ignored,
    Failure { code: String, message: String },
}

impl Response {
    /// The response as one framed message.
    pub fn frame(&self, out: &mut Vec<u8>) {
        // Leave room for the first chunk header. Most rows fit in one chunk
        // and can be encoded directly into their final wire position.
        let header = out.len();
        out.extend_from_slice(&[0, 0]);
        let payload = out.len();
        match self {
            Self::Success(metadata) => {
                out.extend_from_slice(&[0xB1, 0x70]);
                packstream::encode_map(metadata, out);
            }
            Self::Record(values) => {
                out.extend_from_slice(&[0xB1, 0x71]);
                packstream::encode_list(values, out);
            }
            Self::Ignored => out.extend_from_slice(&[0xB0, 0x7E]),
            Self::Failure { code, message } => {
                out.extend_from_slice(&[0xB1, 0x7F, 0xA2]);
                for (key, value) in [("code", code), ("message", message)] {
                    packstream::encode_string(key, out);
                    packstream::encode_string(value, out);
                }
            }
        }
        let len = out.len() - payload;
        let chunks = len.div_ceil(MAX_CHUNK);
        // Open the remaining header slots back-to-front so overlapping moves
        // preserve all unread bytes and earlier pipelined messages.
        out.resize(out.len() + 2 * (chunks - 1), 0);
        for index in (1..chunks).rev() {
            let start = index * MAX_CHUNK;
            let size = (len - start).min(MAX_CHUNK);
            let dest = payload + start + 2 * index;
            out.copy_within(payload + start..payload + start + size, dest);
            out[dest - 2..dest].copy_from_slice(&(size as u16).to_be_bytes());
        }
        out[header..payload].copy_from_slice(&(len.min(MAX_CHUNK) as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0]);
    }
}

/// Bolt 5.0 graph and temporal structures.
pub mod structure {
    use super::Value;

    /// `Node{id, labels, properties, element_id}` (tag `N`).
    #[must_use]
    pub fn node(
        id: i64,
        labels: Vec<String>,
        properties: Vec<(String, Value)>,
        element_id: String,
    ) -> Value {
        Value::Struct {
            tag: 0x4E,
            fields: vec![
                Value::Int(id),
                Value::List(labels.into_iter().map(Value::String).collect()),
                Value::Map(properties),
                Value::String(element_id),
            ],
        }
    }

    /// `Relationship{id, start, end, type, properties, element_id,
    /// start_element_id, end_element_id}` (tag `R`). The element identity
    /// array is ordered relationship, start node, end node.
    #[must_use]
    pub fn relationship(
        id: i64,
        start: i64,
        end: i64,
        kind: String,
        properties: Vec<(String, Value)>,
        element_ids: [String; 3],
    ) -> Value {
        let [element_id, start_element_id, end_element_id] = element_ids;
        Value::Struct {
            tag: 0x52,
            fields: vec![
                Value::Int(id),
                Value::Int(start),
                Value::Int(end),
                Value::String(kind),
                Value::Map(properties),
                Value::String(element_id),
                Value::String(start_element_id),
                Value::String(end_element_id),
            ],
        }
    }

    /// A path's `UnboundRelationship{id, type, properties, element_id}`
    /// (tag `r`); its endpoints are supplied by the path's traversal indices.
    #[must_use]
    pub fn unbound_relationship(
        id: i64,
        kind: String,
        properties: Vec<(String, Value)>,
        element_id: String,
    ) -> Value {
        Value::Struct {
            tag: 0x72,
            fields: vec![
                Value::Int(id),
                Value::String(kind),
                Value::Map(properties),
                Value::String(element_id),
            ],
        }
    }

    /// `Path{nodes, relationships, indices}` (tag `P`). The first node is
    /// the start; indices alternate signed one-based relationship positions
    /// and nonnegative zero-based node positions.
    #[must_use]
    pub fn path(nodes: Vec<Value>, relationships: Vec<Value>, indices: Vec<i64>) -> Value {
        Value::Struct {
            tag: 0x50,
            fields: vec![
                Value::List(nodes),
                Value::List(relationships),
                Value::List(indices.into_iter().map(Value::Int).collect()),
            ],
        }
    }

    /// `DateTime{seconds, nanoseconds, tz_offset_seconds}` (tag `I`):
    /// seconds and nanoseconds since the Unix epoch in UTC.
    #[must_use]
    pub fn date_time(seconds: i64, nanoseconds: i64, offset_seconds: i64) -> Value {
        Value::Struct {
            tag: 0x49,
            fields: vec![
                Value::Int(seconds),
                Value::Int(nanoseconds),
                Value::Int(offset_seconds),
            ],
        }
    }

    /// `DateTimeZoneId{seconds, nanoseconds, tz_id}` (tag `i`).
    #[must_use]
    pub fn date_time_zone(seconds: i64, nanoseconds: i64, zone: String) -> Value {
        Value::Struct {
            tag: 0x69,
            fields: vec![
                Value::Int(seconds),
                Value::Int(nanoseconds),
                Value::String(zone),
            ],
        }
    }

    /// `Date{days}` (tag `D`): days since the Unix epoch.
    #[must_use]
    pub fn date(days: i64) -> Value {
        Value::Struct {
            tag: DATE,
            fields: vec![Value::Int(days)],
        }
    }

    /// `LocalTime{nanoseconds}` (tag `t`): nanoseconds since midnight.
    #[must_use]
    pub fn local_time(nanoseconds: i64) -> Value {
        Value::Struct {
            tag: LOCAL_TIME,
            fields: vec![Value::Int(nanoseconds)],
        }
    }

    /// `Time{nanoseconds, tz_offset_seconds}` (tag `T`): local nanoseconds
    /// since midnight and the offset east of UTC.
    #[must_use]
    pub fn time(nanoseconds: i64, offset_seconds: i64) -> Value {
        Value::Struct {
            tag: TIME,
            fields: vec![Value::Int(nanoseconds), Value::Int(offset_seconds)],
        }
    }

    /// `LocalDateTime{seconds, nanoseconds}` (tag `d`): the wall-clock
    /// seconds since 1970-01-01T00:00 and the fraction of that second.
    #[must_use]
    pub fn local_date_time(seconds: i64, nanoseconds: i64) -> Value {
        Value::Struct {
            tag: LOCAL_DATE_TIME,
            fields: vec![Value::Int(seconds), Value::Int(nanoseconds)],
        }
    }

    /// `Duration{months, days, seconds, nanoseconds}` (tag `E`), the
    /// nanoseconds 0-999999999.
    #[must_use]
    pub fn duration(months: i64, days: i64, seconds: i64, nanoseconds: i64) -> Value {
        Value::Struct {
            tag: DURATION,
            fields: vec![
                Value::Int(months),
                Value::Int(days),
                Value::Int(seconds),
                Value::Int(nanoseconds),
            ],
        }
    }

    pub const DURATION: u8 = 0x45;
    pub const DATE: u8 = 0x44;
    pub const DATE_TIME: u8 = 0x49;
    pub const DATE_TIME_ZONE_ID: u8 = 0x69;
    pub const LOCAL_TIME: u8 = 0x74;
    pub const TIME: u8 = 0x54;
    pub const LOCAL_DATE_TIME: u8 = 0x64;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_fields(tag: u8, fields: Vec<Value>) -> Result<Request, RequestError> {
        let mut bytes = Vec::new();
        packstream::encode(&Value::Struct { tag, fields }, &mut bytes);
        decode_request(&bytes)
    }

    #[test]
    fn oversized_headers_refuse_without_waiting_for_their_bodies() {
        for split in 0..=2 {
            let header = [0, 5];
            let mut decoder = Dechunker::new(4);
            decoder.push(&header[..split]);
            if split < 2 {
                assert_eq!(decoder.next_message(), Ok(None));
                decoder.push(&header[split..]);
            }
            assert_eq!(decoder.next_message(), Err(MessageTooLarge { limit: 4 }));
        }
        let mut zero = Dechunker::new(0);
        zero.push(&[0, 0, 0, 0]);
        assert_eq!(zero.next_message(), Ok(None));
        zero.push(&[0, 1]);
        assert_eq!(zero.next_message(), Err(MessageTooLarge { limit: 0 }));
    }

    #[test]
    fn cumulative_chunk_limit_refuses_at_the_next_header() {
        let mut decoder = Dechunker::new(5);
        decoder.push(&[0, 3, b'a', b'b', b'c']);
        assert_eq!(decoder.next_message(), Ok(None));
        assert_eq!(decoder.message, b"abc");
        decoder.push(&[0, 3]);
        assert_eq!(decoder.next_message(), Err(MessageTooLarge { limit: 5 }));
    }

    #[test]
    fn framing_failure_releases_buffers_and_never_resynchronizes() {
        let mut decoder = Dechunker::new(2);
        let mut input = vec![0, 2, b'a', b'b', 0, 1];
        frame(b"later", &mut input);
        decoder.push(&input);
        assert_eq!(decoder.next_message(), Err(MessageTooLarge { limit: 2 }));
        assert_eq!(decoder.pending.capacity(), 0);
        assert_eq!(decoder.message.capacity(), 0);
        assert_eq!(decoder.head, 0);
        let mut valid = Vec::new();
        frame(b"ok", &mut valid);
        for _ in 0..3 {
            decoder.push(&valid);
            assert_eq!(decoder.pending.capacity(), 0);
            assert_eq!(decoder.next_message(), Err(MessageTooLarge { limit: 2 }));
        }
    }

    #[test]
    fn pipelined_messages_advance_without_relocating_the_remaining_tail() {
        let mut wire = Vec::new();
        for value in 0..1000_u32 {
            frame(&value.to_be_bytes(), &mut wire);
        }
        let mut decoder = Dechunker::new(4);
        decoder.push(&wire);
        for value in 0..1000_u32 {
            assert_eq!(
                decoder.next_message(),
                Ok(Some(value.to_be_bytes().to_vec()))
            );
            // The accepted prefix is a cursor, not drain(..prefix) per result.
            // This is a structural law, not a throughput benchmark claim.
            assert_eq!(decoder.pending.len(), wire.len());
            assert_eq!(decoder.head, (value as usize + 1) * 8);
        }
        assert_eq!(decoder.next_message(), Ok(None));
        assert!(decoder.pending.is_empty());
        assert_eq!(decoder.head, 0);
    }

    #[test]
    fn compaction_preserves_partial_headers_and_unconsumed_pipeline_tail() {
        let mut first = Vec::new();
        frame(b"abc", &mut first);
        let mut second = Vec::new();
        frame(b"12345", &mut second);
        for split in 0..second.len() {
            let mut decoder = Dechunker::new(5);
            decoder.push(&first);
            decoder.push(&second[..split]);
            assert_eq!(decoder.next_message(), Ok(Some(b"abc".to_vec())));
            assert_eq!(decoder.next_message(), Ok(None));
            decoder.push(&second[split..]);
            assert_eq!(decoder.next_message(), Ok(Some(b"12345".to_vec())));
            assert_eq!(decoder.next_message(), Ok(None));
        }
        let mut pipeline = first.clone();
        pipeline.extend_from_slice(&second);
        pipeline.extend_from_slice(&second);
        let mut decoder = Dechunker::new(5);
        decoder.push(&pipeline);
        assert_eq!(decoder.next_message(), Ok(Some(b"abc".to_vec())));
        let head = decoder.head;
        decoder.push(&[0, 0]);
        // More tail than consumed prefix: push must not compact yet.
        assert_eq!(decoder.head, head);
        assert_eq!(decoder.next_message(), Ok(Some(b"12345".to_vec())));
        assert_eq!(decoder.next_message(), Ok(Some(b"12345".to_vec())));
        assert_eq!(decoder.next_message(), Ok(None));
    }

    #[test]
    fn exact_message_bounds_survive_chunk_boundaries_and_fragmentation() {
        for size in [1, 5, MAX_CHUNK, MAX_CHUNK + 1, MAX_CHUNK * 2 + 1] {
            let payload: Vec<u8> = (0..size).map(|at| at as u8).collect();
            let mut wire = vec![0, 0];
            frame(&payload, &mut wire);
            frame(b"x", &mut wire);
            for fragment in [1, 7, 8192, wire.len()] {
                let mut decoder = Dechunker::new(size);
                let mut received = Vec::new();
                for part in wire.chunks(fragment) {
                    decoder.push(part);
                    while let Some(message) = decoder.next_message().unwrap() {
                        received.push(message);
                    }
                }
                assert_eq!(received, vec![payload.clone(), b"x".to_vec()]);
            }
        }
    }

    #[test]
    fn every_request_requires_exact_bolt_5_arity() {
        let empty = || Value::Map(Vec::new());
        let cases = [
            (0x01, "HELLO", vec![empty()]),
            (0x02, "GOODBYE", vec![]),
            (0x0F, "RESET", vec![]),
            (
                0x10,
                "RUN",
                vec![Value::string("RETURN 1"), empty(), empty()],
            ),
            (0x11, "BEGIN", vec![empty()]),
            (0x12, "COMMIT", vec![]),
            (0x13, "ROLLBACK", vec![]),
            (
                0x2F,
                "DISCARD",
                vec![Value::Map(vec![("n".into(), Value::Int(-1))])],
            ),
            (
                0x3F,
                "PULL",
                vec![Value::Map(vec![("n".into(), Value::Int(-1))])],
            ),
            (0x66, "ROUTE", vec![empty(), Value::List(vec![]), empty()]),
        ];
        for (tag, name, fields) in cases {
            assert!(decode_fields(tag, fields.clone()).is_ok(), "{name}");
            for width in 0..=8 {
                if width == fields.len() {
                    continue;
                }
                let mut wrong = fields.clone();
                wrong.resize(width, Value::Null);
                assert_eq!(
                    decode_fields(tag, wrong),
                    Err(RequestError::Malformed(name)),
                    "{name} width {width}",
                );
            }
        }
    }

    #[test]
    fn stream_windows_require_integer_counts_and_identifiers() {
        for (tag, name) in [(0x2F, "DISCARD"), (0x3F, "PULL")] {
            assert_eq!(
                decode_fields(tag, vec![Value::Map(vec![])]),
                Err(RequestError::Malformed(name)),
            );
            for value in [
                Value::Null,
                Value::Bool(true),
                Value::Float(-1.0),
                Value::string("-1"),
                Value::Bytes(vec![]),
                Value::List(vec![]),
                Value::Map(vec![]),
                Value::Int(-2),
                Value::Int(i64::MIN),
            ] {
                for key in ["n", "qid"] {
                    let mut options = vec![(key.into(), value.clone())];
                    if key == "qid" {
                        options.push(("n".into(), Value::Int(1)));
                    }
                    assert_eq!(
                        decode_fields(tag, vec![Value::Map(options)]),
                        Err(RequestError::Malformed(name)),
                        "{name} {key} must not default to consume-all",
                    );
                }
            }
            assert_eq!(
                decode_fields(tag, vec![Value::Map(vec![("n".into(), Value::Int(0))])]),
                Err(RequestError::Malformed(name)),
            );
            for n in [-1, 1, i64::MAX] {
                for qid in [None, Some(-1), Some(0), Some(i64::MAX)] {
                    let mut options = vec![("n".into(), Value::Int(n))];
                    if let Some(qid) = qid {
                        options.push(("qid".into(), Value::Int(qid)));
                    }
                    let qid = qid.unwrap_or(-1);
                    let expected = if tag == 0x2F {
                        Request::Discard { n, qid }
                    } else {
                        Request::Pull { n, qid }
                    };
                    assert_eq!(decode_fields(tag, vec![Value::Map(options)]), Ok(expected));
                }
            }
        }
    }

    #[test]
    fn request_dictionaries_cannot_hide_duplicate_authority_or_window_keys() {
        let duplicate = |name: &str| {
            Value::Map(vec![
                (name.into(), Value::Int(1)),
                (name.into(), Value::Int(-1)),
            ])
        };
        for tag in [0x2F, 0x3F] {
            assert!(decode_fields(tag, vec![duplicate("n")]).is_err());
            assert!(
                decode_fields(
                    tag,
                    vec![Value::Map(vec![
                        ("n".into(), Value::Int(1)),
                        ("qid".into(), Value::Int(0)),
                        ("qid".into(), Value::Int(-1)),
                    ])],
                )
                .is_err()
            );
        }
        assert!(decode_fields(0x01, vec![duplicate("credentials")]).is_err());
        assert!(decode_fields(0x11, vec![duplicate("db")]).is_err());
        for at in [1, 2] {
            let mut fields = vec![
                Value::string("RETURN $x"),
                Value::Map(vec![]),
                Value::Map(vec![]),
            ];
            fields[at] = duplicate(if at == 1 { "x" } else { "db" });
            assert!(decode_fields(0x10, fields).is_err());
        }
        for at in [0, 2] {
            let mut fields = vec![Value::Map(vec![]), Value::List(vec![]), Value::Map(vec![])];
            fields[at] = duplicate("db");
            assert!(decode_fields(0x66, fields).is_err());
        }
        // The negotiated 5.0 ROUTE request has a bookmark list and an extra
        // dictionary, not the old direct database-name field or null defaults.
        for bad in [Value::Null, Value::string("main")] {
            assert!(
                decode_fields(
                    0x66,
                    vec![Value::Map(vec![]), bad.clone(), Value::Map(vec![])],
                )
                .is_err()
            );
            assert!(
                decode_fields(0x66, vec![Value::Map(vec![]), Value::List(vec![]), bad],).is_err()
            );
        }
    }

    #[test]
    fn bolt_5_graph_structures_match_wire_goldens_and_decode_a_reverse_path() {
        // Bolt 5 adds element identities to bound and unbound relationships;
        // path indices still encode traversal direction independently of them.
        let properties = vec![("p".into(), Value::Int(7))];
        let relationship = structure::relationship(
            9,
            1,
            2,
            "R".into(),
            properties.clone(),
            ["I".into(), "A".into(), "B".into()],
        );
        let unbound = structure::unbound_relationship(9, "R".into(), properties, "I".into());
        let path = structure::path(
            vec![
                structure::node(2, vec![], vec![], "B".into()),
                structure::node(1, vec![], vec![], "A".into()),
            ],
            vec![unbound.clone()],
            vec![-1, 1],
        );
        let goldens: [(&Value, &[u8]); 3] = [
            (
                &relationship,
                b"\xB8\x52\x09\x01\x02\x81R\xA1\x81p\x07\x81I\x81A\x81B",
            ),
            (&unbound, b"\xB4\x72\x09\x81R\xA1\x81p\x07\x81I"),
            (
                &path,
                b"\xB3\x50\x92\xB4\x4E\x02\x90\xA0\x81B\xB4\x4E\x01\x90\xA0\x81A\x91\xB4\x72\x09\x81R\xA1\x81p\x07\x81I\x92\xFF\x01",
            ),
        ];
        for (value, golden) in goldens {
            let mut bytes = Vec::new();
            packstream::encode(value, &mut bytes);
            assert_eq!(bytes, golden);
            assert_eq!(&packstream::decode(golden).unwrap(), value);
        }

        fn fields(value: &Value, expected_tag: u8) -> &[Value] {
            let Value::Struct { tag, fields } = value else {
                panic!("expected graph structure");
            };
            assert_eq!(*tag, expected_tag);
            fields
        }

        // A driver can reconstruct the same directed relationship from the
        // unbound path entry even though this path walks it from B to A.
        let decoded = packstream::decode(goldens[2].1).unwrap();
        let [
            Value::List(nodes),
            Value::List(relationships),
            Value::List(indices),
        ] = fields(&decoded, 0x50)
        else {
            panic!("expected three path lists");
        };
        let [Value::Int(relationship_index), Value::Int(node_index)] = indices.as_slice() else {
            panic!("expected one path step");
        };
        assert_eq!(*relationship_index, -1);
        let unbound_index = usize::try_from(relationship_index.unsigned_abs() - 1).unwrap();
        let next_index = usize::try_from(*node_index).unwrap();
        let previous = fields(&nodes[0], 0x4E);
        let next = fields(&nodes[next_index], 0x4E);
        let unbound = fields(&relationships[unbound_index], 0x72);
        let bound = fields(&relationship, 0x52);
        let (source, target) = if *relationship_index > 0 {
            (previous, next)
        } else {
            (next, previous)
        };
        assert_eq!((&unbound[0], &unbound[3]), (&bound[0], &bound[5]));
        assert_eq!((&source[0], &target[0]), (&bound[1], &bound[2]));
        assert_eq!((&source[3], &target[3]), (&bound[6], &bound[7]));
    }

    #[test]
    fn negotiation_picks_highest_version_from_a_range_and_skips_manifest_proposals() {
        // The Python driver 6.x proposal set.
        let proposals = *b"\x00\x00\x01\xff\x00\x08\x08\x05\x00\x02\x04\x04\x00\x00\x00\x03";
        assert_eq!(negotiate(&proposals), Some(Version::V5_4));
        assert_eq!(Version { major: 5, minor: 0 }.response(), [0, 0, 0, 5]);
        let only_old = *b"\x00\x00\x04\x04\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(negotiate(&only_old), None);
        let exact = *b"\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(negotiate(&exact), Some(Version { major: 5, minor: 0 }));
    }

    #[test]
    fn split_auth_requests_are_versioned_and_require_exact_fields() {
        let auth = vec![("scheme".to_owned(), Value::string("bearer"))];
        for (tag, fields, request) in [
            (
                0x6A,
                vec![Value::Map(auth.clone())],
                Request::Logon { auth },
            ),
            (0x6B, Vec::new(), Request::Logoff),
        ] {
            let mut wire = Vec::new();
            packstream::encode(&Value::Struct { tag, fields }, &mut wire);
            for version in [Version::V5_1, Version::V5_2, Version::V5_3, Version::V5_4] {
                assert_eq!(decode_request_for(version, &wire), Ok(request.clone()));
            }
            assert_eq!(decode_request(&wire), Err(RequestError::UnknownTag(tag)));
        }
        for (tag, fields) in [
            (0x6A, vec![]),
            (0x6A, vec![Value::Null]),
            (0x6B, vec![Value::Null]),
        ] {
            let mut wire = Vec::new();
            packstream::encode(&Value::Struct { tag, fields }, &mut wire);
            assert!(matches!(
                decode_request_for(Version::V5_1, &wire),
                Err(RequestError::Malformed(_))
            ));
        }
    }

    #[test]
    fn telemetry_uses_one_integer_and_is_available_only_in_5_4() {
        for api in 0..=3 {
            let wire = [0xb1, 0x54, api];
            assert_eq!(decode_request_for(Version::V5_4, &wire), Ok(Request::Telemetry { api: i64::from(api) }));
            for version in [Version::V5_0, Version::V5_1, Version::V5_2, Version::V5_3] {
                assert_eq!(decode_request_for(version, &wire), Err(RequestError::UnknownTag(0x54)));
            }
        }
        for malformed in [&[0xb0, 0x54][..], &[0xb1, 0x54, 0xc0], &[0xb2, 0x54, 0, 0]] {
            assert_eq!(decode_request_for(Version::V5_4, malformed), Err(RequestError::Malformed("TELEMETRY")));
        }
    }

    #[test]
    fn manifest_negotiation_respects_priority_and_exact_capability_selection() {
        let direct = Version { major: 5, minor: 0 };
        for (first, second, expected) in [
            (MANIFEST_V1, direct.response(), Some(Handshake::ManifestV1)),
            (
                direct.response(),
                MANIFEST_V1,
                Some(Handshake::Direct(direct)),
            ),
            ([0, 0, 2, 0xff], MANIFEST_V1, Some(Handshake::ManifestV1)),
            (MANIFEST_V1, [0; 4], Some(Handshake::ManifestV1)),
            ([1, 0, 0, 5], [0, 2, 1, 5], None),
        ] {
            let mut proposals = [0; 16];
            proposals[..4].copy_from_slice(&first);
            proposals[4..8].copy_from_slice(&second);
            assert_eq!(Handshake::select(&proposals), expected);
        }
        let mut offer = Vec::new();
        Handshake::ManifestV1.write_offer(&mut offer);
        assert_eq!(offer, [0, 0, 1, 0xff, 5, 0, 0, 4, 5, 0, 0, 3, 5, 0, 0, 2, 5, 0, 0, 1, 5, 0, 0, 0, 5, 0]);
        let mut selection = direct.response().to_vec();
        for _ in 0..10 {
            assert_eq!(
                ManifestSelection::decode(&selection),
                ManifestSelection::Incomplete
            );
            selection.push(0);
            assert_eq!(
                ManifestSelection::decode(&selection),
                ManifestSelection::Selected(direct)
            );
            *selection.last_mut().unwrap() = 0x80;
        }
        assert_eq!(
            ManifestSelection::decode(&selection),
            ManifestSelection::Invalid
        );
        assert_eq!(
            ManifestSelection::decode(&[0, 0, 1, 5, 0]),
            ManifestSelection::Selected(Version::V5_1)
        );
        for invalid in [
            [0, 0, 5, 5, 0],
            [0, 1, 0, 5, 0],
            [0, 0, 0, 5, 1],
            [0, 0, 0, 0, 0],
        ] {
            assert_eq!(
                ManifestSelection::decode(&invalid),
                ManifestSelection::Invalid
            );
        }
    }

    #[test]
    fn messages_survive_chunking_split_reads_and_keep_alives() {
        let payload: Vec<u8> = (0..200_000_u32).map(|i| i as u8).collect();
        let mut wire = vec![0, 0]; // a leading keep-alive
        frame(&payload, &mut wire);
        frame(b"second", &mut wire);
        let mut dechunker = Dechunker::new(1 << 20);
        let mut received = Vec::new();
        for byte in wire.chunks(7) {
            dechunker.push(byte);
            while let Some(message) = dechunker.next_message().unwrap() {
                received.push(message);
            }
        }
        assert_eq!(received, vec![payload, b"second".to_vec()]);
        let mut small = Dechunker::new(4);
        let mut big = Vec::new();
        frame(b"too long", &mut big);
        small.push(&big);
        assert_eq!(small.next_message(), Err(MessageTooLarge { limit: 4 }));
    }

    #[test]
    fn framed_responses_match_packstream_across_chunk_boundaries() {
        let mut expected = b"previous message".to_vec();
        let mut actual = expected.clone();
        let mut compare = |response: Response, tag, fields| {
            let mut payload = Vec::new();
            packstream::encode(&Value::Struct { tag, fields }, &mut payload);
            frame(&payload, &mut expected);
            response.frame(&mut actual);
            assert_eq!(actual, expected);
        };
        compare(Response::Ignored, 0x7E, vec![]);
        let metadata = vec![("nested".into(), Value::List(vec![Value::Int(9)]))];
        compare(
            Response::Success(metadata.clone()),
            0x70,
            vec![Value::Map(metadata)],
        );
        let message = "é".repeat(MAX_CHUNK);
        compare(
            Response::Failure {
                code: "code".into(),
                message: message.clone(),
            },
            0x7F,
            vec![Value::Map(vec![
                ("code".into(), Value::string("code")),
                ("message".into(), Value::String(message)),
            ])],
        );
        // A one-field RECORD and a byte string with a 16-bit length have
        // six header bytes. Exercise both sides of a full chunk and >2 chunks.
        for len in [
            0,
            MAX_CHUNK - 7,
            MAX_CHUNK - 6,
            MAX_CHUNK - 5,
            3 * MAX_CHUNK,
        ] {
            let row = vec![Value::Bytes((0..len).map(|i| i as u8).collect())];
            compare(Response::Record(row.clone()), 0x71, vec![Value::List(row)]);
        }
    }

    #[test]
    fn requests_decode_and_responses_encode() {
        let run = Value::Struct {
            tag: 0x10,
            fields: vec![
                Value::string("RETURN 1"),
                Value::Map(vec![("x".into(), Value::Int(1))]),
                Value::Map(vec![("db".into(), Value::string("social"))]),
            ],
        };
        let mut bytes = Vec::new();
        packstream::encode(&run, &mut bytes);
        assert_eq!(
            decode_request(&bytes),
            Ok(Request::Run {
                query: "RETURN 1".into(),
                parameters: vec![("x".into(), Value::Int(1))],
                extra: vec![("db".into(), Value::string("social"))],
            })
        );
        let pull = Value::Struct {
            tag: 0x3F,
            fields: vec![Value::Map(vec![("n".into(), Value::Int(1000))])],
        };
        bytes.clear();
        packstream::encode(&pull, &mut bytes);
        assert_eq!(
            decode_request(&bytes),
            Ok(Request::Pull { n: 1000, qid: -1 })
        );
        bytes.clear();
        packstream::encode(
            &Value::Struct {
                tag: 0x55,
                fields: vec![],
            },
            &mut bytes,
        );
        assert_eq!(decode_request(&bytes), Err(RequestError::UnknownTag(0x55)));

        let mut out = Vec::new();
        Response::Failure {
            code: "Neo.ClientError.Statement.SyntaxError".into(),
            message: "no".into(),
        }
        .frame(&mut out);
        let mut dechunker = Dechunker::new(1 << 16);
        dechunker.push(&out);
        let message = dechunker.next_message().unwrap().unwrap();
        let Value::Struct { tag, fields } = packstream::decode(&message).unwrap() else {
            panic!("a structure");
        };
        assert_eq!(tag, 0x7F);
        assert_eq!(
            get(fields[0].as_map().unwrap(), "code").and_then(Value::as_str),
            Some("Neo.ClientError.Statement.SyntaxError")
        );
    }
}
