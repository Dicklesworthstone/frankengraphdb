# Fabric protocol mechanisms

Owner beads: `fgdb-w10-fgp-core-5b1`, `fgdb-w10-flow-send-obligations-smd`,
`fgdb-w10-fgp-frame-catalog-j1bl`, `fgdb-w10-server-rte`, `fgdb-t79am`, `fgdb-5jyok`.
These beads remain open.

`fgdb-protocol` implements the transport-independent framing, connection-state,
flow-credit and drain mechanisms. It is a std-only, unsafe-forbidden crate. It
neither opens a socket nor links an alternative networking runtime; listeners
and adapters must consume the pinned asupersync implementation.

## Implemented byte profile

Header integers are unsigned, fixed-width, big-endian. Typed bodies also carry
explicit signed value and difference-weight fields. Length includes the header.
There is no padding, compression, implicit decompression, extension-skipping,
or FEC in this profile. Unknown versions, frame kinds and flags are fatal.

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 4 | Inclusive frame length |
| 4 | 2 | Version (1) |
| 6 | 2 | Frame kind (below) |
| 8 | 2 | Header class: transport=0, session=1, ready=2 |
| 10 | 8 | Request ID |
| 18 | 16 | Opaque server-minted stream ID; zero is connection control |
| 34 | 32 | Session transcript binding (session and ready headers only) |
| 66 | 8 | Authentication-context generation (session and ready only) |
| 74 | 32 | Database security namespace (ready only) |
| 106 | 32 | Database incarnation (ready only) |
| 138 | 8 | Service epoch (ready only) |
| 146 | 1 | Posture: local=0, sharded=1 (ready only) |
| 147 | 32 | Selected authority commitment (ready only) |

Payload begins at byte 34, 74 or 179 respectively. A binding is a public
comparison value, **not** a credential, selection receipt or Operational-root
proof. The authority service must validate the underlying evidence and mint
these values; callers cannot authenticate merely by constructing the structs.

| Kind | Code | Direction |
|---|---|---|
| HELLO / HELLO_ACK | 0x0001 / 0x0002 | client / server |
| AUTH / AUTH_OK | 0x0003 / 0x0004 | client / server |
| SELECT_DATABASE / READY | 0x0005 / 0x0006 | client / server |
| AUTH_REFRESH / AUTH_REFRESHED | 0x0007 / 0x0008 | client / server |
| DRAIN / GOODBYE | 0x0009 / 0x000a | client / server |
| ERROR | 0x000b | server |
| PREPARE / PREPARED | 0x0010 / 0x0011 | client / server |
| EXECUTE / QUERY_CANCEL | 0x0012 / 0x0013 | client |
| RESULT_CHUNK / RESULT_END | 0x0014 / 0x0015 | server |
| RESULT_ACK / RESULT_RELEASE | 0x0016 / 0x0017 | client |
| SNAPSHOT_RESULT_CHUNK / SNAPSHOT_RESULT_END | 0x0018 / 0x0019 | server |
| WINDOW_UPDATE | 0x001a | client |
| SUBSCRIPTION_BATCH | 0x001b | server |
| SUBSCRIPTION_RESET | 0x001c | server |
| EXECUTE_PREPARED | 0x001d | client |
| RELEASE_PREPARED / PREPARED_RELEASED | 0x001e / 0x001f | client / server |
| PING / PONG | 0x0020 / 0x0021 | client / server |
| EXECUTE_BATCH | 0x0022 | client |
| EXECUTE_PREPARED_BATCH | 0x0023 | client |
| EXECUTE_DIFF | 0x0024 | client |
| EXECUTE_PREPARED_DIFF | 0x0025 | client |
| DIFF_RESULT_CHUNK / DIFF_RESULT_END | 0x0026 / 0x0027 | server |
| EXECUTE_CONDITIONAL_WRITE | 0x0028 | client |
| EXECUTE_READ_BATCH | 0x0029 | client |
| READ_BATCH_RESULT_CHUNK / READ_BATCH_RESULT_END | 0x002a / 0x002b | server |
| EXECUTE_READ_STATEMENTS | 0x002c | client |
| EXECUTE_PREPARED_READ_BATCH | 0x002d | client |
| BEGIN_TRANSACTION / TRANSACTION_BEGUN | 0x002e / 0x002f | client / server |
| EXECUTE_TRANSACTION | 0x0030 | client |
| COMMIT_TRANSACTION / TRANSACTION_COMMITTED | 0x0031 / 0x0032 | client / server |
| ROLLBACK_TRANSACTION / TRANSACTION_ROLLED_BACK | 0x0033 / 0x0034 | client / server |
| TRANSACTION_RESULT_CHUNK / TRANSACTION_RESULT_END | 0x0035 / 0x0036 | server |
| BEGIN_READ_TRANSACTION | 0x0037 | client |
| EXECUTE_HEAD_WRITE | 0x0038 | client |
| GET_BRANCH_HEAD / BRANCH_HEAD | 0x0039 / 0x003a | client / server |
| BEGIN_HEAD_TRANSACTION | 0x003b | client |

These are the implemented mechanism-profile tags, not an assertion that every
Appendix D frame body and its generated registry have been implemented.
Bodies remain opaque to the framing layer. Complete typed body codecs,
capability negotiation, the generated authoritative frame catalog and adapter
parity evidence are still required before advertising public FGP conformance.
Never serialize Rust Debug output as a body or expose these tags as an
unauthenticated query endpoint.

## Receive ownership

The decoder keeps only a fixed 179-byte header before validation. The first
four bytes enforce the encoded length cap immediately. It validates the entire
session/ready binding through the caller's validator before reserving payload
memory. Allocation is fallible. Authentication payload bytes are excluded from
Debug output. Per-connection and global budgets remain the listener's job;
a frame limit alone is not a global-memory bound.

`Decoder::decode` returns at most one frame and the exact consumed byte count.
Process that frame's state transition before presenting the unconsumed suffix:
a coalesced AUTH + SELECT cannot read ahead past authentication. Clean EOF is
valid only between frames. Any malformed/truncated frame poisons its decoder;
there is no resynchronization by scanning untrusted payload bytes.

`Connection::validate_client_header` enforces direction, phase, complete binding,
nonzero request IDs and control/child-stream distinction. EXECUTE, EXECUTE_BATCH, PREPARE,
EXECUTE_PREPARED, EXECUTE_PREPARED_BATCH, EXECUTE_DIFF, EXECUTE_PREPARED_DIFF,
EXECUTE_CONDITIONAL_WRITE, EXECUTE_READ_BATCH, EXECUTE_READ_STATEMENTS,
EXECUTE_PREPARED_READ_BATCH and RELEASE_PREPARED use the control stream; child stream IDs
are minted by the server. Cancellation
and credit address admitted streams. ACK/release may address independent durable
owners, which the owning service must authenticate and validate separately.

## Send and flow ownership

Each stream has a byte-and-row window. Bytes include the encoded header.
WINDOW_UPDATE is sequential and duplicate-safe: the immediately repeated update
must exactly match, and it never grants credit twice. Out-of-order updates and
arithmetic overflow leave both counters unchanged. Reserve a separate bounded
control window so saturated results cannot starve cancellation or drain.

A reservation is linear. Dropping or explicitly cancelling before the first
write refunds its bytes/rows. After write-start, failure or cancellation does
not refund uncertain bytes. A successful send requires explicit completion;
none of these paths acknowledges a result or advances a durable cursor.

Every queued send also has an individually tracked, connection-scoped
`SendTicket`. A duplicate or foreign completion cannot discharge a different
send. Dropping a ticket does not make the connection drained.

Immediately before the first physical write, the adapter must obtain a fresh
public-frame send guard from the authority service. That service must revalidate
revocation, current root/epoch, policy and privacy state. Queue-time validation
is insufficient. This crate supplies accounting, **not that authority guard**.

## Drain ownership

Drain freezes the last admitted child generation and rejects new children.
Each child must report the matching generation and a terminus appropriate to
its owning lifecycle. The eight handoff categories correspond to Appendix D;
they are reports from owners, not fabricated durable evidence. Wrong-generation
or wrong-kind completion cannot remove an obligation.

GOODBYE is authorized only after all admitted children have handed off and all
queued sends are Sent, CancelledBeforeWrite or Failed. Socket loss, timeout and
Drop are deliberately not durable terminal categories. Retained result and
subscription owners remain outside the connection tree, so shutdown never waits
for an offline client's ACK and never releases its output implicitly.

## Validation

Run `cargo test -p fgdb-protocol --features transport`. The suite covers all
header classes at every fragmentation boundary, one-byte feeds, coalesced
frames, pre-allocation binding refusal, length/tag/flags/version checks,
truncated EOF, debug redaction, handshake ordering, refresh fencing,
generation-safe drain, duplicate/foreign send completion, credit replay, and
uncertain-write accounting. The 11 tests in `tests/transport.rs` drive the frame
I/O layer and compile only with the `transport` feature.

The tests were written without a Rust toolchain. They have since run:
`cargo test -p fgdb-protocol` passed 16 of 16 on 2026-09-28 at `61aeeb0f`
(pinned toolchain). Until 2026-10-05 no build had enabled `transport`, so its 11
tests had never run. With `--features transport`, all 27 passed on 2026-10-05,
and clippy was clean. Since then `scripts/check.sh` lints and tests with
`--all-features`. No runtime, performance or full-protocol conformance claim is
made beyond that suite.

## Typed operation bodies

`fgdb_protocol::body` gives the frames `fgdbd` serves an exact canonical body
encoding: fixed-width big-endian integers, `u32`-length-prefixed UTF-8 text
and byte strings, explicit tags on every closed union, and counts that are
bounded before any allocation. Decoding refuses trailing bytes, truncated
fields, unknown tags, non-UTF-8 text, a non-0/1 boolean byte, an
unsorted or duplicated map key or parameter name, a zero-denominator average,
nesting deeper than 64, and more than 2^22 value nodes. A credential is
redacted from `Debug`.

| Frame | Body |
|---|---|
| HELLO | `min_version u16`, `max_version u16`, `client_nonce [32]`, `max_frame_len u32` |
| HELLO_ACK | `version u16`, `server_nonce [32]`, `max_frame_len u32`, `initial_window_bytes u64`, `initial_window_rows u64` |
| AUTH | `mechanism u8` (1 = Warden capability), `credential bytes` |
| AUTH_OK | `session_transcript [32]`, `auth_generation u64` |
| AUTH_REFRESH | `mechanism u8` (1 = Warden capability), `replacement_credential bytes` |
| AUTH_REFRESHED | unchanged `session_transcript [32]`, successor `auth_generation u64` |
| SELECT_DATABASE | `name text` |
| READY | `namespace [32]`, `incarnation [32]`, `service_epoch u64`, `posture u8`, `authority_commitment [32]`, `frontier u64` |
| EXECUTE | `mode u8` (0 read, 1 write, 2 subscribe, 3 native source read stream, 4 external ordered read), `statement text`, `parameters [(name text, value)]` (names strictly ascending) |
| EXECUTE_CONDITIONAL_WRITE | `expected_seq u64`, `statement text`, `parameters [(name text, value)]` (names strictly ascending); native text writes only, including RETURN |
| EXECUTE_BATCH | `statement text`, `argument_sets u32`, then that many parameter maps (each `count u32`, then strictly ascending `(name text, value)` pairs) |
| EXECUTE_READ_BATCH | the same body as EXECUTE_BATCH, under an explicit read-only request tag; one read statement and its ordered argument sets |
| EXECUTE_READ_STATEMENTS | `statements u32` (1–32), then that many EXECUTE payloads: `mode u8` (must be 0), `statement text`, canonical `parameters [(name text, value)]`; one body-wide decoded-value limit |
| BEGIN_TRANSACTION / BEGIN_READ_TRANSACTION | empty; the former opens a write-capable workspace, the latter a read-only snapshot owner |
| TRANSACTION_BEGUN | nonzero connection-owned `handle [16]`, `basis u64` |
| EXECUTE_TRANSACTION | `handle [16]`, then EXECUTE fields with mode restricted to 0 (Read) or 1 (Write); ordinary shared value-node and parameter bounds apply |
| COMMIT_TRANSACTION / ROLLBACK_TRANSACTION / TRANSACTION_ROLLED_BACK | `handle [16]` |
| TRANSACTION_COMMITTED | `handle [16]`, outcome tag 1 (WriteCommitted) or 2 (ReadClosed), `seq u64`, `statements u64`; ordinary Rows is invalid |
| TRANSACTION_RESULT_CHUNK | RESULT_CHUNK encoding: first-frame columns and canonical rows, delivered provisionally |
| TRANSACTION_RESULT_END | `handle [16]`, positive one-based `statement u64`, exact delivered `rows u64`; no commit claim |
| EXECUTE_PREPARED_BATCH | nonzero connection-owned `handle [16]`, `argument_sets u32`, then that many parameter maps with the same canonical encoding and shared bounds as EXECUTE_BATCH; the handle must name a write template |
| EXECUTE_PREPARED_READ_BATCH | nonzero connection-owned `handle [16]`, `argument_sets u32` (1–32), then canonical parameter maps; all values share one body-wide node allowance and the handle must name a read template |
| EXECUTE_DIFF | `mode u8` (0 buffered, 1 ordered stream), `before u64`, `after u64`, `statement text`, `parameters [(name text, value)]` (names strictly ascending) |
| EXECUTE_PREPARED_DIFF | `mode u8` (0 buffered, 1 ordered stream), `before u64`, `after u64`, nonzero connection-owned `handle [16]`, execution `parameters [(name text, value)]`; the handle must name a read template |
| PREPARE | `statement text`, representative `parameters [(name text, value)]` (names strictly ascending), optional terminal `mode u8` (omitted = read, 1 = stats-only write; explicit 0 is noncanonical) |
| PREPARED | nonzero connection-owned `handle [16]` |
| EXECUTE_PREPARED | `handle [16]`, `mode u8` (0 buffered read, 1 native source read stream, 2 external ordered read stream, 3 stats-only write), execution `parameters [(name text, value)]` (names strictly ascending) |
| RELEASE_PREPARED / PREPARED_RELEASED | `handle [16]` |
| SNAPSHOT_RESULT_CHUNK | `columns: none \| [text]` (first chunk only), `rows [[value]]` |
| SNAPSHOT_RESULT_END | `outcome` (`Rows{seq}`, `WriteCommitted{seq,statements}`, `ReadClosed{seq,statements}`), `rows u64` |
| DIFF_RESULT_CHUNK | `columns: none \| [text]` (first chunk only), `entries u32`, then `(weight i128 ≠ 0, row-width u32, [value])` for each changed tuple |
| DIFF_RESULT_END | exact requested `before u64`, `after u64`, `rows u64` (changed tuples delivered, not occurrence totals) |
| READ_BATCH_RESULT_CHUNK | `index u32`, `seq u64`, `last bool`, followed by a RESULT_CHUNK body: `columns: none \| [text]`, `rows [[value]]` |
| READ_BATCH_RESULT_END | `results u32`, `rows u64` (complete result and row counts across the batch) |
| SUBSCRIPTION_BATCH | `frontier u64`, `snapshot bool`, `last bool`, `columns: none \| [text]` (first frame only), `entries [(weight i128 ≠ 0, [value])]` |
| SUBSCRIPTION_RESET | `has_checkpoint bool`, then `last_delivered_seq u64` only when true |
| ERROR | `code u16`, `message text` (structural diagnostics only) |
| WINDOW_UPDATE | `sequence u64`, `bytes u64`, `rows u64` |
| PING / PONG | `nonce u64` |
| DRAIN / GOODBYE / QUERY_CANCEL | empty |

A value is one tagged node of the engine's value lattice, mirroring the CLI
robot contract's cell types exactly: null, bool, int (i64), float (binary64
bits), decimal (canonical text), text, bytes, timestamp (UTC nanoseconds,
offset seconds, optional zone identifier plus tzdb object id), date (canonical
ISO 8601 calendar text, at most 16 bytes), localtime (canonical java.time text
such as `21:40:32.142`, at most 18 bytes), time (a local time and `Z` or
`±hh:mm[:ss]`, at most 27 bytes), localdatetime (a date, `T` and a local time,
at most 35 bytes), duration (ISO 8601 text with a sign per component such as
`P12Y5M-14DT16H` or `PT-1.999S`, at most 96 bytes) — a temporal argument must be
exactly the canonical text a server emits — vertex, edge
(u128 identities), path, vertices, edges, list, map, count, wide integer
(i128) and exact average. Error codes are the closed set `protocol`,
`unsupported_version`, `unauthenticated`, `not_found_or_unauthorized`,
`statement`, `permission_denied`, `budget`, `conflict`, `execution`,
`outcome_unknown`, `busy`, `draining`, `cancelled`, `database_recovering`
(tag 14) and `database_unavailable` (tag 15).

### Explicit transaction client contract

The additive explicit-transaction profile separates provisional statement
delivery from durable completion. Requests and BEGIN/COMMIT/ROLLBACK replies use
the selected Ready control stream. Each statement uses a freshly minted child
stream with TRANSACTION_RESULT_CHUNK/END and the ordinary byte/row flow window.
The END must echo the current handle, the next one-based statement ordinal and
the exact delivered row count. It is not a snapshot answer or a commit receipt.

The Rust client exposes `begin_transaction`, `begin_read_transaction`, `execute_transaction`,
`execute_transaction_streaming`, `commit_transaction` and
`rollback_transaction`. Both begin methods return `TransactionBegun`; a
collected statement returns `TransactionAnswer { columns, rows, end }`.
Only commit returns `Outcome::WriteCommitted` or `Outcome::ReadClosed`.
The completion count must equal successfully delivered statement calls; a
read-close retains BEGIN's basis, while a committed write advances it.
A read-only owner accepts only `ReadClosed`; even an otherwise well-formed
`WriteCommitted` response poisons that request and requires reconnecting.
A handle is local to one connection and grants no authority on another one.

The same active write owner accepts savepoint controls through ordinary
EXECUTE_TRANSACTION Write statements, with no parameters or new frame tag:
`SAVEPOINT name`, `ROLLBACK TO [SAVEPOINT] name`, and
`RELEASE [SAVEPOINT] name`. The Rust helpers `create_savepoint`,
`rollback_to_savepoint`, and `release_savepoint` send exactly those existing
envelopes and validate an empty provisional result. They do not begin, commit,
retry or replay a transaction. A server without this statement profile refuses
the syntax; the client does not fall back to a separate transaction.

Names are case-sensitive, nonempty native identifiers of at most 128 UTF-8
bytes. Backticks delimit spaces and keywords; embedded backticks and control
characters are refused. Up to 64 savepoints may be live in the native owner.
Reusing a name shadows its older savepoint. Rollback restores the newest
matching prefix, retains that target and discards younger savepoints. Release
discards the newest matching target and all younger savepoints while retaining
the staged effects; an older same-name target becomes visible again.

Only graph effects and the live savepoint stack rewind. Allocated identities,
read/conflict witnesses, consumed capability/native allowances and successful
statement ordinals remain cumulative. Earlier delivered rows remain provisional
observations and are not retracted. Controls alone close as ReadClosed. Once a
graph write succeeds, even rollback of every effect retains WriteCommitted
classification at the single native completion. Unknown names, malformed
controls, stale bases, authority/cancellation failures or rejected output abort
the entire owner. Savepoints cannot recover an already failed transaction.

HTTP transaction batches and Bolt explicit write transactions use this same
typed parser and authorized native owner. A Read envelope or read-only owner
cannot execute a control; autocommit does not create an implicit savepoint
workspace. The CLI uses unchanged `mode:"write"` records and preflights the
complete name stack before credentials. Its output keeps the ordinary empty
provisional statement records and final transaction receipt.

The client blocks unrelated business requests and authority refresh while an
explicit owner is active. Local mode/value/frame admission failures send
nothing and preserve the owner. Definite execution refusals discard it.
Invalid, incomplete or foreign responses leave the wire request outstanding:
subsequent operations refuse locally until reconnect, and no write is retried.

A rejected columns/row callback sends QUERY_CANCEL and drains the response
before returning the callback error. A serving adapter must abort the owner
both for an in-flight cancellation and for a late cancellation of its latest
provisional stream: END may already be in flight when the callback rejects.
TCP order places the cancellation before the client's next request. Dropping
an uncompleted future or losing transport requires disconnect, which abandons
an unpublished workspace. Losing COMMIT's response can instead leave the
durable outcome unknown. None of these selectors is a durable lease,
reattachment token, result ACK or replay capability.

The managed client methods `execute_transaction_batch` and
`execute_transaction_batch_streaming` compose that same owner for 1–32
independently parameterized Read/Write statements. They canonicalize all
arguments and admit every complete transaction envelope against the negotiated
frame limit **before BEGIN**. Server syntax, symbol binding, capability checks
and cumulative native allowances remain authoritative.

The corresponding `execute_read_transaction_batch` and
`execute_read_transaction_batch_streaming` methods select the native read-only
owner and require `ExecuteMode::Read` for every entry. They reject any other mode
across the complete script before BEGIN, including when the credential also has
write rights. Successful completion is `ReadClosed` at the original basis; no
write workspace or graph commit is created. The original managed methods retain
their write-owner behavior.

The collected method returns `TransactionBatchAnswer { results, end }` only
after validated completion. The streaming method invokes indexed schema, row
and statement-end callbacks; schemas receive the original basis and every
callback remains provisional. A result-end callback may refuse after the
statement has drained: the driver rolls back once and never proceeds to the
next statement or commit. In-result rejection keeps the existing
cancel-and-drain behavior. A dropped or unwinding managed operation fences an
active owner, including the otherwise idle interval between statements.
Unconfirmed cleanup requires reconnecting.

Only the final commit response constructs
`TransactionBatchEnd { basis, statements, rows, outcome }`. Once COMMIT is
attempted, the driver sends neither rollback nor another commit. Unknown
completion does not return a successful prefix or an abort claim. This API
adds no wire tag, durable ownership lease, recovery lookup or automatic retry.
The collected client retains all result rows; streaming delivery avoids that
client-side collection but does not alter the server's buffered statement
execution profile.

The CLI exposes the managed driver as
`remote transaction --statements-file <file>`. A bounded regular UTF-8 JSON
array contains 1–32 records with explicit `mode: "read" | "write"`,
`statement` and optional typed `parameters`. Local input admission finishes
before credential access, and negotiated envelope admission still precedes
BEGIN. This uses the existing server bindings and original signed allowance.

Add `--read-only` to select the managed read-only driver. Every record must have
`"mode":"read"`; write entries and savepoint controls refuse during local input
admission, before credentials are opened. Read-only capability tokens can use
this mode. Without the flag, the command retains its existing mixed Read/Write
script and write-authority requirements.

CLI schema and row records carry a one-based `statement` and
`provisional:true`; schema records also carry `basis_seq`. No statement END
emits a success record. The final `kind:"transaction"` result carries
`outcome:"write_committed" | "read_closed"`, the completed `seq`,
`basis_seq`, `statements` and total row `count`. The CLI flushes each
provisional record before allowing the next step or COMMIT. Unknown completion
emits no success and no rollback claim. A final output error after a validated
receipt retains the known completion sequence in its diagnostic.

Use `remote transaction --rollback --statements-file <file>` to preview writes.
The mixed script executes under the same write authority and limits. Later reads
see earlier staged writes and their rows are delivered provisionally. After the
last statement, the client sends ROLLBACK and requires the acknowledgement for
the original transaction handle. The final result carries `outcome:"rolled_back"`,
`basis_seq`, `statements`, and `count`. Rollback does not publish a new sequence.
If the acknowledgement is missing, the command reports incomplete delivery.
`--read-only --rollback` uses the same close on the read-only owner. Rust
clients can call `preview_transaction_batch_streaming` with either access mode.

## fgdbd: the served subset

### Ordinary reads on fixed cold mounts

A host configured with `DatabaseConfig.buffered_read_only = true` serves
ordinary FGP `ExecuteMode::Read`, the default prepared-read mode, and HTTP
`POST /v1/databases/<name>/query` from its pinned cold publication. Clients
can use the ordinary read interface without requiring a resident graph.
Historical selection stays within that publication; an independent writer
advancing the database does not advance the mount. Writable mounts with
optional buffered reads retain their existing default resident-read behavior.

Bolt autocommit `RUN`/`PULL`/`DISCARD` also selects this cold owner on a fixed
mount. It supports the existing Bolt scalar and temporal mappings and graph
nodes, relationships and paths, including graph values nested in lists and
maps. After collecting the result, the native owner hydrates labels, types,
endpoints and properties from the same publication and effective historical
cut. This phase retains the original signed execution allowance and exact
catalog; capability masking precedes every metadata lookup. Conversion uses
the ordinary Bolt graph encoder, preserving full-width identities, path
direction and repeated elements. A metadata, budget or representation refusal
rejects the complete result before RUN succeeds.

Explicit Bolt read transactions use this cold owner as well. BEGIN with
`mode: "r"` or a read-only capability pins the publication and catalog once.
Every RUN borrows the original signed permit: preparation, source admission,
rows, graph metadata and conversion spend cumulative allowances. A statement
must finish collection and graph output before the transaction accepts another
RUN. A refused or abandoned statement closes the transaction and its earlier
results. COMMIT performs a fresh native cancellation, clock and authority check
and returns the BEGIN snapshot bookmark; it never advances the pinned cut.
An explicit historical selector is accepted only when it names that same cut.
Read transactions cannot mutate the cold mount.

Each cold transaction result has an independent query ID and retains its own
cold slot, ordered slot when applicable, and output reservation. Multiple
outstanding results therefore require enough configured concurrent query
slots. Partial PULL keeps that result's reservation; finishing one cursor does
not release another cursor's resources. Idle transactions retain their native
snapshot/catalog memory but do not occupy a query slot between RUNs.

The local bookmark floor is checked against the fixed publication before
execution. An explicit historical selector may still select an older cut;
the result bookmark names that exact native result sequence. Standalone
schema discovery keeps its existing response without a bookmark.

`BufferedReadConfig.default_reads` selects the trusted execution policy.
`BufferedDefaultRead::Source` is the default and preserves the existing
authorized source-cursor profile and costs. Unsupported aggregates or ordering
keep their explicit refusal. Merely configuring ordered scratch does not
change this policy.

Operators can set `BufferedDefaultRead::Ordered`, or pass
`--buffered-default-ordered` to `fgdbd serve`, to enable the existing native
external-query profile through these ordinary client interfaces. This requires
a fixed cold mount and configured ordered scratch; the CLI requires
`--buffered-read-only`, `--buffered-reads-memory-bytes` and
`--query-scratch-dir` for the same database. Incomplete configurations refuse
before opening database or scratch files. Explicit source and ordered stream
requests keep their own profiles.

The ordered policy admits the native cold executor's sorting, exact terminal
aggregates and supported relational composition, including sets, joins and
stages. Aggregate counts, wide sums, rational averages and RETURN-column order
retain their native domains. Each request prepays the configured
`max_sort_work` allowance and occupies both cold and ordered query slots;
operators should account for these additional resource costs before enabling
the policy. One native execution owner binds the exact catalog and snapshot,
applies capability masking and spends cumulative signed node/work/row limits.
There is no failed-source retry or resident fallback.

Both policies retain recovery-generation and cancellation checks. Collection
succeeds only after the native cursor completes, so a collection refusal returns
no successful row prefix. The server reserves decoded spool workspace and its
additional collected wire/JSON representation before allocation or copying.
The latter uses the same host cold-memory pool and remains charged until
delivery completes, is cancelled, or the connection is dropped. The result
also retains its cold-source slot and, under the ordered policy, its ordered
slot. FGP flow-control waits retain these owners. A successful HTTP flush of
the complete buffered response retires them; an idle keep-alive connection
then consumes neither query slot. Large results may require a larger host pool
or the explicit streaming interface.

Bolt additionally reserves its converted values, response metadata and
encoding workspace in the same cold pool before conversion. Partial `PULL`
keeps the result reservation and both applicable query slots. Final `PULL`
or `DISCARD` retains them until the authority- and generation-checked physical
flush completes; `RESET`, disconnect and drop retire the abandoned result.
Conversion or frame-limit refusal installs no pending result and emits no
successful row prefix.

Regression sources cover fixed and historical cuts, capability masking,
exact aggregates, default prepared execution, quota refusals without a row
prefix, cancellation, generation fencing and query-slot reuse after delivery.
Cold transaction sources also cover cumulative allowances, graph hydration,
multiple outstanding cursors, final-flush retention, fixed cuts after a writer
advances, and terminal preparation, cancellation and authority failures.
Compilation and runtime qualification of the collected routes remain open.

### Explicit native transactions

A client with Write or ReadWrite authority may open one connection-scoped
native workspace with BEGIN_TRANSACTION. Each EXECUTE_TRANSACTION uses the
same permit, snapshot basis and cumulative native/signed allowances. Buffered
Read and Write modes are admitted; Read cannot stage mutations. Graph/set
reads and exact terminal aggregates see earlier staged effects. Native writes
and reads retain capability masking before observation and expansion.

The server holds no database lock while waiting for another request. COMMIT
uses the native conflict/completion owner once, publishing all staged effects
together or returning the native refusal. A purely read-only use of the owner
returns ReadClosed at its original basis. ROLLBACK, failed statements,
malformed transaction requests, output-admission failure, disconnect, drain
and recovery discard the entire unpublished prefix. Source/ordered streaming
modes, subscriptions, historical writer reads and non-catalog procedure hosts
are outside this retained-writer subset and refuse without eager fallback.

Provisional output must fit the negotiated schema and row frame limits before
the native statement succeeds. Delivery is credit-controlled, and only a
fully sent TRANSACTION_RESULT_END retains the owner for another operation.
QUERY_CANCEL also aborts the owner when it targets the most recently finished
provisional stream. Thus a callback rejection cannot leave a staged prefix
committable merely because END fit the initial credit window.

Ordinary autocommit/prepared requests and AUTH_REFRESH are Busy while the
owner is active. PING and flow/cancel control remain available. A foreign or
stale transaction handle has the same bounded refusal as a missing owner and
discards any current unpublished prefix. Recovery fences both active and idle
owners; a recovery race after successful COMMIT reports OutcomeUnknown or
closes the transport, never an apparently safe-to-retry precommit failure.

```rust
use fgdb_protocol::body::{Execute, ExecuteMode};

let begun = client.begin_transaction(cx).await?;
client.execute_transaction(cx, begun.handle, &Execute {
    mode: ExecuteMode::Write,
    statement: "CREATE (:Person {name:'Ada',age:37})".into(),
    parameters: vec![],
}).await?;
let provisional = client.execute_transaction(cx, begun.handle, &Execute {
    mode: ExecuteMode::Read,
    statement: "MATCH (n:Person) RETURN n.name AS name".into(),
    parameters: vec![],
}).await?;
// These rows are provisional. Only this explicit operation publishes writes.
let completion = client.commit_transaction(cx, begun.handle).await?;
```

Instead of commit, call `rollback_transaction(cx, begun.handle)` to discard the
workspace. A lost commit response can leave the durable outcome unknown;
reconnecting and repeating the statements can duplicate effects. This profile
provides no durable lease, restart, reattachment or outcome lookup.

The implementation and regression sources are present. Runtime qualification
is pending: the execution environment disconnected before changed-source
compilation, formatting, Clippy or tests ran. See IMPLEMENTATION_STATUS.md.

### Explicit read-only transactions

`BEGIN_READ_TRANSACTION` opens an immutable snapshot using **Read authority**.
ReadWrite credentials can use the same narrowed operation. Admin is a
maintenance role and does not grant read authority. It uses
the existing empty begin body and `TRANSACTION_BEGUN` reply, but has its own
additive mechanism-profile tag, `0x0037`. Existing `BEGIN_TRANSACTION` bytes and
write-workspace semantics are unchanged; older peers reject the unknown tag.
The request is legal only on a selected Ready connection's control stream.

The new native `AuthorizedReadTransaction` retains one read pin and one owning
Warden read permit. Every statement uses the existing native preparation,
parameter binding and capability-masked source over that pin. The complete
original text/argument transcript, execution work, visible nodes, result rows,
wire conversion and encoded-output admission spend that **same cumulative
signed allowance**. Beginning another statement never replenishes it. The
trusted host's native query policy applies per statement; the server also
applies `DatabaseConfig::max_statements` (64 by default) across the transaction.

No writer lock is held while the transaction is idle or while it reads.
Other connections can commit, but every read remains at the basis returned by
BEGIN. Structured branch and temporal binding runs before source access:
another branch or a bound snapshot different from the basis is refused.
An explicit `AS OF` selecting exactly the basis is accepted. This does not
provide multiple historical cuts within one read transaction.

```rust
use fgdb_protocol::body::{Execute, ExecuteMode, Outcome};

let begun = client.begin_read_transaction(cx).await?;
let count = client.execute_transaction(cx, begun.handle, &Execute {
    mode: ExecuteMode::Read,
    statement: "MATCH (n:Person) RETURN count(*) AS people".into(),
    parameters: vec![],
}).await?;
let people = client.execute_transaction(cx, begun.handle, &Execute {
    mode: ExecuteMode::Read,
    statement: "MATCH (n:Person) RETURN n.name AS name ORDER BY name".into(),
    parameters: vec![],
}).await?;
// Both answers read the same basis even when another connection commits.
let completion = client.commit_transaction(cx, begun.handle).await?;
assert_eq!(completion, Outcome::ReadClosed {
    seq: begun.basis,
    statements: 2,
});
```

The client refuses a non-Read mode before sending it and leaves its owner usable.
If a peer bypasses that check, the server refuses Write and discards the owner,
even when its bearer has write rights. Write text disguised as Read still passes
through the native read-only compiler and cannot mutate. Source/ordered streams,
subscriptions and prepared-handle execution are outside this sequential buffered
interface. Ordinary PREPARE, autocommit and AUTH_REFRESH remain Busy until close.

COMMIT closes the pin after current cancellation, expiry and issuer-retirement
checks. Its `ReadClosed` reports the original basis and exact successful statement
count, including zero for an unused owner, and allocates no commit sequence.
ROLLBACK and disconnect release the same pin. Any execution or checked-output
error permanently closes it; an earlier successful result cannot restore it.
Output callbacks reserve rows before conversion, and only the final successful
delivery boundary may publish a derived exact-count cache entry.

The existing provisional result flow, callback cancellation and generation-fenced
physical output apply to this owner as well. Recovery can replace an unwritten
row or source-dependent error with a recovery control; partial output closes the
transport. Closing a read-only transaction publishes no graph effects and makes
no durable lease, reattachment or write-conflict-validation claim.

Regression sources cover the public native owner, read-only credentials and
masked properties, concurrent commits, cumulative budgets, oversized output,
client and server mode refusal, completion forgery, cancellation, and recovery
while sending either rows or data-dependent errors. Native/server/transport
runtime qualification remains pending because the pinned `asupersync` compiler
process was SIGKILLed before first-party diagnostics; a protocol-core test pass
does not validate these runtime paths.

### Atomic HTTP transaction scripts

`POST /v1/databases/<name>/transaction` runs 1–32 independently parameterized
statements through the same native write owner used by explicit FGP transactions.
The complete JSON body is adapted and checked before opening that owner. Every
entry requires an explicit `"mode":"read"` or `"mode":"write"`; native
preparation still classifies the statement, and a read-mode entry cannot mutate.

```json
{
  "statements": [
    {
      "mode": "write",
      "statement": "CREATE (:Person {name:$name,age:$age})",
      "parameters": {"name": "Ada", "age": 37}
    },
    {
      "mode": "read",
      "statement": "MATCH (n:Person) RETURN n.name AS name,n.age AS age"
    },
    {
      "mode": "write",
      "statement": "MATCH (n:Person {name:$name}) SET n.age=n.age+1 RETURN n.age AS age",
      "parameters": {"name": "Ada"}
    }
  ]
}
```

Save that body as `transaction.json` and send it with the same bearer credential
used by the other HTTP database routes:

```sh
curl --fail-with-body http://127.0.0.1:7474/v1/databases/social/transaction \
  -H "Authorization: Bearer $FGDB_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @transaction.json
```

Later statements read earlier staged effects. All statements retain the original
capability, snapshot basis and cumulative native allowances, including result-row
limits. The endpoint requires write authority even for a script containing only
reads; use `/read-transaction` with read-only credentials and this same envelope.
The separate `/query-batch` route retains its read-batch format. Reads, `MATCH` and `MERGE`
also require read rights. Existing label, relation and property restrictions
apply before observation and effects.

The response has the shape
`{"v":1,"basis":B,"results":[{"columns":[...],"rows":[...]},...],"seq":N,"statements":M,"committed":true|false}`.
`basis` is the original pinned cut; each result reflects its statement's private
workspace at execution time. Results have independent schemas and use the shared
typed JSON cell encoding. `results[i]` corresponds to `statements[i]` in request
order, including an empty `columns`/`rows` result for a write without `RETURN`.
The response becomes available only after the whole script completes.
The one final native completion supplies `seq`,
`statements` and `committed`. A script containing only reads closes without a
write marker. A successfully executed write retains a write completion even if
it matched no rows or a later statement removed its net graph effect.

The complete retained JSON response, including a reservation for the largest
possible final completion, must fit `ServerLimits::max_frame_len` (1 MiB by
default). This is one cumulative response ceiling; JSON escaping and typed cell
envelopes count. Native row/schema representability and signed execution limits
also apply. Input uses HTTP's existing 8 MiB body limit, bounded JSON parser and
native parameter/value limits. The server checks cancellation, authority and
database generation during adaptation and result assembly.

All result encoding and size admission finish before COMMIT. A failed statement,
quota, result conversion or output admission discards the complete unpublished
workspace and returns one error without successful-prefix results. Only the
final native commit can publish, and the HTTP transport rechecks authority and
the original recovery generation before every physical write and flush. Lost
responses and `outcome_unknown` can mean the transaction committed; no request is
retried and there is no HTTP transaction handle, resume or outcome lookup.

### Read-only HTTP transaction scripts

`POST /v1/databases/<name>/read-transaction` accepts the same `statements` envelope
as `/transaction`, with 1–32 independently parameterized entries and
`"mode":"read"` on every entry. It requires **Read authority**; ReadWrite
credentials can also select this narrower operation. The route checks that
authority before inspecting the body, so Write-only and Admin credentials cannot
obtain statement or JSON diagnostics. The existing `/transaction` route continues
to require write authority and use a write owner, including for all-read scripts.

For example, save this body as `read-transaction.json`:

```json
{
  "statements": [
    {
      "mode": "read",
      "statement": "MATCH (p:Person) RETURN count(*) AS people"
    },
    {
      "mode": "read",
      "statement": "MATCH (p:Person {name:$name}) RETURN p.name AS name",
      "parameters": {"name": "Ada"}
    }
  ]
}
```

```sh
curl --fail-with-body http://127.0.0.1:7474/v1/databases/social/read-transaction \
  -H "Authorization: Bearer $FGDB_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @read-transaction.json
```

Every entry reads the same immutable native snapshot under one retained Read
permit. Concurrent commits cannot change later statements' answers. Scope
masking applies before observation, and all statements spend the original
cumulative allowance. A different historical cut or branch is refused under the
[native read-only transaction contract](#explicit-read-only-transactions).
This route creates no write workspace. It uses the existing snapshot-admission
path, including that path's database-read-lock fallback when a published
snapshot cannot be upgraded.

The response retains the transaction envelope and typed result cells:
`{"v":1,"basis":B,"results":[{"columns":[...],"rows":[...]},...],"seq":B,"statements":M,"committed":false}`.
Both `basis` and the final `seq` identify the original snapshot, even if the
database head advances while the script runs. Successful close releases the
read owner and publishes no graph marker or new commit sequence.

Complete input adaptation, including refusal of a later Write entry, finishes
before BEGIN. Mutation text mislabeled as Read still fails through the native
read-only compiler. The same cumulative execution limits and complete JSON
response budget as `/transaction` apply. A late statement, conversion or
output-budget failure releases the owner and returns one error without any
successful-prefix results. The original recovery generation and live authority
remain checked through physical response writes and flushes. There is no HTTP
transaction handle, resume or automatic retry.

The [managed SDK methods and `remote transaction --read-only`
command](#explicit-transaction-client-contract) expose the same read owner over
FGP. The CLI file contains a JSON array and uses typed parameter strings; HTTP
uses the enclosing `statements` object and ordinary JSON parameter values shown
above. Regression sources are present; runtime qualification remains pending in
[implementation status](../IMPLEMENTATION_STATUS.md).

### Consistent read batches

`EXECUTE_READ_BATCH` evaluates one read statement for every supplied argument
set through one authorized native read session. Ordinary current reads share
that session's pinned snapshot. Explicit temporal selectors may choose
different committed cuts for different arguments; each result reports its own
exact `seq`. Selection alone does not pin later requests. Read rights, branch
and label/property scope remain identical to individual authorized reads, and
all results share one signed execution allowance. A later read cannot reset
the batch's row, node or work budget. Writes refuse without effects.

`EXECUTE_READ_STATEMENTS` accepts 1–32 distinct statement texts, each with its
own parameter map, through the same native batch owner. Each member retains
the EXECUTE payload layout, but its mode must be `Read` (0); non-read modes
refuse during encoding or decoding before dispatch. Native compilation still
checks that every text is a read. A later malformed or write-spelled statement
may follow earlier private read work, but no mutation or successful result
prefix escapes. This is the FGP counterpart of HTTP `/query-batch` with a
`statements` array. It does not create an explicit transaction or durable result.

`EXECUTE_PREPARED_READ_BATCH` reuses one connection-owned prepared read for
1–32 argument sets. The server attaches the immutable template once to one
fresh authorized read session and calls its native prepared-batch executor.
All original argument transcripts and owner/branch bindings are admitted by
that same permit before graph evaluation. Each execution binds its own values;
representative values used at PREPARE never become defaults. Current reads
share the new session's pin, and temporal arguments retain their individual
selected cuts. No parsing or catalog resolution is repeated for each record.

Prepared handles retain their ordinary connection, authority-refresh, release
and database-recovery fences. A missing, released, foreign or write-class
handle refuses; read authorization precedes that refusal. Native execution,
conversion and complete wire preflight finish before the first schema or row.
A later binding, execution, quota or representability failure emits no successful
prefix. The existing read-batch delivery owner provides byte/row flow credit,
generation and authority checks, callback cancellation and terminal draining.

Rust clients use `execute_prepared_read_batch(cx, handle, argument_sets)` or
`execute_prepared_read_batch_streaming(cx, handle, argument_sets, on_columns,
on_row, on_result_end)`. Streaming concerns delivery of the buffered native
answer. Every callback is provisional until the single batch terminal succeeds.
This operation adds no write, explicit transaction, durable result or retry
semantics; the write-only `EXECUTE_PREPARED_BATCH` keeps its existing contract.

These requests keep the existing version-1 header and all existing frame and
body bytes unchanged. Older servers reject an unknown request kind; clients
never retry it as independent reads or another operation. Each operation-specific
count bound is checked before allocating its vector, and all members share
the same decoded-value-node allowance and negotiated frame limit.

`EXECUTE_READ_BATCH` continues to reuse `ExecuteBatch` without adding a mode byte. Parameter names in
each set are strictly ascending and unique. The wire codec allows 1–1024 sets;
the current native served owner admits at most 32 reads. The entire request,
its argument values and every result are admitted before the first result
frame is released. Wire preflight also verifies every schema, cell and row
against the negotiated frame bounds. An individually unrepresentable later
result therefore refuses the complete batch without releasing earlier results.
Fragment packing respects the body-wide value-node ceiling as well as byte
and row bounds, including when a peer negotiates a large frame.

Delivery uses one server-minted child, the initiating request ID and complete
Ready binding, and one byte-and-row flow window shared by all results. Result
indexes are zero-based and contiguous in request order. The first chunk of
**each result** includes its columns, including for a result with zero rows;
continuations omit columns. Every row has that result's declared width. Its
selected `seq` stays constant through every fragment, and `last=true` closes
that result. A schema-only non-final first chunk is allowed when row credit
is exhausted. An empty continuation is not. No fragment interleaves results.

There is exactly one successful `READ_BATCH_RESULT_END`, after every requested
result has closed. Its result count must equal the request count and its row
count must equal all delivered rows. An individual result's `last` flag does
not accept the whole batch. EOF, a refusal or cancellation before the matching
terminal cannot be presented as a successful complete answer. Every physical
write and resumed flush rechecks live Warden authority and the admitted
database generation; recovery during credit or socket waits prevents a stale
successful terminal.

The Rust client offers `execute_read_batch` for a fully buffered answer and
`execute_read_batch_streaming` for callbacks during delivery.
`execute_read_statements` and `execute_read_statements_streaming` accept a
`Vec<Execute>` of distinct reads and use those same result types and callbacks.
For example, one request can return a graph summary alongside a detailed list
without allowing a concurrent writer to move the snapshot between them:

```rust
use fgdb_protocol::body::{Execute, ExecuteMode};

let answer = client.execute_read_statements(cx, vec![
    Execute {
        mode: ExecuteMode::Read,
        statement: "MATCH (n:Person) RETURN count(*) AS people".into(),
        parameters: vec![],
    },
    Execute {
        mode: ExecuteMode::Read,
        statement: "MATCH (n:Person) RETURN n.name AS name ORDER BY name".into(),
        parameters: vec![],
    },
]).await?;
```

The streaming form
reports columns as `(index, seq, names)`, rows as `(index, values)`, and each
result end as `(index, seq, rows)`. These callbacks remain provisional until
the single successful batch terminal returns. A callback error sends one
cancellation, suppresses all later callbacks and credit grants, drains the
request's terminal and returns the original callback error. A valid terminal
or server refusal permits connection reuse; a dropped future, malformed
response or incomplete stream requires reconnecting. Neither API retries an
argument set or falls back to independent reads.

Native execution remains buffered before delivery. These explicit operations
do not change ordinary queries or existing repeated rows-file reads, and
do not select native source streaming, ordered spilling, subscription or
difference execution.

The CLI selects the prepared form explicitly with `remote --prepared-batch
--rows-file <path> query <statement>`. It reads and validates the complete JSON
or CSV argument file, the 1–32-set bound and both wire envelopes before
credentials or a connection are opened. It prepares once from the first set's
structural types, then supplies every complete set through one prepared batch.
`--prepared-batch` requires buffered reads and is mutually exclusive with
`--consistent-batch`; the latter keeps its raw-statement semantics. Both paths
use the same indexed schema/row output and single successful `read_batch`
terminal. A refusal has no automatic retry or independent-read fallback.

### Finite historical NET differences

`EXECUTE_DIFF` compares one read's complete results at two explicit committed
revisions in the selected database's admitted history. Every entry carries its
exact **after-minus-before bag weight**: positive adds occurrences, negative
retracts occurrences. Successfully admitted and evaluated equal cuts return an
empty change set; reverse cuts reverse the signs. Equal cuts still validate
history availability, authority and execution budgets. Revision zero is a valid
explicit endpoint. This comparison covers
result membership and multiplicity, rather than a log of writes or a comparison
of row positions. Each endpoint keeps the query's own DISTINCT, ordering and
pagination semantics before the final result bags are compared. Explicit temporal
selectors within the statement and writes refuse; the request supplies both cuts.

The buffered profile evaluates both endpoints and consolidates their difference
before returning changes. The ordered profile uses the server's configured,
operator-owned scratch and bounded native difference cursor. Its supported
vertex and fixed-edge sources can feed unary `WITH`, computed filters, and
`UNWIND` stages. Every intermediate DISTINCT, ordering and page finishes before
the next stage, independently at each endpoint. Properties read through carried
vertices or edges resolve at that endpoint's cut under the same capability scope.
The published columns describe the final query result. An expression failure at
either endpoint fails the comparison before changed tuples are delivered, even
when a later `LIMIT 0` selects no rows. Unsupported source or relational profiles
and absent scratch refuse without switching modes. Host
execution limits and one execution's signed work allowance cover both endpoint
evaluations and the comparison; a second endpoint does not reset the permit.
The signed result-row allowance charges final changed tuples, never private
endpoint rows or absolute weights. An empty admitted difference can therefore
complete with a zero result-row allowance. Native source, evaluation and scratch
limits retain their separate scopes. Native snapshot-record limits include
carried-element property lookups and span both endpoints, as do native evaluator
work and scratch-entry limits.
No per-query directory or physical limit is accepted from the remote caller.

`EXECUTE_PREPARED_DIFF` rebinds the same read template for both cuts. The handle is
connection-owned, invalidated by authority refresh and explicit release, and
cannot name a write. Preparation preserves structural parameter types and exact
catalog resolution, not a snapshot or an execution permit. Every comparison
checks fresh live authority, branch and endpoint visibility. It uses the same
authorization scope at both cuts; prepared handles cannot bypass that scope.

Both requests require Ready binding on the control stream. Results use one
server-minted query child, retaining the initiating request ID and complete Ready
binding. The first `DIFF_RESULT_CHUNK` carries the columns even for an empty
answer. Subsequent chunks omit columns; every entry has the declared width and a
nonzero signed 128-bit weight. Ordinary value, depth, frame, name and row-count
bounds apply, including the shared body-wide value-node ceiling. Signed weights
are encoded as 16-byte big-endian two's-complement integers with no rounding.

Flow byte credit includes each encoded chunk and END header/body. Row credit
counts changed tuples, one per signed entry, rather than absolute multiplicity.
The client replenishes a fully consumed row window before waiting for natural
EOF. `DIFF_RESULT_END` carries the requested endpoint pair unchanged and the exact
sum of delivered entry counts. It carries no privileged evaluator or source
statistics. Every physical response remains protected by the server's current
authority check. Error or EOF after a prefix leaves the comparison incomplete;
there is no successful END for partial, cancelled or refused evaluation.

The client exposes `execute_diff` and `execute_prepared_diff` collecting methods,
which return `DiffAnswer { columns, entries, end }`, and corresponding
`execute_diff_streaming` / `execute_prepared_diff_streaming` callbacks returning
`DiffResultEnd`. It rejects changed endpoint metadata, a terminal count that
differs from delivery, schema drift, zero weights, foreign streams/requests and
credit violations. Callback failure sends one `QUERY_CANCEL`, suppresses further
callbacks and credit, drains the child terminal, and returns the original callback
failure. It never retries, reconnects or falls back to another execution mode.

The CLI uses the same finite operation:

```sh
fgdb --robot remote --addr 127.0.0.1:7688 --token-file reader.hex \
  --database social diff --before 7 --after 12 \
  'MATCH (n:Person) RETURN n.name AS name'

fgdb --robot remote --addr 127.0.0.1:7688 --token-file reader.hex \
  --database social --param limit=uint:20 diff --before 7 --after 12 --stream \
  'MATCH (n:Person) RETURN n.name AS name ORDER BY name LIMIT $limit'
```

`--stream` selects ordered execution; omission selects buffered. The command
accepts the existing typed parameters and TLS options. Both decimal-u64 cuts are
required before credential access. `--read-mode`, argument files, write options
and subscription limits are incompatible. Robot output is `diff_columns`, signed
`change` records and a final `result` with `kind:"diff"`. Revisions, signed
weights, changed-row count and inserted/retracted occurrence totals are exact
decimal strings. The CLI flushes each record and retains one decoded frame and
one encoded row, plus counters. It emits no selected-frontier substitute,
`snapshot_records`, `work_units` or `scratch_entries`. Only a matching END and
successful final output flush establish completion; a late refusal or output
failure leaves any earlier prefix incomplete.

HTTP clients can request the same buffered comparison with
`POST /v1/databases/<name>/query-diff` and their usual bearer token:

```json
{"statement":"MATCH (n:Person) WHERE n.age >= $floor RETURN n.age AS age","parameters":{"floor":18},"before":"7","after":"12"}
```

Both cuts are required unsigned decimal u64 values. Decimal strings preserve
the complete range in clients whose JSON numbers cannot represent every integer;
integer JSON tokens are accepted without conversion through floating point.
Fractional, exponent, negative, overflowing and missing cuts refuse. Ordinary
FGP statement/parameter bounds apply, and unknown request fields refuse. Read
authority is checked before body inspection. HTTP buffers the complete answer
and returns exact decimal strings for revisions, signed weights and tuple count:

```json
{"v":1,"columns":["age"],"changes":[{"weight":"-2","row":[{"type":"int","value":"30"}]},{"weight":"2","row":[{"type":"int","value":"31"}]}],"before":"7","after":"12","changed_rows":"2"}
```

Each row uses the existing typed JSON cell contract. The original database
generation and live output authority remain checked through physical delivery.
An HTTP difference has no row-level flow control or external-sort mode; use FGP
or `remote diff --stream` for the bounded ordered cursor.

Finite differences create no subscription registration, durable result handle,
cursor checkpoint, delivery acknowledgement or resumable changefeed. They do not
provide cross-branch comparison, mutation events or retention guarantees for
future requests. A later invocation must independently authorize and admit its
requested endpoints.

### Conditional writes at an exact revision

`EXECUTE_CONDITIONAL_WRITE` executes one native text write only when the selected
database is still at `expected_seq`. The request uses Ready binding on the control
stream. Fresh write authority is checked before waiting for the exclusive writer
and again after acquiring it. The healthy frontier is compared before parameter
conversion, binding, identity allocation or effects, and that same guard remains
owned through the normal native completion. A competing commit cannot pass
between the comparison and publication.

A mismatch returns `conflict`, with no effects and no disclosure of the current
sequence in the diagnostic. This applies even to a statement that would match no
rows or make no change. A matching no-effect write returns ordinary `ReadClosed`
without advancing the frontier. `RETURN` uses the same condition and keeps native
result admission before completion, including expression and row-limit refusals.
The capability's scope, signed limits, expiry and recovery fences remain active.

Rust clients call `execute_write_if_current(cx, expected_seq, text, parameters)`
or `execute_write_if_current_streaming` with the ordinary columns/row callbacks.
Results use `SNAPSHOT_RESULT_CHUNK` and `SNAPSHOT_RESULT_END` with the ordinary
`WriteCommitted` or `ReadClosed` outcome. Callback cancellation stops delivery;
it cannot undo effects that already committed. The client never turns a conflict
into an unconditional write, retries automatically, or treats `outcome_unknown`
or a disconnect as proof that nothing committed.

The expected revision belongs to the selected database incarnation. Use a
revision observed from that same database; a bare sequence is not globally
meaningful across independently created or replaced databases. This is a
conservative condition on the whole database: even an unrelated intervening
commit causes conflict. It provides no property-level conflict detection,
historical rebasing, durable retry identity or cross-request transaction.

```sh
fgdb --robot remote --addr 127.0.0.1:7688 --token-file writer.hex \
  --database social --param age=int:31 write --if-current 12 \
  "MATCH (n:Person) WHERE n.name='Ada' SET n.age=\$age RETURN n.age AS age"
```

`--if-current` requires one unsigned decimal u64, including zero. It applies
only to plain text `remote write`, with the existing typed parameters and TLS
options. Argument-file batches and prepared JSONL input cannot use this flag.
Output remains the ordinary versioned write contract; a conflict is a query
refusal with robot code `conflict` and exit status 3. The caller can read the new
state and decide whether to issue a new conditional request.

`fgdb remote ... branch-head` (Rust `current_branch_head(cx)`) reads the
branch-wide write precondition. Discovery requires unattenuated graph
visibility and write permission. The client sends an empty GET_BRANCH_HEAD
body on the selected control stream and receives one BRANCH_HEAD tagged
value. The token is `empty` or `<positive-sequence>@<64 hex digits>` in
human CLI output. Pass it to `fgdb remote ... write --if-head "$head" <gql>`.
Both the success reply and the branch mutation are fenced by database
generation and live credentials. Legacy unrecorded history refuses discovery.

A write transaction can also begin with `BEGIN_HEAD_TRANSACTION` carrying
one tagged BRANCH_HEAD. The server compares it under the writer before
creating the native workspace and compares it again under the final COMMIT
writer. Even an unrelated intervening commit makes completion return Conflict
and discards every staged effect. Rows already delivered remain provisional.
The transaction can also be rolled back explicitly. Use
`fgdb remote ... --statements-file steps.json transaction --if-head "$head"`
or the Rust client's `begin_transaction_if_head`.

For a marker-bound precondition, the Rust client accepts
`execute_write_if_head(cx, expected, text, parameters)`. The
`EXECUTE_HEAD_WRITE` body starts with an empty tag (0) or a recorded tag
(1, followed by a positive big-endian u64 sequence and the 32 Chronicle
chain-hash bytes). The ordinary statement text and parameter map follow.
The server compares both fields while holding the same exclusive writer
through completion. A nonempty legacy frontier without a recorded head
refuses even the empty guard. A conflict reveals neither the actual marker
nor the statement result. The client never downgrades to a sequence check.

For both conditional and unconditional text writes, the remote CLI reports
`kind: "written"` and the terminal's `outcome`. A published write reports
`write_committed`. A write that finishes without advancing the frontier
reports `read_closed`. Both may return rows and report their selected sequence.

HTTP exposes the same operation as
`POST /v1/databases/<name>/write-if-current`, using the usual bearer token:

```json
{"statement":"MATCH (n:Person) WHERE n.name=$name SET n.age=$age RETURN n.age AS age","parameters":{"name":"Ada","age":31},"expected_seq":"12"}
```

The required `expected_seq` accepts a decimal string or an exact integer JSON
token, with no floating-point conversion. Invalid, negative, fractional,
overflowing and missing values refuse, as do unknown fields. Write permission
precedes body inspection. A stale condition is HTTP `409` with code `conflict`;
success retains the ordinary HTTP write result and physical output guards. The
existing unconditional routes, prepared writes and atomic batches retain their
own contracts; this request does not silently select those paths.

HTTP clients can also bind the complete recorded revision with
`GET /v1/databases/<name>/branch-head` and
`POST /v1/databases/<name>/write-if-head`. Head discovery requires whole-branch
write authority: a hash of the whole branch cannot be exposed through a restricted
graph projection. The GET response is `{"v":1,"head":null}` at origin, or
`{"v":1,"head":{"seq":"12","chain_hash":"<64 hexadecimal digits>"}}` after a write.
The sequence is returned as decimal text to preserve every u64 in JSON clients.

Copy that `head` value to the required `expected_head` field beside the ordinary
`statement` and optional `parameters`. Explicit null requires an empty recorded
history; omitting the field refuses. A recorded head requires a positive exact
decimal sequence and exactly 32 hash bytes. Unknown head/body fields, fractional
or overflowing sequences and malformed hashes refuse. Both the sequence and
hash are compared under the same native writer guard before query binding.
A reused sequence with a different chain therefore conflicts, including after
history replacement. No-effect writes preserve the head, and successful RETURN
writes retain the usual result shape. Stale guards return HTTP 409 without
disclosing the current head. This is a write precondition, not an idempotency
key; clients must still handle uncertain write completion without blind replay.

### Authority refresh

FGP connections may narrow their authority between statements with
`Client::refresh_authority(cx, credential)`, before or after database selection.
The replacement and current tokens must both authenticate under the same served
database issuer and remain live. Every effective restriction must be equal or
narrower: branch, rights, label clauses, relations, visible properties, work/node/
row ceilings and validity window. Label clauses remain conjunctive any-of tests;
property denials participate in the comparison. Independently issued credentials
are accepted only when their effective authority satisfies these same checks.
This does not renew expiry or restore a permission removed by an earlier refresh.

Each accepted refresh preserves the transcript and all selected database fields,
advances the authentication generation exactly once, and fences old headers.
AUTH_REFRESH uses the old binding; AUTH_REFRESHED uses the successor binding in
both header and body. The client checks that exact successor before accepting the
body. A refused replacement receives `unauthenticated` under the old binding and
leaves the connection unchanged. Malformed framing remains a protocol error.
The new credential is rechecked for expiry and issuer retirement at every
physical response write/flush, including before selection. A lost response
requires reconnecting; this ephemeral operation has no durable retry record.

An active result or subscription receives `busy` for AUTH_REFRESH. Finish or
cancel that child before refreshing. Existing permits and their counters are
never replaced or reset; subsequent executions use fresh per-execution permits
under the narrowed ceilings. This quiescent profile does not claim authority
replacement for an active child, lifetime quotas or durable revocation.

`crates/fgdb-server` composes the embedded engine behind this machine over
asupersync TCP or TLS 1.3. The `fgdbd` binary serves one or more databases; `fgdbd
token` mints capability tokens and `fgdbd keygen` writes owner-only key files.
The CLI's `fgdb remote` and `fgdb_protocol::client::Client` are its clients.

### HTTP/2 FGP

`fgdbd serve --http2-listen <ip:port>` and
`Server::serve_http2(cx, listener, Http2Config)` serve the existing native
connection machine over one bidirectional HTTP/2 request stream. Clients send
`POST /v1/fgp`, `content-type: application/fgp`, an allowed `:authority`, and
`:scheme` matching the actual transport. Cleartext uses HTTP/2 prior knowledge;
TLS requires TLS 1.3 and `h2` ALPN. HTTP/1 Upgrade is not negotiated.

The native CLI selects this carrier with `fgdb remote --http2 --addr <ip:port>`
for all remote operations. `--http2-host host[:port]` overrides the authority,
which otherwise comes from the dial address; it accepts no URL, path, query,
userinfo or credential. `--http2` is mutually exclusive with `--websocket`.
The ordinary paired `--tls-server-name` and `--tls-ca-file` flags enable TLS
with required `h2` ALPN and no plaintext fallback. Rust clients construct an
`Http2Target` and call `Client::connect_http2`, or supply an established verified
transport to `Client::connect_http2_stream` with its actual secure flag.

Client admission sends only the bounded HTTP/2 preface, settings and request
headers until an exact HTTP 200 / `application/fgp` response is accepted.
Informational responses, redirects, duplicate or conflicting framing headers,
trailers and premature END_STREAM refuse before any FGP HELLO or credential.
One thirty-second context-clock deadline spans carrier setup through AUTH_OK;
cancellation and expiry also wake a blocked lower write, flush or read. Native
database selection and all subsequent operations retain the existing client
state machine. There is no reconnect, request retry or uncertain-write replay.

The response is `:status: 200` with `content-type: application/fgp`. Each
direction's DATA payloads concatenate into unchanged FGP bytes: DATA boundaries
may split an FGP header or body, or contain several native frames. The HTTP
response admits only this carrier. Clients still perform native
HELLO/AUTH/SELECT_DATABASE, and ordinary FGP bindings, request IDs, child streams,
prepared statements, transactions, query cancellation and subscriptions remain
owned by the same session machine. Native child streams multiplex inside the
single HTTP/2 request; additional HTTP/2 request streams are refused.

`Http2Config::new(hosts)` requires explicit hostnames without ports, or bracketed
IPv6 literals. Request authorities may include a valid numeric port. Matching
is ASCII case-insensitive, with no wildcard, userinfo, escaped host or path.
`--http2-allow-host` replaces the CLI's localhost/loopback/listen-IP defaults.
Duplicate headers, conflicting Host, browser Origin, request trailers,
Content-Length, transfer/content encodings and connection/upgrade headers
refuse before native authentication. This dedicated endpoint has no CORS,
HTTP/2 JSON route or gRPC interpretation. Tokens belong in FGP AUTH, never the URL.

The foundation owns HTTP/2 framing, HPACK, stream legality and flow windows.
The adapter fixes a 16-KiB wire-frame payload ceiling, an 8-KiB decoded header
list ceiling, 128 fields, and a 65,535-byte retained receive-DATA window. Raw
frame input has a separate bounded read-ahead allowance. Up to 32 queued
controls, one active control frame and coalesced credit counters are retained.
Application consumption releases DATA credit; discarded padding is credited
once. A sender blocked by stream or connection credit continues consuming
bounded HTTP/2 control traffic. Ordinary FGP byte/row credit remains separate.

At most one 16-KiB outgoing DATA frame retains its exact unacknowledged suffix.
Every physical server application write or flush remains under the native writer's
fresh authorization check. Reads may drain incoming bytes while output is
partial, but cannot emit or flush protected output. Guarded writes can service
controls at complete DATA boundaries; controls never interleave into a partial
frame. The TLS read fence defers opportunistic output with Pending, without
self-waking or poisoning the duplex connection. HTTP/2 framing does not add an
adapter retry or change an uncertain write into a successful result.
Client TLS transports retain ordinary native-client cancellation and buffering
behavior; they do not claim the server's authorization fence.

One 30-second context-clock deadline spans the preface and request through the
native READY flush, in addition to the existing bounded TLS handshake. Reset
or connection failure uses native disconnect behavior and abandons an
uncommitted workspace. Request END_STREAM closes only the input half after
buffered bytes are consumed; normal peer GOAWAY can leave the admitted request
running. A client requires the server's GOAWAY last-stream ID to cover its
locally initiated request; an excluded request fails without replay.
Neither HTTP 200, END_STREAM, transport flush nor disconnect is a
durable result ACK/release. Durable retention and resumption remain unimplemented.

The optional `fgdb-protocol/http2` feature enables this carrier through the
existing pinned foundation's `http2-streaming` support. Tests use an independent
foundation-driven peer and the production client for authenticated queries,
writes, prepared streams, subscriptions, transactions, flow-window turnover
and TLS ALPN. Client regression sources also exercise fragmented admission,
credential withholding, context-clock expiry and cancellation in each blocked
I/O lane. Qualification remains open in
`IMPLEMENTATION_STATUS.md`; regression source is not a passing runtime verdict.

### WebSocket FGP

`fgdbd serve --websocket-listen <ip>:<port>` adds a dedicated HTTP/1.1 upgrade
listener at exactly `/v1/fgp`, with required WebSocket subprotocol `fgp.v1`.
Rust hosts call `Server::serve_websocket(cx, listener, WebSocketConfig)`.
The upgrade then enters the ordinary FGP connection machine; it does not
select a database, accept a token, execute a query, or create a second result
ownership model.

`WebSocketConfig::new(hosts, origins)` requires explicit hosts without ports
(bracketed IPv6 literals are accepted). The CLI defaults to localhost,
127.0.0.1, [::1] and the listen IP; `--websocket-allow-host` replaces that
list. A request Host may append a valid numeric port. A present Origin must
exactly match one `--websocket-allow-origin`, including scheme and port.
Origins have no path or wildcard. An absent Origin is allowed for native
clients, which still authenticate through FGP. With no allowed origins,
browser upgrades refuse. URL credentials and query strings are rejected.

Upgrade headers are bounded to 16 KiB and 128 fields. The endpoint requires
an exact GET/HTTP/1.1 request, refuses duplicate or malformed headers and
Content-Length/Transfer-Encoding, and requires an offered `fgp.v1` token.
The foundation validates RFC 6455 keys and upgrade fields and generates the
accept response. Compression is not negotiated. Policy and malformed-header
refusals share an HTTP 400 response without database information. One absolute
30-second establishment allowance covers both the HTTP upgrade and FGP setup
through the final READY flush; TLS has its separate existing 10-second limit.
Server drain and cancellation wake unfinished setup.

Binary WebSocket messages form one byte stream: an FGP frame may span messages
and multiple FGP frames may share a message. RFC fragmentation is admitted
under a cumulative message-size limit equal to the server's maximum FGP frame
size. Text messages refuse. The foundation frame codec validates masks,
control frames, reserved bits and frame lengths. Output is chunked into bounded
binary messages. Native FGP frame limits, flow credits and signed query budgets
remain active independently of the WebSocket carrier.

The adapter retains partial framing across Pending polls and records exact
payload progress. A fresh FGP output check precedes each application write or
flush attempt; reads never flush dirty application output. Ping/Pong and Close
cannot interleave into a partially written application frame or drain protected
TLS bytes. Cancelling after any lower write attempt fails closed because a
header or ciphertext prefix may already have escaped even when zero FGP bytes
were acknowledged.

When TLS is enabled this listener uses `wss://` with `http/1.1` ALPN and the
same TLS 1.3 identity and admission path as HTTPS. The native Rust client opens
this transport using `WebSocketTarget::new(authority)` and
`Client::connect_websocket(cx, target, address, credential)`. For WSS, complete
certificate/name verification and HTTP/1.1 negotiation before passing the
transport to `Client::connect_websocket_stream(cx, target, stream, credential)`.
Targets contain only a validated HTTP authority; path, credentials, query
strings and redirects are unavailable. Native clients send no Origin header.

The client uses the foundation's context-entropy handshake and verifies the
exact accept transcript and `fgp.v1` response before sending HELLO or AUTH.
It rejects extensions, duplicate/malformed headers and body framing, bounds
headers to 16 KiB/128 fields, and retains co-read binary bytes. One absolute
30-second context-clock deadline covers its setup through AUTH_OK, including
TCP establishment for `connect_websocket`; cancellation wakes blocked setup.
The server's independent establishment deadline still runs through READY.

`fgdb remote --websocket` uses this path for every operation. Host defaults to
`--addr`; `--websocket-host host[:port]` overrides it and requires `--websocket`.
The existing paired TLS flags select verified WSS with HTTP/1.1 ALPN. Direct
FGP retains its `fgp/1` ALPN. No failed upgrade or TLS handshake retries through
another transport. Browser clients select `fgp.v1`, use binary messages, and
implement the same FGP handshake and frame contract.

Regression sources cover framing, fragmentation, masks, bounded allocation,
partial writes, control replies, cancellation, HTTP policy refusals, real FGP
transactions and scoped flow-controlled reads, and encrypted WSS delivery.
These sources have independent review and scoped pinned formatting checks.
Native compilation and execution qualification are recorded in
`IMPLEMENTATION_STATUS.md`; the adapter and integration qualification beads
remain open (`fgdb-w10-adapters-b1f`, `fgdb-qualify-integrated-nov22-maz0p`).

TLS is configured with the paired `fgdbd serve --tls-cert-file <chain.pem>
--tls-key-file <key.pem>` options, or the embedded host's
`TlsConfig::from_pem_files` and `Server::enable_tls`. The identity is validated
at startup; key files must be owner-only on Unix. The setting protects every
configured FGP, HTTP/1.1, HTTP/2, WebSocket and Bolt listener, with no plaintext retry after a failed
handshake. The foundation owns TLS 1.3, certificate parsing, record protection
and verification; early data is disabled, handshakes have a ten-second limit,
and server drain cancels unfinished handshakes. FGP requires ALPN `fgp/1`,
HTTP/1.1 JSON and WSS require `http/1.1`, HTTP/2 FGP requires `h2`, and Bolt retains its driver-compatible encrypted
magic/version exchange without mandatory ALPN. TLS does not replace Warden.

The CLI pairs `--tls-server-name <name>` and `--tls-ca-file <ca.pem>` on
`fgdb remote`; the explicit CA bundle and hostname must verify before any FGP
credential is sent. Hosts can pass an already verified foundation TLS stream
to `Client::connect_stream`. No disabled-verification option is provided.
For other clients use HTTPS or `bolt+s://`/`neo4j+s://` with normal certificate
verification. Plain TCP remains available when the operator omits TLS config.

TLS preserves physical output fencing: each outer write/flush poll permits
at most one ciphertext write or flush, so buffered TLS records return through
the existing capability authorizer before their next physical I/O attempt.
Reads cannot flush pending protected ciphertext. This continues the existing
cooperative expiry/issuer-retirement fence; it adds no durable audit release
or time-authority evidence. The handshake is completed before protected
application output is admitted.

- **Handshake.** HELLO selects version 1 and the smaller of both frame
  limits. AUTH carries a Warden capability token; a token no served issuer
  accepts, a bad signature and a malformed token share one `unauthenticated`
  refusal, and the connection closes. The session binding is a keyed BLAKE3
  of the HELLO/HELLO_ACK transcript digest and the AUTH body digest under a
  per-process server secret, derived before AUTH_OK is encoded. A database
  that does not exist and one this token may not select share one
  `not_found_or_unauthorized` reply, and the connection stays authenticated.
  READY's incarnation is a keyed digest of the namespace under that secret,
  so every server restart presents a new incarnation; its authority
  commitment binds the namespace and the issuer's policy epoch.
- **Statements.** EXECUTE runs one GQL statement through a capability
  session constructed fresh for that statement from the connection's token,
  so signature, scope, expiry, signed budgets and issuer retirement are
  rechecked per statement, and scope applies before expansion (FG-INV-20). A
  read runs on a read-only authorized session pinned to exactly the frontier
  its END reports; a write statement presented as a read is refused, never
  reinterpreted. A write is one autocommit program through an authorized write
  session; its END reports the commit sequence. A `CREATE`/`INSERT ...
  RETURN` instead runs as one authorized insertion query (ReadWrite rights,
  matched inputs masked before selection) whose projected rows stream before
  the END that reports its commit: the rows come from the creation itself,
  never a rescan, and are released only once the commit is decided. Names
  resolve through the
  operator's bindings for that database, the CLI's `--label/--relation/
  --property` contract, because the engine has no durable catalog yet.
- **Prepared native statements.** Read PREPARE parses and admits one native read template
  under fresh read authority, charging the statement bytes to its signed work
  allowance before selector parsing or catalog resolution. Representative
  parameter values establish structural operand types; their values do not
  become defaults. Preparation executes no graph query and retains no snapshot
  pin. PREPARED returns a random nonzero 128-bit handle owned by that connection.
  EXECUTE_PREPARED supplies every argument again, binds it as data, and uses the
  existing authorized native executor with fresh scope, expiry and signed
  execution budgets at the current frontier (or the query's explicit historical
  selector). Branch selectors remain restricted to the selected trunk. Writes
  and capability-prohibited `id()`/`elementId()` refuse during preparation.

  Execution mode is explicit: `PreparedExecutionMode::Buffered` (wire 0) uses the
  broader eager native profile; `PreparedExecutionMode::SourceStream` (wire 1)
  opens the same credit-driven row or aggregate source as native read-stream
  execution below; `PreparedExecutionMode::OrderedStream` (wire 2) uses the host's
  private external sorter and then streams its completed final rows. Unsupported
  profiles or a missing ordered-read host configuration refuse without an eager
  retry. Source and ordered execution import shared immutable catalog bindings
  into a fresh authorized session and rebind operands without reparsing or
  re-resolving names. The new snapshot and cumulative permit last through every
  credit pause. Ordered execution uses
  `Database::authorized_prepared_ordered_read_session` with fresh private files.
  The retained template owns neither that snapshot, scratch nor execution
  arguments.

  Write PREPARE appends the single canonical tag `1` after the parameter map.
  The original read encoding is unchanged; an older peer refuses the extra
  byte before installing a template. Omitting the byte selects read admission,
  which refuses write syntax. Explicit `0`, unknown tags and additional trailing
  bytes are noncanonical. The server compiles and binds one stats-only native
  write script under fresh Write authority and signed preparation work, checks
  the host statement ceiling, then discards representative operands. Preparation
  performs no graph observation, identity allocation or mutation. `RETURN` and
  the separate dynamic UNWIND mutation profile refuse. Read-dependent scripts
  such as MATCH mutations and MERGE require ReadWrite rights even at preparation.
  Template admission does not authorize every eventual effect: attempted-field
  and before/after-image checks remain mandatory at execution. Symbol-existence
  diagnostics retain the existing operator-owned catalog contract; preparation
  is not a catalog masking or discovery boundary.

  `PreparedExecutionMode::Write` (wire 3) executes only a write handle, using the
  existing authorized native script executor and one fresh live allowance. All
  operands bind before graph work; the complete script commits atomically at
  the current frontier. Every invocation rechecks authority and recovery
  generation, including after waiting for another writer. Empty columns/rows
  precede `WriteCommitted` or no-effect `ReadClosed`; identity receipts are not
  constructed, so `max_rows=0` ingestion grants remain usable. Any read delivery
  mode on a write handle, or Write on a read handle, refuses without graph work.
  Unknown completion is preserved and never automatically replayed. The legacy
  `PreparedReadMode` type name aliases `PreparedExecutionMode`; read-only client
  methods reject Write locally before sending a request.

  EXECUTE_PREPARED_BATCH reuses the same write handle for a nonempty sequence
  of complete operand maps. The retained compiler/catalog bindings are reused
  without resending or reparsing statement text. All maps bind before graph
  work, then the records execute in order as one atomic program under one fresh
  signed allowance and the host's total expanded-statement limit. Preparation
  and each batch invocation are separate operations. A bad final argument set
  or any precommit execution failure publishes no prefix. Read handles refuse;
  no mode conversion or per-record fallback occurs. Its completion, uncertain
  outcome and handle-lifetime rules are the same as a single prepared write.

  The execution body now requires this mode byte immediately after the handle.
  Clients and servers using the earlier handle-plus-parameters body must be
  updated together; an unknown mode is noncanonical. The callback client API
  likewise takes the mode immediately after `cx`.

  A connection retains at most 64 templates and 4 MiB of original statement
  bytes; those are template-count/source-text ceilings, not an allocator-wide
  bound on compiled structures. RELEASE_PREPARED releases one handle and
  returns PREPARED_RELEASED with the same handle; unknown or already-released
  handles have the same successful release response. Executing an unknown,
  released or foreign-connection handle produces a uniform statement refusal.
  AUTH_REFRESH discards the entire cache. Database recovery permanently fences
  every old template, including one already borrowed for execution; preparing
  again after recovery creates a new owner. Disconnect releases the cache.

  Prepared reads use ordinary SNAPSHOT_RESULT chunks, exact flow credit,
  cancellation and live send guards. PREPARE, EXECUTE_PREPARED, EXECUTE_PREPARED_BATCH and
  RELEASE_PREPARED refuse busy while another statement or subscription owns
  the connection. They create no transaction owner, durable prepared
  transaction, durable result, or reconnect/resume token.

  The Rust client exposes `prepare_read`, `execute_prepared`,
  `execute_prepared_streaming`, `prepare_write`, `execute_prepared_write`,
  `execute_prepared_batch`, and
  `release_prepared`. For example, after
  selecting the database:

  ```rust
  let handle = client.prepare_read(
      cx,
      "MATCH (n:Person) WHERE n.age >= $min RETURN n.name AS name",
      vec![("min".into(), WireValue::Int(0))],
  ).await?;
  let adults = client.execute_prepared(
      cx, handle, vec![("min".into(), WireValue::Int(18))],
  ).await?;
  let seniors = client.execute_prepared(
      cx, handle, vec![("min".into(), WireValue::Int(65))],
  ).await?;
  client.release_prepared(cx, handle).await?;
  ```

  To make prepared execution pull its native source under credit:

  ```rust
  let handle = client.prepare_read(
      cx,
      "MATCH (n:Person) WHERE n.age >= $min RETURN n AS id, n.age AS age",
      vec![("min".into(), WireValue::Int(0))],
  ).await?;
  let outcome = client.execute_prepared_streaming(
      cx,
      PreparedReadMode::SourceStream,
      handle,
      vec![("min".into(), WireValue::Int(18))],
      |columns| { println!("{columns:?}"); Ok(()) },
      |row| { println!("{row:?}"); Ok(()) },
  ).await?;
  client.release_prepared(cx, handle).await?;
  ```

  A top-level `WireValue::Count(u64)` binds an exact `UInt64` operand, including
  `FOR SYSTEM_TIME AS OF SEQ $cut`, `SKIP $skip` and `LIMIT $limit`.
  `WireValue::Int(i64)` remains a signed operand. Counts inside lists/maps,
  wide sums and exact averages are not graph scalar arguments.
- **Native source streams.** `EXECUTE` mode 3 (`ExecuteMode::ReadStream`)
  opens one authorized native cursor and lets row and byte credit drive its
  source. The immutable generation, native source position and one signed
  execution allowance stay attached through every pause. The writer lock is
  released before delivery. Recovery and live authority guards fence source
  pulls and physical output; at cursor pauses, cancellation or disconnect
  drops the cursor without reading the remaining graph. A late error is an
  ERROR after the previously delivered prefix, never a successful END or an
  automatic retry.

  The supported row profile is the native cursor's identity-leading order:
  vertex rows begin with the scanned vertex; directed fixed-edge rows begin
  with the captured root edge, followed by every additional edge identity for
  connected fixed joins. An undirected root also requires its root-source
  vertex immediately after the root edge to distinguish orientations. Admitted masked scalar columns and
  native existence probes, DISTINCT and SKIP/LIMIT retain their normal cursor
  semantics. Computed projections can instead explicitly order by the
  complete ascending source identity prefix, provided the native input also
  proves that identity order. The bound projection may move
  these keys or keep compiler-private keys outside visible output; it evaluates
  every original expression under the same meter and admitted property readers
  before trimming private cells. Resident sources admit vertex, directed/undirected edge
  and fixed-join computations without a sort or collected answer. The final
  page does not suppress skipped or suffix expression failures. Descending or
  incomplete identity orders, DISTINCT for this computed profile, arbitrary
  relational barriers, metadata reads and random draws still refuse.

  Configured cold/buffered sources also admit computed vertex, single-edge and
  fixed-hop join profiles, including prepared historical reads and private identity keys.
  Every element property read must target a direct column for the current root
  vertex, a currently bound edge or one of its endpoints. The
  complete bounded field demand includes native predicates, the source
  projection and every outer expression, before capability masking and source
  construction. The existing asynchronous vertex, edge or join compiler still admits
  the entire physical source. Evaluation borrows the admitted record, charges
  copied payloads before allocation, and retains the output's memory guard
  independently of the cursor. One cumulative native/signed allowance covers
  source and VM work; only selected delivered rows spend result-row credit.
  SKIP/LIMIT does not hide projection failures in the skipped or suffix rows.
  Both undirected orientations share one admitted edge record and its growing
  VM charge; neither projection performs another history lookup or endpoint
  admission. The complete edge/source identity prefix remains required for
  undirected output. Fixed-hop joins retain the complete active binding frame
  until the VM finishes, before backtracking can remove a child. Property
  copies and VM allocations grow the independent returned join guard, so a
  delivered computed row stays charged after its source records disappear.
  Chains, branches, cycles and native edge-reuse rules retain their occurrence
  semantics and complete traversal identity prefix. Computed lists and maps
  use this same VM; terminal optional expansions, indirect element reads and
  native collection/probe sources outside the admitted asynchronous profile
  refuse before source construction.

  Vertex and fixed-edge aggregates also use the native cursor:
  the first credited demand consumes the complete authorized input and later
  demands move completed groups out. Grouping, HAVING, aggregate expressions,
  DISTINCT, ordering, paging and admitted historical reads retain their native
  semantics. Count, wide integer sum and exact rational average values retain
  their wire types. Only delivered groups spend the signed row allowance;
  source work, scratch and node limits still govern the entire input, including
  an aggregate with LIMIT 0. Input failures precede all aggregate output.
  The first aggregate pull is synchronous: transport QUERY_CANCEL is handled
  again when that pull returns; native context and budget checkpoints remain
  active throughout accumulation.
  Unsupported projections, orders, compound facades and source shapes return
  a statement refusal before candidate reads. Ordinary `Read` and prepared
  `Buffered` reads retain their broader eager execution semantics.
  `execute_prepared` selects `Buffered`; callback execution selects its mode
  explicitly. Only `ReadStream` and prepared `SourceStream` make transport
  credit drive native source execution.

  The adapter retains at most a negotiated frame of rows and one pending row
  whose encoded size is known but awaits byte credit. A row exceeding the frame
  bound is refused. Native source/probe scratch, aggregate group state and the
  pinned generation have their existing separate policy/lifetime bounds.
  Aggregate argument DISTINCT and COLLECT retain governed in-memory state;
  the frame bound does not bound their total accumulator memory. With zero row
  credit, no source pull occurs, including an EOF probe. A LIMIT-exhausted cursor
  can send END with byte credit alone; natural exhaustion may need one further
  row grant after an exact full window. Raw clients must replenish consumed row
  credit until END or ERROR. The Rust client does this automatically:

  ```rust
  use fgdb_protocol::body::ExecuteMode;

  let outcome = client.execute_streaming(
      cx,
      ExecuteMode::ReadStream,
      "MATCH (n:Person) RETURN n AS person, n.age AS age",
      vec![],
      |columns| { println!("{columns:?}"); Ok(()) },
      |row| { println!("{row:?}"); Ok(()) },
  ).await?;
  ```

  This remains an ephemeral FGP result: there is no resume token, retained
  durable result, background query task, spill, or per-page requery. Embedded
  callers use `AuthorizedReadSession::stream_send` for the same Send-capable
  cursor. The original `stream` API still accepts thread-local host clocks.
- **External ordered streams.** `EXECUTE` mode 4 (`ExecuteMode::ReadOrdered`)
  and prepared `OrderedStream` use the authorized native external sorter over
  vertex scans, fixed-edge joins and admitted probes. Property-only projections,
  compiler-admitted hidden sort keys, DISTINCT and final SKIP/LIMIT retain the
  query's native semantics, including historical cuts. Scope masking precedes
  input expressions, ordering and distinctness. With the configured cold source,
  edge-rooted fixed-hop inputs also admit sequential correlated OPTIONAL MATCH
  scopes and checked required fixed-hop continuations. Each optional scope owns
  its null-extension decision; source errors, cancellation and resource refusals
  never establish absence. These inputs use the same scoped external ordering
  and aggregate owners, including prepared historical execution.
  Terminal COUNT/SUM/AVG/MIN/MAX
  and COLLECT use the same scoped complete-relation source and bounded external
  reducer, including admitted WITH/UNWIND/set inputs and prepared historical
  cuts. Their native HAVING, output DISTINCT, ordering and paging finish before
  delivery. Counts retain u64, integer sums i128 and exact averages their reduced
  numerator/denominator. COLLECT and COLLECT DISTINCT preserve native occurrence
  order; each resulting value must fit its admitted memory and row ceilings.
  Complete input validation and reached completed-group expressions still run
  beneath LIMIT 0. Unsupported sources and terminal output expressions requiring
  graph-element property/metadata reads refuse before query input is read or
  written to scratch.
  Input-stage property reads remain capability-scoped. Native aggregate
  streaming also remains available through `ReadStream`/`SourceStream`.

  The operator enables this mode per database with
  `fgdbd serve ... --database <name>=<path> ... --query-scratch-dir <directory>`.
  The directory must already exist. Embedded hosts set
  `DatabaseConfig.ordered_reads = Some(OrderedReadConfig::new(directory))` and
  may adjust its physical limits. Defaults are one shared 64 MiB tracked spill
  buffer pool, four concurrent ordered sessions, three files of at most 512 MiB
  each per session, at most 100,000 input rows, 256 rows per initial sort run,
  1,024 sort runs, 32 KiB pages, 1 MiB encoded rows and 10,000,000 sort-work
  units. Each file additionally allows at most 8,192 runs and 128 MiB per run.
  Every intermediate append spends its file quota. The complete sort-work
  ceiling is reserved from the signed execution permit before source work;
  source work and final delivery spend the same permit. Signed rows count only
  final delivery. Requests supply neither scratch paths nor physical limits.
  A database with no ordered-read configuration returns a statement refusal.

  Setup processes controls and observes disconnect, shutdown and recovery even
  while filesystem admission is pending. Once execution has been admitted, a
  columns-only chunk announces its real child stream before the sort's first
  poll, allowing QUERY_CANCEL to address that work. The server retains the same
  pending admission, sort or row-read future across PING and WINDOW_UPDATE;
  controls cannot restart a partial scratch operation. The complete sort and
  final query window finish before the first result row. Byte and row credit
  then govern final spool reads and output; they do not govern input sorting.
  At most one result frame and one measured row awaiting byte credit are held
  by the adapter. Live capability and served-generation checks surround each
  asynchronous operation and protected physical output poll. Recovery holds no
  operation lease across a pending filesystem call or a client credit wait.

  On Unix, admission creates exclusive mode-0600 files and unlinks them before
  writing query data. Closing their private descriptors retires scratch on
  completion, refusal, cancellation or disconnect. Creation and unlink run in
  one foundation blocking-I/O task, so cancellation cannot strand a named
  partial result. An unlink failure can leave an empty file. This is ephemeral
  scratch with no durable result, resume token or recovery manifest. The
  decoded source graph remains resident; the shared pool accounts for tracked
  spill buffers, not all source, wire or foundation-I/O memory. The session
  concurrency ceiling and logical work reservations do not count cancelled
  foundation syscalls that finish against already unlinked descriptors.
  Synchronous bounded work observes controls at its next poll boundary.

  ```rust
  let outcome = client.execute_streaming(
      cx,
      ExecuteMode::ReadOrdered,
      "MATCH (n:Person) RETURN n.name AS name ORDER BY n.age DESC LIMIT 20",
      vec![],
      |columns| { println!("{columns:?}"); Ok(()) },
      |row| { println!("{row:?}"); Ok(()) },
  ).await?;
  ```

  The remote CLI selects these paths with
  `fgdb remote ... query --read-mode source|ordered <gql>`; `buffered` is the
  default. Source and ordered modes flush columns and each row without collecting
  the complete answer. Their robot columns record has `stream=true` and no
  `seq`: the effective query cut arrives only in END and is included in the
  successful final rows result. A late refusal, EOF or output failure leaves
  the earlier prefix incomplete and emits no successful result. Use
  `--param cut=uint:7` for an exact unsigned temporal or window operand;
  `uint:` accepts the full `u64` range and retains its type separately from `int:`.
- **Results.** Every result is the session-owned, ephemeral
  SNAPSHOT_RESULT class on a server-minted 128-bit child stream. The first
  chunk carries the columns. Each chunk is sized to the stream's available
  credit (bytes including the header, and rows) when it is assembled, so the
  server never waits for a grant the client could only send after receiving
  that chunk; END is charged too. The client models that credit exactly and
  replenishes it whenever less than one maximal frame or zero rows remain.
  While a stream waits for credit the server keeps reading: WINDOW_UPDATE,
  QUERY_CANCEL (answered with a stream-scoped `cancelled` ERROR), PING and
  DRAIN get through, and a second EXECUTE is refused `busy`. A late
  WINDOW_UPDATE or QUERY_CANCEL for one of the last 64 finished streams is
  accepted and ignored instead of poisoning the connection. If a streaming
  client callback refuses the columns or a row, the client sends QUERY_CANCEL,
  suppresses further callbacks and credit replenishment, and drains the original
  terminal before returning
  the callback error. Draining still validates every request, stream, binding
  and terminal body; it never retries the query. Both column and row callbacks
  return `Result<(), ClientError>`, including for prepared execution.
- **Send guard.** Every write attempt rechecks that the frame carries the
  binding the connection holds at that moment. The only exceptions are
  HELLO_ACK and AUTH_OK on the transport header and READY on the session
  header it completes.
- **Drain.** DRAIN, SIGINT or SIGTERM drains: admission stops, every
  connection is observed at its next receive point (an admitted statement
  finishes under its own rules, so a write commits or refuses first), the
  connection closes, and GOODBYE is its last write. A drain never waits for an
  offline client.
- **Children.** A finished read reports the new `ChildTerminus::
  EphemeralCompleted` (legal for query and subscription children: nothing durable is
  retained, so nothing is detached); a committed write reports
  `SemanticTerminalDurable`.
- **Authoritative recovery.** Each opened database has one recovery child
  owned by the host runtime, shared by all listeners. If a write leaves the
  engine requiring recovery, its write guard fences the served generation
  before releasing the database lock, including when the write future is
  cancelled. New statements refuse `database_recovering`; old sessions and
  queued results cannot become valid again after reopening. The child waits
  for admitted source operations to drain, consumes the old database handle,
  and calls `Database::recover_authoritatively`. A successful reopen serves a
  new generation. Failure or interruption keeps the database fenced with
  `database_unavailable`, without an automatic retry loop. The trusted host
  can inspect `Server::database_status`; the unauthenticated health route does
  not expose recovery diagnostics. Shutdown stops and joins the recovery child.
  Recovery never replays a client statement. A write with uncertain completion,
  or a completed write whose queued result is invalidated, retains
  `outcome_unknown` and a no-replay diagnostic. Every protected physical output
  poll checks its generation as well as its capability. If invalidation finds
  a partially written frame, the connection closes instead of appending a
  terminal control inside that frame.

- **Subscriptions.** EXECUTE with mode `subscribe` and `SUBSCRIBE TO <read>`
  prepares and atomically registers the engine's own maintained query through
  `PreparedNativeRead::prepare_subscription` and `subscribe_replaying`, on a
  server-minted subscription child stream. The first batch is a
  replacement baseline (weights are multiplicities); every later batch is the
  exact bag delta from the previous batch's frontier, as signed (weight, row)
  entries. After each committed write the server wakes caught-up
  subscriptions, which poll under the read lock; a batch is acknowledged to
  the engine only after its last frame is written, and the next delta starts
  at that acknowledged frontier, so a slow subscriber receives coalesced
  deltas, never a backlog or a gap (an unretained delta is replaced by a new
  baseline). Large batches span frames sized to the stream's credit; only the
  final frame sets `last`. An empty delta reports that the frontier moved and
  nothing the query returns changed. QUERY_CANCEL ends the stream with
  SNAPSHOT_RESULT_END at the last delivered frontier (or, if it lands while a
  batch waits for credit, a stream-scoped `cancelled` ERROR); DRAIN and
  shutdown end it the same way. The capability is rechecked before every
  batch, so expiry or issuer retirement ends a subscription. Native GQL
  subscriptions project both the initial snapshot and each committed delta
  batch through the capability's pre-expansion label/relation/property quotient
  (`PreparedNativeRead::subscribe_authorized`), so hidden mutations emit zero
  deltas and zero frontier advances; analytic `CALL fnx.*` subscriptions still
  require a read capability whose scope hides nothing (refused
  `permission_denied` otherwise), and changing a subscription's graph scope on
  poll refuses `permission_denied`. Because a registration lives as long as
  the open database, each served database admits a bounded number of
  registrations per opened database generation (default 64; refused `budget`
  beyond). Failed setup, replay activation, first-baseline admission or final
  checks on initial output remove only the newly appended private circuit and restore
  this count. Successful registrations remain until reopen. A successful
  authoritative reopen resets this registration count.

  Signed limits now govern the complete subscription execution. Preparation
  reserves one work grant; its remainder is partitioned across all private
  circuit nodes, the replay sink, the first compressed baseline and wire
  conversion. Both native work and scratch events fit those partitions.
  Graph-node reservations use the circuit footprint and the admitted source
  binding width, with a conservative bound when no tighter width is available.
  Source-free circuits reserve no graph nodes; their owned intermediate rows
  still use the server's native row ceiling. The installed node and replay
  policies retain these ceilings for each later maintenance tick. This is
  conservative accounting, not exact Warden hooks on native graph reads.

  Each poll rechecks live read authority after taking the database lock and
  uses ceilings no larger than the original registration or current token.
  Two native pulls and wire conversion share one work reservation: a replay
  retention gap (`ReplayGap`, `DeltaGap` or `DeltaUnavailable`) can consume the
  reserved replacement-baseline portion but cannot acquire a fresh whole
  grant. Final row limits count the complete compressed support, not expanded
  multiplicities or individual frames, and are rechecked even when native poll
  returns an already pending batch. Values and columns are checked against
  their reserved logical copy budget before conversion. Late authority,
  cancellation or generation failures refuse before exposing a new handle or
  batch. These ceilings apply per registration, maintenance tick and poll;
  they are not a subscription-lifetime ledger or an allocator-wide RAM bound.

  Recovery terminates an old subscription with `SUBSCRIPTION_RESET`, even when
  it has no flow credit, provided the writer is at a complete frame boundary
  and the capability is still live. The optional checkpoint is the last fully
  delivered batch's sequence; it is absent if no complete baseline was sent.
  The native client verifies that checkpoint against complete wire batches,
  discards any incomplete batch, and returns `ClientError::SubscriptionReset`.
  The error's `last_delivered_seq` reports its last successful `on_change`
  callback. Batches received after that callback requested cancellation can
  advance the wire checkpoint but do not advance the caller's checkpoint;
  cancelled completion also reports the last successful callback frontier.
  Subscribe again for a replacement baseline. The checkpoint grants no durable
  resume authority and does not promise gap replay across reconnection.
  `fgdb remote subscribe` streams `change` and `progress` records. A recovery
  reset emits `subscription_reset` with `resubscribe_required: true` and
  `last_delivered_seq` (a sequence or null), then exits with failure instead of
  reporting a completed result. The HTTP
  adapter refuses subscriptions (they need a flow-controlled connection).
- **HTTP/1.1 JSON adapter.** `fgdbd serve --http-listen` adds the same
  autocommit statements over plain HTTP: `POST /v1/databases/<name>/query`
  or `/write` with `Authorization: Bearer <hex token>` and a body
  `{"statement": "<gql>", "parameters": {...}}` (plain JSON arguments: an
  integer is `int`, another number `float`, an object a map; JSON has no byte
  strings, so the one-key objects `{"$bytes": "<hex>"}` and
  `{"$vector": [numbers]}` spell bytes, the latter as packed little-endian
  f32 values, the stored form of an embedding); `GET
  /v1/health`; `GET /v1/databases/<name>/schema` (bearer token, read rights)
  answers the label, relation and property names the token's scope may see,
  so a client or agent can discover the schema without being able to learn a
  hidden name. It is a framing over the exact FGP execution path
  (`crates/fgdb-server/src/execute.rs`): the same capability check, the same
  fresh authorized session per statement, the same statement and error
  classes. A query answers `{"v":1,"columns":[...],"rows":[[cell...]],"seq":N}`
  with the CLI robot cells; a write answers `{"v":1,"seq":N,"statements":M,
  "committed":true|false}`; a refusal answers `{"v":1,"error":{"code","message"}}`
  under a status that follows its class (statement/protocol 400,
  unauthenticated 401, permission_denied 403, not_found_or_unauthorized 404,
  conflict 409, budget 422, busy 429, draining/database_recovering/
  database_unavailable 503, otherwise 500). A missing
  database and an unauthorized one share one 404. Requests must name an
  allowed `Host` (default `localhost`, `127.0.0.1`, `[::1]` and the listen IP),
  which defeats DNS rebinding against a loopback listener. Results are
  buffered whole: an HTTP response has no per-row flow control.
  `/transaction` and `/read-transaction` additionally execute bounded scripts
  under one native write or read owner; the read route requires Read authority
  and closes at its original basis with `committed:false`.
  `fgdb_protocol::json` holds the one strict JSON grammar and the cell
  encoding the CLI and the adapter share.
  Add `"rollback":true` to either route to preview the whole script. Later
  reads see earlier staged writes. After the last result fits the response
  budget, the server rolls back and returns `basis`, `results`, `statements`,
  `committed:false` and `outcome:"rolled_back"`. The preview publishes no
  commit and returns no completion sequence. Ordinary write authority is
  required to preview writes, and failed scripts return a single refusal.
  On `/transaction`, an optional `expected_head` accepts the `head` value
  from `GET /v1/databases/<name>/branch-head`. JSON null requires an empty
  history. A recorded head requires the exact sequence and chain hash.
  The native owner checks the condition at BEGIN and again under the writer
  lock before commit. A stale guard returns HTTP 409. A guarded preview
  checks the head at BEGIN and rolls back its pinned workspace.
  `/write-batch` accepts the same `expected_head` alongside `statement` and
  `argument_sets`. The server compares it before executing any record and holds
  the writer through batch completion. Repeating a batch with a head that a
  previous commit advanced returns HTTP 409. A no-effect batch reports its
  ordinary `committed:false` receipt and preserves the head.
- **The Bolt-compat subset** (`fgdbd serve --bolt-listen`, crate
  `fgdb-bolt` plus `fgdb-server/src/bolt.rs`): Bolt 5.0 through 5.4 read sessions,
  bounded autocommit writes, and native explicit read and write transactions.
  These implemented extensions do not qualify the complete planned
  `BoltCompatProfileV2`. Bolt 5.0 authenticates in HELLO. Bolt 5.1 through 5.4 split
  HELLO from LOGON and permit LOGOFF followed by a new LOGON on an idle
  connection. All five versions accept the hex capability token as a `bearer` credential
  or a `basic` password. A token no served database
  accepts is refused (`Neo.ClientError.Security.Unauthorized`) and the
  connection closes. RUN/PULL/DISCARD, BEGIN/COMMIT/ROLLBACK, RESET, GOODBYE
  and ROUTE (a single-server table, so `neo4j://` works) are served.
  In 5.2 and newer, HELLO, BEGIN and RUN accept notification filters. The
  adapter currently emits no advisory notifications. In 5.3 and newer,
  HELLO requires the driver’s `bolt_agent` dictionary with a product name.
  Bolt 5.4 advertises `telemetry.enabled: false` and acknowledges valid
  TELEMETRY requests on an authenticated idle connection without recording them.

  BEGIN with `mode: "r"`, or with a Read-only capability, retains one native
  `AuthorizedReadTransaction`: a pinned snapshot and the original owning
  Warden read permit. Native preparation and execution, result-row admission
  and checked graph conversion for every RUN spend that same signed allowance.
  Metadata reads spend nodes and work; they do not count as extra user result
  rows or extra statements. The host's explicit statement ceiling also applies.
  A structured temporal selector must resolve to the BEGIN basis; a different
  sequence or branch refuses before source execution. No writer lock spans
  round trips. COMMIT consumes the owner, checks live authority and cancellation,
  and returns the original snapshot bookmark without creating a commit.

  BEGIN with write/default mode and Write or ReadWrite authority retains the
  existing native `AuthorizedWriteTransaction`. RUN stages statements and
  provisional results, including reads of earlier staged changes and supported
  staged fnx/hybrid calls. PULL and DISCARD consume results without publishing
  the workspace. COMMIT alone publishes the complete prefix once. Empty or
  read-only completion retains the native ReadClosed result; an admitted write
  statement preserves write intent even when its net effects are zero. Native
  cumulative limits, stale-basis checks and uncertain commit outcomes apply.
  Read mode never gains write authority, and a write attempted through a read
  owner refuses with `Neo.ClientError.Statement.AccessMode`.

  Both explicit owners retain independently addressed `qid` results. The
  cursor count and 64 MiB of retained owned capacities bound multiplexing;
  these are finite result-retention limits, not a process-RSS claim. Read RUN
  admits the complete converted rows, cursor retention and its SUCCESS schema
  frame before publishing a qid. Any refused statement or output conversion
  abandons the owner and all outstanding results. ROLLBACK, RESET, disconnect
  and cancellation also discard the complete unpublished transaction state.
  No durable transaction lease or reconnect/reattachment handle is created.

  Autocommit write RUN binds a bounded request without effects; PULL or DISCARD
  consumes it exactly once through the native authorized writer. RESET,
  GOODBYE or disconnect before consumption abandons that request. Scalar,
  temporal, list, map and graph-valued write RETURN are admitted in full before
  publication, even for PULL 1 or DISCARD. Labels, types, endpoints and visible
  properties come from the final unpublished overlay through the same signed
  permit. A deleted, absent or hidden identity cannot be hydrated. Metadata,
  depth, frame-size, budget or authority failure aborts every staged effect.
  Once committed, retained rows contain their own metadata and never issue a
  later hydration query or replay the write.

  Read graph output uses that same bounded Bolt serializer, with metadata
  supplied directly by the native read owner at its selected cut.
  Vertex masks, both relationship endpoints and field masks are checked before
  catalog lookup or payload copying. Nested lists/maps and paths preserve graph
  values, traversal direction and repeated identities. No synthetic hydration
  query or fresh read permit is opened. All metadata calls within one output
  callback share an additional native work/scratch ceiling, separate from query
  evaluation; signed node/work limits remain cumulative through both phases
  and, for explicit transactions, all statements. Refused or swallowed metadata errors prevent output and
  pending cache publication.

  Ordinary autocommit reads retain their independent per-statement allowance
  and historical selection behavior. Query evaluation, graph hydration and
  complete RECORD/RUN SUCCESS admission spend that one allowance before RUN
  succeeds. Metadata does not start another query or consume another user row.
  A historical read hydrates every graph value at its exact selected sequence
  and reports that sequence in its completion bookmark. Each new autocommit
  statement still receives a fresh permit; explicit transactions retain their
  original permit across statements. `CALL db.labels()`,
  `db.relationshipTypes()` and `db.propertyKeys()` answer the same
  scope-filtered schema names as HTTP's schema route.

  FGP error classes map onto Neo4j status codes. Busy, Draining and
  DatabaseRecovering use a retryable `TransientError`; failed recovery and
  OutcomeUnknown remain non-retryable. Source-dependent failures retain the
  generation fence through every physical write and flush, just like result
  records. Only the typed recovery/unavailable controls and OutcomeUnknown
  bypass a stale generation so their terminal control can be delivered.
  A delayed PULL, RUN or COMMIT on an invalidated owner cannot resume after the
  database becomes ready again. Bookmarks are local database-qualified lower
  bounds, not signed cluster read proofs. Results remain ephemeral.

  Regression sources include three new TCP tests in
  `tests/bolt_autocommit.rs` for cumulative nodes/rows, a concurrent FGP writer
  with masked nested graph values and independent cursors, and oversized
  hydrated records refused before RUN success. Production-connection lab
  sources also cover statement/selector failures, final close after issuer
  retirement, and recovery during unwritten, partially written and
  flush-pending source-dependent errors, including read/write BEGIN bookmark
  refusals. These additions are qualification
  pending: the pinned foundation build was SIGKILLed before first-party
  diagnostics, then the executor disconnected before final adapter formatting,
  static analysis, compilation or runtime tests. Source recovery through
  GitHub does not qualify those gates; see IMPLEMENTATION_STATUS.md.

Not served, and refused with a typed error rather than approximated: the
durable `PublishedResultStream` class with RESULT_ACK/RESULT_RELEASE,
durable transaction preparation,
transaction leases with durable ownership and reattachment,
durable subscriptions with resume across reconnects, the full
`BoltCompatProfileV2` contract, and the
gRPC adapter, HTTP/2 JSON routes and multiple HTTP/2 request streams. Because results are ephemeral, a disconnect can lose undelivered
rows but never a commit: a write's outcome is decided before its first frame.

Witnesses: `cargo test -p fgdb-protocol --all-features` (body round trips,
every truncated prefix, trailing bytes, noncanonical spellings, hostile
counts and depth, exact float bits) and `cargo test -p fgdb-server`
(`tests/loopback.rs`, over real loopback TCP against a durable on-disk
database: the handshake, a multi-relation CREATE, a 20-map UNWIND batch, a
22-row read through a 4-row window, parameterized pattern reads, statement
refusals that leave the connection usable, a read-only token's write refused
`permission_denied`, a Company-only token counting zero vertices, a foreign
issuer's token refused `unauthenticated`, drain delivering GOODBYE,
committed writes surviving a server restart, the HTTP adapter's health,
parameterized write and read, every refusal status and the Host allow-list,
and a subscription receiving its baseline, an insert delta, a ten-row batch
through a four-row window, a progress-only delta, an exact retraction, its
END on cancel, and a scoped token's refusal).

Prepared-read regression sources cover canonical handles/modes and operands,
client reply binding, cancellation draining, live parameter rebinding, cache
ownership, recovery fencing and authority narrowing. Native session laws cover
shared templates with fresh pins, exact session ownership, every constructor
expiry cut and selector/template coherence. Server and loopback sources cover
zero-credit admission, row/aggregate allowances, writer progress during a pinned
read, masked results and unsigned historical/branch/window rebinding:
`crates/fgdb-protocol/src/{body,client}.rs`,
`crates/fgdb/src/query_authorized/relational/native/session/failure_tests.rs`,
`crates/fgdb-server/src/connection/{prepared_tests,source_stream}.rs` and
`crates/fgdb-server/tests/loopback{,/source_stream}.rs`.

External ordered regression sources additionally cover host scratch quotas and
retirement, admission controls before schema announcement, retained futures
across PING and credit grants, recovery and capability fencing, exact historical
prepared rebinding, masked hidden-key sorting, property-only fixed joins,
input/work/final-row allowances, callback cancellation and connection reuse:
`crates/fgdb-server/src/{ordered,execute/ordered,connection/ordered_stream}/tests.rs`,
`crates/fgdb-server/tests/loopback/ordered_stream.rs` and
`crates/fgdb-cli/src/remote/stream_tests.rs`. These new server, transport and CLI
tests received independent source review and scoped formatting/whitespace checks;
their compilation and execution remain unverified under the pinned foundation's
compiler-memory blocker. Existing unrelated formatting drift was preserved.
The terminal aggregate additions (2026-11-20) cover exact wide/rational values,
collection order, masked inputs, old/new/old prepared snapshot rebinding, group
flow credit, late LIMIT-zero failures, recovery and live issuer retirement.
These regression sources likewise await compiler/runtime qualification; no
durable result ownership or whole-query memory bound is implied.
On 2026-10-12, the dependency-free command
`cargo test -p fgdb-protocol --lib --no-default-features --locked --offline -j1`
passed all 10 library tests, including the new mode discriminators, unchanged
existing encodings and canonical prepared operands. This command does not
compile the transport, server or CLI.

On 2026-10-11, `cargo test -p fgdb-protocol --locked -j1` passed all 27
protocol-core tests and core Clippy passed with warnings denied in the earlier
workspace. Those commands did not enable the transport feature. The pinned
foundation dependency had previously been OOM-killed before first-party engine
diagnostics. The executor subsequently went offline; saved edits were recovered
and later integration/tests were reviewed through GitHub. The final integrated
tree, native/server/transport tests, formatting and full gates remain unverified.

Subscription regressions in
`crates/fgdb-server/src/execute/subscription/tests.rs` and
`crates/fgdb/src/standing_query/native/changes/statement.rs` additionally cover
circuit footprint bounds, atomic setup refusal, zero signed grants,
source-free grouping, complete support limits on pending redelivery,
persistent maintenance ceilings and replacement baselines after replay
eviction. These new tests have likewise received source review only; no
runtime or formatting pass was available in this session.

## Atomic parameter batches

FGP also accepts `EXECUTE_PREPARED_BATCH` with an existing write handle and
1–1024 argument sets. Its body is the 16-byte handle followed by the argument
count and canonical maps; there is no statement text or execution-mode byte.
Both batch bodies share the same total decoded-value bound across all records,
and the negotiated frame size remains authoritative. The server separately
bounds the complete batch's expanded native statements. Existing read and
write PREPARE encodings are unchanged; older peers reject the new frame kind.

For repeated ingestion batches, prepare once and send fresh records each time:

```rust
let handle = client.prepare_write(
    cx,
    "CREATE (:Person {name:$name,age:$age})",
    vec![("name".into(), WireValue::Text("sample".into())),
         ("age".into(), WireValue::Int(0))],
).await?;
let outcome = client.execute_prepared_batch(
    cx,
    handle,
    vec![
        vec![("name".into(), WireValue::Text("Ann".into())),
             ("age".into(), WireValue::Int(30))],
        vec![("name".into(), WireValue::Text("Bob".into())),
             ("age".into(), WireValue::Int(25))],
    ],
).await?;
client.release_prepared(cx, handle).await?;
```

Each invocation is one new atomic write at the current frontier. An explicit
`outcome_unknown` or a disconnected transport can follow a committed batch;
the client never retries, splits the batch, or falls back to text execution.
Empty columns and no result rows precede `WriteCommitted` or no-effect
`ReadClosed`. Native RETURN remains unsupported.

`EXECUTE_BATCH` and `POST /v1/databases/<name>/write-batch` prepare one native
write script, bind all argument sets, and execute one atomic program. The engine
allocates graph identities. Each record runs the complete script in input order,
so later records can match or update earlier records' checked effects. Preparation,
binding and execution share one signed work/node allowance; a bad final argument
set or a precommit execution failure leaves no committed prefix.

With the database's `Person`, `name` and `age` symbols configured, send this JSON
to `/v1/databases/social/write-batch` with `Authorization: Bearer <hex token>`:

```json
{
  "statement": "CREATE (:Person {name:$name,age:$age})",
  "argument_sets": [
    {"name": "Ann", "age": 30},
    {"name": "Bob", "age": 25}
  ]
}
```

The Rust client exposes the same operation after `client.select(cx, "social")`:

```rust
use fgdb_protocol::body::WireValue;

let outcome = client.execute_batch(
    cx,
    "CREATE (:Person {name:$name,age:$age})",
    vec![
        vec![("name".into(), WireValue::Text("Ann".into())),
             ("age".into(), WireValue::Int(30))],
        vec![("name".into(), WireValue::Text("Bob".into())),
             ("age".into(), WireValue::Int(25))],
    ],
).await?;
```

The example creates both vertices in one commit and reports two completed
statements. HTTP returns `{"v":1,"seq":N,"statements":2,"committed":true}`;
the client returns `Outcome::WriteCommitted { seq, statements: 2 }`. A program
that needs no durable write can instead return `ReadClosed` (`committed:false`).

- Supply 1–1024 argument sets. The first set establishes parameter types;
  every set must bind the same schema. Each set allows at most 1024 parameters.
  FGP's negotiated frame and shared value-node bounds, and HTTP's 8 MiB body
  and JSON bounds, still apply.
- The host's `DatabaseConfig::max_statements` defaults to **64 expanded
  statements** for the whole request. A two-statement script with 32 sets uses
  that entire allowance. The native hard maximum is 65,536; a request is never
  split into smaller commits to fit a limit.
- Write authority is required; scripts that read, including `MATCH` and
  `MERGE`, require ReadWrite. Existing label/relation/property restrictions apply.
- This is a statistics-only operation. **`RETURN` is refused before effects**,
  including `RETURN ... LIMIT 0`; no requested expression is silently skipped.
  No rows or identity receipts are delivered, so a signed `max_rows=0` is valid.
- A missing terminal response, transport loss or `outcome_unknown` can mean the
  batch already committed. The client never retries automatically. Repeating
  the call is a new write and can duplicate effects; recovery does not replay it.

## Remaining integration

Authoritative frame-catalog generation, durable
result machines with ACK/release/resume, durable transaction preparation,
durable explicit transaction
ownership and reattachment, SnapshotQuery proofs, durable and capability-masked
subscriptions, the surface
adapters, multi-tenant admission/QoS, and the native Python packaging boundary
remain separate implementation work. Do not expose raw embedded queries
through this codec while bypassing the authorized session owners.
