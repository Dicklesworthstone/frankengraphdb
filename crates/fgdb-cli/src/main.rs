//! Embedded CLI. Every graph operation uses the public native engine;
//! durable symbol names are resolved at the statement's selected revision.
// Commit-pack reads nest the store's futures past the default recursion
// limit when this crate proves one Send (see fgdb-strata's lib.rs).
#![recursion_limit = "256"]
#![forbid(unsafe_code)]

mod binding_control;
mod buffered;
mod diff;
mod fnx;
mod history;
mod import;
mod load;
mod parameter_file;
mod query_write;
mod refusal;
#[path = "remote/export.rs"]
mod export_file;
mod remote;
mod scrub;
mod seal;
mod search;
mod spill;
mod stream;
mod symbols;
mod transaction;
mod typed_scalar;
mod weighted_path;
mod write_returning;

use asupersync::Budget;
use binding_control::{BindingControl, ControlledError};
use fgdb::{Database, DatabaseKeys, QueryResult, QueryValue};
use fgdb_delta_types::catalog::CatalogSymbolKind;
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::{GraphPath, GraphValue};
use fgdb_gql::{
    BoundNativeGraphWrite, GqlParameterType, GqlParameterValue, GqlParameters, GqlQueryPolicy,
    GqlScalarParameter, GraphSymbol, GraphSymbolKind, GraphSymbolResolver, GraphWriteProgramPolicy,
    PreparedGraphWriteScript, ReverseSymbolCatalog,
};
use fgdb_types::{
    CanonicalScalar, DatabaseSecurityNamespaceId, EmbeddedTxnCompletion, PurposeContexts,
};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

const ROBOT_SCHEMA: &str = concat!(
    r##"{"v":1,"event":"schema","events":{"invocation":["v","event"],"columns":["v","event","columns","statement","stream","seq","provisional","basis_seq"],"row":["v","event","cells","statement","provisional"],"diff_columns":["v","event","before","after","semantics","columns","before_chain_hash","after_chain_hash"],"change":["v","event","weight","cells"],"statement":["v","event","index","kind","view","basis","count","statements","name"],"progress":["v","event","rows","seq"],"result":["v","event","kind","seq","count","statements","basis","basis_seq","outcome","stream","before","after","changed_rows","inserted","retracted","snapshot_records","work_units","scratch_entries","records","objects","repaired","block_objects","block_repaired","files","directories","metadata_objects","metadata_repaired","relation","retain_from","run","chain_hash","before_chain_hash","after_chain_hash"],"error":["v","event","class","code","offset","diagnostics"],"scrub":["v","event","object","kind","state","reason"],"capsule_ref":["v","event","seq","object"],"schema":["v","event","events","exit_codes","key_file","bindings","cell_types","result_kinds","transaction","streaming","remote","spilling","buffered","diff","analytics","weighted_paths","search","seal","recovery","errors"],"change_batch":["v","event","previous","revision","format","template_hex"]},"exit_codes":{"success":0,"usage":2,"query":3,"open":4,"io":5},"key_file":"Three nonempty lines of 64 hexadecimal characters: object-id key, security namespace, encryption key; # starts a comment. Keys are never printed. On Unix the file must be a regular file with no group or other permission bits (mode 0600), at most 65536 bytes.","bindings":"branch-head returns the current published write precondition. At origin the branch_head result has seq=0 and no chain_hash; otherwise it carries a positive seq and its checked chain_hash. Human output can be passed directly to --if-head. Names are discovered from the durable catalog at the selected snapshot. schema lists durable kind/name/id rows; --as-of u64 selects historical metadata and cannot combine with declarations. schema and create --persist-bindings accept --label, --relation and --property with NAME or NAME=u64. Name-only declarations allocate in canonical namespace/name order above every ordinal used in complete authenticated history, including deleted data; missing history refuses allocation. Explicit and automatic declarations publish atomically, exact redeclarations do not append a commit, and schema --if-current u64 fences registration by sequence. schema --if-head empty or <seq>@<chain_hash> fences registration by exact branch revision. Local query --at-revision <seq>@<chain_hash> pins the native read and its durable bindings to that published branch marker; --stream pulls supported native rows and aggregates at that cut, and --buffered and buffered --spill-dir keep their graph and scratch limits at the selected cut. Schema row IDs use decimal-string int through i64::MAX and wideint above it. Other commands require NAME=u64 declarations and never persist them. --bindings-file supplies explicit declarations; --write-relation u64 defaults to 1.","cell_types":["null","bool","int","text","list","map","count","wideint","average","decimal","float","timestamp","bytes","date","localtime","time","localdatetime","duration","vertex","edge","path","vertices","edges"],"result_kinds":["read_batch","transaction","created","written","rows","replayed","help","schema","loaded","committed","read_closed","rolled_back","diff","exported","compacted","imported_csv","scrubbed","searched","adopted","sealed","verified_history","verified_catalog_history","capsule_inventory","branch_head","history_comparison","history_backup","history_restore","changes_exported"],"transaction":{"steps":"Ordered --write/--query/--savepoint/--rollback-to/--release; each --param belongs to its preceding --write or --query step. Savepoint names are case-sensitive, a reused name shadows the older one until released, and an unknown name is a usage error; --rollback-to discards later steps' effects and their buffered records and rows, --release keeps effects. Statement indexes are one-based. Ordinary reads and write RETURN use view=transaction_local. Explicit FOR SYSTEM_TIME AS OF SEQ reads committed history at or before the original basis, excluding staged effects; its statement uses view=committed_history and its columns carry the exact seq. Both remain buffered until the transaction completes. Only the final result records completion; unknown completion emits an error, never rolled_back. --rollback discards effects and rows. Optional --if-current <seq> on write or transaction refuses with code=conflict before any write executes when the current frontier differs. Local write and transaction also accept --if-head empty or <seq>@<chain_hash> to check the exact recorded branch revision.","optional_fields":"statement on columns/row, seq on historical-read columns, basis on result; count on query statements and write statements with RETURN, statements only on write statements, name only on savepoint, rollback_to and release statements","max_statements":64,"max_query_rows":100000,"max_buffered_output_bytes":16777216,"execution_budgets":"per native read or write program; buffered rows/output limits are transaction-wide, not execution byte-memory bounds"},"streaming":{"flag":"query --stream; accepts --at-revision for recorded branch reads; incompatible with --buffered, --spill-dir and --certify-to. Use query --certify-to <file> to save a replay certificate. An existing destination requires --overwrite.","profile":"native single-vertex scan with leading vertex identity, or one-edge scan with leading edge/source identities; canonical order, supported filters and SKIP/LIMIT; temporal cuts supported; no eager fallback or spill","delivery":"columns includes stream=true and the exact selected seq; each row is flushed before pulling another; result with stream=true is emitted only at successful exhaustion; error or EOF without result means an incomplete result, even after rows","memory":"one encoded row, not a collected result; the native source may retain an entire decoded generation","optional_fields":"stream and seq on columns, stream on result; absent on ordinary eager reads"},"remote":{"branch_head":"remote branch-head returns the branch_head result for the selected database with whole-branch write authority. Use empty or <positive seq>@<64 hex> with remote write --if-head for one guarded text write, including RETURN, or remote transaction --if-head for a mixed write transaction. The transaction checks the same head at BEGIN and under the final COMMIT writer. Intervening commits discard all staged effects and provisional rows never establish success. A stale marker or a nonempty unrecorded frontier refuses admission. --if-head cannot combine with --if-current, argument-set files or prepared JSONL.","websocket":"--websocket selects the /v1/fgp WebSocket transport with required fgp.v1 for every remote operation. Host defaults to --addr; --websocket-host host[:port] requires --websocket and supplies an explicitly validated HTTP authority. No Origin header is sent. HTTP upgrade validation precedes every FGP byte and credential; redirects, extensions and ambiguous framing refuse. Existing paired TLS flags enable WSS with HTTP/1.1 ALPN and verified certificate/name; direct FGP uses fgp/1. No plaintext fallback, reconnect or write replay. The SDK bounds WebSocket establishment through AUTH_OK to 30 seconds using the context clock.","http2":"--http2 selects native FGP over one full-duplex HTTP/2 POST /v1/fgp for every remote operation. --http2-host host[:port] replaces the --addr authority; the flags are mutually exclusive with --websocket. HTTP 200 and application/fgp must be validated before HELLO or credentials. Cleartext uses prior knowledge; paired TLS options verify the certificate/name and require TLS 1.3 with h2 ALPN. One SDK context-clock deadline covers establishment through AUTH_OK. No redirects, plaintext fallback, reconnect or write replay.","write_batch":"remote --rows-file <file> [--csv-types name=type,...] write <gql> executes a parameterized no-RETURN write for every JSON or CSV input row in one atomic batch.","transaction":"remote transaction --statements-file <file> accepts 1..=32 ordered JSON objects with mandatory mode=read|write, statement, and optional typed parameters. All file/value/client-frame admission precedes credentials; the SDK admits every negotiated transaction envelope before BEGIN. One retained native workspace shares authority and execution budgets, and later steps see earlier staged writes. Each columns and row record has a one-based statement and provisional=true; columns carry basis_seq, not a committed result revision. Only the final result kind=transaction, outcome=write_committed|read_closed, seq, basis_seq, statements and count confirms completion. Output flushes incrementally; callback rejection stops execution and cancels or rolls back before commit. By default commit is attempted once after all provisional output succeeds. --rollback executes the same steps and sends one ROLLBACK instead. A matching acknowledgement emits outcome=rolled_back with basis_seq, statements and count, and no committed seq. This also applies with --read-only. Missing/invalid/unknown completion emits no successful terminal and never retries or claims rollback. Failed final output after confirmed completion retains the known sequence in the diagnostic. Defaults to server Write or ReadWrite authority; reads still need Read. With --read-only every entry must have mode=read; write modes and savepoint controls refuse before credentials. Read authority alone pins one native snapshot and cumulative allowance without opening a writer; later external commits stay invisible and successful completion is read_closed at the original basis_seq. Provisional delivery, cancellation, rejected output and missing-completion rules are unchanged. Savepoint controls use mode=write without parameters: SAVEPOINT name, ROLLBACK TO [SAVEPOINT] name, RELEASE [SAVEPOINT] name. Names are case-sensitive and bounded to 128 UTF-8 bytes. Rollback rewinds effects, not consumed budgets, statement ordinals or conflict witnesses; earlier rows remain provisional observations. Failed controls abort the owner. No reattachment, historical writer reads, source/ordered modes or input files beyond --statements-file; TLS options apply.","prepared_batch":"remote query --prepared-batch --rows-file <file> [--csv-types name=type,...] prepares one read template from the first argument set, then rebinds all 1..=32 sets in one pinned server read session with one cumulative allowance. Buffered mode only; incompatible with --consistent-batch. The entire input and both request envelopes are admitted before credential access. Current reads share the execution cut; temporal selectors keep their own cuts. Delivery uses the consistent_batch columns/row/read_batch contract. A preparation, binding, authority, budget or delivery failure never retries, reprepares or falls back to independent reads.","consistent_batch":"remote query --consistent-batch --rows-file <file> [--csv-types name=type,...] uses one pinned server read session and one cumulative execution allowance; buffered read mode only. Every statement is admitted and executed before delivery begins. Current reads share the pinned cut; explicit temporal selectors retain their own selected cuts. Columns carry a one-based statement and exact seq, rows carry statement, and only one final result kind=read_batch with statements and count confirms completion. Schema and rows flush incrementally; a refusal, output failure or missing terminal leaves delivery incomplete. No automatic retry or fallback.","diff":"remote diff --before <decimal-u64> --after <decimal-u64> [--stream] <read>; both endpoints required, reverse/equal/zero valid; default buffered, --stream uses server-configured ordered comparison; typed --param and TLS options are supported; no --read-mode, argument files or subscription/write flags","diff_delivery":"finite after-minus-before bag changes: diff_columns then flushed change records then result kind=diff; exact revisions, signed i128 weights, changed_rows and inserted/retracted occurrence totals are decimal strings; no seq substitute or privileged snapshot/work/scratch counters; only matching END and successful final flush complete delivery; late error or EOF leaves the prefix incomplete","diff_execution":"one fresh execution authority covers both endpoint queries and comparison; prepared client variants rebind a connection-owned read template; unsupported profiles or absent server scratch refuse without fallback; callback output failure cancels and drains; no retry, reconnect, durable result handle, subscription or resume","export":"remote export --output <new-file> writes one typed parameter object per result row for remote write --prepared-jsonl. Unique projection names become parameter names. Graph identities and result-only aggregates refuse. The destination appears only after a successful terminal, with kind=exported, seq and count. A zero-row answer produces an empty file.","flag":"remote query or export --read-mode buffered|source|ordered; default buffered","modes":"buffered collects the server eager answer; source uses native flow-driven row or admitted aggregate cursors; ordered uses the server operator-owned bounded external order, DISTINCT and window profile before its first result row; unsupported modes or missing server scratch refuse without retry","delivery":"source and ordered flush columns with stream=true, then flush each row before another callback; seq is absent on columns because FGP supplies the effective query cut only in END; the final rows result carries stream=true, exact seq and the fully flushed count; a schema or row output failure cancels and drains the stream; a late refusal or EOF emits no successful result and leaves any earlier rows incomplete","memory":"the CLI retains only schema width and a delivery counter between callbacks; one decoded FGP frame and one encoded row can be resident; server source storage and its private scratch have separate ownership and limits","parameters":"uint:<decimal-u64> carries a full-width top-level unsigned operand, including temporal cut and SKIP/LIMIT; int and uint retain distinct types; clients supply no scratch paths or physical limits","prepared":"remote query --rows-file <file> prepares one read template on one connection, then binds each argument set and delivers its complete columns/row/result block in file order; all three --read-mode choices are supported, including callback delivery in buffered mode; each answer has its own current or explicitly selected sequence, not a transaction-wide snapshot; the first set supplies structural parameter types, and every set supplies all actual values; any refusal, invalidated handle, EOF or output failure stops the remaining sets without retry or reprepare; earlier completed answers remain complete","prepared_limits":"a typed JSON array of argument objects, or CSV with explicit --csv-types name=type,...; 1..=1024 sets, at most 1048576 input bytes and one conservative client frame envelope, fully decoded and admitted before credentials are read; --param cannot be combined with --rows-file; arguments remain resident but answers are delivered one frame and encoded row at a time; server execution and authority limits apply independently to each read","prepared_writes":"remote write --prepared-jsonl <file> prepares one write template, then executes each physical input record with fresh typed parameters on the same connection; each record is its own atomic autocommit, unlike atomic --rows-file; --write-mode stats is the default and refuses RETURN, while --write-mode returning admits native writes with RETURN; --write-mode requires --prepared-jsonl; preparation takes types from the first record without using its values as defaults; server scope and budgets apply to every execution","prepared_write_input":"one JSON object per physical line, with typed --param string values; blank lines and empty files refuse, CRLF and a final line without LF are accepted; only regular files, no --param, --rows-file or --csv-types; at most 1048576 raw bytes per record excluding LF and including CR, bounded JSON/value nodes and an independent encoded request frame cap; the first record and prepare envelope are validated before credentials or connection; later records are decoded only after the previous result flush; no whole-file argument bag or total file-size cap","prepared_write_delivery":"one flushed result per completed record in input order, kind=written for WriteCommitted or read_closed for no-effect ReadClosed, with seq, statements and records=1; returning mode first flushes columns with stream=true and each returned row, then includes count and stream=true on the result, including zero-row answers; the CLI retains one decoded frame and encoded row, not a collected answer; the server admits the complete bounded answer before committing; output cancellation stops delivery and cannot roll back effects; a later malformed record, refusal, type drift, invalidated handle, transport loss or output failure stops remaining input without reconnect, reprepare, fallback or retry; prior completed records remain durable; unconfirmed completion must not be replayed automatically; this is not a whole-file transaction or a resumable import"},"spilling":{"flag":"query --spill-dir <existing-directory>; incompatible with --stream, --certify-to and standalone CALL fnx; combine with --buffered for authenticated cold graph sources, bounded paths and native relational stages","profile":"native vertex and fixed-edge scans with direct local field, identity and path projections and local predicates, query-owned external ORDER BY, complete-row DISTINCT then SKIP/LIMIT; projected or hidden order keys and temporal cuts; numeric COUNT/SUM/AVG/MIN/MAX grouping with native computed keys/arguments, COUNT/SUM/AVG DISTINCT arguments, complete-group HAVING, computed scalar/list/map outputs, output RETURN DISTINCT, exact typed ORDER BY including hidden aggregates and pagination; with --buffered, native RETURN/WITH, UNWIND, admitted joins/probes, set operations and aggregate relations preserve every intermediate canonicalization, DISTINCT, order and page; one finite variable-length atom supports WALK/TRAIL/ACYCLIC/SIMPLE, zero-hop isolates, parallel routes, captured paths and scalar edge property maps evaluated at every hop; COLLECT retains its admitted native source or completed relational order; raw path collections without an occurrence-order proof, shortest/unbounded/mixed path atoms, collection-valued edge predicates and unsupported native instructions refuse without eager retry","limits":"--spill-memory-bytes defaults to 67108864 for one shared scratch pool; --spill-disk-bytes defaults to 1073741824 split equally across two append-only files for ordering/stages or three for grouping, including every intermediate and metadata write; --max-spill-rows defaults to 1000000 input/intermediate occurrences independent of final --max-result-rows; --max-sort-work defaults to 1000000000 cumulative additional decode, encoding, partition, reduction, distinct-argument, sort and copy work, separate from cumulative native --max-work-units; decimal u64 including zero, exhaustion refuses","delivery":"complete source and every relational stage, input expressions, group reduction, HAVING, qualified output expressions, output DISTINCT and sorting precede columns, including LIMIT 0; each child stage finishes before parent expressions and preserves its own selected page; canonical full grouping keys order aggregate output evaluation and break ordering ties; computed outputs run once and travel in scratch beside complete ranking cells; output DISTINCT keeps the first fully ranked complete group per visible equality class, then ranks representatives before pagination; argument DISTINCT uses typed membership, ignores null, distinguishes integer 1 from floating 1.0 and does not alter ordinary bag aggregates; hidden cells are removed before delivery; stream=true and exact seq reuse row-wise delivery; scratch retirement precedes final result; error or EOF without successful result is incomplete","memory":"encoded evaluation rows and private aggregate frames are capped at 1 MiB, including complete/projected aggregate output frames; resident groups, decoded aggregate and relational-stage rows, expression workspaces, projection copies and DISTINCT comparison frames use the shared scratch pool; argument DISTINCT externally sorts each required argument column within an accepted partition and retains one previous frame rather than a membership set; final result frames are decoded/rendered one at a time; without --buffered, decoded graph storage and one native source/computed input row may remain outside scratch; --buffered separately bounds graph admission, cache and source workspaces; final sorted-row decoding and output encoding remain outside the pools; native expressions continue the source work/scratch-entry budgets","scratch":"private query-owned files only, never fsynced or adopted as database state; success, refusal and drop retire only owned names; process death may leave a private directory that later invocations never reuse or sweep"},"buffered":{"flag":"query --buffered [--spill-dir <existing-directory>] for native reads, or query --buffered [--sealed] with standalone CALL fnx; incompatible with --stream and --certify-to; standalone CALL fnx cannot use --spill-dir","profile":"Native profile: without --spill-dir: native vertex and edge scans, indexed fixed-hop joins and correlated EXISTS/NOT EXISTS with supported identity-leading projections, local filters, path captures, canonical order, DISTINCT/ALL and SKIP/LIMIT; computed vertex, single-edge and fixed-hop join projections also admit explicit ascending identity order with direct bound vertex/edge/endpoint property demand and optional private keys; joins require every traversed edge identity in order, with the source vertex immediately after an undirected root edge; single-edge orientations share one charged record and joined rows keep independent output reservations after backtracking; all use full skipped/suffix expression evaluation and retained VM memory through delivery; with --spill-dir: local field/identity/path output, hidden ordering keys, computed RETURN/WITH and admitted relational stages with every inner DISTINCT/order/page, numeric grouping and admitted COLLECT inputs; graph sources include fixed-hop joins and one variable-length atom with bounded WALK/TRAIL/ACYCLIC/SIMPLE; TRAIL/ACYCLIC/SIMPLE and WALK under DIFFERENT EDGES also admit an omitted upper bound with governed route growth; ANY SHORTEST and ALL SHORTEST retain their supported finite or omitted upper bounds; zero hops, full path captures, path length/node/edge lists and endpoint fields retain native semantics; scalar edge property maps filter every hop using native typed equality and terminal endpoint filters do not prune transit; ALL SHORTEST preserves real parallel-edge multiplicity with shared reachable layers and lazy tied-route enumeration; complete input still precedes external ordering, DISTINCT and paging, including LIMIT 0; all profiles retain temporal cuts; unbounded repeatable WALK, shortest profiles with positive-minimum edge-uniqueness not proved redundant, additional atoms or collection-valued edge predicates in the variable-length source, and other unsupported instructions refuse before graph source admission; standalone CALL fnx uses the separate analytics.buffered profile","limits":"Cold opens automatically budget bounded counting for overlapping edge and vertex histories. If an exact history map then exhausts the pool, verified identity ranges may be replayed in bounded partitions. Every repeated identity keeps complete lifecycle checks; a single identity's history or root metadata can still exceed the pool. --buffer-history-bytes 0 disables counting and partition retries; values of at least 32 set an explicit counter table ceiling without partition retries. Counters, partition state and exact histories share the graph pool. All extra visits spend the original source bytes and work. Objects without the required range metadata retain ordinary admission. --buffer-memory-bytes defaults to 67108864; --buffer-source-bytes defaults to 1073741824, including birth-patch refaults; root-byte ceiling floor(memory/64) (1048576 by default), floor(memory/2) for explicit pools above 67108864 bytes; the pool separately bounds frame decoding, flattened membership, descriptors and cache bookkeeping; --max-work-units separately bounds initial admission and cumulative source/native stage evaluation; with --spill-dir, graph and scratch pools keep separate allowances whose sum bounds combined accounted bytes; intermediate occurrences use --max-spill-rows and only final selected rows spend --max-result-rows; all append-only disk and cumulative external-work limits retain their scopes; decimal u64 including zero","delivery":"Native delivery: same stream=true/exact-seq row-flush contract; without spill, returned native rows stay charged through encoding and flush and later failures may follow rows; with spill, source and stage guards survive encoding and scratch writes, each child completes before parent expressions, and all stages, reduction, expressions, DISTINCT, ordering and final row admission finish before columns, including LIMIT 0; scratch retirement precedes final success; opening failures emit no columns; output failure or missing terminal result is incomplete","memory":"graph admission metadata, extent cache, scan heads, decoded source/evaluation workspaces and native source copies share the graph memory pool; history metadata scales with distinct versions, properties refault; external operators share the separately bounded scratch pool; source encoding and stage decoding/evaluation/encoding reserve before allocation, with exact frame-size admission before encoding; decoding, encoding, sorting, copying and pagination continue one --max-sort-work allowance across all passes; Chronicle recovery, native preparation/parameters and final CLI row decoding/transport workspace remain outside; no resident read-view fallback","native_runs":"All four of --native-run-max-rows, --native-run-max-incidences, --native-run-image-bytes and --native-run-property-bytes explicitly opt native --buffered queries into durable typed-relation sources; each is a decimal platform-size integer including zero, supplied once, with no defaults. Missing companions, unrepresentable capacity arithmetic, standalone CALL fnx and --sealed analytics refuse before graph source admission. The profile retains existing streaming/spilling grammar. Eligible floor-zero runs combine with complete post-seal histories at the pinned frontier; the incidence cap covers base versions plus raw suffix statements. Decoder, locator and suffix storage share --buffer-memory-bytes and existing source/work limits without increasing them. Streaming LIMIT 0 and early close do not load unused runs; spilling retains complete-input semantics. Selected-source failures do not retry another source. Pruned runs and encoded extents retain ordinary buffered sources.","checkpoint":"requires a current authenticated checkpoint; RecoveryRequired refuses, no automatic writable recovery; immutable object directory must remain available, no cross-process retention lease"},"diff":{"command":"diff --before <seq> --after <seq> <gql> uses two sequence cuts in one history; reverse/equal/zero legal. diff --before-revision <seq>@<hash> --after-revision <seq>@<hash> [--after-database <dir>] <gql> compares exact positive recorded branch markers in --db and optionally a second directory using the same keys.","semantics":"after_minus_before_bag: complete native result net changes; positive weight adds occurrences and negative weight retracts. Recorded revision comparisons bind the query to each revision's own durable catalog.","encoding":"diff_columns then canonical change records then result kind=diff; revisions, weights and all diff counters are decimal strings; cells retain native types; recorded branch diffs add before_chain_hash and after_chain_hash as lowercase 64-hex strings on diff_columns and result","delivery":"both queries and consolidation finish before diff_columns; each change is flushed; only final result plus successful exit and no error establishes complete delivery; a write/flush error may leave a partial final frame","limits":"--max-snapshot-records, --max-result-rows, --max-work-units, --max-scratch-entries, also accepted by query (eager, --stream and --certify-to) and replay; decimal u64 including zero; defaults 100000/100000/10000000/10000000; cumulative across both queries and consolidation; result rows count changed tuples","output_bytes":"--max-output-bytes is a diff-only decimal u64 transport cap, default 16777216; counts UTF-8 diff frames including newlines and final result, excludes invocation/error records; each whole frame is admitted before writing; a refused frame may follow complete changes but never implies successful completion","memory":"endpoint and consolidated results are in memory; one encoded change at a time; neither output byte cap nor execution limits are spill or an allocator-byte bound","refusals":"explicit temporal selectors, writes, --stream, --certify-to and --certificate are not supported; recorded-revision comparisons also refuse symbol declarations, --bindings-file and --tzdb-file"},"analytics":{"command":"query 'CALL fnx.<procedure>(<args>) YIELD <output> [AS <alias>], ...' runs a registered Prism procedure over an explicit projection of one committed sequence","procedures":["pagerank","single_source_shortest_path_length","single_source_dijkstra_path_length","connected_components","weakly_connected_components","strongly_connected_components","triangles","clustering_coefficient","degree_centrality","closeness_centrality","harmonic_centrality","betweenness_centrality","eigenvector_centrality","core_number","cdlp","directed_clustering_coefficient","in_degree_centrality","out_degree_centrality","load_centrality","hits_centrality","articulation_points","bridges","dijkstra_path_length","katz_centrality","shortest_path_length","average_neighbor_degree","label_propagation_communities","minimum_spanning_tree","single_source_bellman_ford_path_length","louvain_communities","topological_sort","is_directed_acyclic_graph"],"projection":"Standalone CALL: --graph-label <label> and --graph-relation <relation> select induced vertices and edges (default all); --weight <property> reads edge weights (default unit) with --missing-weight reject|unit|zero (default reject); --direction directed|reversed|undirected (default directed); --parallel-edges reject|collapse|min|max|sum (default reject); --self-loops keep|drop|reject (default keep); --as-of <seq> selects a committed sequence (default frontier)","parameters":"--param name=vertex:<id>|int:<i64>|float:<f64>|bool:true|bool:false|null binds $name; literal arguments need no parameter","output":"columns, row and result kind=rows records; result seq is the analysed sequence; vertex and component cells are vertex identities, hop distances, triangle counts and core numbers are int, scores and weighted distances are float; hits_centrality returns vertex,hub,authority with both score columns as float; articulation_points returns vertex; bridges returns vertex,neighbor as full-width vertex identities in canonical projected endpoint pairs; minimum_spanning_tree returns vertex,neighbor,weight for every component, ordered by finite signed weight then canonical endpoint pair; single_source_bellman_ford_path_length(source) returns reachable vertex,distance rows in canonical vertex order using the native fgdb-bellman-ford-exact-dyadic-round-once-canonical-sweep-v1 profile: selected binary64 weights are summed exactly and each final distance rounds once to nearest-even; reachable negative cycles and final distances that round to nonfinite binary64 are execution refusals; topological_sort returns vertex,rank (node is an accepted vertex alias) in canonical DFS reverse postorder with exact zero-based int ranks and refuses directed cycles; is_directed_acyclic_graph returns one bool acyclic row, true for an empty graph","refusals":"a projection that violates the procedure's graph laws, a parallel edge under reject, an unknown procedure or argument, and an unbound symbol are refused, never reshaped; standalone CALL supports neither --stream nor --certify-to; composed compressed reads obey the composed_sealed restrictions","composed":"a CALL followed by WHERE, WITH, MATCH, UNWIND or RETURN is an ordinary query whose YIELD columns feed that pipeline (MATCH (n) on a yielded vertex name is that vertex; n.p on a yielded vertex reads its property with no MATCH; YIELD node names the vertex output; a non-vertex output used as a vertex is refused at its YIELD position), over its query-local projection or the whole admitted graph by default; a first literal map accepts labels and relations (empty or singleton schema-name lists), weight, missing, direction, parallel and self_loops before ordinary algorithm arguments; schema names bind at preparation and the projection applies to the pinned snapshot or effective transaction overlay; it takes native query --param values and budgets; ordinary decoded composition accepts no CLI projection flags, while composed_sealed describes explicit compressed composition","composed_sealed":"query --sealed --graph-relation <relation> supports native set and relational-aggregate composition over compressed FnX cursors; each query-local FnX projection must explicitly select that same bound relation; labels, weights, missing-weight handling, direction, parallel-edge reduction and self-loop policy remain query-local, with no CLI graph-law overrides; --as-of <seq> selects the exact committed cut (default the pinned frontier); native --max-snapshot-records, --max-result-rows, --max-work-units and --max-scratch-entries govern the complete query, alongside sealed kernel/result/image/property/row/incidence/source-incidence caps; add both --buffered and --spill-dir <dir> for independent sealed CALLs feeding supported external filtering, property reads, fixed-hop MATCH, intermediate grouping, ordering, DISTINCT and paging; this explicit profile uses buffered graph reads and spilled intermediate rows, with no resident GQL snapshot, while compressed images and kernel vectors retain separate resident bounds; terminal COUNT/SUM/AVG/MIN/MAX/COLLECT retain native exact aggregate outputs and collection order; each source executes once outside correlated bodies, and all sources share cumulative budgets; procedures inside correlated bodies refuse in the external profile; --max-spill-rows bounds private inputs and --max-result-rows the final selected result; raw selected edge histories are admitted before compaction, cache hits recharge the complete construction receipt, and each kernel/result pass runs fresh; a native temporal selector and --as-of must agree; --stream, --certify-to, --sealed-quantum, --graph-staging-bytes and --graph-workspace-bytes refuse; without the buffered/spill pair, one current authenticated checkpoint supplies the resident native snapshot used by MATCH and property reads plus either an applicable authenticated persisted run or a temporary compressed relation built during the same source admission, with no writer lease or recovery writes; missing or lagging checkpoints require writer publication or explicit writable recovery; this is not an external-memory or RSS bound; the complete native result succeeds before columns, and result seq is the selected cut","sealed":"standalone query --sealed explicitly runs pagerank, single_source_shortest_path_length, single_source_dijkstra_path_length, dijkstra_path_length, shortest_path_length, katz_centrality, connected_components, weakly_connected_components, strongly_connected_components, triangles, clustering_coefficient, directed_clustering_coefficient, cdlp, degree_centrality, in_degree_centrality, out_degree_centrality, average_neighbor_degree, core_number, eigenvector_centrality, closeness_centrality, harmonic_centrality, betweenness_centrality, load_centrality, hits_centrality, articulation_points, bridges, label_propagation_communities, minimum_spanning_tree, single_source_bellman_ford_path_length, louvain_communities, topological_sort and is_directed_acyclic_graph through compressed cursors; DAG calls require directed or reversed projections, ignore edge weights and treat retained self-loops as cycles; they use iterative DFS with admitted integer workspace and depth-bounded cursor backing, complete source validation before output, and support cooperative checkpoints; Louvain requires an undirected simple projection with finite nonnegative weights and admits an O(V+E) working graph for coarsening under max_iter and host sweep limits; Bellman-Ford accepts directed, reversed and undirected projections with finite signed weights, retains vertex-sized exact-sum state, checks source-reachable negative cycles before output, and permits transient path sums above the binary64 range; a nonfinite final rounded distance refuses; minimum spanning forests require an undirected projection, accept finite negative and zero weights, ignore loops, use the selected parallel-edge reducer, and retain O(V) indexed Prim state with canonical Kruskal ties and incremental output ordering; articulation points and bridges require an undirected simple projection, ignore weights and self-loops, and use iterative lowlink with admitted workspace and cooperative checkpoints; average_neighbor_degree and label_propagation_communities require an undirected loop-free projection; label propagation uses deterministic greedy color classes and majority updates, retaining a current maximal label and otherwise choosing the smallest; it returns the final partition after convergence or 100 rounds, with the minimum full-width vertex identity as each community representative and five vertex-sized integer vectors; degree, core, eigenvector, load, closeness, harmonic and betweenness admit directed, reversed and undirected simple projections, with self-loops refused; closeness and harmonic use incoming distances in the selected projection; eigenvector keeps two score vectors with the registered 100-round, 1e-6 convergence law; closeness and harmonic retain one FIFO, one distance vector and one score vector for exact repeated hop-distance traversals, with retained-history work admitted for every pass; betweenness keeps five vertex-sized vectors with exact source-ordered Brandes dependency sums and reached-only resets, refusing nonfinite shortest-path counts; HITS keeps three score vectors, ignores edge weights and preserves canonical outgoing-row sums for hub and authority updates; it accepts all explicit graph kinds, stops at hub L1 change below 1e-8 or 100 iterations, returns the last iterate at exhaustion and normalizes both final scores; Newman load centrality keeps five vertex-sized vectors and splits accumulated flow equally among shortest-path predecessors, normalized by (V-1)(V-2); CDLP uses synchronous rounds and minimum-identity ties over separately reduced incoming/outgoing votes, requiring a loop-free projection; directed clustering ignores loops and counts directed arcs among distinct incoming/outgoing neighbors; both account a bounded compressed opposite projection in kernel workspace; --graph-relation is required; unsupported procedures and graph kinds refuse before read-only open, with no decoded fallback; one current authenticated checkpoint supplies an applicable authenticated persisted run, or a temporary image built in a single source pass when none is attached, without a writer lease or graph publication; missing or lagging checkpoints require writer publication or explicit writable recovery","sealed_limits":"For standalone CALL: --sealed-kernel-bytes and --sealed-result-bytes default to 67108864 each; --sealed-image-bytes defaults to 268435456; --sealed-property-bytes defaults to 67108864; --sealed-max-rows and --sealed-max-incidences default to 1000000 each; --sealed-source-incidences defaults to the larger of 1000000 and --sealed-max-incidences, bounding all raw root incidences without --buffered or selected-relation raw histories after complete buffered admission with --buffered; size limits are decimal platform-size integers including zero, each once and only with --sealed; --sealed-quantum requires a positive platform-size integer and opts into a supported cooperative compressed kernel, refusing unsupported cooperative algorithms before open; it bounds kernel traversal/scalar steps, not synchronous image/projection construction or end-to-end poll time; independent bounds cover kernel/result backing, image size and canonical properties, not allocator/RSS or CLI encoding; source staging and projection retain separate Prism admissions, so this is not a larger-than-memory seal pipeline; --buffered uses --buffer-memory-bytes, --buffer-source-bytes and --max-work-units for source admission and scans; native --max-snapshot-records, --max-result-rows and --max-scratch-entries refuse, and --max-work-units also refuses without --buffered; all engine refusals precede columns","projection_limits":"--graph-staging-bytes defaults to 1073741824 for selected source identities and edges; --graph-workspace-bytes defaults to 4294967296 for projection construction; decimal platform-size integers including zero, each once, only with standalone CALL fnx; physical buffered graph storage, source work and algorithm execution have separate admissions","buffered":"query --buffered with standalone CALL fnx reads authenticated checkpoint cursors and builds the selected projection; --sealed retains compressed adjacency and otherwise builds decoded CSR before the registered procedure; no resident snapshot or whole-database edge-property winner map is required; labels, relations and both selected endpoints precede weight lookup, retaining selected isolates, temporal cuts and explicit graph laws; missing or lagging checkpoints refuse without resident retry; --spill-dir is incompatible","buffered_limits":"graph admission, cache and scan storage use --buffer-memory-bytes; --buffer-source-bytes bounds authenticated source admission; --max-work-units separately bounds admission and each scan; Prism cumulative source work/scratch, --graph-staging-bytes, --graph-workspace-bytes and kernel/result admissions retain separate scopes; the selected CSR and complete analytics answer remain resident, so the graph pool is not an overall memory/RSS cap or an external-memory kernel; explicit native --max-snapshot-records, --max-result-rows and --max-scratch-entries flags refuse","delivery":"analytics finish before columns; one row is encoded at a time, with a separate width pass for human tables; ordinary columns/row/result framing is unchanged and only the final result completes delivery; output failure emits no successful result"},"weighted_paths":{"flag":"query --path-source <vertex-id> --path-target <vertex-id> [--as-of <seq>]; both full decimal 128-bit identities are required, bound in endpoint declaration order","profile":"native finite MATCH p = ANY CHEAPEST or CHEAPEST k with WALK/TRAIL/ACYCLIC/SIMPLE, relation and signed Int64 COST property; default MATCH DIFFERENT EDGES, explicit REPEATABLE ELEMENTS where the mode permits; K and hop bounds accept int:/uint: parameters","output":"RETURN path name or alias, followed by <alias>_cost; path cells retain every vertex/edge identity and cost cells are exact signed wideint; ascending cost then canonical path order; unreachable targets and K=0 return zero rows, with source validation retained for K=0","execution":"read-only local host; complete syntax and parameter binding before query evaluation; topology and costs use the same selected sequence; native snapshot/result/work/scratch limits apply; complete evaluation before columns; native paths/results remain resident, one row is encoded at a time","refusals":"no CALL fnx, projection flags, --sealed, --stream, --buffered, --spill-dir or --certify-to; no remote grammar change; unknown identities do not create vertices"},"search":{"command":"search --text <query> --text-property <property> and/or --vector <x,y,...> with one --vector-property <property> per coordinate (or one --vector-property with --vector-encoding packed for little-endian f32 bytes or list-rounded for a stored numeric List), over one committed sequence","lanes":"Boolean text: --text-property <property> with --text-required <terms>, --text-optional <terms> and/or --text-excluded <terms>; all distinct required terms, at least --text-minimum-optional distinct optional terms (default 0), and no excluded terms must match; without required terms at least one optional term must match; empty or purely negative queries return no text hits; clauses share query byte/term limits and contain exact tokens without phrase/fuzzy syntax; alone Boolean retrieval returns BM25 scores, while combined with vector or graph lanes its ranked candidates participate in exact reciprocal-rank fusion; excluded terms constrain the text lane only, and --eligible restricts all lanes; text only: BM25 over the text property (--text-match any|all|phrase|prefix|prefix-all|fuzzy1|fuzzy2|fuzzy1-all|fuzzy2-all, default any; prefix matches any query token prefix, prefix-all requires every prefix, and fuzzy modes match within the selected edit distance; both prefix and fuzzy expansion refuse beyond --max-expansions vocabulary terms, default 64); vector only: nearest neighbours over numeric coordinate properties, one packed little-endian f32 byte property, or one numeric List property (--vector-encoding coordinates-rounded|coordinates|packed|list-rounded, default coordinates-rounded: stored numbers round once to the nearest f32, coordinates refuses any value f32 cannot hold exactly, list-rounded requires the exact query dimension with finite numeric cells; --metric l2|cosine|dot, default l2; exact unless --ann <ef_search>); both: exact reciprocal-rank fusion of --candidates hits per lane (default --k), a fusion of two candidate sets, not an exhaustive hybrid answer; graph: --expand-from <vid,...> with an explicit --max-hops <n> expands from those seeds (--expand-relation <relation>, default every relation; --expand-direction out|in|both, default out; --include-seeds true|false, default false) and fuses as a third reciprocal-rank lane (--graph-candidates, default --candidates; --graph-weight, default 1) with any requested text/vector lanes; with neither, it is graph-only retrieval over topology at the same cut, with no property projection or index build","corpus":"--k bounds the hits (default 10); --vertex-label <label> restricts the corpus; --eligible <vid,...> restricts result endpoints before each candidate limit, preserving corpus statistics, ANN routing and graph transit (unsigned u128 IDs; at most 100000 input occurrences before deduplication; omission allows every endpoint, an empty value allows none); --as-of <seq> selects a committed sequence (default frontier); the index is built for the one call from that sequence by default; --index-checkpoint <name> explicitly acquires the writer lease to restore or rebuild a named current text/vector index, pin current topology at the same sequence for optional graph expansion, catch up committed deltas and save refreshed state after successful search without advancing the graph sequence; names are 1..=128 bytes of [A-Za-z0-9_.-]; current healthy caches are not rewritten, and corrupt/incompatible caches rebuild from authoritative data; persistence failure emits an error before rows","output":"columns, row and result kind=searched records; result seq is the searched sequence; text columns vertex,score; vector columns vertex,distance; both vertex,score,vector_rank,text_rank,vector_distance,text_score where score is an exact decimal, ranks are int and an absent lane value is null; with the graph lane: vertex,score,vector_rank,text_rank,graph_rank,vector_distance,text_score,graph_hops","refusals":"--index-checkpoint with --as-of, topology-only retrieval, invalid or repeated names; Boolean clauses combined with --text, --text-match or --max-expansions; --text-minimum-optional without a Boolean clause or with a non-decimal count; no lane, a lane flag without its lane, a vector whose length differs from its --vector-property count (or, packed/list-rounded, from the stored coordinate count), non-finite coordinates, --candidates without a fused search (both lanes or the graph lane), --max-expansions without a prefix or fuzzy mode, graph lane flags without --expand-from, --expand-from without --max-hops, and unbound symbols are usage errors; --param and --write-relation are not accepted"},"seal":{"command":"seal --db <dir> --key-file <file> --seal-relation <decimal-u64> [--retain-from <decimal-u64>]","publication":"Explicit writer-owned compressed relation publication. The retention floor defaults to 0 and may not exceed the current frontier. Authenticated creation origins and compressed data are attached to an authenticated root for subsequent process opens. No Chronicle commit or deletion occurs; earlier history stays available from retained source data, and later writes carry the attachment forward alongside post-seal deltas.","limits":"All limits are decimal platform-size integers including zero, each supplied once. --sealed-max-rows and --sealed-max-incidences default to 1000000; --sealed-image-bytes to 268435456; --sealed-property-bytes to 67108864. --seal-source-bytes defaults to 268435456; --seal-source-blocks, --seal-source-vertex-patches, --seal-source-incidences and --seal-source-vertex-versions to 1000000 each; --seal-source-root-bytes uses the engine encoded-root limit. Source limits charge retained input before compression. This is bounded resident sealing, not an overall allocator/RSS quota.","delivery":"Only result kind=sealed confirms root publication, with unchanged graph seq, numeric relation and retain_from, and the 64-character lowercase hexadecimal run identity. A refusal emits an error without a successful result."},"errors":{"codes":{"usage":"exit 2: the command line is wrong","syntax":"the statement does not parse; offset is the byte to fix","unsupported":"a recognized construct that is not supported yet","not_found":"a label, relation or property name in the statement has no binding","invalid_value":"a parameter or value is missing, unexpected, mistyped or out of range","statement":"the statement parses but its definition is refused; also every remote statement refusal","budget":"an execution limit was exceeded; a larger limit may succeed","permission":"the command or capability may not do this, such as a write given to read-only query","conflict":"a concurrent commit won; nothing was committed and a retry may succeed","execution":"refused while executing or delivering output","open":"exit 4: the database or key could not be opened","io":"exit 5: storage or the operating system failed"},"class":"code refines class: usage, open and io are their own codes; every other code has class query and exit 3","offset":"UTF-8 byte offset into the statement text, the whole script for a multi-statement write, or the step's own text in a transaction","optional_fields":"offset on error, only when the refusal names a byte; code is always present","diagnostics":"human-readable messages; their wording may change, codes do not"},"recovery":{"compare":"compare-history verifies both supplied sequence@hash checkpoints against their journals. The result gives the latest common marker (sequence zero for the origin) and the ancestry relation. Capsules and published roots are outside this check.","inventory":"list-capsules --db <dir> --through <positive-seq> [--expect-chain <64-hex>]. Each capsule_ref carries the sequential commit seq and lowercase 64-hex object ID from a verified marker. Only the final capsule_inventory result confirms the entire cut and supplied chain hash. No key or capsule payload is read.","verification":"verify-history --db <dir> --key-file <file> --through <positive-seq> [--expect-chain <64-hex>]. The verified_history result also confirms every referenced capsule and logical template digest through that cut. Add --catalogs to authenticate canonical deltas, schema transitions and catalog succession. Only verified_catalog_history confirms this audit. With --catalogs or backup-history select --strata-ecs for ECS-coded Strata objects.","restore":"scrub --db <dir> --key-file <file> --restore-capsule <object-id> <native-backup-file>. Repeat the flag for up to 64 distinct objects and 64 MiB of serialized input in total. Combine with --rebuild-derived to reconstruct graph data after restoring the supplied capsules and authenticating the complete history. Every source must authenticate with the supplied keys and belong to the recovered marker history before replacement.","archive_donors":"scrub --archive-donor <dir> accepts up to eight distinct mounted archive or native database directories in order, separate from the target. The local journal and keys select and authenticate replacement capsules and missing committed schema transitions and catalogs. Existing damaged schema objects refuse. Recovery can retain verified repairs on failure. Use without --restore-capsule or --rebuild-derived. The final scrubbed result reports the integrity sweep after replay.","reporting":"Each backup_verified scrub record identifies a supplied capsule confirmed by authoritative reopen, including one already present on retry. The final scrubbed result reports the subsequent integrity sweep. Its repaired count covers redundancy restored by that sweep.","disaster_restore":"restore-history --db <source-dir> --key-file <file> --through <positive-seq> --expect-chain <64-hex> --output <new-dir>. Supply an independently retained chain commitment. Authenticates retained markers, capsules and required schema objects even if the source graph publication is damaged. A history_restore result confirms independent destination reopen at that exact cut and catalog. A failed copy may leave a partial destination. Repeat --archive-donor <dir> to recover missing or damaged capsules and immutable schema objects from up to eight mounted archives. Only the source journal selects history. Source and donors are read-only.","backup":"backup-history --db <dir> --key-file <file> --through <positive-seq> --expect-chain <64-hex> --output <new-dir>. Copies the exact committed marker prefix, authenticated capsules and every retained schema transition/catalog dependency. Requires a published source database. The history_backup result confirms ordinary recovery independently reopened the destination at the exact cut and published its rebuilt root. A live source writer may continue. Retain the keys separately.","changes":"export-changes --db <dir> --key-file <file> --after-revision origin|<seq>@<hash> --through-revision <seq>@<hash> streams complete privileged Local logical delta templates in commit order. The previous marker is exclusive and revision is inclusive. template_hex is the original canonical template in lowercase hexadecimal, with format identifying its encoding. Persist the new checkpoint only after the changes_exported result confirms the requested end and count. Retrying a partially delivered interval may repeat records. Historical capsules through the start marker and the published graph root are unnecessary. With --output <new-file>, change_batch records and the confirming receipt are published together as JSONL. An existing destination is preserved. Standard output then carries the receipt."}}"##,
    "\n"
);
const HELP: &str = "fgdb - embedded graph database
Usage: fgdb [--robot] <command>
  create --db <dir> --key-file <file> [bindings] [--persist-bindings]
  schema --db <dir> --key-file <file> [--as-of <seq> | [bindings] [--if-current <seq>] [--if-head <revision>]]
  adopt --db <dir>
  compact --db <dir> --key-file <file>
  seal --db <dir> --key-file <file> --seal-relation <u64> [--retain-from <u64>] [seal limits]
  scrub --db <dir> --key-file <file> [[--rebuild-derived] [--restore-capsule <OID> <file> ...] | --archive-donor <dir> ...]
  compare-history --db <dir> --before-revision <seq>@<hash> --after-revision <seq>@<hash> [--after-database <dir>]
  export-changes --db <dir> --key-file <file> [--kek-passphrase-file <file>] --after-revision origin|<seq>@<hash> --through-revision <seq>@<hash> [--output <new-file>]
    Verify both journal checkpoints and print their common marker and ancestry relation.
  branch-head --db <dir> --key-file <file> [--kek-passphrase-file <file>] [--strata-ecs]
    Print empty or <seq>@<chain_hash> for --if-head from the current published branch.
  list-capsules --db <dir> --through <positive-seq> [--expect-chain <64-hex>]
    List commit sequence and capsule object ID from each verified marker, including when payload files are missing.
    Only the final capsule_inventory result confirms the entire cut and any supplied chain hash. Payloads are unread.
  restore-history --db <source-dir> --key-file <file> --through <positive-seq> --expect-chain <64-hex> --output <new-dir> [--archive-donor <dir>]... [--strata-ecs]
    Rebuild a new database from committed history when the source graph publication is lost.
    Use an independently saved chain commitment, the original keys, and retained schema objects.
  backup-history --db <dir> --key-file <file> --through <positive-seq> --expect-chain <64-hex> --output <new-dir> [--strata-ecs]
  verify-history --db <dir> --key-file <file> --through <positive-seq> [--expect-chain <64-hex>] [--catalogs [--strata-ecs]]
    Add --catalogs to verify the named schema objects and catalog succession without taking a writer lease.
    Verify marker ancestry and every referenced capsule through this commit; later writes and derived files are outside the cut.
  write --db <dir> --key-file <file> [bindings] [--if-current <seq>] [--if-head <revision>] [--param name=value]... [--rows json:<objects>] <gql>
  query --db <dir> --key-file <file> [bindings] [--param name=value]... [limits] [--at-revision <seq>@<chain_hash> [--stream | --buffered [--spill-dir <dir>]] | --sealed [--buffered] | --stream | --buffered [--spill-dir <dir>] | --spill-dir <dir>] <gql>
  query --db <dir> --key-file <file> [bindings] [projection] [--param name=value]...
        'CALL fnx.<procedure>(<args>) YIELD <output> [AS <alias>], ...'
  import-csv --db <dir> --key-file <file> [bindings] [--param name=value | --param-file name=path]...
             --input <file.csv|-> [--types-file <file>]
             [--max-input-bytes N] [--max-changes N] (--query-file <file.gql|-> | <gql>)
  diff --db <dir> --key-file <file> [bindings] [--param name=value]... --before <seq> --after <seq> <gql>
  diff --db <dir> --key-file <file> --before-revision <seq>@<hash> --after-revision <seq>@<hash> [--after-database <dir>] <gql>
  transaction --db <dir> --key-file <file> [bindings] [--if-current <seq>] [--if-head <revision>] --write <gql> --query <gql> ... [--rollback]
    (steps may include --savepoint <name>, --rollback-to <name>, --release <name>)
  replay --db <dir> --key-file <file> [bindings] [--param name=value]... [limits] --certificate <file>
  load --db <dir> --key-file <file> [bindings] --input <file.ndjson> [--rows-per-chunk N] [--checkpoint <file>]
       [--max-source-rows N] [--max-total-key-bytes N]
  search --db <dir> --key-file <file> [bindings] [text lane] [vector lane] [--k N]
         [--candidates N] [--vertex-label <label>] [--as-of <seq>]
  remote --addr <ip:port> --token-file <file> --database <name> [--param name=value]...
         [--read-mode buffered|source|ordered] query <gql>
  remote --addr <ip:port> --token-file <file> --database <name> [--param name=value]...
         [--read-mode buffered|source|ordered] export --output <new-file> <gql>
  remote --addr <ip:port> --token-file <file> --database <name> [--param name=value]...
         diff --before <seq> --after <seq> [--stream] <gql>
  remote --addr <ip:port> --token-file <file> --database <name> --rows-file <file>
         [--csv-types name=type,...] [--read-mode buffered|source|ordered]
         [--consistent-batch | --prepared-batch] query <gql>
  remote --addr <ip:port> --token-file <file> --database <name> --statements-file <file> query-batch
  remote --addr <ip:port> --token-file <file> --database <name> --statements-file <file> transaction [--read-only | --if-head <revision>] [--rollback]
  remote --addr <ip:port> --token-file <file> --database <name> branch-head
  remote --addr <ip:port> --token-file <file> --database <name> [--param name=value]... [--if-current <seq> | --if-head <revision>] write <gql>
  remote --addr <ip:port> --token-file <file> --database <name> --rows-file <file>
         [--csv-types name=type,...] write <gql>
  remote --addr <ip:port> --token-file <file> --database <name> --prepared-jsonl <file> [--write-mode stats|returning] write <gql>
  remote --addr <ip:port> --token-file <file> --database <name> [--param name=value]...
         [--max-batches N] subscribe <read>
  robot schema
  help
For a passphrase-wrapped --key-file, supply --kek-passphrase-file <file> on
create and subsequent opens. The passphrase file must be owner-only. Wrapped
keys enable protected Strata storage. With a raw three-line key, select that
storage profile with --strata-ecs on create and subsequent opens.
schema without bindings lists durable label, relation and property names with
their numeric IDs. --as-of selects an earlier catalog and cannot register names.
On schema, --label, --relation and --property accept NAME or NAME=ID. All supplied
bindings publish together; existing names keep their IDs and exact redeclarations
do not create a commit. Automatic IDs follow canonical namespace/name order and
skip every ordinal used in authenticated history, including deleted data.
--if-current fences registration against the current revision. The complete
catalog is returned as kind/name/id rows at the selected or committed sequence.
Robot IDs are decimal strings: int through i64::MAX, wideint above that range.
create --persist-bindings also accepts NAME without an ID. Other commands retain
NAME=ID declarations local to their invocation. Names containing '=' require an
explicit NAME=ID binding. Automatic registration requires complete retained
history; it refuses if that history cannot be authenticated.
backup-history writes a new directory outside a published source database with
the exact marker journal, native capsules and required schema/catalog objects
through the requested cut. Obtain the expected hash from branch-head or a trusted
verify-history receipt. A live source writer may continue. Success requires an
independent ordinary reopen at that cut, which reconstructs the graph and publishes
its root. Keep the key file and any scalar artifacts separately. Credentials and
process-local indexes/subscriptions are not copied. A failed run can leave staging
files or a complete archive without a success receipt. Inspect the original cut or
use a fresh output directory on retry. The source is never repaired or changed.
scrub --restore-capsule accepts a native backup container and its committed 64-hex
object ID. Repeat for up to 64 objects and 64 MiB of serialized input in total.
Use a backup made with the same database keys. Each backup_verified scrub record
identifies a supplied object confirmed during authoritative reopen, including on retry.
Combine --restore-capsule with --rebuild-derived to restore missing history and
reconstruct damaged graph data while holding the same writer lease.
scrub --archive-donor <dir> accepts up to eight distinct mounted archive directories
in priority order. Recovery uses the local marker history and keys to recover
lost capsules and missing committed schema objects. It replays the local history
before the integrity sweep. Keep donors separate from the target database.
Verified repairs can survive a later refusal and retries reuse them.
scrub --rebuild-derived reconstructs graph data from the complete authenticated
commit history before verifying the recovered generation. Root metadata and all
retained capsules must still authenticate. No commit is appended. Damaged packed
payloads are restored through verified loose copies; unrelated history remains.
Ordinary scrub reports lost data without reconstructing it from retained history.
seal persists one compressed relation and publishes it for later process opens.
--seal-relation is a decimal relation ID; --retain-from is a decimal sequence,
default 0. The compressed run answers cuts from that floor through the current
frontier. Earlier history remains available from retained source data. No commit
is appended and no history is deleted. Writes carry attachments forward alongside post-seal deltas.
Seal limits are decimal platform-size integers, including zero, supplied once:
  --sealed-max-rows and --sealed-max-incidences default to 1000000;
  --sealed-image-bytes defaults to 268435456; --sealed-property-bytes to 67108864.
  --seal-source-bytes defaults to 268435456; --seal-source-blocks,
  --seal-source-vertex-patches, --seal-source-incidences and
  --seal-source-vertex-versions default to 1000000 each.
  --seal-source-root-bytes bounds encoded root metadata using the engine default.
Source bounds count retained versions before compression, not only the selected
relation's output. Sealing retains its admitted source and output in memory.
Only result kind=sealed confirms publication; seq is the unchanged graph frontier.
remote runs one statement on an fgdbd server over FGP, authenticated by the hex
capability token in --token-file (owner-only; minted by `fgdbd token`). Output and
exit codes are query/write's; the server's own name bindings apply. Remote
parameters accept the scalar and collection formats listed under Parameters below.
A named-zone timestamp is resolved against the server's configured tz database.
remote query --read-mode buffered (default) collects the completed eager answer.
--read-mode source uses a native cursor; ordered uses operator-configured server
scratch to complete native ordering, DISTINCT and pagination before the first row.
Both stream and flush columns and each row; no collected client result or eager retry.
The query cut is available only in the final result; columns never substitute the
SELECT frontier. Only a successful terminal result completes a delivered prefix.
A failed columns or row flush cancels the server query and drains its terminal.
Read modes apply only to query; remote clients cannot set scratch paths or limits.
remote diff compares the complete read result at two explicit revisions in one
history. Positive signed weights add occurrences; negative weights retract them.
Reverse, equal and zero revisions are legal. The default is buffered comparison;
--stream selects the server's bounded ordered comparison using operator-owned
scratch. Unsupported profiles or missing scratch refuse without a buffered retry.
Columns and each signed change are flushed; only the matching final diff result
completes delivery. The final record carries both exact revisions and changed-row,
inserted-occurrence and retracted-occurrence counts, all decimal strings in robot
output. It never substitutes the SELECT frontier or fabricates snapshot/work stats.
A failed flush cancels and drains the comparison; no retry or resumable cursor is
created. --before, --after and --stream apply only to remote diff. It accepts the
same typed --param and TLS options as remote query, not argument files or read modes.
remote query --rows-file <file> prepares once and reuses one connection for every
argument set. Use a JSON array of objects whose values have the typed --param
spellings, or CSV with explicit --csv-types name=type,... (int64, uint64, int,
text, bool, null, float, decimal, bytes, date, localtime, time, localdatetime,
timestamp, duration). The first set supplies structural types;
every execution binds its actual values. --param cannot combine with --rows-file.
Files allow 1..=1024 sets and at most 1048576 bytes, with a separate wire-size cap.
Every answer is flushed as a complete columns/row/result block in file order,
including buffered mode. Each block reports its own selected sequence; these
reads do not share a transaction snapshot. A refusal or output failure stops
the remaining sets without retry or reprepare; earlier complete answers remain valid.
Add --consistent-batch to remote query --rows-file for one pinned read session and
one cumulative server budget (buffered mode only). All statements execute before
delivery begins. Each columns record carries its one-based statement and exact seq;
rows carry statement. Only one final read_batch result confirms the entire batch.
Explicit temporal selectors keep their own cuts; ordinary reads share the pinned cut.
A late delivery error leaves all output provisional. No retry or mode fallback occurs.
Use --prepared-batch instead of --consistent-batch to prepare the read once and
bind 1..=32 argument sets in that same pinned-session batch. The first set fixes
structural operand types, and every set, including the first, supplies fresh values.
Both requests are size-checked before credentials or connection. Buffered mode only;
no automatic retry, reprepare or fallback. Output uses the same read_batch terminal.
remote query-batch --statements-file <file> submits 1..=32 different reads in that
same pinned-session batch. The UTF-8 JSON array contains objects with a statement
string and an optional parameters object using the typed --param spellings.
Each read keeps its own schema and parameter names. The complete regular file
is admitted before credentials or connection: at most 1048576 bytes, 65536 bytes
per JSON string, with cumulative value and encoded-frame limits as well.
No positional statement, argument-file, --param, --read-mode, --consistent-batch
or --prepared-batch option is accepted. The server compiles every read before any successful output.
TLS options apply. An older server refuses without independent-query fallback.
remote transaction --statements-file <file> runs 1..=32 mixed reads and writes
in one explicit native workspace. Every JSON object requires mode=read|write
and a statement string, with an optional typed parameters object. The complete
regular UTF-8 file is admitted before credentials; every negotiated request
envelope is admitted before BEGIN. Later steps see earlier staged effects.
Each columns/row record is provisional=true and has a one-based statement;
columns carry the original basis_seq. Only the final transaction result with
outcome=write_committed|read_closed confirms commit or read close and its exact seq.
With --rollback, every step runs and sees the staged changes. An acknowledged
rollback reports outcome=rolled_back, basis_seq, statements and count. No new
sequence is published. --read-only and --rollback can be combined.
All provisional output must flush before COMMIT is attempted. A refusal or
sink failure stops later steps and cancels or rolls back the unpublished owner.
A missing commit response remains unknown: no success, retry or rollback claim.
The default requires Write or ReadWrite authority to begin; reads also need Read.
With --read-only every entry must use mode=read and savepoints are refused before
credentials. Read authority alone pins the native read snapshot without opening
a writer; all steps share cumulative budgets and successful completion is
read_closed at the original basis. Callback failure still cancels or closes the
owner, and lost completion never produces a successful terminal or a retry.
TLS options apply. No positional statement, argument-file, read-mode, conditional
write or prepared input flags apply. Savepoints use mode=write with no parameters:
SAVEPOINT name, ROLLBACK TO [SAVEPOINT] name, RELEASE [SAVEPOINT] name.
Names are case-sensitive, 1..=128 UTF-8 bytes; backticks delimit spaces/keywords.
Reused names shadow older ones. Rollback retains its target and drops younger
savepoints; release drops its target and younger savepoints, retaining effects.
Budgets, statement ordinals and conflict witnesses never rewind. Earlier rows
remain provisional observations. A failed control aborts the whole owner.
Reattachment is not exposed.
remote write --rows-file executes the complete JSON/CSV input as ONE atomic batch.
For a local write, transaction, or schema registration, --if-head <seq>@<chain_hash> requires the
exact recorded branch revision. Use the seq and chain_hash from verify-history
on the selected cut. --if-head empty requires a database with no commits.
Local query --at-revision <seq>@<chain_hash> reads the historical graph and
catalog at that same recorded revision, including while a writer is open.
Add --stream to pull supported native rows and aggregates at that exact revision.
It accepts native reads, bindings, parameters and query limits. --buffered uses
the charged cold source at that revision; add --spill-dir for external query stages.

remote branch-head prints empty or <seq>@<chain_hash> for the selected branch
and requires whole-branch write authority. Pass this value to remote write
--if-head to guard a single text write, including native RETURN. The marker
check and write share one exclusive owner. An unrecorded nonempty branch or
a stale marker refuses with conflict. For a remote write transaction, --if-head
checks both BEGIN and final COMMIT. Any intervening commit discards the whole
workspace, including staged writes to unrelated rows. Transaction rows are
provisional until completion. Choose at most one write precondition.
remote write --if-current <seq> accepts one text write only if the selected
database is still at that exact revision. The server checks under the writer
lock before effects; a mismatch is conflict (exit 3), with nothing committed.
The revision must come from the same database incarnation. Any intervening commit
conflicts, including unrelated writes. RETURN and matching no-effect writes keep
their ordinary outcomes. No retry occurs; transport loss can still leave an
unknown write outcome. This flag cannot combine with argument files or prepared
JSONL input. Zero and full-width decimal u64 revisions are accepted.
Remote export writes a new typed JSONL file for remote write --prepared-jsonl.
Project uniquely named properties, e.g. RETURN n.name AS name, n.age AS age.
Graph identity values, paths and aggregate types without a parameter form refuse.
The output file appears only on success. An empty result produces an empty file.
remote write --prepared-jsonl <file> prepares once and reads one typed JSON object
per line. Each line is an independent atomic autocommit, with a flushed completion
before the next line is decoded. Earlier completed records stay durable if a later
line is invalid or refused. No retry, reconnect or reprepare; an unconfirmed write
must not be replayed automatically. The default --write-mode stats refuses RETURN.
Use --write-mode returning for a native write with RETURN: columns and rows are
flushed as they arrive, followed by the record's completion with count. The server
admits the complete bounded answer before committing; output cancellation stops
delivery, not the committed effects. --write-mode requires --prepared-jsonl.
Use typed strings, for example {\"name\":\"text:Ada\",\"age\":\"int:37\"}. Blank lines and
empty files refuse; CRLF and a final line without LF work. Only regular files are
accepted, with at most 1048576 bytes per line (excluding LF, including CR), bounded
JSON/value decoding and a separate request-frame cap. There is no whole-file size
cap or collected argument bag. --param, --rows-file and --csv-types cannot combine
with --prepared-jsonl. Robot output has one result per record: kind=written for a
commit or read_closed for no effects, with seq, statements and records=1. Returning
mode adds count and stream=true, including when the answer contains zero rows.
remote subscribe streams a live changefeed (SUBSCRIBE TO <read>): columns, then
per batch one change record per row (signed weight; the first batch is the
baseline) and a progress record with the frontier. It needs a capability with
unrestricted scope; --max-batches N cancels after N batches with a final result.
For encrypted FGP, add --tls-server-name <certificate-name> --tls-ca-file <ca.pem>.
Both flags are required together; the peer certificate and name are verified,
TLS 1.3 is required, and a TLS failure never retries in plaintext.
--websocket connects every remote operation through the /v1/fgp WebSocket
endpoint with subprotocol fgp.v1. The Host defaults to --addr; optionally use
--websocket-host <host[:port]> for a configured virtual host. Native CLI callers
send no Origin header and still authenticate with the ordinary FGP token.
The upgrade is validated before any FGP frame or credential is sent. Combining
--websocket with the TLS options uses WSS and http/1.1 ALPN; direct FGP uses fgp/1.
--http2 selects one full-duplex HTTP/2 POST /v1/fgp carrying native FGP for
every remote operation. --http2-host <host[:port]> overrides the authority
(default --addr). Cleartext uses prior knowledge; paired TLS options require
h2 ALPN and verified TLS 1.3. Exact HTTP 200/application/fgp admission precedes
every FGP byte and credential. --http2 and --websocket are mutually exclusive;
neither adapter retries or replays an interrupted write.
Parameters: int:42, uint:42, float:1.5e-3, text:Ada, bool:true, bool:false, null,
decimal:12.50, date:2024-02-29, localtime:12:30, time:12:30-05:00,
localdatetime:2024-02-29T12:30, duration:P2D, timestamp:2024-02-29T12:30Z,
timestamp:<utc-nanos>,<offset-seconds>,<zone>,<tzdb-oid-hex>, bytes:<hex>,
vector:<x,y,...>, json:<array|object> (a list or map; integers int, other numbers float).
--param-file name=path reads one UTF-8 JSON array or object as that parameter,
equivalent to --param name=json:<contents>, without putting the data on argv.
It applies wherever --param does, including each transaction query/write step.
Files must be regular files; all parameter files together allow at most 4 MiB
per invocation. Native JSON/parameter limits and the transaction's 1 MiB input
limit still apply. Inline and file parameters cannot repeat a name in one scope.
Remote --param-file cannot combine with --rows-file or --prepared-jsonl.
write --rows json:[{...},...] binds the statement's parameters once per object
and commits every row as ONE atomic program (MERGE sees earlier rows).
--tzdb-file <file> supplies a pinned transition-table artifact on every invocation.
Bindings: repeat --label name=u64, --relation name=u64, --property name=u64.
create --persist-bindings registers these names through an ordinary durable commit.
Reopened commands discover names at their selected snapshot. Explicit bindings
may extend that invocation or repeat the exact durable pair; conflicts refuse.
Without --persist-bindings, create retains its original empty sequence-zero catalog.
Read flags never persist names. No names or IDs are invented or hashed.
Ordinary catalog discovery may finish publication of earlier committed effects
before input binding. This invocation stages its effects only after preflight.
Buffered and sealed sources require a current checkpoint and never recover
through a resident graph.
Example:
  fgdbd keygen --database keys
  fgdb create --db graph --key-file keys --persist-bindings --label Person=1 --property id=1
  fgdb write --db graph --key-file keys 'CREATE (:Person {id:1})'
  fgdb query --db graph --key-file keys 'MATCH (n:Person) RETURN n.id'
--bindings-file <file> adds bindings written once, one per line:
`label <name>=<u64>`, `relation <name>=<u64>` or `property <name>=<u64>`
(# comments and blank lines ignored, at most 1 MiB); fgdbd serve accepts the
same file per database. Flags and file must not repeat a name or an ID.
Sequence diff and transaction require the same visible catalog at every selected cut;
a request spanning different catalogs refuses before execution.
A concurrent change between catalog binding and graph open returns conflict;
retry the invocation. Direct sealed reads pin their selected catalog revision.
query --certify-to <file> flushes the rows, saves the portable result certificate,
then emits the completion record. A certificate write failure leaves the rows incomplete.
An existing <file> is refused (exit 2) before the query runs unless --overwrite is given.
query and replay take the same four limits as diff; a refusal names the limit it hit.
query --stream pulls and flushes one native row at a time. Use a single-vertex
scan with leading vertex identity, or a one-edge scan with leading edge/source identities.
Both use canonical order, supported filters and SKIP/LIMIT, including temporal cuts.
Unsupported plans refuse; no eager fallback. --stream cannot use --certify-to.
An error can follow delivered rows; only the terminal result marks a complete stream.
The stream pins decoded source state, not out-of-core storage or a resumable cursor.
query --buffered streams vertex and edge scans, fixed-hop joins and correlated
EXISTS/NOT EXISTS directly from authenticated checkpoint objects. Native ordered
streams support identity-leading output, local filters, SKIP/LIMIT and temporal
cuts. Use --spill-dir for supported aggregates and alternate ordering.
Computed vertex, single-edge and fixed-hop join projections also stream when
input and output prove ascending identity order, including private ordering keys:
  MATCH (n) RETURN {node:n,next_age:n.age+1} AS doc ORDER BY n
  MATCH (a)-[r:KNOWS]->(b) RETURN r AS id,a.age+1 AS age ORDER BY id
  MATCH (a)-[r:KNOWS]->(b)-[s:KNOWS]->(c) RETURN r,s,r.age+s.age AS cost ORDER BY r,s
Joins require every traversed edge identity in order; an undirected root also
requires its source vertex immediately after the first edge identity.
Properties come from the current vertex, bound edges or endpoints, including
proved receivers selected through lists, maps and lexical bindings. Every row
is evaluated before final SKIP/LIMIT, including the suffix and a LIMIT 0 query.
Projection allocations stay charged through row flush. Other computed source
shapes, unproved property receivers and unproved ordering refuse before graph
open.
--buffer-memory-bytes (default 67108864) bounds graph admission, cache, scan,
evaluation and retained native rows; --buffer-source-bytes (default 1073741824)
bounds admission reads including birth-patch refaults. The root byte ceiling is
the memory pool divided by 64, rounded down (1048576 bytes by default). An explicit
pool above 67108864 bytes permits root transfers up to half the pool. The pool
separately bounds frame decoding, flattened membership, descriptors and cache bookkeeping.
Cold opens automatically budget bounded counting for overlapping histories.
If an exact history map exhausts the pool, verified edge or vertex identity
ranges may be replayed in bounded partitions under the same source/work limits.
Repeated identities retain full lifecycle checks; a single identity's history
or root metadata can still exceed the pool.
--buffer-history-bytes 0 disables counting and partition retries; at least 32
bytes sets an explicit counter table ceiling without partition retries. Counters,
partition state and exact histories share the graph pool. Extra reads and work
spend the original source-byte and work limits. Other blocks retain ordinary checks.
--max-work-units separately bounds initial admission, cumulative
source pulls and native evaluation. Opening failures emit no columns; later
read/evaluation failures can follow delivered rows.
Chronicle recovery, query preparation/parameters and CLI row encoding are
outside the graph-memory cap. A missing/currently lagging checkpoint refuses
without resident fallback. --buffered cannot combine with --stream or
--certify-to; only a final result completes delivery. Standalone CALL fnx
uses the separately bounded analytics profile described below.
To let native typed-edge sources use authenticated durable runs, supply ALL of
--native-run-max-rows, --native-run-max-incidences, --native-run-image-bytes and
--native-run-property-bytes. Each is an explicit decimal platform-size limit,
including zero, supplied once; there are no native-run defaults. These flags
require --buffered and refuse standalone CALL fnx and --sealed analytics.
The profile applies to the supported native streaming and spilling shapes;
it does not expand their grammar. Eligible floor-zero runs and their complete
post-seal histories retain original temporal candidates and properties. The
incidence cap includes raw suffix statements. Decoder, locator and suffix
storage share the existing --buffer-memory-bytes pool; --max-work-units remains
unchanged. Streaming LIMIT 0 and early close do not load unused runs; spilling
retains its complete-input semantics.
Selected-source corruption or exhausted allowances refuse without source retry.
Pruned runs and encoded extents retain ordinary buffered sources.
Add --spill-dir to --buffered for external ORDER BY and DISTINCT on local
field, identity and path projections, including hidden sort keys. Computed
RETURN/WITH projections, arithmetic, lists, maps and filters run in native
stages, preserving every inner order, DISTINCT and SKIP/LIMIT boundary. Numeric
grouping supports computed inputs, COUNT/SUM/AVG(DISTINCT argument), HAVING,
computed outputs (including lists and maps) and output DISTINCT. Admitted
relational aggregate inputs and COLLECT preserve their native stage and
occurrence-order rules. Vertex, single-edge, fixed-hop and one variable-length
graph atom support temporal cuts with --spill-dir. Bounded WALK/TRAIL/ACYCLIC/SIMPLE
paths retain every route. TRAIL/ACYCLIC/SIMPLE and WALK under DIFFERENT EDGES also
accept an omitted upper bound, growing admitted route storage as depth increases.
ANY SHORTEST and ALL SHORTEST accept finite or omitted upper hop bounds where
repetition constraints permit. ALL SHORTEST shares reached
layers and lazily enumerates tied routes, preserving real parallel edges.
Zero-hop isolates, captures, length, node/edge lists and endpoint properties
retain native semantics. Scalar relationship property maps filter every hop
using native typed equality; endpoint filters do not prune transit. Unbounded
repeatable WALK, shortest profiles with positive-minimum edge uniqueness not proved
redundant, further atoms and collection-valued edge predicates refuse before graph admission,
including LIMIT 0. Complete input precedes external ordering, DISTINCT and paging.
Complete stage evaluation, grouping and sorting precede columns.
The graph and spill pools have separate allowances; their accounted total is
bounded by --buffer-memory-bytes plus --spill-memory-bytes. Source row guards
survive encoding and scratch writes. Input rows, final rows, native work and
additional external work retain their respective limits. Buffered input encoding
reserves scratch memory before allocation and checks the frame cap first; that
encoding work shares --max-sort-work with all stage decoding, encoding, sorting,
copying and pagination. Stage rows and expression workspaces use the scratch
pool; native expression work continues the source allowance without resets.
Ordinary sorted-row decoding and transport encoding remain outside both pools.
Scratch is retired on success and failure before the final success result.
query --spill-dir <existing-dir> externally orders native vertex/fixed-edge scans,
including property-only output, hidden ORDER BY keys, DISTINCT, SKIP/LIMIT and
temporal cuts. DISTINCT requires projected sort keys. Numeric grouping
uses partitioned scratch for count/sum/avg/min/max over vertex/fixed-edge inputs;
computed keys and arguments run through the native expression evaluator first.
HAVING and computed output expressions run on every qualified complete group
before typed ORDER BY and SKIP/LIMIT. Counts, wide sums and exact averages keep
their native types. Post-aggregate RETURN DISTINCT removes equal visible rows
before pagination. COUNT/SUM/AVG(DISTINCT argument) use external typed membership
sorting; NULL is ignored and ordinary aggregates still count all occurrences.
COLLECT and relational aggregate inputs currently refuse, as do
optional/variable-length joins and unsupported native instructions; no eager retry.
This flag cannot combine
with --stream, --certify-to or a standalone CALL fnx. Sorting completes before output.
--spill-memory-bytes (default 67108864) bounds the shared scratch pool;
--spill-disk-bytes (default 1073741824) is split across two append-only files for
ordering or three for grouping. Every intermediate pass spends the allowance.
--max-spill-rows (default 1000000) bounds intermediate rows independently of final
--max-result-rows; --max-sort-work (default 1000000000) bounds additional partition,
reduction and sort work. Completed results are canonically ordered before output.
All are decimal u64. Scratch files are private and retired before final success.
Each encoded row is at most 1 MiB; delivery decodes/encodes one row at a time.
Decoded graph storage, one native row and its encoding remain outside the pool.
An error or EOF without a successful terminal result means incomplete delivery.
diff compares complete results of the same native query at two committed revisions.
Positive weights add occurrences; negative weights retract them. This is a NET bag
difference. Sequence endpoints support zero, reverse and equal cuts in the same history.
For recorded branch heads, supply --before-revision and --after-revision as
<positive seq>@<64 hex>. --after-database selects a second database directory
using the same keys; it defaults to --db. Each revision supplies its own catalog.
Symbol overrides, --bindings-file and --tzdb-file are unavailable in this mode.
Both output endpoints include their chain hashes, including at equal sequence numbers.
Explicit historical selectors, writes, --stream and --certify-to are refused.
Optional limits for diff and query: --max-snapshot-records, --max-result-rows,
--max-work-units, --max-scratch-entries (decimal u64, including zero).
Defaults: 100000 source records, 100000 changed tuples, 10000000 work/scratch units.
One budget covers both endpoint queries and consolidation; results are in memory.
write, import-csv and transaction also accept --max-snapshot-records,
--max-result-rows, --max-work-units and --max-scratch-entries with the same defaults.
One allowance covers the WHOLE write --rows or CSV program, not each input record.
In a plain write program, --max-result-rows bounds cumulative selected rows even
when the program has no RETURN. It is not merely a printed-row limit.
Transaction execution allowances are per native read/write program; a RETURN or
query step is also capped by the remaining transaction-wide 100000-row buffer.
These flags do not raise effect/creation caps, input limits, the 64-statement
transaction limit or the 16 MiB output bound. Zero is a real limit, not unlimited.
--max-output-bytes bounds UTF-8 diff frames, including the terminal result (default 16 MiB).
It excludes invocation/error records and does not bound encoding scratch or source memory.
Robot diff output uses diff_columns, signed change records, then result kind=diff.
Revisions, weights and diff counters are decimal strings, never lossy JSON numbers.
Only a final result AND successful exit confirm complete delivery; EOF/error is incomplete.
import-csv binds every CSV record (header = parameter names) to the statement and
runs the whole file as ONE atomic native program: any failure commits nothing.
All input is read and bound before this import stages effects.
--param and --param-file supply fixed typed arguments shared by every record.
The CSV header supplies exactly the remaining parameters; a fixed name in the
header or --types-file refuses, and unused fixed arguments refuse. Fixed values
stay native arguments, including lists/maps, and spend each record's transcript
allowance. --types-file declares only CSV columns.
Catalog discovery may first finish publication of earlier commits.
- reads stdin (one input only).
--types-file lines are kind<TAB>name (int64, uint64, int, text, bool, null, float,
decimal, bytes, date, localtime, time, localdatetime, timestamp, duration). Types come
from the statement, never from values: an undeclared property parameter is int64, so
declare every text or bool column. --max-input-bytes bounds the CSV (default 16 MiB);
--max-changes bounds effects/new vertices/new edges for the whole file (default 100000).
load commits the NDJSON input in chunks of --rows-per-chunk rows (at most 65536).
By default it takes the largest power of two whose every chunk carries at most 4 MiB
of source transcript, chosen from the input itself, so a resume chooses the same.
--max-source-rows (default 1000000) bounds the rows of the whole input and
--max-total-key-bytes (default 67108864) the bytes of all its distinct keys,
counting a resumed prefix; both are decimal and a resume must repeat them.
compact rewrites the storage layout durably; query results are unchanged.
adopt needs no keys. Run it once after copying a database without syncing its files,
before the first write; it syncs all regular files, directories and the parent.
scrub verifies every capsule, repairs damaged redundancy in place, and re-reads the
current generation's blocks, vertex patches, manifest, root and root segments;
each damaged object is reported, and any loss exits 5 after the reports.
CALL fnx.* runs a registered Prism procedure (pagerank, single_source_shortest_path_length,
single_source_dijkstra_path_length, single_source_bellman_ford_path_length,
connected_components, weakly_connected_components, strongly_connected_components,
triangles, clustering_coefficient, hits_centrality, articulation_points, bridges,
minimum_spanning_tree, dijkstra_path_length, shortest_path_length, katz_centrality,
directed_clustering_coefficient, cdlp, label_propagation_communities,
louvain_communities, in_degree_centrality, out_degree_centrality,
topological_sort, is_directed_acyclic_graph;
and native CSR centralities with self-loops refused:
degree_centrality, closeness_centrality, harmonic_centrality, betweenness_centrality,
eigenvector_centrality, load_centrality, core_number, average_neighbor_degree)
over an EXPLICIT projection of one committed
sequence; nothing is silently reshaped:
  average_neighbor_degree returns the arithmetic mean of neighbor degrees,
  with zero for isolates; it and label_propagation_communities read unweighted
  undirected simple loop-free projections. louvain_communities reads an undirected
  simple projection with finite nonnegative weights and self-loops counted twice.
  Degree, core, eigenvector, load, closeness, harmonic and betweenness admit
  directed, reversed and undirected simple projections;
  closeness and harmonic measure incoming distances in the selected projection.
  directed_clustering_coefficient counts directed arcs among the union of each
  vertex's incoming/outgoing neighbors, divided by d*(d-1); self-loops are ignored.
  hits_centrality returns vertex,hub,authority; it uses topology without edge
  weights, stops at hub L1 change <1e-8 or 100 rounds, and normalizes both scores.
  articulation_points returns vertex; bridges returns vertex,neighbor. Both read
  an undirected simple projection, ignore weights and self-loops, and preserve
  full-width identities. Bridge pairs are canonical and identify projected edges.
  minimum_spanning_tree returns vertex,neighbor,weight for a minimum spanning
  forest of every component. Finite negative and zero weights are accepted;
  loops are ignored and parallel edges use the explicit projection reducer.
  Edges are ordered by weight then canonical endpoints; signed zeros tie.
  topological_sort returns vertex,rank (YIELD node is also accepted) in canonical
  DFS reverse postorder with exact zero-based integer ranks; a directed cycle
  refuses the complete result.
  is_directed_acyclic_graph returns one Boolean acyclic row, true for an empty
  graph. Both require directed or reversed projections, ignore edge weights,
  and treat retained self-loops as cycles. Composed CALL preserves topological
  order through ALL projections and pages unless ORDER BY replaces it.
  --graph-label <label>, --graph-relation <relation>: induced selection (default all)
  --weight <property> [--missing-weight reject|unit|zero]: edge weights (default unit)
  --direction directed|reversed|undirected (default directed)
  --parallel-edges reject|collapse|min|max|sum (default reject)
  --self-loops keep|drop|reject (default keep); --as-of <seq> (default frontier)
  --graph-staging-bytes (default 1073741824): selected source identities and edges
  --graph-workspace-bytes (default 4294967296): projection construction workspace
Analytics parameters: vertex:<id>, int:<i64>, float:<f64>, bool:true|bool:false|null.
A projection that breaks a procedure's graph laws is refused, never converted.
Weighted paths use explicit endpoint identities on the local read-only query host:
  query --path-source <vertex-id> --path-target <vertex-id> [--as-of <seq>] \
    'MATCH p = ANY CHEAPEST WALK (s)-[e:ROAD*1..8]->(t) COST e.distance RETURN p AS route'
Both endpoint flags are required, each a full decimal 128-bit vertex identity in
pattern declaration order. Bind ROAD and distance with --relation/--property.
The existing finite weighted profile supports ANY CHEAPEST or CHEAPEST <k>,
WALK/TRAIL/ACYCLIC/SIMPLE and explicit MATCH REPEATABLE ELEMENTS; otherwise MATCH
uses DIFFERENT EDGES. Bounds and K accept ordinary int:/uint: --param arguments.
Costs are exact sums of signed Int64 edge properties, including negative weights;
missing or noninteger costs refuse. Ranking is by cost then canonical path order.
Output columns are the RETURN path name/alias and <alias>_cost, a signed wideint
cell without rounding. An unreachable target or K=0 produces zero rows; K=0 still
validates the source. --as-of selects both topology and costs from that sequence.
Native --max-snapshot-records/--max-result-rows/--max-work-units/--max-scratch-entries
limits apply. Execution finishes before columns; paths and results stay in memory.
Endpoint flags cannot combine with CALL fnx, projection, --sealed, --stream,
--buffered, --spill-dir or --certify-to. They do not extend the remote grammar.
query --buffered runs standalone CALL fnx through authenticated checkpoint cursors,
then builds the selected projection and executes the registered procedure. With
--sealed it retains compressed adjacency; otherwise it builds decoded CSR. Neither
requires a resident snapshot or a whole-database edge-property winner map.
Labels, relations and both selected endpoints are checked before reading weights;
selected isolates, temporal cuts and explicit graph laws retain their meaning.
Graph admission, cache and scan storage use --buffer-memory-bytes;
--buffer-source-bytes bounds authenticated source admission, and --max-work-units
separately bounds admission and each scan. Prism's cumulative source work/scratch
allowances, --graph-staging-bytes, --graph-workspace-bytes and kernel/result
admissions are separate. The selected projection and analytics answer remain resident;
the graph pool is not an overall memory/RSS cap or an external-memory kernel.
All analytics finish before columns; output encoding retains one row at a time
(human output makes a width pass first). A final result completes delivery.
The native --max-snapshot-records, --max-result-rows and --max-scratch-entries flags
are refused for buffered analytics. --spill-dir cannot be combined with this
profile; missing or lagging checkpoints refuse without resident retry.
Standalone query --sealed runs pagerank, single_source_shortest_path_length,
single_source_dijkstra_path_length, single_source_bellman_ford_path_length,
dijkstra_path_length, shortest_path_length, katz_centrality, connected_components,
weakly_connected_components, strongly_connected_components, triangles,
clustering_coefficient, directed_clustering_coefficient, cdlp,
label_propagation_communities, louvain_communities, degree_centrality,
in_degree_centrality, out_degree_centrality, average_neighbor_degree, core_number,
eigenvector_centrality, closeness_centrality, harmonic_centrality,
betweenness_centrality, load_centrality, hits_centrality, articulation_points,
bridges, minimum_spanning_tree, topological_sort and is_directed_acyclic_graph
through compressed cursors. DAG calls use iterative DFS with admitted integer
workspace and cursor backing bounded by traversal depth; cooperative checkpoints
and complete source validation precede topological or Boolean output. Spanning forests
retain O(V) indexed Prim state, with canonical Kruskal ties and incremental
output ordering; scalar heap work and source pulls yield cooperatively.
Cut analysis uses iterative lowlink with
admitted integer workspace and cursor backing bounded by actual traversal depth.
HITS retains three score vectors and traverses outgoing rows for both score updates;
directed, reversed and undirected projections preserve their explicit meaning.
average_neighbor_degree and label_propagation_communities require an undirected
loop-free projection; louvain_communities requires an undirected simple projection.
Degree, core, eigenvector, load, closeness, harmonic and betweenness admit
directed, reversed and undirected simple projections, with self-loops refused. Closeness
and harmonic use incoming distances in the selected projection.
Core peeling keeps four integer vectors and opens each row once. Eigenvector
iteration keeps two score vectors
with the registered 100-round, 1e-6 convergence law. Closeness and harmonic reuse
one FIFO, one distance vector and one score vector for exact repeated hop-distance
traversals; each pass admits retained history and yields in cooperative execution.
Betweenness keeps five vertex-sized vectors and exact source-ordered Brandes
dependency sums; only reached vertices are reset between sources. Nonfinite
shortest-path counts refuse before producing scores.
CDLP uses synchronous rounds, minimum-identity tie breaking, and separately reduced
incoming/outgoing votes; it requires a loop-free projection. Directed clustering
ignores loops and counts directed arcs among distinct incoming/outgoing neighbors.
Both use vertex-sized counters plus a bounded compressed opposite projection;
its construction peak counts against --sealed-kernel-bytes.
These kernels retain no decoded adjacency. --graph-relation is required; unsupported procedures
refuse before graph source admission.
This mode reads the current authenticated checkpoint without a writer lease and
reopens an applicable authenticated persisted run. When none is attached, it
builds a temporary image and vertex directory in one source pass. A missing or
lagging checkpoint requires writer publication or explicit writable recovery.
Queries do not publish an image or commit a graph mutation; use seal to persist one.
  --sealed-kernel-bytes and --sealed-result-bytes default to 67108864 each.
  --sealed-image-bytes defaults to 268435456; --sealed-property-bytes to 67108864.
  --sealed-max-rows and --sealed-max-incidences default to 1000000 each.
  --sealed-source-incidences bounds raw retained histories before compaction;
    its default is the larger of 1000000 and --sealed-max-incidences.
    Without --buffered it covers the complete root; with --buffered it covers
    the selected relation after the complete buffered source admission.
All are decimal platform-size integers, including zero; exhaustion refuses before
columns. These separate bounds account kernel/result backing, image bytes and
canonical property bytes, not allocator/RSS or CLI output encoding. Source
preparation may retain decoded storage; source staging and the projection directory
keep their separate Prism admissions. This is not a larger-than-memory seal pipeline.
With --buffered, source frames use --buffer-memory-bytes and source admission uses
--buffer-source-bytes; --max-work-units bounds source admission and each scan.
--sealed-quantum <positive integer> opts into a supported cooperative compressed
kernel and projection preparation, yielding between bounded traversal/scalar steps.
Unsupported cooperative procedures refuse before graph source admission. Source admission,
vertex selection and image construction still contain synchronous stages; the quantum
is not an end-to-end poll-time bound.
The native --max-snapshot-records, --max-result-rows, --max-work-units and
--max-scratch-entries flags are refused with standalone --sealed; --buffered permits
only --max-work-units from that list. Use explicit --sealed-* limits for the kernel.
A CALL followed by WHERE, WITH, MATCH, UNWIND or RETURN is an ordinary query: its YIELD
columns feed the pipeline (MATCH (n) on a yielded vertex name is that vertex), over the
whole graph by default. A first literal map selects its graph, before ordinary arguments:
  {labels:['Person'], relations:['KNOWS'], weight:'weight', missing:'reject',
   direction:'directed', parallel:'sum', self_loops:'drop'}
labels/relations accept [] or one bound schema name. Defaults: procedure direction,
unit weights, parallel reject, self_loops keep. The map narrows the admitted snapshot
or staged transaction graph; algorithm parameters retain their ordinary meanings.
Composed calls take query --param values. YIELD node names
the vertex output, and n.p on
a yielded vertex reads its property with no MATCH; a non-vertex output used as a
vertex is refused at its YIELD position.
Add --sealed --graph-relation <name> to execute a composed CALL through compressed
analytics. Every CALL must select that same relation in its query-local projection;
the flag never supplies an omitted relation. RETURN, WHERE, MATCH, ORDER BY, paging,
set composition and relational aggregation retain native GQL semantics and budgets.
--as-of pins the complete query, including pattern and property reads, to one cut.
The read-only host opens one current authenticated generation beside a live writer.
It reopens an applicable authenticated persisted run, or builds a temporary image
from the source when none is attached. It also retains a resident native snapshot
for GQL, using one shared source admission when building the image. This profile
is not a larger-than-memory query engine.
Native --max-snapshot-records, --max-result-rows, --max-work-units and
--max-scratch-entries limits apply alongside the --sealed-* memory/source limits.
Add BOTH --buffered and --spill-dir <dir> to compose independent sealed CALLs
with supported native external stages, including property reads, fixed-hop
MATCH, intermediate grouping, terminal COUNT/SUM/AVG/MIN/MAX/COLLECT, ordering,
DISTINCT and paging. Terminal groups retain wide sums, exact averages and native
collection order. The graph source uses authenticated buffered reads; rows spill instead of building
a resident GQL snapshot. The compressed image and algorithm vectors remain
resident under their separate --sealed-* limits. Native query budgets include
projection construction, cache hits, kernel execution and complete result work;
--max-spill-rows bounds private inputs and --max-result-rows the final result.
Each source executes once under cumulative budgets; procedures inside correlated
bodies refuse. Native temporal selectors and --as-of select one exact cut;
supplying both requires them to agree.
All evaluation completes before columns. Composed --sealed refuses --stream,
--certify-to, --sealed-quantum, --graph-staging-bytes and --graph-workspace-bytes.
Labels, weights, direction, parallel-edge and self-loop policies belong in the
query-local projection, with no command-line overrides.
search runs Beacon retrieval over an EXPLICIT projection of one committed sequence:
  text lane: --text <query> --text-property <property> [--text-match any|all|phrase]
    prefix|prefix-all matches any or every query token as a vocabulary prefix.
    fuzzy1|fuzzy2|fuzzy1-all|fuzzy2-all matches within the selected edit distance.
    Prefix and fuzzy expansion refuse beyond --max-expansions terms (default 64).
  Boolean text: --text-property <property> with any of --text-required <terms>,
    --text-optional <terms>, --text-excluded <terms>; all required terms must match,
    at least --text-minimum-optional optional terms (default 0), and no excluded terms.
    With no required terms, at least one optional term must match. Empty or purely
    negative queries return no text hits. Clauses share query byte/term limits and use
    exact tokens, without phrase/fuzzy syntax; --text, --text-match and
    --max-expansions refuse. Alone, Boolean retrieval returns BM25 scores. Combined
    with vector or graph lanes, its ranked candidates participate in ordinary exact
    RRF. Excluded terms constrain the text lane only; --eligible restricts all lanes.
  vector lane: --vector <x,y,...> with one --vector-property <property> per coordinate,
    in order [--metric l2|cosine|dot] [--ann <ef_search>] (default exact). Stored numbers
    round once to the nearest f32 (--vector-encoding coordinates-rounded, the default);
    --vector-encoding coordinates refuses any value f32 cannot hold exactly; or
    --vector-encoding packed with ONE --vector-property holding packed f32 bytes
    (as --param e=vector:<x,y,...> writes; the vector length must match); or
    --vector-encoding list-rounded with ONE --vector-property holding a numeric
    List of the query dimension, with every cell rounded once to finite f32
  both lanes: exact reciprocal-rank fusion of --candidates hits per lane (default --k);
    a fusion of the two candidate sets, not an exhaustive hybrid answer
  graph lane: --expand-from <vid,...> with an explicit --max-hops <n> expands from those seeds
    [--expand-relation <relation>] [--expand-direction out|in|both]
    [--include-seeds true|false] [--graph-candidates N]
    [--graph-weight N], fused as a third lane with the text and/or vector lanes
  --k bounds the hits (default 10); --vertex-label restricts the corpus.
  --eligible <vid,...> restricts endpoints before every candidate limit; omitted means all,
    an empty string means none. Up to 100000 IDs, including duplicates; unsigned u128.
    Excluded endpoints still contribute corpus statistics and may carry graph/ANN paths.
The index is built for the one call from that sequence by default.
  --index-checkpoint <name> restores a named text/vector index across invocations,
    catches up committed changes and saves a refreshed checkpoint after a successful
    search. Names use 1..=128 bytes of [A-Za-z0-9_.-]. This explicitly acquires the
    database writer lease; it does not advance the graph sequence. Missing, corrupt
    or incompatible derived data rebuilds from the graph. A healthy current checkpoint
    is not rewritten. --as-of and graph expansion cannot use this option.
Columns: text vertex,score;
vector vertex,distance; both vertex,score,vector_rank,text_rank,vector_distance,text_score;
with the graph lane also graph_rank and graph_hops.
transaction executes ordered --write/--query steps in one native transaction.
Each --param belongs to the preceding step; parameter maps do not leak between steps.
Success commits once; --rollback discards all effects and results. Errors abort before commit.
Ordinary query rows describe each transaction-local workspace. FOR SYSTEM_TIME AS OF SEQ
reads committed history at or before the original basis, excluding staged effects.
Its statement view is committed_history and its columns carry the selected seq.
CALL hybrid.search accepts eligible => [vertex, ...] or a list parameter in transaction
queries as well as ordinary reads; filtering observes the same staged graph and properties.
Output is buffered until completion: at most 64 native statements, 100000 query rows,
and 16 MiB encoded output. Execution budgets remain per statement/program, not byte-memory bounds.
--write-relation u64 selects the native mutation coordinate (default 1).
write accepts standalone or UNWIND-driven CREATE/INSERT ... RETURN and
MATCH ... SET/REMOVE/DETACH DELETE ... RETURN (one row per matched occurrence;
a property read sees the statement's own assignment) and MERGE ... RETURN (the
one chosen vertex after every ON/SET clause). It buffers the complete
result before committing, then emits typed columns and rows followed by result
kind=written at the committed sequence. DISTINCT and LIMIT affect only returned
rows, not the writes. Encoded output is bounded to 16 MiB.
Key file: three nonempty lines of 64 hex characters: object-id key,
security namespace, encryption key. # starts a comment. Keys never printed.
On Unix the key file must be a regular file with mode 0600 (no group/other bits).
write --from-query '<read RETURN ...>' '<write script>' evaluates the source
once and binds each projected row by name to the script's parameters. --param
binds the SOURCE only; project a global value to pass it into the script.
--feed-type name=type declares a SCRIPT parameter: int64, uint64, int, text,
bool, null, float, decimal, bytes, list or map. Undeclared script parameters retain
native inference (usually int64); no value-based inference or scalar coercion occurs.
Collections retain native bounds; a NULL collection stays NULL, not an empty value.
--max-batch-statements bounds the TOTAL expanded statements, not each row,
and cannot exceed the native batch ceiling. Zero permits only empty input.
One transaction and one source/work/scratch/selection allowance cover the read,
binding and all script instances. Duplicate rows remain separate invocations;
later MERGEs see earlier creates, but the source is never rerun. Empty input
closes read-only without a marker. --rows and script RETURN are not supported
in this profile; query and remote reject these flags.
Only after standalone completion does kind=written report seq, records and statements.
transaction --write '<script>' --from-query '<read>' uses the preceding write step.
Its --param values bind that step's source; --feed-type declarations do not leak.
Sources read the current staged graph, and savepoints rewind effects and output.
One source statement plus every expanded script statement counts toward the
existing 64-statement invocation cap, even after savepoint rollback. Batch limits
are intersected with remaining capacity; an oversized source refuses, not truncates.
Source text and feed flags count toward the transaction's 1 MiB input allowance.
Only the final transaction result completes delivery; source rows are not output.
This is bounded in-memory composition, not streaming input or a byte-memory cap.
Robot stdout: versioned NDJSON; an error carries a stable code (robot schema
errors.codes), the statement byte offset when one is known, and messages.
Exit codes: 0 success, 2 usage/schema, 3 query refusal, 4 open/key, 5 I/O/corruption.
";

#[derive(Clone, Debug)]
struct Failure {
    code: u8,
    class: &'static str,
    /// The robot `code`. A query failure the CLI cannot classify is an
    /// execution refusal; the other classes are their own code.
    refusal: refusal::Code,
    /// The statement byte the refusal points at, when it names one.
    offset: Option<usize>,
    /// Retain the typed row limit before the error chain becomes display text.
    result_row_limit: Option<u64>,
    message: String,
}
impl Failure {
    fn new(code: u8, class: &'static str, message: impl ToString) -> Self {
        let refusal = match class {
            "usage" => refusal::Code::Usage,
            "open" => refusal::Code::Open,
            "io" => refusal::Code::Io,
            _ => refusal::Code::Execution,
        };
        Self {
            code,
            class,
            refusal,
            offset: None,
            result_row_limit: None,
            message: message.to_string(),
        }
    }
    fn usage(message: impl ToString) -> Self {
        Self::new(2, "usage", message)
    }
    fn query(message: impl ToString) -> Self {
        Self::new(3, "query", message)
    }
    /// A query refusal with a known code and no statement byte.
    fn coded(refusal: refusal::Code, message: impl ToString) -> Self {
        Self {
            refusal,
            ..Self::query(message)
        }
    }
    /// A parameter value its type cannot hold.
    fn invalid_value(error: impl ToString) -> Self {
        Self::coded(refusal::Code::InvalidValue, error)
    }
    /// A typed refusal of a statement before execution: its code and byte
    /// come from its source chain, or it is a refused statement definition.
    fn statement(error: impl std::error::Error + 'static) -> Self {
        let (refusal, offset) =
            refusal::classify(&error).unwrap_or((refusal::Code::Statement, None));
        Self {
            refusal,
            offset,
            ..Self::query(error)
        }
    }
    /// Name the flag that raises an execution-limit refusal. Only for a
    /// command that accepts those flags (`query`, `replay`, `diff`): the
    /// others run under fixed limits, and a `remote` refusal may be the
    /// server's limit or the capability's, neither a client flag.
    fn with_budget_hint(mut self, spill_input_rows: Option<u64>, final_rows: u64) -> Self {
        if self.class == "query"
            && let Some(flag) = budget_flag(&self.message)
        {
            // Spooling uses ResultRows for private intake and final delivery.
            // Different typed bounds identify the flag; equal or residual
            // bounds do not establish an origin, so name both roles explicitly.
            let flag = match (flag, spill_input_rows, self.result_row_limit) {
                ("--max-result-rows", Some(input), Some(limit))
                    if limit == input && limit != final_rows =>
                {
                    "--max-spill-rows"
                }
                ("--max-result-rows", Some(input), Some(limit))
                    if limit == final_rows && limit != input =>
                {
                    flag
                }
                ("--max-result-rows", Some(_), _) => {
                    "--max-spill-rows for input or --max-result-rows for final output"
                }
                _ => flag,
            };
            self.message.push_str(&format!(" (raise with {flag})"));
        }
        self
    }
    fn open(message: impl ToString) -> Self {
        Self::new(4, "open", message)
    }
    fn io(message: impl ToString) -> Self {
        Self::new(5, "io", message)
    }
}
fn emit(out: &mut impl Write, line: &str) -> Result<(), Failure> {
    writeln!(out, "{line}").map_err(Failure::io)
}
fn main() -> ExitCode {
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    let robot = raw.first().is_some_and(|arg| arg == "--robot");
    let args = raw
        .into_iter()
        .skip(usize::from(robot))
        .map(|arg| {
            arg.into_string()
                .map_err(|_| Failure::usage("arguments must be UTF-8"))
        })
        .collect::<Result<Vec<_>, _>>();
    let mut out = io::stdout().lock();
    let result = (|| {
        if robot {
            emit(&mut out, r#"{"v":1,"event":"invocation"}"#)?;
        }
        dispatch(&args?, robot, &mut out)?;
        out.flush().map_err(Failure::io)
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fgdb: error[{}]: {}", error.refusal.name(), error.message);
            if robot {
                // Robot error events carry the message too; diagnostics never
                // include key material because messages never format keys.
                let offset = error
                    .offset
                    .map_or_else(String::new, |offset| format!(r#","offset":{offset}"#));
                let _ = emit(
                    &mut out,
                    &format!(
                        r#"{{"v":1,"event":"error","class":"{}","code":"{}"{offset},"diagnostics":[{}]}}"#,
                        error.class,
                        error.refusal.name(),
                        quoted(&error.message)
                    ),
                );
                let _ = out.flush();
            }
            ExitCode::from(error.code)
        }
    }
}

struct Options {
    db: PathBuf,
    key: PathBuf,
    kek_passphrase_file: Option<PathBuf>,
    strata_ecs: bool,
    text: String,
    params: GqlParameters,
    raw_params: Vec<(String, String)>,
    param_files: Vec<(String, PathBuf)>,
    /// `write --rows json:[...]`: one parameter set per object.
    rows: Option<String>,
    /// `write --from-query`: a frozen read feeds one atomic native batch.
    query_write: query_write::QueryWriteOptions,
    tzdb_file: Option<PathBuf>,
    /// The `--tzdb-file` artifact as the statement's named-zone capability,
    /// once it is read (fgdb-txbg9).
    zones: Option<fgdb_gql::GqlTimeZones>,
    labels: BTreeMap<String, u64>,
    relations: BTreeMap<String, u64>,
    properties: BTreeMap<String, u64>,
    /// Name-only declarations, allocated by the durable catalog owner.
    symbol_names: Vec<(CatalogSymbolKind, String)>,
    /// Historical metadata inspection, never a registration basis.
    schema_at: Option<fgdb_types::CommitSeq>,
    /// `--bindings-file`: more bindings, merged in before any name resolves.
    bindings_file: Option<PathBuf>,
    /// Creation explicitly publishes supplied names as a schema transaction.
    persist_bindings: bool,
    /// Catalog admission fence, checked at the later graph open.
    catalog_frontier: Option<fgdb_types::CommitSeq>,
    coordinate: RelationId,
    certify_to: Option<PathBuf>,
    /// `--overwrite`: `--certify-to` may replace an existing certificate.
    overwrite: bool,
    certificate: Option<PathBuf>,
    input: Option<PathBuf>,
    rows_per_chunk: Option<usize>,
    /// `load` whole-source bounds; absent ones keep the engine defaults.
    max_source_rows: Option<usize>,
    max_total_key_bytes: Option<usize>,
    checkpoint: Option<PathBuf>,
    /// `write`/`transaction` optimistic frontier guard (`--if-current <seq>`).
    if_current: Option<u64>,
    if_head: Option<history::BranchGuard>,
    at_revision: Option<fgdb_types::MarkerRef>,
    steps: Vec<transaction::Step>,
    rollback: bool,
    stream: bool,
    rebuild_derived: bool,
    restore_capsules: scrub::restore::Inputs,
    seal: seal::SealOptions,
    buffered: buffered::BufferedOptions,
    spill: spill::SpillOptions,
    /// Native read/write execution limits; absent ones keep the CLI defaults.
    budget: QueryBudget,
    diff: diff::DiffOptions,
    csv: import::CsvOptions,
    /// `query` text is a `CALL fnx.*` Prism call, answered by `fnx::run`.
    fnx_call: bool,
    fnx: fnx::ProjectionFlags,
    /// Explicit typed endpoints for the native weighted-path text profile.
    weighted_path: weighted_path::PathFlags,
    /// `search` lanes and corpus, answered by `search::run`.
    search: search::SearchFlags,
}
impl Options {
    fn resolve(&self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match kind {
            GraphSymbolKind::Label => self
                .labels
                .get(name)
                .map(|id| GraphSymbol::Label(LabelId(*id))),
            GraphSymbolKind::Relation => self
                .relations
                .get(name)
                .map(|id| GraphSymbol::Relation(RelationId(*id))),
            GraphSymbolKind::Property => self
                .properties
                .get(name)
                .map(|id| GraphSymbol::Property(PropertyKeyId(*id))),
        }
    }
}

impl GraphSymbolResolver for Options {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        self.resolve(kind, name)
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        let mut catalog = ReverseSymbolCatalog::new();
        for (name, &id) in &self.labels {
            catalog.insert_label(LabelId(id), name.clone());
        }
        for (name, &id) in &self.relations {
            catalog.insert_relation(RelationId(id), name.clone());
        }
        for (name, &id) in &self.properties {
            catalog.insert_property(PropertyKeyId(id), name.clone());
        }
        Some(catalog)
    }

    fn reverse_label(&self, id: LabelId) -> Option<String> {
        self.labels
            .iter()
            .find_map(|(name, &raw)| (raw == id.0).then(|| name.clone()))
    }

    fn reverse_relation(&self, id: RelationId) -> Option<String> {
        self.relations
            .iter()
            .find_map(|(name, &raw)| (raw == id.0).then(|| name.clone()))
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        self.zones.clone()
    }
}

impl GraphSymbolResolver for &Options {
    fn resolve_symbol(&mut self, kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        self.resolve(kind, name)
    }

    fn reverse_catalog(&self) -> Option<ReverseSymbolCatalog> {
        (*self).reverse_catalog()
    }

    fn reverse_label(&self, id: LabelId) -> Option<String> {
        (*self).reverse_label(id)
    }

    fn reverse_relation(&self, id: RelationId) -> Option<String> {
        (*self).reverse_relation(id)
    }

    fn time_zones(&self) -> Option<fgdb_gql::GqlTimeZones> {
        (*self).time_zones()
    }
}
/// The flag that raises the execution limit a refusal names, read from the
/// typed refusals' Display spelling (`GqlBudgetExceeded`, `GlaLimitExceeded`).
fn budget_flag(message: &str) -> Option<&'static str> {
    [
        (
            "GQL SnapshotRecords budget exceeded",
            "--max-snapshot-records",
        ),
        ("GQL ResultRows budget exceeded", "--max-result-rows"),
        ("GLA WorkUnits limit exceeded", "--max-work-units"),
        ("GLA ScratchEntries limit exceeded", "--max-scratch-entries"),
    ]
    .into_iter()
    .find_map(|(refusal, flag)| message.contains(refusal).then_some(flag))
}

/// One binding, from a flag or a bindings file: names and IDs are unique per kind.
fn bind_symbol(map: &mut BTreeMap<String, u64>, name: &str, id: u64) -> Result<(), Failure> {
    if name.is_empty() || map.contains_key(name) || map.values().any(|old| *old == id) {
        return Err(Failure::usage(
            "bindings must have unique names and IDs per kind",
        ));
    }
    map.insert(name.to_owned(), id);
    Ok(())
}

fn symbol_ordinal(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// A bindings file's bytes, at most one past the parser's ceiling, so a
/// mistaken path to a huge file is refused without reading it whole. A FIFO
/// or device is refused BEFORE it is opened: opening a FIFO blocks until a
/// writer appears, so the handle check below would never run.
async fn read_bindings_bytes(path: &std::path::Path) -> Result<Vec<u8>, Failure> {
    use asupersync::io::AsyncReadExt as _;
    let named = asupersync::fs::metadata(path).await.map_err(Failure::io)?;
    if !named.is_file() {
        return Err(Failure::usage("bindings file must be a regular file"));
    }
    let file = asupersync::fs::File::open(path)
        .await
        .map_err(Failure::io)?;
    let mut bytes = Vec::new();
    file.take(fgdb_gql::symbol_bindings::MAX_SYMBOL_BINDINGS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(Failure::io)?;
    Ok(bytes)
}

/// Merge `--bindings-file` into the flag bindings under the same uniqueness rule.
async fn read_bindings_file(
    options: &mut Options,
    cx: &fgdb_types::QueryCx,
) -> Result<(), Failure> {
    let Some(path) = options.bindings_file.clone() else {
        return Ok(());
    };
    cx.checkpoint().map_err(Failure::io)?;
    let bytes = read_bindings_bytes(&path).await?;
    let bindings = fgdb_gql::symbol_bindings::parse_symbol_bindings(&bytes)
        .map_err(|error| Failure::usage(error.to_string()))?;
    for binding in bindings {
        let map = match binding.kind {
            GraphSymbolKind::Label => &mut options.labels,
            GraphSymbolKind::Relation => &mut options.relations,
            GraphSymbolKind::Property => &mut options.properties,
        };
        bind_symbol(map, &binding.name, binding.id).map_err(|_| {
            Failure::usage(format!(
                "bindings file line {}: bindings must have unique names and IDs per kind",
                binding.line
            ))
        })?;
    }
    Ok(())
}

fn parse(args: &[String], command: &str) -> Result<Options, Failure> {
    let create = command == "create";
    let mut db = None;
    let mut key = None;
    let mut kek_passphrase_file = None;
    let mut strata_ecs = false;
    let mut text = None;
    let params = GqlParameters::new();
    let mut raw_params = Vec::new();
    let mut param_files = Vec::new();
    let mut rows = None;
    let mut query_write = query_write::QueryWriteOptions::default();
    let mut tzdb_file = None;
    let mut labels = BTreeMap::new();
    let mut relations = BTreeMap::new();
    let mut properties = BTreeMap::new();
    let mut symbol_names = Vec::new();
    let mut schema_at = None;
    let mut bindings_file = None;
    let mut persist_bindings = false;
    let mut coordinate = RelationId(1);
    let mut certify_to = None;
    let mut certificate = None;
    let mut input = None;
    let mut rows_per_chunk = None;
    let mut max_source_rows = None;
    let mut max_total_key_bytes = None;
    let mut checkpoint = None;
    let mut if_current = None;
    let mut if_head = None;
    let mut at_revision = None;
    let mut steps: Vec<transaction::Step> = Vec::new();
    let mut rollback = false;
    let mut stream = false;
    let mut rebuild_derived = false;
    let mut restore_capsules = scrub::restore::Inputs::default();
    let mut seal = seal::SealOptions::default();
    let mut overwrite = false;
    let mut buffered = buffered::BufferedOptions::default();
    let mut spill = spill::SpillOptions::default();
    let mut budget = QueryBudget::default();
    let mut diff = diff::DiffOptions::default();
    let mut csv = import::CsvOptions::default();
    let mut fnx = fnx::ProjectionFlags::default();
    let mut weighted_path = weighted_path::PathFlags::default();
    let mut as_of = None;
    let mut search_flags = search::SearchFlags::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--persist-bindings" {
            if !create || persist_bindings {
                return Err(Failure::usage(
                    "--persist-bindings is allowed once, only on create",
                ));
            }
            persist_bindings = true;
            continue;
        }
        if arg == "--strata-ecs" {
            if strata_ecs {
                return Err(Failure::usage("--strata-ecs is allowed once"));
            }
            strata_ecs = true;
            continue;
        }
        if arg == "--archive-donor" {
            if command != "scrub" {
                return Err(Failure::usage("--archive-donor is only valid on scrub"));
            }
            let path = iter
                .next()
                .ok_or_else(|| Failure::usage("--archive-donor requires a directory"))?;
            restore_capsules.add_archive(path)?;
            continue;
        }
        if arg == "--restore-capsule" {
            if command != "scrub" {
                return Err(Failure::usage("--restore-capsule is only valid on scrub"));
            }
            let oid = iter
                .next()
                .ok_or_else(|| Failure::usage("--restore-capsule requires an object ID"))?;
            let path = iter
                .next()
                .ok_or_else(|| Failure::usage("--restore-capsule requires a file"))?;
            restore_capsules.add(oid, path)?;
            continue;
        }
        if arg == "--rebuild-derived" {
            if command != "scrub" || rebuild_derived {
                return Err(Failure::usage(
                    "--rebuild-derived is allowed once, only on scrub",
                ));
            }
            rebuild_derived = true;
            continue;
        }
        if arg == "--stream" {
            if command != "query" || stream {
                return Err(Failure::usage("--stream is allowed once, only on query"));
            }
            stream = true;
            continue;
        }
        if arg == "--overwrite" {
            if command != "query" || overwrite {
                return Err(Failure::usage(
                    "--overwrite is allowed once, only on query --certify-to",
                ));
            }
            overwrite = true;
            continue;
        }
        if arg == "--sealed" {
            if command != "query" {
                return Err(Failure::usage("--sealed is allowed only on query"));
            }
            fnx.enable_sealed()?;
            continue;
        }
        if arg == "--buffered" {
            if command != "query" {
                return Err(Failure::usage("--buffered is allowed only on query"));
            }
            buffered.enable()?;
            continue;
        }
        if command == "transaction" && arg == "--rollback" && !rollback {
            rollback = true;
            continue;
        }
        if arg.starts_with("--") {
            let value = iter
                .next()
                .ok_or_else(|| Failure::usage("flag requires a value"))?;
            match arg.as_str() {
                "--db" if db.is_none() => db = Some(PathBuf::from(value)),
                "--key-file" if key.is_none() => key = Some(PathBuf::from(value)),
                "--kek-passphrase-file" if kek_passphrase_file.is_none() => {
                    kek_passphrase_file = Some(PathBuf::from(value))
                }
                "--tzdb-file" if tzdb_file.is_none() => tzdb_file = Some(PathBuf::from(value)),
                flag if command == "seal" && seal::SealOptions::FLAGS.contains(&flag) => {
                    seal.set(flag, value)?;
                }
                "--max-snapshot-records"
                | "--max-result-rows"
                | "--max-work-units"
                | "--max-scratch-entries"
                    if matches!(
                        command,
                        "query" | "replay" | "write" | "import-csv" | "transaction"
                    ) =>
                {
                    budget.set(arg, value)?;
                }
                flag if command == "query" && spill::SpillOptions::FLAGS.contains(&flag) => {
                    spill.set(flag, value)?;
                }
                flag if command == "query" && buffered::BufferedOptions::FLAGS.contains(&flag) => {
                    buffered.set(flag, value)?;
                }
                "--before"
                | "--after"
                | "--before-revision"
                | "--after-revision"
                | "--after-database"
                | "--max-snapshot-records"
                | "--max-result-rows"
                | "--max-work-units"
                | "--max-scratch-entries"
                | "--max-output-bytes"
                    if command == "diff" =>
                {
                    diff.set(arg, value)?;
                }
                "--input" if matches!(command, "load" | "import-csv") && input.is_none() => {
                    input = Some(PathBuf::from(value))
                }
                "--types-file" | "--query-file" | "--max-input-bytes" | "--max-changes"
                    if command == "import-csv" =>
                {
                    csv.set(arg, value)?;
                }
                "--checkpoint" if command == "load" && checkpoint.is_none() => {
                    checkpoint = Some(PathBuf::from(value))
                }
                "--rows-per-chunk" if command == "load" && rows_per_chunk.is_none() => {
                    let rows: usize = value
                        .parse()
                        .map_err(|_| Failure::usage("rows-per-chunk must be a positive integer"))?;
                    if rows == 0 {
                        return Err(Failure::usage("rows-per-chunk must be positive"));
                    }
                    rows_per_chunk = Some(rows);
                }
                "--max-source-rows" if command == "load" && max_source_rows.is_none() => {
                    max_source_rows = Some(decimal_usize(arg, value)?);
                }
                "--max-total-key-bytes" if command == "load" && max_total_key_bytes.is_none() => {
                    max_total_key_bytes = Some(decimal_usize(arg, value)?);
                }
                "--rows" if command == "write" && rows.is_none() => {
                    rows = Some(value.clone());
                }
                flag if matches!(command, "write" | "transaction")
                    && query_write::QueryWriteOptions::FLAGS.contains(&flag) =>
                {
                    if command == "transaction" {
                        steps
                            .last_mut()
                            .ok_or_else(|| {
                                Failure::usage("transaction query-fed flags must follow --write")
                            })?
                            .set_query_write_flag(flag, value)?;
                    } else {
                        query_write.set(flag, value)?;
                    }
                }
                "--certify-to" if command == "query" && certify_to.is_none() => {
                    certify_to = Some(PathBuf::from(value));
                }
                "--certificate" if command == "replay" && certificate.is_none() => {
                    certificate = Some(PathBuf::from(value));
                }
                "--param"
                    if !create
                        && !matches!(
                            command,
                            "load" | "compact" | "scrub" | "search" | "seal" | "schema"
                        ) =>
                {
                    let (name, raw) = value
                        .split_once('=')
                        .ok_or_else(|| Failure::usage("expected --param name=value"))?;
                    let target = if command == "transaction" {
                        &mut steps
                            .last_mut()
                            .filter(|step| step.takes_params())
                            .ok_or_else(|| {
                                Failure::usage("transaction --param must follow --query or --write")
                            })?
                            .raw_params
                    } else {
                        &mut raw_params
                    };
                    target.push((name.to_owned(), raw.to_owned()));
                }
                "--param-file"
                    if matches!(
                        command,
                        "query" | "write" | "replay" | "diff" | "transaction" | "import-csv"
                    ) =>
                {
                    let file = parameter_file::parse(value)?;
                    let target = if command == "transaction" {
                        &mut steps
                            .last_mut()
                            .filter(|step| step.takes_params())
                            .ok_or_else(|| {
                                Failure::usage(
                                    "transaction --param-file must follow --query or --write",
                                )
                            })?
                            .param_files
                    } else {
                        &mut param_files
                    };
                    target.push(file);
                }
                flag if command == "transaction"
                    && transaction::StepKind::of_flag(flag).is_some() =>
                {
                    if steps.len() == transaction::MAX_STATEMENTS {
                        return Err(Failure::usage("transaction statement limit exceeded"));
                    }
                    let kind = transaction::StepKind::of_flag(flag)
                        .ok_or_else(|| Failure::usage("unknown transaction step"))?;
                    steps.push(transaction::Step::new(kind, value.clone()));
                }
                "--label" | "--relation" | "--property" => {
                    if !value.contains('=') && matches!(command, "schema" | "create") {
                        if value.is_empty() {
                            return Err(Failure::usage("schema symbol name must not be empty"));
                        }
                        let kind = match arg.as_str() {
                            "--label" => CatalogSymbolKind::Label,
                            "--relation" => CatalogSymbolKind::Relation,
                            _ => CatalogSymbolKind::Property,
                        };
                        symbol_names.push((kind, value.clone()));
                        continue;
                    }
                    let (name, raw) = value
                        .rsplit_once('=')
                        .ok_or_else(|| Failure::usage("expected binding name=u64"))?;
                    let id = symbol_ordinal(raw)
                        .ok_or_else(|| Failure::usage("binding ID must be a decimal u64"))?;
                    let map = match arg.as_str() {
                        "--label" => &mut labels,
                        "--relation" => &mut relations,
                        _ => &mut properties,
                    };
                    bind_symbol(map, name, id)?;
                }
                "--bindings-file" if bindings_file.is_none() => {
                    bindings_file = Some(PathBuf::from(value));
                }
                "--write-relation"
                    if !matches!(
                        command,
                        "diff" | "compact" | "scrub" | "search" | "seal" | "schema"
                    ) =>
                {
                    let id = symbol_ordinal(value)
                        .ok_or_else(|| Failure::usage("write relation must be a decimal u64"))?;
                    coordinate = RelationId(id);
                }
                "--as-of" if command == "query" => {
                    if as_of.replace(value.clone()).is_some() {
                        return Err(Failure::usage("--as-of must be supplied only once"));
                    }
                }
                "--as-of" if command == "schema" && schema_at.is_none() => {
                    let seq = symbol_ordinal(value)
                        .ok_or_else(|| Failure::usage("--as-of must be a decimal u64"))?;
                    schema_at = Some(fgdb_types::CommitSeq(seq));
                }
                "--at-revision" if command == "query" && at_revision.is_none() => {
                    at_revision = Some(history::parse_marker(
                        value,
                        "--at-revision requires <positive seq>@<64 hexadecimal digits>",
                    )?);
                }
                "--if-head"
                    if matches!(command, "write" | "transaction" | "schema")
                        && if_head.is_none() =>
                {
                    if_head = Some(history::BranchGuard::parse(value)?);
                }
                "--if-current"
                    if matches!(command, "write" | "transaction" | "schema")
                        && if_current.is_none() =>
                {
                    let seq = symbol_ordinal(value)
                        .ok_or_else(|| Failure::usage("--if-current must be a decimal u64"))?;
                    if_current = Some(seq);
                }
                flag if command == "query" && weighted_path::PathFlags::FLAGS.contains(&flag) => {
                    weighted_path.set(flag, value)?;
                }
                flag if command == "query" && fnx::ProjectionFlags::FLAGS.contains(&flag) => {
                    fnx.set(flag, value)?;
                }
                flag if command == "search" && search::SearchFlags::FLAGS.contains(&flag) => {
                    search_flags.set(flag, value)?;
                }
                _ => {
                    return Err(Failure::usage(format!(
                        "unknown, duplicate, or inapplicable flag {arg} for {command}"
                    )));
                }
            }
        } else if create
            || matches!(command, "compact" | "scrub" | "search" | "seal" | "schema")
            || command == "transaction"
            || command == "replay"
            || command == "load"
            || text.replace(arg.clone()).is_some()
        {
            return Err(Failure::usage(
                "expected exactly one GQL argument for query/write/diff, none for create",
            ));
        }
    }
    if create && !symbol_names.is_empty() && !persist_bindings {
        return Err(Failure::usage(
            "name-only create bindings require --persist-bindings",
        ));
    }
    if schema_at.is_some()
        && (!symbol_names.is_empty()
            || !labels.is_empty()
            || !relations.is_empty()
            || !properties.is_empty()
            || bindings_file.is_some()
            || if_current.is_some()
            || if_head.is_some())
    {
        return Err(Failure::usage(
            "schema --as-of cannot combine with bindings, --if-current, or --if-head",
        ));
    }
    query_write.validate(rows.is_some())?;
    if command == "seal" {
        seal.validate()?;
    }
    if command == "replay" && certificate.is_none() {
        return Err(Failure::usage("--certificate required"));
    }
    if matches!(command, "load" | "import-csv") && input.is_none() {
        return Err(Failure::usage("--input required"));
    }
    if command == "import-csv" && text.is_some() == csv.query_file().is_some() {
        return Err(Failure::usage(
            "import-csv takes exactly one statement: a GQL argument or --query-file",
        ));
    }
    if command == "transaction" {
        transaction::validate_input(&steps)?;
    }
    parameter_file::validate_names(
        &param_files,
        raw_params.iter().map(|(name, _)| name.as_str()),
    )?;
    for step in &steps {
        parameter_file::validate_names(
            &step.param_files,
            step.raw_params.iter().map(|(name, _)| name.as_str()),
        )?;
    }
    if command == "diff" {
        diff.validate()?;
        if diff.revisions().is_some()
            && (!labels.is_empty()
                || !relations.is_empty()
                || !properties.is_empty()
                || bindings_file.is_some()
                || tzdb_file.is_some())
        {
            return Err(Failure::usage(
                "branch revision diffs use each revision's catalog and cannot take symbol declarations, --bindings-file or --tzdb-file",
            ));
        }
    }
    restore_capsules.validate_modes(rebuild_derived)?;
    if stream && certify_to.is_some() {
        return Err(Failure::usage(
            "--stream cannot be combined with --certify-to",
        ));
    }
    if overwrite && certify_to.is_none() {
        return Err(Failure::usage(
            "--overwrite only applies to query --certify-to",
        ));
    }
    let mut fnx_call = command == "query" && text.as_deref().is_some_and(fnx::is_call);
    weighted_path.validate()?;
    // Classify the shared sequence flag after every endpoint has been read;
    // --as-of has identical meaning regardless of its position on the line.
    if let Some(value) = as_of {
        if weighted_path.enabled() {
            weighted_path.set("--as-of", &value)?;
        } else {
            fnx.set("--as-of", &value)?;
        }
    }
    if at_revision.is_some()
        && ((spill.enabled() && !buffered.enabled())
            || certify_to.is_some()
            || fnx_call
            || !fnx.is_empty()
            || weighted_path.enabled())
    {
        return Err(Failure::usage(
            "--at-revision accepts native resident or buffered reads, including resident pull streams and buffered spill; other modes, projections and --as-of cannot be combined with it",
        ));
    }
    if weighted_path.enabled()
        && (fnx_call
            || !fnx.is_empty()
            || stream
            || buffered.enabled()
            || spill.enabled()
            || certify_to.is_some())
    {
        return Err(Failure::usage(
            "weighted paths cannot combine endpoint flags with CALL fnx, projection, \
             --sealed, --stream, --buffered, --spill-dir or --certify-to",
        ));
    }
    fnx.validate()?;
    if fnx_call
        && !buffered.enabled()
        && budget != QueryBudget::default()
        && text
            .as_deref()
            .is_some_and(fgdb_gql::starts_fnx_graph_projection)
    {
        // These named calls previously used the native query host, whose
        // limits have different domains from Prism's projection/kernel caps.
        // Keep that host when requested, or refuse an incompatible flag mix.
        // Buffered analytics instead checks its supported limits in prepare:
        // work bounds physical source admission/scans; other native caps refuse.
        if !fnx.is_empty() {
            return Err(Failure::usage(
                "native query limits cannot be combined with projection or --sealed flags \
                 on a named CALL fnx; remove those flags to retain native limit enforcement",
            ));
        }
        fnx_call = false;
    }
    buffered.validate()?;
    if buffered.native_run_limits()?.is_some() && (fnx_call || !fnx.is_empty()) {
        return Err(Failure::usage(
            "native run limits support native --buffered queries, not standalone CALL fnx \
             or --sealed analytics",
        ));
    }
    if buffered.enabled() && (stream || certify_to.is_some()) {
        return Err(Failure::usage(
            "--buffered cannot be combined with --stream or --certify-to",
        ));
    }
    spill.validate()?;
    if spill.enabled() && (stream || certify_to.is_some() || fnx_call) {
        return Err(Failure::usage(
            "--spill-dir cannot be combined with --stream, --certify-to or standalone CALL fnx",
        ));
    }
    if fnx_call && (stream || certify_to.is_some()) {
        return Err(Failure::usage(
            "CALL fnx.* supports neither --stream nor --certify-to",
        ));
    }
    if !fnx_call && !fnx.is_empty() {
        fnx.validate_composed()?;
        if stream || certify_to.is_some() {
            return Err(Failure::usage(
                "composed --sealed queries cannot combine --stream or --certify-to",
            ));
        }
        if buffered.enabled() != spill.enabled() {
            return Err(Failure::usage(
                "composed buffered --sealed queries require both --buffered and --spill-dir",
            ));
        }
    }
    Ok(Options {
        db: db.ok_or_else(|| Failure::usage("--db required"))?,
        key: key.ok_or_else(|| Failure::usage("--key-file required"))?,
        kek_passphrase_file,
        strata_ecs,
        text: if create
            || matches!(command, "compact" | "scrub" | "search" | "seal" | "schema")
            || command == "replay"
            || command == "load"
            || command == "transaction"
            || (command == "import-csv" && text.is_none())
        {
            String::new()
        } else {
            text.ok_or_else(|| Failure::usage("GQL argument required"))?
        },
        params,
        raw_params,
        param_files,
        rows,
        tzdb_file,
        zones: None,
        labels,
        relations,
        properties,
        symbol_names,
        schema_at,
        bindings_file,
        persist_bindings,
        catalog_frontier: None,
        coordinate,
        certify_to,
        overwrite,
        certificate,
        input,
        rows_per_chunk,
        max_source_rows,
        max_total_key_bytes,
        checkpoint,
        if_current,
        if_head,
        at_revision,
        steps,
        rollback,
        stream,
        rebuild_derived,
        restore_capsules,
        seal,
        buffered,
        spill,
        budget,
        query_write,
        diff,
        csv,
        fnx_call,
        fnx,
        weighted_path,
        search: search_flags,
    })
}
fn parameter(raw: &str, resolver: Option<&fgdb::PinnedTzdb>) -> Result<GqlParameterValue, Failure> {
    if let Some(value) = raw.strip_prefix("json:") {
        return json_parameter(value);
    }
    let mut poll = || Ok::<(), std::convert::Infallible>(());
    match parameter_controlled(raw, resolver, &mut BindingControl::new(&mut poll)) {
        Ok(value) => Ok(value),
        Err(ControlledError::Invalid(error)) => Err(error),
        Err(ControlledError::Interrupted(never)) => match never {},
    }
}

fn parameter_controlled<C>(
    raw: &str,
    resolver: Option<&fgdb::PinnedTzdb>,
    control: &mut BindingControl<'_, C>,
) -> Result<GqlParameterValue, ControlledError<Failure, C>> {
    if let Some(value) = raw.strip_prefix("json:") {
        return json_parameter_controlled(value, control);
    }
    if let Some(value) = raw.strip_prefix("int:") {
        control
            .numeric_token(value)
            .map_err(ControlledError::Interrupted)?;
        let parsed = value
            .parse()
            .map_err(|_| Failure::usage("invalid int parameter"))?;
        control
            .native_complete(value)
            .map_err(ControlledError::Interrupted)?;
        return Ok(GqlParameterValue::Int64(parsed));
    }
    if let Some(value) = raw.strip_prefix("uint:") {
        control
            .numeric_token(value)
            .map_err(ControlledError::Interrupted)?;
        let parsed = value
            .parse()
            .map_err(|_| Failure::usage("invalid uint parameter"))?;
        control
            .native_complete(value)
            .map_err(ControlledError::Interrupted)?;
        return Ok(GqlParameterValue::UInt64(parsed));
    }
    let scalar = if let Some(value) = raw.strip_prefix("text:") {
        // Keep the canonical constructor and its original size/error rules.
        // Construction is atomic; the 64 KiB predicate admission below occurs
        // afterward, so oversized text can allocate before that refusal.
        control
            .numeric_token(value)
            .map_err(ControlledError::Interrupted)?;
        let scalar = CanonicalScalar::ucs_basic_text(value).map_err(Failure::invalid_value)?;
        control
            .native_complete(value)
            .map_err(ControlledError::Interrupted)?;
        scalar
    } else if let Some(value) = raw.strip_prefix("float:") {
        control
            .numeric_token(value)
            .map_err(ControlledError::Interrupted)?;
        let parsed: f64 = value
            .parse()
            .map_err(|_| Failure::usage("invalid float parameter"))?;
        control
            .native_complete(value)
            .map_err(ControlledError::Interrupted)?;
        if !parsed.is_finite() {
            return Err(Failure::usage("a float parameter must be finite").into());
        }
        CanonicalScalar::Float(fgdb_types::CanonicalF64::new(parsed))
    } else if let Some(value) = raw.strip_prefix("bytes:") {
        let bytes =
            fgdb_protocol::json::bytes_from_hex_controlled(value, |bytes| control.bytes(bytes))
                .map_err(|error| match error {
                    fgdb_protocol::json::JsonParseError::Invalid(message) => {
                        ControlledError::Invalid(Failure::usage(message))
                    }
                    fgdb_protocol::json::JsonParseError::Interrupted(error) => {
                        ControlledError::Interrupted(error)
                    }
                })?;
        CanonicalScalar::bytes(bytes).map_err(Failure::invalid_value)?
    } else if let Some(value) = raw.strip_prefix("vector:") {
        CanonicalScalar::bytes(remote::packed_vector_controlled(value, control)?)
            .map_err(Failure::invalid_value)?
    } else if let Some((kind, value)) = typed_scalar::operand(raw) {
        typed_scalar::parse(kind, value, control, |instant, offset, zone, oid| {
            let resolver =
                resolver.ok_or_else(|| Failure::usage("timestamp requires --tzdb-file"))?;
            fgdb_types::CanonicalTimestamp::zoned(instant, offset, zone, oid, resolver)
                .map_err(Failure::invalid_value)
        })?
    } else {
        match raw {
            "bool:true" => CanonicalScalar::Bool(true),
            "bool:false" => CanonicalScalar::Bool(false),
            "null" => CanonicalScalar::Null,
            _ => return Err(Failure::usage("invalid parameter type or value").into()),
        }
    };
    GqlScalarParameter::new(scalar)
        .map(GqlParameterValue::Scalar)
        .map_err(|error| Failure::invalid_value(error).into())
}
/// Bounds on one `json:` parameter document, before the collection parameter's own
/// canonical-size cap.
const MAX_JSON_PARAMETER_VALUES: usize = 65_536;
const MAX_JSON_PARAMETER_TOKEN_BYTES: usize = 65_536;

/// `json:<array|object>` binds a collection parameter, e.g. the rows of
/// `UNWIND $rows AS row CREATE (:Person {name: row.name})`. Objects are maps,
/// strings text, integers int, other finite numbers float, true/false bool,
/// null null. A top-level scalar uses the CLI's explicit scalar spellings.
fn json_parameter(text: &str) -> Result<GqlParameterValue, Failure> {
    let mut poll = || Ok::<(), std::convert::Infallible>(());
    match json_parameter_controlled(text, &mut BindingControl::new(&mut poll)) {
        Ok(value) => Ok(value),
        Err(ControlledError::Invalid(error)) => Err(error),
        Err(ControlledError::Interrupted(never)) => match never {},
    }
}

fn json_parameter_controlled<C>(
    text: &str,
    control: &mut BindingControl<'_, C>,
) -> Result<GqlParameterValue, ControlledError<Failure, C>> {
    let json = fgdb_protocol::json::parse_json_controlled(
        text,
        MAX_JSON_PARAMETER_VALUES,
        MAX_JSON_PARAMETER_TOKEN_BYTES,
        |offset| {
            if offset == text.len() {
                Ok(())
            } else {
                control.bytes((text.len() - offset).min(binding_control::BINDING_RUN_BYTES))
            }
        },
    )
    .map_err(|error| match error {
        fgdb_protocol::json::JsonParseError::Invalid(message) => {
            ControlledError::Invalid(Failure::usage(format!("invalid json parameter: {message}")))
        }
        fgdb_protocol::json::JsonParseError::Interrupted(error) => {
            ControlledError::Interrupted(error)
        }
    })?;
    // These existing canonical constructors remain atomic and retain their
    // original node/payload limits. Conversion loops below are governed; this
    // does not turn canonical encoding itself into a resumable operation.
    let value = match json_value_controlled(&json, control)? {
        GraphValue::List(values) => fgdb_gql::GqlListParameter::new(values.into_vec())
            .map(GqlParameterValue::List)
            .map_err(|error| ControlledError::Invalid(Failure::usage(error))),
        GraphValue::Map { keys, values } => {
            let mut entries = Vec::with_capacity(keys.len());
            for entry in keys.into_vec().into_iter().zip(values) {
                control.item().map_err(ControlledError::Interrupted)?;
                entries.push(entry);
            }
            fgdb_gql::GqlMapParameter::new(entries)
                .map(GqlParameterValue::Map)
                .map_err(|error| ControlledError::Invalid(Failure::usage(error)))
        }
        _ => Err(ControlledError::Invalid(Failure::usage(
            "invalid json parameter: expected a JSON array or object",
        ))),
    }?;
    control
        .native_complete(text)
        .map_err(ControlledError::Interrupted)?;
    Ok(value)
}
fn json_value(json: &load::Json) -> Result<GraphValue, Failure> {
    let mut poll = || Ok::<(), std::convert::Infallible>(());
    match json_value_controlled(json, &mut BindingControl::new(&mut poll)) {
        Ok(value) => Ok(value),
        Err(ControlledError::Invalid(error)) => Err(error),
        Err(ControlledError::Interrupted(never)) => match never {},
    }
}

fn json_value_controlled<C>(
    json: &load::Json,
    control: &mut BindingControl<'_, C>,
) -> Result<GraphValue, ControlledError<Failure, C>> {
    control.item().map_err(ControlledError::Interrupted)?;
    let bad = |detail: &str| Failure::usage(format!("invalid json parameter: {detail}"));
    Ok(match json {
        load::Json::Null => GraphValue::Scalar(CanonicalScalar::Null),
        load::Json::Bool(value) => GraphValue::Scalar(CanonicalScalar::Bool(*value)),
        load::Json::Number(text) if text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) => {
            control
                .numeric_token(text)
                .map_err(ControlledError::Interrupted)?;
            let value: f64 = text.parse().map_err(|_| bad("number"))?;
            if !value.is_finite() {
                return Err(bad("float out of range").into());
            }
            GraphValue::Scalar(CanonicalScalar::Float(fgdb_types::CanonicalF64::new(value)))
        }
        load::Json::Number(text) => {
            control
                .numeric_token(text)
                .map_err(ControlledError::Interrupted)?;
            GraphValue::Scalar(CanonicalScalar::Int(
                text.parse().map_err(|_| bad("integer out of range"))?,
            ))
        }
        load::Json::String(text) => {
            control
                .numeric_token(text)
                .map_err(ControlledError::Interrupted)?;
            GraphValue::Scalar(CanonicalScalar::ucs_basic_text(text).map_err(Failure::usage)?)
        }
        load::Json::Array(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(json_value_controlled(item, control)?);
            }
            GraphValue::List(values.into_boxed_slice())
        }
        load::Json::Object(fields) => {
            let mut entries = Vec::with_capacity(fields.len());
            for (key, value) in fields {
                let key = control
                    .text(key)
                    .map_err(ControlledError::Interrupted)?
                    .into_boxed_str();
                entries.push((key, json_value_controlled(value, control)?));
            }
            GraphValue::map(entries).ok_or_else(|| bad("duplicate key"))?
        }
    })
}

/// `write --rows json:[{...}, ...]` binds the statement's parameters once per
/// object and runs every row in ONE atomic program: the same record-major
/// batch import-csv builds, so a later row's MERGE sees an earlier row's
/// effects and a refused row commits nothing. A JSON integer binds like
/// `int:`, unless the key is null or absent in some row: then it binds as a
/// nullable integer scalar. A float, string or boolean binds as that scalar
/// kind, and an array as a `json:` list. A key's kind is its first non-null
/// value's, and every row must agree. A null or absent scalar key is NULL; a
/// list key cannot be NULL. A key that is not a parameter of the statement,
/// or that repeats a --param, is a usage error, and so is an empty batch.
fn prepare_rows(
    options: &Options,
    cx: &fgdb_types::QueryCx,
) -> Result<(fgdb_gql::PreparedGraphWriteProgram, usize), Failure> {
    let bad = |detail: String| Failure::usage(format!("invalid --rows: {detail}"));
    let text = options.rows.as_deref().unwrap_or_default();
    let text = text
        .strip_prefix("json:")
        .ok_or_else(|| bad("expected json:<array of objects>".into()))?;
    let json = load::parse_json(
        text,
        MAX_JSON_PARAMETER_VALUES,
        MAX_JSON_PARAMETER_TOKEN_BYTES,
    )
    .map_err(bad)?;
    let load::Json::Array(items) = json else {
        return Err(bad("expected a JSON array of objects".into()));
    };
    if items.is_empty() {
        return Err(bad("expected at least one row".into()));
    }
    let mut rows = Vec::new();
    let mut kinds: BTreeMap<String, Option<GqlParameterType>> = BTreeMap::new();
    for (at, item) in items.iter().enumerate() {
        let load::Json::Object(fields) = item else {
            return Err(bad(format!("row {at} is not an object")));
        };
        let mut row = BTreeMap::new();
        for (key, value) in fields {
            if options.params.get(key).is_some() {
                return Err(bad(format!("key {key} repeats a --param")));
            }
            let value = match value {
                load::Json::Null => None,
                load::Json::Number(text)
                    if !text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) =>
                {
                    Some(GqlParameterValue::Int64(text.parse().map_err(|_| {
                        bad(format!("row {at} key {key}: integer out of range"))
                    })?))
                }
                other => Some(match json_value(other)? {
                    GraphValue::List(values) => GqlParameterValue::List(
                        fgdb_gql::GqlListParameter::new(values.into_vec())
                            .map_err(Failure::usage)?,
                    ),
                    GraphValue::Map { keys, values } => GqlParameterValue::Map(
                        fgdb_gql::GqlMapParameter::new(
                            keys.into_vec().into_iter().zip(values).collect(),
                        )
                        .map_err(Failure::usage)?,
                    ),
                    GraphValue::Scalar(scalar) => GqlParameterValue::Scalar(
                        GqlScalarParameter::new(scalar).map_err(Failure::usage)?,
                    ),
                    _ => return Err(bad(format!("row {at} key {key}: unsupported value"))),
                }),
            };
            let kind = kinds.entry(key.clone()).or_insert(None);
            if let Some(value) = &value {
                match kind {
                    Some(existing) if *existing != value.parameter_type() => {
                        return Err(bad(format!("key {key} mixes kinds across rows")));
                    }
                    _ => *kind = Some(value.parameter_type()),
                }
            }
            row.insert(key.clone(), value);
        }
        rows.push(row);
    }
    // A key that is NULL in every row has no kind to learn: bind it as NULL.
    // An integer key that is NULL or absent in some row binds as a nullable
    // integer scalar in every row, since an int: parameter cannot be NULL.
    let null_kind = GqlParameterType::Scalar(fgdb_types::CanonicalScalarKind::Null);
    let int_kind = GqlParameterType::Scalar(fgdb_types::CanonicalScalarKind::Int);
    let kinds: BTreeMap<String, GqlParameterType> = kinds
        .into_iter()
        .map(|(key, kind)| {
            let sparse = rows
                .iter()
                .any(|row| !matches!(row.get(&key), Some(Some(_))));
            let kind = match kind {
                Some(GqlParameterType::Int64) if sparse => int_kind,
                Some(kind) => kind,
                None => null_kind,
            };
            (key, kind)
        })
        .collect();
    for row in &mut rows {
        for (key, value) in row.iter_mut() {
            if kinds.get(key) == Some(&int_kind)
                && let Some(GqlParameterValue::Int64(int)) = value
            {
                *value = Some(GqlParameterValue::Scalar(
                    GqlScalarParameter::new(CanonicalScalar::Int(*int)).map_err(Failure::usage)?,
                ));
            }
        }
    }
    // Numeric roles retain inference; collection/scalar kinds are explicit.
    let mut declarations: Vec<(&str, GqlParameterType)> = options
        .params
        .parameter_types()
        .filter(|(_, kind)| {
            matches!(
                kind,
                GqlParameterType::Scalar(_) | GqlParameterType::List | GqlParameterType::Map
            )
        })
        .collect();
    declarations.extend(
        kinds
            .iter()
            .filter(|(_, kind)| {
                matches!(
                    kind,
                    GqlParameterType::Scalar(_) | GqlParameterType::List | GqlParameterType::Map
                )
            })
            .map(|(key, kind)| (key.as_str(), *kind)),
    );
    let script = PreparedGraphWriteScript::prepare_with_parameter_types(
        &options.text,
        options.coordinate,
        &declarations,
        |kind, name| options.resolve(kind, name),
    )
    .map_err(Failure::query)?;
    if let Some(key) = kinds.keys().find(|key| {
        !script
            .parameter_schema()
            .iter()
            .any(|spec| spec.name == **key)
    }) {
        return Err(bad(format!(
            "key {key} is not a parameter of the statement"
        )));
    }
    let null = GqlParameterValue::Scalar(
        GqlScalarParameter::new(CanonicalScalar::Null).map_err(Failure::query)?,
    );
    let mut sets = Vec::new();
    for (at, row) in rows.iter().enumerate() {
        let mut set = options.params.clone();
        for (key, kind) in &kinds {
            let value = match (row.get(key), kind) {
                (Some(Some(value)), _) => value.clone(),
                (_, GqlParameterType::Scalar(_) | GqlParameterType::Map) => null.clone(),
                _ => {
                    return Err(bad(format!(
                        "row {at} key {key} is null or absent; a list parameter cannot be NULL"
                    )));
                }
            };
            set.insert(key, value).map_err(Failure::query)?;
        }
        set.clear_statement_time();
        sets.push(
            statement_clock()
                .capture_parameters(cx, &options.text, &set)
                .map_err(Failure::query)?
                .into_owned(),
        );
    }
    let batch = script
        .bind_parameter_sets_with_limit(&sets, PreparedGraphWriteScript::MAX_BATCH_STATEMENTS)
        .map_err(Failure::query)?;
    Ok((batch.into_program(), rows.len()))
}

/// Three 64-hex lines plus comments (or one `FGKE-V1` passphrase-wrapped key
/// envelope); anything larger is not a key file.
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
const MAX_PASSPHRASE_FILE_BYTES: u64 = 4096;

async fn read_owner_only_text(
    cx: &fgdb_types::QueryCx,
    path: &std::path::Path,
    label: &'static str,
    max_bytes: u64,
) -> Result<String, Failure> {
    use asupersync::io::AsyncReadExt as _;
    cx.checkpoint().map_err(Failure::io)?;
    let unreadable = |_| Failure::open(format!("cannot read {label}"));
    let not_regular = || Failure::open(format!("{label} must be a regular file"));
    // Refuse a FIFO or device BEFORE opening it: opening a FIFO blocks until a
    // writer appears, so the handle check below would never run.
    let named = asupersync::fs::metadata(path).await.map_err(unreadable)?;
    if !named.is_file() {
        return Err(not_regular());
    }
    let file = asupersync::fs::File::open(path).await.map_err(unreadable)?;
    // Validate the OPENED handle, not a path that could be swapped between a
    // check and the read. Whoever can read this file can read the database.
    let metadata = file.metadata().await.map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Failure::open(format!(
                "{label} must not be accessible to group or others (chmod 600)"
            )));
        }
    }
    let mut text = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut text)
        .await
        .map_err(unreadable)?;
    if text.len() as u64 > max_bytes {
        return Err(Failure::open(format!("{label} exceeds {max_bytes} bytes")));
    }
    Ok(text)
}

async fn read_keys(
    cx: &fgdb_types::QueryCx,
    path: &std::path::Path,
    kek_passphrase_file: Option<&std::path::Path>,
    strata_ecs: bool,
) -> Result<DatabaseKeys, Failure> {
    let text = read_owner_only_text(cx, path, "key file", MAX_KEY_FILE_BYTES).await?;
    if fgdb::is_key_envelope_v1(&text) {
        let passphrase_path = kek_passphrase_file.ok_or_else(|| {
            Failure::open("FGKE-V1 wrapped key file requires --kek-passphrase-file")
        })?;
        let raw_passphrase = read_owner_only_text(
            cx,
            passphrase_path,
            "passphrase file",
            MAX_PASSPHRASE_FILE_BYTES,
        )
        .await?;
        let passphrase = raw_passphrase
            .strip_suffix("\r\n")
            .or_else(|| raw_passphrase.strip_suffix('\n'))
            .unwrap_or(&raw_passphrase);
        if passphrase.is_empty() {
            return Err(Failure::open("passphrase file must not be empty"));
        }
        return DatabaseKeys::open_passphrase_envelope(passphrase.as_bytes(), &text)
            .map_err(Failure::open);
    }
    if kek_passphrase_file.is_some() {
        return Err(Failure::open(
            "--kek-passphrase-file requires an FGKE-V1 wrapped key file",
        ));
    }
    let lines: Vec<_> = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() != 3 {
        return Err(Failure::open("key file requires three key lines"));
    }
    let mut keys = [[0u8; 32]; 3];
    for (key, line) in keys.iter_mut().zip(lines) {
        if line.len() != 64 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::open("key lines require 64 hexadecimal characters"));
        }
        for (byte, pair) in key.iter_mut().zip(line.as_bytes().as_chunks::<2>().0) {
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b.to_ascii_lowercase() - b'a' + 10
                }
            };
            *byte = digit(pair[0]) * 16 + digit(pair[1]);
        }
    }
    let out = DatabaseKeys::new(keys[0], DatabaseSecurityNamespaceId(keys[1]), keys[2]);
    Ok(if strata_ecs {
        out.with_default_strata_ecs()
    } else {
        out
    })
}
fn open_failure(error: fgdb::OpenError) -> Failure {
    use fgdb::OpenError as E;
    match error {
        // Capsule recovery authenticates symbols with the supplied DEK before
        // decoding. A wrong key leaves too few authenticated symbols. The
        // public error cannot distinguish that from total symbol loss, so
        // this ambiguous open-time failure belongs to the open/key class.
        E::Rebuild(fgdb::RebuildError::Commit(fgdb_chronicle::CommitError::Capsule(
            fgdb_chronicle::capsule::CapsuleError::Recovery(
                fgdb_chronicle::SymbolizeError::InsufficientSymbols
                | fgdb_chronicle::SymbolizeError::AuthenticationFailed,
            ),
        )))
        | E::Store(fgdb_strata::store::StoreError::Extent(
            fgdb::ExtentError::AuthenticationFailed,
        )) => Failure::open(error),
        // Key failures: the path is fine, the identity in hand is not. A
        // foreign slot (namespace/opener disagreement) and a slot the
        // K_oid-authenticated stream disowns (wrong K_oid, SlotDisagreesWith
        // Stream) are both key failures, not I/O failures.
        E::NotADirectory { .. }
        | E::NotADatabase { .. }
        | E::AlreadyADatabase { .. }
        | E::ForeignSlot { .. }
        | E::WrongDek { .. }
        | E::SlotDisagreesWithStream { .. }
        | E::UnsupportedStorageFormat { .. }
        | E::UnsupportedManifestFormat { .. }
        | E::SlotUnrecoverable { .. }
        | E::NotEmpty { .. } => Failure::open(error),
        other => {
            let mut source = std::error::Error::source(&other);
            while let Some(current) = source {
                if current
                    .downcast_ref::<fgdb::ExtentError>()
                    .is_some_and(|extent| matches!(extent, fgdb::ExtentError::AuthenticationFailed))
                {
                    return Failure::open(other);
                }
                if current
                    .downcast_ref::<fgdb_types::ScalarDecodeError>()
                    .is_some_and(|decode| {
                        matches!(
                            decode,
                            fgdb_types::ScalarDecodeError::Timestamp(
                                fgdb_types::TimestampDecodeError::TzdbResolverRequired
                                    | fgdb_types::TimestampDecodeError::InvalidValue(
                                        fgdb_types::TimestampConstructionError::Tzdb(_),
                                    ),
                            ) | fgdb_types::ScalarDecodeError::Text(
                                fgdb_types::CanonicalTextError::ResolverRequired
                                    | fgdb_types::CanonicalTextError::MissingArtifact { .. }
                            )
                        )
                    })
                {
                    return Failure::open(other);
                }
                source = current.source();
            }
            Failure::io(other)
        }
    }
}
fn execution_failure(error: impl std::error::Error + 'static) -> Failure {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    let mut result_row_limit = None;
    while let Some(current) = source {
        if let Some(budget) = current.downcast_ref::<fgdb_gql::GqlBudgetExceeded>()
            && budget.dimension == fgdb_gql::GqlBudgetDimension::ResultRows
        {
            result_row_limit = Some(budget.limit);
        }
        if current.is::<std::io::Error>()
            || current.is::<fgdb::RebuildError>()
            || current.is::<fgdb_chronicle::CommitError>()
            || current.downcast_ref::<fgdb::WriteError>().is_some_and(|e| {
                matches!(
                    e,
                    fgdb::WriteError::Commit(_)
                        | fgdb::WriteError::CommitOutcomeUnknown { .. }
                        | fgdb::WriteError::RecoveryRequired(_)
                )
            })
        {
            return Failure::io(error);
        }
        source = current.source();
    }
    let (refusal, offset) = refusal::classify(&error).unwrap_or((refusal::Code::Execution, None));
    Failure {
        refusal,
        offset,
        result_row_limit,
        ..Failure::query(error)
    }
}
/// `query` opens a read view, which cannot express a write. A statement no
/// read parser accepts but the write binder does is named as a write, not
/// reported as a read parser's error at its first write keyword. Binding only
/// classifies the text; nothing executes.
fn read_failure(options: &Options, error: fgdb::QueryError) -> Failure {
    let failure = execution_failure(error);
    let write_candidate = matches!(
        failure.refusal,
        refusal::Code::Syntax | refusal::Code::Statement | refusal::Code::Unsupported
    );
    let write = || {
        matches!(
            write_returning::prepare_statement(&options.text, &options.params, options),
            Ok(Some(_))
        ) || BoundNativeGraphWrite::bind_with_resolver(
            &options.text,
            &options.params,
            options.coordinate,
            options,
        )
        .is_ok()
    };
    if write_candidate && write() {
        Failure::coded(
            refusal::Code::Permission,
            "query is read-only: run this write statement with fgdb write",
        )
    } else {
        failure
    }
}
fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

/// The CLI explicitly supplies UNIX calendar time. The library and the
/// runtime's monotonic timer never invent this authority. UTC is the CLI's
/// default zone; explicit temporal constructor arguments keep their own zone.
fn statement_clock() -> fgdb::StatementClock {
    fgdb::StatementClock::new(|_| {
        let elapsed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        let nanos = i128::try_from(elapsed.as_nanos()).ok()?;
        fgdb_types::CanonicalTimestamp::offset_only(nanos, 0).ok()
    })
}

/// Native execution limits, each a decimal u64 given at most once.
/// An absent limit keeps [`policy`]'s default; zero is never an omission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QueryBudget {
    records: Option<u64>,
    rows: Option<u64>,
    work: Option<u64>,
    scratch: Option<u64>,
}
impl QueryBudget {
    fn set(&mut self, flag: &str, raw: &str) -> Result<(), Failure> {
        let target = match flag {
            "--max-snapshot-records" => &mut self.records,
            "--max-result-rows" => &mut self.rows,
            "--max-work-units" => &mut self.work,
            "--max-scratch-entries" => &mut self.scratch,
            _ => return Err(Failure::usage("unknown limit flag")),
        };
        set_decimal(target, flag, raw)
    }

    fn policy(&self) -> GqlQueryPolicy {
        let defaults = policy();
        GqlQueryPolicy::new(
            self.records
                .unwrap_or(defaults.rows.max_snapshot_records().unwrap_or(u64::MAX)),
            self.rows
                .unwrap_or(defaults.rows.max_result_rows().unwrap_or(u64::MAX)),
            self.work.unwrap_or(defaults.evaluator.max_work_units),
            self.scratch
                .unwrap_or(defaults.evaluator.max_scratch_entries),
        )
    }

    /// Intersect the per-operation result limit with a separate delivery cap.
    /// Do not reset snapshot/work/scratch limits or widen an explicit row limit.
    /// The transaction driver owns the remaining buffer count and savepoints.
    fn policy_with_result_cap(&self, remaining_rows: u64) -> GqlQueryPolicy {
        let allowance = self.policy();
        GqlQueryPolicy {
            rows: fgdb_gql::GqlExecutionBudget::new(
                allowance.rows.max_snapshot_records().unwrap_or(u64::MAX),
                allowance
                    .rows
                    .max_result_rows()
                    .unwrap_or(u64::MAX)
                    .min(remaining_rows),
            ),
            ..allowance
        }
    }
}

#[cfg(test)]
mod write_budget_tests;

/// Store one decimal u64 flag value, refusing a repeat, signs, whitespace,
/// fractions and overflow without echoing the value.
fn set_decimal(target: &mut Option<u64>, flag: &str, raw: &str) -> Result<(), Failure> {
    if target.is_some() {
        return Err(Failure::usage(format!("{flag} must be supplied only once")));
    }
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Failure::usage(format!("{flag} requires decimal u64")));
    }
    *target = Some(
        raw.parse()
            .map_err(|_| Failure::usage(format!("{flag} exceeds u64")))?,
    );
    Ok(())
}
/// A decimal `usize` bound: ASCII digits only, as every decimal flag.
fn decimal_usize(flag: &str, raw: &str) -> Result<usize, Failure> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Failure::usage(format!("{flag} requires a decimal integer")));
    }
    raw.parse()
        .map_err(|_| Failure::usage(format!("{flag} exceeds this platform's usize")))
}
fn dispatch(args: &[String], robot: bool, out: &mut impl Write) -> Result<(), Failure> {
    match args.first().map(String::as_str) {
        Some("help") if args.len() == 1 => {
            if robot {
                eprint!("{HELP}");
                emit(out, r#"{"v":1,"event":"result","kind":"help"}"#)
            } else {
                write!(out, "{HELP}").map_err(Failure::io)
            }
        }
        Some("robot") if args.len() == 2 && args[1] == "schema" => {
            write!(out, "{ROBOT_SCHEMA}").map_err(Failure::io)?;
            if robot {
                emit(out, r#"{"v":1,"event":"result","kind":"schema"}"#)?;
            }
            Ok(())
        }
        Some("remote") => remote::run(&args[1..], robot, out),
        Some("adopt") => adopt(&args[1..], robot, out),
        Some("restore-history") => {
            history::run(history::Command::RestoreHistory, &args[1..], robot, out)
        }
        Some("backup-history") => {
            history::run(history::Command::BackupHistory, &args[1..], robot, out)
        }
        Some("verify-history") => {
            history::run(history::Command::VerifyHistory, &args[1..], robot, out)
        }
        Some("export-changes") => history::changes::run(&args[1..], robot, out),
        Some("compare-history") => history::compare::run(&args[1..], robot, out),
        Some("branch-head") => history::head::run(&args[1..], robot, out),
        Some("list-capsules") => {
            history::run(history::Command::ListCapsules, &args[1..], robot, out)
        }
        Some(
            command @ ("create" | "query" | "write" | "replay" | "load" | "transaction" | "diff"
            | "compact" | "scrub" | "import-csv" | "search" | "seal" | "schema"),
        ) => {
            let mut options = parse(&args[1..], command)?;
            let builder = if options.fnx.uses_sealed_quantum() {
                // Register the cooperative root with the caller-driven
                // scheduler so intentional yields use its runnable-task path.
                // Retain the ordinary filesystem blocking pool.
                asupersync::runtime::RuntimeBuilder::current_thread()
                    .blocking_threads(0, fgdb_strata::store::BATCH_SYNCS_IN_FLIGHT)
            } else {
                fgdb::runtime_builder()
            };
            let runtime = builder.build().map_err(Failure::io)?;
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let contexts = PurposeContexts::narrow_runtime_root(&root);
            let tunable = matches!(command, "query" | "replay" | "diff");
            let spill_input_rows = options
                .spill
                .enabled()
                .then(|| options.spill.max_input_rows());
            let final_rows = options
                .budget
                .policy()
                .rows
                .max_result_rows()
                .unwrap_or(u64::MAX);
            let outcome = runtime.block_on(async {
                parameter_file::load_local(&mut options, &contexts.query()).await?;
                read_bindings_file(&mut options, &contexts.query()).await?;
                let mut keys = read_keys(
                    &contexts.query(),
                    &options.key,
                    options.kek_passphrase_file.as_deref(),
                    options.strata_ecs,
                )
                .await?;
                let artifact = if let Some(path) = &options.tzdb_file {
                    contexts.query().checkpoint().map_err(Failure::io)?;
                    let bytes = asupersync::fs::read(path).await.map_err(Failure::io)?;
                    let artifact = std::sync::Arc::new(fgdb::PinnedTzdb::decode(&bytes).map_err(Failure::open)?);
                    keys = keys.with_scalar_resolver(artifact.clone());
                    options.zones = fgdb_gql::GqlTimeZones::new(artifact.clone(), artifact.object_id());
                    Some(artifact)
                } else { None };
                // A Prism call types its own arguments (vertex:<id> among them).
                if !options.fnx_call {
                    for (name, raw) in &options.raw_params {
                        options.params.insert(name, parameter(raw, artifact.as_deref())?).map_err(Failure::query)?;
                    }
                }
                // Metadata inspection needs no resident graph or writer lease.
                // Registration uses the native writer below and never binds
                // against a separately opened, potentially stale catalog.
                if command == "schema" && !symbols::has_declarations(&options) {
                    if options.if_head.is_some() {
                        return Err(Failure::usage("schema --if-head requires a symbol declaration"));
                    }
                    return symbols::inspect(
                        &contexts.commit(), &contexts.query(), &options, keys, robot, out,
                    ).await;
                }
                let catalog_supported_host = matches!(command, "query" | "write")
                    && !options.buffered.enabled()
                    && !options.fnx.is_sealed()
                    && !options.fnx_call
                    && !options.spill.enabled()
                    && !options.stream
                    && options.certify_to.is_none()
                    && options.rows.is_none()
                    && !options.weighted_path.enabled()
                    && options.at_revision.is_none();
                if matches!(command, "query" | "write" | "diff" | "import-csv") {
                    if catalog_supported_host
                        && (fgdb_gql::PreparedGraphCatalogScript::contains_catalog_syntax(&options.text)
                            || options.db.join("catalog_meta").is_dir())
                    {
                        return run_catalog_command(
                            command, &contexts, &options, keys, robot, out,
                        ).await;
                    }
                    if !catalog_supported_host {
                        refusal::unsupported_construct(&options.text)?;
                    }
                }
                // This is execution binding, before any graph is opened. One
                // UNWIND statement shares one instant across every input row;
                // --rows is a statement batch and captures each set below.
                // Replay imports its certified instant and never samples here.
                if matches!(command, "query" | "write" | "diff") && options.rows.is_none() {
                    options.params = statement_clock().capture_parameters(
                        &contexts.query(), &options.text, &options.params,
                    ).map_err(Failure::query)?.into_owned();
                }
                if let Some(markers) = options.diff.revisions() {
                    return diff::run_revisions(&contexts, &options, keys, markers, robot, out).await;
                }
                if let Some(marker) = options.at_revision && !options.buffered.enabled() {
                    return history::query_revision(&contexts, &mut options, keys, marker, robot, out).await;
                }
                // Resolve persisted names before any symbol-bearing preparation.
                // Ordinary admission may finish previously committed publication;
                // this command cannot stage effects until its preflight finishes.
                // Bounded hosts require a current checkpoint without recovery.
                let discovery = if matches!(command, "query" | "write" | "diff" | "transaction" | "import-csv" | "load" | "search") {
                    symbols::discover(
                        command, &mut options, keys.clone(), artifact.as_deref(),
                        &contexts.commit(), &contexts.query(),
                    ).await?
                } else { symbols::CatalogDiscovery::Ready };
                // Every CSV record is read and bound before this import can
                // stage or publish any of its input.
                let import = if command == "import-csv" { Some(import::prepare(&options, &contexts.query())?) } else { None };
                // Likewise a Prism call's arguments and projection.
                let analytics = if options.fnx_call { Some(fnx::prepare(&options).map_err(|e| discovery.preflight_error(e))?) } else { None };
                // A composed compressed read retains the native template and
                // its query-local projections, all bound before graph open.
                let sealed_read = if !options.fnx_call && options.fnx.is_sealed() && !options.buffered.enabled() {
                    Some(fnx::prepare_sealed_read(&options)?)
                } else { None };
                // Endpoint identities and weighted-path arguments bind before execution.
                let weighted = if options.weighted_path.enabled() { Some(weighted_path::prepare(&options)?) } else { None };
                // And a search's lanes, symbols and corpus.
                let retrieval = if command == "search" { Some(search::prepare(&options)?) } else { None };
                // Query-fed writes prepare both definitions before staging effects.
                // Their actual input is read/bound later under the SAME transaction
                // as the dependent writes, never in a separate read invocation.
                let query_fed = if command == "write" { query_write::prepare(&options, &contexts.query())? } else { None };
                // A --rows batch is parsed, typed and bound before any of its
                // rows can stage effects, just like the CSV import.
                let batch = if command == "write" && options.rows.is_some() {
                    Some(prepare_rows(&options, &contexts.query())?)
                } else {
                    None
                };
                let returning = if command == "write" && batch.is_none() && query_fed.is_none() { write_returning::prepare(&options)? } else { None };
                // Native UNWIND mutations and ordinary scripts bind completely
                // before this command stages effects. Keep the bound record map
                // through completion instead of discarding it into a bare program.
                let native = if command == "write" && batch.is_none() && returning.is_none() && query_fed.is_none() {
                    Some(BoundNativeGraphWrite::bind_with_resolver(
                        &options.text,
                        &options.params,
                        options.coordinate,
                        &options,
                    ).map_err(Failure::statement)?)
                } else {
                    None
                };
                // Complete source-profile compilation and budget admission before
                // execution. Report a failed catalog open only after these checks:
                // a missing database cannot hide an intrinsic input/plan refusal.
                let buffered_query = if options.buffered.enabled() && analytics.is_none() {
                    Some(buffered::prepare_query(&options).map_err(|e| discovery.preflight_error(e))?)
                } else { None };
                let native_run_limits = if buffered_query.is_some() {
                    options.buffered.native_run_limits()?
                } else { None };
                let publication = match discovery {
                    symbols::CatalogDiscovery::Ready => None,
                    symbols::CatalogDiscovery::Buffered(publication) => Some(publication),
                    symbols::CatalogDiscovery::Unavailable { failure, .. } => return Err(failure),
                };
                if let Some(prepared) = &sealed_read {
                    return fnx::run_sealed_read(
                        &contexts.commit(), &contexts.query(), &options, keys, prepared, robot, out,
                    ).await;
                }
                // The buffered profile binds and compiles before graph open,
                // then admits checkpoint objects through the extent cache.
                // It never constructs the resident read view below.
                if let Some(publication) = publication {
                    let mut view = publication.into_read_view_with_history_policy(
                        &contexts.commit(), options.buffered.history_counts(),
                    ).await
                        .map_err(buffered::open_failure)?;
                    if let Some(prepared) = analytics.as_ref() {
                        return fnx::run_buffered(
                            &mut view, &contexts.query(), prepared, robot, out,
                        ).await;
                    }
                    let prepared = buffered_query.expect("native buffered preparation");
                    if let Some(limits) = native_run_limits {
                        view.set_native_run_limits(&contexts.query(), Some(limits))
                            .map_err(execution_failure)?;
                    }
                    return buffered::run_query(
                        &mut view, &contexts.query(), &options, &prepared,
                        artifact.as_deref().map(|artifact| artifact as &(dyn fgdb_types::CanonicalScalarResolver + Send + Sync)),
                        robot, out,
                    ).await;
                }
                // Binding and graph-kind checks already completed. Prepare the
                // compressed projection directly from the authenticated current
                // checkpoint, without a resident database or writer lease.
                if let Some(prepared) = analytics.as_ref().filter(|call| call.is_sealed()) {
                    return fnx::run_sealed(
                        &contexts.commit(), &contexts.query(), &options, keys, prepared, robot, out,
                    ).await;
                }
                // Reads need no writer: open only the published generation,
                // without the fold, version heads and delta history that writes
                // and certified execution use. Each read runs on that view, as
                // the database's own read entrypoints do on a fresh view.
                if command == "diff"
                    || (command == "search" && !retrieval.as_ref().is_some_and(search::Prepared::uses_checkpoint))
                    || (command == "query" && options.certify_to.is_none()) {
                    let view = Database::open_read_view(&contexts.commit(), &options.db, keys).await.map_err(open_failure)?;
                    symbols::check_frontier(&options, view.frontier())?;
                    let cx = contexts.query();
                    let outcome = if command == "diff" {
                        diff::run(&view, &cx, &options, robot, out)
                    } else if let Some(prepared) = &weighted {
                        weighted_path::run(&view, &cx, prepared, robot, out)
                    } else if let Some(prepared) = &analytics {
                        fnx::run(&view, &cx, prepared, robot, out)
                    } else if let Some(prepared) = &retrieval {
                        search::run(&view, &cx, prepared, robot, out)
                    } else if options.spill.enabled() {
                        spill::run(
                            &view, &cx, &options,
                            artifact.as_deref().map(|artifact| artifact as &(dyn fgdb_types::CanonicalScalarResolver + Send + Sync)),
                            robot, out,
                        ).await
                    } else if options.stream {
                        stream::run(fgdb::NativePullSource::View(&view), &cx, &options, robot, out)
                    } else {
                        // The result names the snapshot that answered: a
                        // temporal read's bound AS OF cut, not the frontier.
                        view.query_with_snapshot(&cx, &options.text, &options.params, &options, options.budget.policy())
                            .map_err(|error| read_failure(&options, error))
                            .and_then(|(result, seq)| render(result, seq.0, "rows", robot, out))
                    };
                    // The process exits next. A view owns only memory (no lease,
                    // file or writer), and freeing a large generation cell by cell
                    // is work nothing observes; the OS reclaims it whole.
                    std::mem::forget(view);
                    return outcome;
                }
                let mut db = if command == "create" {
                    Database::create(&contexts.commit(), &options.db, keys).await.map_err(open_failure)?
                } else if !options.restore_capsules.is_empty() {
                    options.restore_capsules.open(&contexts.commit(), &contexts.repl(), &options.db, keys, options.rebuild_derived).await?
                } else if options.rebuild_derived {
                    Database::open_repairing_derived(&contexts.commit(), &options.db, keys).await.map_err(open_failure)?
                } else {
                    Database::open(&contexts.commit(), &options.db, keys).await.map_err(open_failure)?
                };
                symbols::check_frontier(&options, db.frontier().map_err(Failure::io)?)?;
                if let Some(guard) = &options.if_head {
                    guard.check(&db)?;
                }
                db.set_statement_clock(Some(statement_clock()));
                if let Some(prepared) = &retrieval {
                    return search::run_checkpointed(
                        &mut db, &contexts.commit(), &contexts.query(), prepared, robot, out,
                    ).await;
                }
                if command == "create" {
                    if options.persist_bindings {
                        symbols::register(&mut db, &contexts.commit(), &options).await?;
                    }
                    let seq = db.frontier().map_err(Failure::io)?.0;
                    return if robot { emit(out, &format!(r#"{{"v":1,"event":"result","kind":"created","seq":{seq}}}"#)) } else { writeln!(out, "created (seq {seq})").map_err(Failure::io) };
                }
                if command == "schema" {
                    let seq = symbols::register(&mut db, &contexts.commit(), &options).await?;
                    return symbols::render_catalog(
                        db.symbol_catalog().map_err(Failure::io)?,
                        seq, &contexts.query(), robot, out,
                    );
                }
                if command == "compact" {
                    db.compact(&contexts.commit()).await.map_err(execution_failure)?;
                    let seq = db.frontier().map_err(Failure::io)?.0;
                    return if robot { emit(out, &format!(r#"{{"v":1,"event":"result","kind":"compacted","seq":{seq}}}"#)) } else { writeln!(out, "compacted (seq {seq})").map_err(Failure::io) };
                }
                if command == "seal" {
                    return seal::run(&mut db, &contexts, &options.seal, robot, out).await;
                }
                if command == "scrub" {
                    return scrub::run(&mut db, &contexts.commit(), &options.restore_capsules, robot, out).await;
                }
                if let Some(prepared) = import {
                    return import::run(&mut db, &contexts, prepared, robot, out).await;
                }
                if command == "load" {
                    return load::run(&mut db, &contexts, &options, artifact.as_deref(), robot, out).await;
                }
                if matches!(command, "write" | "transaction")
                    && let Some(expected_seq) = options.if_current
                {
                    let frontier = db.frontier().map_err(Failure::io)?;
                    if frontier.0 != expected_seq {
                        return Err(Failure::coded(
                            refusal::Code::Conflict,
                            "the expected frontier is no longer current; no write was executed",
                        ));
                    }
                }
                if command == "transaction" {
                    return transaction::run(&mut db, &contexts, &options, artifact.as_deref(), robot, out).await;
                }
                if command == "write" {
                    if let Some(prepared) = query_fed {
                        return query_write::run(&mut db, &contexts, prepared, robot, out).await;
                    }
                    if let Some(prepared) = returning {
                        return write_returning::run(
                            &mut db, &contexts, prepared, options.budget.policy(), robot, out,
                        ).await;
                    }
                    let (program, records) = match batch.as_ref() {
                        Some((program, records)) => (program, Some(*records)),
                        None => {
                            let prepared = native.as_ref().expect("no-RETURN write was bound before open");
                            (prepared.program(), prepared.input_records())
                        }
                    };
                    let (receipt, completion) = db.execute_graph_write_program_returning_autocommit_engine_governed(&contexts.txn(), &contexts.query(), &contexts.commit(), program, GraphWriteProgramPolicy::new(options.budget.policy(), 100_000, 100_000, 100_000)).await.map_err(|error| {
                        match &native {
                            Some(prepared) => execution_failure(prepared.execution_error(error)),
                            None => execution_failure(error),
                        }
                    })?;
                    let seq = match completion { EmbeddedTxnCompletion::WriteCommitted { commit_seq } => commit_seq.0, EmbeddedTxnCompletion::ReadClosed { snapshot_seq, .. } => snapshot_seq.0 };
                    let statements = receipt.stats().completed_statements;
                    // The robot record is the plain write's (the caller sent the
                    // rows); only the human line counts them.
                    return match (robot, records) {
                        (true, _) => emit(out, &format!(r#"{{"v":1,"event":"result","kind":"written","seq":{seq},"statements":{statements}}}"#)),
                        (false, Some(records)) => writeln!(out, "wrote {records} row(s) at seq {seq}").map_err(Failure::io),
                        (false, None) => writeln!(out, "completed at seq {seq}").map_err(Failure::io),
                    };
                }
                if let Some(path) = &options.certificate {
                    contexts.query().checkpoint().map_err(Failure::io)?;
                    let bytes = asupersync::fs::read(path).await.map_err(Failure::io)?;
                    let certificate = fgdb::NativeResultCertificate::decode(&bytes).map_err(Failure::query)?;
                    let catalog = db.symbol_catalog_at(certificate.plan.snapshot_seq).map_err(execution_failure)?;
                    symbols::merge(&mut options, &catalog)?;
                    let result = db.replay(&contexts.query(), &certificate, &options.params, &options, options.budget.policy()).map_err(Failure::query)?;
                    return render(result, certificate.plan.snapshot_seq.0, "replayed", robot, out);
                }
                // Every other command returned above; only `query --certify-to`
                // remains.
                let Some(path) = &options.certify_to else {
                    return Err(Failure::usage("unknown or missing subcommand; use fgdb help"));
                };
                // A certificate is an audit artifact: replacing one is an
                // explicit choice (fgdb-vuyw5). Refuse before executing, and
                // create the file new, so one appearing meanwhile still wins.
                let exists = || Failure::usage(format!("certificate {} already exists; pass --overwrite to replace it", path.display()));
                if !options.overwrite && asupersync::fs::try_exists(path).await.map_err(Failure::io)? {
                    return Err(exists());
                }
                let (result, certificate) = db.execute_certified(&contexts.query(), &options.text, &options.params, &options, options.budget.policy()).map_err(execution_failure)?;
                let seq = certificate.plan.snapshot_seq.0;
                let count = render_query_body(result, robot, out)?;
                out.flush().map_err(Failure::io)?;
                contexts.query().checkpoint().map_err(Failure::io)?;
                if options.overwrite {
                    asupersync::fs::write(path, certificate.canonical_bytes()).await.map_err(Failure::io)?;
                } else {
                    let mut file = match asupersync::fs::File::create_new(path).await {
                        Ok(file) => file,
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Err(exists()),
                        Err(error) => return Err(Failure::io(error)),
                    };
                    asupersync::io::AsyncWriteExt::write_all(&mut file, &certificate.canonical_bytes()).await.map_err(Failure::io)?;
                    asupersync::io::AsyncWriteExt::flush(&mut file).await.map_err(Failure::io)?;
                }
                render_rows_terminal(seq, "rows", count, robot, out)?;
                out.flush().map_err(Failure::io)
            });
            outcome.map_err(|failure| {
                if tunable {
                    failure.with_budget_hint(spill_input_rows, final_rows)
                } else {
                    failure
                }
            })
        }
        _ => Err(Failure::usage(
            "unknown or missing subcommand; use fgdb help",
        )),
    }
}

/// Execute graph/branch catalog DDL or branch-qualified reads/writes through
/// the durable [`fgdb::GraphCatalog`] native GQL path.
async fn run_catalog_command(
    command: &str,
    contexts: &PurposeContexts,
    options: &Options,
    keys: DatabaseKeys,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let map_catalog_err = |err: fgdb::GraphCatalogError| match err {
        fgdb::GraphCatalogError::Open(open) => open_failure(*open),
        fgdb::GraphCatalogError::Io(io) => Failure::io(io),
        other => Failure::statement(other),
    };
    // Parse completely before touching the database directory so invalid syntax
    // reports its exact byte offset without opening or mutating any files.
    let parsed =
        fgdb_gql::PreparedGraphCatalogScript::parse_with_params(&options.text, &options.params)
            .map_err(Failure::statement)?;
    if command == "query" {
        if let Some(ddl_step) = parsed
            .steps()
            .iter()
            .find(|step| matches!(step, fgdb_gql::CatalogScriptStep::Ddl(_)))
        {
            return Err(Failure::statement(fgdb::GraphCatalogError::ReadOnlyHost {
                offset: ddl_step.offset(),
            }));
        }
    }

    let mut catalog = fgdb::GraphCatalog::open(&contexts.commit(), &options.db, keys)
        .await
        .map_err(map_catalog_err)?;

    if command == "query" {
        let outcome = catalog
            .query_gql(
                &contexts.commit(),
                &contexts.query(),
                &options.text,
                &options.params,
                options,
                options.budget.policy(),
            )
            .await
            .map_err(map_catalog_err)?;
        return match outcome {
            fgdb::CatalogExecutionOutcome::Rows {
                revision, result, ..
            } => render(result, revision.0, "rows", robot, out),
            fgdb::CatalogExecutionOutcome::CatalogUpdated { .. } => Err(Failure::coded(
                refusal::Code::Permission,
                "query is read-only: run this write statement with fgdb write",
            )),
        };
    }

    if let Some(expected) = options.if_current
        && catalog.generation() != expected
    {
        return Err(Failure::coded(
            refusal::Code::Conflict,
            "the expected frontier is no longer current; no write was executed",
        ));
    }

    let outcome = catalog
        .execute_gql(
            &contexts.txn(),
            &contexts.query(),
            &contexts.commit(),
            &options.text,
            &options.params,
            options,
            options.coordinate,
            options.budget.policy(),
        )
        .await
        .map_err(map_catalog_err)?;

    match outcome {
        fgdb::CatalogExecutionOutcome::Rows {
            revision, result, ..
        } => render(result, revision.0, "written", robot, out),
        fgdb::CatalogExecutionOutcome::CatalogUpdated {
            catalog_generation,
            statements,
            ..
        } => {
            if robot {
                emit(
                    out,
                    &format!(
                        r#"{{"v":1,"event":"result","kind":"written","seq":{catalog_generation},"statements":{statements}}}"#
                    ),
                )
            } else {
                writeln!(out, "completed at seq {catalog_generation}").map_err(Failure::io)
            }
        }
    }
}

/// Establish the durability premise for a copied directory without opening a
/// writer, reading keys, or publishing a new commit. Validate the complete
/// invocation before the first filesystem effect.
fn adopt(args: &[String], robot: bool, out: &mut impl Write) -> Result<(), Failure> {
    let [flag, directory] = args else {
        return Err(Failure::usage("adopt requires exactly --db <dir>"));
    };
    if flag != "--db" || directory.is_empty() {
        return Err(Failure::usage("adopt requires exactly --db <dir>"));
    }
    let runtime = fgdb::runtime_builder().build().map_err(Failure::io)?;
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let contexts = PurposeContexts::narrow_runtime_root(&root);
    let adopted = runtime
        .block_on(Database::adopt(&contexts.commit(), directory))
        .map_err(open_failure)?;
    if robot {
        emit(
            out,
            &format!(
                r#"{{"v":1,"event":"result","kind":"adopted","files":{},"directories":{}}}"#,
                adopted.files, adopted.directories
            ),
        )
    } else {
        writeln!(
            out,
            "adopted {directory}: {} file(s), {} director(ies) synced",
            adopted.files, adopted.directories
        )
        .map_err(Failure::io)
    }
}
fn quoted(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn value_cell(value: &GraphValue) -> Result<String, Failure> {
    Ok(match value {
        GraphValue::Scalar(CanonicalScalar::Null) => r#"{"type":"null"}"#.to_owned(),
        GraphValue::Scalar(CanonicalScalar::Bool(v)) => format!(r#"{{"type":"bool","value":{v}}}"#),
        GraphValue::Scalar(CanonicalScalar::Int(v)) => format!(r#"{{"type":"int","value":"{v}"}}"#),
        GraphValue::Scalar(CanonicalScalar::Text(v)) => {
            format!(r#"{{"type":"text","value":{}}}"#, quoted(v.as_str()))
        }
        GraphValue::Scalar(CanonicalScalar::Decimal(v)) => {
            format!(r#"{{"type":"decimal","value":"{v}"}}"#)
        }
        GraphValue::Scalar(CanonicalScalar::Float(v)) => {
            format!(
                r#"{{"type":"float","value":{}}}"#,
                quoted(&float_text(v.get()))
            )
        }
        GraphValue::Scalar(CanonicalScalar::Timestamp(v)) => {
            format!(r#"{{"type":"timestamp","value":{}}}"#, timestamp_cell(v))
        }
        GraphValue::Scalar(CanonicalScalar::Bytes(v)) => {
            format!(
                r#"{{"type":"bytes","value":{}}}"#,
                quoted(&hex(v.as_slice()))
            )
        }
        GraphValue::Scalar(CanonicalScalar::Date(v)) => {
            format!(r#"{{"type":"date","value":{}}}"#, quoted(&v.to_string()))
        }
        GraphValue::Scalar(CanonicalScalar::LocalTime(v)) => {
            format!(
                r#"{{"type":"localtime","value":{}}}"#,
                quoted(&v.to_string())
            )
        }
        GraphValue::Scalar(CanonicalScalar::Time(v)) => {
            format!(r#"{{"type":"time","value":{}}}"#, quoted(&v.to_string()))
        }
        GraphValue::Scalar(CanonicalScalar::LocalDateTime(v)) => {
            format!(
                r#"{{"type":"localdatetime","value":{}}}"#,
                quoted(&v.to_string())
            )
        }
        GraphValue::Scalar(CanonicalScalar::Duration(v)) => {
            format!(
                r#"{{"type":"duration","value":{}}}"#,
                quoted(&v.to_string())
            )
        }
        GraphValue::Vertex(v) => format!(r#"{{"type":"vertex","value":"{}"}}"#, v.0),
        GraphValue::Edge(v) => format!(r#"{{"type":"edge","value":"{}"}}"#, v.0),
        GraphValue::Path(v) => format!(r#"{{"type":"path","value":{}}}"#, path_cell(v)),
        GraphValue::Vertices(v) => format!(
            r#"{{"type":"vertices","value":[{}]}}"#,
            v.iter()
                .map(|id| quoted(&id.0.to_string()))
                .collect::<Vec<_>>()
                .join(",")
        ),
        GraphValue::Edges(v) => format!(
            r#"{{"type":"edges","value":[{}]}}"#,
            v.iter()
                .map(|id| quoted(&id.0.to_string()))
                .collect::<Vec<_>>()
                .join(",")
        ),
        GraphValue::List(values) => format!(
            r#"{{"type":"list","value":[{}]}}"#,
            values
                .iter()
                .map(value_cell)
                .collect::<Result<Vec<_>, _>>()?
                .join(",")
        ),
        // Keys in the value's canonical ascending order (fgdb-2jw3z).
        GraphValue::Map { keys, values } => format!(
            r#"{{"type":"map","value":{{{}}}}}"#,
            keys.iter()
                .zip(values.iter())
                .map(|(key, value)| Ok(format!("{}:{}", quoted(key), value_cell(value)?)))
                .collect::<Result<Vec<_>, Failure>>()?
                .join(",")
        ),
    })
}
fn path_cell(value: &GraphPath) -> String {
    let mut nodes = vec![quoted(&value.start().0.to_string())];
    let mut edges = Vec::new();
    for (edge, vertex) in value.steps() {
        edges.push(quoted(&edge.0.to_string()));
        nodes.push(quoted(&vertex.0.to_string()));
    }
    format!(
        r#"{{"nodes":[{}],"edges":[{}]}}"#,
        nodes.join(","),
        edges.join(",")
    )
}
/// Shortest round-trip float text; non-finite values are quoted tokens
/// because JSON has no numeric spelling for them.
fn float_text(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value.is_infinite() {
        if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned()
    } else {
        value.to_string()
    }
}
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
/// Preserve every timestamp component, including second-resolution offsets
/// and the exact timezone database identity. JSON integers use decimal text
/// where their range exceeds the interoperable numeric domain.
fn timestamp_cell(value: &fgdb_types::CanonicalTimestamp) -> String {
    let zone = value.zone().map_or_else(
        || "null".to_owned(),
        |zone| {
            format!(
                r#"{{"identifier":{},"tzdb_oid":"{}"}}"#,
                quoted(zone.identifier()),
                hex(&zone.tzdb_oid().0)
            )
        },
    );
    format!(
        r#"{{"instant_utc_nanos":"{}","utc_offset_seconds":{},"zone":{zone}}}"#,
        value.instant_utc_nanos(),
        value.utc_offset_seconds()
    )
}
fn cell(value: &QueryValue) -> Result<String, Failure> {
    match value {
        QueryValue::Value(v) => value_cell(v),
        QueryValue::Count(v) => Ok(format!(r#"{{"type":"count","value":"{v}"}}"#)),
        QueryValue::Integer(v) => Ok(format!(r#"{{"type":"wideint","value":"{v}"}}"#)),
        QueryValue::Average(v) => Ok(format!(
            r#"{{"type":"average","value":"{}/{}"}}"#,
            v.numerator(),
            v.denominator()
        )),
    }
}
fn human_value(value: &GraphValue) -> Result<String, Failure> {
    Ok(match value {
        GraphValue::Scalar(CanonicalScalar::Null) => "NULL".into(),
        GraphValue::Scalar(CanonicalScalar::Bool(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::Int(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::Text(v)) => {
            v.as_str().chars().flat_map(char::escape_default).collect()
        }
        GraphValue::List(values) => format!(
            "[{}]",
            values
                .iter()
                .map(human_value)
                .collect::<Result<Vec<_>, _>>()?
                .join(", ")
        ),
        GraphValue::Map { keys, values } => format!(
            "{{{}}}",
            keys.iter()
                .zip(values.iter())
                .map(|(key, value)| {
                    let key: String = key.chars().flat_map(char::escape_default).collect();
                    Ok(format!("{key}: {}", human_value(value)?))
                })
                .collect::<Result<Vec<_>, Failure>>()?
                .join(", ")
        ),
        GraphValue::Scalar(CanonicalScalar::Decimal(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::Float(v)) => float_text(v.get()),
        GraphValue::Scalar(CanonicalScalar::Timestamp(v)) => timestamp_cell(v),
        GraphValue::Scalar(CanonicalScalar::Bytes(v)) => format!("0x{}", hex(v.as_slice())),
        GraphValue::Scalar(CanonicalScalar::Date(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::LocalTime(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::Time(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::LocalDateTime(v)) => v.to_string(),
        GraphValue::Scalar(CanonicalScalar::Duration(v)) => v.to_string(),
        GraphValue::Vertex(v) => format!("vertex {}", v.0),
        GraphValue::Edge(v) => format!("edge {}", v.0),
        GraphValue::Path(v) => format!("path({})", path_cell(v)),
        GraphValue::Vertices(v) => format!(
            "vertices({})",
            v.iter()
                .map(|id| id.0.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
        GraphValue::Edges(v) => format!(
            "edges({})",
            v.iter()
                .map(|id| id.0.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
    })
}
fn render(
    result: QueryResult,
    seq: u64,
    kind: &str,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let count = render_query_body(result, robot, out)?;
    render_rows_terminal(seq, kind, count, robot, out)
}

fn render_query_body(
    result: QueryResult,
    robot: bool,
    out: &mut impl Write,
) -> Result<usize, Failure> {
    let QueryResult::Rows { columns, rows } = result else {
        return Err(Failure::query("read returned a write receipt"));
    };
    // Validate the entire output domain before emitting a partial result.
    let rendered: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|v| {
                    if robot {
                        cell(v)
                    } else {
                        match v {
                            QueryValue::Value(v) => human_value(v),
                            QueryValue::Count(v) => Ok(v.to_string()),
                            QueryValue::Integer(v) => Ok(v.to_string()),
                            QueryValue::Average(v) => Ok(v.to_string()),
                        }
                    }
                })
                .collect()
        })
        .collect::<Result<_, _>>()?;
    render_row_body(&columns, &rendered, robot, out)?;
    Ok(rendered.len())
}

/// Emit one complete, already-rendered row set: robot columns, row and result
/// records, or the human table. Shared by native reads and Prism calls.
fn render_rows(
    columns: &[String],
    rendered: Vec<Vec<String>>,
    seq: u64,
    kind: &str,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    render_rows_iter(columns, rendered.iter(), seq, kind, robot, out)
}

/// Encode a completed answer without retaining a second, rendered row set.
/// Human tables replay the iterator for widths; robot rows are encoded once.
fn render_rows_iter<Row: AsRef<[String]>>(
    columns: &[String],
    rendered: impl ExactSizeIterator<Item = Row> + Clone,
    seq: u64,
    kind: &str,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let count = rendered.len();
    render_row_body_iter(columns, rendered, robot, out)?;
    render_rows_terminal(seq, kind, count, robot, out)
}

fn render_rows_terminal(
    seq: u64,
    kind: &str,
    count: usize,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    if robot {
        emit(
            out,
            &format!(r#"{{"v":1,"event":"result","kind":"{kind}","seq":{seq},"count":{count}}}"#,),
        )
    } else {
        emit(out, &format!("{count} row(s)"))
    }
}

/// The complete row body without a success/completion frame. Write-returning
/// uses this same encoding in a bounded private buffer before native commit.
fn render_row_body(
    columns: &[String],
    rendered: &[Vec<String>],
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    render_row_body_iter(columns, rendered.iter(), robot, out)
}

fn render_row_body_iter<Row: AsRef<[String]>>(
    columns: &[String],
    rendered: impl Iterator<Item = Row> + Clone,
    robot: bool,
    out: &mut impl Write,
) -> Result<(), Failure> {
    if robot {
        emit(
            out,
            &format!(
                r#"{{"v":1,"event":"columns","columns":[{}]}}"#,
                columns
                    .iter()
                    .map(|c| quoted(c))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        )?;
        for row in rendered {
            emit(
                out,
                &format!(
                    r#"{{"v":1,"event":"row","cells":[{}]}}"#,
                    row.as_ref().join(",")
                ),
            )?;
        }
        Ok(())
    } else {
        let mut widths: Vec<_> = columns.iter().map(|c| c.chars().count()).collect();
        for row in rendered.clone() {
            for (width, value) in widths.iter_mut().zip(row.as_ref()) {
                *width = (*width).max(value.chars().count());
            }
        }
        let line = |row: &[String]| {
            row.iter()
                .zip(&widths)
                .map(|(s, width)| format!("{s:width$}"))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        emit(out, &line(columns))?;
        emit(out, &"-".repeat(line(columns).chars().count()))?;
        for row in rendered {
            emit(out, &line(row.as_ref()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod buffered_error_tests {
    use super::execution_failure;
    use fgdb::BufferedReadError;
    use fgdb_prism::FnxReadError;
    use fgdb_strata::store::StoreError;
    use fgdb_strata::tiered::buffer::BufferError;
    use fgdb_types::CommitSeq;

    #[test]
    fn buffered_analytics_retains_storage_io_and_query_refusal_exit_classes() {
        type Error = FnxReadError<BufferedReadError, std::io::Error>;
        for source in [
            BufferedReadError::Store(Box::new(StoreError::Io(
                std::io::ErrorKind::NotFound.into(),
            ))),
            BufferedReadError::Store(Box::new(StoreError::RootPatchLoad {
                at: 2,
                error: Box::new(StoreError::Io(std::io::ErrorKind::UnexpectedEof.into())),
            })),
            BufferedReadError::Buffer(BufferError::Load(std::io::ErrorKind::Interrupted.into())),
        ] {
            let error = Error::Read(source);
            let diagnostic = error.to_string();
            let failure = execution_failure(error);
            assert_eq!(failure.class, "io");
            assert_eq!(failure.code, 5);
            assert_eq!(failure.message, diagnostic);
        }
        for source in [
            BufferedReadError::Limit {
                resource: "work units",
                requested: 2,
                limit: 1,
            },
            BufferedReadError::BeyondPublication {
                requested: CommitSeq(2),
                publication: CommitSeq(1),
            },
            BufferedReadError::Buffer(BufferError::CacheSlotsExhausted { limit: 0 }),
        ] {
            let failure = execution_failure(Error::Read(source));
            assert_eq!(failure.class, "query");
            assert_eq!(failure.code, 3);
        }
    }
}

#[cfg(test)]
mod completed_row_encoding_tests {
    use super::render_rows_iter;
    use std::cell::Cell;
    use std::io::{self, Write};

    #[test]
    fn robot_answer_encodes_each_row_once_and_preserves_complete_framing() {
        let encoded = Cell::new(0);
        let rows = [3, 9].iter().map(|value| {
            encoded.set(encoded.get() + 1);
            vec![format!(r#"{{"type":"int","value":"{value}"}}"#)]
        });
        let mut out = Vec::new();
        render_rows_iter(&["n".into()], rows, 17, "rows", true, &mut out).unwrap();
        assert_eq!(encoded.get(), 2);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "{\"v\":1,\"event\":\"columns\",\"columns\":[\"n\"]}\n",
                "{\"v\":1,\"event\":\"row\",\"cells\":[{\"type\":\"int\",\"value\":\"3\"}]}\n",
                "{\"v\":1,\"event\":\"row\",\"cells\":[{\"type\":\"int\",\"value\":\"9\"}]}\n",
                "{\"v\":1,\"event\":\"result\",\"kind\":\"rows\",\"seq\":17,\"count\":2}\n",
            )
        );
    }

    #[test]
    fn human_answer_replays_widths_without_retaining_rendered_rows() {
        let encoded = Cell::new(0);
        let rows = [("é", "1"), ("long", "20")].iter().map(|(name, value)| {
            encoded.set(encoded.get() + 1);
            vec![(*name).to_owned(), (*value).to_owned()]
        });
        let mut out = Vec::new();
        render_rows_iter(
            &["n".into(), "value".into()],
            rows,
            17,
            "rows",
            false,
            &mut out,
        )
        .unwrap();
        assert_eq!(encoded.get(), 4);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "n    | value\n",
                "------------\n",
                "é    | 1    \n",
                "long | 20   \n",
                "2 row(s)\n",
            )
        );
    }

    #[test]
    fn failed_robot_output_stops_encoding_and_emits_no_completion() {
        struct FailSecondRow {
            bytes: Vec<u8>,
            rows: usize,
        }
        impl Write for FailSecondRow {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes
                    .windows(b"\"event\":\"row\"".len())
                    .any(|part| part == b"\"event\":\"row\"")
                {
                    self.rows += 1;
                    if self.rows == 2 {
                        return Err(io::ErrorKind::BrokenPipe.into());
                    }
                }
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let encoded = Cell::new(0);
        let rows = (0..10).map(|value| {
            encoded.set(encoded.get() + 1);
            vec![format!(r#"{{"type":"int","value":"{value}"}}"#)]
        });
        let mut out = FailSecondRow {
            bytes: Vec::new(),
            rows: 0,
        };
        let error = render_rows_iter(&["n".into()], rows, 17, "rows", true, &mut out).unwrap_err();
        assert_eq!(error.class, "io");
        assert_eq!(encoded.get(), 2);
        let delivered = String::from_utf8(out.bytes).unwrap();
        assert_eq!(delivered.lines().count(), 2);
        assert!(!delivered.contains("\"event\":\"result\""));
    }
}

#[cfg(test)]
mod budget_hint_tests {
    use super::budget_flag;
    use fgdb_gql::{GlaLimitDimension, GlaLimitExceeded, GqlBudgetDimension, GqlBudgetExceeded};

    /// Each typed refusal's own Display text maps to the flag that raises it,
    /// so a renamed dimension or reworded refusal fails here, not in a user's
    /// terminal; an unrelated message gets no hint.
    #[test]
    fn every_execution_limit_refusal_names_its_flag() {
        let refusals = [
            (
                GqlBudgetExceeded {
                    dimension: GqlBudgetDimension::SnapshotRecords,
                    limit: 100_000,
                    observed: 100_001,
                }
                .to_string(),
                "--max-snapshot-records",
            ),
            (
                GqlBudgetExceeded {
                    dimension: GqlBudgetDimension::ResultRows,
                    limit: 1,
                    observed: 2,
                }
                .to_string(),
                "--max-result-rows",
            ),
            (
                GlaLimitExceeded {
                    dimension: GlaLimitDimension::WorkUnits,
                    limit: 10,
                    observed: 11,
                }
                .to_string(),
                "--max-work-units",
            ),
            (
                GlaLimitExceeded {
                    dimension: GlaLimitDimension::ScratchEntries,
                    limit: 10,
                    observed: 11,
                }
                .to_string(),
                "--max-scratch-entries",
            ),
        ];
        for (message, flag) in refusals {
            assert_eq!(budget_flag(&message), Some(flag), "{message}");
            let rendered = super::Failure::query(&message)
                .with_budget_hint(None, 100_000)
                .message;
            assert!(
                rendered.ends_with(&format!(" (raise with {flag})")),
                "{rendered}"
            );
            // A command without the flag (write, remote, ...) is not told to
            // raise it.
            assert_eq!(super::Failure::query(&message).message, message);
            // Nor is a failure that is not a query refusal.
            assert_eq!(
                super::Failure::io(&message)
                    .with_budget_hint(None, 100_000)
                    .message,
                message
            );
        }
        assert_eq!(budget_flag("unknown label Person"), None);
        assert_eq!(
            super::Failure::query("unknown label Person")
                .with_budget_hint(None, 100_000)
                .message,
            "unknown label Person"
        );
    }
}

#[cfg(test)]
mod native_symbol_tests {
    use super::*;

    fn options(extra: &[&str]) -> Result<Options, Failure> {
        let args: Vec<String> = ["--db", "unused", "--key-file", "unused", "INSERT ()"]
            .into_iter()
            .chain(extra.iter().copied())
            .map(str::to_owned)
            .collect();
        parse(&args, "write")
    }

    #[test]
    fn flag_bindings_and_reverse_names_keep_the_complete_native_domain() {
        for ordinal in [0, u64::from(u32::MAX) + 1, u64::MAX] {
            let label = format!("Native={ordinal}");
            let relation = format!("NATIVE={ordinal}");
            let property = format!("wide={ordinal}");
            let raw = ordinal.to_string();
            let opts = options(&[
                "--label",
                &label,
                "--relation",
                &relation,
                "--property",
                &property,
                "--write-relation",
                &raw,
            ])
            .unwrap();
            assert_eq!(opts.coordinate, RelationId(ordinal));
            assert_eq!(
                opts.resolve(GraphSymbolKind::Label, "Native"),
                Some(GraphSymbol::Label(LabelId(ordinal)))
            );
            assert_eq!(
                opts.resolve(GraphSymbolKind::Relation, "NATIVE"),
                Some(GraphSymbol::Relation(RelationId(ordinal)))
            );
            assert_eq!(
                opts.resolve(GraphSymbolKind::Property, "wide"),
                Some(GraphSymbol::Property(PropertyKeyId(ordinal)))
            );
            assert_eq!(
                opts.reverse_label(LabelId(ordinal)).as_deref(),
                Some("Native")
            );
            assert_eq!(
                opts.reverse_relation(RelationId(ordinal)).as_deref(),
                Some("NATIVE")
            );
            let catalog = opts.reverse_catalog().unwrap();
            assert_eq!(
                catalog
                    .properties
                    .get(&PropertyKeyId(ordinal))
                    .map(String::as_str),
                Some("wide")
            );
        }
        let opts = options(&[
            "--label",
            "Low=4294967295",
            "--label",
            "Native=18446744073709551615",
        ])
        .unwrap();
        assert_eq!(opts.labels.len(), 2);
        assert_ne!(opts.labels["Low"], opts.labels["Native"]);
    }

    #[test]
    fn malformed_ordinals_and_duplicate_native_ids_refuse_before_open() {
        for raw in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "0x1",
            "18446744073709551616",
        ] {
            for flag in ["--label", "--relation", "--property", "--write-relation"] {
                let binding = format!("Native={raw}");
                let value = if flag == "--write-relation" {
                    raw
                } else {
                    &binding
                };
                let error = options(&[flag, value])
                    .err()
                    .expect("invalid ordinal must refuse");
                assert_eq!(error.code, 2, "{flag}={raw:?}");
                assert_eq!(error.class, "usage");
            }
        }
        for flag in ["--label", "--relation", "--property"] {
            assert!(
                options(&[
                    flag,
                    "Native=18446744073709551615",
                    flag,
                    "Alias=18446744073709551615"
                ])
                .is_err()
            );
            assert!(options(&[flag, "Native=18446744073709551615", flag, "Native=1"]).is_err());
        }
    }
}

#[cfg(test)]
mod controlled_parameter_tests {
    use super::*;
    use std::convert::Infallible;
    use std::rc::Rc;

    #[test]
    fn controlled_parameter_errors_keep_scalar_and_nested_json_precedence() {
        for (raw, message) in [
            ("int:9223372036854775808", "invalid int parameter"),
            ("uint:18446744073709551616", "invalid uint parameter"),
            ("uint:-1", "invalid uint parameter"),
            ("float:NaN", "a float parameter must be finite"),
            ("float:garbage", "invalid float parameter"),
            ("bytes:0g", "$bytes must be even-length hexadecimal"),
            ("vector:garbage,NaN", "vector: is comma-separated numbers"),
            (
                "vector:NaN,garbage",
                "vector: coordinates must be finite f32",
            ),
            (
                "timestamp:bad,also-bad,zone",
                "timestamp requires nanos,offset,zone,tzdb-oid",
            ),
            ("timestamp:bad,also-bad,zone,oid", "invalid timestamp nanos"),
            ("timestamp:0,bad,zone,oid", "invalid timestamp offset"),
            (
                "timestamp:0,0,zone,oid",
                "tzdb OID requires 64 hexadecimal characters",
            ),
            (
                "json:1",
                "invalid json parameter: expected a JSON array or object",
            ),
            (
                "json:9223372036854775808",
                "invalid json parameter: integer out of range",
            ),
            ("json:[1e999]", "invalid json parameter: float out of range"),
            (
                "json:[1e999,]",
                "invalid json parameter: expected JSON value at 7",
            ),
            (
                r#"json:{"a":1e999,"a":1}"#,
                "invalid json parameter: duplicate JSON object field",
            ),
        ] {
            let ordinary = parameter(raw, None).unwrap_err();
            assert_eq!(ordinary.message, message, "{raw}");
            let mut poll = || Ok::<(), Infallible>(());
            let error =
                parameter_controlled(raw, None, &mut BindingControl::new(&mut poll)).unwrap_err();
            let ControlledError::Invalid(error) = error;
            assert_eq!(
                (
                    error.code,
                    error.class,
                    error.refusal,
                    error.offset,
                    error.message
                ),
                (
                    ordinary.code,
                    ordinary.class,
                    ordinary.refusal,
                    ordinary.offset,
                    ordinary.message
                )
            );
        }
    }

    #[test]
    fn controlled_parameter_values_keep_native_numbers_and_canonical_size_admission() {
        for raw in [
            "int:-9223372036854775808",
            "uint:18446744073709551615",
            "float:-0",
            "float:1.2345678901234567",
            "text:λ\"🦀",
            "bytes:00aBff",
            "vector:0,-0,1e-45",
            "bool:true",
            "null",
            r#"json:[1,{"x":[true,null,"λ"]}]"#,
        ] {
            let mut poll = || Ok::<(), Infallible>(());
            assert_eq!(
                parameter_controlled(raw, None, &mut BindingControl::new(&mut poll)).unwrap(),
                parameter(raw, None).unwrap(),
                "{raw}"
            );
        }
        let long = "0".repeat(binding_control::BINDING_RUN_BYTES + 7) + "1";
        for (prefix, expected) in [
            ("int:", GqlParameterValue::Int64(1)),
            ("uint:", GqlParameterValue::UInt64(1)),
        ] {
            let mut polls = 0;
            let mut poll = || {
                polls += 1;
                Ok::<(), Infallible>(())
            };
            assert_eq!(
                parameter_controlled(
                    &(prefix.to_owned() + &long),
                    None,
                    &mut BindingControl::new(&mut poll)
                )
                .unwrap(),
                expected
            );
            assert!(
                polls >= 2,
                "grant before and after the oversized native conversion"
            );
        }
        for bytes in [32_768, 65_536] {
            let text = "x".repeat(bytes);
            let expected = GqlScalarParameter::new(CanonicalScalar::ucs_basic_text(&text).unwrap());
            let raw = "text:".to_owned() + &text;
            let mut poll = || Ok::<(), Infallible>(());
            let actual = parameter_controlled(&raw, None, &mut BindingControl::new(&mut poll));
            match (expected, actual) {
                (Ok(expected), Ok(GqlParameterValue::Scalar(actual))) => {
                    assert_eq!(actual, expected)
                }
                (Err(expected), Err(ControlledError::Invalid(actual))) => {
                    assert_eq!(actual.message, Failure::invalid_value(expected).message);
                }
                other => panic!("canonical admission changed: {other:?}"),
            }
        }
    }

    #[test]
    fn every_large_json_conversion_grant_returns_the_original_non_send_error() {
        // The document is smaller than one parser run, but conversion has many
        // elements: refusal here proves control reaches the semantic walk.
        let raw = "json:[".to_owned() + &["1"; 257].join(",") + "]";
        let mut polls = 0;
        let mut poll = || {
            polls += 1;
            Ok::<(), Infallible>(())
        };
        parameter_controlled(&raw, None, &mut BindingControl::new(&mut poll)).unwrap();
        assert!(polls >= 4);
        for cancel in 1..=polls {
            let token = Rc::new(cancel);
            let mut seen = 0;
            let mut poll = || {
                seen += 1;
                if seen == cancel {
                    Err(token.clone())
                } else {
                    Ok(())
                }
            };
            let error =
                parameter_controlled(&raw, None, &mut BindingControl::new(&mut poll)).unwrap_err();
            let ControlledError::Interrupted(error) = error else {
                panic!("lost cancellation")
            };
            assert!(Rc::ptr_eq(&error, &token));
            assert_eq!(seen, cancel);
        }
    }
}
