//! Cold graph output retains the native execution through hydration and
//! conversion. The existing Bolt encoder owns all graph representation laws.

use super::*;
use crate::execute::buffered::{CopyAllowance, GraphCollection, GraphCollector};
use asupersync::fs::UnixVfs;
use fgdb_delta_types::ElementId;
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{GraphElementMetadata, ReverseSymbolCatalog};
use fgdb_types::{EId, QueryCx, VId};
use std::cell::RefCell;
use std::collections::BTreeSet;

pub(in crate::bolt) struct Collector<'a> {
    pub(in crate::bolt) database: &'a str,
    pub(in crate::bolt) max_frame_len: usize,
    pub(in crate::bolt) qid: Option<i64>,
}

pub(in crate::bolt) struct Output {
    pub(in crate::bolt) rows: VecDeque<Vec<Value>>,
    pub(in crate::bolt) metadata: Map,
    pub(in crate::bolt) retained_bytes: usize,
}

fn unavailable() -> Refusal {
    Refusal::new(
        ErrorCode::Execution,
        "graph value is unavailable in the authorized cold source",
    )
}

fn kind_key(kind: GraphElementMetadata) -> u8 {
    match kind {
        GraphElementMetadata::Labels => 0,
        GraphElementMetadata::Type => 1,
        GraphElementMetadata::Properties => 2,
        GraphElementMetadata::Keys => 3,
        GraphElementMetadata::StartNode => 4,
        GraphElementMetadata::EndNode => 5,
    }
}

fn element_key(element: ElementId) -> (bool, u128) {
    match element {
        ElementId::Vertex(id) => (false, id.0),
        ElementId::Edge(id) => (true, id.0),
    }
}

fn identities(
    cell: &WireValue,
    depth: usize,
    visit: &mut dyn FnMut(Option<(bool, u128)>) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    visit(None)?;
    if depth > fgdb_bolt::packstream::MAX_DEPTH {
        return Err(output_budget());
    }
    match cell {
        WireValue::Vertex(id) => visit(Some((false, *id)))?,
        WireValue::Edge(id) => visit(Some((true, *id)))?,
        WireValue::Vertices(ids) => {
            for &id in ids {
                visit(Some((false, id)))?;
            }
        }
        WireValue::Edges(ids) => {
            for &id in ids {
                visit(Some((true, id)))?;
            }
        }
        WireValue::Path { start, steps } => {
            visit(Some((false, *start)))?;
            for &(edge, next) in steps {
                visit(Some((true, edge)))?;
                visit(Some((false, next)))?;
            }
        }
        WireValue::List(cells) => {
            for cell in cells {
                identities(cell, depth + 1, visit)?;
            }
        }
        WireValue::Map(entries) => {
            for (_, cell) in entries {
                identities(cell, depth + 1, visit)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl GraphCollector for Collector<'_> {
    type Output = Output;

    fn collect<'out, 'native: 'out>(
        self,
        query: &'out QueryCx,
        generation: &'out Generation,
        columns: Vec<String>,
        rows: Vec<Vec<WireValue>>,
        copies: &'out mut CopyAllowance,
        native: &'out mut fgdb::AuthorizedBufferedGraphOutput<'native, UnixVfs>,
    ) -> Result<GraphCollection<'out, Output>, Refusal>
    where
        Self: 'out,
    {
        let pool = copies.memory_pool();
        let future = async move {
            let bytes = buffered_copy_bytes(&columns, &rows, self.database, &mut |units| {
                generation.check().map_err(Refusal::from)?;
                native
                    .reserve_output_work(units)
                    .map_err(crate::execute::ordered::spool_refusal)
            })?;
            copies.reserve(query, bytes)?;

            let mut requested = BTreeSet::new();
            let mut visit = |element: Option<(bool, u128)>| {
                let Some((edge, id)) = element else {
                    // Extracting identities is another traversal, including
                    // scalar-only trees. It must keep work and control live.
                    return native
                        .reserve_output_work(1)
                        .map_err(crate::execute::ordered::spool_refusal);
                };
                native
                    .reserve_output_work(u64::from(requested.len().max(1).ilog2()) + 2)
                    .map_err(crate::execute::ordered::spool_refusal)?;
                if !requested.contains(&(edge, id)) {
                    // B-tree node capacity, including a sparsely filled root.
                    copies.reserve(query, 4096)?;
                    requested.insert((edge, id));
                }
                Ok(())
            };
            for row in &rows {
                for cell in row {
                    identities(cell, 2, &mut visit)?;
                }
            }
            // These charged native values are retained through every adapter
            // copy. No later callback consults a resident graph or new permit.
            let mut hydrated =
                BTreeMap::<(bool, u128, u8), fgdb::BufferedQueryRow<GraphValue>>::new();
            for (edge, id) in requested {
                let element = if edge {
                    ElementId::Edge(EId(id))
                } else {
                    ElementId::Vertex(VId(id))
                };
                let kinds: &[GraphElementMetadata] = if edge {
                    &[
                        GraphElementMetadata::Type,
                        GraphElementMetadata::Properties,
                        GraphElementMetadata::StartNode,
                        GraphElementMetadata::EndNode,
                    ]
                } else {
                    &[
                        GraphElementMetadata::Labels,
                        GraphElementMetadata::Properties,
                    ]
                };
                for &kind in kinds {
                    native
                        .reserve_output_work(u64::from(hydrated.len().max(1).ilog2()) + 2)
                        .map_err(crate::execute::ordered::spool_refusal)?;
                    copies.reserve(query, 4096)?;
                    let value = native
                        .metadata(element, kind)
                        .await
                        .map_err(crate::execute::ordered::spool_refusal)?
                        .ok_or_else(unavailable)?;
                    generation.check().map_err(Refusal::from)?;
                    hydrated.insert((edge, id, kind_key(kind)), value);
                }
            }

            // Both synchronous encoder callbacks debit the same affine native
            // owner. No RefCell borrow crosses a callback or an await.
            let native = RefCell::new(native);
            let mut work = |units| {
                generation.check().map_err(Refusal::from)?;
                native
                    .borrow_mut()
                    .reserve_output_work(units)
                    .map_err(crate::execute::ordered::spool_refusal)
            };
            let mut metadata = |element, kind, _: &ReverseSymbolCatalog| {
                let (edge, id) = element_key(element);
                let value = hydrated
                    .get(&(edge, id, kind_key(kind)))
                    .ok_or_else(unavailable)?;
                copies.graph_with_work(
                    query,
                    core::slice::from_ref(value.as_ref()),
                    &mut |units| {
                        native
                            .borrow_mut()
                            .reserve_output_work(units)
                            .map_err(crate::execute::ordered::spool_refusal)
                    },
                )?;
                Ok(Some(value.as_ref().clone()))
            };
            let (rows, retained_bytes) = collect_graph_output(
                rows,
                self.max_frame_len,
                &mut work,
                &mut metadata,
                &ReverseSymbolCatalog::default(),
            )?;
            let mut metadata = vec![
                (
                    "fields".to_owned(),
                    Value::List(columns.into_iter().map(Value::String).collect()),
                ),
                ("t_first".to_owned(), Value::Int(0)),
            ];
            if let Some(qid) = self.qid {
                metadata.push(("qid".to_owned(), Value::Int(qid)));
            }
            let (metadata, _) = admit_metadata(metadata, self.max_frame_len, &mut work)?;
            work(0)?;
            Ok(Output {
                rows,
                metadata,
                retained_bytes,
            })
        };
        GraphCollection::new(query, &pool, future)
    }
}
