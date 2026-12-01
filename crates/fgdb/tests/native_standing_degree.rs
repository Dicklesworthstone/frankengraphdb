//! Degree subscriptions preserve the eager FnX contract across graph changes.
use asupersync::lab::run_async_under_lab;
use fgdb::{
    Database, DatabaseKeys, MemVfs, PreparedNativeRead, QueryResult, QueryValue, WriteBatch,
};
use fgdb_delta_types::{LabelId, PropertyKeyId, RelationId};
use fgdb_gql::algebra::GraphValue;
use fgdb_gql::{GqlParameters, GqlQueryPolicy, GraphSymbol, GraphSymbolKind};
use fgdb_types::{
    CanonicalF64, CanonicalScalar, DatabaseSecurityNamespaceId, EId, PurposeContexts, VId,
};
use std::collections::BTreeSet;

fn policy() -> GqlQueryPolicy {
    GqlQueryPolicy::new(100_000, 100_000, 10_000_000, 10_000_000)
}

fn symbols(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
    match (kind, name) {
        (GraphSymbolKind::Label, "L") => Some(GraphSymbol::Label(LabelId(1))),
        (GraphSymbolKind::Label, "R") => Some(GraphSymbol::Label(LabelId(2))),
        (GraphSymbolKind::Relation, "R") => Some(GraphSymbol::Relation(RelationId(1))),
        (GraphSymbolKind::Relation, "S") => Some(GraphSymbol::Relation(RelationId(2))),
        _ => None,
    }
}

// Deliberately count graph identities here, independently of the maintained
// row groups, semijoins, and Prism's adjacency representation.
fn oracle(
    db: &Database<MemVfs>,
    metric: &str,
    direction: &str,
    loops: &str,
    selected: bool,
) -> QueryResult {
    let vertices: BTreeSet<_> = db
        .vertices()
        .unwrap()
        .iter()
        .filter(|vertex| {
            !selected
                || vertex
                    .labels
                    .iter()
                    .any(|label| [LabelId(1), LabelId(2)].contains(label))
        })
        .map(|vertex| vertex.vid)
        .collect();
    let pairs: BTreeSet<_> = db
        .edges()
        .unwrap()
        .iter()
        .map(|edge| &edge.entry)
        .filter(|edge| {
            (!selected || [RelationId(1), RelationId(2)].contains(&edge.relation))
                && (loops == "keep" || edge.src != edge.dst)
                && vertices.contains(&edge.src)
                && vertices.contains(&edge.dst)
        })
        .map(|edge| {
            if direction == "reversed" {
                (edge.dst, edge.src)
            } else {
                (edge.src, edge.dst)
            }
        })
        .collect();
    let rows = vertices
        .iter()
        .map(|&vertex| {
            let degree = if direction == "undirected" {
                pairs
                    .iter()
                    .filter_map(|&(from, to)| {
                        if from == vertex {
                            Some(to)
                        } else if to == vertex {
                            Some(from)
                        } else {
                            None
                        }
                    })
                    .collect::<BTreeSet<_>>()
                    .len()
            } else {
                let incoming = pairs.iter().filter(|(_, to)| *to == vertex).count();
                let outgoing = pairs.iter().filter(|(from, _)| *from == vertex).count();
                match metric {
                    "in_degree_centrality" => incoming,
                    "out_degree_centrality" => outgoing,
                    "degree_centrality" => incoming + outgoing,
                    _ => unreachable!(),
                }
            };
            let score = if vertices.len() == 1 {
                1.0
            } else if metric == "degree_centrality" {
                degree as f64 * (1.0 / (vertices.len() - 1) as f64)
            } else {
                degree as f64 / (vertices.len() - 1) as f64
            };
            vec![
                QueryValue::Value(GraphValue::Vertex(vertex)),
                QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Float(
                    CanonicalF64::new(score),
                ))),
            ]
        })
        .collect();
    QueryResult::Rows {
        columns: vec!["node".into(), "value".into()],
        rows,
    }
}

#[test]
fn degree_subscriptions_follow_incidence_denominators_support_and_rebuilds() {
    let ((), report) = run_async_under_lab(0x6e73_7307, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let keys = DatabaseKeys::new(
            [0x51; 32],
            DatabaseSecurityNamespaceId([0x52; 32]),
            [0x53; 32],
        );
        let mut db = Database::open_memory(&commit, keys).await.unwrap();
        let params = GqlParameters::new();
        for metric in ["in_degree_centrality", "out_degree_centrality"] {
            let text = format!(
                "CALL fnx.{metric}({{direction:'undirected',parallel:'collapse',self_loops:'drop'}}) \
                 YIELD vertex,score"
            );
            assert!(
                db.register_standing_native(&cx, &text, &params, symbols, policy())
                    .is_err()
            );
        }
        // Private incidence and joins exceed the nine public
        // vertices. A result-row limit must only constrain the delivered rows.
        let allowance = GqlQueryPolicy::new(100_000, 9, 10_000_000, 10_000_000);
        let profiles = [
            ("degree_centrality", "undirected", "drop"),
            ("degree_centrality", "directed", "drop"),
            ("degree_centrality", "reversed", "drop"),
            ("in_degree_centrality", "directed", "drop"),
            ("in_degree_centrality", "reversed", "drop"),
            ("in_degree_centrality", "directed", "keep"),
            ("out_degree_centrality", "directed", "drop"),
            ("out_degree_centrality", "reversed", "drop"),
            ("out_degree_centrality", "directed", "keep"),
        ];
        let mut handles = Vec::new();
        for (metric, direction, loops) in profiles {
            for selected in [false, true] {
                let selection = if selected {
                    "labels:['R','L','R'],relations:['S','R','S'],"
                } else {
                    ""
                };
                let text = format!(
                    "CALL fnx.{metric}({{{selection}direction:'{direction}',parallel:'collapse',self_loops:'{loops}'}}) \
                     YIELD vertex AS node,score AS value RETURN node,value"
                );
                let prepared = PreparedNativeRead::prepare(&text, &params, symbols).unwrap();
                let (reserved, _) = prepared.subscription_footprint(&cx, &params).unwrap();
                let handle = prepared
                    .register_standing(&mut db, &cx, &params, allowance)
                    .unwrap();
                let nodes = db.standing_query_node_stats(&cx, &handle).unwrap().count() as u64;
                assert_eq!(
                    reserved,
                    nodes + 1,
                    "only the optional terminal window is extra: {text}"
                );
                let (_, delivered) = db.standing_native_bag(&cx, &handle, policy()).unwrap();
                assert!(delivered.is_empty());
                handles.push((metric, direction, loops, selected, text, handle, delivered));
            }
        }
        let mut after = db.frontier().unwrap();
        for tick in 0..15 {
            let relation = match tick {
                3 | 6 => RelationId(2),
                7 => RelationId(3),
                _ => RelationId(1),
            };
            let mut change = WriteBatch::new(relation);
            match tick {
                0 => {
                    change.create_vertex(VId(1), vec![LabelId(1)], vec![]);
                }
                1 => {
                    change.create_vertex(VId(2), vec![LabelId(2)], vec![]);
                    for (id, from, to) in [(1, 1, 2), (2, 2, 1), (3, 1, 2), (4, 1, 1)] {
                        change.add_edge(EId(id), VId(from), VId(to), vec![]);
                    }
                }
                2 => {
                    for id in 3..=7 {
                        change.create_vertex(VId(id), vec![LabelId(1)], vec![]);
                    }
                    // Five outgoing neighbors among seven vertices exercises
                    // the distinct rounding of 5*(1/6) versus 5/6 exactly.
                    for (id, from, to) in [
                        (5, 1, 3),
                        (6, 1, 4),
                        (7, 1, 5),
                        (8, 1, 6),
                        (9, 7, 1),
                        (10, 7, 7),
                    ] {
                        change.add_edge(EId(id), VId(from), VId(to), vec![]);
                    }
                }
                3 => {
                    change.add_edge(EId(20), VId(1), VId(2), vec![]);
                    change.add_edge(EId(21), VId(2), VId(3), vec![]);
                }
                4 => {
                    change.set_vertex_property(
                        VId(1),
                        PropertyKeyId(1),
                        Some(CanonicalScalar::Int(99)),
                    );
                }
                5 => {
                    change.delete_edge(EId(3));
                }
                6 => {
                    change.delete_edge(EId(20));
                }
                7 => {
                    change.create_vertex(VId(9), vec![LabelId(3)], vec![]);
                    change.add_edge(EId(30), VId(1), VId(9), vec![]);
                    change.add_edge(EId(31), VId(9), VId(2), vec![]);
                }
                8 => {
                    change.create_vertex(VId(8), vec![LabelId(2)], vec![]);
                }
                9 => {
                    change.delete_edge(EId(1));
                }
                10 => {
                    change.set_vertex_label(VId(2), LabelId(2), false);
                    change.set_vertex_label(VId(2), LabelId(1), true);
                }
                11 => {
                    change.set_vertex_label(VId(7), LabelId(1), false);
                    // Both stored orientations cross the selected endpoint
                    // boundary on an allowed relation in this same tick.
                    change.add_edge(EId(35), VId(1), VId(7), vec![]);
                }
                12 => {
                    change.delete_vertex(VId(3));
                }
                13 => {
                    for id in [2, 4, 5, 6, 7, 8, 9] {
                        change.delete_vertex(VId(id));
                    }
                }
                _ => {
                    change.delete_vertex(VId(1));
                }
            }
            let at = db.write(&commit, change).await.unwrap();
            for (metric, direction, loops, selected, text, handle, delivered) in &mut handles {
                let expected = oracle(&db, metric, direction, loops, *selected);
                let current = db.standing_native_query(&cx, handle, policy()).unwrap();
                assert_eq!(current, (at, expected), "{text}, tick {tick}");
                assert_eq!(
                    current.1,
                    db.query(&cx, text, &params, symbols, policy()).unwrap(),
                    "fresh Prism: {text}, tick {tick}"
                );
                let (frontier, delta) = db
                    .standing_native_delta(&cx, handle, after, policy())
                    .unwrap();
                assert_eq!(frontier, at);
                if matches!(tick, 4 | 5 | 6 | 10) || (tick == 7 && *selected) {
                    assert!(delta.is_empty(), "unchanged topology: {text}, tick {tick}");
                }
                delivered
                    .integrate(&delta, fgdb_delta_types::LimbLimit::new(4), &mut |_| {
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                let (_, current) = db.standing_native_bag(&cx, handle, policy()).unwrap();
                assert_eq!(&*delivered, &current, "signed delta: {text}, tick {tick}");
                if matches!(tick, 2 | 8 | 14) {
                    db.rebuild_standing_query(&cx, handle, allowance).unwrap();
                    assert_eq!(
                        db.standing_native_bag(&cx, handle, policy()).unwrap().1,
                        current,
                        "shared sources after rebuild: {text}, tick {tick}"
                    );
                }
            }
            after = at;
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}

#[test]
fn degree_subscriptions_accept_all_sixteen_labels_and_relations() {
    fn resolve(kind: GraphSymbolKind, name: &str) -> Option<GraphSymbol> {
        match kind {
            GraphSymbolKind::Label => name
                .strip_prefix('L')?
                .parse()
                .ok()
                .map(|id| GraphSymbol::Label(LabelId(id))),
            GraphSymbolKind::Relation => name
                .strip_prefix('R')?
                .parse()
                .ok()
                .map(|id| GraphSymbol::Relation(RelationId(id))),
            _ => None,
        }
    }
    let ((), report) = run_async_under_lab(0x6e73_7308, |root| async move {
        let contexts = PurposeContexts::narrow_runtime_root(&root);
        let cx = contexts.query();
        let commit = contexts.commit();
        let keys = DatabaseKeys::new(
            [0x51; 32],
            DatabaseSecurityNamespaceId([0x52; 32]),
            [0x53; 32],
        );
        let mut db = Database::open_memory(&commit, keys).await.unwrap();
        let mut seed = WriteBatch::new(RelationId(1));
        for id in 1..=17 {
            seed.create_vertex(VId(u128::from(id)), vec![LabelId(id)], vec![]);
        }
        db.write(&commit, seed).await.unwrap();
        for relation in 1..=16 {
            let mut edges = WriteBatch::new(RelationId(relation));
            edges.add_edge(EId(u128::from(relation)), VId(1), VId(2), vec![]);
            if relation == 16 {
                edges.add_edge(EId(32), VId(2), VId(3), vec![]);
            }
            db.write(&commit, edges).await.unwrap();
        }
        let mut outside = WriteBatch::new(RelationId(17));
        outside.add_edge(EId(33), VId(1), VId(17), vec![]);
        outside.add_edge(EId(34), VId(17), VId(3), vec![]);
        db.write(&commit, outside).await.unwrap();
        let names = |prefix| {
            (1..=16)
                .map(|id| format!("'{prefix}{id}'"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let params = GqlParameters::new();
        let mut handles = Vec::new();
        for (metric, direction) in [
            ("degree_centrality", "undirected"),
            ("degree_centrality", "directed"),
            ("in_degree_centrality", "directed"),
            ("out_degree_centrality", "directed"),
        ] {
            let text = format!(
                "CALL fnx.{metric}({{labels:[{}],relations:[{}],direction:'{direction}',parallel:'collapse',self_loops:'drop'}}) \
                 YIELD vertex AS node,score AS value RETURN node,value",
                names('L'),
                names('R')
            );
            let prepared = PreparedNativeRead::prepare(&text, &params, resolve).unwrap();
            let reserved = prepared.subscription_footprint(&cx, &params).unwrap().0;
            let handle = prepared
                .register_standing(&mut db, &cx, &params, policy())
                .unwrap();
            assert_eq!(
                reserved,
                db.standing_query_node_stats(&cx, &handle).unwrap().count() as u64 + 1
            );
            handles.push((metric, text, handle));
        }
        for tick in 0..2 {
            if tick == 1 {
                let mut hide = WriteBatch::new(RelationId(1));
                hide.set_vertex_label(VId(3), LabelId(3), false);
                db.write(&commit, hide).await.unwrap();
            }
            for (metric, text, handle) in &handles {
                let denominator = if tick == 0 { 15.0 } else { 14.0 };
                let rows = (1..=16_u128)
                    .filter(|&id| tick == 0 || id != 3)
                    .map(|id| {
                        let degree = match (*metric, tick, id) {
                            ("degree_centrality", 0, 2) => 2,
                            ("degree_centrality", 0, 1 | 3) | ("degree_centrality", 1, 1 | 2) => 1,
                            ("in_degree_centrality", 0, 2 | 3) | ("in_degree_centrality", 1, 2) => {
                                1
                            }
                            ("out_degree_centrality", 0, 1 | 2)
                            | ("out_degree_centrality", 1, 1) => 1,
                            _ => 0,
                        };
                        let score = if *metric == "degree_centrality" {
                            degree as f64 * (1.0 / denominator)
                        } else {
                            degree as f64 / denominator
                        };
                        vec![
                            QueryValue::Value(GraphValue::Vertex(VId(id))),
                            QueryValue::Value(GraphValue::Scalar(CanonicalScalar::Float(
                                CanonicalF64::new(score),
                            ))),
                        ]
                    })
                    .collect();
                let expected = QueryResult::Rows {
                    columns: vec!["node".into(), "value".into()],
                    rows,
                };
                assert_eq!(
                    db.standing_native_query(&cx, handle, policy()).unwrap().1,
                    expected,
                    "{text}, tick {tick}"
                );
                assert_eq!(
                    db.query(&cx, text, &params, resolve, policy()).unwrap(),
                    expected,
                    "fresh Prism: {text}, tick {tick}"
                );
                db.rebuild_standing_query(&cx, handle, policy()).unwrap();
                assert_eq!(
                    db.standing_native_query(&cx, handle, policy()).unwrap().1,
                    expected
                );
            }
        }
    });
    assert!(report.lab_test_passed(), "{report:?}");
}
