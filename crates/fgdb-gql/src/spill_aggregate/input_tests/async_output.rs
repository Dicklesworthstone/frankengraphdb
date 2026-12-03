//! The exact terminal evaluator may suspend at each reached element operand.
//! These laws compare the same expression with the synchronous evaluator and
//! exercise original refusals and frame ownership independently of storage.

use super::*;
use crate::spill_set::AsyncSpillElementSource;
use crate::{GraphElementMetadata, GraphSetValue as Value, GraphValueFunction};
use fgdb_delta_types::ElementId;
use fgdb_types::CanonicalPropertyValue;
use std::borrow::Borrow;
use std::future::{Future, poll_fn};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn complete<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    // Every test source is immediately ready or yields exactly once per
    // operand. A permanently pending source is polled explicitly instead.
    for _ in 0..256 {
        if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
            return result;
        }
    }
    panic!("the deterministic output source did not finish");
}

#[derive(Default)]
struct Reservations {
    attempts: AtomicUsize,
    live: Arc<AtomicUsize>,
    peak: AtomicUsize,
    fail_at: Option<usize>,
}

struct FrameGuard {
    bytes: usize,
    live: Arc<AtomicUsize>,
}

impl Drop for FrameGuard {
    fn drop(&mut self) {
        let before = self.live.fetch_sub(self.bytes, Ordering::SeqCst);
        assert!(before >= self.bytes);
    }
}

impl Reservations {
    fn reserve(&self, bytes: usize) -> Result<FrameGuard, OutputError> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_at == Some(attempt) {
            return Err(GqlQueryError::Interrupted(10_000 + attempt));
        }
        assert!(bytes > 0);
        let held = self.live.fetch_add(bytes, Ordering::SeqCst) + bytes;
        self.peak.fetch_max(held, Ordering::SeqCst);
        Ok(FrameGuard {
            bytes,
            live: self.live.clone(),
        })
    }
}

struct ReadGuard {
    frames: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        // The pending source future and its property owner must be destroyed
        // before the enclosing expression releases its final physical grant.
        assert!(self.frames.load(Ordering::SeqCst) > 0);
        assert!(self.live.fetch_sub(1, Ordering::SeqCst) > 0);
    }
}

struct Property {
    value: CanonicalPropertyValue,
    _guard: ReadGuard,
}

impl Borrow<CanonicalPropertyValue> for Property {
    fn borrow(&self) -> &CanonicalPropertyValue {
        &self.value
    }
}

struct AwaitedElements {
    reads: Arc<Mutex<Vec<(ElementId, PropertyKeyId)>>>,
    frames: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
    failure: Option<OutputError>,
    pending: bool,
}

impl AwaitedElements {
    fn new(reservations: &Reservations) -> Self {
        Self {
            reads: Arc::new(Mutex::new(Vec::new())),
            frames: reservations.live.clone(),
            live: Arc::new(AtomicUsize::new(0)),
            failure: None,
            pending: false,
        }
    }

    fn count(&self) -> usize {
        self.reads.lock().unwrap().len()
    }

    fn retired(&self) {
        assert_eq!(self.live.load(Ordering::SeqCst), 0);
        assert_eq!(self.frames.load(Ordering::SeqCst), 0);
    }
}

impl AsyncSpillElementSource for AwaitedElements {
    type Error = OutputError;
    type Property = Property;

    async fn element_property(
        &mut self,
        _: ElementId,
        _: PropertyKeyId,
    ) -> Option<Result<Option<Self::Property>, Self::Error>> {
        panic!("exact output bypassed its cumulative effect control");
    }

    async fn element_property_with_control(
        &mut self,
        element: ElementId,
        key: PropertyKeyId,
        control: &mut (impl FnMut(GlaExecutionEvent) -> Result<(), Self::Error> + Send),
    ) -> Option<Result<Option<Self::Property>, Self::Error>> {
        self.reads.lock().unwrap().push((element, key));
        assert!(self.frames.load(Ordering::SeqCst) > 0);
        self.live.fetch_add(1, Ordering::SeqCst);
        let guard = ReadGuard {
            frames: self.frames.clone(),
            live: self.live.clone(),
        };
        if let Err(error) = control(GlaExecutionEvent::Work) {
            return Some(Err(error));
        }
        let mut yielded = false;
        poll_fn(|cx| {
            if self.pending || !yielded {
                yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        if let Err(error) = control(GlaExecutionEvent::Work) {
            return Some(Err(error));
        }
        if let Some(error) = self.failure.take() {
            return Some(Err(error));
        }
        Some(Ok(Some(Property {
            value: CanonicalScalar::Int(7).into(),
            _guard: guard,
        })))
    }
}

fn plan(value: Value, ranked: bool) -> SpillAggregatePlan {
    SpillAggregatePlan::compile_with_element_reads(&output_query(value, ranked)).unwrap()
}

#[test]
fn awaited_output_and_rank_retain_all_native_number_domains_without_replay() {
    let query = output_query(output_property(), true);
    let relation = query.complete_cold_group_relation().unwrap();
    let relational = relation.prepare_spill_output().unwrap();
    // A cold source's explicit reader capability must not widen any ordinary
    // compiler, including a definition whose complete input is already bound.
    assert!(AsyncSpillAggregatePlan::compile(&query).is_err());
    assert!(AsyncSpillAggregatePlan::compile(&relational).is_err());
    assert!(AsyncSpillAggregatePlan::compile_relation(&relation).is_err());
    let plan = plan(output_property(), true);
    let expected = plan
        .definition()
        .project_output_with_rank_with_elements(
            complete_output_group(),
            &mut OutputElements::default(),
            &mut |_| Ok::<_, OutputError>(()),
        )
        .unwrap();
    let definitions = [
        plan.definition().clone(),
        AsyncSpillAggregatePlan::compile_with_cold_element_metadata(&query)
            .unwrap()
            .definition()
            .clone(),
        AsyncSpillAggregatePlan::compile_with_cold_element_metadata(&relational)
            .unwrap()
            .definition()
            .clone(),
        AsyncSpillAggregatePlan::compile_relation_with_cold_element_metadata(&relation)
            .unwrap()
            .definition()
            .clone(),
    ];
    for definition in definitions {
        let reservations = Reservations::default();
        let mut source = AwaitedElements::new(&reservations);
        let actual = complete(
            definition.project_output_with_rank_with_async_elements(
                complete_output_group(),
                &mut source,
                &mut |_| Ok::<_, OutputError>(()),
                &|bytes| reservations.reserve(bytes),
            ),
        )
        .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.0.values()[1], GraphAggregateValue::Count(u64::MAX));
        assert_eq!(
            actual.0.values()[2],
            GraphAggregateValue::Integer(i128::MAX - 7)
        );
        assert_eq!(
            actual.0.values()[3],
            GraphAggregateValue::Average(crate::GraphExactAverage::new(i128::MAX - 12, 3).unwrap())
        );
        assert_eq!(source.count(), 2);
        assert!(reservations.peak.load(Ordering::SeqCst) > 0);
        source.retired();
    }
}

#[test]
fn cold_hidden_rank_preserves_source_refusals_and_pending_drop_ownership() {
    // Visible output contains only exact aggregate cells. The sole graph read
    // belongs to the private rank, after that visible output has been computed.
    let query = output_query(Value::Column(1), true);
    let plan = AsyncSpillAggregatePlan::compile_with_cold_element_metadata(&query).unwrap();
    let reservations = Reservations::default();
    let mut source = AwaitedElements::new(&reservations);
    source.failure = Some(GqlQueryError::Interrupted(91));
    let result = complete(
        plan.definition()
            .project_output_with_rank_with_async_elements(
                complete_output_group(),
                &mut source,
                &mut |_| Ok::<_, OutputError>(()),
                &|bytes| reservations.reserve(bytes),
            ),
    );
    assert!(matches!(result, Err(GqlQueryError::Interrupted(91))));
    assert_eq!(source.count(), 1);
    source.retired();

    for poll in [false, true] {
        let reservations = Reservations::default();
        let mut source = AwaitedElements::new(&reservations);
        source.pending = true;
        let live = source.live.clone();
        let reads = source.reads.clone();
        let mut control = |_| Ok::<_, OutputError>(());
        let reserve = |bytes| reservations.reserve(bytes);
        let mut future = Box::pin(
            plan.definition()
                .project_output_with_rank_with_async_elements(
                    complete_output_group(),
                    &mut source,
                    &mut control,
                    &reserve,
                ),
        );
        if poll {
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(reservations.live.load(Ordering::SeqCst) > 0);
            assert_eq!(live.load(Ordering::SeqCst), 1);
            assert_eq!(reads.lock().unwrap().len(), 1);
        } else {
            assert_eq!(reservations.live.load(Ordering::SeqCst), 0);
            assert_eq!(live.load(Ordering::SeqCst), 0);
            assert!(reads.lock().unwrap().is_empty());
        }
        drop(future);
        source.retired();
    }
}

fn local_property() -> Value {
    Value::MapGet {
        map: Box::new(Value::Local(0)),
        key: "p".into(),
        property: crate::GraphElementKey::Property(P),
    }
}

#[test]
fn awaited_lazy_branches_and_collection_scopes_match_exact_synchronous_values() {
    let lazy = Value::Case {
        arms: vec![(
            Value::Value(GraphValue::Scalar(CanonicalScalar::Bool(false))),
            output_property(),
        )],
        otherwise: Some(Box::new(Value::Column(1))),
    };
    let coalesce = Value::Function {
        function: GraphValueFunction::Coalesce,
        argument: Box::new(Value::List(vec![Value::Column(1), output_property()])),
    };
    let comprehension = Value::Comprehension {
        list: Box::new(Value::List(vec![Value::Column(0), Value::Column(0)])),
        filter: None,
        map: Some(Box::new(local_property())),
    };
    let reduce = Value::Let {
        values: vec![Value::Column(1)],
        body: Box::new(Value::Reduce {
            init: Box::new(Value::Local(0)),
            list: Box::new(Value::List(vec![Value::Column(0), Value::Column(0)])),
            expr: Box::new(Value::Case {
                arms: vec![(
                    Value::Equal {
                        left: Box::new(local_property()),
                        right: Box::new(Value::Value(int(7))),
                    },
                    Value::Local(1),
                )],
                otherwise: Some(Box::new(Value::Value(int(0)))),
            }),
        }),
    };
    for (value, reads) in [(lazy, 0), (coalesce, 0), (comprehension, 2), (reduce, 2)] {
        let plan = plan(value, false);
        let expected = plan
            .definition()
            .project_output_with_rank_with_elements(
                complete_output_group(),
                &mut OutputElements::default(),
                &mut |_| Ok::<_, OutputError>(()),
            )
            .unwrap();
        let reservations = Reservations::default();
        let mut source = AwaitedElements::new(&reservations);
        let actual = complete(
            plan.definition()
                .project_output_with_rank_with_async_elements(
                    complete_output_group(),
                    &mut source,
                    &mut |_| Ok::<_, OutputError>(()),
                    &|bytes| reservations.reserve(bytes),
                ),
        )
        .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(source.count(), reads);
        source.retired();
    }
}

#[test]
fn awaited_source_control_and_every_frame_refusal_keep_original_errors_and_release_owners() {
    let plan = plan(output_property(), true);
    for source_failure in [false, true] {
        let reservations = Reservations::default();
        let mut source = AwaitedElements::new(&reservations);
        source.failure = Some(if source_failure {
            GqlQueryError::Source(GraphAggregateError::Source("cold record unavailable"))
        } else {
            GqlQueryError::Interrupted(91)
        });
        let result = complete(
            plan.definition()
                .project_output_with_rank_with_async_elements(
                    complete_output_group(),
                    &mut source,
                    &mut |_| Ok::<_, OutputError>(()),
                    &|bytes| reservations.reserve(bytes),
                ),
        );
        if source_failure {
            assert!(matches!(
                result,
                Err(GqlQueryError::Source(GraphAggregateError::Source(
                    "cold record unavailable"
                )))
            ));
        } else {
            assert!(matches!(result, Err(GqlQueryError::Interrupted(91))));
        }
        assert_eq!(source.count(), 1);
        source.retired();
    }

    let reservations = Reservations::default();
    let mut source = AwaitedElements::new(&reservations);
    let mut total = 0;
    complete(
        plan.definition()
            .project_output_with_rank_with_async_elements(
                complete_output_group(),
                &mut source,
                &mut |_| {
                    total += 1;
                    Ok::<_, OutputError>(())
                },
                &|bytes| reservations.reserve(bytes),
            ),
    )
    .unwrap();
    let attempts = reservations.attempts.load(Ordering::SeqCst);
    source.retired();
    assert!(total > 0 && attempts > 1);
    for stop in 1..=total {
        let reservations = Reservations::default();
        let mut source = AwaitedElements::new(&reservations);
        let mut seen = 0;
        let result = complete(
            plan.definition()
                .project_output_with_rank_with_async_elements(
                    complete_output_group(),
                    &mut source,
                    &mut |_| {
                        seen += 1;
                        if seen == stop {
                            Err(GqlQueryError::Interrupted(stop))
                        } else {
                            Ok(())
                        }
                    },
                    &|bytes| reservations.reserve(bytes),
                ),
        );
        assert!(matches!(result, Err(GqlQueryError::Interrupted(at)) if at == stop));
        assert_eq!(seen, stop);
        assert!(source.count() <= 2);
        source.retired();
    }
    for stop in 1..=attempts {
        let reservations = Reservations {
            fail_at: Some(stop),
            ..Reservations::default()
        };
        let mut source = AwaitedElements::new(&reservations);
        let result = complete(
            plan.definition()
                .project_output_with_rank_with_async_elements(
                    complete_output_group(),
                    &mut source,
                    &mut |_| Ok::<_, OutputError>(()),
                    &|bytes| reservations.reserve(bytes),
                ),
        );
        assert!(matches!(result, Err(GqlQueryError::Interrupted(at)) if at == 10_000 + stop));
        assert_eq!(reservations.attempts.load(Ordering::SeqCst), stop);
        assert!(source.count() <= 2);
        source.retired();
    }
}

#[test]
fn unpolled_and_suspended_output_drop_retire_source_before_frame_grants() {
    let plan = plan(output_property(), true);
    for poll in [false, true] {
        let reservations = Reservations::default();
        let mut source = AwaitedElements::new(&reservations);
        source.pending = true;
        let live = source.live.clone();
        let reads = source.reads.clone();
        let mut control = |_| Ok::<_, OutputError>(());
        let reserve = |bytes| reservations.reserve(bytes);
        let mut future = Box::pin(
            plan.definition()
                .project_output_with_rank_with_async_elements(
                    complete_output_group(),
                    &mut source,
                    &mut control,
                    &reserve,
                ),
        );
        if poll {
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(reservations.live.load(Ordering::SeqCst) > 0);
            assert_eq!(live.load(Ordering::SeqCst), 1);
            assert_eq!(reads.lock().unwrap().len(), 1);
        } else {
            assert_eq!(reservations.live.load(Ordering::SeqCst), 0);
            assert_eq!(live.load(Ordering::SeqCst), 0);
            assert!(reads.lock().unwrap().is_empty());
        }
        drop(future);
        source.retired();
    }
}

fn metadata(kind: GraphElementMetadata, value: Value) -> Value {
    Value::ElementMetadata {
        kind,
        value: Box::new(value),
        catalog: Some(Arc::new(crate::ReverseSymbolCatalog::new())),
    }
}

#[test]
fn complete_metadata_admission_covers_endpoint_results_and_unreached_branches() {
    for endpoint in [
        GraphElementMetadata::StartNode,
        GraphElementMetadata::EndNode,
    ] {
        for kind in [GraphElementMetadata::Properties, GraphElementMetadata::Keys] {
            let value = metadata(
                kind,
                metadata(endpoint, Value::Value(GraphValue::Edge(EId(7)))),
            );
            assert!(
                plan(value.clone(), false)
                    .definition()
                    .output_requires_complete_element_metadata()
            );
            let lazy = Value::Case {
                arms: vec![(
                    Value::Value(GraphValue::Scalar(CanonicalScalar::Bool(false))),
                    value,
                )],
                otherwise: Some(Box::new(Value::Column(1))),
            };
            assert!(
                plan(lazy, false)
                    .definition()
                    .output_requires_complete_element_metadata()
            );
        }
    }
    for value in [
        output_property(),
        metadata(GraphElementMetadata::Labels, Value::Column(0)),
        metadata(
            GraphElementMetadata::StartNode,
            Value::Value(GraphValue::Edge(EId(7))),
        ),
        metadata(
            GraphElementMetadata::Properties,
            Value::MapLiteral {
                keys: Box::new([]),
                values: Vec::new(),
                guard: None,
            },
        ),
    ] {
        assert!(
            !plan(value, false)
                .definition()
                .output_requires_complete_element_metadata()
        );
    }
}
