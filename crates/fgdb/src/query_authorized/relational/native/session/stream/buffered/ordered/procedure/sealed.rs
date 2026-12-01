//! An explicitly admitted compressed source for fully visible cold analytics.
//! No image, descriptor count or cached graph supplies authority. The original
//! execution admits vertices and raw selected history afresh on every CALL.

use super::*;
use fgdb_prism::{
    FnxCallSpec, FnxSealedReadError, SealedBuildEvent, SealedGraphView, SealedProjectionError,
    SealedProjectionMask, SealedProjectionSpec,
};
use fgdb_strata::tiered::sealed::SealedError;
use std::num::NonZeroUsize;

type Cancel = Box<asupersync::error::Error>;

pub(super) fn eligible(
    scope: &PlannerPredicates,
    call: &FnxCallSpec,
    options: FnxReadOptions,
) -> bool {
    // Capability predicates precede even the choice of an image source.
    // A query selector cannot prove that an authority restriction is absent.
    scope.sees_all_incidence()
        && scope.sees_all_fields()
        && options.selection.relations.single().is_some()
        && call
            .validate_sealed_projection(options.projection.directedness)
            .is_ok()
}

fn failure(error: FnxSealedReadError<BufferedReadError, Cancel>) -> NativeSpoolError {
    let error = crate::buffered_read::buffered_sealed_failure(error);
    authorized(QueryError::Set(
        error.map_source(fgdb_gql::GraphSetExecutionError::Source),
    ))
}

fn seal_error(error: SealedError) -> NativeSpoolError {
    // Preserve physical source and pool failures in their existing domain.
    match error {
        SealedError::BufferedSource(error) => read_error(*error),
        error => failure(FnxSealedReadError::Seal(error)),
    }
}

fn projection_error(error: SealedProjectionError) -> NativeSpoolError {
    match error {
        SealedProjectionError::Guard(error) => match error.downcast::<NativeSpoolError>() {
            Ok(error) => *error,
            Err(error) => failure(FnxSealedReadError::Projection(
                SealedProjectionError::Guard(error),
            )),
        },
        error => failure(FnxSealedReadError::Projection(error)),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn project<V: Vfs + Clone, C: FnMut() -> u64 + Send>(
    view: &mut BufferedReadView<V>,
    cx: &QueryCx,
    at: CommitSeq,
    call: &FnxCallSpec,
    options: FnxReadOptions,
    scope: &PlannerPredicates,
    execution: &Shared<'_, C>,
    usage: &mut AdmissionUsage,
    policy: GqlQueryPolicy,
    limits: crate::BufferedSealedAnalyticsLimits,
) -> Result<SealedGraphView> {
    execution.borrow_mut().poll_fresh().map_err(authorized)?;
    if !eligible(scope, call, options) {
        return Err(NativeSpoolError::IncompleteCursor);
    }
    let relation = options
        .selection
        .relations
        .single()
        .ok_or(NativeSpoolError::IncompleteCursor)?;
    let mut meter = SourceMeter {
        execution,
        usage,
        policy,
        limits: options.source_limits,
        work: 0,
        scratch: 0,
    };
    let mut staged_bytes = 0;
    // This is the same historical vertex visitor as the decoded route. All
    // visible identities, including isolates and query-excluded labels, spend
    // their signed node allowance before the user projection selects IDs.
    let vertices =
        select_vertices(view, cx, at, options, scope, &mut meter, &mut staged_bytes).await?;
    let partition = view
        .partition_mut()
        .seal_relation_with_source_admission(
            cx,
            at,
            relation,
            limits.sealing,
            limits.max_source_incidences,
            |records| {
                // Descriptor admission supplies the complete selected RAW
                // history, before image reuse, payload faults or compaction.
                // It is visible only because the full scope proof above held.
                for _ in 0..records {
                    execution.borrow_mut().poll_fresh().map_err(authorized)?;
                    meter.work()?;
                    meter.record()?;
                }
                Ok(())
            },
            seal_error,
        )
        .await?;
    view.check_sealed_source(&partition, at).map_err(failure)?;
    // Construction has bounded cooperative quanta; scheduling events poll
    // fresh authority without charging an extra logical source work unit.
    // Sealing and kernel calls retain their existing bounded synchronous parts.
    SealedGraphView::build_cooperative_with_events(
        cx,
        &partition,
        &vertices,
        SealedProjectionSpec {
            as_of: at,
            selection: options.selection,
            projection: options.projection,
        },
        SealedProjectionMask::UNMASKED,
        options.projection_limits,
        NonZeroUsize::new(1024).expect("nonzero construction quantum"),
        asupersync::runtime::yield_now::yield_now,
        |event| {
            let result = (|| {
                execution.borrow_mut().poll_fresh().map_err(authorized)?;
                if event == SealedBuildEvent::Work {
                    meter.builder_checkpoint()?;
                }
                Ok(())
            })();
            result.map_err(|error: NativeSpoolError| SealedProjectionError::Guard(Box::new(error)))
        },
    )
    .await
    .map_err(projection_error)
}
