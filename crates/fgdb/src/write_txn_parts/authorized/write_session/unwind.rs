//! Retained source contracts for prepared vertex and relationship MERGE.
//! Source admission is independent of graph execution, but shares its permit.

use super::{
    Error, Execution, Fault, GqlParameters, QueryCx, WriteTxnError, admission, checkpoint,
};
use fgdb_gql::GqlParameterType;
use fgdb_gql::unwind_write::{
    GraphUnwindBindError, GraphUnwindBindEvent, GraphUnwindInputAdmission, GraphUnwindWriteError,
    GraphUnwindWriteText,
};
use fgdb_types::CanonicalScalarKind;
use fgdb_warden::PlannerPredicates;

// The ordinary chain classifier always runs first. In particular, computed
// pattern maps keep their native owner, and MATCH mutations retain their frozen
// selections. This parsed candidate must also pass the bound native shape gate.
#[allow(clippy::result_large_err)]
pub(super) fn candidate<Clock: FnMut() -> u64>(
    cx: &QueryCx,
    execution: &mut Execution<'_, '_, Clock>,
    text: &str,
) -> Result<Option<GraphUnwindWriteText>, Fault> {
    let parsed = GraphUnwindWriteText::parse_if_supported(text);
    checkpoint(cx, execution).map_err(admission)?;
    Ok(parsed
        .map_err(Fault::UnwindBinding)?
        .filter(|source| source.prepared_merge_profile().is_some()))
}

#[allow(clippy::result_large_err)]
pub(super) fn require_read(scope: &PlannerPredicates) -> Result<(), Fault> {
    if scope.rights().can_read() {
        Ok(())
    } else {
        Err(admission(WriteTxnError::Authorization(
            Error::PermissionDenied,
        )))
    }
}

// A NULL source does not establish a scalar parameter contract. Its actual
// selectors determine List or Map without altering the representative value.
// Other parameters retain ordinary inference, including all scalar globals.
#[allow(clippy::result_large_err)]
pub(super) fn declarations<'p, Clock: FnMut() -> u64>(
    cx: &QueryCx,
    execution: &mut Execution<'_, '_, Clock>,
    source: &GraphUnwindWriteText,
    params: &'p GqlParameters,
) -> Result<Vec<(&'p str, GqlParameterType)>, Fault> {
    let mut declarations = Vec::new();
    for (name, mut kind) in params.parameter_types() {
        checkpoint(cx, execution).map_err(admission)?;
        if kind == GqlParameterType::Scalar(CanonicalScalarKind::Null) {
            let mut structural = None;
            for role in source.source_parameters() {
                execution.work(1).map_err(admission)?;
                if role.name == name {
                    if structural.is_some_and(|prior| prior != role.parameter_type) {
                        return Err(Fault::UnwindBinding(GraphUnwindWriteError::SourceParameter));
                    }
                    structural = Some(role.parameter_type);
                }
            }
            if let Some(structural) = structural {
                kind = structural;
            }
        }
        if matches!(
            kind,
            GqlParameterType::Scalar(_) | GqlParameterType::List | GqlParameterType::Map
        ) {
            declarations.push((name, kind));
        }
    }
    Ok(declarations)
}

#[allow(clippy::result_large_err)]
fn result<T, Clock: FnMut() -> u64>(
    cx: &QueryCx,
    execution: &mut Execution<'_, '_, Clock>,
    result: Result<T, GraphUnwindBindError<WriteTxnError>>,
) -> Result<T, Fault> {
    match result {
        Ok(value) => Ok(value),
        Err(GraphUnwindBindError::Binding(error)) => {
            checkpoint(cx, execution).map_err(admission)?;
            Err(Fault::UnwindBinding(error))
        }
        // Never replace the first budget, cancellation or expiry refusal with
        // a second poll's ExecutionStopped error.
        Err(GraphUnwindBindError::Interrupted(error)) => Err(admission(error)),
    }
}

#[allow(clippy::result_large_err)]
pub(super) fn admit<Clock: FnMut() -> u64>(
    source: &GraphUnwindWriteText,
    cx: &QueryCx,
    execution: &mut Execution<'_, '_, Clock>,
    scope: &PlannerPredicates,
    params: &GqlParameters,
    limit: usize,
) -> Result<GraphUnwindInputAdmission, Fault> {
    require_read(scope)?;
    let admitted = source.admit_input_controlled(params, limit, |event| {
        cx.checkpoint().map_err(WriteTxnError::Interrupted)?;
        match event {
            GraphUnwindBindEvent::Work(units) => execution.work(units),
            GraphUnwindBindEvent::Definition(_) => execution.checkpoint(),
        }
    });
    result(cx, execution, admitted)
}

// A retained bound batch owns this value-free total. Reuse checks its host cap
// without rebinding source values; graph work and effects are re-admitted by the
// ordinary chain owner under the invocation's fresh signed permit.
#[allow(clippy::result_large_err)]
pub(super) fn accumulate<Clock: FnMut() -> u64>(
    total: &mut GraphUnwindInputAdmission,
    next: GraphUnwindInputAdmission,
    cx: &QueryCx,
    execution: &mut Execution<'_, '_, Clock>,
    limit: usize,
) -> Result<(), Fault> {
    let accumulated = total.accumulate_controlled(next, limit, |event| {
        cx.checkpoint().map_err(WriteTxnError::Interrupted)?;
        match event {
            GraphUnwindBindEvent::Work(units) => execution.work(units),
            GraphUnwindBindEvent::Definition(_) => execution.checkpoint(),
        }
    });
    result(cx, execution, accumulated)
}
