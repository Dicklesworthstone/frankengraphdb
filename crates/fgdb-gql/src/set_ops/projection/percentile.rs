//! Exact, cancellable order statistics for native numeric percentiles.
use super::*;
use crate::algebra::OrderableNumber;
use core::cmp::Ordering;
use fgdb_types::CanonicalF64;

fn float(number: &CanonicalScalar) -> CanonicalF64 {
    match number {
        CanonicalScalar::Int(value) => CanonicalF64::from_i64_rounded(*value),
        CanonicalScalar::Float(value) => *value,
        _ => unreachable!("percentile inputs were checked before ranking"),
    }
}

fn compare_numbers(left: &CanonicalScalar, right: &CanonicalScalar) -> Ordering {
    OrderableNumber::scalar(left)
        .expect("checked number")
        .cmp(OrderableNumber::scalar(right).expect("checked number"))
        .then_with(|| left.cmp(right))
}

/// Select one rank or the two neighbors used for interpolation. A three-way
/// partition skips an entire run of equal keys at once. If unfavorable pivots
/// consume three full input passes, the existing fallible in-place heapsort
/// bounds the remaining work. No comparison or partition runs past a refusal.
fn select_ranks<'a, E>(
    mut values: &mut [&'a CanonicalScalar],
    mut lower: usize,
    mut upper: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<(&'a CanonicalScalar, &'a CanonicalScalar), E> {
    debug_assert!(lower <= upper && upper <= lower + 1 && upper < values.len());
    let mut remaining = values.len().saturating_mul(3);
    loop {
        let Some(next) = remaining.checked_sub(values.len()) else {
            super::super::merge::sort(values, control, &mut |a, b, control| {
                control(GlaExecutionEvent::Work)?;
                Ok(compare_numbers(a, b))
            })?;
            return Ok((values[lower], values[upper]));
        };
        remaining = next;
        let pivot = values[values.len() / 2];
        let (mut below, mut at, mut above) = (0, 0, values.len());
        while at < above {
            control(GlaExecutionEvent::Work)?;
            match compare_numbers(values[at], pivot) {
                Ordering::Less => {
                    values.swap(below, at);
                    at += 1;
                    below += 1;
                }
                Ordering::Equal => at += 1,
                Ordering::Greater => {
                    above -= 1;
                    values.swap(at, above);
                }
            }
        }
        if upper < below {
            values = &mut values[..below];
        } else if lower >= above {
            values = &mut values[above..];
            lower -= above;
            upper -= above;
        } else {
            // Adjacent ranks can straddle only one side of this nonempty
            // equal band. Its neighbor is the extreme of that partition.
            if lower < below {
                let mut previous = values[0];
                for &candidate in &values[1..below] {
                    control(GlaExecutionEvent::Work)?;
                    if compare_numbers(candidate, previous).is_gt() {
                        previous = candidate;
                    }
                }
                return Ok((previous, pivot));
            }
            if upper >= above {
                let mut next = values[above];
                for &candidate in &values[above + 1..] {
                    control(GlaExecutionEvent::Work)?;
                    if compare_numbers(candidate, next).is_lt() {
                        next = candidate;
                    }
                }
                return Ok((pivot, next));
            }
            return Ok((pivot, pivot));
        }
    }
}

/// openCypher percentileDisc and percentileCont over `[collected, p]`
/// (fgdb-qbaex). p is checked first: NULL is NULL, and outside [0, 1] or not
/// a number is a typed error whatever was collected. The ranks use exact
/// numeric orderability, equal ones by canonical identity, so the answer never
/// depends on the collection's order; NULL members are skipped and none left
/// is NULL. The index and the interpolation use checked binary64 operations in
/// Neo4j's order.
pub(super) fn percentile<E>(
    discrete: bool,
    argument: &GraphValue,
    column: usize,
    control: &mut impl FnMut(GlaExecutionEvent) -> Result<(), E>,
) -> Result<GraphValue, ProjectionFailure<E>> {
    use crate::GraphIntegerErrorKind as Kind;
    let failure = |kind| ProjectionFailure::Arithmetic {
        column,
        error: GraphIntegerError {
            instruction: 0,
            kind,
        },
    };
    let arithmetic = |_| failure(Kind::Overflow);
    let Some([collected, p]) = argument
        .as_list()
        .and_then(|arguments| <&[GraphValue; 2]>::try_from(arguments).ok())
    else {
        return Err(failure(Kind::IncompatibleOperands));
    };
    let null = GraphValue::Scalar(CanonicalScalar::Null);
    let p = match p {
        GraphValue::Scalar(CanonicalScalar::Null) => {
            control(GlaExecutionEvent::ScratchEntry).map_err(ProjectionFailure::Control)?;
            return Ok(null);
        }
        GraphValue::Scalar(CanonicalScalar::Int(value)) if (0..=1).contains(value) => {
            CanonicalF64::from_i64_rounded(*value)
        }
        GraphValue::Scalar(CanonicalScalar::Float(value)) if (0.0..=1.0).contains(&value.get()) => {
            *value
        }
        GraphValue::Scalar(CanonicalScalar::Int(_) | CanonicalScalar::Float(_)) => {
            return Err(failure(Kind::NumberOutOfRange));
        }
        _ => return Err(failure(Kind::IncompatibleOperands)),
    };
    let Some(members) = list_members(collected, control).map_err(ProjectionFailure::Control)?
    else {
        return Err(failure(Kind::IncompatibleOperands));
    };
    // Endpoints need just one extremum. Interior ranks retain only borrowed
    // numeric cells. NULLs spend work but reserve no entries. Never reserve
    // capacity from the input length before the caller has admitted a cell.
    let endpoint = p.get() == 0.0 || p.get() == 1.0;
    let mut extreme = None;
    let mut numbers = Vec::new();
    for member in members.iter() {
        control(GlaExecutionEvent::Work).map_err(ProjectionFailure::Control)?;
        let number = match member {
            GraphValue::Scalar(CanonicalScalar::Null) => continue,
            GraphValue::Scalar(number @ (CanonicalScalar::Int(_) | CanonicalScalar::Float(_))) => {
                number
            }
            _ => return Err(failure(Kind::IncompatibleOperands)),
        };
        if endpoint {
            if extreme.is_none_or(|old| {
                let ordering = compare_numbers(number, old);
                if p.get() == 0.0 {
                    ordering.is_lt()
                } else {
                    ordering.is_gt()
                }
            }) {
                extreme = Some(number);
            }
        } else {
            control(GlaExecutionEvent::ScratchEntry).map_err(ProjectionFailure::Control)?;
            numbers.push(number);
        }
    }
    control(GlaExecutionEvent::ScratchEntry).map_err(ProjectionFailure::Control)?;
    if endpoint {
        return Ok(extreme.map_or(null, |n| {
            GraphValue::Scalar(if discrete {
                n.clone()
            } else {
                CanonicalScalar::Float(float(n))
            })
        }));
    }
    let Some(last) = numbers.len().checked_sub(1) else {
        return Ok(null);
    };
    // The list bound keeps both counts far inside i64.
    let count = CanonicalF64::from_i64_rounded(numbers.len() as i64);
    if discrete {
        // ceil(p * n) - 1, at least 0; p <= 1 keeps it at most n - 1.
        let position = p
            .checked_mul(count)
            .and_then(CanonicalF64::checked_ceil)
            .and_then(CanonicalF64::checked_to_i64_truncated)
            .map_err(arithmetic)?;
        let index = usize::try_from(position.saturating_sub(1))
            .unwrap_or(0)
            .min(last);
        let (value, _) = select_ranks(&mut numbers, index, index, control)
            .map_err(ProjectionFailure::Control)?;
        return Ok(GraphValue::Scalar(value.clone()));
    }
    // pos = p * (n - 1): v[floor] when floor = ceil or floor = n - 1, else
    // v[floor] * (ceil - pos) + v[ceil] * (pos - floor).
    let position = p
        .checked_mul(CanonicalF64::from_i64_rounded(last as i64))
        .map_err(arithmetic)?;
    let floor = position.checked_floor().map_err(arithmetic)?;
    let ceil = position.checked_ceil().map_err(arithmetic)?;
    let index = |bound: CanonicalF64| {
        bound
            .checked_to_i64_truncated()
            .map(|index| usize::try_from(index).unwrap_or(0).min(last))
            .map_err(arithmetic)
    };
    let (lower, upper) = (index(floor)?, index(ceil)?);
    let (lo, hi) =
        select_ranks(&mut numbers, lower, upper, control).map_err(ProjectionFailure::Control)?;
    let value = if lower == upper {
        float(lo)
    } else {
        let below = ceil
            .checked_sub(position)
            .and_then(|weight| float(lo).checked_mul(weight))
            .map_err(arithmetic)?;
        let above = position
            .checked_sub(floor)
            .and_then(|weight| float(hi).checked_mul(weight))
            .map_err(arithmetic)?;
        below.checked_add(above).map_err(arithmetic)?
    };
    Ok(GraphValue::Scalar(CanonicalScalar::Float(value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_selection_matches_every_sorted_rank_and_adjacent_pair() {
        let mut state = 97_u64;
        for size in [1, 2, 3, 8, 31, 64, 129] {
            let mut values = Vec::new();
            for at in 0..size {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let small = ((state >> 32) % 17) as i64 - 8;
                values.push(match at % 5 {
                    0 => CanonicalScalar::Float(CanonicalF64::from_i64_rounded(small)),
                    1 => CanonicalScalar::Int((1_i64 << 53) + small),
                    2 => CanonicalScalar::Float(CanonicalF64::from_i64_rounded(
                        (1_i64 << 53) + small,
                    )),
                    _ => CanonicalScalar::Int(small),
                });
            }
            let mut sorted: Vec<_> = values.iter().collect();
            sorted.sort_by(|left, right| compare_numbers(left, right));
            for lower in 0..size {
                for upper in lower..=(lower + 1).min(size - 1) {
                    let mut input: Vec<_> = values.iter().collect();
                    let pair =
                        select_ranks(&mut input, lower, upper, &mut |_| Ok::<_, ()>(())).unwrap();
                    assert_eq!(pair, (sorted[lower], sorted[upper]));
                }
            }
        }
    }

    #[test]
    fn percentile_cancels_at_each_selection_event_and_scans_endpoints_with_one_scratch_entry() {
        let members: Vec<_> = (0..96)
            .map(|i| {
                GraphValue::Scalar(if i % 3 == 0 {
                    CanonicalScalar::Null
                } else {
                    CanonicalScalar::Int((37 * i) % 61)
                })
            })
            .collect();
        for (rate, discrete, expected) in [
            (0.0, true, CanonicalScalar::Int(0)),
            (1.0, false, CanonicalScalar::Float(CanonicalF64::new(60.0))),
            (0.5, true, CanonicalScalar::Int(30)),
            (
                0.75,
                false,
                CanonicalScalar::Float(CanonicalF64::new(44.25)),
            ),
        ] {
            let argument = GraphValue::List(
                vec![
                    GraphValue::List(members.clone().into_boxed_slice()),
                    GraphValue::Scalar(CanonicalScalar::Float(CanonicalF64::new(rate))),
                ]
                .into_boxed_slice(),
            );
            let mut events = Vec::new();
            let value = percentile(discrete, &argument, 5, &mut |event| {
                events.push(event);
                Ok::<_, ()>(())
            })
            .unwrap();
            assert_eq!(value, GraphValue::Scalar(expected));
            if rate == 0.0 || rate == 1.0 {
                assert_eq!(
                    events
                        .iter()
                        .filter(|&&event| event == GlaExecutionEvent::ScratchEntry)
                        .count(),
                    1
                );
                assert_eq!(events.len(), members.len() + 1);
            }
            for stop in 0..events.len() {
                let mut seen = 0;
                let refused = percentile(discrete, &argument, 5, &mut |event| {
                    assert_eq!(event, events[seen]);
                    seen += 1;
                    if seen - 1 == stop { Err(stop) } else { Ok(()) }
                });
                assert!(matches!(refused, Err(ProjectionFailure::Control(at)) if at == stop));
                assert_eq!(seen, stop + 1);
            }
        }
    }
}
