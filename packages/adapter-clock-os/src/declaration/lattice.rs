//! Join-semilattice minimum [`ClockAuthorityScope`] computation over accepted [`ClockRequestForm`] sets for [`super`].

use std::collections::BTreeSet;

use clock_port::declaration::{ClockAuthorityScope, ClockOperationKind, ClockRequestForm};

const fn minimum_scope_for_operation(operation: ClockOperationKind) -> ClockAuthorityScope {
    match operation {
        ClockOperationKind::WallClockSample => ClockAuthorityScope::WallClockReadOnly,
        ClockOperationKind::MonotonicSample => ClockAuthorityScope::MonotonicReadOnly,
        ClockOperationKind::FreshnessWindowCheck => ClockAuthorityScope::WallAndMonotonicReadOnly,
        ClockOperationKind::RetryBackoffWait => ClockAuthorityScope::MonotonicReadAndWait,
    }
}

const fn join_authority_scopes(
    left: ClockAuthorityScope,
    right: ClockAuthorityScope,
) -> ClockAuthorityScope {
    match (left, right) {
        (ClockAuthorityScope::WallClockReadOnly, ClockAuthorityScope::WallClockReadOnly) => {
            ClockAuthorityScope::WallClockReadOnly
        }
        (ClockAuthorityScope::MonotonicReadOnly, ClockAuthorityScope::MonotonicReadOnly) => {
            ClockAuthorityScope::MonotonicReadOnly
        }
        (
            ClockAuthorityScope::WallClockReadOnly,
            ClockAuthorityScope::MonotonicReadOnly | ClockAuthorityScope::WallAndMonotonicReadOnly,
        )
        | (
            ClockAuthorityScope::MonotonicReadOnly,
            ClockAuthorityScope::WallClockReadOnly | ClockAuthorityScope::WallAndMonotonicReadOnly,
        )
        | (
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::WallClockReadOnly
            | ClockAuthorityScope::MonotonicReadOnly
            | ClockAuthorityScope::WallAndMonotonicReadOnly,
        ) => ClockAuthorityScope::WallAndMonotonicReadOnly,
        (ClockAuthorityScope::MonotonicReadOnly, ClockAuthorityScope::MonotonicReadAndWait)
        | (
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::MonotonicReadOnly | ClockAuthorityScope::MonotonicReadAndWait,
        ) => ClockAuthorityScope::MonotonicReadAndWait,
        (
            ClockAuthorityScope::WallClockReadOnly | ClockAuthorityScope::WallAndMonotonicReadOnly,
            ClockAuthorityScope::MonotonicReadAndWait
            | ClockAuthorityScope::WallAndMonotonicReadAndWait,
        )
        | (
            ClockAuthorityScope::MonotonicReadOnly | ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
        )
        | (
            ClockAuthorityScope::MonotonicReadAndWait,
            ClockAuthorityScope::WallClockReadOnly | ClockAuthorityScope::WallAndMonotonicReadOnly,
        )
        | (
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            ClockAuthorityScope::WallClockReadOnly
            | ClockAuthorityScope::MonotonicReadOnly
            | ClockAuthorityScope::WallAndMonotonicReadOnly
            | ClockAuthorityScope::MonotonicReadAndWait
            | ClockAuthorityScope::WallAndMonotonicReadAndWait,
        ) => ClockAuthorityScope::WallAndMonotonicReadAndWait,
    }
}

pub(super) fn compute_minimum_required_authority_scope(
    forms: &BTreeSet<ClockRequestForm>,
) -> Option<ClockAuthorityScope> {
    let mut iterator = forms.iter();
    let first = iterator.next()?;
    let mut minimum = minimum_scope_for_operation(first.operation_kind());
    for form in iterator {
        minimum =
            join_authority_scopes(minimum, minimum_scope_for_operation(form.operation_kind()));
    }
    Some(minimum)
}
