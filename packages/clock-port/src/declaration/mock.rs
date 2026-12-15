//! Reusable `test-support` builders and raw-frame test wrappers for [`super`] owned types and parameter structs.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
    ClockFreshnessVerdict, ClockIdentifier, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampProduct,
    ClockTimestampView, EncodeClockRequestParams, EncodeClockTimestampParams,
    EvaluateFreshnessParams, FreshnessEvaluation, FreshnessWindowBounds,
    FreshnessWindowBoundsParams, RetryBackoffBounds, RetryBackoffBoundsParams,
    RetryBackoffDelayParams,
};

pub(super) const DEFAULT_DECLARED_FRESHNESS_WINDOW_MILLIS: u64 = 60_000;
pub(super) const DEFAULT_ANCHOR_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_EVALUATED_UNIX_MILLIS: u64 = 1_700_000_005_000;
pub(super) const DEFAULT_EVALUATED_MONOTONIC_MILLIS: u64 = 45_000;
pub(super) const DEFAULT_RETRY_BASE_DELAY_MILLIS: u64 = 250;
pub(super) const DEFAULT_RETRY_MAX_CEILING_MILLIS: u64 = 30_000;
pub(super) const DEFAULT_RETRY_MAX_ATTEMPTS: u32 = 8;
pub(super) const DEFAULT_RETRY_ATTEMPT_INDEX: u32 = 2;
pub(super) const DEFAULT_RETRY_JITTER_MILLIS: u64 = 50;
pub(super) const DEFAULT_RETRY_STARTED_MONOTONIC_MILLIS: u64 = 10_000;

/// Optional field overrides for [`build_freshness_window_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshnessWindowBoundsParamsOverrides {
    /// Optional replacement `declared_window_millis`.
    pub declared_window_millis: Option<u64>,
    /// Optional replacement `stricter_local_cap_millis` (`Some(None)` disables cap, `Some(Some(cap))` sets cap).
    pub stricter_local_cap_millis: Option<Option<u64>>,
}

/// Builds a valid [`FreshnessWindowBoundsParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_freshness_window_bounds_params(
    overrides: FreshnessWindowBoundsParamsOverrides,
) -> FreshnessWindowBoundsParams {
    FreshnessWindowBoundsParams {
        declared_window_millis: overrides
            .declared_window_millis
            .unwrap_or(DEFAULT_DECLARED_FRESHNESS_WINDOW_MILLIS),
        stricter_local_cap_millis: overrides.stricter_local_cap_millis.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_freshness_window_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshnessWindowBoundsOverrides {
    /// Optional replacement `declared_window_millis`.
    pub declared_window_millis: Option<u64>,
    /// Optional replacement `stricter_local_cap_millis`.
    pub stricter_local_cap_millis: Option<Option<u64>>,
}

/// Builds a valid [`FreshnessWindowBounds`] instance from [`FreshnessWindowBounds::try_new`].
#[must_use]
pub fn build_freshness_window_bounds(
    overrides: FreshnessWindowBoundsOverrides,
) -> FreshnessWindowBounds {
    FreshnessWindowBounds::try_new(build_freshness_window_bounds_params(
        FreshnessWindowBoundsParamsOverrides {
            declared_window_millis: overrides.declared_window_millis,
            stricter_local_cap_millis: overrides.stricter_local_cap_millis,
        },
    ))
    .expect("built FreshnessWindowBoundsParams satisfy positive freshness window and local cap invariants")
}

/// Optional field overrides for [`build_evaluate_freshness_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateFreshnessParamsOverrides {
    /// Optional replacement `anchor_millis`.
    pub anchor_millis: Option<u64>,
    /// Optional replacement `evaluated_millis`.
    pub evaluated_millis: Option<u64>,
    /// Optional replacement `require_nonzero_unix_anchor`.
    pub require_nonzero_unix_anchor: Option<bool>,
}

/// Builds a valid [`EvaluateFreshnessParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_evaluate_freshness_params(
    overrides: EvaluateFreshnessParamsOverrides,
) -> EvaluateFreshnessParams {
    EvaluateFreshnessParams {
        anchor_millis: overrides
            .anchor_millis
            .unwrap_or(DEFAULT_ANCHOR_UNIX_MILLIS),
        evaluated_millis: overrides
            .evaluated_millis
            .unwrap_or(DEFAULT_EVALUATED_UNIX_MILLIS),
        require_nonzero_unix_anchor: overrides.require_nonzero_unix_anchor.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_freshness_evaluation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshnessEvaluationOverrides {
    /// Optional replacement [`ClockFreshnessVerdict`].
    pub verdict: Option<ClockFreshnessVerdict>,
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds a valid [`FreshnessEvaluation`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_freshness_evaluation(overrides: FreshnessEvaluationOverrides) -> FreshnessEvaluation {
    FreshnessEvaluation {
        verdict: overrides
            .verdict
            .unwrap_or(ClockFreshnessVerdict::FreshWithinWindow),
        delta_millis: overrides
            .delta_millis
            .unwrap_or(DEFAULT_EVALUATED_UNIX_MILLIS - DEFAULT_ANCHOR_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_retry_backoff_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBackoffBoundsParamsOverrides {
    /// Optional replacement `base_delay_millis`.
    pub base_delay_millis: Option<u64>,
    /// Optional replacement `max_ceiling_millis`.
    pub max_ceiling_millis: Option<u64>,
    /// Optional replacement `max_attempts`.
    pub max_attempts: Option<u32>,
}

/// Builds a valid [`RetryBackoffBoundsParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_retry_backoff_bounds_params(
    overrides: RetryBackoffBoundsParamsOverrides,
) -> RetryBackoffBoundsParams {
    RetryBackoffBoundsParams {
        base_delay_millis: overrides
            .base_delay_millis
            .unwrap_or(DEFAULT_RETRY_BASE_DELAY_MILLIS),
        max_ceiling_millis: overrides
            .max_ceiling_millis
            .unwrap_or(DEFAULT_RETRY_MAX_CEILING_MILLIS),
        max_attempts: overrides.max_attempts.unwrap_or(DEFAULT_RETRY_MAX_ATTEMPTS),
    }
}

/// Optional field overrides for [`build_retry_backoff_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBackoffBoundsOverrides {
    /// Optional replacement `base_delay_millis`.
    pub base_delay_millis: Option<u64>,
    /// Optional replacement `max_ceiling_millis`.
    pub max_ceiling_millis: Option<u64>,
    /// Optional replacement `max_attempts`.
    pub max_attempts: Option<u32>,
}

/// Builds a valid [`RetryBackoffBounds`] instance from [`RetryBackoffBounds::try_new`].
#[must_use]
pub fn build_retry_backoff_bounds(overrides: RetryBackoffBoundsOverrides) -> RetryBackoffBounds {
    RetryBackoffBounds::try_new(build_retry_backoff_bounds_params(
        RetryBackoffBoundsParamsOverrides {
            base_delay_millis: overrides.base_delay_millis,
            max_ceiling_millis: overrides.max_ceiling_millis,
            max_attempts: overrides.max_attempts,
        },
    ))
    .expect("built RetryBackoffBoundsParams satisfy XA-10 retry delay and attempt bounds")
}

/// Optional field overrides for [`build_retry_backoff_delay_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBackoffDelayParamsOverrides {
    /// Optional replacement zero-based `attempt_index`.
    pub attempt_index: Option<u32>,
    /// Optional replacement additive `jitter_millis`.
    pub jitter_millis: Option<u64>,
}

/// Builds a valid [`RetryBackoffDelayParams`] instance compatible with [`build_retry_backoff_bounds`] defaults.
#[must_use]
pub fn build_retry_backoff_delay_params(
    overrides: RetryBackoffDelayParamsOverrides,
) -> RetryBackoffDelayParams {
    RetryBackoffDelayParams {
        attempt_index: overrides
            .attempt_index
            .unwrap_or(DEFAULT_RETRY_ATTEMPT_INDEX),
        jitter_millis: overrides
            .jitter_millis
            .unwrap_or(DEFAULT_RETRY_JITTER_MILLIS),
    }
}

/// Optional field overrides for [`build_clock_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockStagePlanParamsOverrides {
    /// Optional replacement `required_authority_scope`.
    pub required_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `requested_form`.
    pub requested_form: Option<ClockRequestForm>,
}

/// Builds a valid [`ClockStagePlanParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_clock_stage_plan_params(
    overrides: ClockStagePlanParamsOverrides,
) -> ClockStagePlanParams {
    let requested_form = overrides
        .requested_form
        .unwrap_or(ClockRequestForm::WallClockSample);
    let default_scope = match requested_form {
        ClockRequestForm::WallClockSample => ClockAuthorityScope::WallClockReadOnly,
        ClockRequestForm::MonotonicSample => ClockAuthorityScope::MonotonicReadOnly,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockAuthorityScope::WallAndMonotonicReadOnly,
        ClockRequestForm::RetryBackoffWait(_) => ClockAuthorityScope::MonotonicReadAndWait,
    };
    ClockStagePlanParams {
        required_authority_scope: overrides.required_authority_scope.unwrap_or(default_scope),
        requested_form,
    }
}

fn default_accepted_forms_for_scope(scope: ClockAuthorityScope) -> BTreeSet<ClockRequestForm> {
    let freshness =
        ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(Default::default()));
    let retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(Default::default()));
    match scope {
        ClockAuthorityScope::WallClockReadOnly => {
            BTreeSet::from([ClockRequestForm::WallClockSample])
        }
        ClockAuthorityScope::MonotonicReadOnly => {
            BTreeSet::from([ClockRequestForm::MonotonicSample])
        }
        ClockAuthorityScope::WallAndMonotonicReadOnly => BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            freshness,
        ]),
        ClockAuthorityScope::MonotonicReadAndWait => {
            BTreeSet::from([ClockRequestForm::MonotonicSample, retry])
        }
        ClockAuthorityScope::WallAndMonotonicReadAndWait => BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            freshness,
            retry,
        ]),
    }
}

/// Optional field overrides for [`build_clock_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClockDeclarationConstructorParamsOverrides {
    /// Optional replacement [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement `granted_authority_scope`.
    pub granted_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `accepted_request_forms`.
    pub accepted_request_forms: Option<BTreeSet<ClockRequestForm>>,
    /// Optional replacement `can_raise_post_admission_refusal_or_failure`.
    pub can_raise_post_admission_refusal_or_failure: Option<bool>,
}

/// Builds a valid [`ClockDeclarationConstructorParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_clock_declaration_constructor_params(
    overrides: ClockDeclarationConstructorParamsOverrides,
) -> ClockDeclarationConstructorParams {
    let granted_authority_scope = overrides
        .granted_authority_scope
        .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadAndWait);
    let accepted_request_forms = overrides
        .accepted_request_forms
        .unwrap_or_else(|| default_accepted_forms_for_scope(granted_authority_scope));
    ClockDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        granted_authority_scope,
        accepted_request_forms,
        can_raise_post_admission_refusal_or_failure: overrides
            .can_raise_post_admission_refusal_or_failure
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_clock_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClockDeclarationOverrides {
    /// Optional replacement [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement `granted_authority_scope`.
    pub granted_authority_scope: Option<ClockAuthorityScope>,
    /// Optional replacement `accepted_request_forms`.
    pub accepted_request_forms: Option<BTreeSet<ClockRequestForm>>,
    /// Optional replacement `can_raise_post_admission_refusal_or_failure`.
    pub can_raise_post_admission_refusal_or_failure: Option<bool>,
}

/// Builds a valid [`ClockDeclaration`] instance from [`ClockDeclaration::try_new`].
#[must_use]
pub fn build_clock_declaration(overrides: ClockDeclarationOverrides) -> ClockDeclaration {
    ClockDeclaration::try_new(build_clock_declaration_constructor_params(
        ClockDeclarationConstructorParamsOverrides {
            identifier: overrides.identifier,
            granted_authority_scope: overrides.granted_authority_scope,
            accepted_request_forms: overrides.accepted_request_forms,
            can_raise_post_admission_refusal_or_failure: overrides
                .can_raise_post_admission_refusal_or_failure,
        },
    ))
    .expect("built ClockDeclarationConstructorParams satisfy authority scope and ascending form invariants")
}

fn default_request_view_for_form(form: ClockRequestForm) -> ClockRequestView {
    match form {
        ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
        ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockRequestView::FreshnessWindowCheck {
            anchor_millis: DEFAULT_ANCHOR_UNIX_MILLIS,
            require_nonzero_unix_anchor: true,
        },
        ClockRequestForm::RetryBackoffWait(bounds) => {
            let attempt_index = 0_u32;
            let jitter_millis = 0_u64;
            let computed_wait_millis = bounds
                .compute_backoff_delay(RetryBackoffDelayParams {
                    attempt_index,
                    jitter_millis,
                })
                .expect("attempt 0 with 0 jitter is always valid for RetryBackoffBounds");
            ClockRequestView::RetryBackoffWait {
                attempt_index,
                jitter_millis,
                computed_wait_millis,
            }
        }
    }
}

fn default_request_form_for_view(view: ClockRequestView) -> ClockRequestForm {
    match view {
        ClockRequestView::WallClockSample => ClockRequestForm::WallClockSample,
        ClockRequestView::MonotonicSample => ClockRequestForm::MonotonicSample,
        ClockRequestView::FreshnessWindowCheck { .. } => ClockRequestForm::FreshnessWindowCheck(
            build_freshness_window_bounds(Default::default()),
        ),
        ClockRequestView::RetryBackoffWait {
            attempt_index,
            jitter_millis,
            computed_wait_millis,
        } => {
            let max_ceiling_millis = Ord::max(computed_wait_millis, Ord::max(jitter_millis, 1_u64));
            let base_delay_millis =
                Ord::max(computed_wait_millis.saturating_sub(jitter_millis), 1_u64);
            let max_attempts = attempt_index.saturating_add(1_u32);
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides {
                    base_delay_millis: Some(Ord::min(base_delay_millis, max_ceiling_millis)),
                    max_ceiling_millis: Some(max_ceiling_millis),
                    max_attempts: Some(max_attempts),
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_encode_clock_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeClockRequestParamsOverrides {
    /// Optional replacement [`ClockRequestForm`].
    pub form: Option<ClockRequestForm>,
    /// Optional replacement [`ClockRequestView`].
    pub view: Option<ClockRequestView>,
}

/// Builds a valid [`EncodeClockRequestParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_encode_clock_request_params(
    overrides: EncodeClockRequestParamsOverrides,
) -> EncodeClockRequestParams {
    match (overrides.form, overrides.view) {
        (Some(form), Some(view)) => EncodeClockRequestParams { form, view },
        (Some(form), None) => EncodeClockRequestParams {
            form,
            view: default_request_view_for_form(form),
        },
        (None, Some(view)) => EncodeClockRequestParams {
            form: default_request_form_for_view(view),
            view,
        },
        (None, None) => EncodeClockRequestParams {
            form: ClockRequestForm::WallClockSample,
            view: ClockRequestView::WallClockSample,
        },
    }
}

/// Optional field overrides for [`build_clock_request_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockRequestProductOverrides {
    /// Optional replacement [`ClockRequestForm`].
    pub form: Option<ClockRequestForm>,
    /// Optional replacement [`ClockRequestView`].
    pub view: Option<ClockRequestView>,
}

/// Builds a valid encoded [`ClockRequestProduct`] instance from [`ClockRequestProduct::encode`].
#[must_use]
pub fn build_clock_request_product(overrides: ClockRequestProductOverrides) -> ClockRequestProduct {
    ClockRequestProduct::encode(build_encode_clock_request_params(
        EncodeClockRequestParamsOverrides {
            form: overrides.form,
            view: overrides.view,
        },
    ))
    .expect("built EncodeClockRequestParams satisfy form and request view invariants")
}

fn default_timestamp_view_for_form(form: ClockTimestampForm) -> ClockTimestampView {
    match form {
        ClockTimestampForm::WallClock => ClockTimestampView::WallClock {
            unix_millis: DEFAULT_EVALUATED_UNIX_MILLIS,
        },
        ClockTimestampForm::Monotonic => ClockTimestampView::Monotonic {
            monotonic_millis: DEFAULT_EVALUATED_MONOTONIC_MILLIS,
        },
        ClockTimestampForm::FreshnessEvaluated(bounds) => {
            let evaluation = bounds
                .evaluate_freshness(EvaluateFreshnessParams {
                    anchor_millis: DEFAULT_ANCHOR_UNIX_MILLIS,
                    evaluated_millis: DEFAULT_EVALUATED_UNIX_MILLIS,
                    require_nonzero_unix_anchor: true,
                })
                .expect("default anchor and evaluated Unix timestamps are within valid bounds");
            ClockTimestampView::FreshnessEvaluated {
                anchor_millis: DEFAULT_ANCHOR_UNIX_MILLIS,
                evaluated_unix_millis: DEFAULT_EVALUATED_UNIX_MILLIS,
                evaluated_monotonic_millis: DEFAULT_EVALUATED_MONOTONIC_MILLIS,
                require_nonzero_unix_anchor: true,
                evaluation,
            }
        }
        ClockTimestampForm::RetryWindowCompleted(bounds) => {
            let waited_millis = bounds.base_delay_millis();
            ClockTimestampView::RetryWindowCompleted {
                started_monotonic_millis: DEFAULT_RETRY_STARTED_MONOTONIC_MILLIS,
                completed_monotonic_millis: DEFAULT_RETRY_STARTED_MONOTONIC_MILLIS
                    .saturating_add(waited_millis),
                waited_millis,
            }
        }
    }
}

fn default_timestamp_form_for_view(view: ClockTimestampView) -> ClockTimestampForm {
    match view {
        ClockTimestampView::WallClock { .. } => ClockTimestampForm::WallClock,
        ClockTimestampView::Monotonic { .. } => ClockTimestampForm::Monotonic,
        ClockTimestampView::FreshnessEvaluated { .. } => ClockTimestampForm::FreshnessEvaluated(
            build_freshness_window_bounds(Default::default()),
        ),
        ClockTimestampView::RetryWindowCompleted { waited_millis, .. } => {
            let ceiling = Ord::max(waited_millis, DEFAULT_RETRY_MAX_CEILING_MILLIS);
            ClockTimestampForm::RetryWindowCompleted(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides {
                    base_delay_millis: Some(Ord::min(DEFAULT_RETRY_BASE_DELAY_MILLIS, ceiling)),
                    max_ceiling_millis: Some(ceiling),
                    max_attempts: Some(DEFAULT_RETRY_MAX_ATTEMPTS),
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_encode_clock_timestamp_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeClockTimestampParamsOverrides {
    /// Optional replacement [`ClockTimestampForm`].
    pub form: Option<ClockTimestampForm>,
    /// Optional replacement [`ClockTimestampView`].
    pub view: Option<ClockTimestampView>,
}

/// Builds a valid [`EncodeClockTimestampParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_encode_clock_timestamp_params(
    overrides: EncodeClockTimestampParamsOverrides,
) -> EncodeClockTimestampParams {
    match (overrides.form, overrides.view) {
        (Some(form), Some(view)) => EncodeClockTimestampParams { form, view },
        (Some(form), None) => EncodeClockTimestampParams {
            form,
            view: default_timestamp_view_for_form(form),
        },
        (None, Some(view)) => EncodeClockTimestampParams {
            form: default_timestamp_form_for_view(view),
            view,
        },
        (None, None) => EncodeClockTimestampParams {
            form: ClockTimestampForm::WallClock,
            view: ClockTimestampView::WallClock {
                unix_millis: DEFAULT_EVALUATED_UNIX_MILLIS,
            },
        },
    }
}

/// Optional field overrides for [`build_clock_timestamp_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockTimestampProductOverrides {
    /// Optional replacement [`ClockTimestampForm`].
    pub form: Option<ClockTimestampForm>,
    /// Optional replacement [`ClockTimestampView`].
    pub view: Option<ClockTimestampView>,
}

/// Builds a valid encoded [`ClockTimestampProduct`] instance from [`ClockTimestampProduct::encode`].
#[must_use]
pub fn build_clock_timestamp_product(
    overrides: ClockTimestampProductOverrides,
) -> ClockTimestampProduct {
    ClockTimestampProduct::encode(build_encode_clock_timestamp_params(
        EncodeClockTimestampParamsOverrides {
            form: overrides.form,
            view: overrides.view,
        },
    ))
    .expect("built EncodeClockTimestampParams satisfy form and timestamp view invariants")
}

/// Wraps an arbitrary raw byte buffer under `form` into [`ClockRequestProduct`] without running encoder checks.
#[must_use]
pub fn wrap_raw_clock_request_encoding_for_test(
    form: ClockRequestForm,
    encoding: Vec<u8>,
) -> ClockRequestProduct {
    ClockRequestProduct { form, encoding }
}

/// Wraps an arbitrary raw byte buffer under `form` into [`ClockTimestampProduct`] without running encoder checks.
#[must_use]
pub fn wrap_raw_clock_timestamp_encoding_for_test(
    form: ClockTimestampForm,
    encoding: Vec<u8>,
) -> ClockTimestampProduct {
    ClockTimestampProduct { form, encoding }
}
