//! Reusable `test-support` builders for [`super::ClockPortParams`] and [`super::ClockPortPayload`].

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    ClockRequestProductOverrides, ClockStagePlanParams, ClockStagePlanParamsOverrides,
    build_clock_request_product, build_clock_stage_plan_params,
};

use super::interface::{ClockInvocationEnvelope, ClockPortParams, ClockPortPayload};

/// Optional field overrides for [`build_clock_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockPortParamsOverrides {
    /// Optional replacement [`ClockStagePlanParams`].
    pub plan_params: Option<ClockStagePlanParams>,
}

/// Builds a valid [`ClockPortParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_clock_port_params(overrides: ClockPortParamsOverrides) -> ClockPortParams {
    ClockPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_clock_stage_plan_params(ClockStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_clock_port_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClockPortPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`ClockInvocationEnvelope`].
    pub envelope: Option<ClockInvocationEnvelope>,
}

/// Builds a valid [`ClockPortPayload`] instance with documented defaults and field overrides.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3
/// // Contract: build_clock_port_params and build_clock_port_payload supply a matching default WallClockSample Fresh invocation pair and honor explicit RetryBackoffWait overrides.
/// // Arrange: default ClockPortParamsOverrides and ClockPortPayloadOverrides alongside RetryBackoffWait overrides (base 300 ms, ceiling 4_000 ms, 4 attempts).
/// // Act: construct default and overridden (ClockPortParams, ClockPortPayload) pairs and decode their Fresh request products.
/// // Assert: defaults match WallClockSample under WallClockReadOnly, and overridden values match RetryBackoffWait at attempt 0 with computed_wait_millis 300.
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclarationError, ClockRequestForm, ClockRequestProductOverrides,
///     ClockRequestView, ClockStagePlanParamsOverrides, RetryBackoffBoundsOverrides,
///     build_clock_request_product, build_clock_stage_plan_params, build_retry_backoff_bounds,
/// };
/// use clock_port::port::{
///     ClockInvocationEnvelope, ClockPortParamsOverrides, ClockPortPayloadOverrides,
///     build_clock_port_params, build_clock_port_payload,
/// };
///
/// // Arrange
/// let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
///     base_delay_millis: Some(300_u64),
///     max_ceiling_millis: Some(4_000_u64),
///     max_attempts: Some(4_u32),
/// });
/// let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
///
/// // Act
/// let default_params = build_clock_port_params(ClockPortParamsOverrides::default());
/// let default_payload = build_clock_port_payload(ClockPortPayloadOverrides::default());
/// let retry_params = build_clock_port_params(ClockPortParamsOverrides {
///     plan_params: Some(build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
///         required_authority_scope: None,
///         requested_form: Some(retry_form),
///     })),
/// });
/// let retry_payload = build_clock_port_payload(ClockPortPayloadOverrides {
///     idempotency_key: None,
///     envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
///         ClockRequestProductOverrides {
///             form: Some(retry_form),
///             view: None,
///         },
///     ))),
/// });
///
/// // Assert
/// assert_eq!(
///     default_params.plan_params.required_authority_scope,
///     ClockAuthorityScope::WallClockReadOnly
/// );
/// assert_eq!(
///     default_params.plan_params.requested_form,
///     ClockRequestForm::WallClockSample
/// );
/// let default_view = match &default_payload.envelope {
///     ClockInvocationEnvelope::Fresh(request) => {
///         Some((request.form(), request.decode_receipt(default_params.plan_params.requested_form)?))
///     }
///     ClockInvocationEnvelope::ResumeByKey => None,
/// };
/// assert_eq!(
///     default_view,
///     Some((ClockRequestForm::WallClockSample, ClockRequestView::WallClockSample))
/// );
/// assert_eq!(
///     retry_params.plan_params.required_authority_scope,
///     ClockAuthorityScope::MonotonicReadAndWait
/// );
/// let retry_view = match &retry_payload.envelope {
///     ClockInvocationEnvelope::Fresh(request) => {
///         Some((request.form(), request.decode_receipt(retry_params.plan_params.requested_form)?))
///     }
///     ClockInvocationEnvelope::ResumeByKey => None,
/// };
/// assert_eq!(
///     retry_view,
///     Some((
///         retry_form,
///         ClockRequestView::RetryBackoffWait {
///             attempt_index: 0_u32,
///             jitter_millis: 0_u64,
///             computed_wait_millis: 300_u64,
///         },
///     ))
/// );
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[must_use]
pub fn build_clock_port_payload(overrides: ClockPortPayloadOverrides) -> ClockPortPayload {
    ClockPortPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides::default(),
            ))
        }),
    }
}
