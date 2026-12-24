//! Reusable `test-support` builders and standalone function mock for [`super`] owned types and contract-runner inputs.

use std::future::ready;
use std::num::NonZeroUsize;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    ClockDeclaration, ClockDeclarationOverrides, ClockIdentifier, ClockRequestProductOverrides,
    ClockStagePlanParams, ClockStagePlanParamsOverrides, ClockTimestampProductOverrides,
    build_clock_declaration, build_clock_request_product, build_clock_stage_plan_params,
    build_clock_timestamp_product,
};
use crate::port::ClockInvocationEnvelope;

use super::interface::{
    CallClockDeps, CallClockFuture, CallClockParams, CallClockPayload, ClockConsumerContractDeps,
    ClockConsumerContractParams, ClockConsumerContractPayload, ClockConsumerContractReport,
    ClockPortHandle, ClockPortMemberTable, ClockProducerContractDeps, ClockProducerContractParams,
    ClockProducerContractPayload, ClockProducerContractReport,
    DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM, DEFAULT_CLOCK_CONTRACT_SEED, WiredClockMember,
};

/// Optional field overrides for [`build_wired_clock_member`] (omitting handed `port`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WiredClockMemberOverrides {
    /// Optional replacement [`ClockDeclaration`].
    pub declaration: Option<ClockDeclaration>,
}

/// Builds a valid [`WiredClockMember`] pairing handed `port` with documented default or overridden [`ClockDeclaration`].
#[must_use]
pub fn build_wired_clock_member(
    port: ClockPortHandle,
    overrides: WiredClockMemberOverrides,
) -> WiredClockMember {
    WiredClockMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_clock_declaration(ClockDeclarationOverrides::default())),
        port,
    }
}

/// Fieldless overrides struct for [`build_call_clock_deps`] (omitting handed `members`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallClockDepsOverrides {}

/// Builds a valid [`CallClockDeps`] taking handed `members` in field order ahead of `_overrides`.
#[must_use]
pub fn build_call_clock_deps(
    members: ClockPortMemberTable,
    _overrides: CallClockDepsOverrides,
) -> CallClockDeps {
    let CallClockDepsOverrides {} = _overrides;
    CallClockDeps { members }
}

/// Optional field overrides for [`build_call_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallClockParamsOverrides {
    /// Optional replacement [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement [`ClockStagePlanParams`].
    pub plan_params: Option<ClockStagePlanParams>,
}

/// Builds a valid [`CallClockParams`] defaulting to [`ClockIdentifier::OsClock`] and [`build_clock_stage_plan_params`].
#[must_use]
pub fn build_call_clock_params(overrides: CallClockParamsOverrides) -> CallClockParams {
    CallClockParams {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_clock_stage_plan_params(ClockStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_call_clock_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallClockPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`ClockInvocationEnvelope`].
    pub envelope: Option<ClockInvocationEnvelope>,
}

/// Builds a valid [`CallClockPayload`] whose default `Fresh` request form matches [`build_call_clock_params`].
#[must_use]
pub fn build_call_clock_payload(overrides: CallClockPayloadOverrides) -> CallClockPayload {
    CallClockPayload {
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

/// Production-typed standalone function mock satisfying [`super::CallClockFn`] with zero extra parameters.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v2, XA-10@v2
/// // Contract: build_wired_clock_member, build_call_clock_deps, build_call_clock_params, and build_call_clock_payload construct matching default inputs accepted by mock_call_clock via CallClockFn.
/// // Arrange: a unit-struct IClockPort wired through build_wired_clock_member and build_call_clock_deps alongside default CallClockParams, default CallClockPayload, and mock_call_clock assigned to CallClockFn.
/// // Act: invoke CallClockFn(&deps, params, payload) and poll the returned CallClockFuture once with Waker::noop().
/// // Assert: deps.members contains ClockIdentifier::OsClock, and the polled CallClockFuture resolves immediately to Ok(build_clock_timestamp_product(ClockTimestampProductOverrides::default())).
/// use std::collections::BTreeMap;
/// use std::future::ready;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::call::{
///     CallClockDepsOverrides, CallClockFn, CallClockParamsOverrides, CallClockPayloadOverrides,
///     WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
///     build_call_clock_payload, build_wired_clock_member, mock_call_clock,
/// };
/// use clock_port::declaration::{
///     ClockIdentifier, ClockTimestampProductOverrides, build_clock_timestamp_product,
/// };
/// use clock_port::port::{ClockCallFuture, ClockPortParams, ClockPortPayload, IClockPort};
///
/// struct StubClockPort;
///
/// impl IClockPort for StubClockPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: ClockPortParams,
///         _payload: ClockPortPayload,
///     ) -> ClockCallFuture<'a> {
///         Box::pin(ready(Ok(build_clock_timestamp_product(
///             ClockTimestampProductOverrides::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let member = build_wired_clock_member(
///     Box::new(StubClockPort),
///     WiredClockMemberOverrides::default(),
/// );
/// let deps = build_call_clock_deps(
///     BTreeMap::from([(ClockIdentifier::OsClock, member)]),
///     CallClockDepsOverrides::default(),
/// );
/// let params = build_call_clock_params(CallClockParamsOverrides::default());
/// let payload = build_call_clock_payload(CallClockPayloadOverrides::default());
/// let call_fn: CallClockFn = mock_call_clock;
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut future = call_fn(&deps, params, payload);
/// let polled = future.as_mut().poll(&mut context);
///
/// // Assert
/// assert!(deps.members.contains_key(&ClockIdentifier::OsClock));
/// assert_eq!(
///     polled,
///     Poll::Ready(Ok(build_clock_timestamp_product(
///         ClockTimestampProductOverrides::default()
///     )))
/// );
/// ```
pub fn mock_call_clock<'a>(
    _deps: &'a CallClockDeps,
    _params: CallClockParams,
    _payload: CallClockPayload,
) -> CallClockFuture<'a> {
    Box::pin(ready(Ok(build_clock_timestamp_product(
        ClockTimestampProductOverrides::default(),
    ))))
}

/// Fieldless overrides struct for [`build_clock_producer_contract_deps`] (omitting handed `call_deps`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockProducerContractDepsOverrides {}

/// Builds a valid [`ClockProducerContractDeps`] taking handed `call_deps` in field order ahead of `_overrides`.
#[must_use]
pub fn build_clock_producer_contract_deps(
    call_deps: CallClockDeps,
    _overrides: ClockProducerContractDepsOverrides,
) -> ClockProducerContractDeps {
    let ClockProducerContractDepsOverrides {} = _overrides;
    ClockProducerContractDeps { call_deps }
}

/// Optional field overrides for [`build_clock_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockProducerContractParamsOverrides {
    /// Optional replacement target [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement `sample_count_per_form`.
    pub sample_count_per_form: Option<NonZeroUsize>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds a valid [`ClockProducerContractParams`] with documented non-zero sample and seed defaults.
#[must_use]
pub fn build_clock_producer_contract_params(
    overrides: ClockProducerContractParamsOverrides,
) -> ClockProducerContractParams {
    ClockProducerContractParams {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_clock_producer_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockProducerContractPayloadOverrides {
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub base_idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`ClockProducerContractPayload`] defaulting `base_idempotency_key` via [`build_stage_idempotency_key`].
#[must_use]
pub fn build_clock_producer_contract_payload(
    overrides: ClockProducerContractPayloadOverrides,
) -> ClockProducerContractPayload {
    ClockProducerContractPayload {
        base_idempotency_key: overrides.base_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_clock_producer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockProducerContractReportOverrides {
    /// Optional replacement `verified_member`.
    pub verified_member: Option<ClockIdentifier>,
    /// Optional replacement `verified_form_count`.
    pub verified_form_count: Option<usize>,
    /// Optional replacement `verified_sample_count`.
    pub verified_sample_count: Option<usize>,
}

/// Builds a valid [`ClockProducerContractReport`] with documented defaults and field overrides.
#[must_use]
pub fn build_clock_producer_contract_report(
    overrides: ClockProducerContractReportOverrides,
) -> ClockProducerContractReport {
    ClockProducerContractReport {
        verified_member: overrides
            .verified_member
            .unwrap_or(ClockIdentifier::OsClock),
        verified_form_count: overrides.verified_form_count.unwrap_or(1_usize),
        verified_sample_count: overrides
            .verified_sample_count
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM.get()),
    }
}

/// Fieldless overrides struct for [`build_clock_consumer_contract_deps`] (omitting handed `call_deps`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockConsumerContractDepsOverrides {}

/// Builds a valid [`ClockConsumerContractDeps`] taking handed `call_deps` in field order ahead of `_overrides`.
#[must_use]
pub fn build_clock_consumer_contract_deps(
    call_deps: CallClockDeps,
    _overrides: ClockConsumerContractDepsOverrides,
) -> ClockConsumerContractDeps {
    let ClockConsumerContractDepsOverrides {} = _overrides;
    ClockConsumerContractDeps { call_deps }
}

/// Optional field overrides for [`build_clock_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockConsumerContractParamsOverrides {
    /// Optional replacement target [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement `sample_count_per_form`.
    pub sample_count_per_form: Option<NonZeroUsize>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
}

/// Builds a valid [`ClockConsumerContractParams`] with documented non-zero sample and seed defaults.
#[must_use]
pub fn build_clock_consumer_contract_params(
    overrides: ClockConsumerContractParamsOverrides,
) -> ClockConsumerContractParams {
    ClockConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_clock_consumer_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockConsumerContractPayloadOverrides {
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub base_idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`ClockConsumerContractPayload`] defaulting `base_idempotency_key` via [`build_stage_idempotency_key`].
#[must_use]
pub fn build_clock_consumer_contract_payload(
    overrides: ClockConsumerContractPayloadOverrides,
) -> ClockConsumerContractPayload {
    ClockConsumerContractPayload {
        base_idempotency_key: overrides.base_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_clock_consumer_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockConsumerContractReportOverrides {
    /// Optional replacement `verified_member`.
    pub verified_member: Option<ClockIdentifier>,
    /// Optional replacement `accepted_sample_count`.
    pub accepted_sample_count: Option<usize>,
    /// Optional replacement `refused_descriptor_count`.
    pub refused_descriptor_count: Option<usize>,
    /// Optional replacement `boundary_case_count`.
    pub boundary_case_count: Option<usize>,
    /// Optional replacement `malformed_refusal_count`.
    pub malformed_refusal_count: Option<usize>,
}

/// Builds a valid [`ClockConsumerContractReport`] with documented defaults and field overrides.
#[must_use]
pub fn build_clock_consumer_contract_report(
    overrides: ClockConsumerContractReportOverrides,
) -> ClockConsumerContractReport {
    ClockConsumerContractReport {
        verified_member: overrides
            .verified_member
            .unwrap_or(ClockIdentifier::OsClock),
        accepted_sample_count: overrides
            .accepted_sample_count
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM.get()),
        refused_descriptor_count: overrides.refused_descriptor_count.unwrap_or(1_usize),
        boundary_case_count: overrides.boundary_case_count.unwrap_or(1_usize),
        malformed_refusal_count: overrides.malformed_refusal_count.unwrap_or(1_usize),
    }
}
