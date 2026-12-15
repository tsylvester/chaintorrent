//! Reusable `test-support` builders and standalone function mock for [`super`] owned types and [`super::run_clock_port_contract`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::ready;
use std::num::NonZeroUsize;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::call::{
    CallClockDeps, CallClockDepsOverrides, ClockPortHandle,
    DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM, DEFAULT_CLOCK_CONTRACT_SEED,
    WiredClockMemberOverrides, build_call_clock_deps, build_wired_clock_member,
};
use crate::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationOverrides, ClockIdentifier,
    ClockRequestForm, FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides,
    build_clock_declaration, build_freshness_window_bounds, build_retry_backoff_bounds,
};

use super::interface::{
    AdvanceSubstituteClockParams, ClockFaultProbeMode, ClockPortContractDeps,
    ClockPortContractFuture, ClockPortContractParams, ClockPortContractPayload,
    ClockPortContractReport, ClockPortSubstitute, ClockPortSubstituteConstructorParams,
    ClockSubstituteFault, ClockSubstituteServiceState, ClockSubstituteSnapshot,
    DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
    DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS, EnqueueSubstituteFaultParams,
    RegressSubstituteWallClockParams, SetSubstituteServiceStateParams,
};

const DEFAULT_ADVANCE_DELTA_MILLIS: u64 = 1_000_u64;
const DEFAULT_REGRESS_BACKWARD_DELTA_MILLIS: u64 = 500_u64;

fn build_default_four_form_declaration() -> ClockDeclaration {
    build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides::default(),
            )),
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    })
}

/// Optional field overrides for [`build_clock_port_substitute_constructor_params`] and [`build_clock_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClockPortSubstituteConstructorParamsOverrides {
    /// Optional replacement holder-scoped [`ClockDeclaration`].
    pub declaration: Option<ClockDeclaration>,
    /// Optional replacement initial [`ClockSubstituteServiceState`].
    pub initial_service_state: Option<ClockSubstituteServiceState>,
    /// Optional replacement initial wall-clock Unix timestamp in milliseconds.
    pub initial_wall_unix_millis: Option<u64>,
    /// Optional replacement initial monotonic timestamp in milliseconds.
    pub initial_monotonic_millis: Option<u64>,
    /// Optional replacement automatic per-sample forward step in milliseconds.
    pub auto_step_millis: Option<u64>,
    /// Optional replacement `couple_retry_wait_to_wall_clock` flag.
    pub couple_retry_wait_to_wall_clock: Option<bool>,
    /// Optional replacement FIFO one-shot fault queue.
    pub queued_faults: Option<Vec<ClockSubstituteFault>>,
}

/// Builds a valid [`ClockPortSubstituteConstructorParams`] defaulting to a four-form operational `OsClock` substitute.
#[must_use]
pub fn build_clock_port_substitute_constructor_params(
    overrides: ClockPortSubstituteConstructorParamsOverrides,
) -> ClockPortSubstituteConstructorParams {
    ClockPortSubstituteConstructorParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_four_form_declaration),
        initial_service_state: overrides
            .initial_service_state
            .unwrap_or(ClockSubstituteServiceState::Operational),
        initial_wall_unix_millis: overrides
            .initial_wall_unix_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS),
        initial_monotonic_millis: overrides
            .initial_monotonic_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS),
        auto_step_millis: overrides
            .auto_step_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS),
        couple_retry_wait_to_wall_clock: overrides.couple_retry_wait_to_wall_clock.unwrap_or(true),
        queued_faults: overrides.queued_faults.unwrap_or_default(),
    }
}

/// Builds a real [`ClockPortSubstitute`] via [`ClockPortSubstitute::try_new`] with documented defaults and field overrides.
#[must_use]
pub fn build_clock_port_substitute(
    overrides: ClockPortSubstituteConstructorParamsOverrides,
) -> ClockPortSubstitute {
    ClockPortSubstitute::try_new(build_clock_port_substitute_constructor_params(overrides))
        .expect("built ClockPortSubstituteConstructorParams satisfy initial clock bounds and fault-queue capacity invariants")
}

/// Optional field overrides for [`build_clock_substitute_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockSubstituteSnapshotOverrides {
    /// Optional replacement [`ClockSubstituteServiceState`].
    pub service_state: Option<ClockSubstituteServiceState>,
    /// Optional replacement `current_wall_unix_millis`.
    pub current_wall_unix_millis: Option<u64>,
    /// Optional replacement `current_monotonic_millis`.
    pub current_monotonic_millis: Option<u64>,
    /// Optional replacement `auto_step_millis`.
    pub auto_step_millis: Option<u64>,
    /// Optional replacement `couple_retry_wait_to_wall_clock`.
    pub couple_retry_wait_to_wall_clock: Option<bool>,
    /// Optional replacement `queued_fault_count`.
    pub queued_fault_count: Option<usize>,
    /// Optional replacement `invocation_count`.
    pub invocation_count: Option<u64>,
    /// Optional replacement `accumulated_retry_wait_millis`.
    pub accumulated_retry_wait_millis: Option<u64>,
}

/// Builds a valid [`ClockSubstituteSnapshot`] matching a fresh default [`ClockPortSubstitute`] when unoverridden.
#[must_use]
pub fn build_clock_substitute_snapshot(
    overrides: ClockSubstituteSnapshotOverrides,
) -> ClockSubstituteSnapshot {
    ClockSubstituteSnapshot {
        service_state: overrides
            .service_state
            .unwrap_or(ClockSubstituteServiceState::Operational),
        current_wall_unix_millis: overrides
            .current_wall_unix_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS),
        current_monotonic_millis: overrides
            .current_monotonic_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS),
        auto_step_millis: overrides
            .auto_step_millis
            .unwrap_or(DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS),
        couple_retry_wait_to_wall_clock: overrides.couple_retry_wait_to_wall_clock.unwrap_or(true),
        queued_fault_count: overrides.queued_fault_count.unwrap_or(0_usize),
        invocation_count: overrides.invocation_count.unwrap_or(0_u64),
        accumulated_retry_wait_millis: overrides.accumulated_retry_wait_millis.unwrap_or(0_u64),
    }
}

/// Optional field overrides for [`build_advance_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSubstituteClockParamsOverrides {
    /// Optional replacement `wall_delta_millis`.
    pub wall_delta_millis: Option<u64>,
    /// Optional replacement `monotonic_delta_millis`.
    pub monotonic_delta_millis: Option<u64>,
}

/// Builds a valid [`AdvanceSubstituteClockParams`] defaulting both `wall_delta_millis` and `monotonic_delta_millis` to `1_000_u64`.
#[must_use]
pub fn build_advance_substitute_clock_params(
    overrides: AdvanceSubstituteClockParamsOverrides,
) -> AdvanceSubstituteClockParams {
    AdvanceSubstituteClockParams {
        wall_delta_millis: overrides
            .wall_delta_millis
            .unwrap_or(DEFAULT_ADVANCE_DELTA_MILLIS),
        monotonic_delta_millis: overrides
            .monotonic_delta_millis
            .unwrap_or(DEFAULT_ADVANCE_DELTA_MILLIS),
    }
}

/// Optional field overrides for [`build_regress_substitute_wall_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegressSubstituteWallClockParamsOverrides {
    /// Optional replacement `backward_delta_millis`.
    pub backward_delta_millis: Option<u64>,
}

/// Builds a valid [`RegressSubstituteWallClockParams`] defaulting `backward_delta_millis` to `500_u64`.
#[must_use]
pub fn build_regress_substitute_wall_clock_params(
    overrides: RegressSubstituteWallClockParamsOverrides,
) -> RegressSubstituteWallClockParams {
    RegressSubstituteWallClockParams {
        backward_delta_millis: overrides
            .backward_delta_millis
            .unwrap_or(DEFAULT_REGRESS_BACKWARD_DELTA_MILLIS),
    }
}

/// Optional field overrides for [`build_set_substitute_service_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetSubstituteServiceStateParamsOverrides {
    /// Optional replacement [`ClockSubstituteServiceState`].
    pub service_state: Option<ClockSubstituteServiceState>,
}

/// Builds a valid [`SetSubstituteServiceStateParams`] defaulting `service_state` to [`ClockSubstituteServiceState::Operational`].
#[must_use]
pub fn build_set_substitute_service_state_params(
    overrides: SetSubstituteServiceStateParamsOverrides,
) -> SetSubstituteServiceStateParams {
    SetSubstituteServiceStateParams {
        service_state: overrides
            .service_state
            .unwrap_or(ClockSubstituteServiceState::Operational),
    }
}

/// Optional field overrides for [`build_enqueue_substitute_fault_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnqueueSubstituteFaultParamsOverrides {
    /// Optional replacement [`ClockSubstituteFault`].
    pub fault: Option<ClockSubstituteFault>,
}

/// Builds a valid [`EnqueueSubstituteFaultParams`] defaulting `fault` to [`ClockSubstituteFault::DeadlineElapsed`].
#[must_use]
pub fn build_enqueue_substitute_fault_params(
    overrides: EnqueueSubstituteFaultParamsOverrides,
) -> EnqueueSubstituteFaultParams {
    EnqueueSubstituteFaultParams {
        fault: overrides
            .fault
            .unwrap_or(ClockSubstituteFault::DeadlineElapsed),
    }
}

/// Optional field overrides for [`build_clock_port_contract_deps`].
#[derive(Default)]
pub struct ClockPortContractDepsOverrides {
    /// Optional replacement [`CallClockDeps`].
    pub call_deps: Option<CallClockDeps>,
    /// Optional replacement `pre_effect_fault_port` (`Some(None)` clears the probe port, `Some(Some(port))` replaces it).
    pub pre_effect_fault_port: Option<Option<ClockPortHandle>>,
}

/// Builds a valid [`ClockPortContractDeps`] defaulting to an operational four-form [`ClockPortSubstitute`] and a latched `SourceUnavailable` fault port.
#[must_use]
pub fn build_clock_port_contract_deps(
    overrides: ClockPortContractDepsOverrides,
) -> ClockPortContractDeps {
    let call_deps = overrides.call_deps.unwrap_or_else(|| {
        let substitute =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
        let declaration = substitute.declaration().clone();
        let identifier = declaration.identifier();
        let wired = build_wired_clock_member(
            Box::new(substitute),
            WiredClockMemberOverrides {
                declaration: Some(declaration),
            },
        );
        build_call_clock_deps(
            BTreeMap::from([(identifier, wired)]),
            CallClockDepsOverrides::default(),
        )
    });
    let pre_effect_fault_port = overrides.pre_effect_fault_port.unwrap_or_else(|| {
        let fault_substitute =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
                    ClockSubstituteFault::SourceUnavailable,
                )),
                ..ClockPortSubstituteConstructorParamsOverrides::default()
            });
        let handle: ClockPortHandle = Box::new(fault_substitute);
        Some(handle)
    });
    ClockPortContractDeps {
        call_deps,
        pre_effect_fault_port,
    }
}

/// Optional field overrides for [`build_clock_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockPortContractParamsOverrides {
    /// Optional replacement target [`ClockIdentifier`].
    pub identifier: Option<ClockIdentifier>,
    /// Optional replacement `sample_count_per_form`.
    pub sample_count_per_form: Option<NonZeroUsize>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
    /// Optional replacement [`ClockFaultProbeMode`].
    pub fault_probe_mode: Option<ClockFaultProbeMode>,
}

/// Builds a valid [`ClockPortContractParams`] defaulting to `ClockIdentifier::OsClock`, `16` samples per form, and [`ClockFaultProbeMode::Mandatory`].
#[must_use]
pub fn build_clock_port_contract_params(
    overrides: ClockPortContractParamsOverrides,
) -> ClockPortContractParams {
    ClockPortContractParams {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        sample_count_per_form: overrides
            .sample_count_per_form
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM),
        deterministic_seed: overrides
            .deterministic_seed
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SEED),
        fault_probe_mode: overrides
            .fault_probe_mode
            .unwrap_or(ClockFaultProbeMode::Mandatory),
    }
}

/// Optional field overrides for [`build_clock_port_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockPortContractPayloadOverrides {
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub base_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `sample_key_issued_at_unix_millis`.
    pub sample_key_issued_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ClockPortContractPayload`] defaulting `sample_key_issued_at_unix_millis` to `base_idempotency_key.issued_at_unix_millis()`.
#[must_use]
pub fn build_clock_port_contract_payload(
    overrides: ClockPortContractPayloadOverrides,
) -> ClockPortContractPayload {
    let base_idempotency_key = overrides.base_idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let sample_key_issued_at_unix_millis = overrides
        .sample_key_issued_at_unix_millis
        .unwrap_or_else(|| base_idempotency_key.issued_at_unix_millis());
    ClockPortContractPayload {
        base_idempotency_key,
        sample_key_issued_at_unix_millis,
    }
}

/// Optional field overrides for [`build_clock_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockPortContractReportOverrides {
    /// Optional replacement `verified_member`.
    pub verified_member: Option<ClockIdentifier>,
    /// Optional replacement `verified_form_count`.
    pub verified_form_count: Option<usize>,
    /// Optional replacement `positive_sample_count`.
    pub positive_sample_count: Option<usize>,
    /// Optional replacement `refusal_check_count`.
    pub refusal_check_count: Option<usize>,
    /// Optional replacement `state_transition_check_count`.
    pub state_transition_check_count: Option<usize>,
    /// Optional replacement `fault_probe_check_count`.
    pub fault_probe_check_count: Option<usize>,
}

/// Builds a valid [`ClockPortContractReport`] with documented defaults and field overrides.
#[must_use]
pub fn build_clock_port_contract_report(
    overrides: ClockPortContractReportOverrides,
) -> ClockPortContractReport {
    ClockPortContractReport {
        verified_member: overrides
            .verified_member
            .unwrap_or(ClockIdentifier::OsClock),
        verified_form_count: overrides.verified_form_count.unwrap_or(4_usize),
        positive_sample_count: overrides
            .positive_sample_count
            .unwrap_or(DEFAULT_CLOCK_CONTRACT_SAMPLES_PER_FORM.get()),
        refusal_check_count: overrides.refusal_check_count.unwrap_or(1_usize),
        state_transition_check_count: overrides.state_transition_check_count.unwrap_or(1_usize),
        fault_probe_check_count: overrides.fault_probe_check_count.unwrap_or(4_usize),
    }
}

/// Production-typed standalone function mock satisfying [`super::RunClockPortContractFn`] with zero extra parameters.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10
/// // Contract: build_clock_port_contract_deps, build_clock_port_contract_params, and build_clock_port_contract_payload supply default inputs accepted by mock_run_clock_port_contract via RunClockPortContractFn.
/// // Arrange: default ClockPortContractDeps, ClockPortContractParams, and ClockPortContractPayload alongside mock_run_clock_port_contract bound to RunClockPortContractFn.
/// // Act: invoke RunClockPortContractFn(&deps, params, payload) and poll the returned ClockPortContractFuture with Waker::noop().
/// // Assert: polled future resolves immediately to Ok(build_clock_port_contract_report(ClockPortContractReportOverrides::default())).
/// use std::task::{Context, Poll, Waker};
/// use clock_port::port_substitute::{
///     ClockPortContractDepsOverrides, ClockPortContractParamsOverrides,
///     ClockPortContractPayloadOverrides, ClockPortContractReportOverrides,
///     RunClockPortContractFn, build_clock_port_contract_deps, build_clock_port_contract_params,
///     build_clock_port_contract_payload, build_clock_port_contract_report,
///     mock_run_clock_port_contract,
/// };
///
/// // Arrange
/// let deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides::default());
/// let params = build_clock_port_contract_params(ClockPortContractParamsOverrides::default());
/// let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());
/// let runner_fn: RunClockPortContractFn = mock_run_clock_port_contract;
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut future = runner_fn(&deps, params, payload);
/// let polled = future.as_mut().poll(&mut context);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Ok(build_clock_port_contract_report(
///         ClockPortContractReportOverrides::default()
///     )))
/// );
/// ```
pub fn mock_run_clock_port_contract<'a>(
    _deps: &'a ClockPortContractDeps,
    _params: ClockPortContractParams,
    _payload: ClockPortContractPayload,
) -> ClockPortContractFuture<'a> {
    Box::pin(ready(Ok(build_clock_port_contract_report(
        ClockPortContractReportOverrides::default(),
    ))))
}
