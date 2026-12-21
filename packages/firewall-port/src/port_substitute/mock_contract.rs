//! Reusable `test-support` builders for port-contract harness/runner/failure-detail structs and production-typed function mock [`mock_run_firewall_port_contract`] in [`super`].

use std::fmt::{Debug, Formatter};
use std::future::ready;

use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, IdempotencyStorePlanParamsOverrides,
    build_idempotency_store_plan_params,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorConstructorParamsOverrides,
    build_idempotency_store_error,
};
use idempotency_store_port::port_substitute::SharedIdempotencyStorePortContractClock;

use crate::call::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FirewallConsumerRegressionCase, FirewallProducerRegressionCase,
    FirewallRegisteredMember,
};
use crate::declaration::FirewallIdentifier;
use crate::error::{FirewallError, FirewallErrorConstructorParamsOverrides, build_firewall_error};
use crate::reconcile::{
    FirewallReconcileError, FirewallReconcileFingerprintContext,
    FirewallReconcileFingerprintContextConstructorParamsOverrides,
    build_firewall_reconcile_fingerprint_context,
};

use super::interface::{
    FirewallClockFailureDetail, FirewallPortContractCheck, FirewallPortContractDeps,
    FirewallPortContractFailureDetail, FirewallPortContractFuture, FirewallPortContractParams,
    FirewallPortContractPayload, FirewallPortContractSuccessReturn, FirewallSubjectFailureDetail,
    FirewallSubstituteState, FirewallUnexpectedCallErrorDetail,
    FirewallUnexpectedReconcileErrorDetail, PrepareFirewallContractSubjectParams,
    PrepareFirewallContractSubjectPayload, PreparedFirewallContractSubject,
    RunFirewallPortContractFn, SharedFirewallPortContractSubjectFactory,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_SAMPLES_PER_FORM: usize = 2_usize;
const DEFAULT_CLOCK_STEP_MILLIS: u64 = 10_000_u64;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 6_u16;
const DEFAULT_VERIFIED_PRODUCER_INVOCATIONS: usize = 8_usize;
const DEFAULT_VERIFIED_CONSUMER_CASES: usize = 16_usize;
const DEFAULT_VERIFIED_STATEFUL_TRANSITIONS: u32 = 24_u32;

/// Optional field overrides for [`build_prepare_firewall_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareFirewallContractSubjectParamsOverrides {
    /// Optional replacement `initial_state`.
    pub initial_state: Option<FirewallSubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`PrepareFirewallContractSubjectParams`].
#[must_use]
pub const fn build_prepare_firewall_contract_subject_params(
    overrides: PrepareFirewallContractSubjectParamsOverrides,
) -> PrepareFirewallContractSubjectParams {
    PrepareFirewallContractSubjectParams {
        initial_state: match overrides.initial_state {
            Some(state) => state,
            None => FirewallSubstituteState::Healthy,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Fieldless overrides struct for [`build_prepare_firewall_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareFirewallContractSubjectPayloadOverrides;

/// Builds valid [`PrepareFirewallContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_firewall_contract_subject_payload(
    _overrides: PrepareFirewallContractSubjectPayloadOverrides,
) -> PrepareFirewallContractSubjectPayload {
    PrepareFirewallContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_firewall_contract_subject`].
#[derive(Clone, Default)]
pub struct PreparedFirewallContractSubjectOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`FirewallReconcileFingerprintContext`].
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

impl Debug for PreparedFirewallContractSubjectOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedFirewallContractSubjectOverrides")
            .field("store_identifier", &self.store_identifier)
            .field("store_plan_params", &self.store_plan_params)
            .field("fingerprint_context", &self.fingerprint_context)
            .field("current_unix_millis", &self.current_unix_millis)
            .finish()
    }
}

/// Builds valid [`PreparedFirewallContractSubject`], taking handed `registered_member`, `recovery_member`, `idempotency_store`, and `clock_driver` ahead of `overrides`.
#[must_use]
pub fn build_prepared_firewall_contract_subject(
    registered_member: FirewallRegisteredMember,
    recovery_member: FirewallRegisteredMember,
    idempotency_store: IdempotencyStoreCallDeps,
    clock_driver: SharedIdempotencyStorePortContractClock,
    overrides: PreparedFirewallContractSubjectOverrides,
) -> PreparedFirewallContractSubject {
    PreparedFirewallContractSubject {
        registered_member,
        recovery_member,
        idempotency_store,
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides.store_plan_params.unwrap_or_else(|| {
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
        }),
        fingerprint_context: overrides.fingerprint_context.unwrap_or_else(|| {
            build_firewall_reconcile_fingerprint_context(
                FirewallReconcileFingerprintContextConstructorParamsOverrides::default(),
            )
        }),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        clock_driver,
    }
}

/// Fieldless overrides struct for [`build_firewall_port_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallPortContractDepsOverrides;

/// Builds valid [`FirewallPortContractDeps`], taking handed `subject_factory` ahead of `_overrides`.
#[must_use]
pub fn build_firewall_port_contract_deps(
    subject_factory: SharedFirewallPortContractSubjectFactory,
    _overrides: FirewallPortContractDepsOverrides,
) -> FirewallPortContractDeps {
    FirewallPortContractDeps { subject_factory }
}

/// Optional field overrides for [`build_firewall_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallPortContractParamsOverrides {
    /// Optional replacement `samples_per_form`.
    pub samples_per_form: Option<usize>,
    /// Optional replacement `32`-byte PRNG `rng_seed`.
    pub rng_seed: Option<[u8; 32]>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`FirewallPortContractParams`].
#[must_use]
pub const fn build_firewall_port_contract_params(
    overrides: FirewallPortContractParamsOverrides,
) -> FirewallPortContractParams {
    FirewallPortContractParams {
        samples_per_form: match overrides.samples_per_form {
            Some(count) => count,
            None => DEFAULT_SAMPLES_PER_FORM,
        },
        rng_seed: match overrides.rng_seed {
            Some(seed) => seed,
            None => FIREWALL_CONTRACT_DEFAULT_SEED,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_firewall_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallPortContractPayloadOverrides {
    /// Optional replacement persisted producer regression cases.
    pub producer_regressions: Option<Vec<FirewallProducerRegressionCase>>,
    /// Optional replacement persisted consumer regression cases.
    pub consumer_regressions: Option<Vec<FirewallConsumerRegressionCase>>,
}

/// Builds valid [`FirewallPortContractPayload`].
#[must_use]
pub fn build_firewall_port_contract_payload(
    overrides: FirewallPortContractPayloadOverrides,
) -> FirewallPortContractPayload {
    FirewallPortContractPayload {
        producer_regressions: overrides.producer_regressions.unwrap_or_default(),
        consumer_regressions: overrides.consumer_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_firewall_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallPortContractSuccessReturnOverrides {
    /// Optional replacement [`FirewallIdentifier`].
    pub identifier: Option<FirewallIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_producer_invocations`.
    pub verified_producer_invocations: Option<usize>,
    /// Optional replacement `verified_consumer_cases`.
    pub verified_consumer_cases: Option<usize>,
    /// Optional replacement `verified_stateful_transitions`.
    pub verified_stateful_transitions: Option<u32>,
}

/// Builds valid [`FirewallPortContractSuccessReturn`].
#[must_use]
pub const fn build_firewall_port_contract_success_return(
    overrides: FirewallPortContractSuccessReturnOverrides,
) -> FirewallPortContractSuccessReturn {
    FirewallPortContractSuccessReturn {
        identifier: match overrides.identifier {
            Some(id) => id,
            None => FirewallIdentifier::Linux,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_producer_invocations: match overrides.verified_producer_invocations {
            Some(count) => count,
            None => DEFAULT_VERIFIED_PRODUCER_INVOCATIONS,
        },
        verified_consumer_cases: match overrides.verified_consumer_cases {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CONSUMER_CASES,
        },
        verified_stateful_transitions: match overrides.verified_stateful_transitions {
            Some(count) => count,
            None => DEFAULT_VERIFIED_STATEFUL_TRANSITIONS,
        },
    }
}

/// Optional field overrides for [`build_firewall_subject_failure_detail`].
#[derive(Debug, Default)]
pub struct FirewallSubjectFailureDetailOverrides {
    /// Optional replacement [`FirewallPortContractCheck`].
    pub check: Option<FirewallPortContractCheck>,
    /// Optional replacement requested [`FirewallSubstituteState`].
    pub requested_state: Option<FirewallSubstituteState>,
    /// Optional replacement [`FirewallError`] source.
    pub source: Option<FirewallError>,
}

/// Builds valid [`FirewallSubjectFailureDetail`].
#[must_use]
pub fn build_firewall_subject_failure_detail(
    overrides: FirewallSubjectFailureDetailOverrides,
) -> FirewallSubjectFailureDetail {
    FirewallSubjectFailureDetail {
        check: overrides
            .check
            .unwrap_or(FirewallPortContractCheck::ProducerAndConsumerBaseline),
        requested_state: overrides
            .requested_state
            .unwrap_or(FirewallSubstituteState::Healthy),
        source: overrides.source.unwrap_or_else(|| {
            build_firewall_error(FirewallErrorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_firewall_clock_failure_detail`].
#[derive(Debug, Default)]
pub struct FirewallClockFailureDetailOverrides {
    /// Optional replacement [`FirewallPortContractCheck`].
    pub check: Option<FirewallPortContractCheck>,
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
    /// Optional replacement [`IdempotencyStoreError`] source.
    pub source: Option<IdempotencyStoreError>,
}

/// Builds valid [`FirewallClockFailureDetail`].
#[must_use]
pub fn build_firewall_clock_failure_detail(
    overrides: FirewallClockFailureDetailOverrides,
) -> FirewallClockFailureDetail {
    FirewallClockFailureDetail {
        check: overrides.check.unwrap_or(
            FirewallPortContractCheck::MonotonicFencingKeyMismatchAndSupersededRejection,
        ),
        delta_millis: overrides.delta_millis.unwrap_or(DEFAULT_CLOCK_STEP_MILLIS),
        source:
            overrides.source.unwrap_or_else(|| {
                build_idempotency_store_error(
                    IdempotencyStoreErrorConstructorParamsOverrides::default(),
                )
            }),
    }
}

/// Optional field overrides for [`build_firewall_unexpected_call_error_detail`].
#[derive(Debug, Default)]
pub struct FirewallUnexpectedCallErrorDetailOverrides {
    /// Optional replacement [`FirewallPortContractCheck`].
    pub check: Option<FirewallPortContractCheck>,
    /// Optional replacement secret-free diagnostic.
    pub diagnostic: Option<String>,
    /// Optional replacement [`FirewallError`] source.
    pub source: Option<FirewallError>,
}

/// Builds valid [`FirewallUnexpectedCallErrorDetail`].
#[must_use]
pub fn build_firewall_unexpected_call_error_detail(
    overrides: FirewallUnexpectedCallErrorDetailOverrides,
) -> FirewallUnexpectedCallErrorDetail {
    FirewallUnexpectedCallErrorDetail {
        check: overrides
            .check
            .unwrap_or(FirewallPortContractCheck::CompensableLifecycleAndIdempotentRollback),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| "default unexpected firewall error diagnostic".to_owned()),
        source: overrides.source.unwrap_or_else(|| {
            build_firewall_error(FirewallErrorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_firewall_unexpected_reconcile_error_detail`].
#[derive(Debug, Default)]
pub struct FirewallUnexpectedReconcileErrorDetailOverrides {
    /// Optional replacement [`FirewallPortContractCheck`].
    pub check: Option<FirewallPortContractCheck>,
    /// Optional replacement secret-free diagnostic.
    pub diagnostic: Option<String>,
    /// Optional replacement [`FirewallReconcileError`] source.
    pub source: Option<FirewallReconcileError>,
}

/// Builds valid [`FirewallUnexpectedReconcileErrorDetail`].
#[must_use]
pub fn build_firewall_unexpected_reconcile_error_detail(
    overrides: FirewallUnexpectedReconcileErrorDetailOverrides,
) -> FirewallUnexpectedReconcileErrorDetail {
    FirewallUnexpectedReconcileErrorDetail {
        check: overrides
            .check
            .unwrap_or(FirewallPortContractCheck::LapsedLeaseReconcileReexecuteAndObservedOnHost),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| "default unexpected reconcile error diagnostic".to_owned()),
        source: overrides
            .source
            .unwrap_or(FirewallReconcileError::ZeroCallStartTimestamp),
    }
}

/// Optional field overrides for [`build_firewall_port_contract_failure_detail`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallPortContractFailureDetailOverrides {
    /// Optional replacement [`FirewallPortContractCheck`].
    pub check: Option<FirewallPortContractCheck>,
    /// Optional replacement secret-free diagnostic.
    pub diagnostic: Option<String>,
}

/// Builds valid [`FirewallPortContractFailureDetail`].
#[must_use]
pub fn build_firewall_port_contract_failure_detail(
    overrides: FirewallPortContractFailureDetailOverrides,
) -> FirewallPortContractFailureDetail {
    FirewallPortContractFailureDetail {
        check: overrides
            .check
            .unwrap_or(FirewallPortContractCheck::CompensableLifecycleAndIdempotentRollback),
        diagnostic: overrides
            .diagnostic
            .unwrap_or_else(|| "default port contract failure diagnostic".to_owned()),
    }
}

/// Production-typed standalone function mock implementing [`RunFirewallPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_firewall_port_contract<'a>(
    _deps: &'a FirewallPortContractDeps,
    _params: FirewallPortContractParams,
    _payload: FirewallPortContractPayload,
) -> FirewallPortContractFuture<'a> {
    let _type_check: RunFirewallPortContractFn = mock_run_firewall_port_contract;
    Box::pin(ready(Ok(build_firewall_port_contract_success_return(
        FirewallPortContractSuccessReturnOverrides::default(),
    ))))
}
