//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_idempotency_store_port_contract`] in [`super`].

use crate::call::IdempotencyStoreRegisteredMember;
use crate::declaration::{IdempotencyNamespace, IdempotencyStoreIdentifier};

use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    IdempotencyStorePortContractReport, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams, IdempotencyStorePortContractRunnerPayload,
    IdempotencyStorePortContractRunnerReturn, PreparePortContractSubjectParams,
    PreparePortContractSubjectPayload, PreparedPortContractSubject,
    RunIdempotencyStorePortContractFn, SharedIdempotencyStorePortContractClock,
    SharedIdempotencyStorePortContractSubjectFactory,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_PORT_CONTRACT_SEED: [u8; 32] = [0x6B_u8; 32];
const DEFAULT_GENERATED_CASES_PER_OPERATION: u16 = 2_u16;
const DEFAULT_CLOCK_STEP_MILLIS: u64 = 10_000_u64;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 10_u16;
const DEFAULT_REPORT_CASE_COUNT: u32 = 40_u32;

/// Optional field overrides for [`build_advance_port_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvancePortContractClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvancePortContractClockParams`].
#[must_use]
pub const fn build_advance_port_contract_clock_params(
    overrides: AdvancePortContractClockParamsOverrides,
) -> AdvancePortContractClockParams {
    AdvancePortContractClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_STEP_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_port_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvancePortContractClockPayloadOverrides;

/// Builds valid [`AdvancePortContractClockPayload`].
#[must_use]
pub const fn build_advance_port_contract_clock_payload(
    _overrides: AdvancePortContractClockPayloadOverrides,
) -> AdvancePortContractClockPayload {
    AdvancePortContractClockPayload
}

/// Optional field overrides for [`build_prepare_port_contract_subject_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparePortContractSubjectParamsOverrides {
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional explicit `Option<IdempotencyNamespace>` confining the subject.
    pub confined_namespace: Option<Option<IdempotencyNamespace>>,
}

/// Builds valid [`PreparePortContractSubjectParams`].
#[must_use]
pub fn build_prepare_port_contract_subject_params(
    overrides: PreparePortContractSubjectParamsOverrides,
) -> PreparePortContractSubjectParams {
    PreparePortContractSubjectParams {
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        confined_namespace: overrides.confined_namespace.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_prepare_port_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparePortContractSubjectPayloadOverrides;

/// Builds valid [`PreparePortContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_port_contract_subject_payload(
    _overrides: PreparePortContractSubjectPayloadOverrides,
) -> PreparePortContractSubjectPayload {
    PreparePortContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_port_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparedPortContractSubjectOverrides {
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`PreparedPortContractSubject`] over handed `registered_member` and `clock_driver` collaborators.
#[must_use]
pub fn build_prepared_port_contract_subject(
    registered_member: IdempotencyStoreRegisteredMember,
    clock_driver: SharedIdempotencyStorePortContractClock,
    overrides: PreparedPortContractSubjectOverrides,
) -> PreparedPortContractSubject {
    PreparedPortContractSubject {
        registered_member,
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        clock_driver,
    }
}

/// Optional field overrides for [`build_idempotency_store_port_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePortContractRunnerDepsOverrides;

/// Builds valid [`IdempotencyStorePortContractRunnerDeps`] over the handed `subject_factory` collaborator.
#[must_use]
pub fn build_idempotency_store_port_contract_runner_deps(
    subject_factory: SharedIdempotencyStorePortContractSubjectFactory,
    _overrides: IdempotencyStorePortContractRunnerDepsOverrides,
) -> IdempotencyStorePortContractRunnerDeps {
    IdempotencyStorePortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_idempotency_store_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePortContractRunnerParamsOverrides {
    /// Optional replacement `32`-byte deterministic PRNG seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `generated_cases_per_operation`.
    pub generated_cases_per_operation: Option<u16>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`IdempotencyStorePortContractRunnerParams`].
#[must_use]
pub const fn build_idempotency_store_port_contract_runner_params(
    overrides: IdempotencyStorePortContractRunnerParamsOverrides,
) -> IdempotencyStorePortContractRunnerParams {
    IdempotencyStorePortContractRunnerParams {
        seed: match overrides.seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
        generated_cases_per_operation: match overrides.generated_cases_per_operation {
            Some(count) => count,
            None => DEFAULT_GENERATED_CASES_PER_OPERATION,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_idempotency_store_port_contract_runner_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePortContractRunnerPayloadOverrides;

/// Builds valid [`IdempotencyStorePortContractRunnerPayload`].
#[must_use]
pub const fn build_idempotency_store_port_contract_runner_payload(
    _overrides: IdempotencyStorePortContractRunnerPayloadOverrides,
) -> IdempotencyStorePortContractRunnerPayload {
    IdempotencyStorePortContractRunnerPayload
}

/// Optional field overrides for [`build_idempotency_store_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdempotencyStorePortContractReportOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds valid [`IdempotencyStorePortContractReport`].
#[must_use]
pub const fn build_idempotency_store_port_contract_report(
    overrides: IdempotencyStorePortContractReportOverrides,
) -> IdempotencyStorePortContractReport {
    IdempotencyStorePortContractReport {
        member_identifier: match overrides.member_identifier {
            Some(id) => id,
            None => IdempotencyStoreIdentifier::Redb,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_case_count: match overrides.verified_case_count {
            Some(count) => count,
            None => DEFAULT_REPORT_CASE_COUNT,
        },
    }
}

/// Production-typed function mock implementing [`RunIdempotencyStorePortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_idempotency_store_port_contract(
    _deps: &IdempotencyStorePortContractRunnerDeps,
    _params: IdempotencyStorePortContractRunnerParams,
    _payload: IdempotencyStorePortContractRunnerPayload,
) -> IdempotencyStorePortContractRunnerReturn {
    let _signature_check: RunIdempotencyStorePortContractFn =
        mock_run_idempotency_store_port_contract;
    Ok(build_idempotency_store_port_contract_report(
        IdempotencyStorePortContractReportOverrides::default(),
    ))
}
