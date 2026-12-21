//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_credential_store_port_contract`] in [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, build_idempotency_store_call_deps,
};

use crate::call::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreMemberHandle, PreSeededActiveSlotsMap,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreIdentifier,
    build_credential_store_declaration,
};

use super::interface::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    CredentialStorePortContractFn, CredentialStorePortContractFuture,
    CredentialStorePortContractReport, CredentialStorePortContractRunnerDeps,
    CredentialStorePortContractRunnerParams, CredentialStorePortContractRunnerPayload,
    PrepareCredentialStoreContractSubjectParams, PrepareCredentialStoreContractSubjectPayload,
    PreparedCredentialStoreContractSubject, SharedCredentialStorePortContractClock,
    SharedCredentialStorePortContractSubjectFactory,
};
use super::mock::{DEFAULT_INITIAL_UNIX_MILLIS, build_default_backing_idempotency_store_params};

const DEFAULT_PORT_CONTRACT_SEED: [u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH] =
    [0x7D_u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH];
const DEFAULT_SAMPLE_COUNT_PER_FORM: u32 = 2_u32;
const DEFAULT_CLOCK_STEP_MILLIS: u64 = 10_000_u64;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 8_u16;
const DEFAULT_CASES_VERIFIED: u32 = 32_u32;

/// Optional field overrides for [`build_advance_credential_store_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCredentialStoreContractClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceCredentialStoreContractClockParams`].
#[must_use]
pub const fn build_advance_credential_store_contract_clock_params(
    overrides: AdvanceCredentialStoreContractClockParamsOverrides,
) -> AdvanceCredentialStoreContractClockParams {
    AdvanceCredentialStoreContractClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_STEP_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_credential_store_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCredentialStoreContractClockPayloadOverrides {}

/// Builds valid [`AdvanceCredentialStoreContractClockPayload`].
#[must_use]
pub const fn build_advance_credential_store_contract_clock_payload(
    overrides: AdvanceCredentialStoreContractClockPayloadOverrides,
) -> AdvanceCredentialStoreContractClockPayload {
    let AdvanceCredentialStoreContractClockPayloadOverrides {} = overrides;
    AdvanceCredentialStoreContractClockPayload {}
}

/// Optional field overrides for [`build_prepare_credential_store_contract_subject_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareCredentialStoreContractSubjectParamsOverrides {
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional explicit `Option<CredentialStoreHolderScope>` confining the prepared subject.
    pub confined_holder_scope: Option<Option<CredentialStoreHolderScope>>,
}

/// Builds valid [`PrepareCredentialStoreContractSubjectParams`].
#[must_use]
pub fn build_prepare_credential_store_contract_subject_params(
    overrides: PrepareCredentialStoreContractSubjectParamsOverrides,
) -> PrepareCredentialStoreContractSubjectParams {
    PrepareCredentialStoreContractSubjectParams {
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        confined_holder_scope: overrides.confined_holder_scope.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_prepare_credential_store_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareCredentialStoreContractSubjectPayloadOverrides {}

/// Builds valid [`PrepareCredentialStoreContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_credential_store_contract_subject_payload(
    overrides: PrepareCredentialStoreContractSubjectPayloadOverrides,
) -> PrepareCredentialStoreContractSubjectPayload {
    let PrepareCredentialStoreContractSubjectPayloadOverrides {} = overrides;
    PrepareCredentialStoreContractSubjectPayload {}
}

/// Optional field overrides for [`build_prepared_credential_store_contract_subject`].
#[derive(Clone, Debug, Default)]
pub struct PreparedCredentialStoreContractSubjectOverrides {
    /// Optional replacement effective [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
    /// Optional replacement backing [`IdempotencyStoreCallDeps`].
    pub idempotency_store_deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement backing [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `pre_seeded_active_slots`.
    pub pre_seeded_active_slots: Option<PreSeededActiveSlotsMap>,
}

/// Builds valid [`PreparedCredentialStoreContractSubject`] over handed `port` and `clock_driver` collaborators.
#[must_use]
pub fn build_prepared_credential_store_contract_subject(
    port: CredentialStoreMemberHandle,
    clock_driver: SharedCredentialStorePortContractClock,
    overrides: PreparedCredentialStoreContractSubjectOverrides,
) -> PreparedCredentialStoreContractSubject {
    PreparedCredentialStoreContractSubject {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        port,
        idempotency_store_deps: overrides
            .idempotency_store_deps
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
        idempotency_store_params: overrides
            .idempotency_store_params
            .unwrap_or_else(build_default_backing_idempotency_store_params),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        pre_seeded_active_slots: overrides.pre_seeded_active_slots.unwrap_or_default(),
        clock_driver,
    }
}

/// Optional field overrides for [`build_credential_store_port_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialStorePortContractRunnerDepsOverrides {}

/// Builds valid [`CredentialStorePortContractRunnerDeps`] over the handed `subject_factory` collaborator.
#[must_use]
pub fn build_credential_store_port_contract_runner_deps(
    subject_factory: SharedCredentialStorePortContractSubjectFactory,
    overrides: CredentialStorePortContractRunnerDepsOverrides,
) -> CredentialStorePortContractRunnerDeps {
    let CredentialStorePortContractRunnerDepsOverrides {} = overrides;
    CredentialStorePortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_credential_store_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialStorePortContractRunnerParamsOverrides {
    /// Optional replacement `sample_count_per_form`.
    pub sample_count_per_form: Option<u32>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`CredentialStorePortContractRunnerParams`].
#[must_use]
pub const fn build_credential_store_port_contract_runner_params(
    overrides: CredentialStorePortContractRunnerParamsOverrides,
) -> CredentialStorePortContractRunnerParams {
    CredentialStorePortContractRunnerParams {
        sample_count_per_form: match overrides.sample_count_per_form {
            Some(count) => count,
            None => DEFAULT_SAMPLE_COUNT_PER_FORM,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_credential_store_port_contract_runner_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialStorePortContractRunnerPayloadOverrides {
    /// Optional replacement `256`-bit `ChaCha` deterministic seed.
    pub deterministic_seed: Option<[u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH]>,
}

/// Builds valid [`CredentialStorePortContractRunnerPayload`].
#[must_use]
pub const fn build_credential_store_port_contract_runner_payload(
    overrides: CredentialStorePortContractRunnerPayloadOverrides,
) -> CredentialStorePortContractRunnerPayload {
    CredentialStorePortContractRunnerPayload {
        deterministic_seed: match overrides.deterministic_seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
    }
}

/// Optional field overrides for [`build_credential_store_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredentialStorePortContractReportOverrides {
    /// Optional replacement [`CredentialStoreIdentifier`].
    pub member_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<u32>,
}

/// Builds valid [`CredentialStorePortContractReport`].
#[must_use]
pub const fn build_credential_store_port_contract_report(
    overrides: CredentialStorePortContractReportOverrides,
) -> CredentialStorePortContractReport {
    CredentialStorePortContractReport {
        member_identifier: match overrides.member_identifier {
            Some(id) => id,
            None => CredentialStoreIdentifier::MacosKeychain,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        cases_verified: match overrides.cases_verified {
            Some(count) => count,
            None => DEFAULT_CASES_VERIFIED,
        },
    }
}

/// Production-typed standalone function mock implementing [`CredentialStorePortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_credential_store_port_contract<'a>(
    _deps: &'a CredentialStorePortContractRunnerDeps,
    _params: CredentialStorePortContractRunnerParams,
    _payload: CredentialStorePortContractRunnerPayload,
) -> CredentialStorePortContractFuture<'a> {
    let _signature_check: CredentialStorePortContractFn = mock_run_credential_store_port_contract;
    Box::pin(std::future::ready(Ok(
        build_credential_store_port_contract_report(
            CredentialStorePortContractReportOverrides::default(),
        ),
    )))
}
