//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_cas_port_contract`] in [`super`].

use crate::call::{
    CasConsumerRegressionCase, CasProducerRegressionCase, CasRegisteredMember,
    CasVerifiedTarballFixture, build_cas_verified_tarball_fixture_corpus,
};
use crate::declaration::CasIdentifier;
use crate::reconcile::CasReconcileRegisteredMember;

use super::interface::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload,
    CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS, CasPortContractReport, CasPortContractRunnerDeps,
    CasPortContractRunnerParams, CasPortContractRunnerPayload, CasPortContractRunnerReturn,
    CasPortContractSubjectScenario, PrepareCasPortContractSubjectParams,
    PrepareCasPortContractSubjectPayload, PreparedCasPortContractSubject, RunCasPortContractFn,
    SharedCasPortContractClock, SharedCasPortContractSubjectFactory,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_PORT_CONTRACT_SEED: [u8; 32] = [0x6B_u8; 32];
const DEFAULT_SEEDED_CASES: u32 = 4_u32;
const DEFAULT_CLOCK_STEP_MILLIS: u64 = 10_000_u64;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 7_u16;
const DEFAULT_REPORT_CASE_COUNT: u64 = 28_u64;

/// Optional field overrides for [`build_advance_cas_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCasContractClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceCasContractClockParams`].
#[must_use]
pub const fn build_advance_cas_contract_clock_params(
    overrides: AdvanceCasContractClockParamsOverrides,
) -> AdvanceCasContractClockParams {
    AdvanceCasContractClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_STEP_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_cas_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceCasContractClockPayloadOverrides;

/// Builds valid [`AdvanceCasContractClockPayload`].
#[must_use]
pub const fn build_advance_cas_contract_clock_payload(
    _overrides: AdvanceCasContractClockPayloadOverrides,
) -> AdvanceCasContractClockPayload {
    AdvanceCasContractClockPayload
}

/// Optional field overrides for [`build_prepare_cas_port_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareCasPortContractSubjectParamsOverrides {
    /// Optional replacement [`CasPortContractSubjectScenario`].
    pub scenario: Option<CasPortContractSubjectScenario>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
}

/// Builds valid [`PrepareCasPortContractSubjectParams`].
#[must_use]
pub const fn build_prepare_cas_port_contract_subject_params(
    overrides: PrepareCasPortContractSubjectParamsOverrides,
) -> PrepareCasPortContractSubjectParams {
    PrepareCasPortContractSubjectParams {
        scenario: match overrides.scenario {
            Some(scenario) => scenario,
            None => CasPortContractSubjectScenario::Healthy,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
        lease_duration_millis: match overrides.lease_duration_millis {
            Some(duration) => duration,
            None => CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_prepare_cas_port_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareCasPortContractSubjectPayloadOverrides;

/// Builds valid [`PrepareCasPortContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_cas_port_contract_subject_payload(
    _overrides: PrepareCasPortContractSubjectPayloadOverrides,
) -> PrepareCasPortContractSubjectPayload {
    PrepareCasPortContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_cas_port_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreparedCasPortContractSubjectOverrides {
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`PreparedCasPortContractSubject`] over handed `call_member`, `reconcile_member`, and `clock_driver` collaborators.
#[must_use]
pub fn build_prepared_cas_port_contract_subject(
    call_member: CasRegisteredMember,
    reconcile_member: CasReconcileRegisteredMember,
    clock_driver: SharedCasPortContractClock,
    overrides: PreparedCasPortContractSubjectOverrides,
) -> PreparedCasPortContractSubject {
    PreparedCasPortContractSubject {
        call_member,
        reconcile_member,
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        clock_driver,
    }
}

/// Optional field overrides for [`build_cas_port_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasPortContractRunnerDepsOverrides;

/// Builds valid [`CasPortContractRunnerDeps`] over the handed `subject_factory` collaborator.
#[must_use]
pub fn build_cas_port_contract_runner_deps(
    subject_factory: SharedCasPortContractSubjectFactory,
    _overrides: CasPortContractRunnerDepsOverrides,
) -> CasPortContractRunnerDeps {
    CasPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_cas_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasPortContractRunnerParamsOverrides {
    /// Optional replacement `32`-byte deterministic PRNG seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `seeded_cases`.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `lease_duration_millis`.
    pub lease_duration_millis: Option<u64>,
}

/// Builds valid [`CasPortContractRunnerParams`].
#[must_use]
pub const fn build_cas_port_contract_runner_params(
    overrides: CasPortContractRunnerParamsOverrides,
) -> CasPortContractRunnerParams {
    CasPortContractRunnerParams {
        seed: match overrides.seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
        seeded_cases: match overrides.seeded_cases {
            Some(count) => count,
            None => DEFAULT_SEEDED_CASES,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
        lease_duration_millis: match overrides.lease_duration_millis {
            Some(duration) => duration,
            None => CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_cas_port_contract_runner_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasPortContractRunnerPayloadOverrides {
    /// Optional replacement verified tarball fixture corpus.
    pub verified_tarball_fixtures: Option<Vec<CasVerifiedTarballFixture>>,
    /// Optional replacement producer-contract regression cases.
    pub producer_regressions: Option<Vec<CasProducerRegressionCase>>,
    /// Optional replacement consumer-contract regression cases.
    pub consumer_regressions: Option<Vec<CasConsumerRegressionCase>>,
}

/// Builds valid [`CasPortContractRunnerPayload`] defaulting to [`build_cas_verified_tarball_fixture_corpus`].
#[must_use]
pub fn build_cas_port_contract_runner_payload(
    overrides: CasPortContractRunnerPayloadOverrides,
) -> CasPortContractRunnerPayload {
    CasPortContractRunnerPayload {
        verified_tarball_fixtures: overrides
            .verified_tarball_fixtures
            .unwrap_or_else(build_cas_verified_tarball_fixture_corpus),
        producer_regressions: overrides.producer_regressions.unwrap_or_default(),
        consumer_regressions: overrides.consumer_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cas_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasPortContractReportOverrides {
    /// Optional replacement [`CasIdentifier`].
    pub member_identifier: Option<CasIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u64>,
}

/// Builds valid [`CasPortContractReport`].
#[must_use]
pub const fn build_cas_port_contract_report(
    overrides: CasPortContractReportOverrides,
) -> CasPortContractReport {
    CasPortContractReport {
        member_identifier: match overrides.member_identifier {
            Some(id) => id,
            None => CasIdentifier::Filesystem,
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

/// Production-typed function mock implementing [`RunCasPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_cas_port_contract(
    _deps: &CasPortContractRunnerDeps,
    _params: CasPortContractRunnerParams,
    _payload: CasPortContractRunnerPayload,
) -> CasPortContractRunnerReturn {
    let _signature_check: RunCasPortContractFn = mock_run_cas_port_contract;
    Ok(build_cas_port_contract_report(
        CasPortContractReportOverrides::default(),
    ))
}
