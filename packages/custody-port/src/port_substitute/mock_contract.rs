//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_custody_port_contract`] in [`super`].

use std::future::ready;

use crate::call::CustodyCallMember;
use crate::declaration::CustodyIdentifier;

use super::interface::{
    CustodyPortContractDeps, CustodyPortContractFuture, CustodyPortContractParams,
    CustodyPortContractPayload, CustodyPortContractReport, CustodySubstituteState,
    DEFAULT_CUSTODY_PORT_CONTRACT_SAMPLE_COUNT, PrepareCustodyPortContractSubjectParams,
    PrepareCustodyPortContractSubjectPayload, PreparedCustodyPortContractSubject,
    RunCustodyPortContractFn, SetCustodyContractFaultStateParams,
    SetCustodyContractFaultStatePayload, SharedCustodyPortContractFaultController,
    SharedCustodyPortContractSubjectFactory,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_PORT_CONTRACT_SEED: u64 = 1_u64;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 10_u16;
const DEFAULT_VERIFIED_CASE_COUNT: u32 = 40_u32;

/// Optional field overrides for [`build_set_custody_contract_fault_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetCustodyContractFaultStateParamsOverrides {
    /// Optional replacement `target_state`.
    pub target_state: Option<CustodySubstituteState>,
}

/// Builds valid [`SetCustodyContractFaultStateParams`].
#[must_use]
pub const fn build_set_custody_contract_fault_state_params(
    overrides: SetCustodyContractFaultStateParamsOverrides,
) -> SetCustodyContractFaultStateParams {
    SetCustodyContractFaultStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => CustodySubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_set_custody_contract_fault_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetCustodyContractFaultStatePayloadOverrides;

/// Builds valid [`SetCustodyContractFaultStatePayload`].
#[must_use]
pub const fn build_set_custody_contract_fault_state_payload(
    _overrides: SetCustodyContractFaultStatePayloadOverrides,
) -> SetCustodyContractFaultStatePayload {
    SetCustodyContractFaultStatePayload
}

/// Optional field overrides for [`build_prepare_custody_port_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareCustodyPortContractSubjectParamsOverrides {
    /// Optional replacement `initial_state`.
    pub initial_state: Option<CustodySubstituteState>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`PrepareCustodyPortContractSubjectParams`].
#[must_use]
pub const fn build_prepare_custody_port_contract_subject_params(
    overrides: PrepareCustodyPortContractSubjectParamsOverrides,
) -> PrepareCustodyPortContractSubjectParams {
    PrepareCustodyPortContractSubjectParams {
        initial_state: match overrides.initial_state {
            Some(state) => state,
            None => CustodySubstituteState::Healthy,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_prepare_custody_port_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareCustodyPortContractSubjectPayloadOverrides;

/// Builds valid [`PrepareCustodyPortContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_custody_port_contract_subject_payload(
    _overrides: PrepareCustodyPortContractSubjectPayloadOverrides,
) -> PrepareCustodyPortContractSubjectPayload {
    PrepareCustodyPortContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_custody_port_contract_subject`].
#[derive(Clone, Default)]
pub struct PreparedCustodyPortContractSubjectOverrides {
    /// Optional explicit `Option<SharedCustodyPortContractFaultController>` (`Some(None)` clears, `Some(Some(c))` sets).
    pub fault_controller: Option<Option<SharedCustodyPortContractFaultController>>,
}

/// Builds valid [`PreparedCustodyPortContractSubject`] taking handed `member` ahead of `overrides`.
#[must_use]
pub fn build_prepared_custody_port_contract_subject(
    member: CustodyCallMember,
    overrides: PreparedCustodyPortContractSubjectOverrides,
) -> PreparedCustodyPortContractSubject {
    PreparedCustodyPortContractSubject {
        member,
        fault_controller: overrides.fault_controller.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_custody_port_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodyPortContractDepsOverrides;

/// Builds valid [`CustodyPortContractDeps`] taking handed `subject_factory` ahead of `overrides`.
#[must_use]
pub fn build_custody_port_contract_deps(
    subject_factory: SharedCustodyPortContractSubjectFactory,
    _overrides: CustodyPortContractDepsOverrides,
) -> CustodyPortContractDeps {
    CustodyPortContractDeps { subject_factory }
}

/// Optional field overrides for [`build_custody_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodyPortContractParamsOverrides {
    /// Optional replacement deterministic `seed`.
    pub seed: Option<u64>,
    /// Optional replacement `sample_count`.
    pub sample_count: Option<u32>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`CustodyPortContractParams`].
#[must_use]
pub const fn build_custody_port_contract_params(
    overrides: CustodyPortContractParamsOverrides,
) -> CustodyPortContractParams {
    CustodyPortContractParams {
        seed: match overrides.seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
        sample_count: match overrides.sample_count {
            Some(count) => count,
            None => DEFAULT_CUSTODY_PORT_CONTRACT_SAMPLE_COUNT,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_custody_port_contract_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodyPortContractPayloadOverrides;

/// Builds valid [`CustodyPortContractPayload`].
#[must_use]
pub const fn build_custody_port_contract_payload(
    _overrides: CustodyPortContractPayloadOverrides,
) -> CustodyPortContractPayload {
    CustodyPortContractPayload
}

/// Optional field overrides for [`build_custody_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodyPortContractReportOverrides {
    /// Optional replacement [`CustodyIdentifier`].
    pub member_identifier: Option<CustodyIdentifier>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
    /// Optional replacement `outer_edge_fault_checks_executed`.
    pub outer_edge_fault_checks_executed: Option<bool>,
}

/// Builds valid [`CustodyPortContractReport`].
#[must_use]
pub const fn build_custody_port_contract_report(
    overrides: CustodyPortContractReportOverrides,
) -> CustodyPortContractReport {
    CustodyPortContractReport {
        member_identifier: match overrides.member_identifier {
            Some(id) => id,
            None => CustodyIdentifier::Keyring,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_case_count: match overrides.verified_case_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CASE_COUNT,
        },
        outer_edge_fault_checks_executed: match overrides.outer_edge_fault_checks_executed {
            Some(flag) => flag,
            None => true,
        },
    }
}

/// Production-typed function mock implementing [`RunCustodyPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_custody_port_contract<'a>(
    _deps: &'a CustodyPortContractDeps,
    _params: CustodyPortContractParams,
    _payload: CustodyPortContractPayload,
) -> CustodyPortContractFuture<'a> {
    let _signature_check: RunCustodyPortContractFn = mock_run_custody_port_contract;
    Box::pin(ready(Ok(build_custody_port_contract_report(
        CustodyPortContractReportOverrides::default(),
    ))))
}
