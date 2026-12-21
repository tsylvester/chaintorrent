//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_operator_escalation_port_contract`] in [`super`].

use std::collections::BTreeSet;

use idempotency_store_port::declaration::RetentionAndLeasePolicy;

use crate::call::OperatorEscalationPortHandle;
use crate::declaration::{OperatorEscalationIdentifier, OperatorEscalationMemberDeclaration};
use crate::reconcile::EscalationDigestKeyMaterial;

use super::interface::{
    DEFAULT_PORT_CONTRACT_SAMPLES_PER_FORM, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractFaultCoverage, OperatorEscalationPortContractFuture,
    OperatorEscalationPortContractReport, OperatorEscalationPortContractRunnerDeps,
    OperatorEscalationPortContractRunnerParams, OperatorEscalationPortContractRunnerPayload,
    PrepareEscalationPortContractSubjectParams, PrepareEscalationPortContractSubjectPayload,
    PreparedEscalationPortContractSubject, RunOperatorEscalationPortContractFn,
    SharedOperatorEscalationPortContractController,
    SharedOperatorEscalationPortContractSubjectFactory,
};
use super::mock::{
    DEFAULT_INITIAL_UNIX_MILLIS, build_default_digest_witness, build_default_timing_policy,
};

const DEFAULT_PORT_CONTRACT_SEED: u64 = 0xE5CA_1A7E_2026_0001_u64;
const DEFAULT_REPORT_VERIFIED_CASE_COUNT: u32 = 48_u32;

/// Optional field overrides for [`build_prepare_escalation_port_contract_subject_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepareEscalationPortContractSubjectParamsOverrides {
    /// Optional explicit `Option<OperatorEscalationMemberDeclaration>` overriding the subject declaration.
    pub declaration_override: Option<Option<OperatorEscalationMemberDeclaration>>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`PrepareEscalationPortContractSubjectParams`].
#[must_use]
pub fn build_prepare_escalation_port_contract_subject_params(
    overrides: PrepareEscalationPortContractSubjectParamsOverrides,
) -> PrepareEscalationPortContractSubjectParams {
    PrepareEscalationPortContractSubjectParams {
        declaration_override: overrides.declaration_override.unwrap_or(None),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_prepare_escalation_port_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrepareEscalationPortContractSubjectPayloadOverrides;

/// Builds valid [`PrepareEscalationPortContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_escalation_port_contract_subject_payload(
    _overrides: PrepareEscalationPortContractSubjectPayloadOverrides,
) -> PrepareEscalationPortContractSubjectPayload {
    PrepareEscalationPortContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_escalation_port_contract_subject`].
#[derive(Clone, Default)]
pub struct PreparedEscalationPortContractSubjectOverrides {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`].
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
    /// Optional replacement [`EscalationDigestKeyMaterial`].
    pub digest_witness: Option<EscalationDigestKeyMaterial>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional explicit `Option<SharedOperatorEscalationPortContractController>`.
    pub fault_controller: Option<Option<SharedOperatorEscalationPortContractController>>,
}

/// Builds valid [`PreparedEscalationPortContractSubject`] over handed `port` collaborator ahead of `overrides`.
#[must_use]
pub fn build_prepared_escalation_port_contract_subject(
    port: OperatorEscalationPortHandle,
    overrides: PreparedEscalationPortContractSubjectOverrides,
) -> PreparedEscalationPortContractSubject {
    PreparedEscalationPortContractSubject {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| OperatorEscalationIdentifier::Ipc.canonical_declaration()),
        port,
        digest_witness: overrides
            .digest_witness
            .unwrap_or_else(build_default_digest_witness),
        timing_policy: overrides
            .timing_policy
            .unwrap_or_else(build_default_timing_policy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        fault_controller: overrides.fault_controller.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_operator_escalation_port_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationPortContractRunnerDepsOverrides;

/// Builds valid [`OperatorEscalationPortContractRunnerDeps`] over the handed `subject_factory` collaborator.
#[must_use]
pub fn build_operator_escalation_port_contract_runner_deps(
    subject_factory: SharedOperatorEscalationPortContractSubjectFactory,
    _overrides: OperatorEscalationPortContractRunnerDepsOverrides,
) -> OperatorEscalationPortContractRunnerDeps {
    OperatorEscalationPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_operator_escalation_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationPortContractRunnerParamsOverrides {
    /// Optional replacement `sample_count_per_form`.
    pub sample_count_per_form: Option<u32>,
    /// Optional replacement `deterministic_seed`.
    pub deterministic_seed: Option<u64>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement [`OperatorEscalationPortContractFaultCoverage`].
    pub fault_coverage: Option<OperatorEscalationPortContractFaultCoverage>,
}

/// Builds valid [`OperatorEscalationPortContractRunnerParams`].
#[must_use]
pub const fn build_operator_escalation_port_contract_runner_params(
    overrides: OperatorEscalationPortContractRunnerParamsOverrides,
) -> OperatorEscalationPortContractRunnerParams {
    OperatorEscalationPortContractRunnerParams {
        sample_count_per_form: match overrides.sample_count_per_form {
            Some(samples) => samples,
            None => DEFAULT_PORT_CONTRACT_SAMPLES_PER_FORM,
        },
        deterministic_seed: match overrides.deterministic_seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
        fault_coverage: match overrides.fault_coverage {
            Some(coverage) => coverage,
            None => OperatorEscalationPortContractFaultCoverage::FullFaultAndLeaseInjection,
        },
    }
}

/// Optional field overrides for [`build_operator_escalation_port_contract_runner_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationPortContractRunnerPayloadOverrides;

/// Builds valid [`OperatorEscalationPortContractRunnerPayload`].
#[must_use]
pub const fn build_operator_escalation_port_contract_runner_payload(
    _overrides: OperatorEscalationPortContractRunnerPayloadOverrides,
) -> OperatorEscalationPortContractRunnerPayload {
    OperatorEscalationPortContractRunnerPayload
}

/// Optional field overrides for [`build_operator_escalation_port_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationPortContractReportOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`].
    pub member_identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement `verified_checks`.
    pub verified_checks: Option<BTreeSet<OperatorEscalationPortContractCheck>>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds valid [`OperatorEscalationPortContractReport`].
#[must_use]
pub fn build_operator_escalation_port_contract_report(
    overrides: OperatorEscalationPortContractReportOverrides,
) -> OperatorEscalationPortContractReport {
    OperatorEscalationPortContractReport {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        verified_checks: overrides
            .verified_checks
            .unwrap_or_else(|| BTreeSet::from(OperatorEscalationPortContractCheck::ALL)),
        verified_case_count: overrides
            .verified_case_count
            .unwrap_or(DEFAULT_REPORT_VERIFIED_CASE_COUNT),
    }
}

/// Production-typed function mock implementing [`RunOperatorEscalationPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_operator_escalation_port_contract<'a>(
    _deps: &'a OperatorEscalationPortContractRunnerDeps,
    _params: OperatorEscalationPortContractRunnerParams,
    _payload: OperatorEscalationPortContractRunnerPayload,
) -> OperatorEscalationPortContractFuture<'a> {
    let _signature_check: RunOperatorEscalationPortContractFn =
        mock_run_operator_escalation_port_contract;
    Box::pin(async {
        Ok(build_operator_escalation_port_contract_report(
            OperatorEscalationPortContractReportOverrides::default(),
        ))
    })
}
