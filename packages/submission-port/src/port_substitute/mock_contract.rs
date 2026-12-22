//! Reusable `test-support` builders for port-contract harness/runner structs and production-typed function mock [`mock_run_submission_port_contract`] in [`super`].

use std::collections::BTreeMap;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};

use crate::call::{SubmissionConsumerRegressionCase, SubmissionProducerRegressionCase};
use crate::declaration::{
    SubmissionDeduplicationKey, SubmissionDeduplicationKeyConstructorParamsOverrides,
    SubmissionFundingMode, SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, build_submission_deduplication_key,
    build_submission_member_declaration,
};
use crate::reconcile::SharedSubmissionPort;

use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    PrepareSubmissionContractSubjectParams, PrepareSubmissionContractSubjectPayload,
    PreparedSubmissionPortContractSubject, SharedSubmissionPortContractDriver,
    SharedSubmissionPortContractSubjectFactory, SubmissionConfirmationMode,
    SubmissionPortContractCheck, SubmissionPortContractReport, SubmissionPortContractRunnerDeps,
    SubmissionPortContractRunnerFuture, SubmissionPortContractRunnerParams,
    SubmissionPortContractRunnerPayload, SubmissionPortContractViolation,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;
const DEFAULT_PQ_CHAIN_ID: u64 = 512_001;
const DEFAULT_PORT_CONTRACT_CASES: u32 = 2;
const DEFAULT_PORT_CONTRACT_SEED: u64 = 0x5A5A_5A5A_5A5A_5A5A;
const DEFAULT_CLOCK_STEP_MILLIS: u64 = 5_000;
const DEFAULT_VERIFIED_CHECK_COUNT: u16 = 8;
const DEFAULT_VERIFIED_CASE_COUNT: u32 = 16;

fn default_target_chain_ids() -> BTreeMap<Caip2ChainNamespace, Caip2ChainId> {
    BTreeMap::from([
        (
            Caip2ChainNamespace::Eip155,
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(DEFAULT_BASE_CHAIN_ID),
            }),
        ),
        (
            Caip2ChainNamespace::ChainPq,
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(DEFAULT_PQ_CHAIN_ID),
            }),
        ),
    ])
}

/// Optional field overrides for [`build_advance_port_contract_confirmation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvancePortContractConfirmationParamsOverrides {
    /// Optional replacement target [`SettlementTierIdentifier`].
    pub target_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`AdvancePortContractConfirmationParams`].
#[must_use]
pub const fn build_advance_port_contract_confirmation_params(
    overrides: AdvancePortContractConfirmationParamsOverrides,
) -> AdvancePortContractConfirmationParams {
    AdvancePortContractConfirmationParams {
        target_tier: match overrides.target_tier {
            Some(tier) => tier,
            None => SettlementTierIdentifier::Soft,
        },
    }
}

/// Optional field overrides for [`build_advance_port_contract_confirmation_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvancePortContractConfirmationPayloadOverrides {
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
}

/// Builds valid [`AdvancePortContractConfirmationPayload`].
#[must_use]
pub fn build_advance_port_contract_confirmation_payload(
    overrides: AdvancePortContractConfirmationPayloadOverrides,
) -> AdvancePortContractConfirmationPayload {
    AdvancePortContractConfirmationPayload {
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_advance_port_contract_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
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

/// Fieldless overrides struct for [`build_advance_port_contract_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvancePortContractClockPayloadOverrides;

/// Builds valid [`AdvancePortContractClockPayload`].
#[must_use]
pub const fn build_advance_port_contract_clock_payload(
    _overrides: AdvancePortContractClockPayloadOverrides,
) -> AdvancePortContractClockPayload {
    AdvancePortContractClockPayload
}

/// Optional field overrides for [`build_prepare_submission_contract_subject_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrepareSubmissionContractSubjectParamsOverrides {
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement [`SubmissionConfirmationMode`].
    pub confirmation_mode: Option<SubmissionConfirmationMode>,
    /// Optional replacement `initial_sponsor_budget_units` (`Some(None)` clears an override).
    pub initial_sponsor_budget_units: Option<Option<u64>>,
}

/// Builds valid [`PrepareSubmissionContractSubjectParams`].
#[must_use]
pub const fn build_prepare_submission_contract_subject_params(
    overrides: PrepareSubmissionContractSubjectParamsOverrides,
) -> PrepareSubmissionContractSubjectParams {
    PrepareSubmissionContractSubjectParams {
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
        confirmation_mode: match overrides.confirmation_mode {
            Some(mode) => mode,
            None => SubmissionConfirmationMode::ImmediateAtRequestedTier,
        },
        initial_sponsor_budget_units: match overrides.initial_sponsor_budget_units {
            Some(units) => units,
            None => None,
        },
    }
}

/// Fieldless overrides struct for [`build_prepare_submission_contract_subject_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrepareSubmissionContractSubjectPayloadOverrides;

/// Builds valid [`PrepareSubmissionContractSubjectPayload`].
#[must_use]
pub const fn build_prepare_submission_contract_subject_payload(
    _overrides: PrepareSubmissionContractSubjectPayloadOverrides,
) -> PrepareSubmissionContractSubjectPayload {
    PrepareSubmissionContractSubjectPayload
}

/// Optional field overrides for [`build_prepared_submission_port_contract_subject`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreparedSubmissionPortContractSubjectOverrides {
    /// Optional replacement [`SubmissionMemberDeclaration`].
    pub declaration: Option<SubmissionMemberDeclaration>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`PreparedSubmissionPortContractSubject`] over handed `port` and `driver` collaborators.
#[must_use]
pub fn build_prepared_submission_port_contract_subject(
    port: SharedSubmissionPort,
    driver: SharedSubmissionPortContractDriver,
    overrides: PreparedSubmissionPortContractSubjectOverrides,
) -> PreparedSubmissionPortContractSubject {
    PreparedSubmissionPortContractSubject {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        driver,
    }
}

/// Fieldless overrides struct for [`build_submission_port_contract_runner_deps`] (`subject_factory` is handed as a leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionPortContractRunnerDepsOverrides;

/// Builds valid [`SubmissionPortContractRunnerDeps`] over the handed `subject_factory` collaborator.
#[must_use]
pub fn build_submission_port_contract_runner_deps(
    subject_factory: SharedSubmissionPortContractSubjectFactory,
    _overrides: SubmissionPortContractRunnerDepsOverrides,
) -> SubmissionPortContractRunnerDeps {
    SubmissionPortContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_submission_port_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionPortContractRunnerParamsOverrides {
    /// Optional replacement `proptest_cases` count (`1..=64`).
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic base `seed`.
    pub seed: Option<u64>,
    /// Optional replacement starting virtual-clock `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`SubmissionPortContractRunnerParams`].
#[must_use]
pub const fn build_submission_port_contract_runner_params(
    overrides: SubmissionPortContractRunnerParamsOverrides,
) -> SubmissionPortContractRunnerParams {
    SubmissionPortContractRunnerParams {
        proptest_cases: match overrides.proptest_cases {
            Some(cases) => cases,
            None => DEFAULT_PORT_CONTRACT_CASES,
        },
        seed: match overrides.seed {
            Some(seed) => seed,
            None => DEFAULT_PORT_CONTRACT_SEED,
        },
        initial_unix_millis: match overrides.initial_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_submission_port_contract_runner_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionPortContractRunnerPayloadOverrides {
    /// Optional replacement `target_chain_ids` map.
    pub target_chain_ids: Option<BTreeMap<Caip2ChainNamespace, Caip2ChainId>>,
    /// Optional replacement persisted `producer_regressions`.
    pub producer_regressions: Option<Vec<SubmissionProducerRegressionCase>>,
    /// Optional replacement persisted `consumer_regressions`.
    pub consumer_regressions: Option<Vec<SubmissionConsumerRegressionCase>>,
}

/// Builds valid [`SubmissionPortContractRunnerPayload`] covering `Eip155` (`8453`) and `ChainPq` (`512001`).
#[must_use]
pub fn build_submission_port_contract_runner_payload(
    overrides: SubmissionPortContractRunnerPayloadOverrides,
) -> SubmissionPortContractRunnerPayload {
    SubmissionPortContractRunnerPayload {
        target_chain_ids: overrides
            .target_chain_ids
            .unwrap_or_else(default_target_chain_ids),
        producer_regressions: overrides.producer_regressions.unwrap_or_default(),
        consumer_regressions: overrides.consumer_regressions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_submission_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionPortContractReportOverrides {
    /// Optional replacement [`SubmissionIdentifier`].
    pub member_identifier: Option<SubmissionIdentifier>,
    /// Optional replacement [`SubmissionFundingMode`].
    pub funding_mode: Option<SubmissionFundingMode>,
    /// Optional replacement `verified_check_count`.
    pub verified_check_count: Option<u16>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds valid [`SubmissionPortContractReport`].
#[must_use]
pub const fn build_submission_port_contract_report(
    overrides: SubmissionPortContractReportOverrides,
) -> SubmissionPortContractReport {
    SubmissionPortContractReport {
        member_identifier: match overrides.member_identifier {
            Some(id) => id,
            None => SubmissionIdentifier::SelfFunded,
        },
        funding_mode: match overrides.funding_mode {
            Some(mode) => mode,
            None => SubmissionFundingMode::SelfFunded,
        },
        verified_check_count: match overrides.verified_check_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CHECK_COUNT,
        },
        verified_case_count: match overrides.verified_case_count {
            Some(count) => count,
            None => DEFAULT_VERIFIED_CASE_COUNT,
        },
    }
}

/// Production-typed standalone function mock matching [`super::RunSubmissionPortContractFn`] with zero extra parameters and zero call-recording state.
pub fn mock_run_submission_port_contract<'a>(
    deps: &'a SubmissionPortContractRunnerDeps,
    params: SubmissionPortContractRunnerParams,
    _payload: SubmissionPortContractRunnerPayload,
) -> SubmissionPortContractRunnerFuture<'a> {
    let prepared = deps.subject_factory.prepare_port_contract_subject(
        PrepareSubmissionContractSubjectParams {
            initial_unix_millis: params.initial_unix_millis,
            confirmation_mode: SubmissionConfirmationMode::ImmediateAtRequestedTier,
            initial_sponsor_budget_units: None,
        },
        PrepareSubmissionContractSubjectPayload,
    );
    let outcome = match prepared {
        Ok(subject) => Ok(SubmissionPortContractReport {
            member_identifier: subject.declaration.identifier(),
            funding_mode: subject.declaration.funding_mode(),
            verified_check_count: u16::try_from(SubmissionPortContractCheck::ALL.len())
                .unwrap_or(DEFAULT_VERIFIED_CHECK_COUNT),
            verified_case_count: params.proptest_cases,
        }),
        Err(err) => Err(SubmissionPortContractViolation::SubjectPreparation {
            check: SubmissionPortContractCheck::ProducerAndConsumerBaseline,
            source: Box::new(err),
        }),
    };
    Box::pin(std::future::ready(outcome))
}
