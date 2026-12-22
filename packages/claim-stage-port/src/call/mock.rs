//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed function mock [`mock_call_claim_stage`] for [`super`] (zero `port_substitute` and zero concrete or adapter dependencies).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::acceptance::{
    AdmitClaimStageCompositionFn, ClaimStageAcceptancePlanParams, admit_claim_stage_composition,
    build_claim_stage_acceptance_plan_params,
};
use crate::declaration::{
    ClaimStageIdentifier, ClaimStageInputSlot, ClaimStageMemberDeclaration, ClaimStageOperation,
    IssuanceHandoverPolicy, build_claim_stage_member_declaration,
};
use crate::error::{ClaimStageRefusalDetail, ClaimStageSlot};
use crate::port::{
    ClaimEscrowOutputOverrides, ClaimStageCallFuture, ClaimStageInput,
    ClaimStageInvocationEnvelope, ClaimStageOutput, ClaimStagePayloadConstructorParamsOverrides,
    IClaimStagePort, build_added_sidecar_output, build_claim_escrow_output,
    build_claim_handover_acceptance_output, build_claim_stage_payload,
    build_migrated_credential_output, build_retire_parameter_set_input,
    build_retired_parameter_set_output, build_successor_hash_card_output,
};

use super::interface::{ClaimStageCallDeps, ClaimStageCallParams, ClaimStageCallPayload};
use super::interface_contract::{
    ClaimStageConsumerAcceptedCase, ClaimStageConsumerContractParams,
    ClaimStageConsumerContractReport, ClaimStageConsumerRefusalCase,
    ClaimStageProducerContractCase, ClaimStageProducerContractParams,
    ClaimStageProducerContractReport,
};

/// Optional field overrides for [`build_claim_stage_call_deps`].
#[derive(Clone, Copy, Default)]
pub struct ClaimStageCallDepsOverrides {
    /// Optional replacement receipt-acceptance function pointer (defaults to [`admit_claim_stage_composition`]).
    pub admit_composition: Option<AdmitClaimStageCompositionFn>,
}

/// Builds [`ClaimStageCallDeps`] from caller-handed `members` (`claim-stage-port` exports zero `port_substitute`) and optional `admit_composition` override.
#[must_use]
pub fn build_claim_stage_call_deps(
    members: BTreeMap<ClaimStageIdentifier, Arc<dyn IClaimStagePort>>,
    overrides: ClaimStageCallDepsOverrides,
) -> ClaimStageCallDeps {
    ClaimStageCallDeps {
        members,
        admit_composition: overrides
            .admit_composition
            .unwrap_or(admit_claim_stage_composition),
    }
}

/// Optional field overrides for [`build_claim_stage_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageCallParamsOverrides {
    /// Optional replacement [`ClaimStageIdentifier`].
    pub identifier: Option<ClaimStageIdentifier>,
    /// Optional replacement admitted [`ClaimStageMemberDeclaration`].
    pub member_declaration: Option<ClaimStageMemberDeclaration>,
    /// Optional replacement admitted [`ClaimStageAcceptancePlanParams`].
    pub acceptance_plan_params: Option<ClaimStageAcceptancePlanParams>,
}

/// Builds valid [`ClaimStageCallParams`] defaulting to `EscrowClaim` on `ClaimEscrow` (`ChainPq`, `Compensable`, `PostQuantumOnly`).
#[must_use]
pub fn build_claim_stage_call_params(
    overrides: ClaimStageCallParamsOverrides,
) -> ClaimStageCallParams {
    ClaimStageCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(ClaimStageIdentifier::EscrowClaim),
        member_declaration: overrides
            .member_declaration
            .unwrap_or_else(|| build_claim_stage_member_declaration(Default::default())),
        acceptance_plan_params: overrides
            .acceptance_plan_params
            .unwrap_or_else(|| build_claim_stage_acceptance_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_producer_contract_case`].
#[derive(Default)]
pub struct ClaimStageProducerContractCaseOverrides {
    /// Optional replacement secret-free diagnostic label.
    pub label: Option<String>,
    /// Optional replacement [`ClaimStageCallParams`].
    pub call_params: Option<ClaimStageCallParams>,
    /// Optional replacement move-only [`ClaimStageCallPayload`].
    pub payload: Option<ClaimStageCallPayload>,
}

/// Builds a valid move-only [`ClaimStageProducerContractCase`] defaulting to a fresh `ClaimEscrow` case on `ChainPq`.
#[must_use]
pub fn build_claim_stage_producer_contract_case(
    overrides: ClaimStageProducerContractCaseOverrides,
) -> ClaimStageProducerContractCase {
    ClaimStageProducerContractCase {
        label: overrides
            .label
            .unwrap_or_else(|| "default_claim_escrow_producer_case".to_owned()),
        call_params: overrides
            .call_params
            .unwrap_or_else(|| build_claim_stage_call_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_claim_stage_payload(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_producer_contract_params`].
#[derive(Default)]
pub struct ClaimStageProducerContractParamsOverrides {
    /// Optional replacement producer contract case list.
    pub cases: Option<Vec<ClaimStageProducerContractCase>>,
}

/// Builds bounded [`ClaimStageProducerContractParams`] containing one default fresh `ClaimEscrow` producer case.
#[must_use]
pub fn build_claim_stage_producer_contract_params(
    overrides: ClaimStageProducerContractParamsOverrides,
) -> ClaimStageProducerContractParams {
    ClaimStageProducerContractParams {
        cases: overrides
            .cases
            .unwrap_or_else(|| vec![build_claim_stage_producer_contract_case(Default::default())]),
    }
}

/// Optional field overrides for [`build_claim_stage_producer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageProducerContractReportOverrides {
    /// Optional replacement total executed case count.
    pub executed_case_count: Option<usize>,
    /// Optional replacement fresh output count.
    pub fresh_output_count: Option<usize>,
    /// Optional replacement resume output count.
    pub resume_output_count: Option<usize>,
    /// Optional replacement resume settled or in-flight refusal count.
    pub resume_settled_or_in_flight_refusal_count: Option<usize>,
    /// Optional replacement verified operations set.
    pub verified_operations: Option<BTreeSet<ClaimStageOperation>>,
}

/// Builds a valid [`ClaimStageProducerContractReport`] matching one default fresh `ClaimEscrow` case.
#[must_use]
pub fn build_claim_stage_producer_contract_report(
    overrides: ClaimStageProducerContractReportOverrides,
) -> ClaimStageProducerContractReport {
    ClaimStageProducerContractReport {
        executed_case_count: overrides.executed_case_count.unwrap_or(1_usize),
        fresh_output_count: overrides.fresh_output_count.unwrap_or(1_usize),
        resume_output_count: overrides.resume_output_count.unwrap_or(0_usize),
        resume_settled_or_in_flight_refusal_count: overrides
            .resume_settled_or_in_flight_refusal_count
            .unwrap_or(0_usize),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| BTreeSet::from([ClaimStageOperation::ClaimEscrow])),
    }
}

/// Optional field overrides for [`build_claim_stage_consumer_accepted_case`].
#[derive(Default)]
pub struct ClaimStageConsumerAcceptedCaseOverrides {
    /// Optional replacement secret-free diagnostic label.
    pub label: Option<String>,
    /// Optional replacement [`ClaimStageCallParams`].
    pub call_params: Option<ClaimStageCallParams>,
    /// Optional replacement move-only [`ClaimStageCallPayload`].
    pub payload: Option<ClaimStageCallPayload>,
}

/// Builds a valid move-only [`ClaimStageConsumerAcceptedCase`] defaulting to a fresh `ClaimEscrow` case on `ChainPq`.
#[must_use]
pub fn build_claim_stage_consumer_accepted_case(
    overrides: ClaimStageConsumerAcceptedCaseOverrides,
) -> ClaimStageConsumerAcceptedCase {
    ClaimStageConsumerAcceptedCase {
        label: overrides
            .label
            .unwrap_or_else(|| "default_claim_escrow_consumer_accepted_case".to_owned()),
        call_params: overrides
            .call_params
            .unwrap_or_else(|| build_claim_stage_call_params(Default::default())),
        payload: overrides
            .payload
            .unwrap_or_else(|| build_claim_stage_payload(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_consumer_refusal_case`].
#[derive(Default)]
pub struct ClaimStageConsumerRefusalCaseOverrides {
    /// Optional replacement secret-free diagnostic label.
    pub label: Option<String>,
    /// Optional replacement [`ClaimStageCallParams`].
    pub call_params: Option<ClaimStageCallParams>,
    /// Optional replacement move-only [`ClaimStageCallPayload`].
    pub payload: Option<ClaimStageCallPayload>,
    /// Optional replacement `Option<ClaimStageRefusalDetail>` (`Some(None)` clears expected detail; `Some(Some(d))` asserts `d`).
    pub expected_refusal_detail: Option<Option<ClaimStageRefusalDetail>>,
}

/// Builds a valid move-only [`ClaimStageConsumerRefusalCase`] defaulting to a fresh `RetireParameterSet` payload sent to a `ClaimEscrow` plan (`ReceiptFormRefusal` on `Intent` recovering `SignedIntentOnly`).
#[must_use]
pub fn build_claim_stage_consumer_refusal_case(
    overrides: ClaimStageConsumerRefusalCaseOverrides,
) -> ClaimStageConsumerRefusalCase {
    ClaimStageConsumerRefusalCase {
        label: overrides
            .label
            .unwrap_or_else(|| "default_claim_stage_consumer_refusal_case".to_owned()),
        call_params: overrides
            .call_params
            .unwrap_or_else(|| build_claim_stage_call_params(Default::default())),
        payload: overrides.payload.unwrap_or_else(|| {
            build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
                envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
                    ClaimStageInput::RetireParameterSet(Box::new(
                        build_retire_parameter_set_input(Default::default()),
                    )),
                ))),
                ..Default::default()
            })
        }),
        expected_refusal_detail: overrides.expected_refusal_detail.unwrap_or(Some(
            ClaimStageRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
            },
        )),
    }
}

/// Optional field overrides for [`build_claim_stage_consumer_contract_params`].
#[derive(Default)]
pub struct ClaimStageConsumerContractParamsOverrides {
    /// Optional replacement accepted consumer cases.
    pub accepted_cases: Option<Vec<ClaimStageConsumerAcceptedCase>>,
    /// Optional replacement unaccepted form-descriptor and outside-bound refusal cases.
    pub unaccepted_form_and_bound_refusal_cases: Option<Vec<ClaimStageConsumerRefusalCase>>,
    /// Optional replacement malformed-value refusal cases.
    pub malformed_value_refusal_cases: Option<Vec<ClaimStageConsumerRefusalCase>>,
}

/// Builds bounded [`ClaimStageConsumerContractParams`] with one default case in each of the three sections.
#[must_use]
pub fn build_claim_stage_consumer_contract_params(
    overrides: ClaimStageConsumerContractParamsOverrides,
) -> ClaimStageConsumerContractParams {
    ClaimStageConsumerContractParams {
        accepted_cases: overrides
            .accepted_cases
            .unwrap_or_else(|| vec![build_claim_stage_consumer_accepted_case(Default::default())]),
        unaccepted_form_and_bound_refusal_cases: overrides
            .unaccepted_form_and_bound_refusal_cases
            .unwrap_or_else(|| {
                vec![build_claim_stage_consumer_refusal_case(
                    ClaimStageConsumerRefusalCaseOverrides {
                        label: Some("default_form_and_bound_refusal_case".to_owned()),
                        ..Default::default()
                    },
                )]
            }),
        malformed_value_refusal_cases: overrides.malformed_value_refusal_cases.unwrap_or_else(
            || {
                vec![build_claim_stage_consumer_refusal_case(
                    ClaimStageConsumerRefusalCaseOverrides {
                        label: Some("default_malformed_value_refusal_case".to_owned()),
                        expected_refusal_detail: Some(None),
                        ..Default::default()
                    },
                )]
            },
        ),
    }
}

/// Optional field overrides for [`build_claim_stage_consumer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageConsumerContractReportOverrides {
    /// Optional replacement accepted consumer case count.
    pub accepted_case_count: Option<usize>,
    /// Optional replacement unaccepted form-and-bound refusal count.
    pub unaccepted_form_and_bound_refusal_count: Option<usize>,
    /// Optional replacement malformed-value refusal count.
    pub malformed_value_refusal_count: Option<usize>,
    /// Optional replacement recovered single-use wrapper count.
    pub recovered_single_use_wrapper_count: Option<usize>,
    /// Optional replacement verified operations set.
    pub verified_operations: Option<BTreeSet<ClaimStageOperation>>,
}

/// Builds a valid [`ClaimStageConsumerContractReport`] matching one case per consumer contract section.
#[must_use]
pub fn build_claim_stage_consumer_contract_report(
    overrides: ClaimStageConsumerContractReportOverrides,
) -> ClaimStageConsumerContractReport {
    ClaimStageConsumerContractReport {
        accepted_case_count: overrides.accepted_case_count.unwrap_or(1_usize),
        unaccepted_form_and_bound_refusal_count: overrides
            .unaccepted_form_and_bound_refusal_count
            .unwrap_or(1_usize),
        malformed_value_refusal_count: overrides.malformed_value_refusal_count.unwrap_or(1_usize),
        recovered_single_use_wrapper_count: overrides
            .recovered_single_use_wrapper_count
            .unwrap_or(2_usize),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| BTreeSet::from([ClaimStageOperation::ClaimEscrow])),
    }
}

/// Production-typed function mock matching [`super::ClaimStageCallFn`] returning a valid operation-matching [`ClaimStageOutput`] built from [`crate::port`] with zero extra arguments, option bags, or call-recording state.
pub fn mock_call_claim_stage<'a>(
    _deps: &'a ClaimStageCallDeps,
    params: ClaimStageCallParams,
    _payload: ClaimStageCallPayload,
) -> ClaimStageCallFuture<'a> {
    let operation = params.acceptance_plan_params.plan_parameters.operation();
    let handover_policy = params
        .acceptance_plan_params
        .plan_parameters
        .issuance_handover_policy();
    Box::pin(async move {
        let output = match operation {
            ClaimStageOperation::ClaimEscrow => {
                let handover_acceptance = match handover_policy {
                    IssuanceHandoverPolicy::None => None,
                    IssuanceHandoverPolicy::EncryptedWithCompatibilityProof => {
                        Some(build_claim_handover_acceptance_output(Default::default()))
                    }
                };
                ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(
                    ClaimEscrowOutputOverrides {
                        handover_acceptance: Some(handover_acceptance),
                        ..Default::default()
                    },
                )))
            }
            ClaimStageOperation::AddSidecar => ClaimStageOutput::AddSidecar(Box::new(
                build_added_sidecar_output(Default::default()),
            )),
            ClaimStageOperation::PublishSuccessor => ClaimStageOutput::PublishSuccessor(Box::new(
                build_successor_hash_card_output(Default::default()),
            )),
            ClaimStageOperation::ReplaceCredential => ClaimStageOutput::ReplaceCredential(
                Box::new(build_migrated_credential_output(Default::default())),
            ),
            ClaimStageOperation::RetireParameterSet => ClaimStageOutput::RetireParameterSet(
                Box::new(build_retired_parameter_set_output(Default::default())),
            ),
        };
        Ok(output)
    })
}
