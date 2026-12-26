//! Unit tests for sponsorship/quota and bounds/operation/finality refusal branches of [`super::admit_submission_composition`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionSlotIdentifier, build_submission_member_declaration,
    build_submission_plan_parameters,
};

use super::{
    SubmissionAcceptanceReturn, SubmissionCompositionRefusal, SubmissionInputFormDescriptors,
    SubmissionInputFormDescriptorsOverrides, admit_submission_composition,
    build_submission_input_form_descriptors,
};

struct SponsorshipOrBoundsRefusalCase {
    name: &'static str,
    branch: &'static str,
    declaration: SubmissionMemberDeclaration,
    plan_params: SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
    expected: SubmissionCompositionRefusal,
}

fn run_refusal_cases(cases: &[SponsorshipOrBoundsRefusalCase]) -> Vec<SubmissionAcceptanceReturn> {
    cases
        .iter()
        .map(|case| {
            admit_submission_composition(&case.declaration, &case.plan_params, case.input_forms)
        })
        .collect()
}

fn assert_refusal_results(
    cases: Vec<SponsorshipOrBoundsRefusalCase>,
    results: Vec<SubmissionAcceptanceReturn>,
) {
    for (case, actual) in cases.into_iter().zip(results) {
        assert_eq!(
            actual,
            Err(case.expected),
            "refusal case '{}' ({}) must return expected composition refusal",
            case.name,
            case.branch
        );
    }
}

/// Covers: RO-01, RO-02, LC07, IC-05, BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED
/// Contract: sponsorship and quota checks refuse any sponsorship/quota slot on SelfFunded routes, plan units above declaration ceiling, unaccepted sponsorship or quota forms, SubmitIntent slot mismatches, and populated sponsorship/quota slots on non-submission operations.
/// Arrange: ten cases covering SelfFundedForbidsSponsorship (both slots), SponsorUnitsExceedDeclaration, SponsorshipEnvelopeFormNotAccepted, QuotaAllowanceFormNotAccepted, SponsorshipEnvelopeSlotPlanMismatch, QuotaAllowanceSlotPlanMismatch, and UnexpectedSponsorshipSlotForOperation across QueryReceipt, CompensateProvisional, and FinalizeProvisional.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each case returns its exact SubmissionCompositionRefusal variant.
#[test]
fn sponsorship_and_quota_policies_refuse_self_funded_budget_form_and_slot_violations() {
    // Arrange
    let cases = vec![
        SponsorshipOrBoundsRefusalCase {
            name: "self_funded_forbids_sponsorship_envelope_slot",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SelfFundedForbidsSponsorship,
        },
        SponsorshipOrBoundsRefusalCase {
            name: "self_funded_forbids_quota_allowance_slot",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(Default::default()),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicWindow)),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SelfFundedForbidsSponsorship,
        },
        SponsorshipOrBoundsRefusalCase {
            name: "sponsor_units_exceed_declaration",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    max_sponsor_units: Some(5_000),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    max_sponsor_units: Some(10_000),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SponsorUnitsExceedDeclaration {
                plan_units: 10_000,
                declaration_max_units: 5_000,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "sponsorship_envelope_form_not_accepted",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::SponsorshipEnvelopeFormNotAccepted {
                form_descriptor: SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "quota_allowance_form_not_accepted",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    accepted_quota_allowance_forms: Some(BTreeSet::from([
                        QuotaAllowanceFormDescriptor::PeriodicWindow,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::AllowedActions)),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::AllowedActions)),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::QuotaAllowanceFormNotAccepted {
                form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "sponsorship_envelope_slot_plan_mismatch",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::SponsorshipEnvelopeSlotPlanMismatch {
                plan_form: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
                input_form: None,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "quota_allowance_slot_plan_mismatch",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicWindow)),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    quota_allowance_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::QuotaAllowanceSlotPlanMismatch {
                plan_form: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                input_form: None,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "unexpected_sponsorship_envelope_slot_on_query_receipt",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation {
                operation_kind: SubmissionOperationKind::QueryReceipt,
                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "unexpected_quota_allowance_slot_on_compensate_provisional",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicWindow)),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation {
                operation_kind: SubmissionOperationKind::CompensateProvisional,
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "unexpected_sponsorship_envelope_slot_on_finalize_provisional",
            branch: "BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    funding_mode: Some(SubmissionFundingMode::Sponsored),
                    operation_kind: Some(SubmissionOperationKind::FinalizeProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    sponsorship_envelope_form: Some(Some(
                        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                    )),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::UnexpectedSponsorshipSlotForOperation {
                operation_kind: SubmissionOperationKind::FinalizeProvisional,
                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
            },
        },
    ];

    // Act
    let results = run_refusal_cases(&cases);

    // Assert
    assert_refusal_results(cases, results);
} // sponsorship_and_quota_policies_refuse_self_funded_budget_form_and_slot_violations

/// Covers: IC-05, LC-13@v2, RO-02, BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED
/// Contract: bounds, operation, and finality checks refuse plan payload bounds exceeding declaration ceilings, unsupported confirmation tiers, unsupported operations, and SubmitIntent plan-vs-member finality mismatches.
/// Arrange: six cases covering CallPayloadBoundExceedsDeclaration, ConfirmationTierNotSupported, OperationNotSupported (CompensateProvisional on Terminal and QueryReceipt omitted), and MemberFinalityMismatch in both directions.
/// Act: invoke admit_submission_composition on each case.
/// Assert: each case returns its exact SubmissionCompositionRefusal variant.
#[test]
fn bounds_operation_and_finality_policies_refuse_exceeded_or_unsupported_plans() {
    // Arrange
    let cases = vec![
        SponsorshipOrBoundsRefusalCase {
            name: "call_payload_bound_exceeds_declaration",
            branch: "BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    max_call_payload_bytes: Some(2_048),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    max_call_payload_bytes: Some(4_096),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::CallPayloadBoundExceedsDeclaration {
                plan_max_bytes: 4_096,
                declaration_max_bytes: 2_048,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "confirmation_tier_not_supported",
            branch: "BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    supported_confirmation_tiers: Some(BTreeSet::from([
                        SettlementTierIdentifier::Soft,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    minimum_confirmation_tier: Some(SettlementTierIdentifier::Settled),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::ConfirmationTierNotSupported {
                tier: SettlementTierIdentifier::Settled,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "compensate_provisional_not_supported_on_terminal_member",
            branch: "BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::CompensateProvisional),
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::OperationNotSupported {
                operation_kind: SubmissionOperationKind::CompensateProvisional,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "query_receipt_not_supported_when_omitted_from_declaration",
            branch: "BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    supported_operations: Some(BTreeSet::from([
                        SubmissionOperationKind::SubmitIntent,
                    ])),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                    finality_mode: Some(SubmissionFinalityMode::Resumable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(
                SubmissionInputFormDescriptorsOverrides {
                    signed_intent_single_use_form: Some(None),
                    ..Default::default()
                },
            ),
            expected: SubmissionCompositionRefusal::OperationNotSupported {
                operation_kind: SubmissionOperationKind::QueryReceipt,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "submit_intent_terminal_plan_on_compensable_member",
            branch: "BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED",
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Terminal),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::MemberFinalityMismatch {
                declaration_mode: SubmissionFinalityMode::Compensable,
                plan_mode: SubmissionFinalityMode::Terminal,
            },
        },
        SponsorshipOrBoundsRefusalCase {
            name: "submit_intent_compensable_plan_on_terminal_member",
            branch: "BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED",
            declaration: build_submission_member_declaration(Default::default()),
            plan_params: build_submission_plan_parameters(
                SubmissionPlanParametersConstructorParamsOverrides {
                    finality_mode: Some(SubmissionFinalityMode::Compensable),
                    ..Default::default()
                },
            ),
            input_forms: build_submission_input_form_descriptors(Default::default()),
            expected: SubmissionCompositionRefusal::MemberFinalityMismatch {
                declaration_mode: SubmissionFinalityMode::Terminal,
                plan_mode: SubmissionFinalityMode::Compensable,
            },
        },
    ];

    // Act
    let results = run_refusal_cases(&cases);

    // Assert
    assert_refusal_results(cases, results);
} // bounds_operation_and_finality_policies_refuse_exceeded_or_unsupported_plans
