//! Unit tests for admitted output-form emission on `ArchiveEnvelopePickup` in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::declaration::{
    ArchiveEnvelopePickupFormConstructorParamsOverrides, ArchiveRecoveryChannel,
    DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationConstructorParamsOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageInputSlot,
    DeliveryStageMemberDeclarationConstructorParamsOverrides, DeliveryStageOperationKind,
    DeliveryStageOutputInheritanceOverrides, DeliveryStageOutputSlot, DeliveryStageSlotRelation,
    build_archive_envelope_pickup_form, build_delivery_stage_finality_declaration,
    build_delivery_stage_member_declaration, build_delivery_stage_output_inheritance,
};

use super::admit_delivery_stage_composition;
use super::interface::{DeliveryStageInputSlotForm, DeliveryStageOutputSlotForm};
use super::mock::{
    DeliveryStageFinalityOrderingContextOverrides, DeliveryStageInputFormsOverrides,
    DeliveryStagePlanParamsOverrides, build_delivery_stage_finality_ordering_context,
    build_delivery_stage_input_forms, build_delivery_stage_plan_params,
};

/// Covers: IC-05, CD-04, BRANCH-ADMIT-ARCHIVE-PICKUP-SUCCESS
/// Contract: admit_delivery_stage_composition admits ArchiveEnvelopePickup under Resumable finality with None verifier/pq_anchor/commit_mode, empty consumed_single_use_input_slots, and DeliveredEnvelope + SettledInterval outputs.
/// Arrange: table of ChainPqEnvelopeRoot and BaseCalldataLogs archive cases built directly via build_* builders with Resumable finality and enforces_delivery_only_ownership_guard = false.
/// Act: invoke admit_delivery_stage_composition once per table row.
/// Assert: each row succeeds with verified_verifier_form = None, pq_anchor_form = None, single_use_commit_mode = None, empty consumed_single_use_input_slots, exact DeliveredEnvelope + SettledInterval output_slots, expected principal_form and entitlement_form, and expected output_inheritances emptiness.
#[test]
fn admit_archive_envelope_pickup_emits_stateless_recovery_outputs() {
    // Arrange
    let archive_pq = build_archive_envelope_pickup_form(Default::default());
    let archive_evm =
        build_archive_envelope_pickup_form(ArchiveEnvelopePickupFormConstructorParamsOverrides {
            recovery_channel: Some(ArchiveRecoveryChannel::BaseCalldataLogs),
            envelope_form: Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            ..Default::default()
        });
    let cases = [
        (
            "archive_chain_pq_envelope_root",
            "BRANCH-ADMIT-ARCHIVE-PICKUP-SUCCESS",
            build_delivery_stage_member_declaration(Default::default()),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
                    archive_pq,
                )),
                expected_verifier_form: Some(None),
                finality_ordering: Some(build_delivery_stage_finality_ordering_context(
                    DeliveryStageFinalityOrderingContextOverrides {
                        enforces_delivery_only_ownership_guard: Some(false),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            ParameterSetFormDescriptor::from_credential_form(
                                archive_pq.credential_form(),
                            ),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::TargetInterval,
                        DeliveryStageInputSlotForm::TargetInterval(archive_pq.interval_form()),
                    ),
                ])),
            }),
            archive_pq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            true,
        ),
        (
            "archive_base_calldata_logs",
            "BRANCH-ADMIT-ARCHIVE-PICKUP-SUCCESS",
            build_delivery_stage_member_declaration(
                DeliveryStageMemberDeclarationConstructorParamsOverrides {
                    accepted_forms: Some(BTreeSet::from([
                        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive_evm),
                    ])),
                    accepted_input_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ArchiveEnvelopePickup,
                        BTreeSet::from([
                            DeliveryStageInputSlot::ParameterSet,
                            DeliveryStageInputSlot::TargetInterval,
                        ]),
                    )])),
                    emitted_output_slots: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ArchiveEnvelopePickup,
                        BTreeSet::from([
                            DeliveryStageOutputSlot::DeliveredEnvelope,
                            DeliveryStageOutputSlot::SettledInterval,
                        ]),
                    )])),
                    output_inheritances: Some(BTreeSet::from([
                        build_delivery_stage_output_inheritance(
                            DeliveryStageOutputInheritanceOverrides {
                                source_input_slot: Some(DeliveryStageInputSlot::ParameterSet),
                                relation: Some(
                                    DeliveryStageSlotRelation::ArchiveChannelMatchesChainForms,
                                ),
                                ..Default::default()
                            },
                        ),
                    ])),
                    finality_by_operation: Some(BTreeMap::from([(
                        DeliveryStageOperationKind::ArchiveEnvelopePickup,
                        build_delivery_stage_finality_declaration(
                            DeliveryStageFinalityDeclarationConstructorParamsOverrides {
                                finality_mode: Some(DeliveryStageFinalityMode::Resumable),
                                crash_repetition: Some(
                                    DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease,
                                ),
                                ..Default::default()
                            },
                        ),
                    )])),
                    ..Default::default()
                },
            ),
            build_delivery_stage_plan_params(DeliveryStagePlanParamsOverrides {
                selected_form: Some(DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
                    archive_evm,
                )),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                expected_verifier_form: Some(None),
                finality_ordering: Some(build_delivery_stage_finality_ordering_context(
                    DeliveryStageFinalityOrderingContextOverrides {
                        enforces_delivery_only_ownership_guard: Some(false),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_delivery_stage_input_forms(DeliveryStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        DeliveryStageInputSlot::ParameterSet,
                        DeliveryStageInputSlotForm::ParameterSet(
                            ParameterSetFormDescriptor::from_credential_form(
                                archive_evm.credential_form(),
                            ),
                        ),
                    ),
                    (
                        DeliveryStageInputSlot::TargetInterval,
                        DeliveryStageInputSlotForm::TargetInterval(archive_evm.interval_form()),
                    ),
                ])),
            }),
            archive_evm,
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
            false,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(
                case_name,
                branch_tag,
                declaration,
                params,
                inputs,
                archive,
                principal,
                entitlement,
                expect_empty_inheritances,
            )| {
                (
                    case_name,
                    branch_tag,
                    admit_delivery_stage_composition(&declaration, params, inputs)
                        .expect("archive pickup case must succeed"),
                    archive,
                    principal,
                    entitlement,
                    expect_empty_inheritances,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, branch_tag, out, archive, principal, entitlement, expect_empty_inheritances) in
        outcomes
    {
        assert_eq!(
            out.verified_verifier_form, None,
            "{case_name} ({branch_tag}) verified_verifier_form"
        );
        assert_eq!(
            out.pq_anchor_form, None,
            "{case_name} ({branch_tag}) pq_anchor_form"
        );
        assert_eq!(
            out.single_use_commit_mode, None,
            "{case_name} ({branch_tag}) single_use_commit_mode"
        );
        assert!(
            out.consumed_single_use_input_slots.is_empty(),
            "{case_name} ({branch_tag}) consumed_single_use_input_slots"
        );
        assert_eq!(
            out.output_slots,
            BTreeMap::from([
                (
                    DeliveryStageOutputSlot::DeliveredEnvelope,
                    DeliveryStageOutputSlotForm::DeliveredEnvelope(archive.envelope_form()),
                ),
                (
                    DeliveryStageOutputSlot::SettledInterval,
                    DeliveryStageOutputSlotForm::SettledInterval(archive.interval_form()),
                ),
            ]),
            "{case_name} ({branch_tag}) output_slots"
        );
        assert_eq!(
            out.principal_form, principal,
            "{case_name} ({branch_tag}) principal_form"
        );
        assert_eq!(
            out.entitlement_form, entitlement,
            "{case_name} ({branch_tag}) entitlement_form"
        );
        assert_eq!(
            out.output_inheritances.is_empty(),
            expect_empty_inheritances,
            "{case_name} ({branch_tag}) output_inheritances emptiness"
        );
    }
} // admit_archive_envelope_pickup_emits_stateless_recovery_outputs
