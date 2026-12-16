//! Unit tests for seven-operation form acceptance, output-form slot inheritance, and function-pointer conformance in [`super::accept_seed_host`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use crate::declaration::{
    SeedHostCrashRepetitionBehavior, SeedHostDeclarationOverrides,
    SeedHostFinalityDeclarationOverrides, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInputFormOverrides, SeedHostInputSlot, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOutputFormOverrides, SeedHostOutputSlot,
    SeedHostPlanParamsOverrides, SeedHostSlotInheritance, build_seed_host_declaration,
    build_seed_host_finality_declaration, build_seed_host_input_form, build_seed_host_output_form,
    build_seed_host_plan_params,
};

use super::{
    AcceptSeedHostFn, SeedHostAcceptanceDepsOverrides, SeedHostAcceptanceParamsOverrides,
    SeedHostAcceptancePayloadOverrides, accept_seed_host, build_seed_host_acceptance_deps,
    build_seed_host_acceptance_params, build_seed_host_acceptance_payload, mock_accept_seed_host,
};

/// Covers: IC-05, SW-03, SW-04, SW-05, SW-07, PR-05, BRANCH-ACCEPT-SEED-HOST-FORMS
/// Contract: accept_seed_host admits valid declarations, plan parameters, and input forms across all seven operations and emits the exact SeedHostOutputForm with named-slot inheritance.
/// Arrange: seven operation cases covering PinCustody, FinalizeCustody, CompensateCustody, UpdateHoldingPolicy, EvictVoluntary, ChallengeCustody, and InspectArchive across Owned and Rqbit, CtMerkle512_4kV1 and Blake3Bao1k, FieldFrame and EvmAbi, and public single-use tickets.
/// Act: invoke accept_seed_host through an AcceptSeedHostFn binding for each operation case, and invoke mock_accept_seed_host through AcceptSeedHostFn.
/// Assert: every operation case returns Ok(expected_output_form) with exact emitted slots, finality, provisional flags, and inheritance edges, and mock_accept_seed_host conforms to AcceptSeedHostFn.
#[test]
fn accept_seed_host_admits_all_seven_operations_and_computes_output_forms() {
    // Arrange
    let deps = build_seed_host_acceptance_deps(SeedHostAcceptanceDepsOverrides);
    let accept_fn: AcceptSeedHostFn = accept_seed_host;
    let mock_fn: AcceptSeedHostFn = mock_accept_seed_host;
    let compensable_only_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        finality: Some(build_seed_host_finality_declaration(
            SeedHostFinalityDeclarationOverrides {
                admitted_custody_finality_modes: Some(BTreeSet::from([
                    SeedHostFinalityMode::Compensable,
                ])),
                crash_repetition: Some(SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash),
                can_refuse_after_own_effect: Some(true),
                ..SeedHostFinalityDeclarationOverrides::default()
            },
        )),
        ..SeedHostDeclarationOverrides::default()
    });
    let rqbit_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        finality: Some(build_seed_host_finality_declaration(
            SeedHostFinalityDeclarationOverrides {
                crash_repetition: Some(SeedHostCrashRepetitionBehavior::MayRepeatAfterCrash),
                ..SeedHostFinalityDeclarationOverrides::default()
            },
        )),
        ..SeedHostDeclarationOverrides::default()
    });
    let sidecar_root = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let ciphertext_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_ciphertext_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let cases = [
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: PinCustody Sidecar with single-use DeploymentId ticket and locator translation",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(compensable_only_decl.clone()),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::PinCustody),
                    object_role: Some(Some(SeedHostObjectRole::Sidecar)),
                    emitted_locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
                    holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
                    requested_finality: Some(Some(SeedHostFinalityMode::Compensable)),
                    admits_crash_repetition: Some(true),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(Some(sidecar_root)),
                    parameter_set_digest_form: Some(Some(
                        ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    )),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(Some(MerkleOutboardForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    })),
                    locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    })),
                    single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                    })),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::PinCustody),
                emitted_root_form: Some(Some(sidecar_root)),
                emitted_deployment_id_form: Some(Some(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                emitted_locator_form: Some(Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                })),
                emitted_audit_packet_form: Some(None),
                effective_holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
                effective_finality: Some(Some(SeedHostFinalityMode::Compensable)),
                provisional_on_return: Some(true),
                inherited_slots: Some(BTreeSet::from([
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::Root,
                        inherited_from: SeedHostInputSlot::TargetRoot,
                    },
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::DeploymentId,
                        inherited_from: SeedHostInputSlot::SingleUseTicket,
                    },
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::Locator,
                        inherited_from: SeedHostInputSlot::Locator,
                    },
                ])),
            }),
        ),
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: FinalizeCustody Resumable settlement on Compensable-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(compensable_only_decl.clone()),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::FinalizeCustody),
                    admits_crash_repetition: Some(true),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::FinalizeCustody),
                emitted_root_form: Some(Some(ciphertext_root)),
                emitted_deployment_id_form: Some(None),
                emitted_locator_form: Some(None),
                emitted_audit_packet_form: Some(None),
                effective_holding_kind: Some(None),
                effective_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                provisional_on_return: Some(false),
                inherited_slots: Some(BTreeSet::from([SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::Root,
                    inherited_from: SeedHostInputSlot::TargetRoot,
                }])),
            }),
        ),
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: CompensateCustody Resumable settlement on Compensable-only member",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(compensable_only_decl),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::CompensateCustody),
                    object_role: Some(Some(SeedHostObjectRole::Sidecar)),
                    admits_crash_repetition: Some(true),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(Some(sidecar_root)),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::CompensateCustody),
                emitted_root_form: Some(Some(sidecar_root)),
                emitted_deployment_id_form: Some(None),
                emitted_locator_form: Some(None),
                emitted_audit_packet_form: Some(None),
                effective_holding_kind: Some(None),
                effective_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                provisional_on_return: Some(false),
                inherited_slots: Some(BTreeSet::from([SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::Root,
                    inherited_from: SeedHostInputSlot::TargetRoot,
                }])),
            }),
        ),
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: UpdateHoldingPolicy Resumable Ciphertext inheriting locator from TargetRoot",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: None,
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
                    requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
                emitted_root_form: Some(Some(ciphertext_root)),
                emitted_deployment_id_form: Some(Some(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                emitted_locator_form: Some(Some(
                    SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    },
                )),
                emitted_audit_packet_form: Some(None),
                effective_holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
                effective_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                provisional_on_return: Some(false),
                inherited_slots: Some(BTreeSet::from([
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::Root,
                        inherited_from: SeedHostInputSlot::TargetRoot,
                    },
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::DeploymentId,
                        inherited_from: SeedHostInputSlot::DeploymentId,
                    },
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::Locator,
                        inherited_from: SeedHostInputSlot::TargetRoot,
                    },
                ])),
            }),
        ),
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: EvictVoluntary role-unfiltered with PresenceConfirmationNonce ticket",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: None,
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::EvictVoluntary),
                    object_role: Some(None),
                    requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 32,
                    })),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::EvictVoluntary),
                emitted_root_form: Some(Some(ciphertext_root)),
                emitted_deployment_id_form: Some(None),
                emitted_locator_form: Some(None),
                emitted_audit_packet_form: Some(None),
                effective_holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
                effective_finality: Some(Some(SeedHostFinalityMode::Resumable)),
                provisional_on_return: Some(false),
                inherited_slots: Some(BTreeSet::from([SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::Root,
                    inherited_from: SeedHostInputSlot::TargetRoot,
                }])),
            }),
        ),
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: ChallengeCustody on Rqbit under Blake3Bao1k and EvmAbi",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: Some(rqbit_decl),
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::ChallengeCustody),
                    commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                    swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
                    emitted_locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(Some(bao_ciphertext_root)),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(Some(SwarmLocatorForm::BitTorrentV1RootOnly {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    })),
                    challenge_request_form: Some(Some(MerkleCustodyChallengeForm::Request {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    })),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::ChallengeCustody),
                emitted_root_form: Some(Some(bao_ciphertext_root)),
                emitted_deployment_id_form: Some(None),
                emitted_locator_form: Some(Some(SwarmLocatorForm::MerkleStreamRootOnly {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                })),
                emitted_audit_packet_form: Some(Some(MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                })),
                effective_holding_kind: Some(None),
                effective_finality: Some(None),
                provisional_on_return: Some(false),
                inherited_slots: Some(BTreeSet::from([
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::Root,
                        inherited_from: SeedHostInputSlot::TargetRoot,
                    },
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::Locator,
                        inherited_from: SeedHostInputSlot::Locator,
                    },
                    SeedHostSlotInheritance {
                        output_slot: SeedHostOutputSlot::AuditPacket,
                        inherited_from: SeedHostInputSlot::ChallengeRequest,
                    },
                ])),
            }),
        ),
        (
            "BRANCH-ACCEPT-SEED-HOST-FORMS: InspectArchive filtered by DeploymentId and Obligated holding kind",
            build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides {
                declaration: None,
                plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
                    operation: Some(SeedHostOperationKind::InspectArchive),
                    holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
                    ..SeedHostPlanParamsOverrides::default()
                })),
            }),
            build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides {
                input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
                    target_root_form: Some(None),
                    deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
                    piece_geometry_form: Some(None),
                    outboard_form: Some(None),
                    locator_form: Some(None),
                    ..SeedHostInputFormOverrides::default()
                })),
            }),
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(SeedHostOperationKind::InspectArchive),
                emitted_root_form: Some(None),
                emitted_deployment_id_form: Some(Some(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                emitted_locator_form: Some(None),
                emitted_audit_packet_form: Some(None),
                effective_holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
                effective_finality: Some(None),
                provisional_on_return: Some(false),
                inherited_slots: Some(BTreeSet::from([SeedHostSlotInheritance {
                    output_slot: SeedHostOutputSlot::DeploymentId,
                    inherited_from: SeedHostInputSlot::DeploymentId,
                }])),
            }),
        ),
    ];

    for (case_name, params, payload, expected_output) in cases {
        // Act
        let result = accept_fn(&deps, params, payload);

        // Assert
        assert_eq!(result, Ok(expected_output), "{case_name}");
    }

    // Act
    let mock_result = mock_fn(
        &deps,
        build_seed_host_acceptance_params(SeedHostAcceptanceParamsOverrides::default()),
        build_seed_host_acceptance_payload(SeedHostAcceptancePayloadOverrides::default()),
    );

    // Assert
    assert_eq!(
        mock_result,
        Ok(build_seed_host_output_form(
            SeedHostOutputFormOverrides::default()
        )),
    );
} // accept_seed_host_admits_all_seven_operations_and_computes_output_forms
