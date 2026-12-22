//! Unit tests for admitted `PublishSuccessor` and `ReplaceCredential` output-form computation in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ClaimStageInheritedProperty, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageMemberDeclarationOverrides, ClaimStageOperation, ClaimStageOutputFormDescriptor,
    ClaimStageOutputInheritanceOverrides, ClaimStageOutputSlot, ClaimStagePlanParametersOverrides,
    ParameterSetLifecycleAction, SidecarMutationPolicy, build_claim_stage_member_declaration,
    build_claim_stage_output_inheritance, build_claim_stage_plan_parameters,
};

use super::admit_claim_stage_composition;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    ClaimStageOutputFormsOverrides, build_claim_stage_acceptance_plan_params,
    build_claim_stage_input_forms, build_claim_stage_output_forms,
};

/// Covers: IC-05, PC-05, CD-06, LC-09, X33, BRANCH-ADMIT-PUBLISH-SUCCESSOR, BRANCH-ADMIT-REPLACE-CREDENTIAL
/// Contract: PublishSuccessor computes SuccessorHashCard resolving hash_card_form and plaintext_root_form from disclosure mode and content terms while consuming {Intent, SuccessorDeployment}; ReplaceCredential computes MigratedCredential consuming {Intent, ReplacementDelivery}.
/// Arrange: PublishSuccessor cases covering (Public, RightsHolder), (Public, ProjectPackage), (Keyed, RightsHolder), and (Absent, ProjectPackage), plus canonical ReplaceCredential.
/// Act: call admit_claim_stage_composition for each case.
/// Assert: each case returns exact computed SuccessorHashCard or MigratedCredential output forms with independently stated active inheritances.
#[test]
fn admits_publish_successor_across_disclosure_and_terms_modes_and_replace_credential() {
    // Arrange
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let sidecar_locator = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let ciphertext_locator = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let deployment_id_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let expected_successor_inheritances = BTreeSet::from([
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            output_slot: Some(ClaimStageOutputSlot::SuccessorHashCard),
            source_input_slot: Some(ClaimStageInputSlot::Intent),
            preserved_property: Some(ClaimStageInheritedProperty::ChainAndPrincipalForm),
        }),
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            output_slot: Some(ClaimStageOutputSlot::SuccessorHashCard),
            source_input_slot: Some(ClaimStageInputSlot::EscrowHashCard),
            preserved_property: Some(ClaimStageInheritedProperty::PlaintextRootAndGeometry),
        }),
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            output_slot: Some(ClaimStageOutputSlot::SuccessorHashCard),
            source_input_slot: Some(ClaimStageInputSlot::SidecarBundle),
            preserved_property: Some(ClaimStageInheritedProperty::LiveParameterSetCoverage),
        }),
        build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
            output_slot: Some(ClaimStageOutputSlot::SuccessorHashCard),
            source_input_slot: Some(ClaimStageInputSlot::SuccessorDeployment),
            preserved_property: Some(ClaimStageInheritedProperty::UnchangedCiphertextRoot),
        }),
    ]);
    let successor_cases = [
        (
            "public_rights_holder",
            "BRANCH-ADMIT-PUBLISH-SUCCESSOR",
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            DeploymentAuthorityPosture::FirstFinderEscrow,
            PlaintextRootDisclosureMode::Public,
            ContentTermsFormDescriptor::RightsHolder,
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        (
            "public_project_package",
            "BRANCH-ADMIT-PUBLISH-SUCCESSOR",
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            DeploymentAuthorityPosture::FirstFinderEscrow,
            PlaintextRootDisclosureMode::Public,
            ContentTermsFormDescriptor::ProjectPackage,
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        (
            "keyed_rights_holder",
            "BRANCH-ADMIT-PUBLISH-SUCCESSOR",
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            DeploymentAuthorityPosture::ExplicitPublisher,
            PlaintextRootDisclosureMode::Keyed,
            ContentTermsFormDescriptor::RightsHolder,
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        (
            "absent_project_package",
            "BRANCH-ADMIT-PUBLISH-SUCCESSOR",
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            DeploymentAuthorityPosture::ExplicitPublisher,
            PlaintextRootDisclosureMode::Absent,
            ContentTermsFormDescriptor::ProjectPackage,
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
    ];

    // Act & Assert (PublishSuccessor cases)
    for (
        case_name,
        branch_tag,
        input_card_form,
        input_posture,
        disclosure,
        content_terms_form,
        expected_card_form,
        expected_plaintext_root,
    ) in successor_cases
    {
        // Arrange
        let escrow_desc = ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form: input_card_form,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            authority_posture: input_posture,
            geometry_form,
            plaintext_disclosure: disclosure,
        };
        let succ_desc = ClaimStageInputFormDescriptor::SuccessorDeployment {
            deployment_id_form,
            deployment_id_single_use: deployment_id_form.single_use_form_descriptor(),
            piece_geometry_form: geometry_form,
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            content_terms_form,
            ciphertext_locator_form: ciphertext_locator,
            settlement_tier: SettlementTierIdentifier::Hard,
        };
        let expected_out = ClaimStageOutputFormDescriptor::SuccessorHashCard {
            hash_card_form: expected_card_form,
            deployment_id_form,
            piece_geometry_form: geometry_form,
            plaintext_root_form: expected_plaintext_root,
            ciphertext_root_form: MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            ciphertext_locator_form: ciphertext_locator,
            sidecar_locator_form: sidecar_locator,
        };
        let base_decl =
            build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
                operation: Some(ClaimStageOperation::PublishSuccessor),
                ..Default::default()
            });
        let mut accepted = base_decl.accepted_input_forms().clone();
        accepted.insert(
            ClaimStageInputSlot::EscrowHashCard,
            BTreeSet::from([escrow_desc]),
        );
        accepted.insert(
            ClaimStageInputSlot::SuccessorDeployment,
            BTreeSet::from([succ_desc]),
        );
        let mut emitted = base_decl.emitted_output_forms().clone();
        emitted.insert(
            ClaimStageOutputSlot::SuccessorHashCard,
            BTreeSet::from([expected_out]),
        );
        let decl = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            operation: Some(ClaimStageOperation::PublishSuccessor),
            accepted_input_forms: Some(accepted),
            emitted_output_forms: Some(emitted),
            ..Default::default()
        });
        let plan =
            build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
                plan_parameters: Some(build_claim_stage_plan_parameters(
                    ClaimStagePlanParametersOverrides {
                        operation: Some(ClaimStageOperation::PublishSuccessor),
                        sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                        parameter_set_lifecycle_action: Some(
                            ParameterSetLifecycleAction::PreserveLive,
                        ),
                        live_parameter_set_count: Some(2),
                        ..Default::default()
                    },
                )),
                wired_inner_capabilities: Some(decl.inner_capabilities().clone()),
                declared_sidecar_count: Some(Some(2)),
                ..Default::default()
            });
        let inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
            slots: Some(BTreeMap::from([
                (
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputFormDescriptor::Intent {
                        intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                        caip2_namespace: Caip2ChainNamespace::ChainPq,
                        action_kind: IntentActionKind::RegisterDeployment,
                        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    },
                ),
                (ClaimStageInputSlot::EscrowHashCard, escrow_desc),
                (
                    ClaimStageInputSlot::SidecarBundle,
                    ClaimStageInputFormDescriptor::SidecarBundle {
                        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                        sidecar_root_form: MerkleRootForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        sidecar_locator_form: sidecar_locator,
                        mutation_policy: SidecarMutationPolicy::FullLiveSetCoverage,
                    },
                ),
                (ClaimStageInputSlot::SuccessorDeployment, succ_desc),
            ])),
        });

        // Act
        let result = admit_claim_stage_composition(&decl, &plan, &inputs);

        // Assert
        assert_eq!(
            result,
            Ok(build_claim_stage_output_forms(
                ClaimStageOutputFormsOverrides {
                    operation: Some(ClaimStageOperation::PublishSuccessor),
                    consumed_single_use_input_slots: Some(BTreeSet::from([
                        ClaimStageInputSlot::Intent,
                        ClaimStageInputSlot::SuccessorDeployment,
                    ])),
                    output_slots: Some(BTreeMap::from([(
                        ClaimStageOutputSlot::SuccessorHashCard,
                        expected_out,
                    )])),
                    output_custody_modes: Some(BTreeMap::from([(
                        ClaimStageOutputSlot::SuccessorHashCard,
                        OutputSlotCustodyMode::PublicMultiUse,
                    )])),
                    output_inheritances: Some(expected_successor_inheritances.clone()),
                    ..Default::default()
                }
            )),
            "case {case_name} ({branch_tag})"
        );
    }

    // Arrange (ReplaceCredential)
    let decl_replace = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::ReplaceCredential),
        ..Default::default()
    });
    let plan_replace =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::ReplaceCredential),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::Unchanged),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(decl_replace.inner_capabilities().clone()),
            ..Default::default()
        });
    let inputs_replace = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(BTreeMap::from([
            (
                ClaimStageInputSlot::Intent,
                ClaimStageInputFormDescriptor::Intent {
                    intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                    caip2_namespace: Caip2ChainNamespace::ChainPq,
                    action_kind: IntentActionKind::Replace,
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
                },
            ),
            (
                ClaimStageInputSlot::EscrowHashCard,
                ClaimStageInputFormDescriptor::EscrowHashCard {
                    hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    chain_forms: SuiteChainFormsIdentifier::ChainPq,
                    authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                    geometry_form,
                    plaintext_disclosure: PlaintextRootDisclosureMode::Public,
                },
            ),
            (
                ClaimStageInputSlot::ClaimantParameterSet,
                ClaimStageInputFormDescriptor::ClaimantParameterSet {
                    parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                    digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
                },
            ),
            (
                ClaimStageInputSlot::ReplacementDelivery,
                ClaimStageInputFormDescriptor::ReplacementDelivery {
                    statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                    proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                    envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                    wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                    witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                    credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                    entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                    interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                    purpose: DeliveryPurpose::Replacement,
                },
            ),
        ])),
    });

    // Act
    let replace_result =
        admit_claim_stage_composition(&decl_replace, &plan_replace, &inputs_replace);

    // Assert
    assert_eq!(
        replace_result,
        Ok(build_claim_stage_output_forms(
            ClaimStageOutputFormsOverrides {
                operation: Some(ClaimStageOperation::ReplaceCredential),
                consumed_single_use_input_slots: Some(BTreeSet::from([
                    ClaimStageInputSlot::Intent,
                    ClaimStageInputSlot::ReplacementDelivery,
                ])),
                output_slots: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::MigratedCredential,
                    ClaimStageOutputFormDescriptor::MigratedCredential {
                        statement_form:
                            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                        envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                        interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                        purpose: DeliveryPurpose::Replacement,
                    },
                )])),
                output_custody_modes: Some(BTreeMap::from([(
                    ClaimStageOutputSlot::MigratedCredential,
                    OutputSlotCustodyMode::PublicMultiUse,
                )])),
                output_inheritances: Some(BTreeSet::from([
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::MigratedCredential),
                        source_input_slot: Some(ClaimStageInputSlot::Intent),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::ChainAndPrincipalForm,
                        ),
                    }),
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::MigratedCredential),
                        source_input_slot: Some(ClaimStageInputSlot::ClaimantParameterSet),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::ClaimantParameterSetDigest,
                        ),
                    }),
                    build_claim_stage_output_inheritance(ClaimStageOutputInheritanceOverrides {
                        output_slot: Some(ClaimStageOutputSlot::MigratedCredential),
                        source_input_slot: Some(ClaimStageInputSlot::ReplacementDelivery),
                        preserved_property: Some(
                            ClaimStageInheritedProperty::EntitlementAndPostGenesisInterval,
                        ),
                    }),
                ])),
                ..Default::default()
            }
        ))
    );
} // admits_publish_successor_across_disclosure_and_terms_modes_and_replace_credential
