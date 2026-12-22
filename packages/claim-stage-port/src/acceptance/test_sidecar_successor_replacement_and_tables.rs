//! Unit tests for `SidecarBundle` and `SuccessorDeployment` refusals in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, SettlementTierIdentifier,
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
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageMemberDeclarationOverrides,
    ClaimStageOperation, ClaimStagePlanParametersOverrides, ParameterSetLifecycleAction,
    SidecarMutationPolicy, build_claim_stage_member_declaration, build_claim_stage_plan_parameters,
};

use super::admit_claim_stage_composition;
use super::interface::ClaimStageCompositionRefusal;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_input_forms,
};

/// Covers: IC-05, PC-05, CD-06, LC-09, BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED
/// Contract: admit_claim_stage_composition refuses SidecarBundle mutation policy, capsule form, wrap suite, non-Sidecar root form, non-CtMerkle512 on ChainPq/lattice (including lattice entries on Eip155/Evm), non-DeploymentSidecar locator scope, locator scheme mismatch, release incompatibility, and chain-forms capability refusal in exact order.
/// Arrange: AddSidecar plans on ChainPq (PostQuantumOnly and DualStage) and Eip155 (DualStage) with targeted SidecarBundle mutations.
/// Act: invoke admit_claim_stage_composition for all nine refusal conditions plus Eip155 lattice CtMerkle512 enforcement.
/// Assert: returns exact whole-error SidecarBundle refusal variants.
#[test]
fn refuses_all_nine_sidecar_bundle_invariants_in_order() {
    // Arrange
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let sidecar_locator_ct = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let decl = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::AddSidecar),
        ..Default::default()
    });
    let plan_pq =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(decl.inner_capabilities().clone()),
            ..Default::default()
        });
    let plan_dual_pq =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            wired_inner_capabilities: Some(decl.inner_capabilities().clone()),
            ..Default::default()
        });
    let plan_dual_eip155 =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(ClaimStageOperation::AddSidecar),
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    sidecar_mutation_policy: Some(SidecarMutationPolicy::AppendForNewlyLiveSet),
                    parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                    live_parameter_set_count: Some(1),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            wired_inner_capabilities: Some(decl.inner_capabilities().clone()),
            ..Default::default()
        });

    let intent_pq = ClaimStageInputFormDescriptor::Intent {
        intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        caip2_namespace: Caip2ChainNamespace::ChainPq,
        action_kind: IntentActionKind::AddSidecar,
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
    };
    let escrow_pq = ClaimStageInputFormDescriptor::EscrowHashCard {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        chain_forms: SuiteChainFormsIdentifier::ChainPq,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        geometry_form,
        plaintext_disclosure: PlaintextRootDisclosureMode::Public,
    };
    let intent_eip155 = ClaimStageInputFormDescriptor::Intent {
        intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        action_kind: IntentActionKind::AddSidecar,
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
    };
    let escrow_eip155 = ClaimStageInputFormDescriptor::EscrowHashCard {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        chain_forms: SuiteChainFormsIdentifier::Evm,
        authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        geometry_form,
        plaintext_disclosure: PlaintextRootDisclosureMode::Public,
    };

    let sidecar_cases = [
        (
            "mutation_policy_mismatch",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::FullLiveSetCoverage,
            },
            ClaimStageCompositionRefusal::SidecarMutationPolicyMismatch {
                expected_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                actual_policy: SidecarMutationPolicy::FullLiveSetCoverage,
            },
        ),
        (
            "capsule_form_mismatch",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat3Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::SidecarCapsuleFormMismatch {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                expected_capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                actual_capsule_form: CapsuleFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "wrap_suite_mismatch",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::SidecarWrapSuiteMismatch {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
        (
            "invalid_sidecar_root_form",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::InvalidSidecarRootForm {
                actual_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            "ct_merkle_512_required_on_chain_pq",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::CtMerkle512RequiredForSidecar {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "ct_merkle_512_required_for_lattice_on_evm",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_dual_eip155,
            intent_eip155,
            escrow_eip155,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::CtMerkle512RequiredForSidecar {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "invalid_sidecar_locator_scope",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::InvalidSidecarLocatorScope {
                actual_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
        ),
        (
            "sidecar_locator_scheme_mismatch",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::SidecarLocatorSchemeMismatch {
                sidecar_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "release_disallows_classical_sidecar",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form:
                    SidecarEntryFormDescriptor::BonehBoyenBls12_381EntitlementKmac256,
                capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            "chain_pq_disallows_bls12_381_sidecar",
            "BRANCH-ADMIT-SIDECAR-BUNDLE-REFUSED",
            &plan_dual_pq,
            intent_pq,
            escrow_pq,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form:
                    SidecarEntryFormDescriptor::BonehBoyenBls12_381EntitlementKmac256,
                capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: sidecar_locator_ct,
                mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
            },
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::SidecarBundle,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
    ];

    // Act
    for (case_name, branch_tag, plan, intent_desc, escrow_desc, sidecar_desc, expected_err) in
        sidecar_cases
    {
        let inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
            slots: Some(BTreeMap::from([
                (ClaimStageInputSlot::Intent, intent_desc),
                (ClaimStageInputSlot::EscrowHashCard, escrow_desc),
                (ClaimStageInputSlot::SidecarBundle, sidecar_desc),
            ])),
        });
        let result = admit_claim_stage_composition(&decl, plan, &inputs);
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }
} // refuses_all_nine_sidecar_bundle_invariants_in_order

/// Covers: IC-05, PC-05, CD-06, LC-09, BRANCH-ADMIT-SUCCESSOR-DEPLOYMENT-REFUSED
/// Contract: admit_claim_stage_composition refuses SuccessorDeployment single-use framing mismatch, counter-layout mismatch, non-DeploymentCiphertext locator scope, and ciphertext-to-sidecar commitment-scheme mismatch in exact order.
/// Arrange: PublishSuccessor declaration and plan with targeted SuccessorDeployment mutations.
/// Act: call admit_claim_stage_composition for each of the four refusal cases.
/// Assert: returns exact whole-error SuccessorDeployment refusal variants.
#[test]
fn refuses_all_four_successor_deployment_invariants_in_order() {
    // Arrange
    let geometry_form = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let deployment_id_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let decl = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(ClaimStageOperation::PublishSuccessor),
        ..Default::default()
    });
    let plan = build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
        plan_parameters: Some(build_claim_stage_plan_parameters(
            ClaimStagePlanParametersOverrides {
                operation: Some(ClaimStageOperation::PublishSuccessor),
                sidecar_mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                parameter_set_lifecycle_action: Some(ParameterSetLifecycleAction::PreserveLive),
                live_parameter_set_count: Some(2),
                ..Default::default()
            },
        )),
        wired_inner_capabilities: Some(decl.inner_capabilities().clone()),
        declared_sidecar_count: Some(Some(2)),
        ..Default::default()
    });
    let wrong_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let base_slots = BTreeMap::from([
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
            ClaimStageInputSlot::SidecarBundle,
            ClaimStageInputFormDescriptor::SidecarBundle {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                sidecar_root_form: MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                sidecar_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                mutation_policy: SidecarMutationPolicy::FullLiveSetCoverage,
            },
        ),
    ]);

    let successor_cases = [
        (
            "deployment_id_single_use_mismatch",
            "BRANCH-ADMIT-SUCCESSOR-DEPLOYMENT-REFUSED",
            ClaimStageInputFormDescriptor::SuccessorDeployment {
                deployment_id_form,
                deployment_id_single_use: wrong_single_use,
                piece_geometry_form: geometry_form,
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                settlement_tier: SettlementTierIdentifier::Hard,
            },
            ClaimStageCompositionRefusal::SuccessorDeploymentIdSingleUseMismatch {
                deployment_id_form,
                actual_form: wrong_single_use,
            },
        ),
        (
            "counter_layout_mismatch",
            "BRANCH-ADMIT-SUCCESSOR-DEPLOYMENT-REFUSED",
            ClaimStageInputFormDescriptor::SuccessorDeployment {
                deployment_id_form,
                deployment_id_single_use: deployment_id_form.single_use_form_descriptor(),
                piece_geometry_form: geometry_form,
                piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                settlement_tier: SettlementTierIdentifier::Hard,
            },
            ClaimStageCompositionRefusal::SuccessorCounterLayoutMismatch {
                geometry_layout: CounterLayout::SixtyFourIvSixtyFour,
                piece_group_key_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        ),
        (
            "invalid_ciphertext_locator_scope",
            "BRANCH-ADMIT-SUCCESSOR-DEPLOYMENT-REFUSED",
            ClaimStageInputFormDescriptor::SuccessorDeployment {
                deployment_id_form,
                deployment_id_single_use: deployment_id_form.single_use_form_descriptor(),
                piece_geometry_form: geometry_form,
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                settlement_tier: SettlementTierIdentifier::Hard,
            },
            ClaimStageCompositionRefusal::InvalidSuccessorCiphertextLocatorScope {
                actual_form: SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
        ),
        (
            "ciphertext_sidecar_scheme_mismatch",
            "BRANCH-ADMIT-SUCCESSOR-DEPLOYMENT-REFUSED",
            ClaimStageInputFormDescriptor::SuccessorDeployment {
                deployment_id_form,
                deployment_id_single_use: deployment_id_form.single_use_form_descriptor(),
                piece_geometry_form: geometry_form,
                piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                ciphertext_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                settlement_tier: SettlementTierIdentifier::Hard,
            },
            ClaimStageCompositionRefusal::SuccessorCiphertextSidecarSchemeMismatch {
                ciphertext_scheme: CommitmentSchemeId::Blake3Bao1k,
                sidecar_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
    ];

    // Act
    for (case_name, branch_tag, succ_desc, expected_err) in successor_cases {
        let mut slots = base_slots.clone();
        slots.insert(ClaimStageInputSlot::SuccessorDeployment, succ_desc);
        let result = admit_claim_stage_composition(
            &decl,
            &plan,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }
} // refuses_all_four_successor_deployment_invariants_in_order
