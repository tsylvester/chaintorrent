//! Unit tests for `ClaimEscrow` voucher, claimant parameter-set, `ML-DSA-87` anchor, and verifier-key (`PC-07`) refusals in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::declaration::{
    ClaimStageFinalityMode, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageMemberDeclaration, ClaimStageMemberDeclarationOverrides, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputSlot, ClaimStagePlanParametersOverrides,
    EscrowClaimOperationDeclarationParamsOverrides, ParameterSetLifecycleAction,
    VerifierKeyStatusPolicy, build_claim_stage_member_declaration,
    build_claim_stage_plan_parameters, build_escrow_claim_operation_declaration_params,
};

use super::admit_claim_stage_composition;
use super::interface::ClaimStageCompositionRefusal;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    ClaimStageOutputFormsOverrides, build_claim_stage_acceptance_plan_params,
    build_claim_stage_input_forms, build_claim_stage_output_forms,
};

/// Covers: IC-05, PC-03, PC-05, PC-06, CD-06, LC-09, X33, BRANCH-ADMIT-VOUCHER-REFUSED, BRANCH-ADMIT-CLAIMANT-PARAMETER-SET-REFUSED, BRANCH-ADMIT-CLAIMANT-PQ-ANCHOR-REFUSED
/// Contract: admit_claim_stage_composition refuses invalid voucher replay mode, single-use kind, chain voucher form, non-ClaimSet root form, claimant parameter-set lifecycle/release/chain-forms violations, and non-ML-DSA-87 claimant anchors.
/// Arrange: ClaimEscrow declarations and plans on ChainPq (PostQuantumOnly and DualStage) with targeted Voucher, ClaimantParameterSet, and ClaimantPqAnchor mutations.
/// Act: call admit_claim_stage_composition for each refusal case.
/// Assert: returns exact whole-error refusal variants in documented evaluation order.
#[test]
fn refuses_voucher_claimant_parameter_set_and_pq_anchor_violations() {
    // Arrange
    let decl =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_pq = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );
    let plan_dual =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            ..Default::default()
        });

    let voucher_cases = [
        (
            "voucher_invalid_replay_mode",
            "BRANCH-ADMIT-VOUCHER-REFUSED",
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                proof_class: ClaimProofClassIdentifier::Provenance,
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                claim_set_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            ClaimStageCompositionRefusal::InvalidReplayKeyingMode {
                slot: ClaimStageInputSlot::Voucher,
                expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
        ),
        (
            "voucher_invalid_single_use_kind",
            "BRANCH-ADMIT-VOUCHER-REFUSED",
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                proof_class: ClaimProofClassIdentifier::Provenance,
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                claim_set_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
            ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind {
                slot: ClaimStageInputSlot::Voucher,
                expected_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                actual_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        ),
        (
            "voucher_chain_form_mismatch",
            "BRANCH-ADMIT-VOUCHER-REFUSED",
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                proof_class: ClaimProofClassIdentifier::Provenance,
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                claim_set_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            ClaimStageCompositionRefusal::VoucherChainFormMismatch {
                plan_namespace: Caip2ChainNamespace::ChainPq,
                expected_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                actual_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
        ),
        (
            "voucher_non_claim_set_root_form",
            "BRANCH-ADMIT-VOUCHER-REFUSED",
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                proof_class: ClaimProofClassIdentifier::Provenance,
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                claim_set_root_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            ClaimStageCompositionRefusal::InvalidClaimSetRootForm {
                actual_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
    ];

    let param_set_cases = [
        (
            "parameter_set_lifecycle_mismatch",
            "BRANCH-ADMIT-CLAIMANT-PARAMETER-SET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::ClaimantParameterSet {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
            },
            ClaimStageCompositionRefusal::ParameterSetLifecycleMismatch {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                expected_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
                actual_action: ParameterSetLifecycleAction::PreserveLive,
            },
        ),
        (
            "parameter_set_release_disallows_classical",
            "BRANCH-ADMIT-CLAIMANT-PARAMETER-SET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::ClaimantParameterSet {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
            },
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            "parameter_set_chain_pq_disallows_bls12_381",
            "BRANCH-ADMIT-CLAIMANT-PARAMETER-SET-REFUSED",
            &plan_dual,
            ClaimStageInputFormDescriptor::ClaimantParameterSet {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
            },
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
    ];

    let mut bad_anchor_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    bad_anchor_slots.insert(
        ClaimStageInputSlot::ClaimantPqAnchor,
        ClaimStageInputFormDescriptor::ClaimantPqAnchor {
            pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            signer_scheme: SignatureSchemeId::MlDsa65,
        },
    );
    let bad_anchor_inputs = build_claim_stage_input_forms(ClaimStageInputFormsOverrides {
        slots: Some(bad_anchor_slots),
    });

    // Act
    for (case_name, branch_tag, voucher_desc, expected_err) in voucher_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(ClaimStageInputSlot::Voucher, voucher_desc);
        let result = admit_claim_stage_composition(
            &decl,
            &plan_pq,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }

    for (case_name, branch_tag, plan, param_desc, expected_err) in param_set_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(ClaimStageInputSlot::ClaimantParameterSet, param_desc);
        let result = admit_claim_stage_composition(
            &decl,
            plan,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }

    let anchor_result = admit_claim_stage_composition(&decl, &plan_pq, &bad_anchor_inputs);

    // Assert
    assert_eq!(
        anchor_result,
        Err(ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
            actual_scheme: SignatureSchemeId::MlDsa65,
        })
    );
} // refuses_voucher_claimant_parameter_set_and_pq_anchor_violations

/// Covers: IC-05, PC-03, PC-07, X33, BRANCH-ADMIT-VERIFIER-KEY-REFUSED
/// Contract: VerifierKey refuses schemes disallowed by HandshakeKeyCommitmentFormDescriptor first, refuses any non-MlDsa87 scheme on PqPureMlDsa87, and admits MlDsa87/Ed25519/Secp256k1/EcdsaP256/EcdsaP384 on BaseDualSigned while refusing MlDsa65 and RFC 10073 composites.
/// Arrange: ChainPq and Eip155 ClaimEscrow declarations and plans testing disallowed handshake schemes, PqPureMlDsa87 refusals (including classical schemes under LaunchStageHandshake), BaseDualSigned refusals, and all five admitted BaseDualSigned schemes.
/// Act: call admit_claim_stage_composition across the verifier-key scheme matrix.
/// Assert: returns exact VerifierKeyFormDisallowsScheme, VerifierKeySchemeIncompatibleWithVoucher, or exact admitted AuthorityReceipt ClaimStageOutputForms for each BaseDualSigned scheme.
#[test]
fn enforces_verifier_key_handshake_form_and_voucher_scheme_matrix() {
    // Arrange
    let decl_pq =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_pq = build_claim_stage_acceptance_plan_params(
        ClaimStageAcceptancePlanParamsOverrides::default(),
    );

    let pq_refusal_cases = [
        (
            "pq_handshake_disallows_ed25519",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            SignatureSchemeId::Ed25519,
            ClaimStageCompositionRefusal::VerifierKeyFormDisallowsScheme {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                verifier_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            "pq_voucher_refuses_mldsa65",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            SignatureSchemeId::MlDsa65,
            ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                verifier_scheme: SignatureSchemeId::MlDsa65,
            },
        ),
        (
            "pq_voucher_refuses_launch_ed25519",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            SignatureSchemeId::Ed25519,
            ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                verifier_scheme: SignatureSchemeId::Ed25519,
            },
        ),
    ];

    let base_eip155 = ClaimStageMemberDeclaration::escrow_claim_for_operation(
        build_escrow_claim_operation_declaration_params(
            EscrowClaimOperationDeclarationParamsOverrides {
                operation: Some(ClaimStageOperation::ClaimEscrow),
                caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                finality_mode: Some(ClaimStageFinalityMode::Compensable),
            },
        ),
    )
    .expect("canonical eip155 ClaimEscrow builds");
    let admitted_base_schemes = [
        (
            "base_admits_mldsa87",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            SignatureSchemeId::MlDsa87,
        ),
        (
            "base_admits_ed25519",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            SignatureSchemeId::Ed25519,
        ),
        (
            "base_admits_secp256k1",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            SignatureSchemeId::Secp256k1,
        ),
        (
            "base_admits_ecdsa_p256",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            SignatureSchemeId::EcdsaP256,
        ),
        (
            "base_admits_ecdsa_p384",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            SignatureSchemeId::EcdsaP384,
        ),
    ];
    let mut accepted_eip155 = base_eip155.accepted_input_forms().clone();
    accepted_eip155.insert(
        ClaimStageInputSlot::VerifierKey,
        admitted_base_schemes
            .iter()
            .map(|&(_, _, handshake_form, verifier_scheme)| {
                ClaimStageInputFormDescriptor::VerifierKey {
                    handshake_form,
                    verifier_scheme,
                    key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
                }
            })
            .collect::<BTreeSet<_>>(),
    );
    let decl_eip155 = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        accepted_input_forms: Some(accepted_eip155),
        emitted_output_forms: Some(base_eip155.emitted_output_forms().clone()),
        output_inheritances: Some(base_eip155.output_inheritances().clone()),
        required_relations: Some(base_eip155.required_relations().clone()),
        inner_capabilities: Some(base_eip155.inner_capabilities().clone()),
        ..Default::default()
    });
    let plan_eip155 =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::Eip155),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            ..Default::default()
        });

    let mut base_slots =
        build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
    base_slots.insert(
        ClaimStageInputSlot::Voucher,
        ClaimStageInputFormDescriptor::Voucher {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            proof_class: ClaimProofClassIdentifier::Provenance,
            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            claim_set_root_form: MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        },
    );
    base_slots.insert(
        ClaimStageInputSlot::Intent,
        ClaimStageInputFormDescriptor::Intent {
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            caip2_namespace: Caip2ChainNamespace::Eip155,
            action_kind: IntentActionKind::ClaimEscrow,
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
        },
    );
    base_slots.insert(
        ClaimStageInputSlot::EscrowHashCard,
        ClaimStageInputFormDescriptor::EscrowHashCard {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            chain_forms: SuiteChainFormsIdentifier::Evm,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            geometry_form: PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            },
            plaintext_disclosure: PlaintextRootDisclosureMode::Public,
        },
    );
    let refused_base_schemes = [
        (
            "base_refuses_mldsa65",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            SignatureSchemeId::MlDsa65,
        ),
        (
            "base_refuses_composite_mldsa87",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        ),
        (
            "base_refuses_composite_mldsa65",
            "BRANCH-ADMIT-VERIFIER-KEY-REFUSED",
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
        ),
    ];
    let expected_base_output = build_claim_stage_output_forms(ClaimStageOutputFormsOverrides {
        caip2_namespace: Some(Caip2ChainNamespace::Eip155),
        release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        output_slots: Some(BTreeMap::from([(
            ClaimStageOutputSlot::AuthorityReceipt,
            ClaimStageOutputFormDescriptor::AuthorityReceipt {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                outcome_record_version: SettlementOutcomeRecordVersion::V1,
            },
        )])),
        ..Default::default()
    });

    // Act
    for (case_name, branch_tag, handshake_form, verifier_scheme, expected_err) in pq_refusal_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(
            ClaimStageInputSlot::VerifierKey,
            ClaimStageInputFormDescriptor::VerifierKey {
                handshake_form,
                verifier_scheme,
                key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
            },
        );
        let result = admit_claim_stage_composition(
            &decl_pq,
            &plan_pq,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }

    for (case_name, branch_tag, refused_scheme) in refused_base_schemes {
        let mut slots = base_slots.clone();
        slots.insert(
            ClaimStageInputSlot::VerifierKey,
            ClaimStageInputFormDescriptor::VerifierKey {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                verifier_scheme: refused_scheme,
                key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
            },
        );
        let result = admit_claim_stage_composition(
            &decl_eip155,
            &plan_eip155,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(
            result,
            Err(
                ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher {
                    voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                    verifier_scheme: refused_scheme,
                }
            ),
            "case {case_name} ({branch_tag})"
        );
    }

    for (case_name, branch_tag, handshake_form, verifier_scheme) in admitted_base_schemes {
        let mut slots = base_slots.clone();
        slots.insert(
            ClaimStageInputSlot::VerifierKey,
            ClaimStageInputFormDescriptor::VerifierKey {
                handshake_form,
                verifier_scheme,
                key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
            },
        );
        let result = admit_claim_stage_composition(
            &decl_eip155,
            &plan_eip155,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(
            result,
            Ok(expected_base_output.clone()),
            "case {case_name} ({branch_tag})"
        );
    }
} // enforces_verifier_key_handshake_form_and_voucher_scheme_matrix
