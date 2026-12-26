//! Unit tests for [`super::slot_for_composition_refusal`] across all sixty-four [`ClaimStageCompositionRefusal`] variants.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IssuanceSecretFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    ParameterSetDigestFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::acceptance::ClaimStageCompositionRefusal;
use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    ParameterSetLifecycleAction, SidecarMutationPolicy,
};
use crate::error::ClaimStageSlot;

use super::slot_for_composition_refusal;

/// Covers: X33@v3, BRANCH-SLOT-FOR-REFUSAL-PLAN-AND-INTENT
/// Contract: slot_for_composition_refusal maps all twelve plan-level, finality-ordering, collaborator, release-namespace, and signed-intent composition refusals to ClaimStageSlot::Input(ClaimStageInputSlot::Intent).
/// Arrange: all twelve plan-level and intent ClaimStageCompositionRefusal variants.
/// Act: invoke slot_for_composition_refusal on every refusal in the table.
/// Assert: every variant projects to ClaimStageSlot::Input(ClaimStageInputSlot::Intent).
#[test]
fn slot_for_composition_refusal_maps_all_plan_and_intent_variants() {
    // Arrange
    let cases = [
        ClaimStageCompositionRefusal::OperationMismatch {
            declaration_operation: ClaimStageOperation::ClaimEscrow,
            plan_operation: ClaimStageOperation::AddSidecar,
        },
        ClaimStageCompositionRefusal::FinalityModeNotAdmitted {
            operation: ClaimStageOperation::ClaimEscrow,
            finality_mode: ClaimStageFinalityMode::Terminal,
        },
        ClaimStageCompositionRefusal::CrashRepetitionPolicyNotAdmitted {
            operation: ClaimStageOperation::ClaimEscrow,
            crash_repetition_policy: ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
        },
        ClaimStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
            operation: ClaimStageOperation::AddSidecar,
            finality_mode: ClaimStageFinalityMode::Resumable,
        },
        ClaimStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
            operation: ClaimStageOperation::ClaimEscrow,
        },
        ClaimStageCompositionRefusal::CompensableWiringMissingInPlan {
            operation: ClaimStageOperation::ClaimEscrow,
            finalizer_wired: false,
            compensation_wired: true,
        },
        ClaimStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
            operation: ClaimStageOperation::RetireParameterSet,
            finality_mode: ClaimStageFinalityMode::Terminal,
        },
        ClaimStageCompositionRefusal::CollaboratorSetMismatch {
            missing_capabilities: BTreeSet::from([ClaimStageInnerCapability::ChainLedger]),
            unexpected_capabilities: BTreeSet::new(),
        },
        ClaimStageCompositionRefusal::RequiredInnerCapabilityMissing {
            operation: ClaimStageOperation::ClaimEscrow,
            capability: ClaimStageInnerCapability::ClaimVerifier,
        },
        ClaimStageCompositionRefusal::ReleaseFormDisallowsChainNamespace {
            release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            caip2_namespace: Caip2ChainNamespace::Eip155,
        },
        ClaimStageCompositionRefusal::IntentChainNamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::ChainPq,
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            actual_namespace: Caip2ChainNamespace::Eip155,
        },
        ClaimStageCompositionRefusal::IntentActionMismatch {
            operation: ClaimStageOperation::ClaimEscrow,
            expected_action: IntentActionKind::ClaimEscrow,
            actual_action: IntentActionKind::AddSidecar,
        },
    ];

    // Act & Assert
    for refusal in &cases {
        assert_eq!(
            slot_for_composition_refusal(refusal),
            ClaimStageSlot::Input(ClaimStageInputSlot::Intent)
        );
    }
} // slot_for_composition_refusal_maps_all_plan_and_intent_variants

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-SLOT-FOR-REFUSAL-CARRIED-SLOT
/// Contract: slot_for_composition_refusal preserves the exact carried input or output slot across all nine slot-carrying ClaimStageCompositionRefusal variants.
/// Arrange: all nine slot-carrying refusal variants populated with distinct non-Intent input and output slots.
/// Act: invoke slot_for_composition_refusal on every refusal in the table.
/// Assert: each refusal projects to its exact carried ClaimStageSlot::Input or ClaimStageSlot::Output value.
#[test]
fn slot_for_composition_refusal_preserves_all_carried_input_and_output_slots() {
    // Arrange
    let sample_input_form = ClaimStageInputFormDescriptor::ClaimantPqAnchor {
        pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        signer_scheme: SignatureSchemeId::MlDsa87,
    };
    let sample_output_form = ClaimStageOutputFormDescriptor::RetiredParameterSet {
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let cases = [
        (
            ClaimStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot: ClaimStageInputSlot::Voucher,
                descriptor_slot: ClaimStageInputSlot::EscrowHashCard,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
        ),
        (
            ClaimStageCompositionRefusal::MissingRequiredInputSlot {
                operation: ClaimStageOperation::AddSidecar,
                slot: ClaimStageInputSlot::SidecarBundle,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::SidecarBundle),
        ),
        (
            ClaimStageCompositionRefusal::UnexpectedInputSlot {
                operation: ClaimStageOperation::ClaimEscrow,
                slot: ClaimStageInputSlot::HandoverProof,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::HandoverProof),
        ),
        (
            ClaimStageCompositionRefusal::InvalidReplayKeyingMode {
                slot: ClaimStageInputSlot::Voucher,
                expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
        ),
        (
            ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind {
                slot: ClaimStageInputSlot::Voucher,
                expected_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                actual_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
        ),
        (
            ClaimStageCompositionRefusal::ParameterSetLifecycleMismatch {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                expected_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
                actual_action: ParameterSetLifecycleAction::PreserveLive,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::ClaimantParameterSet),
        ),
        (
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::SidecarBundle,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::SidecarBundle),
        ),
        (
            ClaimStageCompositionRefusal::InputFormNotAcceptedByDeclaration {
                slot: ClaimStageInputSlot::ClaimantPqAnchor,
                actual_form: sample_input_form,
            },
            ClaimStageSlot::Input(ClaimStageInputSlot::ClaimantPqAnchor),
        ),
        (
            ClaimStageCompositionRefusal::OutputFormNotEmittedByDeclaration {
                slot: ClaimStageOutputSlot::RetiredParameterSet,
                computed_form: sample_output_form,
            },
            ClaimStageSlot::Output(ClaimStageOutputSlot::RetiredParameterSet),
        ),
    ];

    // Act & Assert
    for (refusal, expected_slot) in &cases {
        assert_eq!(slot_for_composition_refusal(refusal), *expected_slot);
    }
} // slot_for_composition_refusal_preserves_all_carried_input_and_output_slots

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-SLOT-FOR-REFUSAL-DOMAIN-SPECIFIC
/// Contract: slot_for_composition_refusal maps every domain-specific refusal variant across EscrowHashCard, Voucher, ClaimantPqAnchor, VerifierKey, HandoverSecret, HandoverProof, SidecarBundle, SuccessorDeployment, and ReplacementDelivery to its exact owning ClaimStageInputSlot.
/// Arrange: all forty-three domain-specific ClaimStageCompositionRefusal variants paired with their exact owning ClaimStageSlot::Input.
/// Act: invoke slot_for_composition_refusal on every refusal in the table.
/// Assert: every variant maps to its exact expected owning input slot.
#[test]
fn slot_for_composition_refusal_maps_all_domain_specific_variants() {
    // Arrange
    let single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let cases = [
        (
            ClaimStageCompositionRefusal::EscrowHashCardPostureMismatch {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
            ClaimStageInputSlot::EscrowHashCard,
        ),
        (
            ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
            ClaimStageInputSlot::EscrowHashCard,
        ),
        (
            ClaimStageCompositionRefusal::ClaimEscrowRequiresFirstFinderEscrowCard {
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
            ClaimStageInputSlot::EscrowHashCard,
        ),
        (
            ClaimStageCompositionRefusal::EscrowHashCardChainMismatch {
                plan_namespace: Caip2ChainNamespace::ChainPq,
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            ClaimStageInputSlot::EscrowHashCard,
        ),
        (
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            ClaimStageInputSlot::EscrowHashCard,
        ),
        (
            ClaimStageCompositionRefusal::ChainFormsDisallowsStatementForm {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            ClaimStageInputSlot::EscrowHashCard,
        ),
        (
            ClaimStageCompositionRefusal::VoucherChainFormMismatch {
                plan_namespace: Caip2ChainNamespace::ChainPq,
                expected_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                actual_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
            ClaimStageInputSlot::Voucher,
        ),
        (
            ClaimStageCompositionRefusal::InvalidClaimSetRootForm {
                actual_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            ClaimStageInputSlot::Voucher,
        ),
        (
            ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
                actual_scheme: SignatureSchemeId::MlDsa65,
            },
            ClaimStageInputSlot::ClaimantPqAnchor,
        ),
        (
            ClaimStageCompositionRefusal::VerifierKeyFormDisallowsScheme {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                verifier_scheme: SignatureSchemeId::Ed25519,
            },
            ClaimStageInputSlot::VerifierKey,
        ),
        (
            ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                verifier_scheme: SignatureSchemeId::Ed25519,
            },
            ClaimStageInputSlot::VerifierKey,
        ),
        (
            ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember {
                member_id: ClaimStageIdentifier::EscrowClaim,
            },
            ClaimStageInputSlot::HandoverSecret,
        ),
        (
            ClaimStageCompositionRefusal::InvalidHandoverSecretCustody {
                actual_material_kind: SecretMaterialKind::IssuanceSecret,
                actual_custody_class: SecretCustodyClass::MemoryOnly,
            },
            ClaimStageInputSlot::HandoverSecret,
        ),
        (
            ClaimStageCompositionRefusal::InvalidHandoverSingleUseScope {
                actual_scope: SingleUseScope::EntitlementScope,
            },
            ClaimStageInputSlot::HandoverSecret,
        ),
        (
            ClaimStageCompositionRefusal::HandoverIssuanceSecretRequiresAssetScope {
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            },
            ClaimStageInputSlot::HandoverSecret,
        ),
        (
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMustBeRecipientDelivery {
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
            ClaimStageInputSlot::HandoverSecret,
        ),
        (
            ClaimStageCompositionRefusal::HandoverProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            },
            ClaimStageInputSlot::HandoverProof,
        ),
        (
            ClaimStageCompositionRefusal::HandoverVerifierFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
            ClaimStageInputSlot::HandoverProof,
        ),
        (
            ClaimStageCompositionRefusal::HandoverSecretProofCredentialMismatch {
                issuance_secret_credential_form: CredentialForm::C12MpCat5Asset,
                proof_credential_form: CredentialForm::C12MpCat3Asset,
            },
            ClaimStageInputSlot::HandoverProof,
        ),
        (
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMismatch {
                handover_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                proof_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
            },
            ClaimStageInputSlot::HandoverProof,
        ),
        (
            ClaimStageCompositionRefusal::MissingSuccessorSidecarCount {
                expected_live_set_count: 2_u16,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::SuccessorSidecarCountMismatch {
                expected_live_set_count: 2_u16,
                actual_sidecar_count: 3_u16,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::UnexpectedSuccessorSidecarCount {
                operation: ClaimStageOperation::AddSidecar,
                actual_sidecar_count: 2_u16,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::SidecarMutationPolicyMismatch {
                expected_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                actual_policy: SidecarMutationPolicy::FullLiveSetCoverage,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::SidecarCapsuleFormMismatch {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                expected_capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                actual_capsule_form: CapsuleFormDescriptor::C12MpCat3Asset,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::SidecarWrapSuiteMismatch {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::InvalidSidecarRootForm {
                actual_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::CtMerkle512RequiredForSidecar {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::InvalidSidecarLocatorScope {
                actual_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::SidecarLocatorSchemeMismatch {
                sidecar_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            ClaimStageInputSlot::SidecarBundle,
        ),
        (
            ClaimStageCompositionRefusal::SuccessorDeploymentIdSingleUseMismatch {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                actual_form: single_use_form,
            },
            ClaimStageInputSlot::SuccessorDeployment,
        ),
        (
            ClaimStageCompositionRefusal::SuccessorCounterLayoutMismatch {
                geometry_layout: CounterLayout::SixtyFourIvSixtyFour,
                piece_group_key_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            ClaimStageInputSlot::SuccessorDeployment,
        ),
        (
            ClaimStageCompositionRefusal::InvalidSuccessorCiphertextLocatorScope {
                actual_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
            ClaimStageInputSlot::SuccessorDeployment,
        ),
        (
            ClaimStageCompositionRefusal::SuccessorCiphertextSidecarSchemeMismatch {
                ciphertext_scheme: CommitmentSchemeId::Blake3Bao1k,
                sidecar_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            ClaimStageInputSlot::SuccessorDeployment,
        ),
        (
            ClaimStageCompositionRefusal::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Resale,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::InvalidReplacementIntervalForm {
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementEntitlementFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementCredentialFormMismatch {
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat3Asset,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementStatementFormMismatch {
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_statement_form:
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementEnvelopeFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementWrapCoinsFormMismatch {
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                expected_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
        (
            ClaimStageCompositionRefusal::ReplacementWitnessFormMismatch {
                expected_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                actual_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
            ClaimStageInputSlot::ReplacementDelivery,
        ),
    ];

    // Act & Assert
    for (refusal, expected_input_slot) in &cases {
        assert_eq!(
            slot_for_composition_refusal(refusal),
            ClaimStageSlot::Input(*expected_input_slot)
        );
    }
} // slot_for_composition_refusal_maps_all_domain_specific_variants
