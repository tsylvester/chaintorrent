//! Unit tests verifying secret-free `std::fmt::Display`, `std::error::Error::source() == None`, and `Send + Sync + 'static` across every [`super::ClaimStageCompositionRefusal`] variant.

use std::collections::BTreeSet;
use std::error::Error;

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
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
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

use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageInnerCapability, ClaimStageInputFormDescriptor, ClaimStageInputSlot,
    ClaimStageOperation, ClaimStageOutputFormDescriptor, ClaimStageOutputSlot,
    ParameterSetLifecycleAction, SidecarMutationPolicy,
};

use super::interface::ClaimStageCompositionRefusal;

fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}

/// Covers: IC-05, PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: Every ClaimStageCompositionRefusal variant implements Send + Sync + 'static, returns None from std::error::Error::source, and formats non-empty secret-free Display text containing canonical closed identifier spellings.
/// Arrange: complete list of all 64 ClaimStageCompositionRefusal variants paired with an expected canonical substring in Display output (including multi-element capability sets and scheme-bearing MerkleRootForm values).
/// Act: assert Send + Sync + 'static, format each variant via Display, and inspect Error::source.
/// Assert: source() is None, Display is non-empty and includes the expected closed spelling, and never leaks Debug braces.
#[test]
fn refusal_display_is_secret_free_and_source_is_none_for_every_variant() {
    // Arrange
    assert_thread_safe_error::<ClaimStageCompositionRefusal>();

    let single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let sample_input_form = ClaimStageInputFormDescriptor::ClaimantPqAnchor {
        pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        signer_scheme: SignatureSchemeId::MlDsa87,
    };
    let sample_output_form = ClaimStageOutputFormDescriptor::AuthorityReceipt {
        voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };

    let variants: Vec<(ClaimStageCompositionRefusal, &str)> = vec![
        (
            ClaimStageCompositionRefusal::OperationMismatch {
                declaration_operation: ClaimStageOperation::ClaimEscrow,
                plan_operation: ClaimStageOperation::AddSidecar,
            },
            "claim_escrow",
        ),
        (
            ClaimStageCompositionRefusal::FinalityModeNotAdmitted {
                operation: ClaimStageOperation::ClaimEscrow,
                finality_mode: ClaimStageFinalityMode::Terminal,
            },
            "terminal",
        ),
        (
            ClaimStageCompositionRefusal::CrashRepetitionPolicyNotAdmitted {
                operation: ClaimStageOperation::ClaimEscrow,
                crash_repetition_policy: ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry,
            },
            "idempotent_finalizer_retry",
        ),
        (
            ClaimStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation: ClaimStageOperation::ClaimEscrow,
                finality_mode: ClaimStageFinalityMode::Resumable,
            },
            "resumable",
        ),
        (
            ClaimStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation: ClaimStageOperation::ClaimEscrow,
            },
            "claim_escrow",
        ),
        (
            ClaimStageCompositionRefusal::CompensableWiringMissingInPlan {
                operation: ClaimStageOperation::ClaimEscrow,
                finalizer_wired: true,
                compensation_wired: false,
            },
            "compensation_wired=false",
        ),
        (
            ClaimStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
                operation: ClaimStageOperation::AddSidecar,
                finality_mode: ClaimStageFinalityMode::Terminal,
            },
            "terminal",
        ),
        (
            ClaimStageCompositionRefusal::CollaboratorSetMismatch {
                missing_capabilities: BTreeSet::from([
                    ClaimStageInnerCapability::ClaimVerifier,
                    ClaimStageInnerCapability::DeliveryProver,
                ]),
                unexpected_capabilities: BTreeSet::from([ClaimStageInnerCapability::SidecarGate]),
            },
            "[claim_verifier, delivery_prover]",
        ),
        (
            ClaimStageCompositionRefusal::RequiredInnerCapabilityMissing {
                operation: ClaimStageOperation::AddSidecar,
                capability: ClaimStageInnerCapability::SidecarGate,
            },
            "sidecar_gate",
        ),
        (
            ClaimStageCompositionRefusal::HandoverNotDeclaredOnMember {
                member_id: ClaimStageIdentifier::EscrowClaim,
            },
            "escrow_claim",
        ),
        (
            ClaimStageCompositionRefusal::ReleaseFormDisallowsChainNamespace {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                caip2_namespace: Caip2ChainNamespace::Eip155,
            },
            "eip155",
        ),
        (
            ClaimStageCompositionRefusal::MissingSuccessorSidecarCount {
                expected_live_set_count: 2,
            },
            "2",
        ),
        (
            ClaimStageCompositionRefusal::SuccessorSidecarCountMismatch {
                expected_live_set_count: 3,
                actual_sidecar_count: 2,
            },
            "3",
        ),
        (
            ClaimStageCompositionRefusal::UnexpectedSuccessorSidecarCount {
                operation: ClaimStageOperation::ClaimEscrow,
                actual_sidecar_count: 2,
            },
            "claim_escrow",
        ),
        (
            ClaimStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot: ClaimStageInputSlot::Intent,
                descriptor_slot: ClaimStageInputSlot::Voucher,
            },
            "voucher",
        ),
        (
            ClaimStageCompositionRefusal::MissingRequiredInputSlot {
                operation: ClaimStageOperation::ClaimEscrow,
                slot: ClaimStageInputSlot::VerifierKey,
            },
            "verifier_key",
        ),
        (
            ClaimStageCompositionRefusal::UnexpectedInputSlot {
                operation: ClaimStageOperation::RetireParameterSet,
                slot: ClaimStageInputSlot::SidecarBundle,
            },
            "sidecar_bundle",
        ),
        (
            ClaimStageCompositionRefusal::InvalidReplayKeyingMode {
                slot: ClaimStageInputSlot::Voucher,
                expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
            "voucher_identifier",
        ),
        (
            ClaimStageCompositionRefusal::InvalidSingleUseMaterialKind {
                slot: ClaimStageInputSlot::Intent,
                expected_kind: PublicSingleUseMaterialKind::SignedIntent,
                actual_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
            "signed_intent",
        ),
        (
            ClaimStageCompositionRefusal::IntentChainNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::ChainPq,
                intent_form: SignedIntentFormDescriptor::EvmEip712,
                actual_namespace: Caip2ChainNamespace::Eip155,
            },
            "eip155",
        ),
        (
            ClaimStageCompositionRefusal::IntentActionMismatch {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_action: IntentActionKind::ClaimEscrow,
                actual_action: IntentActionKind::AddSidecar,
            },
            "add_sidecar",
        ),
        (
            ClaimStageCompositionRefusal::EscrowHashCardPostureMismatch {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
            "explicit_publisher",
        ),
        (
            ClaimStageCompositionRefusal::EscrowHashCardDisclosureDisallowed {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
            "keyed",
        ),
        (
            ClaimStageCompositionRefusal::ClaimEscrowRequiresFirstFinderEscrowCard {
                actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            },
            "explicit_publisher",
        ),
        (
            ClaimStageCompositionRefusal::EscrowHashCardChainMismatch {
                plan_namespace: Caip2ChainNamespace::ChainPq,
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            "evm",
        ),
        (
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            "classical_pairing_launch",
        ),
        (
            ClaimStageCompositionRefusal::ChainFormsDisallowsStatementForm {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            "classical_pairing_launch",
        ),
        (
            ClaimStageCompositionRefusal::VoucherChainFormMismatch {
                plan_namespace: Caip2ChainNamespace::ChainPq,
                expected_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                actual_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            },
            "base_dual_signed",
        ),
        (
            ClaimStageCompositionRefusal::InvalidClaimSetRootForm {
                actual_form: MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            "ciphertext/ct_merkle_512_4k_v1/evm_abi",
        ),
        (
            ClaimStageCompositionRefusal::ParameterSetLifecycleMismatch {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                expected_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
                actual_action: ParameterSetLifecycleAction::PreserveLive,
            },
            "preserve_live",
        ),
        (
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::ClaimantParameterSet,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
            "bls12_381",
        ),
        (
            ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
                actual_scheme: SignatureSchemeId::MlDsa65,
            },
            "ml_dsa_65",
        ),
        (
            ClaimStageCompositionRefusal::VerifierKeyFormDisallowsScheme {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                verifier_scheme: SignatureSchemeId::Ed25519,
            },
            "ed25519",
        ),
        (
            ClaimStageCompositionRefusal::VerifierKeySchemeIncompatibleWithVoucher {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                verifier_scheme: SignatureSchemeId::MlDsa65,
            },
            "ml_dsa_65",
        ),
        (
            ClaimStageCompositionRefusal::InvalidHandoverSecretCustody {
                actual_material_kind: SecretMaterialKind::PieceGroupKey,
                actual_custody_class: SecretCustodyClass::MemoryOnly,
            },
            "memory_only",
        ),
        (
            ClaimStageCompositionRefusal::InvalidHandoverSingleUseScope {
                actual_scope: SingleUseScope::EntitlementScope,
            },
            "entitlement_scope",
        ),
        (
            ClaimStageCompositionRefusal::HandoverIssuanceSecretRequiresAssetScope {
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            },
            "boneh_boyen_bls12_381_entitlement",
        ),
        (
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMustBeRecipientDelivery {
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
            "ml_kem_1024_pairwise",
        ),
        (
            ClaimStageCompositionRefusal::HandoverProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            },
            "lnp22_ve_cat3_regime_b",
        ),
        (
            ClaimStageCompositionRefusal::HandoverVerifierFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
            "lnp22_ve_cat3_regime_b",
        ),
        (
            ClaimStageCompositionRefusal::HandoverSecretProofCredentialMismatch {
                issuance_secret_credential_form: CredentialForm::C12MpCat5Asset,
                proof_credential_form: CredentialForm::C12MpCat3Asset,
            },
            "c12_mp_cat3_asset",
        ),
        (
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMismatch {
                handover_envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                proof_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            },
            "module_lwe_cat5",
        ),
        (
            ClaimStageCompositionRefusal::SidecarMutationPolicyMismatch {
                expected_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                actual_policy: SidecarMutationPolicy::Unchanged,
            },
            "unchanged",
        ),
        (
            ClaimStageCompositionRefusal::SidecarCapsuleFormMismatch {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                expected_capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                actual_capsule_form: CapsuleFormDescriptor::C12MpCat3Asset,
            },
            "c12_mp_cat3_asset",
        ),
        (
            ClaimStageCompositionRefusal::SidecarWrapSuiteMismatch {
                sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
            "blake3_keyed_classical",
        ),
        (
            ClaimStageCompositionRefusal::InvalidSidecarRootForm {
                actual_form: MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
            "claim_set",
        ),
        (
            ClaimStageCompositionRefusal::CtMerkle512RequiredForSidecar {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            "blake3_bao_1k",
        ),
        (
            ClaimStageCompositionRefusal::InvalidSidecarLocatorScope {
                actual_form: SwarmLocatorForm::BitTorrentV1RootOnly {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
            "root_only",
        ),
        (
            ClaimStageCompositionRefusal::SidecarLocatorSchemeMismatch {
                sidecar_root_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                locator_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
            "blake3_bao_1k",
        ),
        (
            ClaimStageCompositionRefusal::SuccessorDeploymentIdSingleUseMismatch {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                actual_form: single_use_form,
            },
            "wrapping_key",
        ),
        (
            ClaimStageCompositionRefusal::SuccessorCounterLayoutMismatch {
                geometry_layout: CounterLayout::SixtyFourIvSixtyFour,
                piece_group_key_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            "96_iv_32",
        ),
        (
            ClaimStageCompositionRefusal::InvalidSuccessorCiphertextLocatorScope {
                actual_form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
            "deployment_sidecar",
        ),
        (
            ClaimStageCompositionRefusal::SuccessorCiphertextSidecarSchemeMismatch {
                ciphertext_scheme: CommitmentSchemeId::Blake3Bao1k,
                sidecar_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            "blake3_bao_1k",
        ),
        (
            ClaimStageCompositionRefusal::InputFormNotAcceptedByDeclaration {
                slot: ClaimStageInputSlot::ClaimantPqAnchor,
                actual_form: sample_input_form,
            },
            "claimant_pq_anchor",
        ),
        (
            ClaimStageCompositionRefusal::OutputFormNotEmittedByDeclaration {
                slot: ClaimStageOutputSlot::AuthorityReceipt,
                computed_form: sample_output_form,
            },
            "authority_receipt",
        ),
        (
            ClaimStageCompositionRefusal::InvalidReplacementDeliveryPurpose {
                actual_purpose: DeliveryPurpose::Resale,
            },
            "resale",
        ),
        (
            ClaimStageCompositionRefusal::InvalidReplacementIntervalForm {
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            "genesis_zero",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementEntitlementFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            },
            "evm_uint256",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementCredentialFormMismatch {
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat3Asset,
            },
            "c12_mp_cat3_asset",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementStatementFormMismatch {
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_statement_form:
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
            },
            "unchained_lnp22_cat3_regime_b_asset",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            },
            "lnp22_ve_cat3_regime_b",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementEnvelopeFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            },
            "c12_mp_cat3_asset_mlwe",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementWrapCoinsFormMismatch {
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                expected_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
            "c12_mp_cat3_asset_mlwe",
        ),
        (
            ClaimStageCompositionRefusal::ReplacementWitnessFormMismatch {
                expected_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                actual_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
            "c12_mp_cat5_asset_transfer",
        ),
    ];

    assert_eq!(variants.len(), 64);

    // Act
    for (refusal, expected_token) in variants {
        let source = refusal.source();
        let rendered = refusal.to_string();

        // Assert
        assert!(source.is_none());
        assert!(!rendered.is_empty());
        assert!(
            rendered.contains(expected_token),
            "Display '{rendered}' did not contain '{expected_token}'"
        );
        assert!(
            !rendered.contains('{') && !rendered.contains('}'),
            "Display '{rendered}' leaked Debug-style braces"
        );
    }
} // refusal_display_is_secret_free_and_source_is_none_for_every_variant
