//! Unit tests for secret-free `Display`, `std::error::Error::source`, and `Send + Sync + 'static` bounds on [`DeliveryStageCompositionRefusal`] in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    DeliveryStageFinalityMode, DeliveryStageFormDescriptor, DeliveryStageIdentifier,
    DeliveryStageInnerFamilyRole, DeliveryStageInputSlot, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability, build_mint_delivery_form,
};

use super::interface::DeliveryStageInputSlotForm;
use super::interface_error::DeliveryStageCompositionRefusal;

/// Covers: IC-05, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every DeliveryStageCompositionRefusal variant formats non-empty secret-free diagnostic text using closed identifier spellings, returns None from std::error::Error::source, and satisfies Send + Sync + 'static.
/// Arrange: all 27 DeliveryStageCompositionRefusal variants plus a static Send + Sync + 'static assertion helper.
/// Act: format each variant via Display and query Error::source().
/// Assert: every variant satisfies Send + Sync + 'static, returns None from source(), and formats non-empty text containing its expected closed identifier token.
#[test]
fn refusal_display_is_secret_free_and_source_is_none_across_all_variants() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    let mint = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let slot_a =
        DeliveryStageInputSlotForm::TargetInterval(IntervalIndexFormDescriptor::GenesisZero);
    let slot_b = DeliveryStageInputSlotForm::TargetInterval(
        IntervalIndexFormDescriptor::PostGenesisPositive,
    );
    let variants: [(DeliveryStageCompositionRefusal, &str); 27] = [
        (
            DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
                member_id: DeliveryStageIdentifier::SettlementDelivery,
                form: mint,
            },
            "settlement_delivery",
        ),
        (
            DeliveryStageCompositionRefusal::CollaboratorSetMismatch {
                declared_roles: BTreeSet::from([DeliveryStageInnerFamilyRole::CredentialKem]),
                wired_roles: BTreeSet::from([DeliveryStageInnerFamilyRole::LedgerChain]),
            },
            "credential_kem",
        ),
        (
            DeliveryStageCompositionRefusal::ReleaseFormNotAdmitted {
                release_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
            },
            "release_compatibility_set_dual_stage",
        ),
        (
            DeliveryStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            },
            "compatibility_statement_pure_pq_lattice",
        ),
        (
            DeliveryStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            "release_compatibility_set_pq_only",
        ),
        (
            DeliveryStageCompositionRefusal::MissingVerifierForm {
                operation_kind: DeliveryStageOperationKind::Mint,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
            "lnp22_ve_cat5_regime_b",
        ),
        (
            DeliveryStageCompositionRefusal::UnexpectedVerifierForm {
                operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
                unexpected_verifier_form: VerifierForm::SchnorrG2Direct,
            },
            "archive_envelope_pickup",
        ),
        (
            DeliveryStageCompositionRefusal::VerifierFormMismatch {
                operation_kind: DeliveryStageOperationKind::ResaleTransfer,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeA,
            },
            "lnp22_ve_cat5_regime_a",
        ),
        (
            DeliveryStageCompositionRefusal::DeliveryOnlyOwnershipGuardRequired {
                operation_kind: DeliveryStageOperationKind::Mint,
            },
            "mint",
        ),
        (
            DeliveryStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation_kind: DeliveryStageOperationKind::Mint,
                finality_mode: DeliveryStageFinalityMode::Terminal,
            },
            "terminal",
        ),
        (
            DeliveryStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation_kind: DeliveryStageOperationKind::ResaleTransfer,
                refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
            },
            "pre_effect_only",
        ),
        (
            DeliveryStageCompositionRefusal::CompensableWiringMissingInPlan {
                operation_kind: DeliveryStageOperationKind::Mint,
                finalizer_wired: true,
                compensation_wired: false,
            },
            "compensation_wired=false",
        ),
        (
            DeliveryStageCompositionRefusal::UnexpectedSagaWiringForNonCompensableStage {
                operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
                finality_mode: DeliveryStageFinalityMode::Resumable,
            },
            "resumable",
        ),
        (
            DeliveryStageCompositionRefusal::ExecutionScopeMismatch {
                operation_kind: DeliveryStageOperationKind::Mint,
                declared_scope: ExecutionIdempotencyScopeKind::StageExecution,
                requested_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
            "stage_execution",
        ),
        (
            DeliveryStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot: DeliveryStageInputSlot::ParameterSet,
                descriptor_slot: DeliveryStageInputSlot::TargetInterval,
            },
            "target_interval",
        ),
        (
            DeliveryStageCompositionRefusal::ForbiddenIssuanceSecretForReissueOperation {
                operation_kind: DeliveryStageOperationKind::AssetScopeGrant,
            },
            "asset_scope_grant",
        ),
        (
            DeliveryStageCompositionRefusal::MissingRequiredInputSlot {
                operation_kind: DeliveryStageOperationKind::Mint,
                slot: DeliveryStageInputSlot::PaymentAsset,
            },
            "payment_asset",
        ),
        (
            DeliveryStageCompositionRefusal::UnexpectedInputSlot {
                operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
                slot: DeliveryStageInputSlot::RecipientEnvelopeKey,
            },
            "recipient_envelope_key",
        ),
        (
            DeliveryStageCompositionRefusal::HolderAssistedGrantRefusedForEntitlementScope {
                slot: DeliveryStageInputSlot::DeliveryStatement,
                actual_scope: IdentityScope::Entitlement,
            },
            "entitlement_scope",
        ),
        (
            DeliveryStageCompositionRefusal::EscrowHandoverRequiresAssetScope {
                slot: DeliveryStageInputSlot::IssuanceSecret,
                actual_scope: IdentityScope::Entitlement,
            },
            "issuance_secret",
        ),
        (
            DeliveryStageCompositionRefusal::SecretCustodyMismatch {
                slot: DeliveryStageInputSlot::WrapCoins,
                expected_custody_class: SecretCustodyClass::MemoryOnly,
                actual_custody_class: SecretCustodyClass::CustodyProtected,
                expected_material_kind: SecretMaterialKind::ProtocolWitness,
                actual_material_kind: SecretMaterialKind::EphemeralPairingSecret,
            },
            "ephemeral_pairing_secret",
        ),
        (
            DeliveryStageCompositionRefusal::SingleUseDescriptorMismatch {
                slot: DeliveryStageInputSlot::SignedIntent,
                expected_scope: SingleUseScope::Unscoped,
                actual_scope: SingleUseScope::AssetScope,
                expected_payload_kind: SingleUsePayloadKind::Public,
                actual_payload_kind: SingleUsePayloadKind::Secret,
            },
            "signed_intent",
        ),
        (
            DeliveryStageCompositionRefusal::ReplayKeyingModeMismatch {
                slot: DeliveryStageInputSlot::ClaimVoucher,
                expected_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                actual_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
            "voucher_identifier",
        ),
        (
            DeliveryStageCompositionRefusal::PricedMintRequiresCaip19PaymentAsset {
                actual_form: PaymentAssetIdFormDescriptor::Digest,
            },
            "payment_asset_digest",
        ),
        (
            DeliveryStageCompositionRefusal::IncompatibleSidecarAdditionHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                source_identity_scope: IdentityScope::Entitlement,
                claimant_capability: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
            "module_lwe_cat5",
        ),
        (
            DeliveryStageCompositionRefusal::SidecarMerkleRootFormRefused {
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            "ct_merkle_512_4k_v1",
        ),
        (
            DeliveryStageCompositionRefusal::InputSlotFormMismatch {
                operation_kind: DeliveryStageOperationKind::Mint,
                slot: DeliveryStageInputSlot::TargetInterval,
                expected_form: slot_a,
                actual_form: slot_b,
            },
            "target_interval",
        ),
    ];

    // Act
    let rendered: Vec<(String, bool, &str)> = variants
        .iter()
        .map(|(err, token)| (err.to_string(), err.source().is_none(), *token))
        .collect();

    // Assert
    assert_send_sync_static::<DeliveryStageCompositionRefusal>();
    for (msg, source_is_none, token) in rendered {
        assert!(source_is_none);
        assert!(!msg.is_empty());
        assert!(
            msg.contains(token),
            "expected '{msg}' to contain token '{token}'"
        );
    }
} // refusal_display_is_secret_free_and_source_is_none_across_all_variants
