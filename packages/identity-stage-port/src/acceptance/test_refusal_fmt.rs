//! Unit tests covering secret-free `Display` formatting and `std::error::Error::source` for all 37 [`IdentityStageCompositionRefusal`] variants in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageCrossSlotRelation, IdentityStageDeclarationError, IdentityStageFinalityMode,
    IdentityStageInnerFamilySelection, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentitySubmissionMode,
};

use super::interface::IdentityStageCompositionRefusal;

/// Covers: IC-05, BRANCH-REFUSAL-DISPLAY-AND-LEAF-SOURCE, BRANCH-REFUSAL-DECLARATION-SOURCE
/// Contract: every leaf IdentityStageCompositionRefusal variant formats secret-free diagnostics naming closed identifiers with Error::source() == None, while Declaration(err) delegates formatting and surfaces Some(err) intact via Error::source().
/// Arrange: all 36 leaf IdentityStageCompositionRefusal variants plus Declaration(IdentityStageDeclarationError::EmptyOutputFieldInheritance).
/// Act: format each variant via Display and inspect std::error::Error::source().
/// Assert: every leaf Display contains its expected canonical identifier name and has source().is_none(); Declaration(err) contains err's Display text and downcasts source() to the exact IdentityStageDeclarationError.
#[test]
fn refusal_display_and_error_source_cover_all_leaf_and_declaration_variants() {
    // Arrange
    let leaves: Vec<(IdentityStageCompositionRefusal, &str)> = vec![
        (
            IdentityStageCompositionRefusal::OperationInputFormMismatch {
                plan_operation: IdentityStageOperationKind::BindIdentity,
                input_operation: IdentityStageOperationKind::RegisterEnvelopeKeys,
            },
            "bind_identity",
        ),
        (
            IdentityStageCompositionRefusal::OperationNotAccepted {
                operation: IdentityStageOperationKind::BindIdentity,
            },
            "bind_identity",
        ),
        (
            IdentityStageCompositionRefusal::ChainFormsNotAccepted {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            SuiteChainFormsIdentifier::ChainPq.name(),
        ),
        (
            IdentityStageCompositionRefusal::SigningOriginNotAccepted {
                signing_origin: IdentitySigningOrigin::ExternalWalletEip1193,
            },
            "external_wallet_eip1193",
        ),
        (
            IdentityStageCompositionRefusal::DeviceRoleNotAccepted {
                role: IdentityDeviceRole::Reader,
            },
            "reader",
        ),
        (
            IdentityStageCompositionRefusal::RequiredCustodyCapabilityOmitted {
                operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
                capability: IdentityCustodyCapability::InPlaceUpgrade,
            },
            "in_place_upgrade",
        ),
        (
            IdentityStageCompositionRefusal::CustodyCapabilityNotAccepted {
                capability: IdentityCustodyCapability::UserPresence,
            },
            "user_presence",
        ),
        (
            IdentityStageCompositionRefusal::IrreversibleSideEffectRequired {
                operation: IdentityStageOperationKind::BindIdentity,
            },
            "bind_identity",
        ),
        (
            IdentityStageCompositionRefusal::CompensableFinalityRequired {
                operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
                actual_finality_mode: IdentityStageFinalityMode::Terminal,
            },
            "terminal",
        ),
        (
            IdentityStageCompositionRefusal::CrashRepetitionNotAdmitted {
                operation: IdentityStageOperationKind::RotateAuthority,
            },
            "rotate_authority",
        ),
        (
            IdentityStageCompositionRefusal::MissingInnerFamilySelection {
                operation: IdentityStageOperationKind::BindIdentity,
                inner_family: IdentityStageInnerFamilySelection::IdempotencyStore,
            },
            "idempotency_store",
        ),
        (
            IdentityStageCompositionRefusal::MissingCrossSlotRelation {
                operation: IdentityStageOperationKind::RotatePqKeyCommitment,
                relation: IdentityStageCrossSlotRelation::PqRotationSignedByExistingMlDsa87Anchor,
            },
            "pq_rotation_signed_by_existing_ml_dsa_87_anchor",
        ),
        (
            IdentityStageCompositionRefusal::SubmissionModeNotAccepted {
                submission_mode: IdentitySubmissionMode::PaymasterSponsored,
            },
            "paymaster_sponsored",
        ),
        (
            IdentityStageCompositionRefusal::PrincipalFormMismatch {
                slot: IdentityStageInputSlot::Principal,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            "principal",
        ),
        (
            IdentityStageCompositionRefusal::SignedIntentFormMismatch {
                expected_form: SignedIntentFormDescriptor::EvmEip712,
                actual_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
            SignedIntentFormDescriptor::PqNativeMlDsa87.name(),
        ),
        (
            IdentityStageCompositionRefusal::SignedIntentFormNotAccepted {
                form: SignedIntentFormDescriptor::EvmEip712,
            },
            SignedIntentFormDescriptor::EvmEip712.name(),
        ),
        (
            IdentityStageCompositionRefusal::HandshakeFormMismatch {
                slot: IdentityStageInputSlot::HandshakeKeyCommitment,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            "handshake_key_commitment",
        ),
        (
            IdentityStageCompositionRefusal::HandshakeFormDisallowedForChainForms {
                slot: IdentityStageInputSlot::DeviceKeyCommitment,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            "device_key_commitment",
        ),
        (
            IdentityStageCompositionRefusal::DeviceKeyFormDisallowsTargetScheme {
                form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                target_scheme: SignatureSchemeId::Secp256k1,
            },
            SignatureSchemeId::Secp256k1.name(),
        ),
        (
            IdentityStageCompositionRefusal::HandshakeFormNotAccepted {
                slot: IdentityStageInputSlot::DeviceKeyCommitment,
                form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner.name(),
        ),
        (
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87.name(),
        ),
        (
            IdentityStageCompositionRefusal::PqKeyCommitmentFormNotAccepted {
                form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor.name(),
        ),
        (
            IdentityStageCompositionRefusal::DidDocumentAnchorFormMismatch {
                expected_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                actual_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            },
            DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile.name(),
        ),
        (
            IdentityStageCompositionRefusal::DidDocumentAnchorFormNotAccepted {
                form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            },
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest.name(),
        ),
        (
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral.name(),
        ),
        (
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient.name(),
        ),
        (
            IdentityStageCompositionRefusal::PopStatementFormMismatch {
                expected_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                actual_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            },
            PopStatementFormDescriptor::SchnorrBls12_381Pop.name(),
        ),
        (
            IdentityStageCompositionRefusal::PopStatementFormNotAccepted {
                form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            },
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding.name(),
        ),
        (
            IdentityStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            },
            CompatibilityStatementFormDescriptor::HybridDualCombiner.name(),
        ),
        (
            IdentityStageCompositionRefusal::RecipientEnvelopeSecretFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral.name(),
        ),
        (
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormMismatch {
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
            WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync.name(),
        ),
        (
            IdentityStageCompositionRefusal::PairwiseWrapCoinsFormNotAccepted {
                form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            },
            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync.name(),
        ),
        (
            IdentityStageCompositionRefusal::PresenceConfirmationFormInvalid {
                actual_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 32,
                },
            },
            "signed_intent",
        ),
        (
            IdentityStageCompositionRefusal::RevocationStateViewTierInsufficient {
                minimum_tier: SettlementTierIdentifier::Hard,
                actual_tier: SettlementTierIdentifier::Soft,
            },
            SettlementTierIdentifier::Hard.name(),
        ),
        (
            IdentityStageCompositionRefusal::MemoryOnlySecretForbiddenInCustodyUpgrade {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
            SecretMaterialKind::PieceGroupKey.name(),
        ),
        (
            IdentityStageCompositionRefusal::CustodySecretKindNotDeclaredForUpgrade {
                material_kind: SecretMaterialKind::HolderSeed,
            },
            SecretMaterialKind::HolderSeed.name(),
        ),
    ];
    let inner_err = IdentityStageDeclarationError::EmptyOutputFieldInheritance;
    let decl_refusal = IdentityStageCompositionRefusal::Declaration(inner_err.clone());

    // Act & Assert
    assert_eq!(leaves.len(), 36);
    for (refusal, expected_token) in leaves {
        let rendered = refusal.to_string();
        assert!(rendered.contains(expected_token));
        assert!(refusal.source().is_none());
    }

    let decl_rendered = decl_refusal.to_string();
    assert!(decl_rendered.contains(&inner_err.to_string()));
    let surfaced = decl_refusal
        .source()
        .and_then(|err| err.downcast_ref::<IdentityStageDeclarationError>());
    assert_eq!(surfaced, Some(&inner_err));
} // refusal_display_and_error_source_cover_all_leaf_and_declaration_variants
