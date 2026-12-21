//! Unit tests verifying secret-free `Display` formatting and `Error::source() == None` across all 35 `PairingStageCompositionRefusal` variants in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingInnerCollaborator, PairingInputSlot, PairingKemSuite,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
    RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
};

use super::PairingStageCompositionRefusal;

fn all_35_refusal_variants_with_expected_tokens()
-> Vec<(PairingStageCompositionRefusal, Vec<&'static str>)> {
    let salt_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let holder_seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let ephemeral_su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

    vec![
        (
            PairingStageCompositionRefusal::MissingWiredInnerCollaborator {
                missing_collaborator: PairingInnerCollaborator::CsprngEntropyPort,
            },
            vec![PairingInnerCollaborator::CsprngEntropyPort.name()],
        ),
        (
            PairingStageCompositionRefusal::NonMlDsa87DeviceSignerScheme {
                required_scheme: SignatureSchemeId::MlDsa87,
                actual_scheme: SignatureSchemeId::Ed25519,
            },
            vec![
                SignatureSchemeId::MlDsa87.name(),
                SignatureSchemeId::Ed25519.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::NonPostQuantumSessionKdf {
                required_kdf: SuiteKdfIdentifier::Kmac256,
                actual_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
            vec![
                SuiteKdfIdentifier::Kmac256.name(),
                SuiteKdfIdentifier::Blake3Keyed.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::UnsupportedReplayKeyingMode {
                required_mode: ReplayKeyingModeIdentifier::IntentCounter,
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
            vec![
                ReplayKeyingModeIdentifier::IntentCounter.name(),
                ReplayKeyingModeIdentifier::VoucherIdentifier.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::KemSuiteNotAcceptedByDeclaration {
                requested_suite: PairingKemSuite::HybridMlKem1024P384,
            },
            vec![PairingKemSuite::HybridMlKem1024P384.name()],
        ),
        (
            PairingStageCompositionRefusal::CommitRevealFormNotAcceptedByDeclaration {
                requested_form: PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            },
            vec![PairingCommitRevealFormDescriptor::ScannedQr512Commitment.name()],
        ),
        (
            PairingStageCompositionRefusal::SasConfirmationFormNotAcceptedByDeclaration {
                requested_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            },
            vec![PairingSasConfirmationFormDescriptor::QrOutOfBandPresence.name()],
        ),
        (
            PairingStageCompositionRefusal::SessionFormNotAcceptedByDeclaration {
                requested_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
            },
            vec![PairingSessionFormDescriptor::RootChallengeEncapsulate.name()],
        ),
        (
            PairingStageCompositionRefusal::ChainFormsNotAcceptedByDeclaration {
                requested_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            vec![SuiteChainFormsIdentifier::Evm.name()],
        ),
        (
            PairingStageCompositionRefusal::PqAnchorFormNotAcceptedByDeclaration {
                requested_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            vec![PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87.name()],
        ),
        (
            PairingStageCompositionRefusal::RecipientSecretFormNotAcceptedByDeclaration {
                requested_form: RecipientDeliverySecretForm::ModuleLweCat3,
            },
            vec![RecipientDeliverySecretForm::ModuleLweCat3.name()],
        ),
        (
            PairingStageCompositionRefusal::ChainFormsExcludedByReleaseSet {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                requested_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
            vec![
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly.name(),
                SuiteChainFormsIdentifier::Evm.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::RecipientSecretFormExcludedByReleaseSet {
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                secret_form: RecipientDeliverySecretForm::ElGamalBls12_381,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
            vec![
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly.name(),
                RecipientDeliverySecretForm::ElGamalBls12_381.name(),
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::UncoveredCredentialForm {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
            vec![CredentialForm::C12MpCat5Asset.name()],
        ),
        (
            PairingStageCompositionRefusal::PlanAdmissionTierBelowDeclarationMinimum {
                declaration_minimum: VerifiedAdmissionSettlementTier::Settled,
                plan_minimum: VerifiedAdmissionSettlementTier::Hard,
            },
            vec![
                VerifiedAdmissionSettlementTier::Settled.name(),
                VerifiedAdmissionSettlementTier::Hard.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::SagaRunScopeForbiddenOnStageExecution,
            vec![IdempotencyScopeKind::SagaRun.name()],
        ),
        (
            PairingStageCompositionRefusal::CompensationOrFinalizerScopeForbiddenOnNonIrreversibleStage {
                actual_scope: IdempotencyScopeKind::SagaCompensation,
            },
            vec![IdempotencyScopeKind::SagaCompensation.name()],
        ),
        (
            PairingStageCompositionRefusal::ForbiddenSingleUseCommitMode {
                actual_mode: SingleUseCommitMode::DurableStoreCustody,
            },
            vec![SingleUseCommitMode::DurableStoreCustody.name()],
        ),
        (
            PairingStageCompositionRefusal::UnverifiedIncludedAdmissionTierRefused,
            vec![SettlementTierIdentifier::Included.name()],
        ),
        (
            PairingStageCompositionRefusal::AdmissionTierBelowPlanMinimum {
                required_minimum: VerifiedAdmissionSettlementTier::Hard,
                actual_tier: SettlementTierIdentifier::Soft,
            },
            vec![
                VerifiedAdmissionSettlementTier::Hard.name(),
                SettlementTierIdentifier::Soft.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::InputFormsSessionArmMismatch {
                expected_session_form: PairingSessionFormDescriptor::ReaderBootstrapPrepare,
                actual_session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
            },
            vec![
                PairingSessionFormDescriptor::ReaderBootstrapPrepare.name(),
                PairingSessionFormDescriptor::RootChallengeEncapsulate.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::WrapBootstrapArmMismatch {
                expected_commit_reveal_form:
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
                actual_commit_reveal_form:
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            },
            vec![
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment.name(),
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::PrincipalSlotFormMismatch {
                slot: PairingInputSlot::PrincipalIdentity,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            vec![
                PairingInputSlot::PrincipalIdentity.name(),
                PrincipalIdFormDescriptor::ProtocolBytes64.name(),
                PrincipalIdFormDescriptor::EvmBytes20.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::PqAnchorSlotFormMismatch {
                slot: PairingInputSlot::IdentityPqAnchor,
                expected_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            vec![
                PairingInputSlot::IdentityPqAnchor.name(),
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor.name(),
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::DeviceCommitmentFormRefused {
                slot: PairingInputSlot::ReaderDeviceCommitment,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            vec![
                PairingInputSlot::ReaderDeviceCommitment.name(),
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake.name(),
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::EphemeralPublicKeySlotFormMismatch {
                slot: PairingInputSlot::ReaderEphemeralPublicKey,
                expected_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            },
            vec![
                PairingInputSlot::ReaderEphemeralPublicKey.name(),
                EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral.name(),
                EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::DeviceBindingPopSlotFormMismatch {
                slot: PairingInputSlot::DeviceBindingPop,
                expected_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                actual_form: PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            },
            vec![
                PairingInputSlot::DeviceBindingPop.name(),
                PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding.name(),
                PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::HedgedWrapCoinsSlotFormMismatch {
                slot: PairingInputSlot::HedgedWrapCoins,
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
            vec![
                PairingInputSlot::HedgedWrapCoins.name(),
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync.name(),
                WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::EphemeralDecapsulationKeySlotFormMismatch {
                slot: PairingInputSlot::EphemeralDecapsulationKey,
                expected_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            vec![
                PairingInputSlot::EphemeralDecapsulationKey.name(),
                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral.name(),
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::PairwiseEnvelopeSlotFormMismatch {
                slot: PairingInputSlot::PairwiseSyncEnvelope,
                expected_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
            vec![
                PairingInputSlot::PairwiseSyncEnvelope.name(),
                EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync.name(),
                EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync.name(),
            ],
        ),
        (
            PairingStageCompositionRefusal::HolderSeedExportForbidden {
                slot: PairingInputSlot::RootStaticHedgeSalt,
                actual_form: holder_seed_form,
            },
            vec![
                PairingInputSlot::RootStaticHedgeSalt.name(),
                "holder_seed:custody_protected:64B",
            ],
        ),
        (
            PairingStageCompositionRefusal::SecretSlotFormRefused {
                slot: PairingInputSlot::RootStaticHedgeSalt,
                expected_form: salt_form,
                actual_form: SecretFormDescriptor::WrappingKey {
                    declared_byte_length: PAIRING_COMMITMENT_BYTES,
                },
            },
            vec![
                PairingInputSlot::RootStaticHedgeSalt.name(),
                "derived_key_material:memory_only:64B",
                "wrapping_key:custody_protected:64B",
            ],
        ),
        (
            PairingStageCompositionRefusal::SingleUseSlotFormRefused {
                slot: PairingInputSlot::LocalPresenceNonce,
                expected_form: nonce_form,
                actual_form: ephemeral_su_form,
            },
            vec![
                PairingInputSlot::LocalPresenceNonce.name(),
                "unscoped:public:presence_confirmation_nonce:32B",
                "unscoped:ephemeral_pairing_secret:memory_only:32B",
            ],
        ),
        (
            PairingStageCompositionRefusal::PairwiseKeyForbiddenInRecipientSecretsBundle {
                offending_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
            vec![EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral.name()],
        ),
        (
            PairingStageCompositionRefusal::RecipientSecretsBundleMismatch {
                expected_forms: BTreeSet::from([
                    EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                ]),
                actual_forms: BTreeSet::from([
                    EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                ]),
            },
            vec![
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient.name(),
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient.name(),
            ],
        ),
    ]
}

/// Covers: IC-05, IW-05, XA-02, X33, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// Contract: every one of the 35 PairingStageCompositionRefusal variants renders a non-empty secret-free Display message using canonical name() and form-descriptor Display spellings with zero Debug formatting and returns None from Error::source.
/// Arrange: all 35 PairingStageCompositionRefusal variants paired with their expected canonical spelling tokens.
/// Act: format each variant via Display (to_string) and inspect std::error::Error::source(&variant).
/// Assert: variant count equals 35, every formatted string contains all expected canonical spellings without Debug braces or Rust path separators, and Error::source returns None for all 35 variants.
#[test]
fn all_35_composition_refusal_variants_display_canonical_spellings_and_report_no_source() {
    // Arrange
    let cases = all_35_refusal_variants_with_expected_tokens();
    assert_eq!(cases.len(), 35);

    for (refusal, expected_tokens) in cases {
        // Act
        let rendered = refusal.to_string();
        let source = refusal.source();

        // Assert
        assert!(!rendered.is_empty());
        assert!(!rendered.contains('{'));
        assert!(!rendered.contains('}'));
        assert!(!rendered.contains("::"));
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected `{rendered}` to contain `{token}`"
            );
        }
        assert!(source.is_none());
    }
} // all_35_composition_refusal_variants_display_canonical_spellings_and_report_no_source
