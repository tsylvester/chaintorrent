//! Unit tests proving [`super::PairingStageRefusalDetail`], [`super::PairingPreEffectRefusalDetail`], and [`super::PairingNonRecoverableRefusalDetail`] projections, narrowing, and widening.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretCustodyClass, SecretFormDescriptor,
    SecretMaterialKind, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::{SuiteChainFormsIdentifier, SuiteKdfIdentifier};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingInputSlot, PairingKemSuite, PairingOutputSlot,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingStageIdentifier,
    RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
};

use super::{
    PairingFailedCapability, PairingNonRecoverableRefusalDetail, PairingPreEffectRefusalDetail,
    PairingRecoveryAction, PairingRefusalDetailNarrowing, PairingRefusalKind,
    PairingStageRefusalDetail,
};

fn assert_refusal_projections(
    case_name: &str,
    branch_tag: &str,
    expected_kind: PairingRefusalKind,
    narrowed_kind: PairingRefusalKind,
    narrowed_cap: PairingFailedCapability,
    narrowed_action: PairingRecoveryAction,
    widened: &PairingStageRefusalDetail,
) {
    assert_eq!(
        narrowed_kind, expected_kind,
        "{case_name} ({branch_tag}) narrowed kind"
    );
    assert_eq!(
        narrowed_cap,
        expected_kind.failed_capability(),
        "{case_name} ({branch_tag}) narrowed capability"
    );
    assert_eq!(
        narrowed_action,
        expected_kind.recovery_action(),
        "{case_name} ({branch_tag}) narrowed action"
    );
    assert_eq!(
        widened.kind(),
        expected_kind,
        "{case_name} ({branch_tag}) stage kind"
    );
    assert_eq!(
        widened.failed_capability(),
        narrowed_cap,
        "{case_name} ({branch_tag}) stage cap"
    );
    assert_eq!(
        widened.recovery_action(),
        narrowed_action,
        "{case_name} ({branch_tag}) stage action"
    );
}

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-REFUSAL-DETAIL-KIND-AND-XA04-PROJECTIONS
/// Contract: kind(), failed_capability(), and recovery_action() agree identically across PairingStageRefusalDetail, PairingPreEffectRefusalDetail, and PairingNonRecoverableRefusalDetail for all 20 variants.
/// Arrange: all 20 PairingStageRefusalDetail variants, all 18 PairingPreEffectRefusalDetail variants, and both PairingNonRecoverableRefusalDetail variants.
/// Act: evaluate kind(), failed_capability(), and recovery_action() on every variant in all three refusal enums.
/// Assert: every variant projects the exact PairingRefusalKind discriminant and delegates failed_capability() and recovery_action() consistently to PairingRefusalKind.
#[test]
fn refusal_detail_enums_project_consistent_kind_and_xa04_metadata_across_all_twenty_variants() {
    // Arrange
    let execution_key = build_execution_stage_idempotency_key(Default::default());
    let expected_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
    let observed_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x22_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
    let branch = "BRANCH-REFUSAL-DETAIL-KIND-AND-XA04-PROJECTIONS";
    let active_fencing_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let commit_reveal_form = PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal;
    let session_form = PairingSessionFormDescriptor::RootConfirmAndWrapSecrets;
    let ephemeral_public_key_form = EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral;
    let sas_form = PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval;
    let required_material = PublicSingleUseMaterialKind::PresenceConfirmationNonce;
    let expected_nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: required_material,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let expected_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let wrapper_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let commitment_form = HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake;
    let anchor_form = PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor;
    let public_key_form = EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral;
    let pop_form = PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding;
    let envelope_form = EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let expected_coins_form = WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync;
    let actual_coins_form = WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let pre_cases = [
        (
            PairingRefusalKind::ReceiptFormRefusal,
            PairingPreEffectRefusalDetail::ReceiptFormRefusal {
                slot: PairingInputSlot::ReaderEphemeralPublicKey,
            },
        ),
        (
            PairingRefusalKind::UnselectedIdentifier,
            PairingPreEffectRefusalDetail::UnselectedIdentifier {
                identifier: PairingStageIdentifier::Q17g,
            },
        ),
        (
            PairingRefusalKind::LiveLeaseConflict,
            PairingPreEffectRefusalDetail::LiveLeaseConflict {
                execution_key,
                active_fencing_token,
            },
        ),
        (
            PairingRefusalKind::KeyPayloadMismatch,
            PairingPreEffectRefusalDetail::KeyPayloadMismatch {
                execution_key,
                expected_fingerprint,
                observed_fingerprint,
            },
        ),
        (
            PairingRefusalKind::CommitRevealBindingMismatch,
            PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
                commit_reveal_form,
                session_form,
                ephemeral_public_key_form,
            },
        ),
        (
            PairingRefusalKind::SasTranscriptMismatch,
            PairingPreEffectRefusalDetail::SasTranscriptMismatch {
                sas_form,
                commit_reveal_form,
                kem_suite: PairingKemSuite::PureMlKem1024,
            },
        ),
        (
            PairingRefusalKind::InteractivePresenceConfirmationMissing,
            PairingPreEffectRefusalDetail::InteractivePresenceConfirmationMissing {
                sas_form,
                expected_nonce_form,
                required_material,
            },
        ),
        (
            PairingRefusalKind::RootCustodyConfinementViolation,
            PairingPreEffectRefusalDetail::RootCustodyConfinementViolation {
                slot: PairingInputSlot::RootStaticHedgeSalt,
                forbidden_material: SecretMaterialKind::HolderSeed,
                actual_custody_class: SecretCustodyClass::CustodyProtected,
                expected_form,
            },
        ),
        (
            PairingRefusalKind::ForbiddenSyncedSecretKeyForm,
            PairingPreEffectRefusalDetail::ForbiddenSyncedSecretKeyForm {
                actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
        ),
        (
            PairingRefusalKind::SingleUseCommitModeViolation,
            PairingPreEffectRefusalDetail::SingleUseCommitModeViolation {
                slot: PairingInputSlot::EphemeralDecapsulationKey,
                attempted_mode: SingleUseCommitMode::DurableStoreCustody,
                wrapper_form,
            },
        ),
        (
            PairingRefusalKind::UnconfirmedDeviceAdmissionTier,
            PairingPreEffectRefusalDetail::UnconfirmedDeviceAdmissionTier {
                observed_tier: SettlementTierIdentifier::Included,
                minimum_required_tier: VerifiedAdmissionSettlementTier::Soft,
            },
        ),
        (
            PairingRefusalKind::PrincipalBindingDisagreement,
            PairingPreEffectRefusalDetail::PrincipalBindingDisagreement {
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            PairingRefusalKind::DeviceIdentityBindingInvalid,
            PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
                commitment_form,
                anchor_form,
                actual_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            PairingRefusalKind::SessionNonceReplayOrFloor,
            PairingPreEffectRefusalDetail::SessionNonceReplayOrFloor {
                keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                presented_session_nonce: 4,
                minimum_unspent_nonce: 5,
            },
        ),
        (
            PairingRefusalKind::CredentialScopeSecretIncompatible,
            PairingPreEffectRefusalDetail::CredentialScopeSecretIncompatible {
                secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                identity_scope: IdentityScope::Entitlement,
            },
        ),
        (
            PairingRefusalKind::PairwiseKeyOrCipherAuthenticationFailed,
            PairingPreEffectRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
                kem_suite: PairingKemSuite::HybridMlKem1024P384,
                algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
                public_key_form,
                pop_form,
                envelope_form,
            },
        ),
        (
            PairingRefusalKind::UnhedgedOrMismatchedWrapCoins,
            PairingPreEffectRefusalDetail::UnhedgedOrMismatchedWrapCoins {
                kem_suite: PairingKemSuite::PureMlKem1024,
                expected_coins_form,
                actual_coins_form,
            },
        ),
        (
            PairingRefusalKind::ChainOrSessionKdfIncompatible,
            PairingPreEffectRefusalDetail::ChainOrSessionKdfIncompatible {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::Evm,
                attempted_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
        ),
    ];
    let non_rec_cases = [
        (
            PairingRefusalKind::ReplayedFailure,
            PairingNonRecoverableRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
        ),
        (
            PairingRefusalKind::AlreadyClaimedSingleUseOutput,
            PairingNonRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput {
                execution_key: build_execution_stage_idempotency_key(Default::default()),
                output_slot: PairingOutputSlot::SyncedReaderSecrets,
            },
        ),
    ];

    let mut covered_kinds = BTreeSet::new();
    for (expected_kind, pre) in pre_cases {
        // Act
        let pre_kind = pre.kind();
        let pre_cap = pre.failed_capability();
        let pre_action = pre.recovery_action();
        let widened = pre.into_refusal_detail();
        covered_kinds.insert(widened.kind());

        // Assert
        assert_refusal_projections(
            expected_kind.name(),
            branch,
            expected_kind,
            pre_kind,
            pre_cap,
            pre_action,
            &widened,
        );
    }
    for (expected_kind, non_rec) in non_rec_cases {
        // Act
        let non_rec_kind = non_rec.kind();
        let non_rec_cap = non_rec.failed_capability();
        let non_rec_action = non_rec.recovery_action();
        let widened = non_rec.into_refusal_detail();
        covered_kinds.insert(widened.kind());

        // Assert
        assert_refusal_projections(
            expected_kind.name(),
            branch,
            expected_kind,
            non_rec_kind,
            non_rec_cap,
            non_rec_action,
            &widened,
        );
    }
    assert_eq!(covered_kinds, BTreeSet::from(PairingRefusalKind::ALL));
} // refusal_detail_enums_project_consistent_kind_and_xa04_metadata_across_all_twenty_variants

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-REFUSAL-DETAIL-NARROW-PRE-EFFECT-AND-WIDEN
/// Contract: All 18 pre-effect recoverable PairingStageRefusalDetail variants report admits_recoverable_single_use_inputs() == true, narrow to PreEffectRecoverable, and widen back identically.
/// Arrange: all 18 pre-effect recoverable variants widened into PairingStageRefusalDetail.
/// Act: inspect admits_recoverable_single_use_inputs(), narrow via into_narrowing(), and widen back via into_refusal_detail().
/// Assert: admits_recoverable_single_use_inputs() returns true, into_narrowing() yields PreEffectRecoverable(pre) equal to the original narrowed variant, and widening reproduces the identical PairingStageRefusalDetail.
#[test]
fn pre_effect_refusal_details_admit_recovery_and_round_trip_narrowing() {
    // Arrange
    let execution_key = build_execution_stage_idempotency_key(Default::default());
    let expected_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
    let observed_fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x22_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        });
    let branch = "BRANCH-REFUSAL-DETAIL-NARROW-PRE-EFFECT-AND-WIDEN";
    let active_fencing_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let commit_reveal_form = PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal;
    let session_form = PairingSessionFormDescriptor::RootConfirmAndWrapSecrets;
    let ephemeral_public_key_form = EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral;
    let sas_form = PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval;
    let required_material = PublicSingleUseMaterialKind::PresenceConfirmationNonce;
    let expected_nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: required_material,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let expected_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let wrapper_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let commitment_form = HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake;
    let anchor_form = PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor;
    let public_key_form = EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral;
    let pop_form = PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding;
    let envelope_form = EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let expected_coins_form = WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync;
    let actual_coins_form = WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync;
    let pre_cases = [
        PairingPreEffectRefusalDetail::ReceiptFormRefusal {
            slot: PairingInputSlot::ReaderEphemeralPublicKey,
        },
        PairingPreEffectRefusalDetail::UnselectedIdentifier {
            identifier: PairingStageIdentifier::Q17g,
        },
        PairingPreEffectRefusalDetail::LiveLeaseConflict {
            execution_key,
            active_fencing_token,
        },
        PairingPreEffectRefusalDetail::KeyPayloadMismatch {
            execution_key,
            expected_fingerprint,
            observed_fingerprint,
        },
        PairingPreEffectRefusalDetail::CommitRevealBindingMismatch {
            commit_reveal_form,
            session_form,
            ephemeral_public_key_form,
        },
        PairingPreEffectRefusalDetail::SasTranscriptMismatch {
            sas_form,
            commit_reveal_form,
            kem_suite: PairingKemSuite::PureMlKem1024,
        },
        PairingPreEffectRefusalDetail::InteractivePresenceConfirmationMissing {
            sas_form,
            expected_nonce_form,
            required_material,
        },
        PairingPreEffectRefusalDetail::RootCustodyConfinementViolation {
            slot: PairingInputSlot::RootStaticHedgeSalt,
            forbidden_material: SecretMaterialKind::HolderSeed,
            actual_custody_class: SecretCustodyClass::CustodyProtected,
            expected_form,
        },
        PairingPreEffectRefusalDetail::ForbiddenSyncedSecretKeyForm {
            actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        },
        PairingPreEffectRefusalDetail::SingleUseCommitModeViolation {
            slot: PairingInputSlot::EphemeralDecapsulationKey,
            attempted_mode: SingleUseCommitMode::DurableStoreCustody,
            wrapper_form,
        },
        PairingPreEffectRefusalDetail::UnconfirmedDeviceAdmissionTier {
            observed_tier: SettlementTierIdentifier::Included,
            minimum_required_tier: VerifiedAdmissionSettlementTier::Soft,
        },
        PairingPreEffectRefusalDetail::PrincipalBindingDisagreement {
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        PairingPreEffectRefusalDetail::DeviceIdentityBindingInvalid {
            commitment_form,
            anchor_form,
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        PairingPreEffectRefusalDetail::SessionNonceReplayOrFloor {
            keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            presented_session_nonce: 4,
            minimum_unspent_nonce: 5,
        },
        PairingPreEffectRefusalDetail::CredentialScopeSecretIncompatible {
            secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
            capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            identity_scope: IdentityScope::Entitlement,
        },
        PairingPreEffectRefusalDetail::PairwiseKeyOrCipherAuthenticationFailed {
            kem_suite: PairingKemSuite::HybridMlKem1024P384,
            algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            public_key_form,
            pop_form,
            envelope_form,
        },
        PairingPreEffectRefusalDetail::UnhedgedOrMismatchedWrapCoins {
            kem_suite: PairingKemSuite::PureMlKem1024,
            expected_coins_form,
            actual_coins_form,
        },
        PairingPreEffectRefusalDetail::ChainOrSessionKdfIncompatible {
            expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
            actual_chain_forms: SuiteChainFormsIdentifier::Evm,
            attempted_kdf: SuiteKdfIdentifier::Blake3Keyed,
        },
    ];

    for expected_pre in pre_cases {
        // Act
        let case_name = expected_pre.kind().name();
        let stage_detail = expected_pre.clone().into_refusal_detail();
        let admits = stage_detail.admits_recoverable_single_use_inputs();
        let narrowed = stage_detail.clone().into_narrowing();

        // Assert
        assert!(admits, "{case_name} ({branch}) admits recovery");
        match narrowed {
            PairingRefusalDetailNarrowing::PreEffectRecoverable(actual_pre) => {
                assert_eq!(
                    actual_pre, expected_pre,
                    "{case_name} ({branch}) narrowed pre-effect detail"
                );
                assert_eq!(
                    actual_pre.into_refusal_detail(),
                    stage_detail,
                    "{case_name} ({branch}) widened detail"
                );
            }
            PairingRefusalDetailNarrowing::NonRecoverableCustody(_) => {
                panic!("{case_name} ({branch}) must narrow to PreEffectRecoverable");
            }
        }
    }
} // pre_effect_refusal_details_admit_recovery_and_round_trip_narrowing

/// Covers: IW-05, XA-04, BRANCH-REFUSAL-DETAIL-NARROW-NON-RECOVERABLE-AND-WIDEN
/// Contract: ReplayedFailure and AlreadyClaimedSingleUseOutput report admits_recoverable_single_use_inputs() == false, narrow to NonRecoverableCustody, and widen back identically.
/// Arrange: ReplayedFailure and AlreadyClaimedSingleUseOutput narrowed refusal details.
/// Act: widen to PairingStageRefusalDetail, inspect admits_recoverable_single_use_inputs(), narrow via into_narrowing(), and widen back via into_refusal_detail().
/// Assert: admits_recoverable_single_use_inputs() returns false, into_narrowing() yields NonRecoverableCustody matching the original variant, and widening reproduces the identical PairingStageRefusalDetail.
#[test]
fn non_recoverable_refusal_details_forbid_recovery_and_round_trip_narrowing() {
    // Arrange
    let branch = "BRANCH-REFUSAL-DETAIL-NARROW-NON-RECOVERABLE-AND-WIDEN";
    let non_rec_cases = [
        (
            "replayed_failure",
            branch,
            PairingNonRecoverableRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            },
        ),
        (
            "already_claimed_single_use_output",
            branch,
            PairingNonRecoverableRefusalDetail::AlreadyClaimedSingleUseOutput {
                execution_key: build_execution_stage_idempotency_key(Default::default()),
                output_slot: PairingOutputSlot::SyncedReaderSecrets,
            },
        ),
    ];

    for (case_name, branch_tag, expected_non_rec) in non_rec_cases {
        // Act
        let stage_detail = expected_non_rec.clone().into_refusal_detail();
        let admits = stage_detail.admits_recoverable_single_use_inputs();
        let narrowed = stage_detail.clone().into_narrowing();

        // Assert
        assert!(!admits, "{case_name} ({branch_tag}) forbids recovery");
        match narrowed {
            PairingRefusalDetailNarrowing::NonRecoverableCustody(actual_non_rec) => {
                assert_eq!(
                    actual_non_rec, expected_non_rec,
                    "{case_name} ({branch_tag}) narrowed non-recoverable detail"
                );
                assert_eq!(
                    actual_non_rec.into_refusal_detail(),
                    stage_detail,
                    "{case_name} ({branch_tag}) widened detail"
                );
            }
            PairingRefusalDetailNarrowing::PreEffectRecoverable(_) => {
                panic!("{case_name} ({branch_tag}) must narrow to NonRecoverableCustody");
            }
        }
    }
} // non_recoverable_refusal_details_forbid_recovery_and_round_trip_narrowing
