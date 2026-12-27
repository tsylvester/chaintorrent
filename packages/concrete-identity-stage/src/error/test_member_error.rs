//! Unit tests covering `From` conversions, `kind`, `Error::source`, and `PartialEq`/`Eq` across all 24 variants of [`super::IdentityLifecycleError`].

use std::error::Error;

use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, ChainFormsRefusalDetail, build_chain_forms_error,
};
use chain_port::error::{ChainError, ChainErrorOverrides, build_chain_error};
use chain_port::quorum_view::{QuorumViewError, QuorumViewValidationError};
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use custody_port::error::{
    CustodyDisposition, CustodyError, CustodyErrorOverrides, build_custody_error,
};
use entropy_port::error::{
    EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeErrorConstructorParamsOverrides, build_envelope_error,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParamsOverrides, build_hashing_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use identity_port::error::{
    IdentityError, IdentityRecoverableRefusalErrorParamsOverrides, build_identity_error,
};
use identity_stage_port::acceptance::IdentityStageCompositionRefusal;
use identity_stage_port::declaration::{IdentityStageDeclarationError, IdentityStageOperationKind};
use kdf_port::error::{KdfError, KdfErrorConstructorParamsOverrides, build_kdf_error};
use pairing_stage_port::error::{
    PairingPreEffectRefusalParamsOverrides, PairingStageError, build_pairing_stage_error,
};
use signature_port::error::{
    SignatureError, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use submission_port::error::{SubmissionError, SubmissionErrorOverrides, build_submission_error};
use wallet_port::error::{WalletError, WalletErrorConstructorParamsOverrides, build_wallet_error};

use crate::declaration::AccountLifecycleDeclarationError;

use super::{
    BackupPolicyRefusal, IdentityLifecycleError, IdentityLifecycleErrorKind, LifecycleStageRefusal,
    OfflineKitRefusal, RecoveryBundleRefusal, RestoreFsmRefusal,
};

fn build_all_24_variants() -> [IdentityLifecycleError; 24] {
    [
        IdentityLifecycleError::from(build_entropy_error(
            EntropyErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_clock_error(
            ClockErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides::default(),
        )),
        IdentityLifecycleError::from(build_at_rest_cipher_error(
            AtRestCipherErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_hashing_error(
            HashingErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_kdf_error(
            KdfErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_signature_error(
            SignatureErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_chain_forms_error(
            ChainFormsErrorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_envelope_error(
            EnvelopeErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_chain_error(ChainErrorOverrides::default())),
        IdentityLifecycleError::from(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::MissingStageIdempotencyKey,
        ))),
        IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides::default())),
        IdentityLifecycleError::from(build_pairing_stage_error(
            PairingPreEffectRefusalParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_wallet_error(
            WalletErrorConstructorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_identity_error(
            IdentityRecoverableRefusalErrorParamsOverrides::default(),
        )),
        IdentityLifecycleError::from(build_submission_error(SubmissionErrorOverrides::default())),
        IdentityLifecycleError::from(
            AccountLifecycleDeclarationError::RevocationViewAgeExceedsSettingsCeiling {
                requested_seconds: 100,
                settings_max_seconds: 60,
            },
        ),
        IdentityLifecycleError::from(
            IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities,
        ),
        IdentityLifecycleError::from(IdentityStageCompositionRefusal::OperationNotAccepted {
            operation: IdentityStageOperationKind::BindIdentity,
        }),
        IdentityLifecycleError::from(RecoveryBundleRefusal::MalformedSyntax),
        IdentityLifecycleError::from(OfflineKitRefusal::PlaintextHolderSeedForbidden),
        IdentityLifecycleError::from(BackupPolicyRefusal::ReceiptStaleOrMissing),
        IdentityLifecycleError::from(RestoreFsmRefusal::CacheOnlyModeForbidden),
        IdentityLifecycleError::from(LifecycleStageRefusal::EnvelopeKeyOverlapsWalletKey),
    ]
}

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, CR-07, XA-04, X33, BRANCH-FROM-INNER-PORT-AND-LOCAL-REFUSALS, BRANCH-ERROR-KIND-PROJECTION, BRANCH-ERROR-SOURCE-INNER-AND-DECLARATION, BRANCH-ERROR-SOURCE-NONE-ON-LOCAL-REFUSAL
/// Contract: From converts all 24 inner-port, declaration, acceptance, and local refusal types into IdentityLifecycleError, kind() projects 1-to-1 to IdentityLifecycleErrorKind::ALL, and Error::source returns Some(inner) on the first 19 variants and None on the 5 local refusal variants.
/// Arrange: construct all 24 IdentityLifecycleError variants via From.
/// Act: inspect kind() and std::error::Error::source() across all 24 variants and downcast all 19 inner sources.
/// Assert: kinds equal IdentityLifecycleErrorKind::ALL verbatim; variants 0..19 expose Some(source) downcasting intact; variants 19..24 return None.
#[test]
fn from_conversions_project_kinds_and_preserve_error_sources() {
    // Arrange
    let errors = build_all_24_variants();

    // Act
    let kinds: Vec<IdentityLifecycleErrorKind> =
        errors.iter().map(IdentityLifecycleError::kind).collect();
    let has_sources: Vec<bool> = errors.iter().map(|err| err.source().is_some()).collect();
    let entropy_downcast = errors[0]
        .source()
        .and_then(|src| src.downcast_ref::<EntropyError>());
    let clock_downcast = errors[1]
        .source()
        .and_then(|src| src.downcast_ref::<ClockError>());
    let store_downcast = errors[2]
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyStoreError>());
    let cipher_downcast = errors[3]
        .source()
        .and_then(|src| src.downcast_ref::<AtRestCipherError>());
    let hashing_downcast = errors[4]
        .source()
        .and_then(|src| src.downcast_ref::<HashingError>());
    let kdf_downcast = errors[5]
        .source()
        .and_then(|src| src.downcast_ref::<KdfError>());
    let sig_downcast = errors[6]
        .source()
        .and_then(|src| src.downcast_ref::<SignatureError>());
    let forms_downcast = errors[7]
        .source()
        .and_then(|src| src.downcast_ref::<ChainFormsError>());
    let envelope_downcast = errors[8]
        .source()
        .and_then(|src| src.downcast_ref::<EnvelopeError>());
    let chain_downcast = errors[9]
        .source()
        .and_then(|src| src.downcast_ref::<ChainError>());
    let quorum_downcast = errors[10]
        .source()
        .and_then(|src| src.downcast_ref::<QuorumViewError>());
    let custody_downcast = errors[11]
        .source()
        .and_then(|src| src.downcast_ref::<CustodyError>());
    let pairing_downcast = errors[12]
        .source()
        .and_then(|src| src.downcast_ref::<PairingStageError>());
    let wallet_downcast = errors[13]
        .source()
        .and_then(|src| src.downcast_ref::<WalletError>());
    let identity_downcast = errors[14]
        .source()
        .and_then(|src| src.downcast_ref::<IdentityError>());
    let submission_downcast = errors[15]
        .source()
        .and_then(|src| src.downcast_ref::<SubmissionError>());
    let decl_policy_downcast = errors[16]
        .source()
        .and_then(|src| src.downcast_ref::<AccountLifecycleDeclarationError>());
    let stage_decl_downcast = errors[17]
        .source()
        .and_then(|src| src.downcast_ref::<IdentityStageDeclarationError>());
    let acceptance_downcast = errors[18]
        .source()
        .and_then(|src| src.downcast_ref::<IdentityStageCompositionRefusal>());

    // Assert
    assert_eq!(kinds.as_slice(), IdentityLifecycleErrorKind::ALL.as_slice());
    assert!(has_sources[0..19].iter().all(|present| *present));
    assert!(has_sources[19..24].iter().all(|present| !*present));
    assert!(entropy_downcast.is_some());
    assert!(clock_downcast.is_some());
    assert!(store_downcast.is_some());
    assert!(cipher_downcast.is_some());
    assert!(hashing_downcast.is_some());
    assert!(kdf_downcast.is_some());
    assert!(sig_downcast.is_some());
    assert!(forms_downcast.is_some());
    assert!(envelope_downcast.is_some());
    assert!(chain_downcast.is_some());
    assert!(quorum_downcast.is_some());
    assert!(custody_downcast.is_some());
    assert!(pairing_downcast.is_some());
    assert!(wallet_downcast.is_some());
    assert!(identity_downcast.is_some());
    assert!(submission_downcast.is_some());
    assert!(decl_policy_downcast.is_some());
    assert!(stage_decl_downcast.is_some());
    assert!(acceptance_downcast.is_some());
} // from_conversions_project_kinds_and_preserve_error_sources

/// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-EQ-MATCH-AND-FEATURE-PARITY, BRANCH-EQ-VARIANT-OR-PAYLOAD-MISMATCH
/// Contract: PartialEq and Eq return true on identical variants/payloads across all 24 variants (including ChainForms and Custody) and false on variant or payload mismatches.
/// Arrange: two matching 24-variant arrays plus distinct ChainForms, Custody, and RecoveryBundle payloads.
/// Act: compare matching pairs, cross-variant pairs, and same-variant mismatched payload pairs.
/// Assert: every matching pair compares equal; every cross-variant and payload-mismatch pair compares unequal.
#[test]
fn outer_equality_matches_identical_variants_and_rejects_mismatches() {
    // Arrange
    let left_all = build_all_24_variants();
    let right_all = build_all_24_variants();
    let other_chain_forms =
        IdentityLifecycleError::from(build_chain_forms_error(ChainFormsErrorParamsOverrides {
            classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::PreEffectFailure,
                cause: ChainFormsErrorCause::RefusalDetail(
                    ChainFormsRefusalDetail::LiveLeaseConflict,
                ),
            }),
            ..Default::default()
        }));
    let other_custody = IdentityLifecycleError::from(build_custody_error(CustodyErrorOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        ..Default::default()
    }));
    let other_recovery = IdentityLifecycleError::from(RecoveryBundleRefusal::InvalidUtf8);

    // Act
    let all_equal = left_all
        .iter()
        .zip(right_all.iter())
        .all(|(lhs, rhs)| lhs == rhs);
    let cross_variant_mismatch = left_all[0] != right_all[1] && left_all[12] != right_all[23];
    let chain_forms_payload_mismatch = left_all[7] != other_chain_forms;
    let custody_payload_mismatch = left_all[11] != other_custody;
    let recovery_payload_mismatch = left_all[19] != other_recovery;

    // Assert
    assert!(all_equal);
    assert!(cross_variant_mismatch);
    assert!(chain_forms_payload_mismatch);
    assert!(custody_payload_mismatch);
    assert!(recovery_payload_mismatch);
} // outer_equality_matches_identical_variants_and_rejects_mismatches
