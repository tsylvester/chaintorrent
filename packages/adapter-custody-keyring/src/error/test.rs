//! Unit tests for closed error-classification identifiers, [`super::KeyringCustodyErrorIdentifierRefusal`], [`super::KeyringCustodyCause`] classification, thread-safety/size invariants, and `test-support` builders.

use std::collections::BTreeSet;
use std::error::Error as _;

use at_rest_cipher_port::error::{
    AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use credential_store_port::error::{
    CredentialStoreErrorConstructorParamsOverrides, build_credential_store_error,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyOperationKind, CustodyRecordKind,
    CustodyRecoveryMode, CustodyUserPresenceMode, DeviceRole,
};
use custody_port::error::{CustodyFailedCapability, CustodyRecoveryAction};
use entropy_port::error::{EntropyErrorConstructorParamsOverrides, build_entropy_error};
use filesystem_port::error::{FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use kdf_port::error::{KdfErrorConstructorParamsOverrides, build_kdf_error};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};

use super::{
    KeyringBackupExportPresenceReason, KeyringBlobFramingReason, KeyringCustodyCause,
    KeyringCustodyError, KeyringCustodyErrorDomain, KeyringCustodyErrorIdentifierRefusal,
    KeyringCustodyErrorParamsOverrides, KeyringCustodyErrorRecoverySplitOverrides,
    KeyringCustodyFailureCategory, KeyringCustodyInnerPortFamily, KeyringDeadlineTarget,
    KeyringRecoveryVerificationReason, KeyringUpgradeVerificationReason,
    build_keyring_custody_error, build_keyring_custody_error_params,
    build_keyring_custody_error_recovery_split,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct ClosedIdentifierAudit<T> {
    all_len_matches: bool,
    ordered_matches_all: bool,
    entries_match: bool,
    strictly_ascending: bool,
    bad_names_refused: bool,
    bad_codes_refused: bool,
    _marker: std::marker::PhantomData<T>,
}

fn audit_closed_identifier<T>(
    all: &[T],
    expected: &[(&'static str, u8)],
    domain: KeyringCustodyErrorDomain,
    name_of: fn(T) -> &'static str,
    code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, KeyringCustodyErrorIdentifierRefusal>,
    from_code: fn(u8) -> Result<T, KeyringCustodyErrorIdentifierRefusal>,
) -> ClosedIdentifierAudit<T>
where
    T: Copy
        + Ord
        + std::fmt::Debug
        + std::fmt::Display
        + TryFrom<&'static str, Error = KeyringCustodyErrorIdentifierRefusal>
        + TryFrom<u8, Error = KeyringCustodyErrorIdentifierRefusal>,
{
    let all_len_matches = all.len() == expected.len();
    let ordered: BTreeSet<T> = all.iter().copied().collect();
    let ordered_vec: Vec<T> = ordered.into_iter().collect();
    let ordered_matches_all = ordered_vec == all;

    let entries_match = all
        .iter()
        .zip(expected.iter())
        .all(|(&variant, &(exp_name, exp_code))| {
            name_of(variant) == exp_name
                && format!("{variant}") == exp_name
                && code_of(variant) == exp_code
                && exp_code != 0_u8
                && from_name(exp_name) == Ok(variant)
                && T::try_from(exp_name) == Ok(variant)
                && from_code(exp_code) == Ok(variant)
                && T::try_from(exp_code) == Ok(variant)
        });
    let strictly_ascending = all
        .windows(2)
        .all(|pair| pair[0] < pair[1] && code_of(pair[0]) < code_of(pair[1]));

    let bad_names_refused = ["", "UNKNOWN", " domain", "domain "]
        .into_iter()
        .all(|bad_name| {
            let expected_err = KeyringCustodyErrorIdentifierRefusal::UnrecognizedName {
                domain,
                unrecognized_name: bad_name.to_owned(),
            };
            from_name(bad_name) == Err(expected_err.clone())
                && T::try_from(bad_name) == Err(expected_err)
        });

    let out_of_range = u8::try_from(all.len()).unwrap_or(u8::MAX).saturating_add(1);
    let bad_codes_refused = [0_u8, out_of_range, u8::MAX].into_iter().all(|bad_code| {
        let expected_err = KeyringCustodyErrorIdentifierRefusal::InvalidWireCode {
            domain,
            wire_code: bad_code,
        };
        from_code(bad_code) == Err(expected_err.clone())
            && T::try_from(bad_code) == Err(expected_err)
    });

    ClosedIdentifierAudit {
        all_len_matches,
        ordered_matches_all,
        entries_match,
        strictly_ascending,
        bad_names_refused,
        bad_codes_refused,
        _marker: std::marker::PhantomData,
    }
}

fn assert_identifier_audit<T>(audit: &ClosedIdentifierAudit<T>) {
    assert!(audit.all_len_matches);
    assert!(audit.ordered_matches_all);
    assert!(audit.entries_match);
    assert!(audit.strictly_ascending);
    assert!(audit.bad_names_refused);
    assert!(audit.bad_codes_refused);
}

// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-KEYRING-ERROR-IDENTIFIER-ORDER-SPELLING-AND-CODE, BRANCH-KEYRING-ERROR-IDENTIFIER-ADMIT-KNOWN, BRANCH-KEYRING-ERROR-IDENTIFIER-REFUSE-UNKNOWN
// Contract: All eight closed error-classification identifiers expose ALL in strictly ascending Ord and nonzero wire_code order, delegate Display to name(), admit all declared names and wire codes via try_from_* and TryFrom, and fail closed with KeyringCustodyErrorIdentifierRefusal on reserved 0_u8, out-of-range, empty, uppercase, or whitespace-padded inputs.
// Arrange: expected canonical (name, wire_code) tables for all eight closed identifier enums.
// Act: evaluate audit_closed_identifier across all eight identifier types.
// Assert: every ALL slice, Ord order, Display spelling, nonzero wire code, known admission, and unknown refusal matches the exact contract.
#[test]
fn closed_error_identifiers_order_spelling_wire_codes_and_boundary_admission() {
    // Arrange
    let domain_expected = [
        ("domain", 1_u8),
        ("failure_category", 2_u8),
        ("inner_port_family", 3_u8),
        ("blob_framing", 4_u8),
        ("upgrade_verification", 5_u8),
        ("backup_export_presence", 6_u8),
        ("recovery_verification", 7_u8),
        ("deadline_target", 8_u8),
    ];
    let category_expected = [
        ("declaration_invariant", 1_u8),
        ("blob_framing_integrity", 2_u8),
        ("upgrade_verification", 3_u8),
        ("backup_export_presence", 4_u8),
        ("recovery_verification", 5_u8),
        ("call_deadline_expired", 6_u8),
        ("inner_port_failure", 7_u8),
    ];
    let inner_port_expected = [
        ("credential_store", 1_u8),
        ("filesystem", 2_u8),
        ("idempotency_store", 3_u8),
        ("at_rest_cipher", 4_u8),
        ("entropy", 5_u8),
        ("kdf", 6_u8),
        ("signature", 7_u8),
        ("chain", 8_u8),
    ];
    let framing_expected = [
        ("truncated_frame", 1_u8),
        ("oversized_payload", 2_u8),
        ("version_header_mismatch", 3_u8),
        ("ciphertext_length_invalid", 4_u8),
        ("authenticated_data_conflict", 5_u8),
        ("corrupt_payload_encoding", 6_u8),
    ];
    let upgrade_expected = [
        ("rederived_identity_mismatch", 1_u8),
        ("held_envelope_decryption_failed", 2_u8),
        ("staged_blob_unverified", 3_u8),
        ("suite_ceiling_exceeded", 4_u8),
        ("envelope_ceiling_exceeded", 5_u8),
    ];
    let backup_expected = [
        ("root_role_required", 1_u8),
        ("approval_missing", 2_u8),
        ("approval_denied", 3_u8),
        ("nonce_expired", 4_u8),
        ("prompt_timed_out", 5_u8),
    ];
    let recovery_expected = [
        ("principal_mismatch", 1_u8),
        ("handshake_commitment_mismatch", 2_u8),
        ("pq_anchor_commitment_mismatch", 3_u8),
        ("explicit_rotation_requires_ml_dsa_87", 4_u8),
        ("envelope_limit_exceeded", 5_u8),
        ("populated_profile_conflict", 6_u8),
    ];
    let deadline_expected = [
        ("credential_store", 1_u8),
        ("filesystem", 2_u8),
        ("idempotency_store", 3_u8),
        ("at_rest_cipher", 4_u8),
        ("chain_read", 5_u8),
        ("user_presence_prompt", 6_u8),
    ];

    // Act
    let domain_audit = audit_closed_identifier(
        &KeyringCustodyErrorDomain::ALL,
        &domain_expected,
        KeyringCustodyErrorDomain::Domain,
        KeyringCustodyErrorDomain::name,
        KeyringCustodyErrorDomain::wire_code,
        KeyringCustodyErrorDomain::try_from_name,
        KeyringCustodyErrorDomain::try_from_wire_code,
    );
    let category_audit = audit_closed_identifier(
        &KeyringCustodyFailureCategory::ALL,
        &category_expected,
        KeyringCustodyErrorDomain::FailureCategory,
        KeyringCustodyFailureCategory::name,
        KeyringCustodyFailureCategory::wire_code,
        KeyringCustodyFailureCategory::try_from_name,
        KeyringCustodyFailureCategory::try_from_wire_code,
    );
    let inner_port_audit = audit_closed_identifier(
        &KeyringCustodyInnerPortFamily::ALL,
        &inner_port_expected,
        KeyringCustodyErrorDomain::InnerPortFamily,
        KeyringCustodyInnerPortFamily::name,
        KeyringCustodyInnerPortFamily::wire_code,
        KeyringCustodyInnerPortFamily::try_from_name,
        KeyringCustodyInnerPortFamily::try_from_wire_code,
    );
    let framing_audit = audit_closed_identifier(
        &KeyringBlobFramingReason::ALL,
        &framing_expected,
        KeyringCustodyErrorDomain::BlobFraming,
        KeyringBlobFramingReason::name,
        KeyringBlobFramingReason::wire_code,
        KeyringBlobFramingReason::try_from_name,
        KeyringBlobFramingReason::try_from_wire_code,
    );
    let upgrade_audit = audit_closed_identifier(
        &KeyringUpgradeVerificationReason::ALL,
        &upgrade_expected,
        KeyringCustodyErrorDomain::UpgradeVerification,
        KeyringUpgradeVerificationReason::name,
        KeyringUpgradeVerificationReason::wire_code,
        KeyringUpgradeVerificationReason::try_from_name,
        KeyringUpgradeVerificationReason::try_from_wire_code,
    );
    let backup_audit = audit_closed_identifier(
        &KeyringBackupExportPresenceReason::ALL,
        &backup_expected,
        KeyringCustodyErrorDomain::BackupExportPresence,
        KeyringBackupExportPresenceReason::name,
        KeyringBackupExportPresenceReason::wire_code,
        KeyringBackupExportPresenceReason::try_from_name,
        KeyringBackupExportPresenceReason::try_from_wire_code,
    );
    let recovery_audit = audit_closed_identifier(
        &KeyringRecoveryVerificationReason::ALL,
        &recovery_expected,
        KeyringCustodyErrorDomain::RecoveryVerification,
        KeyringRecoveryVerificationReason::name,
        KeyringRecoveryVerificationReason::wire_code,
        KeyringRecoveryVerificationReason::try_from_name,
        KeyringRecoveryVerificationReason::try_from_wire_code,
    );
    let deadline_audit = audit_closed_identifier(
        &KeyringDeadlineTarget::ALL,
        &deadline_expected,
        KeyringCustodyErrorDomain::DeadlineTarget,
        KeyringDeadlineTarget::name,
        KeyringDeadlineTarget::wire_code,
        KeyringDeadlineTarget::try_from_name,
        KeyringDeadlineTarget::try_from_wire_code,
    );

    // Assert
    assert_identifier_audit(&domain_audit);
    assert_identifier_audit(&category_audit);
    assert_identifier_audit(&inner_port_audit);
    assert_identifier_audit(&framing_audit);
    assert_identifier_audit(&upgrade_audit);
    assert_identifier_audit(&backup_audit);
    assert_identifier_audit(&recovery_audit);
    assert_identifier_audit(&deadline_audit);
}

// Covers: XA-04, BRANCH-KEYRING-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-KEYRING-ERROR-SOURCE-CHAIN
// Contract: KeyringCustodyErrorIdentifierRefusal formats canonical domain name and rejected input via Display and returns None from std::error::Error::source.
// Arrange: one UnrecognizedName refusal and one InvalidWireCode refusal.
// Act: format both via Display and inspect source().
// Assert: Display contains the domain name and rejected value, and source() is None on both.
#[test]
fn identifier_refusal_display_and_source_chain() {
    // Arrange
    let name_refusal = KeyringCustodyErrorIdentifierRefusal::UnrecognizedName {
        domain: KeyringCustodyErrorDomain::BackupExportPresence,
        unrecognized_name: "bypass_presence".to_owned(),
    };
    let code_refusal = KeyringCustodyErrorIdentifierRefusal::InvalidWireCode {
        domain: KeyringCustodyErrorDomain::DeadlineTarget,
        wire_code: 0_u8,
    };

    // Act
    let name_display = format!("{name_refusal}");
    let code_display = format!("{code_refusal}");
    let name_source_none = name_refusal.source().is_none();
    let code_source_none = code_refusal.source().is_none();

    // Assert
    assert!(name_display.contains("backup_export_presence"));
    assert!(name_display.contains("bypass_presence"));
    assert!(code_display.contains("deadline_target"));
    assert!(code_display.contains('0'));
    assert!(name_source_none);
    assert!(code_source_none);
}

// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-KEYRING-CAUSE-CLASSIFICATION
// Contract: KeyringCustodyCause::category and inner_port_family map all 6 local causes to their exact KeyringCustodyFailureCategory with None inner port family and all 8 inner-port causes to InnerPortFailure with their exact KeyringCustodyInnerPortFamily.
// Arrange: all 14 KeyringCustodyCause variants paired with their expected (category, inner_port_family).
// Act: evaluate category() and inner_port_family() on every variant.
// Assert: every variant yields its exact expected (KeyringCustodyFailureCategory, Option<KeyringCustodyInnerPortFamily>).
#[test]
fn cause_classification_maps_all_fourteen_variants() {
    // Arrange
    let cases = [
        (
            KeyringCustodyCause::Declaration(CustodyDeclarationError::EmptyBlobHeaderBytes),
            KeyringCustodyFailureCategory::DeclarationInvariant,
            None,
        ),
        (
            KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::AuthenticatedDataConflict,
                blob_version: Some(CustodyBlobVersion::V1),
                record_kind: Some(CustodyRecordKind::HolderSeed),
            },
            KeyringCustodyFailureCategory::BlobFramingIntegrity,
            None,
        ),
        (
            KeyringCustodyCause::UpgradeVerification {
                reason: KeyringUpgradeVerificationReason::HeldEnvelopeDecryptionFailed,
                source_blob_version: CustodyBlobVersion::V1,
                target_blob_version: CustodyBlobVersion::V1,
                credential_form: Some(CredentialForm::C12MpCat5Asset),
            },
            KeyringCustodyFailureCategory::UpgradeVerification,
            None,
        ),
        (
            KeyringCustodyCause::BackupExportPresence {
                device_role: DeviceRole::Reader,
                user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
                reason: KeyringBackupExportPresenceReason::RootRoleRequired,
            },
            KeyringCustodyFailureCategory::BackupExportPresence,
            None,
        ),
        (
            KeyringCustodyCause::RecoveryVerification {
                recovery_mode: CustodyRecoveryMode::ExplicitRotation,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                signing_scheme: SignatureSchemeId::Secp256k1,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                reason: KeyringRecoveryVerificationReason::ExplicitRotationRequiresMlDsa87,
            },
            KeyringCustodyFailureCategory::RecoveryVerification,
            None,
        ),
        (
            KeyringCustodyCause::CallDeadlineExpired {
                target: KeyringDeadlineTarget::UserPresencePrompt,
                deadline_millis: 15_000_u64,
            },
            KeyringCustodyFailureCategory::CallDeadlineExpired,
            None,
        ),
        (
            KeyringCustodyCause::CredentialStore(Box::new(build_credential_store_error(
                CredentialStoreErrorConstructorParamsOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::CredentialStore),
        ),
        (
            KeyringCustodyCause::Filesystem(Box::new(build_filesystem_error(
                FilesystemErrorOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::Filesystem),
        ),
        (
            KeyringCustodyCause::IdempotencyStore(Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::IdempotencyStore),
        ),
        (
            KeyringCustodyCause::AtRestCipher(Box::new(build_at_rest_cipher_error(
                AtRestCipherErrorConstructorParamsOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::AtRestCipher),
        ),
        (
            KeyringCustodyCause::Entropy(Box::new(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::Entropy),
        ),
        (
            KeyringCustodyCause::Kdf(Box::new(build_kdf_error(
                KdfErrorConstructorParamsOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::Kdf),
        ),
        (
            KeyringCustodyCause::Signature(Box::new(build_signature_error(
                SignatureErrorConstructorParamsOverrides::default(),
            ))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::Signature),
        ),
        (
            KeyringCustodyCause::Chain(Box::new(build_chain_error(ChainErrorOverrides::default()))),
            KeyringCustodyFailureCategory::InnerPortFailure,
            Some(KeyringCustodyInnerPortFamily::Chain),
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(cause, _, _)| (cause.category(), cause.inner_port_family()))
        .collect();
    let expected: Vec<_> = cases
        .iter()
        .map(|(_, category, family)| (*category, *family))
        .collect();

    // Assert
    assert_eq!(actual, expected);
}

// Covers: CR-07, XA-04, BRANCH-KEYRING-ERROR-NEW-RECOVERABLE, BRANCH-KEYRING-ERROR-METADATA-ACCESSORS
// Contract: KeyringCustodyError is Send + Sync + 'static and pointer-sized (size_of == size_of::<usize>()), and test-support builders construct deterministic valid values with default and overridden fields.
// Arrange: default and overridden builder inputs for KeyringCustodyErrorParams, KeyringCustodyError, and KeyringCustodyErrorRecoverySplit.
// Act: assert Send + Sync + 'static bounds, measure size_of::<KeyringCustodyError>(), and invoke the three test-support builders.
// Assert: KeyringCustodyError is pointer-sized and builders apply defaults and explicit overrides accurately.
#[test]
fn thread_safety_pointer_size_and_test_support_builders() {
    // Arrange
    assert_send_sync_static::<KeyringCustodyError>();
    assert_send_sync_static::<KeyringCustodyCause>();
    assert_send_sync_static::<KeyringCustodyErrorIdentifierRefusal>();

    // Act
    let error_size = std::mem::size_of::<KeyringCustodyError>();
    let default_params =
        build_keyring_custody_error_params(KeyringCustodyErrorParamsOverrides::default());
    let default_err = build_keyring_custody_error(KeyringCustodyErrorParamsOverrides::default());
    let overridden_err = build_keyring_custody_error(KeyringCustodyErrorParamsOverrides {
        operation_kind: Some(Some(CustodyOperationKind::FinalizeVerifiedUpgrade)),
        failed_capability: Some(CustodyFailedCapability::InPlaceUpgradeVerification),
        recovery_action: Some(CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade),
        ..Default::default()
    });
    let split = build_keyring_custody_error_recovery_split(
        KeyringCustodyErrorRecoverySplitOverrides::default(),
    );

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert_eq!(
        default_params.operation_kind,
        Some(CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert_eq!(
        default_err.category(),
        KeyringCustodyFailureCategory::BlobFramingIntegrity
    );
    assert_eq!(
        overridden_err.operation_kind(),
        Some(CustodyOperationKind::FinalizeVerifiedUpgrade)
    );
    assert_eq!(
        overridden_err.failed_capability(),
        CustodyFailedCapability::InPlaceUpgradeVerification
    );
    assert_eq!(
        overridden_err.recovery_action(),
        CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade
    );
    assert!(!split.error_without_inputs.has_unconsumed_inputs());
    assert!(split.unconsumed_inputs.is_empty());
}
