//! Unit tests for secret-free `Debug`/`Display`, lossless `std::error::Error::source` chaining, and `PartialEq`/`Eq` across [`super::KeyringCustodyError`] and its companion structs and enums.

use std::error::Error as _;

use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use chain_port::error::{ChainError, ChainErrorOverrides, build_chain_error};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreErrorConstructorParamsOverrides,
    build_credential_store_error,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyOperationKind, CustodyRecordKind,
    CustodyRecoveryMode, CustodyUserPresenceMode, DeviceRole,
};
use custody_port::error::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PostCustodyDisposition,
    PreCustodyDisposition,
};
use entropy_port::error::{
    EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use kdf_port::error::{KdfError, KdfErrorConstructorParamsOverrides, build_kdf_error};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use signature_port::error::{
    SignatureError, SignatureErrorConstructorParamsOverrides, build_signature_error,
};

use super::{
    KeyringBackupExportPresenceReason, KeyringBlobFramingReason, KeyringCustodyCause,
    KeyringCustodyError, KeyringCustodyErrorOutcome, KeyringCustodyErrorParams,
    KeyringCustodyErrorRecoverySplit, KeyringDeadlineTarget, KeyringRecoveryVerificationReason,
    KeyringUpgradeVerificationReason,
};

fn build_secret_unconsumed(secret_bytes: &[u8]) -> CustodyUnconsumedInputs {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: secret_bytes.to_vec(),
    })
    .expect("valid HolderSeed SecretWrapper");
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
            holder_seed: Some(secret),
            signing_secret: None,
            pq_anchor_secret: None,
            publisher_seed: None,
        },
    })
}

fn wrap_settled(cause: KeyringCustodyCause) -> KeyringCustodyError {
    KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        failed_capability: CustodyFailedCapability::SlotFormAcceptance,
        recovery_action: CustodyRecoveryAction::CorrectInputFormOrSelection,
        stage_idempotency_key: None,
        cause,
        outcome: KeyringCustodyErrorOutcome::SettledOrAmbiguous {
            disposition: PostCustodyDisposition::SettledPostEffect,
        },
    })
}

// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-KEYRING-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
// Contract: Debug and Display on KeyringCustodyError, KeyringCustodyCause, KeyringCustodyErrorOutcome, KeyringCustodyErrorParams, and KeyringCustodyErrorRecoverySplit render closed identifier names, form descriptors, and configured deadline ceilings without leaking raw secret bytes or suggesting insecure bypasses.
// Arrange: a Recoverable KeyringCustodyError holding a distinct canary secret plus local errors covering all 6 local causes and an inner port cause.
// Act: format all types via Display and Debug.
// Assert: no formatted string contains the secret canary or insecure bypass wording, and every local cause renders its closed identifier names and deadline ceiling.
#[test]
fn debug_and_display_render_closed_identifiers_without_secret_bytes_or_bypass_advice() {
    // Arrange
    let canary = "SECRET_CANARY_HOLDER_SEED_998877";
    let params = KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
        recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BackupExportPresence {
            device_role: DeviceRole::Root,
            user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
            reason: KeyringBackupExportPresenceReason::PromptTimedOut,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::PreEffectFailure,
            unconsumed_inputs: build_secret_unconsumed(canary.as_bytes()),
        },
    };
    let params_debug = format!("{params:?}");
    let err = KeyringCustodyError::new(params);
    let err_display = format!("{err}");
    let err_debug = format!("{err:?}");
    let split = err.into_recovery_split();
    let split_debug = format!("{split:?}");

    let framing_err = wrap_settled(KeyringCustodyCause::BlobFraming {
        reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
        blob_version: Some(CustodyBlobVersion::V1),
        record_kind: Some(CustodyRecordKind::HolderSeed),
    });
    let upgrade_err = wrap_settled(KeyringCustodyCause::UpgradeVerification {
        reason: KeyringUpgradeVerificationReason::RederivedIdentityMismatch,
        source_blob_version: CustodyBlobVersion::V1,
        target_blob_version: CustodyBlobVersion::V1,
        credential_form: Some(CredentialForm::C12MpCat5Asset),
    });
    let recovery_err = wrap_settled(KeyringCustodyCause::RecoveryVerification {
        recovery_mode: CustodyRecoveryMode::PreserveBindings,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        signing_scheme: SignatureSchemeId::MlDsa87,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        reason: KeyringRecoveryVerificationReason::PqAnchorCommitmentMismatch,
    });
    let deadline_err = wrap_settled(KeyringCustodyCause::CallDeadlineExpired {
        target: KeyringDeadlineTarget::ChainRead,
        deadline_millis: 12_500_u64,
    });
    let decl_err = wrap_settled(KeyringCustodyCause::Declaration(
        CustodyDeclarationError::EmptyBlobHeaderBytes,
    ));
    let fs_err = wrap_settled(KeyringCustodyCause::Filesystem(Box::new(
        build_filesystem_error(FilesystemErrorOverrides::default()),
    )));

    // Act
    let framing_display = format!("{framing_err}");
    let upgrade_display = format!("{upgrade_err}");
    let recovery_display = format!("{recovery_err}");
    let deadline_display = format!("{deadline_err}");
    let decl_display = format!("{decl_err}");
    let fs_display = format!("{fs_err}");

    // Assert
    for rendered in [
        &params_debug,
        &err_display,
        &err_debug,
        &split_debug,
        &framing_display,
        &upgrade_display,
        &recovery_display,
        &deadline_display,
        &decl_display,
        &fs_display,
    ] {
        assert!(!rendered.contains(canary));
        assert!(!rendered.to_ascii_lowercase().contains("bypass"));
        assert!(!rendered.to_ascii_lowercase().contains("disable presence"));
    }
    assert!(err_display.contains("backup_export_presence"));
    assert!(err_display.contains("prompt_timed_out"));
    assert!(err_display.contains("unlock_keystore_or_confirm_presence"));
    assert!(framing_display.contains("corrupt_payload_encoding"));
    assert!(upgrade_display.contains("rederived_identity_mismatch"));
    assert!(recovery_display.contains("pq_anchor_commitment_mismatch"));
    assert!(deadline_display.contains("chain_read"));
    assert!(deadline_display.contains("12500"));
    assert!(decl_display.contains("declaration_invariant"));
    assert!(fs_display.contains("filesystem"));
}

// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-KEYRING-ERROR-SOURCE-CHAIN
// Contract: std::error::Error::source on KeyringCustodyError returns Some(&inner) downcasting to the exact preserved error on Declaration and all 8 inner-port causes, and None on all 5 local non-declaration causes.
// Arrange: 14 KeyringCustodyError instances covering every KeyringCustodyCause variant.
// Act: inspect Error::source() and downcast_ref::<InnerError>() on each error.
// Assert: all 9 inner-error variants downcast to their exact preserved inner error and all 5 local variants return None.
#[test]
fn std_error_source_preserves_all_nine_inner_errors_and_none_on_local_causes() {
    // Arrange
    let decl_err = wrap_settled(KeyringCustodyCause::Declaration(
        CustodyDeclarationError::EmptyBlobHeaderBytes,
    ));
    let cred_err = wrap_settled(KeyringCustodyCause::CredentialStore(Box::new(
        build_credential_store_error(CredentialStoreErrorConstructorParamsOverrides::default()),
    )));
    let fs_err = wrap_settled(KeyringCustodyCause::Filesystem(Box::new(
        build_filesystem_error(FilesystemErrorOverrides::default()),
    )));
    let idem_err = wrap_settled(KeyringCustodyCause::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    )));
    let cipher_err = wrap_settled(KeyringCustodyCause::AtRestCipher(Box::new(
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default()),
    )));
    let entropy_err = wrap_settled(KeyringCustodyCause::Entropy(Box::new(build_entropy_error(
        EntropyErrorConstructorParamsOverrides::default(),
    ))));
    let kdf_err = wrap_settled(KeyringCustodyCause::Kdf(Box::new(build_kdf_error(
        KdfErrorConstructorParamsOverrides::default(),
    ))));
    let sig_err = wrap_settled(KeyringCustodyCause::Signature(Box::new(
        build_signature_error(SignatureErrorConstructorParamsOverrides::default()),
    )));
    let chain_err = wrap_settled(KeyringCustodyCause::Chain(Box::new(build_chain_error(
        ChainErrorOverrides::default(),
    ))));

    let local_errors = [
        wrap_settled(KeyringCustodyCause::BlobFraming {
            reason: KeyringBlobFramingReason::OversizedPayload,
            blob_version: None,
            record_kind: None,
        }),
        wrap_settled(KeyringCustodyCause::UpgradeVerification {
            reason: KeyringUpgradeVerificationReason::StagedBlobUnverified,
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            credential_form: None,
        }),
        wrap_settled(KeyringCustodyCause::BackupExportPresence {
            device_role: DeviceRole::Root,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            reason: KeyringBackupExportPresenceReason::ApprovalDenied,
        }),
        wrap_settled(KeyringCustodyCause::RecoveryVerification {
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            reason: KeyringRecoveryVerificationReason::PopulatedProfileConflict,
        }),
        wrap_settled(KeyringCustodyCause::CallDeadlineExpired {
            target: KeyringDeadlineTarget::AtRestCipher,
            deadline_millis: 2_000_u64,
        }),
    ];

    // Act
    let decl_source = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<CustodyDeclarationError>());
    let cred_source = cred_err
        .source()
        .and_then(|s| s.downcast_ref::<CredentialStoreError>());
    let fs_source = fs_err
        .source()
        .and_then(|s| s.downcast_ref::<FilesystemError>());
    let idem_source = idem_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreError>());
    let cipher_source = cipher_err
        .source()
        .and_then(|s| s.downcast_ref::<AtRestCipherError>());
    let entropy_source = entropy_err
        .source()
        .and_then(|s| s.downcast_ref::<EntropyError>());
    let kdf_source = kdf_err.source().and_then(|s| s.downcast_ref::<KdfError>());
    let sig_source = sig_err
        .source()
        .and_then(|s| s.downcast_ref::<SignatureError>());
    let chain_source = chain_err
        .source()
        .and_then(|s| s.downcast_ref::<ChainError>());
    let local_sources_none: Vec<bool> = local_errors
        .iter()
        .map(|err| err.source().is_none())
        .collect();

    // Assert
    assert_eq!(
        decl_source,
        Some(&CustodyDeclarationError::EmptyBlobHeaderBytes)
    );
    assert_eq!(
        cred_source,
        Some(&build_credential_store_error(
            CredentialStoreErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        fs_source,
        Some(&build_filesystem_error(FilesystemErrorOverrides::default()))
    );
    assert_eq!(
        idem_source,
        Some(&build_idempotency_store_error(
            IdempotencyStoreErrorOverrides::default()
        ))
    );
    assert_eq!(
        cipher_source,
        Some(&build_at_rest_cipher_error(
            AtRestCipherErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        entropy_source,
        Some(&build_entropy_error(
            EntropyErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        kdf_source,
        Some(&build_kdf_error(
            KdfErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        sig_source,
        Some(&build_signature_error(
            SignatureErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        chain_source,
        Some(&build_chain_error(ChainErrorOverrides::default()))
    );
    assert_eq!(local_sources_none, vec![true; local_errors.len()]);
}

// Covers: CR-07, BRANCH-KEYRING-ERROR-EQUALITY
// Contract: PartialEq and Eq on KeyringCustodyError, KeyringCustodyCause, KeyringCustodyErrorOutcome, KeyringCustodyErrorParams, and KeyringCustodyErrorRecoverySplit return true when all structural fields and unconsumed inputs match and false on any field, cause, disposition, or secret-byte mismatch.
// Arrange: matching pairs and single-field differing pairs across metadata, cause, outcome, secret bytes, and recovery splits.
// Act: evaluate == and != across all pairs.
// Assert: identical pairs compare equal and every differing pair compares unequal.
#[test]
fn equality_compares_all_structural_fields_causes_and_unconsumed_inputs() {
    // Arrange
    let make_params = |secret: &[u8], reason: KeyringBlobFramingReason| KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        failed_capability: CustodyFailedCapability::SlotFormAcceptance,
        recovery_action: CustodyRecoveryAction::CorrectInputFormOrSelection,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BlobFraming {
            reason,
            blob_version: Some(CustodyBlobVersion::V1),
            record_kind: Some(CustodyRecordKind::HolderSeed),
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::ValueRefusal,
            unconsumed_inputs: build_secret_unconsumed(secret),
        },
    };

    let params_a = make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00001",
        KeyringBlobFramingReason::TruncatedFrame,
    );
    let params_b = make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00001",
        KeyringBlobFramingReason::TruncatedFrame,
    );
    let params_diff_secret = make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00002",
        KeyringBlobFramingReason::TruncatedFrame,
    );
    let params_diff_cause = make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00001",
        KeyringBlobFramingReason::OversizedPayload,
    );

    let err_a = KeyringCustodyError::new(make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00001",
        KeyringBlobFramingReason::TruncatedFrame,
    ));
    let err_b = KeyringCustodyError::new(make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00001",
        KeyringBlobFramingReason::TruncatedFrame,
    ));
    let err_diff_secret = KeyringCustodyError::new(make_params(
        b"EQUALITY_HOLDER_SEED_BYTES_00002",
        KeyringBlobFramingReason::TruncatedFrame,
    ));
    let err_settled = wrap_settled(KeyringCustodyCause::BlobFraming {
        reason: KeyringBlobFramingReason::TruncatedFrame,
        blob_version: Some(CustodyBlobVersion::V1),
        record_kind: Some(CustodyRecordKind::HolderSeed),
    });

    let split_a = KeyringCustodyErrorRecoverySplit {
        error_without_inputs: wrap_settled(KeyringCustodyCause::Declaration(
            CustodyDeclarationError::EmptyBlobHeaderBytes,
        )),
        unconsumed_inputs: build_secret_unconsumed(b"SPLIT_HOLDER_SEED_BYTES_00000001"),
    };
    let split_b = KeyringCustodyErrorRecoverySplit {
        error_without_inputs: wrap_settled(KeyringCustodyCause::Declaration(
            CustodyDeclarationError::EmptyBlobHeaderBytes,
        )),
        unconsumed_inputs: build_secret_unconsumed(b"SPLIT_HOLDER_SEED_BYTES_00000001"),
    };
    let split_diff = KeyringCustodyErrorRecoverySplit {
        error_without_inputs: wrap_settled(KeyringCustodyCause::Declaration(
            CustodyDeclarationError::EmptyBlobHeaderBytes,
        )),
        unconsumed_inputs: build_secret_unconsumed(b"SPLIT_HOLDER_SEED_BYTES_00000002"),
    };

    // Act
    let params_equal = params_a == params_b;
    let params_secret_differ = params_a != params_diff_secret;
    let params_cause_differ = params_a != params_diff_cause;
    let err_equal = err_a == err_b;
    let err_secret_differ = err_a != err_diff_secret;
    let err_disposition_differ = err_a != err_settled;
    let split_equal = split_a == split_b;
    let split_differ = split_a != split_diff;

    // Assert
    assert!(params_equal);
    assert!(params_secret_differ);
    assert!(params_cause_differ);
    assert!(err_equal);
    assert!(err_secret_differ);
    assert!(err_disposition_differ);
    assert!(split_equal);
    assert!(split_differ);
}
