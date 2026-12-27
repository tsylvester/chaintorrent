//! Unit tests for [`super::KeyringCustodyError`] construction, metadata and preserved-cause accessors, unconsumed-input inspection, consuming extraction, and infallible conversion into [`custody_port::error::CustodyError`].

use at_rest_cipher_port::error::{
    AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use chain_port::error::{ChainErrorOverrides, build_chain_error};
use credential_store_port::error::{
    CredentialStoreErrorConstructorParamsOverrides, build_credential_store_error,
};
use custody_port::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyOperationKind, CustodyRecordKind,
    CustodyUserPresenceMode, DeviceRole,
};
use custody_port::error::{
    CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsConstructorParams, PostCustodyDisposition, PreCustodyDisposition,
};
use entropy_port::error::{EntropyErrorConstructorParamsOverrides, build_entropy_error};
use filesystem_port::error::{FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use kdf_port::error::{KdfErrorConstructorParamsOverrides, build_kdf_error};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    build_envelope_secret_key_product,
};
use signature_port::error::{SignatureErrorConstructorParamsOverrides, build_signature_error};

use crate::declaration::KEYRING_CUSTODY_IDENTIFIER;

use super::{
    KeyringBackupExportPresenceReason, KeyringBlobFramingReason, KeyringCustodyCause,
    KeyringCustodyError, KeyringCustodyErrorOutcome, KeyringCustodyErrorParams,
    KeyringCustodyFailureCategory, KeyringCustodyInnerPortFamily, KeyringDeadlineTarget,
};

fn build_populated_unconsumed_inputs(secret_bytes: &[u8]) -> CustodyUnconsumedInputs {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: secret_bytes.to_vec(),
    })
    .expect("valid HolderSeed SecretWrapper");
    let envelope_secret = build_envelope_secret_key_product(
        EnvelopeSecretKeyProductConstructorParamsOverrides::default(),
    );
    let issuance_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides::default());
    let single_use =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    CustodyUnconsumedInputs::try_new(CustodyUnconsumedInputsConstructorParams {
        secrets: vec![secret],
        recipient_envelope_secrets: vec![envelope_secret],
        erased_rz_issuance_secret: Some(issuance_secret),
        single_use_wrappers: vec![single_use],
    })
    .expect("populated CustodyUnconsumedInputs satisfies wrapper ceilings")
}

// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-KEYRING-ERROR-NEW-RECOVERABLE, BRANCH-KEYRING-ERROR-METADATA-ACCESSORS, BRANCH-KEYRING-ERROR-UNCONSUMED-INPUT-INSPECTION
// Contract: KeyringCustodyError::new with Recoverable stores PreCustodyDisposition and moved CustodyUnconsumedInputs, exposes exact metadata and form-descriptor-only unconsumed-input projections in positional order without exposing secret bytes.
// Arrange: populated CustodyUnconsumedInputs (SecretWrapper, EnvelopeSecretKeyProduct, IssuanceSecretProduct, SingleUseWrapper), StageIdempotencyKey, and BackupExportPresence cause on ReadCustodiedMaterial.
// Act: construct KeyringCustodyError::new and inspect all metadata and unconsumed-input accessors.
// Assert: member_identifier is Keyring, disposition is PreEffectFailure, all metadata fields match, and all four form-descriptor projections match the exact inserted wrappers.
#[test]
fn new_recoverable_preserves_metadata_and_unconsumed_input_form_descriptors() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let unconsumed_inputs = build_populated_unconsumed_inputs(b"RECOVERABLE_HOLDER_SEED_BYTES_01");
    let expected_envelope_form =
        unconsumed_inputs.recipient_envelope_secrets()[0].form_descriptor();
    let expected_issuance_form = unconsumed_inputs
        .erased_rz_issuance_secret()
        .map(|p| p.form_descriptor());
    let expected_single_use_form = unconsumed_inputs.single_use_wrappers()[0].form_descriptor();

    let params = KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
        recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        stage_idempotency_key: Some(stage_key),
        cause: KeyringCustodyCause::BackupExportPresence {
            device_role: DeviceRole::Root,
            user_presence_mode: CustodyUserPresenceMode::KeystoreAndDaemonPrompt,
            reason: KeyringBackupExportPresenceReason::ApprovalMissing,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::PreEffectFailure,
            unconsumed_inputs,
        },
    };

    // Act
    let err = KeyringCustodyError::new(params);
    let secret_forms = err.unconsumed_secret_forms();
    let envelope_forms = err.unconsumed_recipient_envelope_secret_forms();
    let issuance_form = err.unconsumed_issuance_secret_form();
    let single_use_forms = err.unconsumed_single_use_forms();

    // Assert
    assert_eq!(err.member_identifier(), KEYRING_CUSTODY_IDENTIFIER);
    assert_eq!(
        err.operation_kind(),
        Some(CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert_eq!(err.disposition(), CustodyDisposition::PreEffectFailure);
    assert_eq!(
        err.failed_capability(),
        CustodyFailedCapability::WrappingKeyAndUserPresence
    );
    assert_eq!(
        err.recovery_action(),
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence
    );
    assert_eq!(
        err.category(),
        KeyringCustodyFailureCategory::BackupExportPresence
    );
    assert_eq!(err.stage_idempotency_key(), Some(&stage_key));
    assert_eq!(err.inner_port_family(), None);
    assert!(err.has_unconsumed_inputs());
    assert!(err.has_unconsumed_single_use_material());
    assert!(!err.unconsumed_inputs().is_empty());
    assert_eq!(
        secret_forms,
        vec![SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        }]
    );
    assert_eq!(envelope_forms, vec![expected_envelope_form]);
    assert_eq!(issuance_form, expected_issuance_form);
    assert_eq!(single_use_forms, vec![expected_single_use_form]);
    let _: Vec<EnvelopeSecretKeyFormDescriptor> = envelope_forms;
    let _: Option<IssuanceSecretFormDescriptor> = issuance_form;
    let _: Vec<SingleUseFormDescriptor> = single_use_forms;
}

// Covers: IW-02, CR-07, BRANCH-KEYRING-ERROR-NEW-SETTLED-OR-AMBIGUOUS, BRANCH-KEYRING-ERROR-METADATA-ACCESSORS, BRANCH-KEYRING-ERROR-UNCONSUMED-INPUT-INSPECTION
// Contract: KeyringCustodyError::new with SettledOrAmbiguous stores PostCustodyDisposition and initializes empty CustodyUnconsumedInputs across both SettledPostEffect and AmbiguousInFlight.
// Arrange: SettledPostEffect and AmbiguousInFlight KeyringCustodyErrorParams.
// Act: construct both errors via KeyringCustodyError::new and inspect disposition and unconsumed-input flags.
// Assert: dispositions widen to SettledPostEffectFailure and AmbiguousInFlightFailure, and both carry zero unconsumed inputs.
#[test]
fn new_settled_or_ambiguous_initializes_empty_unconsumed_inputs() {
    // Arrange
    let settled_params = KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
        failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
        recovery_action: CustodyRecoveryAction::InspectSettledOutcomeOrIssueFreshKey,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::CallDeadlineExpired {
            target: KeyringDeadlineTarget::Filesystem,
            deadline_millis: 5_000_u64,
        },
        outcome: KeyringCustodyErrorOutcome::SettledOrAmbiguous {
            disposition: PostCustodyDisposition::SettledPostEffect,
        },
    };
    let ambiguous_params = KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
        failed_capability: CustodyFailedCapability::IdempotencyLeaseAndOutcome,
        recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::CallDeadlineExpired {
            target: KeyringDeadlineTarget::IdempotencyStore,
            deadline_millis: 3_000_u64,
        },
        outcome: KeyringCustodyErrorOutcome::SettledOrAmbiguous {
            disposition: PostCustodyDisposition::AmbiguousInFlight,
        },
    };

    // Act
    let settled = KeyringCustodyError::new(settled_params);
    let ambiguous = KeyringCustodyError::new(ambiguous_params);

    // Assert
    assert_eq!(
        settled.disposition(),
        CustodyDisposition::SettledPostEffectFailure
    );
    assert!(!settled.has_unconsumed_inputs());
    assert!(!settled.has_unconsumed_single_use_material());
    assert!(settled.unconsumed_secret_forms().is_empty());
    assert!(
        settled
            .unconsumed_recipient_envelope_secret_forms()
            .is_empty()
    );
    assert_eq!(settled.unconsumed_issuance_secret_form(), None);
    assert!(settled.unconsumed_single_use_forms().is_empty());

    assert_eq!(
        ambiguous.disposition(),
        CustodyDisposition::AmbiguousInFlightFailure
    );
    assert!(!ambiguous.has_unconsumed_inputs());
    assert_eq!(
        ambiguous.category(),
        KeyringCustodyFailureCategory::CallDeadlineExpired
    );
}

// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-KEYRING-ERROR-PRESERVED-INNER-ACCESSORS
// Contract: Each of the 9 typed preserved-cause reference accessors returns Some(&InnerError) strictly on its matching variant and None on all other variants.
// Arrange: 10 KeyringCustodyError values covering Declaration, all 8 inner-port error variants, and one local BlobFraming cause.
// Act: query all 9 typed accessors on each error.
// Assert: each error matches exactly its own preserved inner error (whole-error equality) and returns None on all other 8 accessors.
#[test]
fn preserved_inner_error_accessors_borrow_exact_cause_and_none_otherwise() {
    // Arrange
    let wrap = |cause: KeyringCustodyCause| {
        KeyringCustodyError::new(KeyringCustodyErrorParams {
            operation_kind: None,
            failed_capability: CustodyFailedCapability::SlotFormAcceptance,
            recovery_action: CustodyRecoveryAction::CorrectInputFormOrSelection,
            stage_idempotency_key: None,
            cause,
            outcome: KeyringCustodyErrorOutcome::SettledOrAmbiguous {
                disposition: PostCustodyDisposition::SettledPostEffect,
            },
        })
    };

    let decl_inner = CustodyDeclarationError::EmptyBlobHeaderBytes;
    let decl_err = wrap(KeyringCustodyCause::Declaration(decl_inner.clone()));
    let cred_err = wrap(KeyringCustodyCause::CredentialStore(Box::new(
        build_credential_store_error(CredentialStoreErrorConstructorParamsOverrides::default()),
    )));
    let fs_err = wrap(KeyringCustodyCause::Filesystem(Box::new(
        build_filesystem_error(FilesystemErrorOverrides::default()),
    )));
    let idem_err = wrap(KeyringCustodyCause::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    )));
    let cipher_err = wrap(KeyringCustodyCause::AtRestCipher(Box::new(
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default()),
    )));
    let entropy_err = wrap(KeyringCustodyCause::Entropy(Box::new(build_entropy_error(
        EntropyErrorConstructorParamsOverrides::default(),
    ))));
    let kdf_err = wrap(KeyringCustodyCause::Kdf(Box::new(build_kdf_error(
        KdfErrorConstructorParamsOverrides::default(),
    ))));
    let sig_err = wrap(KeyringCustodyCause::Signature(Box::new(
        build_signature_error(SignatureErrorConstructorParamsOverrides::default()),
    )));
    let chain_err = wrap(KeyringCustodyCause::Chain(Box::new(build_chain_error(
        ChainErrorOverrides::default(),
    ))));
    let local_err = wrap(KeyringCustodyCause::BlobFraming {
        reason: KeyringBlobFramingReason::TruncatedFrame,
        blob_version: None,
        record_kind: None,
    });

    let presence_mask = |err: &KeyringCustodyError| {
        [
            err.declaration_error().is_some(),
            err.credential_store_error().is_some(),
            err.filesystem_error().is_some(),
            err.idempotency_store_error().is_some(),
            err.at_rest_cipher_error().is_some(),
            err.entropy_error().is_some(),
            err.kdf_error().is_some(),
            err.signature_error().is_some(),
            err.chain_error().is_some(),
        ]
    };

    // Act
    let decl_borrowed = decl_err.declaration_error();
    let decl_mask = presence_mask(&decl_err);
    let cred_borrowed = cred_err.credential_store_error();
    let cred_family = cred_err.inner_port_family();
    let cred_mask = presence_mask(&cred_err);
    let fs_borrowed = fs_err.filesystem_error();
    let fs_mask = presence_mask(&fs_err);
    let idem_borrowed = idem_err.idempotency_store_error();
    let idem_mask = presence_mask(&idem_err);
    let cipher_borrowed = cipher_err.at_rest_cipher_error();
    let cipher_mask = presence_mask(&cipher_err);
    let entropy_borrowed = entropy_err.entropy_error();
    let entropy_mask = presence_mask(&entropy_err);
    let kdf_borrowed = kdf_err.kdf_error();
    let kdf_mask = presence_mask(&kdf_err);
    let sig_borrowed = sig_err.signature_error();
    let sig_mask = presence_mask(&sig_err);
    let chain_borrowed = chain_err.chain_error();
    let chain_mask = presence_mask(&chain_err);
    let local_mask = presence_mask(&local_err);

    // Assert
    assert_eq!(decl_borrowed, Some(&decl_inner));
    assert_eq!(
        decl_mask,
        [true, false, false, false, false, false, false, false, false]
    );

    assert_eq!(
        cred_borrowed,
        Some(&build_credential_store_error(
            CredentialStoreErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        cred_family,
        Some(KeyringCustodyInnerPortFamily::CredentialStore)
    );
    assert_eq!(
        cred_mask,
        [false, true, false, false, false, false, false, false, false]
    );

    assert_eq!(
        fs_borrowed,
        Some(&build_filesystem_error(FilesystemErrorOverrides::default()))
    );
    assert_eq!(
        fs_mask,
        [false, false, true, false, false, false, false, false, false]
    );

    assert_eq!(
        idem_borrowed,
        Some(&build_idempotency_store_error(
            IdempotencyStoreErrorOverrides::default()
        ))
    );
    assert_eq!(
        idem_mask,
        [false, false, false, true, false, false, false, false, false]
    );

    assert_eq!(
        cipher_borrowed,
        Some(&build_at_rest_cipher_error(
            AtRestCipherErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        cipher_mask,
        [false, false, false, false, true, false, false, false, false]
    );

    assert_eq!(
        entropy_borrowed,
        Some(&build_entropy_error(
            EntropyErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        entropy_mask,
        [false, false, false, false, false, true, false, false, false]
    );

    assert_eq!(
        kdf_borrowed,
        Some(&build_kdf_error(
            KdfErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        kdf_mask,
        [false, false, false, false, false, false, true, false, false]
    );

    assert_eq!(
        sig_borrowed,
        Some(&build_signature_error(
            SignatureErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        sig_mask,
        [false, false, false, false, false, false, false, true, false]
    );

    assert_eq!(
        chain_borrowed,
        Some(&build_chain_error(ChainErrorOverrides::default()))
    );
    assert_eq!(
        chain_mask,
        [false, false, false, false, false, false, false, false, true]
    );

    assert_eq!(
        local_mask,
        [
            false, false, false, false, false, false, false, false, false
        ]
    );
}

// Covers: CR-07, XA-04, BRANCH-KEYRING-ERROR-UNCONSUMED-EXTRACTION
// Contract: into_unconsumed_inputs moves all unconsumed wrappers out intact, and into_recovery_split separates an input-free KeyringCustodyError preserving all metadata and cause from the moved CustodyUnconsumedInputs.
// Arrange: two identical Recoverable KeyringCustodyError instances carrying populated CustodyUnconsumedInputs.
// Act: call into_unconsumed_inputs on the first and into_recovery_split on the second.
// Assert: both return the exact secret bytes intact, and error_without_inputs retains exact metadata and cause while reporting has_unconsumed_inputs() == false.
#[test]
fn unconsumed_extraction_moves_wrappers_and_preserves_error_metadata() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let make_err = || {
        KeyringCustodyError::new(KeyringCustodyErrorParams {
            operation_kind: Some(CustodyOperationKind::ProvisionRootAuthority),
            failed_capability: CustodyFailedCapability::SigningAndAnchorAuthority,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            stage_idempotency_key: Some(stage_key),
            cause: KeyringCustodyCause::BlobFraming {
                reason: KeyringBlobFramingReason::VersionHeaderMismatch,
                blob_version: Some(CustodyBlobVersion::V1),
                record_kind: Some(CustodyRecordKind::HolderSeed),
            },
            outcome: KeyringCustodyErrorOutcome::Recoverable {
                disposition: PreCustodyDisposition::ValueRefusal,
                unconsumed_inputs: build_populated_unconsumed_inputs(
                    b"EXTRACTED_HOLDER_SEED_BYTES_0001",
                ),
            },
        })
    };

    // Act
    let extracted = make_err().into_unconsumed_inputs();
    let split = make_err().into_recovery_split();

    // Assert
    assert_eq!(extracted.secrets().len(), 1);
    assert_eq!(
        extracted.secrets()[0].expose_secret_bytes(),
        b"EXTRACTED_HOLDER_SEED_BYTES_0001".as_slice()
    );
    assert_eq!(split.unconsumed_inputs, extracted);
    assert!(!split.error_without_inputs.has_unconsumed_inputs());
    assert_eq!(
        split.error_without_inputs.operation_kind(),
        Some(CustodyOperationKind::ProvisionRootAuthority)
    );
    assert_eq!(
        split.error_without_inputs.disposition(),
        CustodyDisposition::ValueRefusal
    );
    assert_eq!(
        split.error_without_inputs.stage_idempotency_key(),
        Some(&stage_key)
    );
    assert_eq!(
        split.error_without_inputs.category(),
        KeyringCustodyFailureCategory::BlobFramingIntegrity
    );
}

// Covers: IW-02, IW-04, IW-05, CR-07, XA-04, BRANCH-KEYRING-ERROR-INTO-CUSTODY-ERROR-RECOVERABLE, BRANCH-KEYRING-ERROR-INTO-CUSTODY-ERROR-SETTLED-OR-AMBIGUOUS
// Contract: into_custody_error converts Recoverable and SettledOrAmbiguous KeyringCustodyError infallibly into CustodyError attributed to KEYRING_CUSTODY_IDENTIFIER, preserving downcast_member_source::<KeyringCustodyError>() and moving pre-custody wrappers out into CustodyError.
// Arrange: one Recoverable error carrying populated CustodyUnconsumedInputs and one SettledOrAmbiguous error carrying an inner FilesystemError.
// Act: convert both via into_custody_error(), downcast via CustodyError::downcast_member_source::<KeyringCustodyError>(), and extract unconsumed inputs from the recoverable CustodyError.
// Assert: both CustodyErrors carry Some(KEYRING_CUSTODY_IDENTIFIER), exact disposition/capability/recovery_action, downcast to exact input-free KeyringCustodyError, and recoverable CustodyError yields intact moved secret bytes while post-custody has zero unconsumed inputs.
#[test]
fn into_custody_error_preserves_downcast_and_pre_custody_wrappers() {
    // Arrange
    let recoverable = KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
        recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BackupExportPresence {
            device_role: DeviceRole::Root,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            reason: KeyringBackupExportPresenceReason::NonceExpired,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::PreEffectFailure,
            unconsumed_inputs: build_populated_unconsumed_inputs(
                b"CUSTODY_CONVERT_HOLDER_SEED_0001",
            ),
        },
    });
    let expected_recoverable_source = KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
        recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::BackupExportPresence {
            device_role: DeviceRole::Root,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
            reason: KeyringBackupExportPresenceReason::NonceExpired,
        },
        outcome: KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::PreEffectFailure,
            unconsumed_inputs: CustodyUnconsumedInputs::new(
                custody_port::error::CustodyUnconsumedInputsInfallibleParams {
                    slots: custody_port::error::CustodyUnconsumedSlotSet::Empty,
                },
            ),
        },
    });

    let post_custody = KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
        failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
        recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::Filesystem(Box::new(build_filesystem_error(
            FilesystemErrorOverrides::default(),
        ))),
        outcome: KeyringCustodyErrorOutcome::SettledOrAmbiguous {
            disposition: PostCustodyDisposition::AmbiguousInFlight,
        },
    });
    let expected_post_source = KeyringCustodyError::new(KeyringCustodyErrorParams {
        operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
        failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
        recovery_action: CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey,
        stage_idempotency_key: None,
        cause: KeyringCustodyCause::Filesystem(Box::new(build_filesystem_error(
            FilesystemErrorOverrides::default(),
        ))),
        outcome: KeyringCustodyErrorOutcome::SettledOrAmbiguous {
            disposition: PostCustodyDisposition::AmbiguousInFlight,
        },
    });

    // Act
    let recoverable_custody = recoverable.into_custody_error();
    let post_custody_err = post_custody.into_custody_error();

    // Assert
    assert_eq!(
        recoverable_custody.member_identifier(),
        Some(KEYRING_CUSTODY_IDENTIFIER)
    );
    assert_eq!(
        recoverable_custody.operation_kind(),
        Some(CustodyOperationKind::ReadCustodiedMaterial)
    );
    assert_eq!(
        recoverable_custody.disposition(),
        CustodyDisposition::PreEffectFailure
    );
    assert_eq!(
        recoverable_custody.failed_capability(),
        CustodyFailedCapability::WrappingKeyAndUserPresence
    );
    assert_eq!(
        recoverable_custody.recovery_action(),
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence
    );
    assert_eq!(
        recoverable_custody.downcast_member_source::<KeyringCustodyError>(),
        Some(&expected_recoverable_source)
    );
    assert!(recoverable_custody.has_unconsumed_inputs());
    let recovered_inputs = recoverable_custody.into_unconsumed_inputs();
    assert_eq!(
        recovered_inputs.secrets()[0].expose_secret_bytes(),
        b"CUSTODY_CONVERT_HOLDER_SEED_0001".as_slice()
    );

    assert_eq!(
        post_custody_err.member_identifier(),
        Some(KEYRING_CUSTODY_IDENTIFIER)
    );
    assert_eq!(
        post_custody_err.disposition(),
        CustodyDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_custody_err.failed_capability(),
        CustodyFailedCapability::InPlaceUpgradeVerification
    );
    assert_eq!(
        post_custody_err.recovery_action(),
        CustodyRecoveryAction::AwaitActiveLeaseOrReconcileByKey
    );
    assert!(!post_custody_err.has_unconsumed_inputs());
    assert_eq!(
        post_custody_err.downcast_member_source::<KeyringCustodyError>(),
        Some(&expected_post_source)
    );
}
