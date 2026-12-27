//! Unit tests for `NpmRedirectError` infallible and fallible constructors and `NpmRedirectErrorValidationError` recovery in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitError, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams, SingleUseWrapperError,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides, build_filesystem_error,
    build_synthetic_filesystem_member_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides,
    build_idempotency_store_error, build_sample_idempotency_member_error,
};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectOperationKind, RedirectScope, RedirectTargetBindingKind,
};
use redirect_port::error::{
    RedirectDisposition, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
};

use crate::declaration::NPM_REDIRECT_IDENTIFIER;

use super::{
    NpmRedirectError, NpmRedirectErrorConstructorParams, NpmRedirectErrorDetail,
    NpmRedirectErrorValidationError, NpmRedirectFailureCategory, NpmRedirectFilesystemErrorParams,
    NpmRedirectIdempotencyStoreErrorParams, NpmRedirectLocalDetail,
    NpmRedirectLocalPostCustodyParams, NpmRedirectLocalPreEffectParams,
    NpmRedirectSingleUseCommitErrorParams, NpmrcSyntaxIssueKind,
};

fn build_presence_nonce(bytes: &[u8]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .expect("non-empty bounded public presence nonce constructs a valid SingleUseWrapper")
}

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-LOCAL-PRE-EFFECT, BRANCH-NPM-ERROR-LOCAL-POST-CUSTODY, BRANCH-NPM-ERROR-SINGLE-USE-COMMIT
/// Contract: infallible constructors widen narrowed dispositions and local details, attach or forbid presence nonces by type, and preserve SingleUseCommitError reason and unconsumed wrapper.
/// Arrange: pre-effect local params with nonce, post-custody local params, and SingleUseCommitError params.
/// Act: invoke from_local_pre_effect, from_local_post_custody, and from_single_use_commit_error.
/// Assert: dispositions, categories, single_use_wrapper_error(), and nonce presence match each constructor's contract.
#[test]
fn infallible_constructors_preserve_dispositions_details_and_nonces() {
    // Arrange
    let pre_nonce = build_presence_nonce(&[0x11_u8; 16]);
    let commit_nonce = build_presence_nonce(&[0x22_u8; 16]);
    let commit_reason = SingleUseWrapperError::ZeroDeclaredByteLength;

    // Act
    let pre_err = NpmRedirectError::from_local_pre_effect(NpmRedirectLocalPreEffectParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope: Some(RedirectScope::User),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        disposition: RedirectPreEffectDisposition::ValueRefusal,
        detail: NpmRedirectLocalDetail::ConfigDriftDetected {
            backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            operation: RedirectOperationKind::BackupAndApply,
        },
        unconsumed_presence_nonce: Some(pre_nonce),
    });
    let post_err = NpmRedirectError::from_local_post_custody(NpmRedirectLocalPostCustodyParams {
        operation: RedirectOperationKind::CompensateRestore,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
        disposition: RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
        detail: NpmRedirectLocalDetail::BackupSnapshotUnavailable {
            operation: RedirectOperationKind::CompensateRestore,
        },
    });
    let commit_err =
        NpmRedirectError::from_single_use_commit_error(NpmRedirectSingleUseCommitErrorParams {
            operation: RedirectOperationKind::BackupAndApply,
            scope: None,
            execution_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            disposition: RedirectPreEffectDisposition::PreEffectFailure,
            commit_error: SingleUseCommitError {
                reason: commit_reason,
                unconsumed: commit_nonce,
            },
        });

    // Assert
    assert_eq!(pre_err.disposition(), RedirectDisposition::ValueRefusal);
    assert_eq!(pre_err.category(), NpmRedirectFailureCategory::ConfigDrift);
    assert!(pre_err.has_unconsumed_presence_nonce());
    assert_eq!(
        post_err.disposition(),
        RedirectDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_err.category(),
        NpmRedirectFailureCategory::BackupRestore
    );
    assert!(!post_err.has_unconsumed_presence_nonce());
    assert_eq!(
        commit_err.disposition(),
        RedirectDisposition::PreEffectFailure
    );
    assert_eq!(
        commit_err.category(),
        NpmRedirectFailureCategory::ConsentAndDeclaration
    );
    assert_eq!(commit_err.single_use_wrapper_error(), Some(&commit_reason));
    assert!(commit_err.has_unconsumed_presence_nonce());
} // infallible_constructors_preserve_dispositions_details_and_nonces

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-TRY-FROM-FILESYSTEM-POST-CUSTODY-NONCE-REFUSED, BRANCH-NPM-ERROR-TRY-FROM-FILESYSTEM-VALID
/// Contract: try_from_filesystem_error derives mapped disposition, refuses Some(nonce) on post-custody dispositions while returning the nonce intact, and accepts valid pre-effect or nonce-free post-custody errors.
/// Arrange: pre-effect FilesystemError with nonce, post-custody FilesystemError without nonce, and post-custody FilesystemError with nonce.
/// Act: invoke NpmRedirectError::try_from_filesystem_error across all three cases.
/// Assert: pre-effect and nonce-free post-custody succeed preserving FilesystemError, while post-custody with nonce returns PostCustodyCarriesPresenceNonce carrying the intact nonce.
#[test]
fn try_from_filesystem_error_enforces_custody_and_preserves_inner_error() {
    // Arrange
    let pre_fs = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });
    let post_fs_ok = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::SettledPostEffectFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            build_synthetic_filesystem_member_error(Default::default()),
        ))),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });
    let post_fs_bad = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::AmbiguousInFlightFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            build_synthetic_filesystem_member_error(Default::default()),
        ))),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });
    let pre_nonce = build_presence_nonce(&[0x31_u8; 16]);
    let refused_nonce = build_presence_nonce(&[0x32_u8; 16]);
    let refused_form = refused_nonce.form_descriptor();

    // Act
    let ok_pre = NpmRedirectError::try_from_filesystem_error(NpmRedirectFilesystemErrorParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        filesystem_error: pre_fs,
        unconsumed_presence_nonce: Some(pre_nonce),
    })
    .expect("pre-effect filesystem error admits presence nonce");
    let ok_post = NpmRedirectError::try_from_filesystem_error(NpmRedirectFilesystemErrorParams {
        operation: RedirectOperationKind::CompensateRestore,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
        filesystem_error: post_fs_ok,
        unconsumed_presence_nonce: None,
    })
    .expect("post-custody filesystem error with None nonce is valid");
    let err_post = NpmRedirectError::try_from_filesystem_error(NpmRedirectFilesystemErrorParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        filesystem_error: post_fs_bad,
        unconsumed_presence_nonce: Some(refused_nonce),
    })
    .expect_err("post-custody filesystem error with Some nonce must be refused");

    // Assert
    assert_eq!(ok_pre.disposition(), RedirectDisposition::PreEffectFailure);
    assert!(ok_pre.filesystem_error().is_some());
    assert!(ok_pre.has_unconsumed_presence_nonce());
    assert_eq!(
        ok_post.disposition(),
        RedirectDisposition::SettledPostEffectFailure
    );
    assert!(ok_post.filesystem_error().is_some());
    assert!(!ok_post.has_unconsumed_presence_nonce());
    assert!(matches!(
        err_post,
        NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
            disposition: RedirectDisposition::AmbiguousInFlightFailure,
            ..
        }
    ));
    assert_eq!(
        err_post.unconsumed_presence_nonce_form(),
        Some(refused_form)
    );
    assert!(err_post.into_unconsumed_presence_nonce().is_some());
} // try_from_filesystem_error_enforces_custody_and_preserves_inner_error

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-TRY-FROM-IDEMPOTENCY-POST-CUSTODY-NONCE-REFUSED, BRANCH-NPM-ERROR-TRY-FROM-IDEMPOTENCY-VALID
/// Contract: try_from_idempotency_store_error derives mapped disposition, refuses Some(nonce) on post-custody dispositions while returning the nonce intact, and accepts valid pre-effect or nonce-free post-custody errors.
/// Arrange: pre-effect IdempotencyStoreError with nonce, post-custody IdempotencyStoreError without nonce, and post-custody IdempotencyStoreError with nonce.
/// Act: invoke NpmRedirectError::try_from_idempotency_store_error across all three cases.
/// Assert: pre-effect and nonce-free post-custody succeed preserving IdempotencyStoreError, while post-custody with nonce returns PostCustodyCarriesPresenceNonce carrying the intact nonce.
#[test]
fn try_from_idempotency_store_error_enforces_custody_and_preserves_inner_error() {
    // Arrange
    let pre_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let post_store_ok = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
        cause: Some(IdempotencyStoreCause::from_member_error(
            build_sample_idempotency_member_error(Default::default()),
        )),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let post_store_bad = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
        cause: Some(IdempotencyStoreCause::from_member_error(
            build_sample_idempotency_member_error(Default::default()),
        )),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let pre_nonce = build_presence_nonce(&[0x41_u8; 16]);
    let refused_nonce = build_presence_nonce(&[0x42_u8; 16]);

    // Act
    let ok_pre = NpmRedirectError::try_from_idempotency_store_error(
        NpmRedirectIdempotencyStoreErrorParams {
            operation: RedirectOperationKind::BackupAndApply,
            scope: Some(RedirectScope::Project),
            execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
            idempotency_store_error: pre_store,
            unconsumed_presence_nonce: Some(pre_nonce),
        },
    )
    .expect("pre-effect idempotency-store error admits presence nonce");
    let ok_post = NpmRedirectError::try_from_idempotency_store_error(
        NpmRedirectIdempotencyStoreErrorParams {
            operation: RedirectOperationKind::FinalizeRedirect,
            scope: Some(RedirectScope::Project),
            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            idempotency_store_error: post_store_ok,
            unconsumed_presence_nonce: None,
        },
    )
    .expect("post-custody idempotency-store error with None nonce is valid");
    let err_post = NpmRedirectError::try_from_idempotency_store_error(
        NpmRedirectIdempotencyStoreErrorParams {
            operation: RedirectOperationKind::FinalizeRedirect,
            scope: Some(RedirectScope::Project),
            execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            idempotency_store_error: post_store_bad,
            unconsumed_presence_nonce: Some(refused_nonce),
        },
    )
    .expect_err("post-custody idempotency-store error with Some nonce must be refused");

    // Assert
    assert_eq!(ok_pre.disposition(), RedirectDisposition::ValueRefusal);
    assert!(ok_pre.idempotency_store_error().is_some());
    assert!(ok_pre.has_unconsumed_presence_nonce());
    assert_eq!(
        ok_post.disposition(),
        RedirectDisposition::SettledPostEffectFailure
    );
    assert!(ok_post.idempotency_store_error().is_some());
    assert!(!ok_post.has_unconsumed_presence_nonce());
    assert!(matches!(
        err_post,
        NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
            disposition: RedirectDisposition::SettledPostEffectFailure,
            ..
        }
    ));
    assert!(err_post.into_unconsumed_presence_nonce().is_some());
} // try_from_idempotency_store_error_enforces_custody_and_preserves_inner_error

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-TRY-NEW-INNER-DISPOSITION-MISMATCH, BRANCH-NPM-ERROR-TRY-NEW-POST-CUSTODY-NONCE-REFUSED, BRANCH-NPM-ERROR-TRY-NEW-VALID, BRANCH-NPM-VALIDATION-ERROR-NONCE-RECOVERY
/// Contract: try_new refuses inner-disposition mismatches (for both Filesystem and IdempotencyStore) and post-custody nonces while preserving any unconsumed nonce inside NpmRedirectErrorValidationError, and accepts valid params.
/// Arrange: mismatched FilesystemError with Some(nonce), mismatched IdempotencyStoreError with None, post-custody local detail with Some(nonce), and valid pre-effect params.
/// Act: invoke NpmRedirectError::try_new on all four cases and inspect/recover nonces on each validation error.
/// Assert: both mismatch cases return InnerDispositionMismatch (preserving Some/None nonce), post-custody nonce returns PostCustodyCarriesPresenceNonce, and valid params return Ok(NpmRedirectError).
#[test]
fn try_new_enforces_inner_disposition_and_custody_invariants() {
    // Arrange
    let fs_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::ValueRefusal),
        optional_recovered_inputs: Some(None),
        ..Default::default()
    });
    let store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let mismatch_nonce = build_presence_nonce(&[0x51_u8; 16]);
    let mismatch_form = mismatch_nonce.form_descriptor();
    let post_nonce = build_presence_nonce(&[0x52_u8; 16]);
    let valid_nonce = build_presence_nonce(&[0x53_u8; 16]);

    // Act
    let fs_mismatch = NpmRedirectError::try_new(NpmRedirectErrorConstructorParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        disposition: RedirectDisposition::PreEffectFailure,
        detail: NpmRedirectErrorDetail::Filesystem(Box::new(fs_err)),
        unconsumed_presence_nonce: Some(mismatch_nonce),
    })
    .expect_err("outer disposition disagreeing with inner FilesystemError must be refused");
    let store_mismatch = NpmRedirectError::try_new(NpmRedirectErrorConstructorParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        disposition: RedirectDisposition::ValueRefusal,
        detail: NpmRedirectErrorDetail::IdempotencyStore(Box::new(store_err)),
        unconsumed_presence_nonce: None,
    })
    .expect_err("outer disposition disagreeing with inner IdempotencyStoreError must be refused");
    let post_refused = NpmRedirectError::try_new(NpmRedirectErrorConstructorParams {
        operation: RedirectOperationKind::CompensateRestore,
        scope: Some(RedirectScope::Project),
        execution_scope: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
        disposition: RedirectDisposition::SettledPostEffectFailure,
        detail: NpmRedirectErrorDetail::NpmrcWriteFailed {
            issue: NpmrcSyntaxIssueKind::SecretRedactionGuardTriggered,
        },
        unconsumed_presence_nonce: Some(post_nonce),
    })
    .expect_err("post-custody disposition carrying presence nonce must be refused");
    let valid = NpmRedirectError::try_new(NpmRedirectErrorConstructorParams {
        operation: RedirectOperationKind::BackupAndApply,
        scope: Some(RedirectScope::Workspace),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        disposition: RedirectDisposition::ValueRefusal,
        detail: NpmRedirectErrorDetail::TargetOutsideConfinedRoot {
            target_binding: RedirectTargetBindingKind::DirectoryRootCommitted,
        },
        unconsumed_presence_nonce: Some(valid_nonce),
    })
    .expect("valid pre-effect params construct NpmRedirectError");

    // Assert
    assert!(matches!(
        fs_mismatch,
        NpmRedirectErrorValidationError::InnerDispositionMismatch {
            expected_disposition: RedirectDisposition::ValueRefusal,
            actual_disposition: RedirectDisposition::PreEffectFailure,
            ..
        }
    ));
    assert!(fs_mismatch.has_unconsumed_presence_nonce());
    assert_eq!(
        fs_mismatch.unconsumed_presence_nonce_form(),
        Some(mismatch_form)
    );
    assert!(fs_mismatch.into_unconsumed_presence_nonce().is_some());

    assert!(matches!(
        store_mismatch,
        NpmRedirectErrorValidationError::InnerDispositionMismatch {
            expected_disposition: RedirectDisposition::PreEffectFailure,
            actual_disposition: RedirectDisposition::ValueRefusal,
            unconsumed_presence_nonce: None,
        }
    ));
    assert!(!store_mismatch.has_unconsumed_presence_nonce());
    assert_eq!(store_mismatch.unconsumed_presence_nonce_form(), None);
    assert!(store_mismatch.into_unconsumed_presence_nonce().is_none());

    assert!(post_refused.has_unconsumed_presence_nonce());
    assert!(post_refused.into_unconsumed_presence_nonce().is_some());

    assert_eq!(valid.operation(), RedirectOperationKind::BackupAndApply);
    assert_eq!(valid.scope(), Some(RedirectScope::Workspace));
    assert_eq!(
        valid.execution_scope(),
        Some(ExecutionIdempotencyScopeKind::StageExecution)
    );
    assert_eq!(valid.member_identifier(), NPM_REDIRECT_IDENTIFIER);
} // try_new_enforces_inner_disposition_and_custody_invariants
