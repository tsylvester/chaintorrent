//! Unit tests for `NpmRedirectError` inspectors, `recovery_action`, nonce descriptors, consuming recovery, and `into_redirect_error` in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorCause, FilesystemErrorOverrides, FilesystemRefusalDetail,
    build_filesystem_error, build_synthetic_filesystem_member_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides,
    IdempotencyStoreRefusalDetail, build_idempotency_store_error,
    build_live_lease_conflict_context, build_receipt_form_refusal_context,
    build_sample_idempotency_member_error,
};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectDeclarationError, RedirectIdentifier, RedirectOperationKind,
    RedirectScope, RedirectTargetBindingKind,
};
use redirect_port::error::RedirectDisposition;

use super::{
    NpmRedirectError, NpmRedirectErrorDetail, NpmRedirectErrorOverrides,
    NpmRedirectFailureCategory, NpmRedirectRecoveryAction, NpmrcSyntaxIssueKind,
    build_npm_redirect_error,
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

fn build_secret_backed_wrapper(bytes: &[u8]) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: bytes.len(),
    };
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: bytes.to_vec(),
    })
    .expect("matching secret bytes construct a valid SecretWrapper");
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    })
    .expect("secret-backed SingleUseWrapper constructs validly")
}

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-INSPECTORS-AND-INNER-BORROWS, BRANCH-NPM-ERROR-NONCE-DESCRIPTOR-INSPECTION
/// Contract: non-consuming inspectors return exact metadata, borrow inner errors exclusively on matching arms, and project presence-nonce and secret form descriptors without reading raw payload bytes.
/// Arrange: NpmRedirectError instances covering RedirectDeclaration with None nonce, PublicUnscoped presence nonce, and secret-backed SingleUseWrapper.
/// Act: evaluate member_identifier, operation, scope, execution_scope, disposition, category, detail, typed inner borrows, and nonce descriptor accessors.
/// Assert: each inspector returns its exact expected value and secret-form projection distinguishes None, PublicUnscoped, and secret-backed wrappers.
#[test]
fn inspectors_inner_borrows_and_nonce_descriptors_match_state() {
    // Arrange
    let decl_err = RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 443 };
    let public_nonce = build_presence_nonce(&[0x61_u8; 20]);
    let public_form = public_nonce.form_descriptor();
    let secret_wrapper = build_secret_backed_wrapper(&[0x62_u8; 16]);
    let secret_single_use_form = secret_wrapper.form_descriptor();
    let expected_secret_form = secret_single_use_form.secret_form();

    let none_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::RedirectDeclaration(
            decl_err.clone(),
        )),
        unconsumed_presence_nonce: Some(None),
        ..Default::default()
    });
    let public_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(public_nonce)),
        ..Default::default()
    });
    let secret_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(secret_wrapper)),
        ..Default::default()
    });

    // Act
    let none_tuple = (
        none_err.has_unconsumed_presence_nonce(),
        none_err.unconsumed_presence_nonce_form(),
        none_err.unconsumed_secret_form(),
    );
    let public_tuple = (
        public_err.has_unconsumed_presence_nonce(),
        public_err.unconsumed_presence_nonce_form(),
        public_err.unconsumed_secret_form(),
    );
    let secret_tuple = (
        secret_err.has_unconsumed_presence_nonce(),
        secret_err.unconsumed_presence_nonce_form(),
        secret_err.unconsumed_secret_form(),
    );

    // Assert
    assert_eq!(none_err.member_identifier(), RedirectIdentifier::Npm);
    assert_eq!(none_err.operation(), RedirectOperationKind::BackupAndApply);
    assert_eq!(none_err.scope(), Some(RedirectScope::Project));
    assert_eq!(
        none_err.execution_scope(),
        Some(ExecutionIdempotencyScopeKind::StageExecution)
    );
    assert_eq!(
        none_err.disposition(),
        RedirectDisposition::PreEffectFailure
    );
    assert_eq!(
        none_err.category(),
        NpmRedirectFailureCategory::ConsentAndDeclaration
    );
    assert_eq!(none_err.declaration_error(), Some(&decl_err));
    assert!(none_err.filesystem_error().is_none());
    assert!(none_err.idempotency_store_error().is_none());
    assert!(none_err.single_use_wrapper_error().is_none());
    assert!(matches!(
        none_err.detail(),
        NpmRedirectErrorDetail::RedirectDeclaration(_)
    ));
    assert_eq!(none_tuple, (false, None, None));
    assert_eq!(public_tuple, (true, Some(public_form), None));
    assert_eq!(
        secret_tuple,
        (true, Some(secret_single_use_form), expected_secret_form)
    );
} // inspectors_inner_borrows_and_nonce_descriptors_match_state

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-RECOVERY-ACTION-POST-CUSTODY, BRANCH-NPM-ERROR-RECOVERY-ACTION-LOCAL-AND-DECLARATION, BRANCH-NPM-ERROR-RECOVERY-ACTION-INNER-FILESYSTEM, BRANCH-NPM-ERROR-RECOVERY-ACTION-INNER-IDEMPOTENCY
/// Contract: recovery_action escalates post-custody errors first, maps local/declaration/commit variants accurately, and classifies inner FilesystemError and IdempotencyStoreError refusal kinds.
/// Arrange: post-custody error, all local/declaration/commit pre-effect errors, inner FilesystemError (LiveLeaseConflict vs MemberSource), and inner IdempotencyStoreError (ReceiptFormRefusal vs LiveLeaseConflict vs MemberSource).
/// Act: evaluate recovery_action() on every case.
/// Assert: every case produces its exact specified NpmRedirectRecoveryAction.
#[test]
fn recovery_action_classifies_post_custody_local_and_inner_port_failures() {
    // Arrange
    let post_custody = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::SettledPostEffectFailure),
        unconsumed_presence_nonce: Some(None),
        ..Default::default()
    });
    let parse_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::InvalidUtf8,
            line_number: None,
            byte_count: Some(12),
        }),
        ..Default::default()
    });
    let write_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::NpmrcWriteFailed {
            issue: NpmrcSyntaxIssueKind::SecretRedactionGuardTriggered,
        }),
        ..Default::default()
    });
    let backup_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::BackupSnapshotUnavailable {
            operation: RedirectOperationKind::CompensateRestore,
        }),
        ..Default::default()
    });
    let root_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::TargetOutsideConfinedRoot {
            target_binding: RedirectTargetBindingKind::UserConfig,
        }),
        ..Default::default()
    });
    let settings_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::SettingsBoundRefused {
            scope: RedirectScope::Proxy,
            target_binding: RedirectTargetBindingKind::UserConfig,
            backup_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
        }),
        ..Default::default()
    });
    let drift_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::ConfigDriftDetected {
            backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            operation: RedirectOperationKind::BackupAndApply,
        }),
        ..Default::default()
    });
    let decl_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::RedirectDeclaration(
            RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 0 },
        )),
        ..Default::default()
    });
    let commit_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::SingleUseNonceCommit {
            reason: SingleUseWrapperError::ZeroDeclaredByteLength,
        }),
        ..Default::default()
    });

    let fs_lease = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        detail: Some(NpmRedirectErrorDetail::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                cause: Some(FilesystemErrorCause::RefusalDetail(
                    FilesystemRefusalDetail::LiveLeaseConflict,
                )),
                optional_recovered_inputs: Some(None),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let fs_member = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        detail: Some(NpmRedirectErrorDetail::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                    build_synthetic_filesystem_member_error(Default::default()),
                ))),
                optional_recovered_inputs: Some(None),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    let store_receipt = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::ValueRefusal),
        detail: Some(NpmRedirectErrorDetail::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                        build_receipt_form_refusal_context(Default::default()),
                    )),
                )),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let store_lease = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        detail: Some(NpmRedirectErrorDetail::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(
                        build_live_lease_conflict_context(Default::default()),
                    )),
                )),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let store_member = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        detail: Some(NpmRedirectErrorDetail::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                cause: Some(IdempotencyStoreCause::from_member_error(
                    build_sample_idempotency_member_error(Default::default()),
                )),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    // Act
    let actual = [
        post_custody.recovery_action(),
        parse_err.recovery_action(),
        write_err.recovery_action(),
        backup_err.recovery_action(),
        root_err.recovery_action(),
        settings_err.recovery_action(),
        drift_err.recovery_action(),
        decl_err.recovery_action(),
        commit_err.recovery_action(),
        fs_lease.recovery_action(),
        fs_member.recovery_action(),
        store_receipt.recovery_action(),
        store_lease.recovery_action(),
        store_member.recovery_action(),
    ];

    // Assert
    assert_eq!(
        actual,
        [
            NpmRedirectRecoveryAction::EscalatePostEffectInconsistency,
            NpmRedirectRecoveryAction::InspectAndRepairNpmrc,
            NpmRedirectRecoveryAction::InspectAndRepairNpmrc,
            NpmRedirectRecoveryAction::InspectAndRepairNpmrc,
            NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions,
            NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions,
            NpmRedirectRecoveryAction::ReconcileConfigDrift,
            NpmRedirectRecoveryAction::ReconfirmLocalPresence,
            NpmRedirectRecoveryAction::ReconfirmLocalPresence,
            NpmRedirectRecoveryAction::RetryOrReconcileIdempotentStage,
            NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions,
            NpmRedirectRecoveryAction::VerifyTargetBoundsAndPermissions,
            NpmRedirectRecoveryAction::RetryOrReconcileIdempotentStage,
            NpmRedirectRecoveryAction::RetryOrReconcileIdempotentStage,
        ]
    );
} // recovery_action_classifies_post_custody_local_and_inner_port_failures

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-CONSUMING-NONCE-RECOVERY, BRANCH-NPM-ERROR-INTO-REDIRECT-ERROR-PRE-EFFECT, BRANCH-NPM-ERROR-INTO-REDIRECT-ERROR-POST-CUSTODY
/// Contract: into_unconsumed_presence_nonce, take_unconsumed_presence_nonce, into_parts, and into_redirect_error recover unconsumed nonces by move and lift both pre-effect and post-custody errors into RedirectError with intact downcasting.
/// Arrange: five NpmRedirectError instances (four pre-effect carrying nonces and one post-custody carrying None).
/// Act: consume via into_unconsumed_presence_nonce, take_unconsumed_presence_nonce, into_parts, and into_redirect_error (pre-effect and post-custody).
/// Assert: every consuming extractor returns the moved nonce and intact fields, and both RedirectError lifts downcast to &NpmRedirectError with matching disposition and single-use custody.
#[test]
fn consuming_recovery_and_into_redirect_error_preserve_nonces_and_downcasting() {
    // Arrange
    let nonce_a = build_presence_nonce(&[0x71_u8; 16]);
    let nonce_b = build_presence_nonce(&[0x72_u8; 16]);
    let nonce_c = build_presence_nonce(&[0x73_u8; 16]);
    let nonce_d = build_presence_nonce(&[0x74_u8; 16]);
    let form_d = nonce_d.form_descriptor();

    let err_a = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(nonce_a)),
        ..Default::default()
    });
    let err_b = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(nonce_b)),
        ..Default::default()
    });
    let err_c = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(nonce_c)),
        ..Default::default()
    });
    let err_pre_lift = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        unconsumed_presence_nonce: Some(Some(nonce_d)),
        ..Default::default()
    });
    let err_post_lift = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::AmbiguousInFlightFailure),
        unconsumed_presence_nonce: Some(None),
        ..Default::default()
    });

    // Act
    let extracted_a = err_a.into_unconsumed_presence_nonce();
    let split_b = err_b.take_unconsumed_presence_nonce();
    let parts_c = err_c.into_parts();
    let lifted_pre = err_pre_lift.into_redirect_error();
    let lifted_post = err_post_lift.into_redirect_error();

    // Assert
    assert!(extracted_a.is_some());
    assert!(!split_b.error.has_unconsumed_presence_nonce());
    assert!(split_b.unconsumed_presence_nonce.is_some());
    assert_eq!(parts_c.operation, RedirectOperationKind::BackupAndApply);
    assert!(parts_c.unconsumed_presence_nonce.is_some());

    assert_eq!(
        lifted_pre.disposition(),
        RedirectDisposition::PreEffectFailure
    );
    let downcast_pre = lifted_pre
        .downcast_member_source::<NpmRedirectError>()
        .expect("pre-effect RedirectError must downcast to &NpmRedirectError");
    assert!(!downcast_pre.has_unconsumed_presence_nonce());
    assert_eq!(lifted_pre.unconsumed_single_use_form(), Some(form_d));
    assert!(lifted_pre.into_unconsumed_single_use().is_some());

    assert_eq!(
        lifted_post.disposition(),
        RedirectDisposition::AmbiguousInFlightFailure
    );
    assert!(
        lifted_post
            .downcast_member_source::<NpmRedirectError>()
            .is_some()
    );
    assert!(!lifted_post.has_unconsumed_single_use());
} // consuming_recovery_and_into_redirect_error_preserve_nonces_and_downcasting
