//! Unit tests for secret-free `Debug`/`Display`, `Error::source` chaining, `Send + Sync + 'static`, and test-configuration constant-time `PartialEq` in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams, SingleUseWrapperError,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorOverrides,
    SyntheticFilesystemMemberError, build_filesystem_error,
    build_synthetic_filesystem_member_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, SampleIdempotencyMemberError, build_idempotency_store_error,
    build_sample_idempotency_member_error,
};
use redirect_port::declaration::RedirectDeclarationError;
use redirect_port::error::RedirectDisposition;

use super::{
    NpmRedirectError, NpmRedirectErrorConstructorParams, NpmRedirectErrorDetail,
    NpmRedirectErrorOverrides, NpmRedirectErrorValidationError, NpmRedirectLocalDetail,
    NpmrcSyntaxIssueKind, build_npm_redirect_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_presence_nonce(bytes: &[u8]) -> SingleUseWrapper {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .expect("valid public presence nonce")
}

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on NpmRedirectLocalDetail, NpmRedirectErrorDetail, NpmRedirectError, and NpmRedirectErrorValidationError emit canonical closed-identifier spellings and form descriptors without leaking raw presence-nonce bytes.
/// Arrange: presence nonce carrying ASCII sentinel "NPM_AUTH_TOKEN_16", an NpmRedirectError, an NpmRedirectLocalDetail, and an NpmRedirectErrorValidationError.
/// Act: format each value via Debug and Display.
/// Assert: every formatted output contains canonical identifier names and omits the sentinel bytes.
#[test]
fn debug_and_display_are_secret_free_and_emit_canonical_identifiers() {
    // Arrange
    assert_send_sync_static::<NpmRedirectError>();
    assert_send_sync_static::<NpmRedirectErrorDetail>();
    assert_send_sync_static::<NpmRedirectErrorValidationError>();
    let sentinel = "NPM_AUTH_TOKEN_16";
    let nonce_ok = build_presence_nonce(sentinel.as_bytes());
    let nonce_bad = build_presence_nonce(sentinel.as_bytes());
    let local = NpmRedirectLocalDetail::NpmrcParseFailed {
        issue: NpmrcSyntaxIssueKind::MalformedDirectiveLine,
        line_number: Some(9),
        byte_count: Some(256),
    };
    let error = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::ValueRefusal),
        detail: Some(local.clone().into_error_detail()),
        unconsumed_presence_nonce: Some(Some(nonce_ok)),
        ..Default::default()
    });
    let validation_err = NpmRedirectError::try_new(NpmRedirectErrorConstructorParams {
        operation: error.operation(),
        scope: error.scope(),
        execution_scope: error.execution_scope(),
        disposition: RedirectDisposition::SettledPostEffectFailure,
        detail: NpmRedirectErrorDetail::NpmrcWriteFailed {
            issue: NpmrcSyntaxIssueKind::SecretRedactionGuardTriggered,
        },
        unconsumed_presence_nonce: Some(nonce_bad),
    })
    .expect_err("post-custody with nonce must fail");

    // Act
    let local_display = format!("{local}");
    let detail_display = format!("{}", error.detail());
    let err_debug = format!("{error:?}");
    let err_display = format!("{error}");
    let val_debug = format!("{validation_err:?}");
    let val_display = format!("{validation_err}");

    // Assert
    assert!(local_display.contains("malformed_directive_line"));
    assert!(detail_display.contains("malformed_directive_line"));
    assert!(err_display.contains("npmrc_parse"));
    assert!(err_display.contains("inspect_and_repair_npmrc"));
    assert!(err_display.contains("value_refusal"));
    assert!(err_display.contains("backup_and_apply"));
    assert!(val_display.contains("settled_post_effect_failure"));
    assert!(!err_debug.contains(sentinel));
    assert!(!err_display.contains(sentinel));
    assert!(!val_debug.contains(sentinel));
    assert!(!val_display.contains(sentinel));
} // debug_and_display_are_secret_free_and_emit_canonical_identifiers

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-TRAIT-SOURCE-CHAIN
/// Contract: Error::source surfaces RedirectDeclarationError, SingleUseWrapperError, FilesystemError, and IdempotencyStoreError intact (enabling RedirectError::find_source_in_chain downcasting) and returns None on adapter-local variants and NpmRedirectErrorValidationError.
/// Arrange: NpmRedirectError variants for local, declaration, commit, Filesystem (wrapping SyntheticFilesystemMemberError), IdempotencyStore (wrapping SampleIdempotencyMemberError), and NpmRedirectErrorValidationError.
/// Act: inspect Error::source directly and lift inner-port errors into RedirectError to run find_source_in_chain.
/// Assert: local and validation errors return None, declaration and commit return their typed sources, and lifted RedirectErrors recover both inner port errors and concrete member errors via find_source_in_chain.
#[test]
fn error_source_chain_preserves_inner_errors_across_redirect_error_lift() {
    // Arrange
    let local_err = build_npm_redirect_error(NpmRedirectErrorOverrides::default());
    let decl_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::RedirectDeclaration(
            RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 },
        )),
        ..Default::default()
    });
    let commit_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        detail: Some(NpmRedirectErrorDetail::SingleUseNonceCommit {
            reason: SingleUseWrapperError::ZeroDeclaredByteLength,
        }),
        ..Default::default()
    });
    let fs_member = build_synthetic_filesystem_member_error(Default::default());
    let fs_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        detail: Some(NpmRedirectErrorDetail::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                cause: Some(FilesystemErrorCause::MemberSource(Box::new(
                    fs_member.clone(),
                ))),
                optional_recovered_inputs: Some(None),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let store_member = build_sample_idempotency_member_error(Default::default());
    let store_err = build_npm_redirect_error(NpmRedirectErrorOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        detail: Some(NpmRedirectErrorDetail::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                cause: Some(IdempotencyStoreCause::from_member_error(
                    store_member.clone(),
                )),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let validation_err = NpmRedirectErrorValidationError::InnerDispositionMismatch {
        expected_disposition: RedirectDisposition::ValueRefusal,
        actual_disposition: RedirectDisposition::PreEffectFailure,
        unconsumed_presence_nonce: None,
    };

    // Act
    let local_source_is_none = local_err.source().is_none();
    let decl_source_hit = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<RedirectDeclarationError>())
        .is_some();
    let commit_source_hit = commit_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>())
        .is_some();
    let val_source_is_none = validation_err.source().is_none();
    let lifted_fs = fs_err.into_redirect_error();
    let lifted_store = store_err.into_redirect_error();

    // Assert
    assert!(local_source_is_none);
    assert!(decl_source_hit);
    assert!(commit_source_hit);
    assert!(val_source_is_none);
    assert!(
        lifted_fs
            .find_source_in_chain::<FilesystemError>()
            .is_some()
    );
    assert_eq!(
        lifted_fs.find_source_in_chain::<SyntheticFilesystemMemberError>(),
        Some(&fs_member)
    );
    assert!(
        lifted_store
            .find_source_in_chain::<IdempotencyStoreError>()
            .is_some()
    );
    assert_eq!(
        lifted_store.find_source_in_chain::<SampleIdempotencyMemberError>(),
        Some(&store_member)
    );
} // error_source_chain_preserves_inner_errors_across_redirect_error_lift

/// Covers: SI-07, IC-06, XA-04, BRANCH-NPM-ERROR-TEST-OUTER-AND-NONCE-EQUALITY
/// Contract: under test/test-support configuration, PartialEq on NpmRedirectError and NpmRedirectErrorValidationError compares outer fields, detail, and constant-time SingleUseWrapper payload bytes.
/// Arrange: pairs of NpmRedirectError and NpmRedirectErrorValidationError with identical vs differing presence-nonce bytes.
/// Act: compare equal pairs and differing-nonce pairs with == and !=.
/// Assert: identical errors compare equal and differing nonce bytes compare not equal.
#[test]
fn test_config_equality_compares_outer_fields_and_nonce_bytes() {
    // Arrange
    let err_one = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(build_presence_nonce(&[0xAA_u8; 16]))),
        ..Default::default()
    });
    let err_same = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(build_presence_nonce(&[0xAA_u8; 16]))),
        ..Default::default()
    });
    let err_diff_nonce = build_npm_redirect_error(NpmRedirectErrorOverrides {
        unconsumed_presence_nonce: Some(Some(build_presence_nonce(&[0xBB_u8; 16]))),
        ..Default::default()
    });
    let val_one = NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
        disposition: RedirectDisposition::SettledPostEffectFailure,
        unconsumed_presence_nonce: build_presence_nonce(&[0xCC_u8; 16]),
    };
    let val_same = NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
        disposition: RedirectDisposition::SettledPostEffectFailure,
        unconsumed_presence_nonce: build_presence_nonce(&[0xCC_u8; 16]),
    };
    let val_diff = NpmRedirectErrorValidationError::PostCustodyCarriesPresenceNonce {
        disposition: RedirectDisposition::SettledPostEffectFailure,
        unconsumed_presence_nonce: build_presence_nonce(&[0xDD_u8; 16]),
    };

    // Act
    let err_eq = err_one == err_same;
    let err_ne = err_one != err_diff_nonce;
    let val_eq = val_one == val_same;
    let val_ne = val_one != val_diff;

    // Assert
    assert!(err_eq);
    assert!(err_ne);
    assert!(val_eq);
    assert!(val_ne);
} // test_config_equality_compares_outer_fields_and_nonce_bytes
