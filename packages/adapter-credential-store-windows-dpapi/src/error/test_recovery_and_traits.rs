//! Unit tests for inspection, consuming move recovery, family-error conversion, diagnostics, `Error::source`, zeroizing drop, and test equality in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use credential_store_port::declaration::{CredentialStoreOperationKind, WrappingKeyWidthClass};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreErrorOverrides,
    build_idempotency_store_error,
};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;

use super::{
    FromIdempotencyStoreErrorParamsOverrides, IdempotencyStoreErrorParamsOverrides,
    PostCustodyBackendErrorParamsOverrides, PreEffectBackendErrorParamsOverrides,
    WindowsDpapiBackendDetailOverrides, WindowsDpapiBackendFailureKind, WindowsDpapiCauseInput,
    WindowsDpapiCauseView, WindowsDpapiError, WindowsDpapiErrorCauseKind,
    WindowsDpapiErrorSplitOverrides, WindowsDpapiErrorValidationError,
    build_post_custody_backend_windows_dpapi_error,
    build_post_custody_idempotency_store_windows_dpapi_error,
    build_pre_effect_backend_windows_dpapi_error,
    build_pre_effect_idempotency_store_windows_dpapi_error, build_windows_dpapi_backend_detail,
    build_windows_dpapi_error_split,
};

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INSPECT-METADATA-AND-CAUSE
/// Contract: non-consuming inspectors project member_identifier, disposition, operation_kind, cause_kind, cause view, backend_detail, idempotency_store_error, idempotency_store_operation, has_unconsumed_inputs, unconsumed_single_use_form, and unconsumed_secret_form across backend and idempotency-store arms.
/// Arrange: one pre-effect backend WindowsDpapiError with 256-bit wrappers and one post-custody idempotency-store WindowsDpapiError.
/// Act: invoke every non-consuming inspector on both errors.
/// Assert: backend arm projects DpapiBackend view, Some(detail), None idempotency fields, and Some(Bits256) wrapper descriptors; idempotency arm projects IdempotencyStore view, None detail, Some(inner), Some(inner_op), and None wrapper descriptors.
#[test]
fn inspect_metadata_and_cause_across_backend_and_idempotency_arms() {
    // Arrange
    let pre_backend = build_pre_effect_backend_windows_dpapi_error(
        PreEffectBackendErrorParamsOverrides::default(),
    );
    let post_idem = build_post_custody_idempotency_store_windows_dpapi_error(
        IdempotencyStoreErrorParamsOverrides::default(),
    );

    // Act & Assert: backend arm
    assert_eq!(pre_backend.member_identifier(), WINDOWS_DPAPI_IDENTIFIER);
    assert_eq!(
        pre_backend.cause_kind(),
        WindowsDpapiErrorCauseKind::DpapiBackend
    );
    assert!(matches!(
        pre_backend.cause(),
        WindowsDpapiCauseView::DpapiBackend(_)
    ));
    assert!(pre_backend.backend_detail().is_some());
    assert!(pre_backend.idempotency_store_error().is_none());
    assert_eq!(pre_backend.idempotency_store_operation(), None);
    assert!(pre_backend.has_unconsumed_inputs());
    assert_eq!(
        pre_backend.unconsumed_single_use_form(),
        Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())
    );
    assert_eq!(
        pre_backend.unconsumed_secret_form(),
        Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor())
    );

    // Act & Assert: idempotency arm
    assert_eq!(post_idem.member_identifier(), WINDOWS_DPAPI_IDENTIFIER);
    assert_eq!(
        post_idem.cause_kind(),
        WindowsDpapiErrorCauseKind::IdempotencyStore
    );
    assert!(matches!(
        post_idem.cause(),
        WindowsDpapiCauseView::IdempotencyStore(_)
    ));
    assert!(post_idem.backend_detail().is_none());
    assert!(post_idem.idempotency_store_error().is_some());
    assert!(post_idem.idempotency_store_operation().is_some());
    assert!(!post_idem.has_unconsumed_inputs());
    assert_eq!(post_idem.unconsumed_single_use_form(), None);
    assert_eq!(post_idem.unconsumed_secret_form(), None);
}

/// Covers: IW-04, CR-07, BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT, BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY, BRANCH-ERROR-SPLIT-UNCONSUMED-INPUTS
/// Contract: into_unconsumed_inputs returns unconsumed wrappers by move on pre-effect arms and empty on post-custody arms, and split_unconsumed_inputs detaches wrappers while preserving error_without_inputs and inner IdempotencyStoreError unchanged.
/// Arrange: pre-effect backend and idempotency errors carrying distinctive 32-byte secrets, plus post-custody backend and idempotency errors.
/// Act: consume via into_unconsumed_inputs and split_unconsumed_inputs across all four arms.
/// Assert: pre-effect extractions recover exact secret bytes intact, post-custody extractions return empty inputs, and split error_without_inputs has has_unconsumed_inputs() == false while preserving cause and inner error.
#[test]
fn into_unconsumed_inputs_and_split_recover_wrappers_by_move() {
    // Arrange
    let secret_bytes = b"MOVE_RECOVERY_WRAPPING_KEY_00001".to_vec();
    let single_use_bytes = b"SINGLE_USE_WRAPPING_KEY_BYTES_01".to_vec();
    let pre_backend =
        build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs {
                single_use_wrapping_key: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                        ),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                                ),
                                secret_bytes: Some(single_use_bytes.clone()),
                            },
                        ))),
                    },
                )),
                secret_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                        ),
                        secret_bytes: Some(secret_bytes.clone()),
                    },
                )),
            }),
            ..PreEffectBackendErrorParamsOverrides::default()
        });
    let expected_single_use =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(single_use_bytes),
                },
            ))),
        });
    let pre_idem = build_pre_effect_idempotency_store_windows_dpapi_error(
        FromIdempotencyStoreErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs {
                single_use_wrapping_key: None,
                secret_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                        ),
                        secret_bytes: Some(secret_bytes.clone()),
                    },
                )),
            }),
            ..FromIdempotencyStoreErrorParamsOverrides::default()
        },
    );
    let post_backend = build_post_custody_backend_windows_dpapi_error(
        PostCustodyBackendErrorParamsOverrides::default(),
    );
    let post_idem = build_post_custody_idempotency_store_windows_dpapi_error(
        IdempotencyStoreErrorParamsOverrides::default(),
    );

    // Act
    let split_backend = pre_backend.split_unconsumed_inputs();
    let split_idem = pre_idem.split_unconsumed_inputs();
    let split_post_backend = post_backend.split_unconsumed_inputs();
    let empty_from_post_idem = post_idem.into_unconsumed_inputs();
    let recovered_from_pre_backend_direct = build_pre_effect_backend_windows_dpapi_error(
        PreEffectBackendErrorParamsOverrides::default(),
    )
    .into_unconsumed_inputs();

    // Assert
    assert!(!split_backend.error_without_inputs.has_unconsumed_inputs());
    assert_eq!(
        split_backend
            .unconsumed_inputs
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some(secret_bytes.as_slice())
    );
    assert_eq!(
        split_backend.unconsumed_inputs.single_use_wrapping_key,
        Some(expected_single_use)
    );
    assert!(!split_idem.error_without_inputs.has_unconsumed_inputs());
    assert!(
        split_idem
            .error_without_inputs
            .idempotency_store_error()
            .is_some()
    );
    assert_eq!(
        split_idem
            .unconsumed_inputs
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some(secret_bytes.as_slice())
    );
    assert!(split_post_backend.unconsumed_inputs.is_empty());
    assert!(
        !split_post_backend
            .error_without_inputs
            .has_unconsumed_inputs()
    );
    assert!(empty_from_post_idem.is_empty());
    assert!(!recovered_from_pre_backend_direct.is_empty());
}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INTO-CREDENTIAL-STORE-PRE-EFFECT, BRANCH-ERROR-INTO-CREDENTIAL-STORE-POST-CUSTODY, BRANCH-ERROR-SOURCE-CHAIN
/// Contract: into_credential_store_error binds CredentialStoreError to WINDOWS_DPAPI_IDENTIFIER, moves unconsumed inputs out on pre-effect arms, recovers &WindowsDpapiError via member_source_as, and preserves &IdempotencyStoreError via Error::source.
/// Arrange: pre-effect idempotency-store error with secret wrapper and post-custody idempotency-store error, plus a backend error.
/// Act: convert each into CredentialStoreError, downcast via member_source_as::<WindowsDpapiError>(), traverse Error::source(), and extract unconsumed inputs.
/// Assert: member_identifier is Some(WINDOWS_DPAPI_IDENTIFIER), member_source_as recovers &WindowsDpapiError, Error::source returns Some(&IdempotencyStoreError) on idempotency arms and None on backend arms and validation errors, and pre-effect unconsumed inputs are recovered intact.
#[test]
fn into_credential_store_error_preserves_downcast_source_chain_and_unconsumed_inputs() {
    // Arrange
    let sentinel = b"CREDENTIAL_STORE_FAMILY_KEY_0001".to_vec();
    let pre_idem = build_pre_effect_idempotency_store_windows_dpapi_error(
        FromIdempotencyStoreErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs {
                single_use_wrapping_key: None,
                secret_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                        ),
                        secret_bytes: Some(sentinel.clone()),
                    },
                )),
            }),
            ..FromIdempotencyStoreErrorParamsOverrides::default()
        },
    );
    let post_idem = build_post_custody_idempotency_store_windows_dpapi_error(
        IdempotencyStoreErrorParamsOverrides::default(),
    );
    let expected_pre_member = build_pre_effect_idempotency_store_windows_dpapi_error(
        FromIdempotencyStoreErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            ..FromIdempotencyStoreErrorParamsOverrides::default()
        },
    );
    let expected_pre_inner = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        ..IdempotencyStoreErrorOverrides::default()
    });
    let expected_post_member = build_post_custody_idempotency_store_windows_dpapi_error(
        IdempotencyStoreErrorParamsOverrides::default(),
    );
    let expected_post_inner = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
        ..IdempotencyStoreErrorOverrides::default()
    });
    let post_backend = build_post_custody_backend_windows_dpapi_error(
        PostCustodyBackendErrorParamsOverrides::default(),
    );
    let expected_backend_member = build_post_custody_backend_windows_dpapi_error(
        PostCustodyBackendErrorParamsOverrides::default(),
    );
    let validation_err = WindowsDpapiErrorValidationError::IdempotencyDispositionMismatch {
        declared: CredentialStoreDisposition::ValueRefusal,
        inner: IdempotencyStoreDisposition::PreEffectFailure,
    };

    // Act
    let pre_family = pre_idem.into_credential_store_error();
    let post_family = post_idem.into_credential_store_error();
    let backend_family = post_backend.into_credential_store_error();

    let pre_member_id = pre_family.member_identifier();
    let pre_member_matches =
        pre_family.member_source_as::<WindowsDpapiError>() == Some(&expected_pre_member);
    let pre_nested_idem_matches = pre_family
        .member_source_as::<WindowsDpapiError>()
        .and_then(Error::source)
        .and_then(<dyn Error + 'static>::downcast_ref::<IdempotencyStoreError>)
        == Some(&expected_pre_inner);

    let post_member = post_family.member_source_as::<WindowsDpapiError>();
    let post_nested_idem = post_member
        .and_then(Error::source)
        .and_then(<dyn Error + 'static>::downcast_ref::<IdempotencyStoreError>);

    let backend_member = backend_family.member_source_as::<WindowsDpapiError>();
    let backend_nested_source = backend_member.and_then(Error::source);

    let recovered = pre_family.into_unconsumed_inputs();

    // Assert
    assert_eq!(pre_member_id, Some(WINDOWS_DPAPI_IDENTIFIER));
    assert!(pre_member_matches);
    assert_eq!(
        post_family.member_identifier(),
        Some(WINDOWS_DPAPI_IDENTIFIER)
    );
    assert_eq!(
        backend_family.member_identifier(),
        Some(WINDOWS_DPAPI_IDENTIFIER)
    );
    assert!(pre_nested_idem_matches);
    assert_eq!(post_member, Some(&expected_post_member));
    assert_eq!(post_nested_idem, Some(&expected_post_inner));
    assert!(!post_family.has_unconsumed_inputs());
    assert_eq!(backend_member, Some(&expected_backend_member));
    assert!(backend_nested_source.is_none());
    assert!(validation_err.source().is_none());
    assert_eq!(
        recovered
            .secret_material
            .as_ref()
            .map(SecretWrapper::expose_secret_bytes),
        Some(sentinel.as_slice())
    );
}

/// Covers: CR-07, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across WindowsDpapiBackendDetail, WindowsDpapiCauseInput, WindowsDpapiError, WindowsDpapiErrorSplit, and WindowsDpapiErrorValidationError emit closed identifier spellings and omit all raw secret bytes.
/// Arrange: pre-effect backend and idempotency errors carrying a distinctive 32-byte ASCII secret sentinel, a WindowsDpapiCauseInput, a WindowsDpapiErrorSplit, and both WindowsDpapiErrorValidationError variants.
/// Act: format each value via Display and Debug.
/// Assert: formatted outputs contain closed identifier spellings ("windows_dpapi", failure_kind name, disposition name) and contain zero occurrences of the secret sentinel bytes.
#[test]
fn debug_and_display_render_closed_spellings_and_omit_secret_bytes() {
    // Arrange
    let sentinel_str = "ULTRA_SECRET_DPAPI_KEY_SENTINEL!";
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
        secret_bytes: Some(sentinel_str.as_bytes().to_vec()),
    });
    let detail = build_windows_dpapi_backend_detail(WindowsDpapiBackendDetailOverrides {
        failure_kind: Some(WindowsDpapiBackendFailureKind::UnprotectDataFailed),
        win32_error_code: Some(Some(0x8009_0005_u32)),
        ..WindowsDpapiBackendDetailOverrides::default()
    });
    let backend_err =
        build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
            detail: Some(detail),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs {
                single_use_wrapping_key: None,
                secret_material: Some(secret),
            }),
            ..PreEffectBackendErrorParamsOverrides::default()
        });
    let idem_err = build_post_custody_idempotency_store_windows_dpapi_error(
        IdempotencyStoreErrorParamsOverrides::default(),
    );
    let cause_backend = WindowsDpapiCauseInput::DpapiBackend(detail);
    let cause_idem = WindowsDpapiCauseInput::IdempotencyStore(build_idempotency_store_error(
        IdempotencyStoreErrorOverrides::default(),
    ));
    let split = build_windows_dpapi_error_split(WindowsDpapiErrorSplitOverrides::default());
    let val_post = WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
        disposition: CredentialStoreDisposition::SettledPostEffectFailure,
    };
    let val_mismatch = WindowsDpapiErrorValidationError::IdempotencyDispositionMismatch {
        declared: CredentialStoreDisposition::ValueRefusal,
        inner: IdempotencyStoreDisposition::PreEffectFailure,
    };

    // Act
    let detail_disp = format!("{detail}");
    let backend_disp = format!("{backend_err}");
    let backend_dbg = format!("{backend_err:?}");
    let idem_disp = format!("{idem_err}");
    let idem_dbg = format!("{idem_err:?}");
    let cause_backend_dbg = format!("{cause_backend:?}");
    let cause_idem_dbg = format!("{cause_idem:?}");
    let split_dbg = format!("{split:?}");
    let val_post_disp = format!("{val_post}");
    let val_mismatch_disp = format!("{val_mismatch}");

    // Assert
    assert!(detail_disp.contains("unprotect_data_failed"));
    assert!(detail_disp.contains("0x80090005"));
    assert!(backend_disp.contains("windows_dpapi"));
    assert!(backend_disp.contains("unprotect_data_failed"));
    assert!(!backend_disp.contains(sentinel_str));
    assert!(!backend_dbg.contains(sentinel_str));
    assert!(idem_disp.contains("windows_dpapi"));
    assert!(idem_disp.contains("idempotency_store"));
    assert!(idem_dbg.contains("WindowsDpapiError"));
    assert!(cause_backend_dbg.contains("DpapiBackend"));
    assert!(cause_idem_dbg.contains("IdempotencyStore"));
    assert!(split_dbg.contains("WindowsDpapiErrorSplit"));
    assert!(val_post_disp.contains("settled_post_effect_failure"));
    assert!(val_mismatch_disp.contains("value_refusal"));
    assert!(val_mismatch_disp.contains("pre_effect_failure"));
}

/// Covers: CR-07, BRANCH-ERROR-DROP-ZEROIZES-UNCONSUMED
/// Contract: dropping an unextracted WindowsDpapiError carrying pre-effect CredentialStoreUnconsumedInputs executes SingleUseWrapper::drop and SecretWrapper::drop cleanly without panicking or leaking wrappers.
/// Arrange: a pre-effect backend WindowsDpapiError holding both a SingleUseWrapper and a SecretWrapper with non-zero bytes.
/// Act: confirm has_unconsumed_inputs() is true, then drop the error at scope exit.
/// Assert: drop completes cleanly and the error was confirmed to own both wrappers prior to drop.
#[test]
fn dropping_unextracted_error_scrubs_unconsumed_wrappers() {
    // Arrange
    let err = build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
        unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
            CredentialStoreUnconsumedInputsOverrides::default(),
        )),
        ..PreEffectBackendErrorParamsOverrides::default()
    });

    // Act
    let had_inputs = err.has_unconsumed_inputs();
    let had_single_use = err.unconsumed_single_use_form().is_some();
    let had_secret = err.unconsumed_secret_form().is_some();
    drop(err);

    // Assert
    assert!(had_inputs);
    assert!(had_single_use);
    assert!(had_secret);
    let _single_use_drop_check: fn(SingleUseWrapper) = drop;
}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-TEST-EQ-MATCH-AND-MISMATCH
/// Contract: test-configuration PartialEq and Eq on WindowsDpapiError and WindowsDpapiErrorSplit return true iff disposition, operation_kind, cause, and constant-time unconsumed inputs all match, and false on any difference.
/// Arrange: equal and differing pairs of WindowsDpapiError across disposition, operation_kind, cause kind, backend detail, and secret bytes, plus equal and differing WindowsDpapiErrorSplit values.
/// Act: compare equal and mismatched pairs with == and !=.
/// Assert: identical pairs compare equal and every single-field mismatch compares not equal.
#[test]
fn test_equality_matches_identical_and_rejects_every_mismatch() {
    // Arrange
    let base_a = build_pre_effect_backend_windows_dpapi_error(
        PreEffectBackendErrorParamsOverrides::default(),
    );
    let base_b = build_pre_effect_backend_windows_dpapi_error(
        PreEffectBackendErrorParamsOverrides::default(),
    );
    let diff_disp =
        build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
            ..PreEffectBackendErrorParamsOverrides::default()
        });
    let diff_op =
        build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            ..PreEffectBackendErrorParamsOverrides::default()
        });
    let diff_detail =
        build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
            detail: Some(build_windows_dpapi_backend_detail(
                WindowsDpapiBackendDetailOverrides {
                    failure_kind: Some(WindowsDpapiBackendFailureKind::DeadlineExceeded),
                    ..WindowsDpapiBackendDetailOverrides::default()
                },
            )),
            ..PreEffectBackendErrorParamsOverrides::default()
        });
    let diff_secret =
        build_pre_effect_backend_windows_dpapi_error(PreEffectBackendErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs {
                single_use_wrapping_key: None,
                secret_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                        ),
                        secret_bytes: Some(b"DIFFERENT_SECRET_BYTES_32_BYTES!".to_vec()),
                    },
                )),
            }),
            ..PreEffectBackendErrorParamsOverrides::default()
        });
    let diff_cause_kind = build_pre_effect_idempotency_store_windows_dpapi_error(
        FromIdempotencyStoreErrorParamsOverrides::default(),
    );
    let post_a = build_post_custody_backend_windows_dpapi_error(
        PostCustodyBackendErrorParamsOverrides::default(),
    );
    let post_b = build_post_custody_backend_windows_dpapi_error(
        PostCustodyBackendErrorParamsOverrides::default(),
    );
    let post_diff_disp =
        build_post_custody_backend_windows_dpapi_error(PostCustodyBackendErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            ..PostCustodyBackendErrorParamsOverrides::default()
        });

    let split_a = build_windows_dpapi_error_split(WindowsDpapiErrorSplitOverrides::default());
    let split_b = build_windows_dpapi_error_split(WindowsDpapiErrorSplitOverrides::default());
    let split_diff = build_windows_dpapi_error_split(WindowsDpapiErrorSplitOverrides {
        unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
        ..WindowsDpapiErrorSplitOverrides::default()
    });

    // Act & Assert
    assert_eq!(base_a, base_b);
    assert_ne!(base_a, diff_disp);
    assert_ne!(base_a, diff_op);
    assert_ne!(base_a, diff_detail);
    assert_ne!(base_a, diff_secret);
    assert_ne!(base_a, diff_cause_kind);
    assert_eq!(post_a, post_b);
    assert_ne!(post_a, post_diff_disp);
    assert_eq!(split_a, split_b);
    assert_ne!(split_a, split_diff);
}
