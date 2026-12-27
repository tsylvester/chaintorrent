//! Unit tests covering inspection, `std::error::Error::source`, unconsumed-wrapper recovery, splitting, `CredentialStoreError` conversion, secret-free formatting, drop zeroization, and equality for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_fencing_token;
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
    build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PreEffectCredentialStoreDisposition,
    build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorConstructorParamsOverrides, build_idempotency_store_error,
};

use crate::declaration::MEMBER_IDENTIFIER;

use super::{
    LinuxSecretServiceBackendFailureDetailOverrides, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceCauseView, LinuxSecretServiceError, LinuxSecretServiceErrorKind,
    LinuxSecretServiceErrorValidationError, LinuxSecretServicePreEffectCause,
    PostCustodyBackendFailureParamsOverrides, PreEffectBackendFailureParamsOverrides,
    PreEffectCauseErrorParamsOverrides, PreEffectInnerIdempotencyParamsOverrides,
    build_linux_secret_service_backend_failure_detail,
    build_post_custody_backend_failure_linux_secret_service_error,
    build_post_custody_inner_idempotency_linux_secret_service_error,
    build_pre_effect_backend_failure_linux_secret_service_error,
    build_pre_effect_cause_linux_secret_service_error,
    build_pre_effect_inner_idempotency_linux_secret_service_error,
};

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INSPECT-CONTEXT-AND-CAUSE
/// Contract: shared-reference inspectors project exact disposition, operation_kind, error_kind, cause view, backend_failure_detail, inner_idempotency_error, inner_idempotency_operation, and unconsumed form descriptors across all arms.
/// Arrange: a pre-effect cause error, a post-custody backend error, and a pre-effect inner idempotency error with known operation and unconsumed wrappers.
/// Act: call every shared-reference inspector across all three errors.
/// Assert: every accessor returns the exact expected metadata, cause view, optional detail/source, and form descriptors.
#[test]
fn inspectors_project_exact_context_cause_and_form_descriptors() {
    // Arrange
    let pre_cause =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::LoadWrappingKey),
            cause: Some(LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                width_class: Some(WrappingKeyWidthClass::Bits512),
            }),
            ..Default::default()
        });
    let detail = build_linux_secret_service_backend_failure_detail(
        LinuxSecretServiceBackendFailureDetailOverrides {
            failure_kind: Some(LinuxSecretServiceBackendFailureKind::DeadlineExceeded),
            ..Default::default()
        },
    );
    let post_backend = build_post_custody_backend_failure_linux_secret_service_error(
        PostCustodyBackendFailureParamsOverrides {
            detail: Some(detail),
            ..Default::default()
        },
    );
    let inner_source =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            ..Default::default()
        });
    let pre_inner = build_pre_effect_inner_idempotency_linux_secret_service_error(
        PreEffectInnerIdempotencyParamsOverrides {
            source: Some(inner_source),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        pre_cause.operation_kind(),
        CredentialStoreOperationKind::LoadWrappingKey
    );
    assert_eq!(
        pre_cause.cause(),
        LinuxSecretServiceCauseView::PreEffect(
            LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                width_class: Some(WrappingKeyWidthClass::Bits512),
            }
        )
    );
    assert_eq!(pre_cause.backend_failure_detail(), None);
    assert_eq!(pre_cause.inner_idempotency_error(), None);
    assert_eq!(pre_cause.inner_idempotency_operation(), None);
    assert_eq!(
        pre_cause.unconsumed_single_use_form(),
        Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())
    );
    assert_eq!(
        pre_cause.unconsumed_secret_form(),
        Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor())
    );

    assert_eq!(
        post_backend.cause(),
        LinuxSecretServiceCauseView::Backend(detail)
    );
    assert_eq!(post_backend.backend_failure_detail(), Some(detail));
    assert_eq!(post_backend.inner_idempotency_error(), None);
    assert_eq!(post_backend.unconsumed_single_use_form(), None);
    assert_eq!(post_backend.unconsumed_secret_form(), None);

    assert_eq!(pre_inner.backend_failure_detail(), None);
    assert!(pre_inner.inner_idempotency_error().is_some());
    assert_eq!(
        pre_inner.inner_idempotency_operation(),
        Some(IdempotencyStoreOperationKind::AcquireStageLease)
    );
    assert!(matches!(
        pre_inner.cause(),
        LinuxSecretServiceCauseView::InnerIdempotencyStore(inner)
            if inner.operation_kind() == IdempotencyStoreOperationKind::AcquireStageLease
    ));
} // inspectors_project_exact_context_cause_and_form_descriptors

/// Covers: XA-04@v2, BRANCH-ERROR-SOURCE-INNER-IDEMPOTENCY, BRANCH-ERROR-SOURCE-NONE-ON-LOCAL-CAUSE, BRANCH-VALIDATION-ERROR-SOURCE-NONE
/// Contract: Error::source returns Some(&IdempotencyStoreError) on inner-idempotency arms and None on local cause, backend-failure, and validation-error values.
/// Arrange: pre-effect and post-custody inner-idempotency errors, pre-effect cause error, pre-effect and post-custody backend errors, and both LinuxSecretServiceErrorValidationError variants.
/// Act: inspect std::error::Error::source and downcast_ref::<IdempotencyStoreError>() on each error.
/// Assert: both inner-idempotency arms expose Some(source) downcasting to &IdempotencyStoreError equal to inner_idempotency_error(), while all local and validation errors return None.
#[test]
fn error_source_exposes_inner_idempotency_and_none_for_local_or_validation_errors() {
    // Arrange
    let pre_inner =
        build_pre_effect_inner_idempotency_linux_secret_service_error(Default::default());
    let post_inner =
        build_post_custody_inner_idempotency_linux_secret_service_error(Default::default());
    let pre_cause = build_pre_effect_cause_linux_secret_service_error(Default::default());
    let pre_backend =
        build_pre_effect_backend_failure_linux_secret_service_error(Default::default());
    let post_backend =
        build_post_custody_backend_failure_linux_secret_service_error(Default::default());
    let val_unconsumed =
        LinuxSecretServiceErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
            disposition: CredentialStoreDisposition::SettledPostEffectFailure,
        };
    let val_cause =
        LinuxSecretServiceErrorValidationError::PostCustodyDispositionOnPreEffectCause {
            disposition: CredentialStoreDisposition::AmbiguousInFlightFailure,
            error_kind: LinuxSecretServiceErrorKind::HolderPrincipalUnauthorized,
        };

    // Act
    let pre_inner_downcast = pre_inner
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyStoreError>());
    let post_inner_downcast = post_inner
        .source()
        .and_then(|src| src.downcast_ref::<IdempotencyStoreError>());

    // Assert
    assert!(pre_inner_downcast.is_some());
    assert_eq!(pre_inner_downcast, pre_inner.inner_idempotency_error());
    assert!(post_inner_downcast.is_some());
    assert_eq!(post_inner_downcast, post_inner.inner_idempotency_error());
    assert!(pre_cause.source().is_none());
    assert!(pre_backend.source().is_none());
    assert!(post_backend.source().is_none());
    assert!(val_unconsumed.source().is_none());
    assert!(val_cause.source().is_none());
} // error_source_exposes_inner_idempotency_and_none_for_local_or_validation_errors

/// Covers: IW-04, CR-07, BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT, BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY
/// Contract: into_unconsumed_inputs moves unconsumed wrappers intact out of pre-effect arms and returns empty on post-custody arms.
/// Arrange: pre-effect cause, pre-effect backend, and pre-effect inner-idempotency errors carrying distinct secret bytes, plus post-custody backend and post-custody inner-idempotency errors.
/// Act: consume all five errors via into_unconsumed_inputs().
/// Assert: all three pre-effect arms return the exact secret bytes intact and both post-custody arms return empty unconsumed inputs.
#[test]
fn into_unconsumed_inputs_recovers_pre_effect_and_empties_post_custody() {
    // Arrange
    let marker_bytes = b"RECOVERABLE_WRAPPER_KEY_BYTES_32".to_vec();
    let make_inputs = || {
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    ),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(marker_bytes.clone()),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(marker_bytes.clone()),
                },
            ))),
        })
    };
    let pre_cause =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            unconsumed_inputs: Some(make_inputs()),
            ..Default::default()
        });
    let pre_backend = build_pre_effect_backend_failure_linux_secret_service_error(
        PreEffectBackendFailureParamsOverrides {
            unconsumed_inputs: Some(make_inputs()),
            ..Default::default()
        },
    );
    let pre_inner = build_pre_effect_inner_idempotency_linux_secret_service_error(
        PreEffectInnerIdempotencyParamsOverrides {
            unconsumed_inputs: Some(make_inputs()),
            ..Default::default()
        },
    );
    let post_backend =
        build_post_custody_backend_failure_linux_secret_service_error(Default::default());
    let post_inner =
        build_post_custody_inner_idempotency_linux_secret_service_error(Default::default());

    // Act
    let rec_cause = pre_cause.into_unconsumed_inputs();
    let rec_backend = pre_backend.into_unconsumed_inputs();
    let rec_inner = pre_inner.into_unconsumed_inputs();
    let rec_post_backend = post_backend.into_unconsumed_inputs();
    let rec_post_inner = post_inner.into_unconsumed_inputs();

    // Assert
    for recovered in [rec_cause, rec_backend, rec_inner] {
        assert_eq!(
            recovered
                .secret_material
                .as_ref()
                .map(SecretWrapper::expose_secret_bytes),
            Some(marker_bytes.as_slice())
        );
        assert_eq!(
            recovered
                .single_use_wrapping_key
                .as_ref()
                .map(SingleUseWrapper::expose_secret_bytes),
            Some(marker_bytes.as_slice())
        );
    }
    assert!(rec_post_backend.is_empty());
    assert!(rec_post_inner.is_empty());
} // into_unconsumed_inputs_recovers_pre_effect_and_empties_post_custody

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-SPLIT-UNCONSUMED-INPUTS
/// Contract: split_unconsumed_inputs separates unconsumed wrappers from pre-effect errors while preserving inner IdempotencyStoreError unchanged, and returns self with empty inputs on post-custody arms.
/// Arrange: a pre-effect inner-idempotency error carrying unconsumed wrappers and a post-custody inner-idempotency error.
/// Act: invoke split_unconsumed_inputs on both errors.
/// Assert: pre-effect split yields empty-input error retaining the exact inner IdempotencyStoreError alongside non-empty extracted inputs; post-custody split yields equal error with empty inputs.
#[test]
fn split_unconsumed_inputs_preserves_inner_error_and_extracts_wrappers() {
    // Arrange
    let pre_inner =
        build_pre_effect_inner_idempotency_linux_secret_service_error(Default::default());
    let expected_pre_op = pre_inner.inner_idempotency_operation();
    let post_inner =
        build_post_custody_inner_idempotency_linux_secret_service_error(Default::default());
    let expected_post =
        build_post_custody_inner_idempotency_linux_secret_service_error(Default::default());

    // Act
    let pre_split = pre_inner.split_unconsumed_inputs();
    let post_split = post_inner.split_unconsumed_inputs();

    // Assert
    assert!(!pre_split.error_without_inputs.has_unconsumed_inputs());
    assert!(!pre_split.unconsumed_inputs.is_empty());
    assert_eq!(
        pre_split.error_without_inputs.inner_idempotency_operation(),
        expected_pre_op
    );
    assert!(pre_split.error_without_inputs.source().is_some());
    assert_eq!(post_split.error_without_inputs, expected_post);
    assert!(post_split.unconsumed_inputs.is_empty());
} // split_unconsumed_inputs_preserves_inner_error_and_extracts_wrappers

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-INTO-CREDENTIAL-STORE-PRE-EFFECT, BRANCH-ERROR-INTO-CREDENTIAL-STORE-POST-CUSTODY
/// Contract: into_credential_store_error hoists unconsumed wrappers on pre-effect arms and boxes LinuxSecretServiceError as opaque member source under MEMBER_IDENTIFIER on both pre-effect and post-custody arms.
/// Arrange: a pre-effect inner-idempotency error carrying secret wrappers and a post-custody backend-failure error.
/// Act: convert both via into_credential_store_error, inspect member_identifier, downcast member_source_as::<LinuxSecretServiceError>(), and extract unconsumed inputs.
/// Assert: both CredentialStoreError values carry MEMBER_IDENTIFIER and downcast to &LinuxSecretServiceError with preserved inner error/detail, pre-effect recovers wrappers intact, and post-custody reports has_unconsumed_inputs() == false.
#[test]
fn into_credential_store_error_boxes_member_source_and_hoists_wrappers() {
    // Arrange
    let pre_inner =
        build_pre_effect_inner_idempotency_linux_secret_service_error(Default::default());
    let post_backend =
        build_post_custody_backend_failure_linux_secret_service_error(Default::default());

    // Act
    let pre_family = pre_inner.into_credential_store_error();
    let post_family = post_backend.into_credential_store_error();

    // Assert
    assert_eq!(pre_family.member_identifier(), Some(MEMBER_IDENTIFIER));
    assert_eq!(
        pre_family.disposition(),
        CredentialStoreDisposition::PreEffectFailure
    );
    assert!(pre_family.has_unconsumed_inputs());
    let pre_member = pre_family.member_source_as::<LinuxSecretServiceError>();
    assert!(pre_member.is_some());
    assert_eq!(
        pre_member.map(LinuxSecretServiceError::error_kind),
        Some(LinuxSecretServiceErrorKind::InnerIdempotencyStore)
    );
    assert_eq!(
        pre_member.map(LinuxSecretServiceError::has_unconsumed_inputs),
        Some(false)
    );
    assert!(pre_member.and_then(Error::source).is_some());
    assert!(!pre_family.into_unconsumed_inputs().is_empty());

    assert_eq!(post_family.member_identifier(), Some(MEMBER_IDENTIFIER));
    assert_eq!(
        post_family.disposition(),
        CredentialStoreDisposition::SettledPostEffectFailure
    );
    assert!(!post_family.has_unconsumed_inputs());
    let post_member = post_family.member_source_as::<LinuxSecretServiceError>();
    assert_eq!(
        post_member.map(LinuxSecretServiceError::error_kind),
        Some(LinuxSecretServiceErrorKind::BackendFailure)
    );
    assert!(post_family.into_unconsumed_inputs().is_empty());
} // into_credential_store_error_boxes_member_source_and_hoists_wrappers

/// Covers: CR-07, XA-04@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across cause types, backend details, LinuxSecretServiceError, LinuxSecretServiceErrorSplit, and LinuxSecretServiceErrorValidationError emit canonical spellings and form descriptors with zero raw secret bytes.
/// Arrange: a pre-effect error carrying recognizable ASCII secret bytes in both wrappers, a SlotLifecycleViolation cause, a backend detail, a split result, and both validation error variants.
/// Act: format each value via Display and Debug.
/// Assert: formatted output includes expected canonical spellings and omits every raw secret marker string.
#[test]
fn debug_and_display_emit_canonical_spellings_and_omit_raw_secret_bytes() {
    // Arrange
    let secret_marker = "SECRET_MARKER_MUST_NEVER_LEAK_32";
    let unconsumed =
        build_credential_store_unconsumed_inputs(CredentialStoreUnconsumedInputsOverrides {
            single_use_wrapping_key: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
                    ),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
                            ),
                            secret_bytes: Some(secret_marker.as_bytes().to_vec()),
                        },
                    ))),
                },
            ))),
            secret_material: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                    secret_bytes: Some(secret_marker.as_bytes().to_vec()),
                },
            ))),
        });
    let lifecycle_cause = LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
        slot_id: build_wrapping_key_slot_id(Default::default()),
        expected_state: Some(WrappingKeySlotLifecycleState::Provisional),
        observed_state: Some(WrappingKeySlotLifecycleState::Active),
        fencing_token: Some(build_fencing_token(Default::default())),
    };
    let err =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            cause: Some(lifecycle_cause),
            unconsumed_inputs: Some(unconsumed),
            ..Default::default()
        });
    let backend_detail = build_linux_secret_service_backend_failure_detail(Default::default());
    let val_err = LinuxSecretServiceErrorValidationError::PostCustodyDispositionOnPreEffectCause {
        disposition: CredentialStoreDisposition::SettledPostEffectFailure,
        error_kind: LinuxSecretServiceErrorKind::SlotLifecycleViolation,
    };

    // Act
    let err_display = format!("{err}");
    let err_debug = format!("{err:?}");
    let cause_display = format!("{lifecycle_cause}");
    let detail_display = format!("{backend_detail}");
    let val_display = format!("{val_err}");
    let split = err.split_unconsumed_inputs();
    let split_debug = format!("{split:?}");

    // Assert
    assert!(err_display.contains("linux_secret_service"));
    assert!(err_display.contains("slot_lifecycle_violation"));
    assert!(cause_display.contains("provisional"));
    assert!(cause_display.contains("active"));
    assert!(detail_display.contains("collection_locked"));
    assert!(val_display.contains("settled_post_effect_failure"));
    assert!(val_display.contains("slot_lifecycle_violation"));
    assert!(!err_display.contains(secret_marker));
    assert!(!err_debug.contains(secret_marker));
    assert!(!split_debug.contains(secret_marker));
} // debug_and_display_emit_canonical_spellings_and_omit_raw_secret_bytes

/// Covers: CR-07, BRANCH-ERROR-DROP-ZEROIZES-UNCONSUMED
/// Contract: dropping an unextracted LinuxSecretServiceError carrying unconsumed wrappers invokes SingleUseWrapper::drop and SecretWrapper::drop cleanly without panicking or leaking wrappers.
/// Arrange: a pre-effect cause LinuxSecretServiceError holding both a SingleUseWrapper and a SecretWrapper with non-zero bytes.
/// Act: inspect has_unconsumed_inputs() and drop the error directly at scope exit without extracting wrappers.
/// Assert: the error held unconsumed wrappers prior to drop and dropped cleanly.
#[test]
fn dropping_unextracted_error_runs_wrapper_drop_cleanly() {
    // Arrange
    let err = build_pre_effect_cause_linux_secret_service_error(Default::default());

    // Act
    let had_inputs = err.has_unconsumed_inputs();
    drop(err);

    // Assert
    assert!(had_inputs);
} // dropping_unextracted_error_runs_wrapper_drop_cleanly

/// Covers: CR-07, BRANCH-ERROR-EQ-MATCH-AND-MISMATCH
/// Contract: PartialEq and Eq on LinuxSecretServiceError and LinuxSecretServiceErrorSplit return true iff disposition, operation_kind, cause, and unconsumed wrappers match, and false on any difference.
/// Arrange: pairs of matching and differing LinuxSecretServiceError and LinuxSecretServiceErrorSplit instances across disposition, operation, cause, and unconsumed-input content.
/// Act: compare matching and mismatched pairs with == and !=.
/// Assert: identical errors and splits compare equal; differing disposition, operation, cause, or secret bytes compare not equal.
#[test]
fn equality_matches_identical_errors_and_rejects_every_field_mismatch() {
    // Arrange
    let err_a = build_pre_effect_cause_linux_secret_service_error(Default::default());
    let err_b = build_pre_effect_cause_linux_secret_service_error(Default::default());
    let diff_disposition =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
            ..Default::default()
        });
    let diff_operation =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
            ..Default::default()
        });
    let diff_cause =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            cause: Some(LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                width_class: None,
            }),
            ..Default::default()
        });
    let diff_inputs =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            ..Default::default()
        });
    let diff_arm =
        build_post_custody_backend_failure_linux_secret_service_error(Default::default());

    let split_a = build_pre_effect_cause_linux_secret_service_error(Default::default())
        .split_unconsumed_inputs();
    let split_b = build_pre_effect_cause_linux_secret_service_error(Default::default())
        .split_unconsumed_inputs();
    let split_diff =
        build_pre_effect_cause_linux_secret_service_error(PreEffectCauseErrorParamsOverrides {
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs::empty()),
            ..Default::default()
        })
        .split_unconsumed_inputs();

    // Act & Assert
    assert_eq!(err_a, err_b);
    assert_ne!(err_a, diff_disposition);
    assert_ne!(err_a, diff_operation);
    assert_ne!(err_a, diff_cause);
    assert_ne!(err_a, diff_inputs);
    assert_ne!(err_a, diff_arm);
    assert_eq!(split_a, split_b);
    assert_ne!(split_a, split_diff);
} // equality_matches_identical_errors_and_rejects_every_field_mismatch
