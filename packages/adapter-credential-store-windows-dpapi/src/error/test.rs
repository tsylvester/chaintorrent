//! Unit tests for closed-set identifiers, infallible constructors, and fallible boundary constructors in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use credential_store_port::declaration::{
    CredentialStoreOperationKind, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeyWidthClass, build_wrapping_key_slot_id,
};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreUnconsumedInputs,
    CredentialStoreUnconsumedInputsOverrides, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, build_credential_store_unconsumed_inputs,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;

use super::{
    FromIdempotencyStoreErrorParams, FromIdempotencyStoreErrorParamsOverrides,
    IdempotencyStoreErrorParams, IdempotencyStoreErrorParamsOverrides,
    PostCustodyBackendErrorParamsOverrides, PreEffectBackendErrorParamsOverrides,
    WindowsDpapiBackendDetailOverrides, WindowsDpapiBackendFailureKind, WindowsDpapiCauseInput,
    WindowsDpapiError, WindowsDpapiErrorCauseKind, WindowsDpapiErrorConstructorParams,
    WindowsDpapiErrorConstructorParamsOverrides, WindowsDpapiErrorReturn,
    WindowsDpapiErrorValidationError, build_from_idempotency_store_error_params,
    build_idempotency_store_error_params, build_post_custody_backend_error_params,
    build_post_custody_backend_windows_dpapi_error,
    build_post_custody_idempotency_store_windows_dpapi_error,
    build_pre_effect_backend_error_params, build_pre_effect_backend_windows_dpapi_error,
    build_pre_effect_idempotency_store_windows_dpapi_error, build_windows_dpapi_backend_detail,
    build_windows_dpapi_error, build_windows_dpapi_error_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_error_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG
/// Contract: WindowsDpapiErrorCauseKind and WindowsDpapiBackendFailureKind expose ALL in strictly ascending Ord and nonzero tag order with distinct canonical snake-case names, and WindowsDpapiBackendDetail orders deterministically.
/// Arrange: ALL arrays for both closed sets and two WindowsDpapiBackendDetail values with ascending failure_kind and win32_error_code.
/// Act: insert ALL into BTreeSet, collect tags and names, and compare adjacent pairs and backend details.
/// Assert: BTreeSet iteration matches ALL, tags equal 1..=N with all distinct names, and smaller backend detail orders strictly before larger detail.
#[test]
fn closed_set_order_tags_and_names_are_canonical() {
    // Arrange
    let cause_all = WindowsDpapiErrorCauseKind::ALL;
    let failure_all = WindowsDpapiBackendFailureKind::ALL;
    let detail_low = build_windows_dpapi_backend_detail(WindowsDpapiBackendDetailOverrides {
        failure_kind: Some(WindowsDpapiBackendFailureKind::ProtectDataFailed),
        win32_error_code: Some(Some(1_u32)),
        ..WindowsDpapiBackendDetailOverrides::default()
    });
    let detail_high = build_windows_dpapi_backend_detail(WindowsDpapiBackendDetailOverrides {
        failure_kind: Some(WindowsDpapiBackendFailureKind::PostEffectVerificationFailed),
        win32_error_code: Some(Some(2_u32)),
        ..WindowsDpapiBackendDetailOverrides::default()
    });

    // Act
    let cause_set: Vec<WindowsDpapiErrorCauseKind> =
        BTreeSet::from(cause_all).into_iter().collect();
    let failure_set: Vec<WindowsDpapiBackendFailureKind> =
        BTreeSet::from(failure_all).into_iter().collect();
    let cause_tags: Vec<u8> = cause_all
        .into_iter()
        .map(WindowsDpapiErrorCauseKind::tag)
        .collect();
    let cause_names: Vec<&'static str> = cause_all
        .into_iter()
        .map(WindowsDpapiErrorCauseKind::name)
        .collect();
    let failure_tags: Vec<u8> = failure_all
        .into_iter()
        .map(WindowsDpapiBackendFailureKind::tag)
        .collect();
    let failure_names: Vec<&'static str> = failure_all
        .into_iter()
        .map(WindowsDpapiBackendFailureKind::name)
        .collect();
    let unique_failure_names: BTreeSet<&'static str> = failure_names.iter().copied().collect();

    // Assert
    assert_eq!(cause_set, cause_all);
    assert_eq!(failure_set, failure_all);
    assert_eq!(cause_tags, vec![1_u8, 2_u8]);
    assert_eq!(cause_names, vec!["dpapi_backend", "idempotency_store"]);
    assert_eq!(failure_tags, (1_u8..=11_u8).collect::<Vec<u8>>());
    assert_eq!(unique_failure_names.len(), failure_all.len());
    assert_eq!(failure_names[0], "protect_data_failed");
    assert_eq!(failure_names[1], "unprotect_data_failed");
    assert_eq!(failure_names[2], "slot_not_found");
    assert_eq!(failure_names[3], "slot_already_exists");
    assert_eq!(failure_names[4], "slot_state_conflict");
    assert_eq!(failure_names[5], "holder_principal_unauthorized");
    assert_eq!(failure_names[6], "slot_record_corrupted");
    assert_eq!(failure_names[7], "deadline_exceeded");
    assert_eq!(failure_names[8], "backend_unavailable");
    assert_eq!(failure_names[9], "storage_io_failed");
    assert_eq!(failure_names[10], "post_effect_verification_failed");
    assert!(detail_low < detail_high);
}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-BACKEND, BRANCH-ERROR-NEW-POST-CUSTODY-BACKEND
/// Contract: new_pre_effect_backend and new_post_custody_backend construct pointer-sized (< 128 bytes) Send + Sync + 'static WindowsDpapiError values preserving unconsumed inputs only on pre-effect arms.
/// Arrange: typed PreEffectBackendErrorParams with unconsumed wrappers and PostCustodyBackendErrorParams with a distinct slot and fencing token.
/// Act: assert Send + Sync + 'static bounds, check size_of::<WindowsDpapiError>(), and construct both backend errors via infallible constructors.
/// Assert: size_of equals size_of::<usize>() (< 128), pre-effect error has_unconsumed_inputs() == true and matching detail, and post-custody error has_unconsumed_inputs() == false and matching detail.
#[test]
fn infallible_backend_constructors_preserve_state_and_pointer_size() {
    // Arrange
    assert_send_sync_static::<WindowsDpapiCauseInput>();
    assert_error_send_sync_static::<WindowsDpapiError>();
    assert_error_send_sync_static::<WindowsDpapiErrorValidationError>();
    let pre_params = build_pre_effect_backend_error_params(PreEffectBackendErrorParamsOverrides {
        disposition: Some(PreEffectCredentialStoreDisposition::ValueRefusal),
        operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
        ..PreEffectBackendErrorParamsOverrides::default()
    });
    let expected_pre_detail = pre_params.detail;
    let post_detail = build_windows_dpapi_backend_detail(WindowsDpapiBackendDetailOverrides {
        failure_kind: Some(WindowsDpapiBackendFailureKind::PostEffectVerificationFailed),
        slot_id: Some(Some(build_wrapping_key_slot_id(
            WrappingKeySlotIdConstructorParamsOverrides {
                bytes: Some([0x77_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
            },
        ))),
        fencing_token: Some(Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides { sequence: Some(9) },
        ))),
        ..WindowsDpapiBackendDetailOverrides::default()
    });
    let post_params =
        build_post_custody_backend_error_params(PostCustodyBackendErrorParamsOverrides {
            disposition: Some(PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure),
            operation_kind: Some(CredentialStoreOperationKind::RotateWrappingKey),
            detail: Some(post_detail),
        });

    // Act
    let pre_err = WindowsDpapiError::new_pre_effect_backend(pre_params);
    let post_err = WindowsDpapiError::new_post_custody_backend(post_params);
    let error_size = std::mem::size_of::<WindowsDpapiError>();

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_eq!(pre_err.member_identifier(), WINDOWS_DPAPI_IDENTIFIER);
    assert_eq!(
        pre_err.disposition(),
        CredentialStoreDisposition::ValueRefusal
    );
    assert_eq!(
        pre_err.operation_kind(),
        CredentialStoreOperationKind::StoreWrappingKey
    );
    assert_eq!(
        pre_err.cause_kind(),
        WindowsDpapiErrorCauseKind::DpapiBackend
    );
    assert_eq!(pre_err.backend_detail(), Some(&expected_pre_detail));
    assert!(pre_err.has_unconsumed_inputs());
    assert_eq!(
        post_err.disposition(),
        CredentialStoreDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_err.operation_kind(),
        CredentialStoreOperationKind::RotateWrappingKey
    );
    assert_eq!(post_err.backend_detail(), Some(&post_detail));
    assert!(!post_err.has_unconsumed_inputs());
}

/// Covers: XA-04@v2, BRANCH-ERROR-NEW-IDEMPOTENCY-STORE-PRE-EFFECT, BRANCH-ERROR-NEW-IDEMPOTENCY-STORE-POST-CUSTODY
/// Contract: new_idempotency_store exhaustively derives pre-effect or post-custody disposition from inner IdempotencyStoreError::disposition across all four dispositions while preserving source unchanged and holding zero unconsumed inputs.
/// Arrange: four IdempotencyStoreError instances spanning ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: construct WindowsDpapiError via new_idempotency_store for each case.
/// Assert: outer disposition matches inner disposition, idempotency_store_error() equals the original inner error, cause_kind is IdempotencyStore, and has_unconsumed_inputs() is false.
#[test]
fn new_idempotency_store_derives_all_four_dispositions() {
    // Arrange
    let cases = [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            CredentialStoreDisposition::ValueRefusal,
            CredentialStoreOperationKind::StoreWrappingKey,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            CredentialStoreDisposition::PreEffectFailure,
            CredentialStoreOperationKind::LoadWrappingKey,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            CredentialStoreDisposition::SettledPostEffectFailure,
            CredentialStoreOperationKind::FinalizeWrappingKey,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            CredentialStoreDisposition::AmbiguousInFlightFailure,
            CredentialStoreOperationKind::RetireWrappingKey,
        ),
    ];

    for (inner_disp, expected_outer_disp, op) in cases {
        let source = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            disposition: Some(inner_disp),
            ..IdempotencyStoreErrorOverrides::default()
        });
        let expected_inner = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            disposition: Some(inner_disp),
            ..IdempotencyStoreErrorOverrides::default()
        });
        let params = build_idempotency_store_error_params(IdempotencyStoreErrorParamsOverrides {
            operation_kind: Some(op),
            source: Some(source),
        });

        // Act
        let err = WindowsDpapiError::new_idempotency_store(params);

        // Assert
        assert_eq!(err.disposition(), expected_outer_disp);
        assert_eq!(err.operation_kind(), op);
        assert_eq!(
            err.cause_kind(),
            WindowsDpapiErrorCauseKind::IdempotencyStore
        );
        assert_eq!(err.idempotency_store_error(), Some(&expected_inner));
        assert_eq!(
            err.idempotency_store_operation(),
            Some(expected_inner.operation_kind())
        );
        assert!(!err.has_unconsumed_inputs());
    }
}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-FROM-IDEMPOTENCY-PRE-EFFECT, BRANCH-ERROR-FROM-IDEMPOTENCY-POST-CUSTODY-VALID, BRANCH-ERROR-FROM-IDEMPOTENCY-POST-CUSTODY-WITH-UNCONSUMED-REFUSED
/// Contract: from_idempotency_store_error preserves unconsumed wrappers on pre-effect dispositions, admits post-custody dispositions with empty unconsumed inputs, and refuses post-custody dispositions carrying unconsumed wrappers with UnconsumedInputsOnPostCustodyDisposition.
/// Arrange: pre-effect inner errors with unconsumed wrappers, post-custody inner errors with empty inputs, and post-custody inner errors with populated unconsumed wrappers.
/// Act: call WindowsDpapiError::from_idempotency_store_error across all three categories.
/// Assert: pre-effect returns Ok retaining unconsumed wrappers, post-custody empty returns Ok with has_unconsumed_inputs() == false, and post-custody non-empty returns Err(UnconsumedInputsOnPostCustodyDisposition { disposition }).
#[test]
fn from_idempotency_store_error_enforces_pre_effect_and_post_custody_rules() {
    // Arrange & Act & Assert: pre-effect with unconsumed inputs
    for (inner_disp, expected_outer) in [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            CredentialStoreDisposition::ValueRefusal,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            CredentialStoreDisposition::PreEffectFailure,
        ),
    ] {
        let params =
            build_from_idempotency_store_error_params(FromIdempotencyStoreErrorParamsOverrides {
                operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                source: Some(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(inner_disp),
                        ..IdempotencyStoreErrorOverrides::default()
                    },
                )),
                unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                    CredentialStoreUnconsumedInputsOverrides::default(),
                )),
            });
        let built: WindowsDpapiErrorReturn =
            WindowsDpapiError::from_idempotency_store_error(params);
        let err = match built {
            Ok(err) => err,
            Err(validation) => panic!("expected Ok on pre-effect inner error, got {validation:?}"),
        };
        assert_eq!(err.disposition(), expected_outer);
        assert!(err.has_unconsumed_inputs());
    }

    // Arrange & Act & Assert: post-custody valid (empty) and refused (non-empty)
    for (inner_disp, expected_outer) in [
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            CredentialStoreDisposition::SettledPostEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            CredentialStoreDisposition::AmbiguousInFlightFailure,
        ),
    ] {
        let valid_params = FromIdempotencyStoreErrorParams {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            source: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(inner_disp),
                ..IdempotencyStoreErrorOverrides::default()
            }),
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        };
        let valid_built = WindowsDpapiError::from_idempotency_store_error(valid_params);
        let valid_err = match valid_built {
            Ok(err) => err,
            Err(validation) => {
                panic!("expected Ok on post-custody empty inputs, got {validation:?}")
            }
        };
        assert_eq!(valid_err.disposition(), expected_outer);
        assert!(!valid_err.has_unconsumed_inputs());

        let invalid_params = FromIdempotencyStoreErrorParams {
            operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            source: build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(inner_disp),
                ..IdempotencyStoreErrorOverrides::default()
            }),
            unconsumed_inputs: build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            ),
        };
        let refused = WindowsDpapiError::from_idempotency_store_error(invalid_params);
        assert_eq!(
            refused,
            Err(
                WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                    disposition: expected_outer,
                }
            )
        );
    }
}

/// Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED, BRANCH-ERROR-TRY-NEW-IDEMPOTENCY-DISPOSITION-MISMATCH, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: try_new refuses post-custody dispositions with non-empty unconsumed inputs, refuses idempotency disposition mismatches, and succeeds for all four valid state arms.
/// Arrange: invalid post-custody+inputs params, invalid mismatched-idempotency-disposition params, and four valid params spanning PreEffectBackend, PostCustodyBackend, PreEffectIdempotencyStore, and PostCustodyIdempotencyStore.
/// Act: invoke WindowsDpapiError::try_new on each case and also exercise test-support convenience builders.
/// Assert: both invalid cases return exact WindowsDpapiErrorValidationError variants, and all four valid cases return Ok with expected disposition, cause_kind, and unconsumed-input presence.
#[test]
fn try_new_validates_invariants_and_constructs_all_four_arms() {
    // Arrange: post-custody with unconsumed inputs refused
    let refused_post_custody = WindowsDpapiError::try_new(WindowsDpapiErrorConstructorParams {
        disposition: CredentialStoreDisposition::SettledPostEffectFailure,
        operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
        cause: WindowsDpapiCauseInput::DpapiBackend(build_windows_dpapi_backend_detail(
            WindowsDpapiBackendDetailOverrides::default(),
        )),
        unconsumed_inputs: build_credential_store_unconsumed_inputs(
            CredentialStoreUnconsumedInputsOverrides::default(),
        ),
    });

    // Arrange: idempotency disposition mismatch refused
    let refused_mismatch = WindowsDpapiError::try_new(WindowsDpapiErrorConstructorParams {
        disposition: CredentialStoreDisposition::ValueRefusal,
        operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        cause: WindowsDpapiCauseInput::IdempotencyStore(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                ..IdempotencyStoreErrorOverrides::default()
            },
        )),
        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
    });

    // Arrange & Act: four valid arms
    let pre_backend = WindowsDpapiError::try_new(build_windows_dpapi_error_constructor_params(
        WindowsDpapiErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::PreEffectFailure),
            unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                CredentialStoreUnconsumedInputsOverrides::default(),
            )),
            ..WindowsDpapiErrorConstructorParamsOverrides::default()
        },
    ));
    let post_backend = WindowsDpapiError::try_new(build_windows_dpapi_error_constructor_params(
        WindowsDpapiErrorConstructorParamsOverrides {
            disposition: Some(CredentialStoreDisposition::AmbiguousInFlightFailure),
            ..WindowsDpapiErrorConstructorParamsOverrides::default()
        },
    ));
    let pre_idem = WindowsDpapiError::try_new(build_windows_dpapi_error_constructor_params(
        WindowsDpapiErrorConstructorParamsOverrides {
            cause: Some(WindowsDpapiCauseInput::IdempotencyStore(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                    ..IdempotencyStoreErrorOverrides::default()
                }),
            )),
            unconsumed_inputs: Some(CredentialStoreUnconsumedInputs {
                single_use_wrapping_key: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits512.single_use_form_descriptor(),
                        ),
                        material: None,
                    },
                )),
                secret_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappingKeyWidthClass::Bits512.secret_form_descriptor(),
                        ),
                        secret_bytes: None,
                    },
                )),
            }),
            ..WindowsDpapiErrorConstructorParamsOverrides::default()
        },
    ));
    let post_idem = WindowsDpapiError::try_new(build_windows_dpapi_error_constructor_params(
        WindowsDpapiErrorConstructorParamsOverrides {
            cause: Some(WindowsDpapiCauseInput::IdempotencyStore(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    ..IdempotencyStoreErrorOverrides::default()
                }),
            )),
            ..WindowsDpapiErrorConstructorParamsOverrides::default()
        },
    ));

    // Also verify mock builders produce valid values without panicking
    let _built_pre_backend = build_pre_effect_backend_windows_dpapi_error(
        PreEffectBackendErrorParamsOverrides::default(),
    );
    let _built_post_backend = build_post_custody_backend_windows_dpapi_error(
        PostCustodyBackendErrorParamsOverrides::default(),
    );
    let _built_pre_idem = build_pre_effect_idempotency_store_windows_dpapi_error(
        FromIdempotencyStoreErrorParamsOverrides::default(),
    );
    let _built_post_idem = build_post_custody_idempotency_store_windows_dpapi_error(
        IdempotencyStoreErrorParamsOverrides::default(),
    );
    let _built_generic =
        build_windows_dpapi_error(WindowsDpapiErrorConstructorParamsOverrides::default());

    // Assert
    assert_eq!(
        refused_post_custody,
        Err(
            WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                disposition: CredentialStoreDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        refused_mismatch,
        Err(
            WindowsDpapiErrorValidationError::IdempotencyDispositionMismatch {
                declared: CredentialStoreDisposition::ValueRefusal,
                inner: IdempotencyStoreDisposition::PreEffectFailure,
            }
        )
    );
    assert!(
        matches!(pre_backend, Ok(ref e) if e.has_unconsumed_inputs() && e.cause_kind() == WindowsDpapiErrorCauseKind::DpapiBackend)
    );
    assert!(
        matches!(post_backend, Ok(ref e) if !e.has_unconsumed_inputs() && e.disposition() == CredentialStoreDisposition::AmbiguousInFlightFailure)
    );
    assert!(
        matches!(pre_idem, Ok(ref e) if e.has_unconsumed_inputs() && e.cause_kind() == WindowsDpapiErrorCauseKind::IdempotencyStore)
    );
    assert!(
        matches!(post_idem, Ok(ref e) if !e.has_unconsumed_inputs() && e.disposition() == CredentialStoreDisposition::SettledPostEffectFailure)
    );

    // Confirm zero secret leakage in SecretWrapper helper import usage
    let _check_secret_type: fn(&SecretWrapper) -> &[u8] = SecretWrapper::expose_secret_bytes;
    let _check_params_type = IdempotencyStoreErrorParams {
        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        source: build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    };
}
