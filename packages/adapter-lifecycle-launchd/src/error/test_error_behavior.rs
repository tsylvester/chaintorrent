//! Unit tests covering [`LaunchdLifecycleError`] projections, safe recovery actions, single-use extraction, `LifecycleError` conversion, equality, secret-free diagnostics, and `std::error::Error::source` in [`super`].

use std::error::Error as StdError;

use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationViewOverrides, LifecycleIdentifier,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_authorization_view,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleDisposition, LifecyclePreCustodyDisposition,
    LifecycleRecoveryAction,
};

use super::{
    LaunchdErrorConstructionError, LaunchdErrorConstructionErrorOverrides,
    LaunchdErrorConstructionReason, LaunchdErrorContextOverrides, LaunchdFailureKind,
    LaunchdLifecycleError, LaunchdLifecycleErrorCause, LaunchdLifecycleErrorOverrides,
    LaunchdLifecycleErrorPartsOverrides, LaunchdLifecycleErrorSpec,
    LaunchdLifecycleErrorVerifiedParams, LaunchdLocalFailureDetailOverrides,
    LaunchdLocalFailureKind, build_from_filesystem_error_params,
    build_from_idempotency_store_error_params, build_launchd_error_construction_error,
    build_launchd_error_context, build_launchd_lifecycle_error,
    build_launchd_lifecycle_error_constructor_params, build_launchd_lifecycle_error_parts,
    build_launchd_local_failure_detail,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn build_cause_for_kind(failure_kind: LaunchdFailureKind) -> LaunchdLifecycleErrorCause {
    match failure_kind {
        LaunchdFailureKind::PlistSerialization => LaunchdLifecycleErrorCause::Local(
            build_launchd_local_failure_detail(LaunchdLocalFailureDetailOverrides {
                kind: Some(LaunchdLocalFailureKind::PlistSerialization),
                ..Default::default()
            }),
        ),
        LaunchdFailureKind::SupervisorInvocation => LaunchdLifecycleErrorCause::Local(
            build_launchd_local_failure_detail(LaunchdLocalFailureDetailOverrides {
                kind: Some(LaunchdLocalFailureKind::SupervisorInvocation),
                ..Default::default()
            }),
        ),
        LaunchdFailureKind::PermissionDenied => LaunchdLifecycleErrorCause::Local(
            build_launchd_local_failure_detail(LaunchdLocalFailureDetailOverrides {
                kind: Some(LaunchdLocalFailureKind::PermissionDenied),
                ..Default::default()
            }),
        ),
        LaunchdFailureKind::UnitNotFound => LaunchdLifecycleErrorCause::Local(
            build_launchd_local_failure_detail(LaunchdLocalFailureDetailOverrides {
                kind: Some(LaunchdLocalFailureKind::UnitNotFound),
                ..Default::default()
            }),
        ),
        LaunchdFailureKind::LockContention => LaunchdLifecycleErrorCause::Local(
            build_launchd_local_failure_detail(LaunchdLocalFailureDetailOverrides {
                kind: Some(LaunchdLocalFailureKind::LockContention),
                ..Default::default()
            }),
        ),
        LaunchdFailureKind::SupervisorTimeout => LaunchdLifecycleErrorCause::Local(
            build_launchd_local_failure_detail(LaunchdLocalFailureDetailOverrides {
                kind: Some(LaunchdLocalFailureKind::SupervisorTimeout),
                ..Default::default()
            }),
        ),
        LaunchdFailureKind::FilesystemInner => LaunchdLifecycleErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        )),
        LaunchdFailureKind::IdempotencyStoreInner => {
            LaunchdLifecycleErrorCause::IdempotencyStore(Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )))
        }
    }
}

fn expected_recovery_action(
    disposition: LifecycleDisposition,
    failure_kind: LaunchdFailureKind,
) -> LifecycleRecoveryAction {
    match (disposition, failure_kind) {
        (_, LaunchdFailureKind::LockContention) => {
            LifecycleRecoveryAction::AwaitOrReconcileLiveLease
        }
        (_, LaunchdFailureKind::PlistSerialization | LaunchdFailureKind::UnitNotFound) => {
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
        }
        (LifecycleDisposition::ValueRefusal, _) => {
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
        }
        (LifecycleDisposition::PreEffectFailure, _) => {
            LifecycleRecoveryAction::RetryPreEffectLifecycleCall
        }
        (LifecycleDisposition::SettledPostEffectFailure, _) => {
            LifecycleRecoveryAction::InspectObservedServiceSettlement
        }
        (LifecycleDisposition::AmbiguousInFlightFailure, _) => {
            LifecycleRecoveryAction::AwaitOrReconcileLiveLease
        }
    }
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-PROJECTIONS-AND-RECOVERY-ACTION
/// Contract: LaunchdLifecycleError projects exact capability/member metadata and maps every (disposition, failure_kind) pair deterministically to its safe LifecycleRecoveryAction.
/// Arrange: all 4 LifecycleDisposition variants crossed with all 8 LaunchdFailureKind causes.
/// Act: build every (disposition, failure_kind) LaunchdLifecycleError and collect projections and recovery_action.
/// Assert: metadata matches Launchd/"lifecycle" and every (disposition, failure_kind) pair yields its documented safe LifecycleRecoveryAction.
#[test]
fn error_projections_and_exhaustive_recovery_action_matrix() {
    // Arrange
    let dispositions = [
        LifecycleDisposition::ValueRefusal,
        LifecycleDisposition::PreEffectFailure,
        LifecycleDisposition::SettledPostEffectFailure,
        LifecycleDisposition::AmbiguousInFlightFailure,
    ];
    let expected_context = build_launchd_error_context(LaunchdErrorContextOverrides::default());

    // Act
    let cases: Vec<(
        LifecycleDisposition,
        LaunchdFailureKind,
        LaunchdLifecycleError,
    )> = dispositions
        .iter()
        .copied()
        .flat_map(|disposition| {
            LaunchdFailureKind::ALL
                .iter()
                .copied()
                .map(move |failure_kind| {
                    let err = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
                        disposition: Some(disposition),
                        cause: Some(build_cause_for_kind(failure_kind)),
                        ..Default::default()
                    });
                    (disposition, failure_kind, err)
                })
        })
        .collect();

    // Assert
    for (disposition, failure_kind, err) in cases {
        assert_eq!(err.capability_name(), LIFECYCLE_CAPABILITY_NAME);
        assert_eq!(err.member_identifier(), LifecycleIdentifier::Launchd);
        assert_eq!(err.disposition(), disposition);
        assert_eq!(err.failure_kind(), failure_kind);
        assert_eq!(err.context(), &expected_context);
        assert_eq!(err.cause().failure_kind(), failure_kind);
        assert_eq!(
            err.recovery_action(),
            expected_recovery_action(disposition, failure_kind)
        );
        if let Some(auth) = err.unconsumed_authorization() {
            assert_eq!(
                err.unconsumed_authorization_form(),
                Some(auth.form_descriptor())
            );
        }
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-EXTRACT-UNCONSUMED-AUTHORIZATION
/// Contract: into_unconsumed_authorization and into_parts move unconsumed authorization out by value without consuming single-use custody.
/// Arrange: two pre-custody LaunchdLifecycleError instances carrying default single-use authorizations.
/// Act: consume one via into_unconsumed_authorization and the other via into_parts.
/// Assert: both yield the exact expected SingleUseLifecycleAuthorizationProduct and LaunchdLifecycleErrorParts.
#[test]
fn error_consuming_extractors_move_unconsumed_authorization_intact() {
    // Arrange
    let err_for_auth = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides::default());
    let err_for_parts = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides::default());
    let expected_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let expected_parts =
        build_launchd_lifecycle_error_parts(LaunchdLifecycleErrorPartsOverrides::default());

    // Act
    let extracted_auth = err_for_auth.into_unconsumed_authorization();
    let extracted_parts = err_for_parts.into_parts();

    // Assert
    assert_eq!(extracted_auth, Some(expected_auth));
    assert_eq!(extracted_parts, expected_parts);
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY
/// Contract: into_lifecycle_error on pre-custody LaunchdLifecycleError hoists unconsumed_authorization into LifecycleError while boxing authorization-stripped LaunchdLifecycleError as downcastable member source.
/// Arrange: pre-custody LaunchdLifecycleError carrying an inner FilesystemError and an unconsumed single-use authorization.
/// Act: call into_lifecycle_error, downcast member source, and extract unconsumed authorization from LifecycleError.
/// Assert: downcast_member_source::<LaunchdLifecycleError>() equals the authorization-stripped expected member error with inner FilesystemError intact, and into_unconsumed_authorization() recovers the moved authorization.
#[test]
fn into_lifecycle_error_pre_custody_hoists_authorization_and_preserves_member_source() {
    // Arrange
    let inner_fs = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        ..Default::default()
    });
    let err = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        disposition: Some(LifecycleDisposition::PreEffectFailure),
        cause: Some(LaunchdLifecycleErrorCause::Filesystem(Box::new(inner_fs))),
        ..Default::default()
    });
    let expected_stripped = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        disposition: Some(LifecycleDisposition::PreEffectFailure),
        cause: Some(LaunchdLifecycleErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                ..Default::default()
            }),
        ))),
        unconsumed_authorization: Some(None),
        ..Default::default()
    });
    let expected_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );

    // Act
    let lifecycle_err = err.into_lifecycle_error();
    let downcasted = lifecycle_err.downcast_member_source::<LaunchdLifecycleError>();

    // Assert
    assert_eq!(
        lifecycle_err.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert!(lifecycle_err.has_unconsumed_authorization());
    assert_eq!(downcasted, Some(&expected_stripped));
    assert_eq!(
        lifecycle_err.into_unconsumed_authorization(),
        Some(expected_auth)
    );
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY
/// Contract: into_lifecycle_error on post-custody LaunchdLifecycleError boxes self unchanged as downcastable member source with zero unconsumed authorization.
/// Arrange: AmbiguousInFlightFailure LaunchdLifecycleError with local cause.
/// Act: call into_lifecycle_error and downcast member source.
/// Assert: LifecycleError has post-custody disposition, has_unconsumed_authorization is false, and downcast_member_source::<LaunchdLifecycleError>() equals the original member error.
#[test]
fn into_lifecycle_error_post_custody_preserves_member_source_without_authorization() {
    // Arrange
    let err = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    });
    let expected_member = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    });

    // Act
    let lifecycle_err = err.into_lifecycle_error();
    let downcasted = lifecycle_err.downcast_member_source::<LaunchdLifecycleError>();

    // Assert
    assert_eq!(
        lifecycle_err.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!lifecycle_err.has_unconsumed_authorization());
    assert_eq!(downcasted, Some(&expected_member));
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: LaunchdLifecycleError and test-support params/parts/construction-error implement equality over disposition, context, cause, and constant-time single-use authorization content.
/// Arrange: identical pairs and pairs differing only in single-use confirmation nonce bytes.
/// Act: compare equal and unequal instances via PartialEq.
/// Assert: identical instances are equal while instances differing in authorization nonce are unequal.
#[test]
fn outer_equality_compares_all_fields_and_constant_time_authorization() {
    // Arrange
    let err_a = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides::default());
    let err_b = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides::default());
    let distinct_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some([0xEE_u8; 32]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let err_distinct_nonce = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        unconsumed_authorization: Some(Some(distinct_auth)),
        ..Default::default()
    });
    let params_a = build_launchd_lifecycle_error_constructor_params(Default::default());
    let params_b = build_launchd_lifecycle_error_constructor_params(Default::default());
    let fs_params_a = build_from_filesystem_error_params(Default::default());
    let fs_params_b = build_from_filesystem_error_params(Default::default());
    let store_params_a = build_from_idempotency_store_error_params(Default::default());
    let store_params_b = build_from_idempotency_store_error_params(Default::default());

    // Act
    let same_errors = err_a == err_b;
    let different_nonce = err_a != err_distinct_nonce;

    // Assert
    assert!(same_errors);
    assert!(different_nonce);
    assert_eq!(params_a, params_b);
    assert_eq!(fs_params_a, fs_params_b);
    assert_eq!(store_params_a, store_params_b);
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display format canonical XA-04 identifiers and closed authorization form descriptors without leaking raw single-use nonce bytes.
/// Arrange: LaunchdLifecycleError and LaunchdErrorConstructionError carrying a single-use authorization with a distinctive ASCII nonce marker.
/// Act: format Debug and Display on both errors and Debug on params/parts.
/// Assert: Display contains canonical capability=lifecycle, member=launchd, disposition, failure_kind, context, form descriptor, and recovery_action; neither Debug nor Display contains the raw nonce marker.
#[test]
fn debug_and_display_render_canonical_xa04_descriptors_without_nonce_bytes() {
    // Arrange
    let marker_nonce: [u8; 32] = *b"SECRET_NONCE_MARKER_DO_NOT_LEAK!";
    let auth_for_err = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some(marker_nonce),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let auth_for_construction = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some(marker_nonce),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let err = LaunchdLifecycleError::new(LaunchdLifecycleErrorVerifiedParams {
        spec: LaunchdLifecycleErrorSpec::PreCustody {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            context: build_launchd_error_context(LaunchdErrorContextOverrides::default()),
            cause: LaunchdLifecycleErrorCause::Local(build_launchd_local_failure_detail(
                LaunchdLocalFailureDetailOverrides::default(),
            )),
            unconsumed_authorization: Some(auth_for_err),
        },
    });
    let construction_err =
        build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
            unconsumed_authorization: Some(Some(auth_for_construction)),
            ..Default::default()
        });
    let params = build_launchd_lifecycle_error_constructor_params(Default::default());
    let parts = build_launchd_lifecycle_error_parts(Default::default());

    // Act
    let err_debug = format!("{err:?}");
    let err_display = format!("{err}");
    let construction_debug = format!("{construction_err:?}");
    let construction_display = format!("{construction_err}");
    let params_debug = format!("{params:?}");
    let parts_debug = format!("{parts:?}");

    // Assert
    assert!(err_display.contains("capability=lifecycle"));
    assert!(err_display.contains("member=launchd"));
    assert!(err_display.contains("disposition=pre_effect_failure"));
    assert!(err_display.contains("failure_kind=supervisor_invocation"));
    assert!(err_display.contains("recovery_action=retry_pre_effect_lifecycle_call"));
    assert!(err_display.contains("presence_confirmed_mutation"));
    assert!(!err_debug.contains("SECRET_NONCE_MARKER"));
    assert!(!err_display.contains("SECRET_NONCE_MARKER"));
    assert!(!construction_debug.contains("SECRET_NONCE_MARKER"));
    assert!(!construction_display.contains("SECRET_NONCE_MARKER"));
    assert!(params_debug.contains("unconsumed_authorization_form"));
    assert!(parts_debug.contains("unconsumed_authorization_form"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-STD-SOURCE-CHAIN
/// Contract: Error::source returns None on Local, Some(&FilesystemError) on Filesystem, Some(&IdempotencyStoreError) on IdempotencyStore, and Some(&reason) on LaunchdErrorConstructionError; all error types are Send + Sync + 'static.
/// Arrange: Local, Filesystem, and IdempotencyStore LaunchdLifecycleError instances plus LaunchdErrorConstructionError.
/// Act: inspect std::error::Error::source and verify Send + Sync + 'static bounds.
/// Assert: Local source is None; Filesystem and IdempotencyStore sources downcast to their exact inner family errors; construction error source downcasts to LaunchdErrorConstructionReason.
#[test]
fn std_error_source_chain_and_thread_safety_bounds() {
    // Arrange
    assert_send_sync_static::<LaunchdLifecycleError>();
    assert_send_sync_static::<LaunchdLifecycleErrorCause>();
    assert_send_sync_static::<LaunchdErrorConstructionError>();
    assert_send_sync_static::<LaunchdErrorConstructionReason>();
    let local_err = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides::default());
    let fs_err = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        cause: Some(LaunchdLifecycleErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides::default()),
        ))),
        ..Default::default()
    });
    let store_err = build_launchd_lifecycle_error(LaunchdLifecycleErrorOverrides {
        cause: Some(LaunchdLifecycleErrorCause::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
        ))),
        ..Default::default()
    });
    let construction_err = build_launchd_error_construction_error(Default::default());
    let expected_fs = build_filesystem_error(FilesystemErrorOverrides::default());
    let expected_store = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());

    // Act
    let local_source = StdError::source(&local_err);
    let fs_source = StdError::source(&fs_err)
        .and_then(|src| src.downcast_ref::<filesystem_port::error::FilesystemError>());
    let store_source = StdError::source(&store_err)
        .and_then(|src| src.downcast_ref::<idempotency_store_port::error::IdempotencyStoreError>());
    let construction_source = StdError::source(&construction_err)
        .and_then(|src| src.downcast_ref::<LaunchdErrorConstructionReason>());

    // Assert
    assert!(local_source.is_none());
    assert_eq!(fs_source, Some(&expected_fs));
    assert_eq!(store_source, Some(&expected_store));
    assert_eq!(construction_source, Some(&construction_err.reason()));
}
