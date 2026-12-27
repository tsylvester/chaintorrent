//! Unit tests for [`WindowsServiceLifecycleError`] projections, crash-repetition alignment, single-use extraction/splitting, `into_lifecycle_error`, equality, secret-free `Debug`/`Display`, `std::error::Error::source`, and `mock` builders.

use std::error::Error;

use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationViewOverrides, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleOperationKind, LifecyclePrivilegeScope,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_authorization_view,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use super::{
    WindowsServiceErrorCause, WindowsServiceErrorCauseKind, WindowsServiceErrorConstructionReason,
    WindowsServiceLifecycleError, WindowsServiceLifecycleErrorConstructionErrorOverrides,
    WindowsServiceLifecycleErrorConstructionPartsOverrides,
    WindowsServiceLifecycleErrorConstructorParamsOverrides, WindowsServiceLifecycleErrorOverrides,
    WindowsServiceLifecycleErrorSpec, WindowsServiceLifecycleErrorSplitOverrides,
    WindowsServiceLifecycleErrorVerifiedParams,
    WindowsServiceLifecycleErrorVerifiedParamsOverrides, WindowsServiceSupervisorFailureKind,
    build_windows_service_lifecycle_error,
    build_windows_service_lifecycle_error_construction_error,
    build_windows_service_lifecycle_error_construction_parts,
    build_windows_service_lifecycle_error_constructor_params,
    build_windows_service_lifecycle_error_split,
    build_windows_service_lifecycle_error_verified_params,
};

fn build_auth_with_nonce(byte: u8) -> SingleUseLifecycleAuthorizationProduct {
    let view = build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides {
        confirmation_nonce: Some([byte; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
        ..Default::default()
    });
    build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            form_descriptor: Some(view.form_descriptor()),
            view: Some(view),
        },
    )
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-PROJECTIONS-AND-INNER-ACCESS
/// Contract: WindowsServiceLifecycleError projections bind fixed WindowsService/Windows/SystemElevated invariants and align operation_may_repeat_after_crash with WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS.
/// Arrange: all twelve LifecycleOperationKind::ALL variants and the three crash-repeating primary mutations (StartService, StopService, RestartService).
/// Act: build a supervisor error for each operation and invoke all non-consuming projection accessors.
/// Assert: member/platform/privilege/operation/crash-repetition, supervisor cause accessors, inner-error None accessors, and unconsumed authorization accessors all match.
#[test]
fn projections_and_crash_repetition_match_windows_service_declaration() {
    // Arrange
    let repeating = [
        LifecycleOperationKind::StartService,
        LifecycleOperationKind::StopService,
        LifecycleOperationKind::RestartService,
    ];

    // Act & Assert
    for op in LifecycleOperationKind::ALL {
        let error = build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
            operation: Some(op),
            ..Default::default()
        });
        assert_eq!(
            error.member_identifier(),
            LifecycleIdentifier::WindowsService
        );
        assert_eq!(error.host_platform(), LifecycleHostPlatform::Windows);
        assert_eq!(
            error.privilege_scope(),
            LifecyclePrivilegeScope::SystemElevated
        );
        assert_eq!(error.operation(), op);
        assert_eq!(
            error.operation_may_repeat_after_crash(),
            repeating.contains(&op)
        );
        assert_eq!(error.cause_kind(), WindowsServiceErrorCauseKind::Supervisor);
        assert_eq!(
            error.supervisor_failure_kind(),
            Some(WindowsServiceSupervisorFailureKind::ScmAccessDenied)
        );
        assert_eq!(error.win32_status_code(), Some(5));
        assert!(error.filesystem_error().is_none());
        assert!(error.idempotency_store_error().is_none());
        assert!(error.has_unconsumed_authorization());
        assert!(error.unconsumed_authorization_form().is_some());
        assert!(error.unconsumed_authorization().is_some());
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-EXTRACT-AND-SPLIT-AUTHORIZATION
/// Contract: into_unconsumed_authorization and split_unconsumed_authorization move unconsumed single-use lifecycle authorizations out intact while clearing the outer error on split.
/// Arrange: two pre-custody WindowsServiceLifecycleError instances carrying distinct nonces 0x55 and 0x66.
/// Act: extract via into_unconsumed_authorization and split via split_unconsumed_authorization.
/// Assert: extracted authorization equals nonce 0x55, and split clears outer authorization while preserving RestartService and nonce 0x66.
#[test]
fn extract_and_split_unconsumed_authorization_preserve_move_only_custody() {
    // Arrange
    let auth = build_auth_with_nonce(0x55);
    let err_for_extract =
        build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
            unconsumed_authorization: Some(Some(auth)),
            ..Default::default()
        });
    let err_for_split =
        build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
            operation: Some(LifecycleOperationKind::RestartService),
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0x66))),
            ..Default::default()
        });

    // Act
    let extracted = err_for_extract.into_unconsumed_authorization();
    let split = err_for_split.split_unconsumed_authorization();

    // Assert
    assert_eq!(extracted, Some(build_auth_with_nonce(0x55)));
    assert!(
        !split
            .error_without_authorization
            .has_unconsumed_authorization()
    );
    assert_eq!(
        split.error_without_authorization.operation(),
        LifecycleOperationKind::RestartService
    );
    assert_eq!(
        split.unconsumed_authorization,
        Some(build_auth_with_nonce(0x66))
    );
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-PRE-CUSTODY, BRANCH-ERROR-INTO-LIFECYCLE-ERROR-POST-CUSTODY, BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE, BRANCH-ERROR-STD-SOURCE-INNER-DELEGATE
/// Contract: into_lifecycle_error lifts pre-custody authorization onto LifecycleError while preserving downcast_member_source and Error::source chaining across filesystem, idempotency-store, and supervisor arms.
/// Arrange: pre-custody inner filesystem error with nonce 0x77, post-custody inner idempotency-store error, and post-custody supervisor error.
/// Act: inspect Error::source on each member error and convert all three via into_lifecycle_error().
/// Assert: inner filesystem/idempotency errors expose Some(source), supervisor exposes None, downcast_member_source recovers &WindowsServiceLifecycleError, and pre-custody authorization moves intact onto LifecycleError.
#[test]
fn into_lifecycle_error_lifts_pre_custody_auth_and_preserves_downcasting_and_sources() {
    // Arrange
    let pre_fs = build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
        operation: Some(LifecycleOperationKind::AcquireLock),
        disposition: Some(LifecycleDisposition::PreEffectFailure),
        cause: Some(WindowsServiceErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                ..Default::default()
            }),
        ))),
        unconsumed_authorization: Some(Some(build_auth_with_nonce(0x77))),
    });
    let post_store =
        WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
            spec: WindowsServiceLifecycleErrorSpec::InnerIdempotencyStore {
                operation: LifecycleOperationKind::FinalizeService,
                source: Box::new(build_idempotency_store_error(
                    IdempotencyStoreErrorOverrides {
                        disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                        ..Default::default()
                    },
                )),
            },
        });
    let post_supervisor =
        WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
            spec: WindowsServiceLifecycleErrorSpec::PostCustodySupervisor {
                operation: LifecycleOperationKind::StopService,
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                failure_kind: WindowsServiceSupervisorFailureKind::EventLogUnavailable,
                win32_status_code: Some(1502),
            },
        });

    // Act
    let pre_fs_has_source = pre_fs.source().is_some();
    let family_pre = pre_fs.into_lifecycle_error();
    let post_store_has_source = post_store.source().is_some();
    let family_post = post_store.into_lifecycle_error();
    let post_supervisor_has_no_source = post_supervisor.source().is_none();
    let family_sup = post_supervisor.into_lifecycle_error();

    // Assert
    assert!(pre_fs_has_source);
    assert_eq!(
        family_pre.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert!(family_pre.has_unconsumed_authorization());
    let downcast_pre = family_pre.downcast_member_source::<WindowsServiceLifecycleError>();
    assert!(downcast_pre.is_some());
    if let Some(member) = downcast_pre {
        assert!(!member.has_unconsumed_authorization());
        assert!(member.filesystem_error().is_some());
        assert!(member.source().is_some());
    }
    assert_eq!(
        family_pre.into_unconsumed_authorization(),
        Some(build_auth_with_nonce(0x77))
    );

    assert!(post_store_has_source);
    assert_eq!(
        family_post.disposition(),
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert!(!family_post.has_unconsumed_authorization());
    let downcast_post = family_post.downcast_member_source::<WindowsServiceLifecycleError>();
    assert!(downcast_post.is_some());
    if let Some(member) = downcast_post {
        assert!(member.idempotency_store_error().is_some());
        assert!(member.source().is_some());
    }

    assert!(post_supervisor_has_no_source);
    assert_eq!(
        family_sup.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!family_sup.has_unconsumed_authorization());
    assert!(
        family_sup
            .downcast_member_source::<WindowsServiceLifecycleError>()
            .is_some()
    );
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: WindowsServiceLifecycleError compares operation, disposition, cause, and authorization equality and emits secret-free Debug and Display output across Supervisor, Filesystem, and IdempotencyStore arms.
/// Arrange: matching and differing supervisor errors (nonces 0xAB and 0xCD), an inner filesystem error, and an inner idempotency-store error with None authorization.
/// Act: compare pairs via PartialEq and format Debug and Display strings across all three cause arms.
/// Assert: equal errors compare equal, differing nonces or cause arms compare unequal, and Debug/Display include canonical identifiers/descriptors without raw nonce bytes.
#[test]
fn outer_equality_and_secret_free_debug_and_display_hold_across_all_cause_arms() {
    // Arrange
    let lhs = build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
        unconsumed_authorization: Some(Some(build_auth_with_nonce(0xAB))),
        ..Default::default()
    });
    let rhs_same = build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
        unconsumed_authorization: Some(Some(build_auth_with_nonce(0xAB))),
        ..Default::default()
    });
    let rhs_diff_nonce =
        build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0xCD))),
            ..Default::default()
        });
    let rhs_fs = build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
        cause: Some(WindowsServiceErrorCause::Filesystem(Box::new(
            build_filesystem_error(FilesystemErrorOverrides {
                disposition: Some(FilesystemDisposition::PreEffectFailure),
                ..Default::default()
            }),
        ))),
        unconsumed_authorization: Some(Some(build_auth_with_nonce(0xAB))),
        ..Default::default()
    });
    let store_err = build_windows_service_lifecycle_error(WindowsServiceLifecycleErrorOverrides {
        cause: Some(WindowsServiceErrorCause::IdempotencyStore(Box::new(
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                ..Default::default()
            }),
        ))),
        unconsumed_authorization: Some(None),
        ..Default::default()
    });

    // Act
    let debug_text = format!("{lhs:?}");
    let display_text = lhs.to_string();
    let fs_display = rhs_fs.to_string();
    let store_display = store_err.to_string();

    // Assert
    assert_eq!(lhs, rhs_same);
    assert_ne!(lhs, rhs_diff_nonce);
    assert_ne!(lhs, rhs_fs);
    assert!(debug_text.contains("WindowsServiceLifecycleError"));
    assert!(debug_text.contains("unconsumed_authorization_form"));
    assert!(!debug_text.contains("171, 171, 171"));
    assert!(display_text.contains("member=windows_service"));
    assert!(display_text.contains("operation=start_service"));
    assert!(display_text.contains("disposition=pre_effect_failure"));
    assert!(display_text.contains("cause=supervisor(scm_access_denied,win32_status_code=5)"));
    assert!(display_text.contains("unconsumed_authorization=presence_confirmed_mutation:"));
    assert!(!display_text.contains("171"));
    assert!(fs_display.contains("cause=filesystem("));
    assert!(store_display.contains("cause=idempotency_store("));
    assert!(store_display.contains("unconsumed_authorization=none"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-TEST-SUPPORT-BUILDERS
/// Contract: all six test-support owned-object builders construct valid fixtures with deterministic defaults and field overrides without production Default bounds.
/// Arrange: default and customized *Overrides inputs for all six builders in mock.rs.
/// Act: invoke each builder and inspect resulting fields, equality, and descriptor-only Debug output.
/// Assert: all constructed fixtures satisfy their invariants and expose descriptor-only Debug formatting.
#[test]
fn test_support_builders_construct_valid_owned_fixtures_for_all_types() {
    // Arrange
    let parts_overrides = WindowsServiceLifecycleErrorConstructionPartsOverrides {
        reason: Some(
            WindowsServiceErrorConstructionReason::InnerFilesystemDispositionMismatch {
                expected: LifecycleDisposition::ValueRefusal,
                actual: LifecycleDisposition::PreEffectFailure,
            },
        ),
        ..Default::default()
    };
    let construction_err_overrides = WindowsServiceLifecycleErrorConstructionErrorOverrides {
        reason: Some(
            WindowsServiceErrorConstructionReason::InnerIdempotencyDispositionMismatch {
                expected: LifecycleDisposition::ValueRefusal,
                actual: LifecycleDisposition::AmbiguousInFlightFailure,
            },
        ),
        ..Default::default()
    };
    let custom_verified_overrides = WindowsServiceLifecycleErrorVerifiedParamsOverrides {
        spec: Some(WindowsServiceLifecycleErrorSpec::PreCustodySupervisor {
            operation: LifecycleOperationKind::RemoveService,
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            failure_kind: WindowsServiceSupervisorFailureKind::ServiceMarkedForDeletion,
            win32_status_code: Some(1072),
            unconsumed_authorization: None,
        }),
    };

    // Act
    let verified = build_windows_service_lifecycle_error_verified_params(
        WindowsServiceLifecycleErrorVerifiedParamsOverrides::default(),
    );
    let from_verified = WindowsServiceLifecycleError::new(verified);
    let params = build_windows_service_lifecycle_error_constructor_params(
        WindowsServiceLifecycleErrorConstructorParamsOverrides::default(),
    );
    let params_again = build_windows_service_lifecycle_error_constructor_params(
        WindowsServiceLifecycleErrorConstructorParamsOverrides::default(),
    );
    let split = build_windows_service_lifecycle_error_split(
        WindowsServiceLifecycleErrorSplitOverrides::default(),
    );
    let parts = build_windows_service_lifecycle_error_construction_parts(parts_overrides);
    let construction_err =
        build_windows_service_lifecycle_error_construction_error(construction_err_overrides);
    let custom_pre = WindowsServiceLifecycleError::new(
        build_windows_service_lifecycle_error_verified_params(custom_verified_overrides),
    );

    // Assert
    assert_eq!(
        from_verified.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert_eq!(params, params_again);
    assert!(format!("{params:?}").contains("unconsumed_authorization_form"));
    assert!(
        !split
            .error_without_authorization
            .has_unconsumed_authorization()
    );
    assert!(split.unconsumed_authorization.is_some());
    assert!(format!("{split:?}").contains("unconsumed_authorization_form"));
    assert_eq!(parts.cause.kind(), WindowsServiceErrorCauseKind::Filesystem);
    assert!(format!("{parts:?}").contains("unconsumed_authorization_form"));
    assert_eq!(
        construction_err.cause_kind(),
        WindowsServiceErrorCauseKind::IdempotencyStore
    );
    assert_eq!(custom_pre.win32_status_code(), Some(1072));
}
