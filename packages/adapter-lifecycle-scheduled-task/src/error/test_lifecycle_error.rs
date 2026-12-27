//! Unit tests for [`ScheduledTaskLifecycleError`] constructors, projections, single-use extraction/splitting, `into_lifecycle_error`, equality, secret-free diagnostics, and `std::error::Error::source` in [`super`].

use std::error::Error;

use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationViewOverrides, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationProduct, build_lifecycle_authorization_view,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use super::{
    ScheduledTaskErrorCause, ScheduledTaskErrorConstructionErrorPartsOverrides,
    ScheduledTaskErrorConstructorParams, ScheduledTaskErrorConstructorParamsOverrides,
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskFailureSourceKind,
    ScheduledTaskLifecycleError, ScheduledTaskLifecycleErrorParts,
    ScheduledTaskSupervisorFailureKind, build_scheduled_task_error_construction_error,
    build_scheduled_task_lifecycle_error,
};

fn build_auth_with_nonce(nonce_byte: u8) -> SingleUseLifecycleAuthorizationProduct {
    build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    confirmation_nonce: Some([nonce_byte; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                    ..LifecycleAuthorizationViewOverrides::default()
                },
            )),
            ..SingleUseLifecycleAuthorizationConstructorParamsOverrides::default()
        },
    )
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ERROR-NEW-VERIFIED, BRANCH-ERROR-PROJECTIONS
/// Contract: `ScheduledTaskLifecycleError::new` admits all six closed `ScheduledTaskErrorSpec` variants, seals pre-custody vs post-custody authorization invariants, and exposes fixed Windows Task Scheduler identity constants and typed cause projections.
/// Arrange: all six `ScheduledTaskErrorSpec` variants covering pre/post custody across `Supervisor`, `Filesystem`, and `IdempotencyStore`.
/// Act: construct each `ScheduledTaskLifecycleError` via `ScheduledTaskLifecycleError::new` and query its identity, cause, and authorization projections.
/// Assert: identity constants equal `ScheduledTask`/`Windows`/`UserPersistent`/`UserPrincipalSingleInstance`, dispositions/causes match each spec, and post-custody specs carry no unconsumed authorization.
#[test]
fn new_covers_all_six_verified_specs_and_seals_invariants() {
    // Arrange & Act
    let pre_sup = ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
        operation: LifecycleOperationKind::AcquireLock,
        spec: ScheduledTaskErrorSpec::PreCustodySupervisor {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            failure_kind: ScheduledTaskSupervisorFailureKind::LockContention,
            unconsumed_authorization: Some(build_auth_with_nonce(0x11)),
        },
    });
    // Assert
    assert_eq!(pre_sup.identifier(), LifecycleIdentifier::ScheduledTask);
    assert_eq!(pre_sup.host_platform(), LifecycleHostPlatform::Windows);
    assert_eq!(
        pre_sup.privilege_scope(),
        LifecyclePrivilegeScope::UserPersistent
    );
    assert_eq!(
        pre_sup.lock_scope(),
        LifecycleLockScope::UserPrincipalSingleInstance
    );
    assert_eq!(pre_sup.operation(), LifecycleOperationKind::AcquireLock);
    assert_eq!(pre_sup.disposition(), LifecycleDisposition::ValueRefusal);
    assert_eq!(
        pre_sup.source_kind(),
        ScheduledTaskFailureSourceKind::Supervisor
    );
    assert_eq!(
        pre_sup.cause(),
        &ScheduledTaskErrorCause::Supervisor {
            failure_kind: ScheduledTaskSupervisorFailureKind::LockContention,
        }
    );
    assert_eq!(
        pre_sup.supervisor_failure_kind(),
        Some(ScheduledTaskSupervisorFailureKind::LockContention)
    );
    assert!(pre_sup.has_unconsumed_authorization());
    assert!(pre_sup.unconsumed_authorization().is_some());
    assert!(pre_sup.unconsumed_authorization_form().is_some());

    let post_sup = ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
        operation: LifecycleOperationKind::StopService,
        spec: ScheduledTaskErrorSpec::PostCustodySupervisor {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            failure_kind: ScheduledTaskSupervisorFailureKind::PostEffectStateDivergence,
        },
    });
    assert_eq!(
        post_sup.disposition(),
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert!(!post_sup.has_unconsumed_authorization());
    assert!(post_sup.unconsumed_authorization_form().is_none());

    let pre_fs = ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
        operation: LifecycleOperationKind::InstallService,
        spec: ScheduledTaskErrorSpec::PreCustodyFilesystem {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            error: Box::new(build_filesystem_error(FilesystemErrorOverrides::default())),
            unconsumed_authorization: Some(build_auth_with_nonce(0x22)),
        },
    });
    assert_eq!(
        pre_fs.source_kind(),
        ScheduledTaskFailureSourceKind::Filesystem
    );
    assert!(pre_fs.filesystem_error().is_some());
    assert!(pre_fs.has_unconsumed_authorization());

    let post_fs = ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
        operation: LifecycleOperationKind::RemoveService,
        spec: ScheduledTaskErrorSpec::PostCustodyFilesystem {
            disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
            error: Box::new(build_filesystem_error(FilesystemErrorOverrides::default())),
        },
    });
    assert_eq!(
        post_fs.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(post_fs.filesystem_error().is_some());
    assert!(!post_fs.has_unconsumed_authorization());

    let pre_idem = ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
        operation: LifecycleOperationKind::EnableService,
        spec: ScheduledTaskErrorSpec::PreCustodyIdempotencyStore {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            error: Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )),
            unconsumed_authorization: None,
        },
    });
    assert_eq!(
        pre_idem.source_kind(),
        ScheduledTaskFailureSourceKind::IdempotencyStore
    );
    assert!(pre_idem.idempotency_store_error().is_some());
    assert!(!pre_idem.has_unconsumed_authorization());

    let post_idem = ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
        operation: LifecycleOperationKind::FinalizeService,
        spec: ScheduledTaskErrorSpec::PostCustodyIdempotencyStore {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            error: Box::new(build_idempotency_store_error(
                IdempotencyStoreErrorOverrides::default(),
            )),
        },
    });
    assert_eq!(
        post_idem.disposition(),
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert!(post_idem.idempotency_store_error().is_some());
    assert!(!post_idem.has_unconsumed_authorization());
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED, BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS
/// Contract: `ScheduledTaskLifecycleError::try_new` admits pre-custody errors and authorization-free post-custody errors, refuses post-custody dispositions paired with `Some(authorization)` returning `ScheduledTaskErrorConstructionError`, and preserves inner error sources, secret-free diagnostics, and move-only single-use custody.
/// Arrange: valid pre-custody and authorization-free post-custody constructor params, a post-custody `Filesystem` refusal with nonce `0x7C`, and a post-custody `Supervisor` refusal with nonce `0x44`.
/// Act: invoke `ScheduledTaskLifecycleError::try_new`, inspect accessors/source/`Debug`/`Display`, and extract via `into_unconsumed_authorization` and `into_parts`.
/// Assert: valid params return `Ok`, post-custody attachment returns `Err` with exact metadata, whole-error downcast `FilesystemError` equality, secret-free formatting omitting nonce `0x7C`/`124`, `None` source on `Supervisor`, and exact recovered single-use authorizations.
#[test]
fn try_new_admits_valid_inputs_and_refuses_post_custody_authorization_preserving_move_custody() {
    // Arrange & Act
    let admitted_pre = ScheduledTaskLifecycleError::try_new(ScheduledTaskErrorConstructorParams {
        operation: LifecycleOperationKind::InstallService,
        disposition: LifecycleDisposition::PreEffectFailure,
        cause: ScheduledTaskErrorCause::Supervisor {
            failure_kind: ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
        },
        unconsumed_authorization: Some(build_auth_with_nonce(0x33)),
    });
    // Assert
    assert!(admitted_pre.is_ok());

    let admitted_post_none =
        ScheduledTaskLifecycleError::try_new(ScheduledTaskErrorConstructorParams {
            operation: LifecycleOperationKind::StartService,
            disposition: LifecycleDisposition::AmbiguousInFlightFailure,
            cause: ScheduledTaskErrorCause::Supervisor {
                failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorDeadlineElapsed,
            },
            unconsumed_authorization: None,
        });
    assert!(admitted_post_none.is_ok());

    let auth = build_auth_with_nonce(0x7C);
    let expected_form = auth.form_descriptor();
    let expected_fs_err = build_filesystem_error(FilesystemErrorOverrides::default());
    let refused_result =
        ScheduledTaskLifecycleError::try_new(ScheduledTaskErrorConstructorParams {
            operation: LifecycleOperationKind::RestartService,
            disposition: LifecycleDisposition::SettledPostEffectFailure,
            cause: ScheduledTaskErrorCause::Filesystem(Box::new(build_filesystem_error(
                FilesystemErrorOverrides::default(),
            ))),
            unconsumed_authorization: Some(auth),
        });
    assert!(refused_result.is_err());
    if let Err(refused) = refused_result {
        assert_eq!(
            refused.post_custody_disposition(),
            LifecyclePostCustodyDisposition::SettledPostEffect
        );
        assert_eq!(refused.operation(), LifecycleOperationKind::RestartService);
        assert_eq!(
            refused.cause().source_kind(),
            ScheduledTaskFailureSourceKind::Filesystem
        );
        assert_eq!(refused.unconsumed_authorization_form(), expected_form);
        assert_eq!(
            refused
                .source()
                .and_then(|s| s.downcast_ref::<FilesystemError>()),
            Some(&expected_fs_err)
        );

        let debug_text = format!("{refused:?}");
        let display_text = refused.to_string();
        assert!(debug_text.contains("ScheduledTaskErrorConstructionError"));
        assert!(display_text.contains("settled_post_effect_failure"));
        assert!(display_text.contains("restart_service"));
        assert!(!debug_text.contains("124"));
        assert!(!display_text.contains("0x7c"));

        let recovered_auth = refused.into_unconsumed_authorization();
        assert_eq!(recovered_auth, build_auth_with_nonce(0x7C));
    }

    let refused_sup = build_scheduled_task_error_construction_error(
        ScheduledTaskErrorConstructionErrorPartsOverrides {
            cause: Some(ScheduledTaskErrorCause::Supervisor {
                failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
            }),
            unconsumed_authorization: Some(build_auth_with_nonce(0x44)),
            ..ScheduledTaskErrorConstructionErrorPartsOverrides::default()
        },
    );
    assert!(refused_sup.source().is_none());
    let parts = refused_sup.into_parts();
    assert_eq!(parts.unconsumed_authorization, build_auth_with_nonce(0x44));
    assert_eq!(
        parts.cause,
        ScheduledTaskErrorCause::Supervisor {
            failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
        }
    );
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-EXTRACT-AND-SPLIT-AUTHORIZATION, BRANCH-INTO-LIFECYCLE-ERROR-PRE-CUSTODY, BRANCH-INTO-LIFECYCLE-ERROR-POST-CUSTODY
/// Contract: `split_unconsumed_authorization`, `into_unconsumed_authorization`, `into_parts`, and `into_lifecycle_error` preserve move-only single-use custody and downcastable member/inner error chains across pre-custody and post-custody dispositions.
/// Arrange: pre-custody errors with `Filesystem`, `Supervisor`, and `IdempotencyStore` causes carrying distinct nonces, plus a post-custody `Supervisor` error.
/// Act: invoke `split_unconsumed_authorization`, `into_unconsumed_authorization`, `into_parts`, and `into_lifecycle_error`, then downcast `MemberSource` and inner `Error::source`.
/// Assert: split and full parts match expected structs, extracted authorizations match exact nonces, and `LifecycleError` downcasts equal expected whole `ScheduledTaskLifecycleError` and inner `IdempotencyStoreError` values.
#[test]
fn extract_split_and_into_lifecycle_error_preserve_custody_and_inner_error_chain() {
    // Arrange
    let pre_err =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::InstallService),
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            cause: Some(ScheduledTaskErrorCause::Filesystem(Box::new(
                build_filesystem_error(FilesystemErrorOverrides::default()),
            ))),
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0x61))),
        });
    // Act
    let split = pre_err.split_unconsumed_authorization();
    // Assert
    assert!(
        !split
            .error_without_authorization
            .has_unconsumed_authorization()
    );
    assert_eq!(
        split.error_without_authorization.operation(),
        LifecycleOperationKind::InstallService
    );
    assert_eq!(
        split.unconsumed_authorization,
        Some(build_auth_with_nonce(0x61))
    );

    let pre_for_extract =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0x62))),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    assert_eq!(
        pre_for_extract.into_unconsumed_authorization(),
        Some(build_auth_with_nonce(0x62))
    );

    let pre_for_parts =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::RemoveService),
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            cause: Some(ScheduledTaskErrorCause::Supervisor {
                failure_kind: ScheduledTaskSupervisorFailureKind::TaskNotRegistered,
            }),
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0x64))),
        });
    assert_eq!(
        pre_for_parts.into_parts(),
        ScheduledTaskLifecycleErrorParts {
            operation: LifecycleOperationKind::RemoveService,
            disposition: LifecycleDisposition::PreEffectFailure,
            cause: ScheduledTaskErrorCause::Supervisor {
                failure_kind: ScheduledTaskSupervisorFailureKind::TaskNotRegistered,
            },
            unconsumed_authorization: Some(build_auth_with_nonce(0x64)),
        }
    );

    let expected_idem_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let expected_recovered_pre =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::EnableService),
            disposition: Some(LifecycleDisposition::ValueRefusal),
            cause: Some(ScheduledTaskErrorCause::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            ))),
            unconsumed_authorization: Some(None),
        });
    let pre_for_lifecycle =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::EnableService),
            disposition: Some(LifecycleDisposition::ValueRefusal),
            cause: Some(ScheduledTaskErrorCause::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            ))),
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0x63))),
        });
    let lifecycle_pre = pre_for_lifecycle.into_lifecycle_error();
    assert_eq!(
        lifecycle_pre.disposition(),
        LifecycleDisposition::ValueRefusal
    );
    assert!(lifecycle_pre.has_unconsumed_authorization());
    let recovered_member = lifecycle_pre.downcast_member_source::<ScheduledTaskLifecycleError>();
    assert_eq!(recovered_member, Some(&expected_recovered_pre));
    if let Some(recovered_member) = recovered_member {
        assert_eq!(
            recovered_member
                .source()
                .and_then(|s| s.downcast_ref::<IdempotencyStoreError>()),
            Some(&expected_idem_err)
        );
    }
    assert_eq!(
        lifecycle_pre.into_unconsumed_authorization(),
        Some(build_auth_with_nonce(0x63))
    );

    let expected_recovered_post =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::StopService),
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            cause: Some(ScheduledTaskErrorCause::Supervisor {
                failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorDeadlineElapsed,
            }),
            unconsumed_authorization: Some(None),
        });
    let post_for_lifecycle =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            operation: Some(LifecycleOperationKind::StopService),
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            cause: Some(ScheduledTaskErrorCause::Supervisor {
                failure_kind: ScheduledTaskSupervisorFailureKind::SupervisorDeadlineElapsed,
            }),
            unconsumed_authorization: Some(None),
        });
    let lifecycle_post = post_for_lifecycle.into_lifecycle_error();
    assert_eq!(
        lifecycle_post.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!lifecycle_post.has_unconsumed_authorization());
    assert_eq!(
        lifecycle_post.downcast_member_source::<ScheduledTaskLifecycleError>(),
        Some(&expected_recovered_post)
    );
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-EQUALITY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-SUPERVISOR-NONE, BRANCH-ERROR-STD-SOURCE-INNER-PORT-DELEGATE
/// Contract: `ScheduledTaskLifecycleError` implements structural + constant-time test equality, descriptor-only `Debug`, secret-free `Display`, `None` `Error::source` on `Supervisor`, and unchanged inner-port `Error::source` delegation on `Filesystem` and `IdempotencyStore`.
/// Arrange: `Supervisor` errors with matching (`0xA1`) and differing (`0xB2`) nonces, plus authorization-free `Filesystem` and `IdempotencyStore` errors.
/// Act: compare pairs via `==`/`!=`, inspect `Error::source()` downcasts, and format `Debug` and `Display`.
/// Assert: equality matches identical nonces and rejects differing nonces, `Supervisor` source is `None`, inner-port downcasts equal expected `FilesystemError`/`IdempotencyStoreError`, and `Debug`/`Display` render canonical identifiers without nonce bytes (`161`).
#[test]
fn equality_debug_display_and_std_error_source_behave_per_contract() {
    // Arrange
    let err_a =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0xA1))),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    let err_b =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0xA1))),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    let err_diff_nonce =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_auth_with_nonce(0xB2))),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    let expected_fs_err = build_filesystem_error(FilesystemErrorOverrides::default());
    let expected_idem_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());

    // Act & Assert
    assert_eq!(err_a, err_b);
    assert_ne!(err_a, err_diff_nonce);

    assert!(err_a.source().is_none());

    let fs_err =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            cause: Some(ScheduledTaskErrorCause::Filesystem(Box::new(
                build_filesystem_error(FilesystemErrorOverrides::default()),
            ))),
            unconsumed_authorization: Some(None),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    assert_eq!(
        fs_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>()),
        Some(&expected_fs_err)
    );

    let idem_err =
        build_scheduled_task_lifecycle_error(ScheduledTaskErrorConstructorParamsOverrides {
            cause: Some(ScheduledTaskErrorCause::IdempotencyStore(Box::new(
                build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
            ))),
            unconsumed_authorization: Some(None),
            ..ScheduledTaskErrorConstructorParamsOverrides::default()
        });
    assert_eq!(
        idem_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>()),
        Some(&expected_idem_err)
    );

    let debug_text = format!("{err_a:?}");
    let display_text = err_a.to_string();
    assert!(debug_text.contains("ScheduledTaskLifecycleError"));
    assert!(debug_text.contains("unconsumed_authorization_form"));
    assert!(!debug_text.contains("161"));
    assert!(display_text.contains("adapter=scheduled_task"));
    assert!(display_text.contains("operation=install_service"));
    assert!(display_text.contains("disposition=pre_effect_failure"));
    assert!(display_text.contains("source=supervisor(supervisor_unavailable)"));
    assert!(display_text.contains("unconsumed_authorization="));
    assert!(!display_text.contains("unconsumed_authorization=none"));
    assert!(!display_text.contains("161"));

    let none_display = fs_err.to_string();
    assert!(none_display.contains("source=filesystem("));
    assert!(none_display.contains("unconsumed_authorization=none"));
}
