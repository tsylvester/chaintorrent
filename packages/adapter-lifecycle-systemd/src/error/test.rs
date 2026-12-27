//! Unit tests for closed identifiers, disposition projections, supervisor failure records, adapter error context, causes, and `test-support` builders in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleInspectionOperation, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope, LifecycleSagaCompletionOperation,
    LifecycleUnitNameConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_unit_name,
    build_single_use_lifecycle_authorization_product,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use super::{
    SystemdLifecycleCauseKind, SystemdLifecycleError, SystemdLifecycleErrorCause,
    SystemdLifecycleErrorCauseRef, SystemdLifecycleErrorConstructionErrorOverrides,
    SystemdLifecycleErrorConstructorParamsOverrides, SystemdLifecycleErrorContext,
    SystemdLifecycleErrorContextParams, SystemdLifecycleErrorContextParamsOverrides,
    SystemdLifecycleErrorDomain, SystemdLifecycleErrorIdentifierError, SystemdLifecycleErrorSpec,
    SystemdLifecycleErrorSplitOverrides, SystemdLifecycleErrorVerifiedParamsOverrides,
    SystemdLifecycleOperationContext, SystemdSupervisorFailure, SystemdSupervisorFailureKind,
    SystemdSupervisorFailureParams, SystemdSupervisorFailureParamsOverrides,
    SystemdUnitDiagnosticState, build_systemd_lifecycle_error,
    build_systemd_lifecycle_error_construction_error,
    build_systemd_lifecycle_error_constructor_params, build_systemd_lifecycle_error_context,
    build_systemd_lifecycle_error_context_params, build_systemd_lifecycle_error_split,
    build_systemd_lifecycle_error_verified_params, build_systemd_supervisor_failure,
    build_systemd_supervisor_failure_params, map_filesystem_disposition,
    map_idempotency_store_disposition,
};

fn assert_strictly_ascending_and_btreeset_roundtrip<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let reversed: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = reversed.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: closed identifier ALL slices are strictly ascending and round-trip via BTreeSet, name/Display/try_from_name/TryFrom admit every canonical spelling, unknown spellings return UnknownIdentifierName with None source and secret-free Display, and parameterized records order deterministically.
/// Arrange: every closed identifier ALL slice, unrecognized spellings per domain, and low/high pairs for SystemdSupervisorFailure, SystemdLifecycleOperationContext, and SystemdLifecycleErrorContext.
/// Act: check Ord/BTreeSet round-trip, invoke name/Display/try_from_name/TryFrom on known and unknown spellings, and compare low/high record pairs.
/// Assert: all ALL slices are strictly ascending and round-trip, known spellings return Ok(variant) and match Display, unknown spellings return UnknownIdentifierName with None source and domain/name in Display, and each low record compares less than its high counterpart.
#[test]
fn closed_set_ordering_and_identifier_admission() {
    // Arrange
    let f_low = SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
        kind: SystemdSupervisorFailureKind::UnitNotFound,
        optional_unit_state: None,
        optional_exit_code: None,
    });
    let f_high = SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
        kind: SystemdSupervisorFailureKind::JournalDiagnosticUnavailable,
        optional_unit_state: Some(SystemdUnitDiagnosticState::NotLoaded),
        optional_exit_code: Some(2),
    });
    let op_low = SystemdLifecycleOperationContext::Inspection {
        operation: LifecycleInspectionOperation::InspectLock,
        optional_idempotency_key: None,
    };
    let op_high = SystemdLifecycleOperationContext::UnkeyedMutation {
        operation: LifecyclePrimaryMutationOperation::AcquireLock,
    };
    let ctx_low = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context: op_low,
        optional_privilege_scope: None,
        optional_lock_scope: None,
        optional_unit_name: None,
    });
    let ctx_high = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context: op_high,
        optional_privilege_scope: Some(LifecyclePrivilegeScope::UserPersistent),
        optional_lock_scope: None,
        optional_unit_name: None,
    });

    // Act
    let unknown_domain = SystemdLifecycleErrorDomain::try_from_name("bogus_domain");
    let unknown_cause = SystemdLifecycleCauseKind::try_from_name("bogus_cause");
    let unknown_supervisor = SystemdSupervisorFailureKind::try_from_name("bogus_failure");
    let unknown_state = SystemdUnitDiagnosticState::try_from_name("bogus_state");

    // Assert
    assert_strictly_ascending_and_btreeset_roundtrip(&SystemdLifecycleErrorDomain::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&SystemdLifecycleCauseKind::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&SystemdSupervisorFailureKind::ALL);
    assert_strictly_ascending_and_btreeset_roundtrip(&SystemdUnitDiagnosticState::ALL);

    for domain in SystemdLifecycleErrorDomain::ALL {
        assert_eq!(domain.to_string(), domain.name());
        assert_eq!(
            SystemdLifecycleErrorDomain::try_from_name(domain.name()),
            Ok(domain)
        );
        assert_eq!(
            SystemdLifecycleErrorDomain::try_from(domain.name()),
            Ok(domain)
        );
    }
    for kind in SystemdLifecycleCauseKind::ALL {
        assert_eq!(kind.to_string(), kind.name());
        assert_eq!(
            SystemdLifecycleCauseKind::try_from_name(kind.name()),
            Ok(kind)
        );
        assert_eq!(SystemdLifecycleCauseKind::try_from(kind.name()), Ok(kind));
    }
    for kind in SystemdSupervisorFailureKind::ALL {
        assert_eq!(kind.to_string(), kind.name());
        assert_eq!(
            SystemdSupervisorFailureKind::try_from_name(kind.name()),
            Ok(kind)
        );
        assert_eq!(
            SystemdSupervisorFailureKind::try_from(kind.name()),
            Ok(kind)
        );
    }
    for state in SystemdUnitDiagnosticState::ALL {
        assert_eq!(state.to_string(), state.name());
        assert_eq!(
            SystemdUnitDiagnosticState::try_from_name(state.name()),
            Ok(state)
        );
        assert_eq!(
            SystemdUnitDiagnosticState::try_from(state.name()),
            Ok(state)
        );
    }

    assert_eq!(
        unknown_domain,
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: SystemdLifecycleErrorDomain::Domain,
                unrecognized_name: "bogus_domain".to_owned(),
            }
        )
    );
    assert_eq!(
        unknown_cause,
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: SystemdLifecycleErrorDomain::CauseKind,
                unrecognized_name: "bogus_cause".to_owned(),
            }
        )
    );
    assert_eq!(
        unknown_supervisor,
        Err(
            SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: SystemdLifecycleErrorDomain::SupervisorFailureKind,
                unrecognized_name: "bogus_failure".to_owned(),
            }
        )
    );
    let err = unknown_state.expect_err("unknown diagnostic state must be rejected");
    assert_eq!(
        err,
        SystemdLifecycleErrorIdentifierError::UnknownIdentifierName {
            domain: SystemdLifecycleErrorDomain::UnitDiagnosticState,
            unrecognized_name: "bogus_state".to_owned(),
        }
    );
    assert!(err.source().is_none());
    let rendered = err.to_string();
    assert!(rendered.contains("unit_diagnostic_state"));
    assert!(rendered.contains("bogus_state"));
    assert!(f_low < f_high);
    assert!(op_low < op_high);
    assert!(ctx_low < ctx_high);
} // closed_set_ordering_and_identifier_admission

/// Covers: XA-04, BRANCH-MAP-FILESYSTEM-DISPOSITION, BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION
/// Contract: map_filesystem_disposition and map_idempotency_store_disposition map all four inner-family dispositions one-to-one onto LifecycleDisposition.
/// Arrange: all four FilesystemDisposition variants and all four IdempotencyStoreDisposition variants.
/// Act: project each variant through map_filesystem_disposition and map_idempotency_store_disposition.
/// Assert: every projected variant equals its identically named LifecycleDisposition counterpart.
#[test]
fn disposition_projections_preserve_all_variants() {
    // Arrange
    let fs_cases = [
        (
            FilesystemDisposition::ValueRefusal,
            LifecycleDisposition::ValueRefusal,
        ),
        (
            FilesystemDisposition::PreEffectFailure,
            LifecycleDisposition::PreEffectFailure,
        ),
        (
            FilesystemDisposition::SettledPostEffectFailure,
            LifecycleDisposition::SettledPostEffectFailure,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            LifecycleDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let store_cases = [
        (
            IdempotencyStoreDisposition::ValueRefusal,
            LifecycleDisposition::ValueRefusal,
        ),
        (
            IdempotencyStoreDisposition::PreEffectFailure,
            LifecycleDisposition::PreEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            LifecycleDisposition::SettledPostEffectFailure,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            LifecycleDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let fs_mapped: Vec<_> = fs_cases
        .into_iter()
        .map(|(input, expected)| (map_filesystem_disposition(input), expected))
        .collect();
    let store_mapped: Vec<_> = store_cases
        .into_iter()
        .map(|(input, expected)| (map_idempotency_store_disposition(input), expected))
        .collect();

    // Assert
    for (actual, expected) in fs_mapped {
        assert_eq!(actual, expected);
    }
    for (actual, expected) in store_mapped {
        assert_eq!(actual, expected);
    }
} // disposition_projections_preserve_all_variants

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-SUPERVISOR-FAILURE-NEW-AND-DISPLAY, BRANCH-ERROR-CONTEXT-NEW-AND-PROJECTIONS
/// Contract: SystemdSupervisorFailure::new and SystemdLifecycleErrorContext::new seal their fields, project fixed identity and operation/key/token metadata across all four operation context arms, and format secret-free Display text.
/// Arrange: populated and bare SystemdSupervisorFailureParams, idempotency key, fencing token, unit name, and all four SystemdLifecycleOperationContext arms.
/// Act: construct SystemdSupervisorFailure and SystemdLifecycleErrorContext values and format them via Display.
/// Assert: all accessors return exact sealed values and Display output contains canonical spellings, unit name, idempotency scope, and fencing sequence.
#[test]
fn supervisor_failure_and_context_projections_and_display() {
    // Arrange
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let unit_name = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("chaintorrent.node".to_owned()),
    });

    // Act
    let failure = SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
        kind: SystemdSupervisorFailureKind::SingleInstanceLockHeld,
        optional_unit_state: Some(SystemdUnitDiagnosticState::ActiveRunning),
        optional_exit_code: Some(75),
    });
    let bare_failure = SystemdSupervisorFailure::new(SystemdSupervisorFailureParams {
        kind: SystemdSupervisorFailureKind::PrivilegeDenied,
        optional_unit_state: None,
        optional_exit_code: None,
    });
    let inspect_ctx = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context: SystemdLifecycleOperationContext::Inspection {
            operation: LifecycleInspectionOperation::InspectService,
            optional_idempotency_key: Some(key),
        },
        optional_privilege_scope: Some(LifecyclePrivilegeScope::UserPersistent),
        optional_lock_scope: None,
        optional_unit_name: Some(unit_name.clone()),
    });
    let unkeyed_ctx = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context: SystemdLifecycleOperationContext::UnkeyedMutation {
            operation: LifecyclePrimaryMutationOperation::InstallService,
        },
        optional_privilege_scope: None,
        optional_lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
        optional_unit_name: None,
    });
    let keyed_ctx = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context: SystemdLifecycleOperationContext::KeyedMutation {
            operation: LifecyclePrimaryMutationOperation::RestartService,
            idempotency_key: key,
            optional_fencing_token: Some(token),
        },
        optional_privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
        optional_lock_scope: Some(LifecycleLockScope::UserPrincipalSingleInstance),
        optional_unit_name: Some(unit_name.clone()),
    });
    let saga_ctx = SystemdLifecycleErrorContext::new(SystemdLifecycleErrorContextParams {
        operation_context: SystemdLifecycleOperationContext::SagaCompletion {
            operation: LifecycleSagaCompletionOperation::FinalizeService,
            idempotency_key: key,
            optional_fencing_token: Some(token),
        },
        optional_privilege_scope: Some(LifecyclePrivilegeScope::UserPersistent),
        optional_lock_scope: Some(LifecycleLockScope::UserPrincipalSingleInstance),
        optional_unit_name: Some(unit_name.clone()),
    });

    // Assert
    assert_eq!(
        failure.kind(),
        SystemdSupervisorFailureKind::SingleInstanceLockHeld
    );
    assert_eq!(
        failure.optional_unit_state(),
        Some(SystemdUnitDiagnosticState::ActiveRunning)
    );
    assert_eq!(failure.optional_exit_code(), Some(75));
    let failure_text = failure.to_string();
    assert!(failure_text.contains("single_instance_lock_held"));
    assert!(failure_text.contains("active_running"));
    assert!(failure_text.contains("75"));
    assert_eq!(bare_failure.optional_unit_state(), None);
    assert_eq!(bare_failure.optional_exit_code(), None);
    assert!(bare_failure.to_string().contains("privilege_denied"));

    assert_eq!(
        inspect_ctx.member_identifier(),
        LifecycleIdentifier::Systemd
    );
    assert_eq!(inspect_ctx.host_platform(), LifecycleHostPlatform::Linux);
    assert_eq!(
        inspect_ctx.operation(),
        LifecycleOperationKind::InspectService
    );
    assert_eq!(inspect_ctx.optional_idempotency_key(), Some(key));
    assert_eq!(inspect_ctx.optional_fencing_token(), None);
    assert_eq!(inspect_ctx.optional_unit_name(), Some(&unit_name));

    assert_eq!(
        unkeyed_ctx.operation(),
        LifecycleOperationKind::InstallService
    );
    assert_eq!(unkeyed_ctx.optional_idempotency_key(), None);
    assert_eq!(unkeyed_ctx.optional_fencing_token(), None);
    assert_eq!(
        unkeyed_ctx.optional_lock_scope(),
        Some(LifecycleLockScope::MachineSingleInstance)
    );

    assert_eq!(
        keyed_ctx.operation(),
        LifecycleOperationKind::RestartService
    );
    assert_eq!(keyed_ctx.optional_idempotency_key(), Some(key));
    assert_eq!(keyed_ctx.optional_fencing_token(), Some(token));

    assert_eq!(
        saga_ctx.operation(),
        LifecycleOperationKind::FinalizeService
    );
    assert_eq!(
        saga_ctx.operation_context(),
        SystemdLifecycleOperationContext::SagaCompletion {
            operation: LifecycleSagaCompletionOperation::FinalizeService,
            idempotency_key: key,
            optional_fencing_token: Some(token),
        }
    );
    let saga_text = saga_ctx.to_string();
    assert!(saga_text.contains("systemd"));
    assert!(saga_text.contains("linux"));
    assert!(saga_text.contains("finalize_service"));
    assert!(saga_text.contains("chaintorrent.node"));
    assert!(saga_text.contains("saga_finalizer"));
    assert!(saga_text.contains("9"));
} // supervisor_failure_and_context_projections_and_display

/// Covers: XA-04, BRANCH-ERROR-CAUSE-PROJECTIONS-AND-DISPLAY
/// Contract: SystemdLifecycleErrorCause::kind, as_ref, SystemdLifecycleErrorCauseRef::kind, and Display preserve all four cause variants with canonical kind spellings.
/// Arrange: Supervisor, Filesystem, IdempotencyStore, and Declaration cause variants from builders.
/// Act: project kind(), as_ref(), as_ref().kind(), and Display on each cause variant.
/// Assert: each variant maps to its exact SystemdLifecycleCauseKind, borrows into the matching SystemdLifecycleErrorCauseRef arm, and includes its canonical kind name in Display.
#[test]
fn cause_projections_and_display_preserve_inner_errors() {
    // Arrange
    let supervisor_cause = SystemdLifecycleErrorCause::Supervisor(
        build_systemd_supervisor_failure(SystemdSupervisorFailureParamsOverrides::default()),
    );
    let fs_cause = SystemdLifecycleErrorCause::Filesystem(Box::new(build_filesystem_error(
        FilesystemErrorOverrides::default(),
    )));
    let store_cause = SystemdLifecycleErrorCause::IdempotencyStore(Box::new(
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default()),
    ));
    let decl_cause = SystemdLifecycleErrorCause::Declaration(Box::new(
        LifecycleDeclarationError::EmptyProductEncoding,
    ));

    // Act
    let supervisor_ref = supervisor_cause.as_ref();
    let fs_ref = fs_cause.as_ref();
    let store_ref = store_cause.as_ref();
    let decl_ref = decl_cause.as_ref();

    // Assert
    assert_eq!(
        supervisor_cause.kind(),
        SystemdLifecycleCauseKind::Supervisor
    );
    assert!(matches!(
        supervisor_ref,
        SystemdLifecycleErrorCauseRef::Supervisor(_)
    ));
    assert_eq!(supervisor_ref.kind(), SystemdLifecycleCauseKind::Supervisor);
    assert!(supervisor_cause.to_string().contains("supervisor"));

    assert_eq!(fs_cause.kind(), SystemdLifecycleCauseKind::Filesystem);
    assert!(matches!(
        fs_ref,
        SystemdLifecycleErrorCauseRef::Filesystem(_)
    ));
    assert_eq!(fs_ref.kind(), SystemdLifecycleCauseKind::Filesystem);
    assert!(fs_cause.to_string().contains("filesystem"));

    assert_eq!(
        store_cause.kind(),
        SystemdLifecycleCauseKind::IdempotencyStore
    );
    assert!(matches!(
        store_ref,
        SystemdLifecycleErrorCauseRef::IdempotencyStore(_)
    ));
    assert_eq!(
        store_ref.kind(),
        SystemdLifecycleCauseKind::IdempotencyStore
    );
    assert!(store_cause.to_string().contains("idempotency_store"));

    assert_eq!(decl_cause.kind(), SystemdLifecycleCauseKind::Declaration);
    assert!(matches!(
        decl_ref,
        SystemdLifecycleErrorCauseRef::Declaration(_)
    ));
    assert_eq!(decl_ref.kind(), SystemdLifecycleCauseKind::Declaration);
    assert!(decl_cause.to_string().contains("declaration"));
} // cause_projections_and_display_preserve_inner_errors

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-BUILDERS
/// Contract: all test-support owned-object builders supply valid deterministic defaults, honor explicit overrides, and align default unconsumed_authorization presence with pre-custody vs post-custody disposition.
/// Arrange: default and explicitly overridden Overrides structs for every builder in mock.rs.
/// Act: invoke every builder with defaults and explicit overrides.
/// Assert: returned params, errors, splits, and construction errors reflect defaults, explicit overrides, and disposition-aligned authorization presence.
#[test]
fn test_support_builders_cover_defaults_and_overrides() {
    // Arrange
    let sup_overrides = SystemdSupervisorFailureParamsOverrides {
        kind: Some(SystemdSupervisorFailureKind::OperationTimedOut),
        optional_unit_state: Some(None),
        optional_exit_code: Some(Some(124)),
    };
    let ctx_overrides = SystemdLifecycleErrorContextParamsOverrides {
        optional_privilege_scope: Some(None),
        ..SystemdLifecycleErrorContextParamsOverrides::default()
    };

    // Act
    let sup_params =
        build_systemd_supervisor_failure_params(SystemdSupervisorFailureParamsOverrides::default());
    let sup = build_systemd_supervisor_failure(sup_overrides);
    let ctx_params = build_systemd_lifecycle_error_context_params(
        SystemdLifecycleErrorContextParamsOverrides::default(),
    );
    let ctx = build_systemd_lifecycle_error_context(ctx_overrides);
    let verified = build_systemd_lifecycle_error_verified_params(
        SystemdLifecycleErrorVerifiedParamsOverrides::default(),
    );
    let from_verified = SystemdLifecycleError::new(verified);
    let post_params = build_systemd_lifecycle_error_constructor_params(
        SystemdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        },
    );
    let pre_error =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides::default());
    let post_error =
        build_systemd_lifecycle_error(SystemdLifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            ..SystemdLifecycleErrorConstructorParamsOverrides::default()
        });
    let split = build_systemd_lifecycle_error_split(SystemdLifecycleErrorSplitOverrides::default());
    let construction_err = build_systemd_lifecycle_error_construction_error(
        SystemdLifecycleErrorConstructionErrorOverrides {
            disposition: Some(LifecyclePostCustodyDisposition::SettledPostEffect),
            unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            )),
        },
    );
    let verified_override = build_systemd_lifecycle_error_verified_params(
        SystemdLifecycleErrorVerifiedParamsOverrides {
            spec: Some(SystemdLifecycleErrorSpec::PreCustody {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                context: ctx.clone(),
                cause: SystemdLifecycleErrorCause::Supervisor(sup),
                unconsumed_authorization: None,
            }),
        },
    );
    let from_verified_override = SystemdLifecycleError::new(verified_override);

    // Assert
    assert_eq!(
        sup_params.kind,
        SystemdSupervisorFailureKind::SupervisorUnavailable
    );
    assert_eq!(sup.kind(), SystemdSupervisorFailureKind::OperationTimedOut);
    assert_eq!(sup.optional_unit_state(), None);
    assert_eq!(sup.optional_exit_code(), Some(124));
    assert!(ctx_params.optional_unit_name.is_some());
    assert_eq!(ctx.optional_privilege_scope(), None);
    assert!(from_verified.has_unconsumed_authorization());
    assert!(post_params.unconsumed_authorization.is_none());
    assert!(pre_error.has_unconsumed_authorization());
    assert!(!post_error.has_unconsumed_authorization());
    assert!(
        !split
            .error_without_authorization
            .has_unconsumed_authorization()
    );
    assert!(split.unconsumed_authorization.is_some());
    assert_eq!(
        construction_err.disposition(),
        LifecyclePostCustodyDisposition::SettledPostEffect
    );
    assert_eq!(
        from_verified_override.disposition(),
        LifecycleDisposition::ValueRefusal
    );
    assert!(!from_verified_override.has_unconsumed_authorization());
} // test_support_builders_cover_defaults_and_overrides
