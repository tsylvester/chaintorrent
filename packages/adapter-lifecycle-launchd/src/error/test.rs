//! Unit tests covering closed identifiers, disposition mappings, local failure details, error context, and cause projections of [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use lifecycle_port::declaration::{
    LifecycleIdentifier, LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope,
    LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_unit_name,
};
use lifecycle_port::error::{LIFECYCLE_CAPABILITY_NAME, LifecycleDisposition};

use super::{
    LAUNCHD_ADAPTER_IDENTIFIER, LAUNCHD_ERROR_CAPABILITY_NAME, LaunchdErrorConstructionError,
    LaunchdErrorConstructionErrorOverrides, LaunchdErrorConstructionReason, LaunchdErrorContext,
    LaunchdErrorContextParamsOverrides, LaunchdFailureKind, LaunchdLifecycleErrorCause,
    LaunchdLocalFailureBoundaryParamsOverrides, LaunchdLocalFailureDetail, LaunchdLocalFailureKind,
    LaunchdLocalFailureNewParamsOverrides, LaunchdSupervisorPhase,
    MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES, build_launchd_error_construction_error,
    build_launchd_error_context_params, build_launchd_local_failure_boundary_params,
    build_launchd_local_failure_detail, build_launchd_local_failure_new_params,
    map_filesystem_disposition, map_idempotency_store_disposition,
};

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set members of LaunchdFailureKind::ALL, LaunchdLocalFailureKind::ALL, and LaunchdSupervisorPhase::ALL are strictly ascending under derived Ord and round-trip through BTreeSet from reversed order.
/// Arrange: ALL slices for LaunchdFailureKind, LaunchdLocalFailureKind, and LaunchdSupervisorPhase.
/// Act: check pairwise strict ordering and collect reversed ALL into BTreeSet.
/// Assert: each ALL slice has its declared length, is strictly ascending, and matches the BTreeSet iteration order; module constants match canonical values.
#[test]
fn closed_set_identifiers_order_strictly_ascending_and_match_constants() {
    // Arrange
    let failure_kinds = LaunchdFailureKind::ALL;
    let local_kinds = LaunchdLocalFailureKind::ALL;
    let phases = LaunchdSupervisorPhase::ALL;

    // Act
    let failure_set: BTreeSet<LaunchdFailureKind> = failure_kinds.iter().rev().copied().collect();
    let local_set: BTreeSet<LaunchdLocalFailureKind> = local_kinds.iter().rev().copied().collect();
    let phase_set: BTreeSet<LaunchdSupervisorPhase> = phases.iter().rev().copied().collect();

    // Assert
    assert_eq!(LAUNCHD_ERROR_CAPABILITY_NAME, LIFECYCLE_CAPABILITY_NAME);
    assert_eq!(LAUNCHD_ADAPTER_IDENTIFIER, LifecycleIdentifier::Launchd);
    assert_eq!(MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES, 256);
    assert_eq!(failure_kinds.len(), 8);
    assert_eq!(local_kinds.len(), 6);
    assert_eq!(phases.len(), 4);
    assert!(failure_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(local_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(phases.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        failure_set.into_iter().collect::<Vec<_>>(),
        failure_kinds.to_vec()
    );
    assert_eq!(
        local_set.into_iter().collect::<Vec<_>>(),
        local_kinds.to_vec()
    );
    assert_eq!(phase_set.into_iter().collect::<Vec<_>>(), phases.to_vec());
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-IDENTIFIER-SPELLING-DISPLAY-AND-WIDENING
/// Contract: every closed variant maps to its distinct canonical snake-case name, Display writes name() verbatim, and LaunchdLocalFailureKind::into_failure_kind widens bijectively preserving spelling.
/// Arrange: ALL variants of LaunchdFailureKind, LaunchdLocalFailureKind, and LaunchdSupervisorPhase with expected spellings.
/// Act: call name(), format Display, and call into_failure_kind() on every local failure kind.
/// Assert: every spelling matches its canonical string, Display equals name(), spellings are distinct, and widening preserves spelling identity.
#[test]
fn closed_set_identifiers_spell_display_and_widen_bijectively() {
    // Arrange
    let expected_failure_names = [
        (
            LaunchdFailureKind::PlistSerialization,
            "plist_serialization",
        ),
        (
            LaunchdFailureKind::SupervisorInvocation,
            "supervisor_invocation",
        ),
        (LaunchdFailureKind::PermissionDenied, "permission_denied"),
        (LaunchdFailureKind::UnitNotFound, "unit_not_found"),
        (LaunchdFailureKind::LockContention, "lock_contention"),
        (LaunchdFailureKind::SupervisorTimeout, "supervisor_timeout"),
        (LaunchdFailureKind::FilesystemInner, "filesystem_inner"),
        (
            LaunchdFailureKind::IdempotencyStoreInner,
            "idempotency_store_inner",
        ),
    ];
    let expected_phase_names = [
        (LaunchdSupervisorPhase::PreFlight, "pre_flight"),
        (LaunchdSupervisorPhase::PlistStaging, "plist_staging"),
        (LaunchdSupervisorPhase::CustodyLease, "custody_lease"),
        (LaunchdSupervisorPhase::DomainControl, "domain_control"),
    ];

    // Act
    let widened_pairs: Vec<(LaunchdLocalFailureKind, LaunchdFailureKind)> =
        LaunchdLocalFailureKind::ALL
            .iter()
            .copied()
            .map(|local| (local, local.into_failure_kind()))
            .collect();
    let unique_failure_names: BTreeSet<&str> = LaunchdFailureKind::ALL
        .iter()
        .map(|kind| kind.name())
        .collect();
    let unique_phase_names: BTreeSet<&str> = LaunchdSupervisorPhase::ALL
        .iter()
        .map(|phase| phase.name())
        .collect();

    // Assert
    assert_eq!(unique_failure_names.len(), LaunchdFailureKind::ALL.len());
    assert_eq!(unique_phase_names.len(), LaunchdSupervisorPhase::ALL.len());
    for (kind, expected_name) in expected_failure_names {
        assert_eq!(kind.name(), expected_name);
        assert_eq!(format!("{kind}"), expected_name);
    }
    for (phase, expected_name) in expected_phase_names {
        assert_eq!(phase.name(), expected_name);
        assert_eq!(format!("{phase}"), expected_name);
    }
    for (local, widened) in widened_pairs {
        assert_eq!(local.name(), widened.name());
        assert_eq!(format!("{local}"), local.name());
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-MAP-FILESYSTEM-DISPOSITION
/// Contract: map_filesystem_disposition maps every FilesystemDisposition variant bijectively onto its matching LifecycleDisposition variant.
/// Arrange: all four FilesystemDisposition variants paired with their expected LifecycleDisposition.
/// Act: call map_filesystem_disposition on each variant.
/// Assert: each mapped disposition equals its exact LifecycleDisposition counterpart.
#[test]
fn map_filesystem_disposition_maps_all_four_variants_bijectively() {
    // Arrange
    let cases = [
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

    // Act
    let mapped: Vec<(LifecycleDisposition, LifecycleDisposition)> = cases
        .iter()
        .map(|(fs_disp, expected)| (map_filesystem_disposition(*fs_disp), *expected))
        .collect();

    // Assert
    for (actual, expected) in mapped {
        assert_eq!(actual, expected);
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-MAP-IDEMPOTENCY-STORE-DISPOSITION
/// Contract: map_idempotency_store_disposition maps every IdempotencyStoreDisposition variant bijectively onto its matching LifecycleDisposition variant.
/// Arrange: all four IdempotencyStoreDisposition variants paired with their expected LifecycleDisposition.
/// Act: call map_idempotency_store_disposition on each variant.
/// Assert: each mapped disposition equals its exact LifecycleDisposition counterpart.
#[test]
fn map_idempotency_store_disposition_maps_all_four_variants_bijectively() {
    // Arrange
    let cases = [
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
    let mapped: Vec<(LifecycleDisposition, LifecycleDisposition)> = cases
        .iter()
        .map(|(store_disp, expected)| (map_idempotency_store_disposition(*store_disp), *expected))
        .collect();

    // Assert
    for (actual, expected) in mapped {
        assert_eq!(actual, expected);
    }
}

/// Covers: SI-06@v2, XA-04, BRANCH-LOCAL-FAILURE-NEW-AND-ACCESSORS
/// Contract: LaunchdLocalFailureDetail::new seals (kind, phase, exit_code, diagnostic_summary: None) infallibly and formats secret-free Display text.
/// Arrange: built LaunchdLocalFailureNewParams with exit_code Some(113) and a second with None.
/// Act: construct via LaunchdLocalFailureDetail::new, query accessors, and format Display.
/// Assert: accessors match inputs, diagnostic_summary is None, and Display renders canonical kind, phase, and optional exit_code.
#[test]
fn local_failure_detail_new_seals_fields_and_formats_display() {
    // Arrange
    let with_exit_params =
        build_launchd_local_failure_new_params(LaunchdLocalFailureNewParamsOverrides {
            kind: Some(LaunchdLocalFailureKind::PermissionDenied),
            phase: Some(LaunchdSupervisorPhase::DomainControl),
            exit_code: Some(Some(126)),
        });
    let without_exit_params =
        build_launchd_local_failure_new_params(LaunchdLocalFailureNewParamsOverrides {
            kind: Some(LaunchdLocalFailureKind::PlistSerialization),
            phase: Some(LaunchdSupervisorPhase::PlistStaging),
            exit_code: Some(None),
        });

    // Act
    let with_exit = LaunchdLocalFailureDetail::new(with_exit_params);
    let without_exit = LaunchdLocalFailureDetail::new(without_exit_params);
    let with_exit_display = format!("{with_exit}");
    let without_exit_display = format!("{without_exit}");

    // Assert
    assert_eq!(with_exit.kind(), LaunchdLocalFailureKind::PermissionDenied);
    assert_eq!(with_exit.phase(), LaunchdSupervisorPhase::DomainControl);
    assert_eq!(with_exit.exit_code(), Some(126));
    assert_eq!(with_exit.diagnostic_summary(), None);
    assert!(with_exit_display.contains("permission_denied"));
    assert!(with_exit_display.contains("domain_control"));
    assert!(with_exit_display.contains("126"));
    assert_eq!(
        without_exit.kind(),
        LaunchdLocalFailureKind::PlistSerialization
    );
    assert_eq!(without_exit.exit_code(), None);
    assert_eq!(without_exit.diagnostic_summary(), None);
    assert!(without_exit_display.contains("plist_serialization"));
    assert!(without_exit_display.contains("plist_staging"));
}

/// Covers: SI-06@v2, XA-04, BRANCH-LOCAL-FAILURE-TRY-NEW-EMPTY-SUMMARY-REFUSED
/// Contract: LaunchdLocalFailureDetail::try_new refuses Some("") with EmptyDiagnosticSummary and unconsumed_authorization None.
/// Arrange: LaunchdLocalFailureBoundaryParams with diagnostic_summary Some(String::new()).
/// Act: call LaunchdLocalFailureDetail::try_new.
/// Assert: returns Err matching the whole expected LaunchdErrorConstructionError.
#[test]
fn local_failure_detail_try_new_refuses_empty_summary() {
    // Arrange
    let params =
        build_launchd_local_failure_boundary_params(LaunchdLocalFailureBoundaryParamsOverrides {
            diagnostic_summary: Some(Some(String::new())),
            ..Default::default()
        });
    let expected = build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
        reason: Some(LaunchdErrorConstructionReason::EmptyDiagnosticSummary),
        unconsumed_authorization: Some(None),
    });

    // Act
    let result = LaunchdLocalFailureDetail::try_new(params);

    // Assert
    assert_eq!(result, Err(expected));
}

/// Covers: SI-06@v2, XA-04, BRANCH-LOCAL-FAILURE-TRY-NEW-SUMMARY-EXCEEDS-MAX-REFUSED
/// Contract: LaunchdLocalFailureDetail::try_new refuses diagnostic summaries exceeding 256 bytes with DiagnosticSummaryExceedsMaximum.
/// Arrange: LaunchdLocalFailureBoundaryParams with a 257-byte ASCII diagnostic summary.
/// Act: call LaunchdLocalFailureDetail::try_new.
/// Assert: returns Err matching the whole expected LaunchdErrorConstructionError with actual_bytes 257 and max_bytes 256.
#[test]
fn local_failure_detail_try_new_refuses_oversized_summary() {
    // Arrange
    let oversized = "a".repeat(MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES + 1);
    let params =
        build_launchd_local_failure_boundary_params(LaunchdLocalFailureBoundaryParamsOverrides {
            diagnostic_summary: Some(Some(oversized)),
            ..Default::default()
        });
    let expected = build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
        reason: Some(
            LaunchdErrorConstructionReason::DiagnosticSummaryExceedsMaximum {
                actual_bytes: 257,
                max_bytes: MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES,
            },
        ),
        unconsumed_authorization: Some(None),
    });

    // Act
    let result = LaunchdLocalFailureDetail::try_new(params);

    // Assert
    assert_eq!(result, Err(expected));
}

/// Covers: SI-06@v2, XA-04, BRANCH-LOCAL-FAILURE-TRY-NEW-SUMMARY-CONTROL-CHARS-REFUSED
/// Contract: LaunchdLocalFailureDetail::try_new refuses diagnostic summaries containing any ASCII control character (< 0x20 or 0x7F).
/// Arrange: four summaries carrying LF, CR, NUL, and DEL control bytes within the 256-byte limit.
/// Act: call LaunchdLocalFailureDetail::try_new on each summary.
/// Assert: every call returns Err matching the whole expected DiagnosticSummaryContainsControlChars error.
#[test]
fn local_failure_detail_try_new_refuses_control_characters() {
    // Arrange
    let invalid_summaries = [
        "line1\nline2",
        "line1\rline2",
        "before\0after",
        "before\x7Fafter",
    ];

    // Act
    let results: Vec<Result<LaunchdLocalFailureDetail, LaunchdErrorConstructionError>> =
        invalid_summaries
            .iter()
            .map(|summary| {
                LaunchdLocalFailureDetail::try_new(build_launchd_local_failure_boundary_params(
                    LaunchdLocalFailureBoundaryParamsOverrides {
                        diagnostic_summary: Some(Some((*summary).to_owned())),
                        ..Default::default()
                    },
                ))
            })
            .collect();

    // Assert
    for result in results {
        let expected =
            build_launchd_error_construction_error(LaunchdErrorConstructionErrorOverrides {
                reason: Some(LaunchdErrorConstructionReason::DiagnosticSummaryContainsControlChars),
                unconsumed_authorization: Some(None),
            });
        assert_eq!(result, Err(expected));
    }
}

/// Covers: SI-06@v2, XA-04, BRANCH-LOCAL-FAILURE-TRY-NEW-VALID
/// Contract: LaunchdLocalFailureDetail::try_new accepts None and valid 1..=256-byte printable summaries with zero ASCII control chars.
/// Arrange: boundary params with None, 1-byte summary, and exact 256-byte summary.
/// Act: call LaunchdLocalFailureDetail::try_new on all three inputs.
/// Assert: all three return Ok with exact accessors and Display containing the bounded summary.
#[test]
fn local_failure_detail_try_new_accepts_none_and_bounded_summaries()
-> Result<(), LaunchdErrorConstructionError> {
    // Arrange
    let max_summary = "x".repeat(MAX_LAUNCHD_DIAGNOSTIC_DETAIL_BYTES);
    let none_params =
        build_launchd_local_failure_boundary_params(LaunchdLocalFailureBoundaryParamsOverrides {
            diagnostic_summary: Some(None),
            ..Default::default()
        });
    let min_params =
        build_launchd_local_failure_boundary_params(LaunchdLocalFailureBoundaryParamsOverrides {
            diagnostic_summary: Some(Some("z".to_owned())),
            ..Default::default()
        });
    let max_params =
        build_launchd_local_failure_boundary_params(LaunchdLocalFailureBoundaryParamsOverrides {
            diagnostic_summary: Some(Some(max_summary.clone())),
            ..Default::default()
        });

    // Act
    let none_detail = LaunchdLocalFailureDetail::try_new(none_params)?;
    let min_detail = LaunchdLocalFailureDetail::try_new(min_params)?;
    let max_detail = LaunchdLocalFailureDetail::try_new(max_params)?;

    // Assert
    assert_eq!(none_detail.diagnostic_summary(), None);
    assert_eq!(min_detail.diagnostic_summary(), Some("z"));
    assert_eq!(max_detail.diagnostic_summary(), Some(max_summary.as_str()));
    assert!(format!("{min_detail}").contains("z"));
    Ok(())
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ERROR-CONTEXT-NEW-AND-PROJECTIONS
/// Contract: LaunchdErrorContext::new seals validated identifiers and formats secret-free Display text from canonical .name(), unit_name, and fencing_token sequence.
/// Arrange: one context with unit_name and fencing_token present and one with both absent.
/// Act: construct both via LaunchdErrorContext::new, query accessors, and format Display.
/// Assert: every accessor matches its input and Display includes canonical names plus optional unit name and fencing sequence.
#[test]
fn error_context_new_seals_fields_and_formats_display() {
    // Arrange
    let unit = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("org.chaintorrent.daemon".to_owned()),
    });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(42) });
    let full_params = build_launchd_error_context_params(LaunchdErrorContextParamsOverrides {
        operation: Some(LifecycleOperationKind::RestartService),
        privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
        lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
        unit_name: Some(Some(unit.clone())),
        fencing_token: Some(Some(token)),
    });
    let minimal_params = build_launchd_error_context_params(LaunchdErrorContextParamsOverrides {
        operation: Some(LifecycleOperationKind::InspectLock),
        privilege_scope: Some(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: Some(LifecycleLockScope::UserPrincipalSingleInstance),
        unit_name: Some(None),
        fencing_token: Some(None),
    });

    // Act
    let full_context = LaunchdErrorContext::new(full_params);
    let minimal_context = LaunchdErrorContext::new(minimal_params);
    let full_display = format!("{full_context}");
    let minimal_display = format!("{minimal_context}");

    // Assert
    assert_eq!(
        full_context.operation(),
        LifecycleOperationKind::RestartService
    );
    assert_eq!(
        full_context.privilege_scope(),
        LifecyclePrivilegeScope::SystemElevated
    );
    assert_eq!(
        full_context.lock_scope(),
        LifecycleLockScope::MachineSingleInstance
    );
    assert_eq!(full_context.unit_name(), Some(&unit));
    assert_eq!(full_context.fencing_token(), Some(token));
    assert!(full_display.contains("restart_service"));
    assert!(full_display.contains("system_elevated"));
    assert!(full_display.contains("machine_single_instance"));
    assert!(full_display.contains("org.chaintorrent.daemon"));
    assert!(full_display.contains("42"));
    assert_eq!(minimal_context.unit_name(), None);
    assert_eq!(minimal_context.fencing_token(), None);
    assert!(minimal_display.contains("inspect_lock"));
    assert!(minimal_display.contains("user_persistent"));
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CAUSE-PROJECTIONS
/// Contract: LaunchdLifecycleErrorCause projects Local, Filesystem, and IdempotencyStore arms onto exact LaunchdFailureKind and borrowed inner references unchanged.
/// Arrange: Local, Filesystem, and IdempotencyStore cause variants wrapping built detail and family errors.
/// Act: query failure_kind, local_detail, filesystem_error, and idempotency_store_error on all three causes.
/// Assert: each cause projects its exact LaunchdFailureKind and returns Some(&inner) only on its matching accessor.
#[test]
fn cause_projections_preserve_local_and_inner_errors_unchanged() {
    // Arrange
    let detail = build_launchd_local_failure_detail(Default::default());
    let fs_err = build_filesystem_error(FilesystemErrorOverrides::default());
    let expected_fs_err = build_filesystem_error(FilesystemErrorOverrides::default());
    let store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let expected_store_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides::default());
    let local_cause = LaunchdLifecycleErrorCause::Local(detail.clone());
    let fs_cause = LaunchdLifecycleErrorCause::Filesystem(Box::new(fs_err));
    let store_cause = LaunchdLifecycleErrorCause::IdempotencyStore(Box::new(store_err));

    // Act
    let local_kind = local_cause.failure_kind();
    let fs_kind = fs_cause.failure_kind();
    let store_kind = store_cause.failure_kind();

    // Assert
    assert_eq!(local_kind, detail.kind().into_failure_kind());
    assert_eq!(local_cause.local_detail(), Some(&detail));
    assert_eq!(local_cause.filesystem_error(), None);
    assert_eq!(local_cause.idempotency_store_error(), None);

    assert_eq!(fs_kind, LaunchdFailureKind::FilesystemInner);
    assert_eq!(fs_cause.local_detail(), None);
    assert_eq!(fs_cause.filesystem_error(), Some(&expected_fs_err));
    assert_eq!(fs_cause.idempotency_store_error(), None);

    assert_eq!(store_kind, LaunchdFailureKind::IdempotencyStoreInner);
    assert_eq!(store_cause.local_detail(), None);
    assert_eq!(store_cause.filesystem_error(), None);
    assert_eq!(
        store_cause.idempotency_store_error(),
        Some(&expected_store_err)
    );
}
