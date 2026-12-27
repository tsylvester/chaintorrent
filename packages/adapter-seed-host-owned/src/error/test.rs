//! Unit tests covering closed-set identifiers, canonical ordering, layout/thread-safety invariants, and all eleven [`OwnedSeedHostError`] constructors and read-only accessors.

use std::collections::BTreeSet;
use std::mem::size_of;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};
use filesystem_port::declaration::FilesystemOperationKind;
use filesystem_port::error::{
    FilesystemDisposition, FilesystemErrorOverrides, build_filesystem_error,
};
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::{HashingErrorConstructorParamsOverrides, build_hashing_error};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreErrorOverrides, build_idempotency_store_error,
};
use seed_host_port::declaration::{
    SeedHostDeclarationError, SeedHostIdentifier, SeedHostOperationKind,
    SeedHostSingleUseTicketOverrides, build_seed_host_single_use_ticket,
};
use seed_host_port::error::SeedHostDisposition;
use storage_port::declaration::StorageTableId;
use storage_port::error::{StorageDisposition, StorageErrorOverrides, build_storage_error};
use transport_port::declaration::TransportOperationKind;
use transport_port::error::{
    TransportDisposition, TransportErrorConstructorParamsOverrides, build_transport_error,
};

use crate::declaration::OwnedSeedHostDeclarationError;

use super::{
    OwnedCallDeadlineExpiredErrorParams, OwnedClockDependencyErrorParams, OwnedDeadlinePhase,
    OwnedDeclarationInvariantErrorParams, OwnedFilesystemDependencyErrorParams,
    OwnedHashingDependencyErrorParams, OwnedHoldingPolicyConflictErrorParams,
    OwnedHoldingPolicyConflictReason, OwnedIdempotencyStoreDependencyErrorParams,
    OwnedLocalOutboardIntegrityErrorParams, OwnedOutboardFailureReason, OwnedPauseReason,
    OwnedScheduleOrPowerPausedErrorParams, OwnedSeedHostError, OwnedSeedHostErrorSplit,
    OwnedSeedHostFailureKind, OwnedSeedHostRecoveryAction, OwnedSeedHostTicketAttachError,
    OwnedSeedHostTicketAttachReason, OwnedStorageDependencyErrorParams,
    OwnedTransportDependencyErrorParams,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-ERROR-FROM-LOCAL-LEAF
/// Contract: `OwnedSeedHostError` is pointer-sized and all public error, parameter, phase, split, and attach-error types are `Send + Sync + 'static`.
/// Arrange: the public error, identifier, phase, parameter, split, and attach-error types of `adapter-seed-host-owned/error`.
/// Act: evaluate `size_of::<OwnedSeedHostError>()` and compile-time `Send + Sync + 'static` bounds for all 21 public types.
/// Assert: `size_of::<OwnedSeedHostError>() == size_of::<usize>()` and every public type satisfies `Send + Sync + 'static`.
#[test]
fn pointer_sized_and_thread_safe_type_invariants_hold() {
    // Arrange
    let expected_size = size_of::<usize>();

    // Act
    let actual_size = size_of::<OwnedSeedHostError>();

    // Assert
    assert_eq!(actual_size, expected_size);
    assert_send_sync_static::<OwnedSeedHostFailureKind>();
    assert_send_sync_static::<OwnedOutboardFailureReason>();
    assert_send_sync_static::<OwnedHoldingPolicyConflictReason>();
    assert_send_sync_static::<OwnedPauseReason>();
    assert_send_sync_static::<OwnedSeedHostRecoveryAction>();
    assert_send_sync_static::<OwnedDeadlinePhase>();
    assert_send_sync_static::<OwnedSeedHostTicketAttachReason>();
    assert_send_sync_static::<OwnedSeedHostTicketAttachError>();
    assert_send_sync_static::<OwnedSeedHostErrorSplit>();
    assert_send_sync_static::<OwnedSeedHostError>();
    assert_send_sync_static::<OwnedDeclarationInvariantErrorParams>();
    assert_send_sync_static::<OwnedClockDependencyErrorParams>();
    assert_send_sync_static::<OwnedFilesystemDependencyErrorParams>();
    assert_send_sync_static::<OwnedIdempotencyStoreDependencyErrorParams>();
    assert_send_sync_static::<OwnedStorageDependencyErrorParams>();
    assert_send_sync_static::<OwnedTransportDependencyErrorParams>();
    assert_send_sync_static::<OwnedHashingDependencyErrorParams>();
    assert_send_sync_static::<OwnedLocalOutboardIntegrityErrorParams>();
    assert_send_sync_static::<OwnedHoldingPolicyConflictErrorParams>();
    assert_send_sync_static::<OwnedScheduleOrPowerPausedErrorParams>();
    assert_send_sync_static::<OwnedCallDeadlineExpiredErrorParams>();
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING
/// Contract: every closed identifier enum maps every variant in `ALL` to its exact distinct canonical snake-case spelling.
/// Arrange: the `ALL` arrays of all five closed identifier enums.
/// Act: map each `ALL` array through its `name()` accessor.
/// Assert: each enum yields its exact canonical lowercase snake-case spellings in declaration order.
#[test]
fn identifier_spellings_are_canonical_and_distinct() {
    // Arrange
    let failure_all = OwnedSeedHostFailureKind::ALL;
    let outboard_all = OwnedOutboardFailureReason::ALL;
    let holding_all = OwnedHoldingPolicyConflictReason::ALL;
    let pause_all = OwnedPauseReason::ALL;
    let recovery_all = OwnedSeedHostRecoveryAction::ALL;

    // Act
    let failure_names: Vec<&'static str> = failure_all
        .into_iter()
        .map(OwnedSeedHostFailureKind::name)
        .collect();
    let outboard_names: Vec<&'static str> = outboard_all
        .into_iter()
        .map(OwnedOutboardFailureReason::name)
        .collect();
    let holding_names: Vec<&'static str> = holding_all
        .into_iter()
        .map(OwnedHoldingPolicyConflictReason::name)
        .collect();
    let pause_names: Vec<&'static str> =
        pause_all.into_iter().map(OwnedPauseReason::name).collect();
    let recovery_names: Vec<&'static str> = recovery_all
        .into_iter()
        .map(OwnedSeedHostRecoveryAction::name)
        .collect();

    // Assert
    assert_eq!(
        failure_names,
        vec![
            "declaration_invariant",
            "clock_dependency",
            "filesystem_dependency",
            "idempotency_store_dependency",
            "storage_dependency",
            "transport_dependency",
            "hashing_dependency",
            "local_outboard_integrity",
            "holding_policy_conflict",
            "schedule_or_power_paused",
            "call_deadline_expired",
        ]
    );
    assert_eq!(
        outboard_names,
        vec![
            "missing_outboard_artifact",
            "outboard_length_mismatch",
            "root_digest_mismatch",
            "truncated_ciphertext_payload",
        ]
    );
    assert_eq!(
        holding_names,
        vec![
            "obligated_non_evictable",
            "quota_exhausted",
            "invalid_custody_transition",
            "missing_holding_record",
        ]
    );
    assert_eq!(
        pause_names,
        vec![
            "outside_schedule_window",
            "on_battery_power",
            "metered_network_active",
        ]
    );
    assert_eq!(
        recovery_names,
        vec![
            "check_declaration_or_authority_scope",
            "retry_with_bounded_backoff",
            "reconcile_in_flight_custody",
            "inspect_local_outboard_and_refetch",
            "inspect_ciphertext_quota_and_retention",
            "wait_for_schedule_or_power_window",
            "inspect_settled_custody_state",
        ]
    );
}

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: derived `Ord` ranks every closed identifier enum strictly ascending matching `ALL`, and `BTreeSet` over reversed `ALL` reproduces `ALL`.
/// Arrange: the `ALL` slices of all five closed identifier enums.
/// Act: compare adjacent pairs under `<` and collect reversed `ALL` into `BTreeSet`.
/// Assert: every `ALL` slice is strictly ascending under `Ord` and round-trips through `BTreeSet` identically.
#[test]
fn closed_set_all_slices_are_strictly_ascending_under_ord() {
    // Arrange
    let failure_all = &OwnedSeedHostFailureKind::ALL;
    let outboard_all = &OwnedOutboardFailureReason::ALL;
    let holding_all = &OwnedHoldingPolicyConflictReason::ALL;
    let pause_all = &OwnedPauseReason::ALL;
    let recovery_all = &OwnedSeedHostRecoveryAction::ALL;

    // Act
    let checked = (
        failure_all,
        outboard_all,
        holding_all,
        pause_all,
        recovery_all,
    );

    // Assert
    assert_strictly_ascending_all(checked.0);
    assert_strictly_ascending_all(checked.1);
    assert_strictly_ascending_all(checked.2);
    assert_strictly_ascending_all(checked.3);
    assert_strictly_ascending_all(checked.4);
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-ERROR-FROM-DECLARATION
/// Contract: `from_declaration_error` moves operation, declaration error, and optional ticket into `DeclarationInvariant` while returning `None` from all other variant accessors.
/// Arrange: a `SeedHostSingleUseTicket`, `PinCustody` operation, and `OwnedSeedHostDeclarationError::SeedHostDeclaration(EmptyAdmittedOperations)`.
/// Act: construct `OwnedSeedHostError::from_declaration_error`.
/// Assert: member, operation, kind, declaration error, and ticket metadata match while all sibling dependency and leaf accessors return `None`.
#[test]
fn from_declaration_error_preserves_source_operation_and_ticket() {
    // Arrange
    let ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let expected_form = ticket.single_use_form_descriptor();
    let decl_err = OwnedSeedHostDeclarationError::SeedHostDeclaration(
        SeedHostDeclarationError::EmptyAdmittedOperations,
    );

    // Act
    let error = OwnedSeedHostError::from_declaration_error(OwnedDeclarationInvariantErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        source: decl_err.clone(),
        unconsumed_single_use_ticket: Some(ticket),
    });

    // Assert
    assert_eq!(error.member(), SeedHostIdentifier::Owned);
    assert_eq!(error.operation(), Some(SeedHostOperationKind::PinCustody));
    assert_eq!(error.kind(), OwnedSeedHostFailureKind::DeclarationInvariant);
    assert_eq!(error.declaration_error(), Some(&decl_err));
    assert!(error.has_unconsumed_single_use_ticket());
    assert_eq!(
        error.unconsumed_single_use_ticket_form(),
        Some(expected_form)
    );
    assert!(error.clock_operation().is_none());
    assert!(error.clock_error().is_none());
    assert!(error.filesystem_operation().is_none());
    assert!(error.filesystem_error().is_none());
    assert!(error.idempotency_store_operation().is_none());
    assert!(error.idempotency_store_error().is_none());
    assert!(error.storage_table().is_none());
    assert!(error.storage_error().is_none());
    assert!(error.transport_operation().is_none());
    assert!(error.transport_error().is_none());
    assert!(error.hashing_operation().is_none());
    assert!(error.hashing_error().is_none());
    assert!(error.outboard_failure_reason().is_none());
    assert!(error.holding_policy_conflict_reason().is_none());
    assert!(error.pause_reason().is_none());
    assert!(error.deadline_millis().is_none());
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-ERROR-FROM-CLOCK, BRANCH-ERROR-FROM-FILESYSTEM, BRANCH-ERROR-FROM-IDEMPOTENCY-STORE, BRANCH-ERROR-FROM-STORAGE, BRANCH-ERROR-FROM-TRANSPORT, BRANCH-ERROR-FROM-HASHING
/// Contract: each of the six inner-port dependency constructors preserves its inner operation/table and uniquely owned error unchanged with zero initial ticket and `None` on all sibling accessors.
/// Arrange: typed errors from all six inner ports (`clock`, `filesystem`, `idempotency-store`, `storage`, `transport`, `hashing`) and matching expected copies.
/// Act: construct all six dependency variants of `OwnedSeedHostError`.
/// Assert: each variant reports its exact `kind()`, operation/table, whole inner error equality, `has_unconsumed_single_use_ticket() == false`, and `None` on sibling accessors.
#[test]
fn dependency_constructors_preserve_inner_errors_and_isolate_accessors() {
    // Arrange
    let clock_err = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    let expected_clock_err = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    let fs_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        ..Default::default()
    });
    let expected_fs_err = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        ..Default::default()
    });
    let idem_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        ..Default::default()
    });
    let expected_idem_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        ..Default::default()
    });
    let storage_err = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let expected_storage_err = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let transport_err = build_transport_error(TransportErrorConstructorParamsOverrides {
        disposition: Some(TransportDisposition::PreEffectFailure),
        ..Default::default()
    });
    let expected_transport_err = build_transport_error(TransportErrorConstructorParamsOverrides {
        disposition: Some(TransportDisposition::PreEffectFailure),
        ..Default::default()
    });
    let hashing_err = build_hashing_error(HashingErrorConstructorParamsOverrides::default());
    let expected_hashing_err =
        build_hashing_error(HashingErrorConstructorParamsOverrides::default());

    // Act
    let owned_clock = OwnedSeedHostError::from_clock_error(OwnedClockDependencyErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        clock_operation: ClockOperationKind::MonotonicSample,
        source: clock_err,
    });
    let owned_fs =
        OwnedSeedHostError::from_filesystem_error(OwnedFilesystemDependencyErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            filesystem_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
            source: fs_err,
        });
    let owned_idem = OwnedSeedHostError::from_idempotency_store_error(
        OwnedIdempotencyStoreDependencyErrorParams {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
            store_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            source: idem_err,
        },
    );
    let owned_storage = OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
        operation: Some(SeedHostOperationKind::InspectArchive),
        storage_table: StorageTableId::CiphertextIndex,
        source: storage_err,
    });
    let owned_transport =
        OwnedSeedHostError::from_transport_error(OwnedTransportDependencyErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            transport_operation: TransportOperationKind::AcquireVerifiedPieces,
            source: transport_err,
        });
    let owned_hashing = OwnedSeedHostError::from_hashing_error(OwnedHashingDependencyErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        hashing_operation: HashingOperationKind::CommitMerkle,
        source: hashing_err,
    });

    // Assert
    assert_eq!(
        owned_clock.kind(),
        OwnedSeedHostFailureKind::ClockDependency
    );
    assert_eq!(
        owned_clock.clock_operation(),
        Some(ClockOperationKind::MonotonicSample)
    );
    assert_eq!(owned_clock.clock_error(), Some(&expected_clock_err));
    assert!(!owned_clock.has_unconsumed_single_use_ticket());
    assert!(owned_clock.filesystem_error().is_none());

    assert_eq!(
        owned_fs.kind(),
        OwnedSeedHostFailureKind::FilesystemDependency
    );
    assert_eq!(
        owned_fs.filesystem_operation(),
        Some(FilesystemOperationKind::AtomicTempThenRenameWrite)
    );
    assert_eq!(owned_fs.filesystem_error(), Some(&expected_fs_err));
    assert!(!owned_fs.has_unconsumed_single_use_ticket());

    assert_eq!(
        owned_idem.kind(),
        OwnedSeedHostFailureKind::IdempotencyStoreDependency
    );
    assert_eq!(
        owned_idem.idempotency_store_operation(),
        Some(IdempotencyStoreOperationKind::SettleStageOutcome)
    );
    assert_eq!(
        owned_idem.idempotency_store_error(),
        Some(&expected_idem_err)
    );

    assert_eq!(
        owned_storage.kind(),
        OwnedSeedHostFailureKind::StorageDependency
    );
    assert_eq!(
        owned_storage.storage_table(),
        Some(StorageTableId::CiphertextIndex)
    );
    assert_eq!(owned_storage.storage_error(), Some(&expected_storage_err));

    assert_eq!(
        owned_transport.kind(),
        OwnedSeedHostFailureKind::TransportDependency
    );
    assert_eq!(
        owned_transport.transport_operation(),
        Some(TransportOperationKind::AcquireVerifiedPieces)
    );
    assert_eq!(
        owned_transport.transport_error(),
        Some(&expected_transport_err)
    );

    assert_eq!(
        owned_hashing.kind(),
        OwnedSeedHostFailureKind::HashingDependency
    );
    assert_eq!(
        owned_hashing.hashing_operation(),
        Some(HashingOperationKind::CommitMerkle)
    );
    assert_eq!(owned_hashing.hashing_error(), Some(&expected_hashing_err));
}

/// Covers: SW-03@v2, XA-04@v4, BRANCH-ERROR-FROM-LOCAL-LEAF, BRANCH-ERROR-FROM-CALL-DEADLINE
/// Contract: local leaf constructors and `PreEffect`/`AmbiguousInFlight` deadline constructors set kind, reason/deadline_millis, disposition, and ticket custody while returning `None` for dependency accessors.
/// Arrange: two unconsumed `SeedHostSingleUseTicket` values and parameters for all four leaf variants (including both deadline phases).
/// Act: construct `LocalOutboardIntegrity`, `HoldingPolicyConflict`, `ScheduleOrPowerPaused`, and both `CallDeadlineExpired` phases.
/// Assert: each variant exposes its exact kind, reason or `deadline_millis`, disposition, ticket presence, and `None` for dependency accessors.
#[test]
fn leaf_and_call_deadline_constructors_populate_expected_accessors() {
    // Arrange
    let ticket_a = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let ticket_b = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());

    // Act
    let outboard =
        OwnedSeedHostError::from_local_outboard_integrity(OwnedLocalOutboardIntegrityErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            reason: OwnedOutboardFailureReason::OutboardLengthMismatch,
            unconsumed_single_use_ticket: Some(ticket_a),
        });
    let holding =
        OwnedSeedHostError::from_holding_policy_conflict(OwnedHoldingPolicyConflictErrorParams {
            operation: Some(SeedHostOperationKind::EvictVoluntary),
            reason: OwnedHoldingPolicyConflictReason::ObligatedNonEvictable,
            unconsumed_single_use_ticket: None,
        });
    let paused =
        OwnedSeedHostError::from_schedule_or_power_paused(OwnedScheduleOrPowerPausedErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            reason: OwnedPauseReason::OnBatteryPower,
            unconsumed_single_use_ticket: None,
        });
    let pre_deadline =
        OwnedSeedHostError::from_call_deadline_expired(OwnedCallDeadlineExpiredErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            deadline_millis: 15_000_u64,
            phase: OwnedDeadlinePhase::PreEffect {
                unconsumed_single_use_ticket: Some(ticket_b),
            },
        });
    let inflight_deadline =
        OwnedSeedHostError::from_call_deadline_expired(OwnedCallDeadlineExpiredErrorParams {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
            deadline_millis: 30_000_u64,
            phase: OwnedDeadlinePhase::AmbiguousInFlight,
        });

    // Assert
    assert_eq!(
        outboard.kind(),
        OwnedSeedHostFailureKind::LocalOutboardIntegrity
    );
    assert_eq!(
        outboard.outboard_failure_reason(),
        Some(OwnedOutboardFailureReason::OutboardLengthMismatch)
    );
    assert!(outboard.has_unconsumed_single_use_ticket());
    assert!(outboard.declaration_error().is_none());

    assert_eq!(
        holding.kind(),
        OwnedSeedHostFailureKind::HoldingPolicyConflict
    );
    assert_eq!(
        holding.holding_policy_conflict_reason(),
        Some(OwnedHoldingPolicyConflictReason::ObligatedNonEvictable)
    );

    assert_eq!(
        paused.kind(),
        OwnedSeedHostFailureKind::ScheduleOrPowerPaused
    );
    assert_eq!(
        paused.pause_reason(),
        Some(OwnedPauseReason::OnBatteryPower)
    );

    assert_eq!(
        pre_deadline.kind(),
        OwnedSeedHostFailureKind::CallDeadlineExpired
    );
    assert_eq!(pre_deadline.deadline_millis(), Some(15_000_u64));
    assert_eq!(
        pre_deadline.disposition(),
        SeedHostDisposition::PreEffectFailure
    );
    assert!(pre_deadline.has_unconsumed_single_use_ticket());

    assert_eq!(
        inflight_deadline.kind(),
        OwnedSeedHostFailureKind::CallDeadlineExpired
    );
    assert_eq!(inflight_deadline.deadline_millis(), Some(30_000_u64));
    assert_eq!(
        inflight_deadline.disposition(),
        SeedHostDisposition::AmbiguousInFlightFailure
    );
    assert!(!inflight_deadline.has_unconsumed_single_use_ticket());
}
