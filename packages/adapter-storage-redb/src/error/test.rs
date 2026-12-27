//! Unit tests for closed failure-classification identifiers, `Ord`, `Display`, disposition
//! classification, typed inner-error accessors, `Error::source`, thread-safety, and size bounds
//! in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::mem::size_of;

use filesystem_port::declaration::{FilesystemDeclarationError, FilesystemHolderScope};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorCause, FilesystemErrorOverrides,
    SyntheticFilesystemMemberError, SyntheticFilesystemMemberErrorOverrides,
    build_filesystem_error, build_synthetic_filesystem_member_error,
};
use storage_port::declaration::{
    StorageCheckpointOperationKind, StorageDeclarationError, StorageIdentifier,
    StorageRootIdentifier, StorageTableId,
};
use storage_port::error::StorageDisposition;

use crate::declaration::RedbStorageDeclarationError;

use super::{
    LiftRedbStorageErrorDeps, LiftRedbStorageErrorDepsOverrides, LiftRedbStorageErrorFn,
    LiftRedbStorageErrorParams, LiftRedbStorageErrorParamsOverrides, LiftRedbStorageErrorPayload,
    LiftRedbStorageErrorPayloadOverrides, RedbCommitPhase, RedbEngineFailureKind,
    RedbEngineFailureStage, RedbStorageError, RedbStorageFailure,
    RedbStorageFailureConstructionError, RedbStorageFailureParams, RedbStorageFailureParts,
    RedbTableInvariantViolation, build_lift_redb_storage_error_deps,
    build_lift_redb_storage_error_params, build_lift_redb_storage_error_payload,
    lift_redb_storage_error, mock_lift_redb_storage_error,
};

/// Covers: XA-03@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER, BRANCH-CLASSIFICATION-SPELLING-AND-DISPLAY
/// Contract: all four closed classification enums expose strictly ascending ALL slices matching BTreeSet order and distinct canonical snake-case name()/Display spellings, and LiftRedbStorageErrorDeps orders deterministically via Ord.
/// Arrange: ALL slices for RedbEngineFailureStage, RedbEngineFailureKind, RedbCommitPhase, and RedbTableInvariantViolation, plus two LiftRedbStorageErrorDeps values built via build_lift_redb_storage_error_deps.
/// Act: collect reversed ALL slices into BTreeSet, map name() and Display across every variant, and compare deps via Ord::cmp.
/// Assert: every ALL slice is strictly ascending matching BTreeSet order, every name() and Display spelling matches canonical literals, and deps compare Ordering::Equal.
#[test]
fn closed_classification_sets_and_deps_order_and_spellings_match_contract() {
    // Arrange
    let stage_all = RedbEngineFailureStage::ALL;
    let kind_all = RedbEngineFailureKind::ALL;
    let phase_all = RedbCommitPhase::ALL;
    let violation_all = RedbTableInvariantViolation::ALL;
    let deps_a = build_lift_redb_storage_error_deps(LiftRedbStorageErrorDepsOverrides::default());
    let deps_b = build_lift_redb_storage_error_deps(LiftRedbStorageErrorDepsOverrides::default());

    // Act
    let stage_ordered: Vec<RedbEngineFailureStage> = stage_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let kind_ordered: Vec<RedbEngineFailureKind> = kind_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let phase_ordered: Vec<RedbCommitPhase> = phase_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let violation_ordered: Vec<RedbTableInvariantViolation> = violation_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let stage_names = stage_all.map(RedbEngineFailureStage::name);
    let kind_names = kind_all.map(RedbEngineFailureKind::name);
    let phase_names = phase_all.map(RedbCommitPhase::name);
    let violation_names = violation_all.map(RedbTableInvariantViolation::name);
    let stage_display: Vec<String> = stage_all.iter().map(ToString::to_string).collect();
    let kind_display: Vec<String> = kind_all.iter().map(ToString::to_string).collect();
    let phase_display: Vec<String> = phase_all.iter().map(ToString::to_string).collect();
    let violation_display: Vec<String> = violation_all.iter().map(ToString::to_string).collect();

    // Assert
    assert!(stage_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(kind_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(phase_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(violation_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(stage_ordered, stage_all);
    assert_eq!(kind_ordered, kind_all);
    assert_eq!(phase_ordered, phase_all);
    assert_eq!(violation_ordered, violation_all);
    assert_eq!(
        stage_names,
        [
            "database_open",
            "transaction_begin",
            "table_access",
            "commit_sync",
            "savepoint_restore",
            "compaction",
        ]
    );
    assert_eq!(
        kind_names,
        [
            "io_failure",
            "corrupted_store",
            "lock_contention",
            "schema_mismatch",
            "previous_transaction_uncommitted",
            "out_of_space",
            "upgrade_required",
        ]
    );
    assert_eq!(
        phase_names,
        ["pre_durable_write", "in_flight_commit", "post_settlement"]
    );
    assert_eq!(
        violation_names,
        [
            "key_encoding_malformed",
            "value_encoding_malformed",
            "compare_and_swap_conflict",
            "budget_domain_violation",
            "obligated_holding_eviction_refused",
            "persisted_error_forbidden",
        ]
    );
    assert_eq!(stage_display, stage_names);
    assert_eq!(kind_display, kind_names);
    assert_eq!(phase_display, phase_names);
    assert_eq!(violation_display, violation_names);
    assert_eq!(deps_a.cmp(&deps_b), std::cmp::Ordering::Equal);
} // closed_classification_sets_and_deps_order_and_spellings_match_contract

/// Covers: XA-03@v2, XA-04@v4, BRANCH-DISPOSITION-VALUE-REFUSAL-DECLARATION-AND-INVARIANT
/// Contract: Declaration, StorageDeclaration, FilesystemDeclaration, StoreRootOutOfScope, TableInvariant, and CheckpointPrecondition all classify as StorageDisposition::ValueRefusal.
/// Arrange: one instance of each of the six static-declaration and pre-mutation refusal variants.
/// Act: evaluate disposition() across all six variants.
/// Assert: every variant returns StorageDisposition::ValueRefusal.
#[test]
fn declaration_and_invariant_variants_classify_as_value_refusal() {
    // Arrange
    let cases = [
        RedbStorageError::Declaration(Box::new(
            RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots,
        )),
        RedbStorageError::StorageDeclaration(Box::new(
            StorageDeclarationError::InvalidStorageDeclaration,
        )),
        RedbStorageError::FilesystemDeclaration(Box::new(
            FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp,
        )),
        RedbStorageError::StoreRootOutOfScope {
            store_root: StorageRootIdentifier::PlaintextCas,
        },
        RedbStorageError::TableInvariant {
            table_id: StorageTableId::CiphertextIndex,
            violation: RedbTableInvariantViolation::BudgetDomainViolation,
        },
        RedbStorageError::CheckpointPrecondition {
            store_root: StorageRootIdentifier::JobStore,
            operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
        },
    ];

    // Act
    let dispositions: Vec<StorageDisposition> =
        cases.iter().map(RedbStorageError::disposition).collect();

    // Assert
    assert_eq!(
        dispositions,
        vec![StorageDisposition::ValueRefusal; cases.len()]
    );
} // declaration_and_invariant_variants_classify_as_value_refusal

/// Covers: XA-04@v4, BRANCH-DISPOSITION-INNER-FILESYSTEM-MIRROR
/// Contract: RedbStorageError::Filesystem mirrors all four FilesystemDisposition variants 1-to-1 onto StorageDisposition while keeping the inner FilesystemError unchanged.
/// Arrange: four RedbStorageError::Filesystem instances covering ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure via build_filesystem_error.
/// Act: evaluate disposition() on each outer error and inspect the preserved inner FilesystemError disposition.
/// Assert: all four dispositions match 1-to-1 and each inner FilesystemError retains its exact original FilesystemDisposition.
#[test]
fn filesystem_variant_mirrors_inner_disposition_one_to_one() {
    // Arrange
    let pairs = [
        (
            FilesystemDisposition::ValueRefusal,
            StorageDisposition::ValueRefusal,
        ),
        (
            FilesystemDisposition::PreEffectFailure,
            StorageDisposition::PreEffectFailure,
        ),
        (
            FilesystemDisposition::SettledPostEffectFailure,
            StorageDisposition::SettledPostEffectFailure,
        ),
        (
            FilesystemDisposition::AmbiguousInFlightFailure,
            StorageDisposition::AmbiguousInFlightFailure,
        ),
    ];
    let cases: Vec<(RedbStorageError, FilesystemDisposition, StorageDisposition)> = pairs
        .into_iter()
        .map(|(fs_disp, expected_storage_disp)| {
            let err = RedbStorageError::Filesystem(Box::new(build_filesystem_error(
                FilesystemErrorOverrides {
                    disposition: Some(fs_disp),
                    ..FilesystemErrorOverrides::default()
                },
            )));
            (err, fs_disp, expected_storage_disp)
        })
        .collect();

    // Act
    let observed: Vec<(StorageDisposition, Option<FilesystemDisposition>)> = cases
        .iter()
        .map(|(err, _, _)| {
            (
                err.disposition(),
                err.filesystem_error().map(FilesystemError::disposition),
            )
        })
        .collect();

    // Assert
    for ((actual_storage, actual_fs), (_, expected_fs, expected_storage)) in
        observed.into_iter().zip(cases.iter())
    {
        assert_eq!(actual_storage, *expected_storage);
        assert_eq!(actual_fs, Some(*expected_fs));
    }
} // filesystem_variant_mirrors_inner_disposition_one_to_one

/// Covers: XA-03@v2, XA-04@v4, BRANCH-DISPOSITION-COMMIT-PHASE-MAPPING
/// Contract: RedbCommitPhase::into_disposition, CallDeadlineExceeded, and Engine map PreDurableWrite to PreEffectFailure, InFlightCommit to AmbiguousInFlightFailure, and PostSettlement to SettledPostEffectFailure.
/// Arrange: all three RedbCommitPhase variants plus CallDeadlineExceeded and Engine errors for each phase.
/// Act: project dispositions directly via RedbCommitPhase::into_disposition and through RedbStorageError::disposition.
/// Assert: all three projection paths produce identical PreEffectFailure, AmbiguousInFlightFailure, and SettledPostEffectFailure outcomes.
#[test]
fn commit_phase_deadline_and_engine_map_exact_dispositions() {
    // Arrange
    let phases = RedbCommitPhase::ALL;
    let deadline_errors = phases.map(|phase| RedbStorageError::CallDeadlineExceeded {
        store_root: StorageRootIdentifier::Configuration,
        phase,
        deadline_millis: 5_000,
    });
    let engine_errors = phases.map(|phase| RedbStorageError::Engine {
        store_root: StorageRootIdentifier::OwnedCiphertext,
        stage: RedbEngineFailureStage::CommitSync,
        kind: RedbEngineFailureKind::LockContention,
        phase,
    });

    // Act
    let direct = phases.map(RedbCommitPhase::into_disposition);
    let from_deadline = deadline_errors
        .each_ref()
        .map(RedbStorageError::disposition);
    let from_engine = engine_errors.each_ref().map(RedbStorageError::disposition);

    // Assert
    let expected = [
        StorageDisposition::PreEffectFailure,
        StorageDisposition::AmbiguousInFlightFailure,
        StorageDisposition::SettledPostEffectFailure,
    ];
    assert_eq!(direct, expected);
    assert_eq!(from_deadline, expected);
    assert_eq!(from_engine, expected);
} // commit_phase_deadline_and_engine_map_exact_dispositions

/// Covers: XA-04@v4, BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-UPSTREAM
/// Contract: Declaration, StorageDeclaration, FilesystemDeclaration, and Filesystem expose their exact inner error on the matching typed accessor and Error::source(), return None on non-matching accessors, and preserve nested opaque-source downcasting across FilesystemError.
/// Arrange: one instance of each of the four upstream error variants, with Filesystem wrapping a SyntheticFilesystemMemberError opaque member source.
/// Act: query all four typed accessors, downcast Error::source() on each variant, and downcast the nested opaque source inside FilesystemError.
/// Assert: each matching accessor and Error::source() downcast returns the exact inner error, all non-matching accessors return None, and nested SyntheticFilesystemMemberError downcasting succeeds intact.
#[test]
fn upstream_variants_expose_typed_accessors_and_downcastable_error_source() {
    // Arrange
    let decl_inner = RedbStorageDeclarationError::InvalidFinalityContract;
    let decl_err = RedbStorageError::Declaration(Box::new(decl_inner.clone()));

    let storage_decl_inner = StorageDeclarationError::InvalidStorageDeclaration;
    let storage_decl_err =
        RedbStorageError::StorageDeclaration(Box::new(storage_decl_inner.clone()));

    let fs_decl_inner = FilesystemDeclarationError::IdentityPartitionDisallowedForScope {
        holder_scope: FilesystemHolderScope::TemporaryDirectory,
    };
    let fs_decl_err = RedbStorageError::FilesystemDeclaration(Box::new(fs_decl_inner.clone()));

    let synthetic_fs_member =
        build_synthetic_filesystem_member_error(SyntheticFilesystemMemberErrorOverrides {
            label: Some("redb-inner-fs-sync-io".to_owned()),
            code: Some(42),
        });
    let fs_inner = build_filesystem_error(FilesystemErrorOverrides {
        disposition: Some(FilesystemDisposition::PreEffectFailure),
        cause: Some(FilesystemErrorCause::MemberSource(Box::new(
            synthetic_fs_member.clone(),
        ))),
        ..FilesystemErrorOverrides::default()
    });
    let fs_err = RedbStorageError::Filesystem(Box::new(fs_inner));

    // Act
    let decl_source = decl_err
        .source()
        .and_then(|src| src.downcast_ref::<RedbStorageDeclarationError>());
    let storage_decl_source = storage_decl_err
        .source()
        .and_then(|src| src.downcast_ref::<StorageDeclarationError>());
    let fs_decl_source = fs_decl_err
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemDeclarationError>());
    let fs_source = fs_err
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemError>());
    let nested_synthetic = fs_source
        .and_then(FilesystemError::downcast_member_source_ref::<SyntheticFilesystemMemberError>);

    // Assert
    assert_eq!(decl_err.declaration_error(), Some(&decl_inner));
    assert_eq!(decl_err.storage_declaration_error(), None);
    assert_eq!(decl_err.filesystem_declaration_error(), None);
    assert_eq!(decl_err.filesystem_error(), None);
    assert_eq!(decl_source, Some(&decl_inner));

    assert_eq!(storage_decl_err.declaration_error(), None);
    assert_eq!(
        storage_decl_err.storage_declaration_error(),
        Some(&storage_decl_inner)
    );
    assert_eq!(storage_decl_err.filesystem_declaration_error(), None);
    assert_eq!(storage_decl_err.filesystem_error(), None);
    assert_eq!(storage_decl_source, Some(&storage_decl_inner));

    assert_eq!(fs_decl_err.declaration_error(), None);
    assert_eq!(fs_decl_err.storage_declaration_error(), None);
    assert_eq!(
        fs_decl_err.filesystem_declaration_error(),
        Some(&fs_decl_inner)
    );
    assert_eq!(fs_decl_err.filesystem_error(), None);
    assert_eq!(fs_decl_source, Some(&fs_decl_inner));

    assert_eq!(fs_err.declaration_error(), None);
    assert_eq!(fs_err.storage_declaration_error(), None);
    assert_eq!(fs_err.filesystem_declaration_error(), None);
    assert!(fs_err.filesystem_error().is_some());
    assert!(fs_source.is_some());
    assert_eq!(nested_synthetic, Some(&synthetic_fs_member));
} // upstream_variants_expose_typed_accessors_and_downcastable_error_source

/// Covers: XA-03@v2, XA-04@v4, BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-ADAPTER-ORIGINATED
/// Contract: all five adapter-originated variants return None on every typed upstream accessor and on Error::source() so zero redb vendor handles escape.
/// Arrange: one instance of StoreRootOutOfScope, TableInvariant, CheckpointPrecondition, CallDeadlineExceeded, and Engine.
/// Act: query all four typed accessors and std::error::Error::source() on each variant.
/// Assert: every accessor and Error::source() returns None across all five variants.
#[test]
fn adapter_originated_variants_report_no_upstream_accessor_or_error_source() {
    // Arrange
    let cases = [
        RedbStorageError::StoreRootOutOfScope {
            store_root: StorageRootIdentifier::LogsAndMetrics,
        },
        RedbStorageError::TableInvariant {
            table_id: StorageTableId::StateViews,
            violation: RedbTableInvariantViolation::PersistedErrorForbidden,
        },
        RedbStorageError::CheckpointPrecondition {
            store_root: StorageRootIdentifier::Configuration,
            operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
        },
        RedbStorageError::CallDeadlineExceeded {
            store_root: StorageRootIdentifier::JobStore,
            phase: RedbCommitPhase::PreDurableWrite,
            deadline_millis: 2_500,
        },
        RedbStorageError::Engine {
            store_root: StorageRootIdentifier::PlaintextCas,
            stage: RedbEngineFailureStage::DatabaseOpen,
            kind: RedbEngineFailureKind::CorruptedStore,
            phase: RedbCommitPhase::PreDurableWrite,
        },
    ];

    // Act
    let results: Vec<(bool, bool, bool, bool, bool)> = cases
        .iter()
        .map(|err| {
            (
                err.declaration_error().is_none(),
                err.storage_declaration_error().is_none(),
                err.filesystem_declaration_error().is_none(),
                err.filesystem_error().is_none(),
                err.source().is_none(),
            )
        })
        .collect();

    // Assert
    assert_eq!(results, vec![(true, true, true, true, true); cases.len()]);
} // adapter_originated_variants_report_no_upstream_accessor_or_error_source

/// Covers: XA-03@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: every owned error, failure, construction-error, params, parts, and payload type is Send + Sync + 'static, RedbStorageError stays compact (< 128 bytes), and both lift_redb_storage_error and mock_lift_redb_storage_error conform to LiftRedbStorageErrorFn.
/// Arrange: compile-time Send + Sync + 'static bound helper, LiftRedbStorageErrorFn function-pointer coercions, and built mock_lift_redb_storage_error inputs.
/// Act: evaluate size_of::<RedbStorageError>(), coerce both functions to LiftRedbStorageErrorFn, and invoke mock_lift_redb_storage_error.
/// Assert: all owned types satisfy Send + Sync + 'static, size_of::<RedbStorageError>() < 128 bytes, function pointers coerce cleanly, and mock_lift_redb_storage_error returns a Redb StorageError.
#[test]
fn owned_error_types_are_thread_safe_compact_and_match_four_slot_fn_alias() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    let prod_fn: LiftRedbStorageErrorFn = lift_redb_storage_error;
    let mock_fn: LiftRedbStorageErrorFn = mock_lift_redb_storage_error;
    let deps = build_lift_redb_storage_error_deps(LiftRedbStorageErrorDepsOverrides::default());
    let params =
        build_lift_redb_storage_error_params(LiftRedbStorageErrorParamsOverrides::default());
    let payload =
        build_lift_redb_storage_error_payload(LiftRedbStorageErrorPayloadOverrides::default());

    // Act
    assert_send_sync_static::<RedbStorageError>();
    assert_send_sync_static::<RedbStorageFailure>();
    assert_send_sync_static::<RedbStorageFailureParams>();
    assert_send_sync_static::<RedbStorageFailureParts>();
    assert_send_sync_static::<RedbStorageFailureConstructionError>();
    assert_send_sync_static::<LiftRedbStorageErrorDeps>();
    assert_send_sync_static::<LiftRedbStorageErrorParams>();
    assert_send_sync_static::<LiftRedbStorageErrorPayload>();
    let error_size = size_of::<RedbStorageError>();
    let mocked = mock_fn(&deps, params, payload);

    // Assert
    assert!(error_size < 128);
    assert!(!std::ptr::fn_addr_eq(prod_fn, mock_fn));
    assert_eq!(mocked.member_id(), Some(StorageIdentifier::Redb));
} // owned_error_types_are_thread_safe_compact_and_match_four_slot_fn_alias
