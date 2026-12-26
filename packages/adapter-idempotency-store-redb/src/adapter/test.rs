//! Unit tests proving `RedbIdempotencyStoreAdapter::try_new`, accessors, secret-free `Debug`, `Send + Sync + 'static` bounds, and `mock.rs` builders for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use at_rest_cipher_port::call::{AtRestCipherCallDeps, SharedAtRestCipherPort};
use at_rest_cipher_port::declaration::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherIdentifier,
    AtRestCipherOperation,
};
use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPreEffectDisposition,
};
use at_rest_cipher_port::port_substitute::{
    AtRestSubstituteServiceState, InMemoryAtRestCipherPort,
    InMemoryAtRestCipherPortConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockRefusalDetail,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParams, FilesystemSubstituteState,
    SUBSTITUTE_INTEGRITY_KEY_BYTES,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreStageOperationKind,
};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, arb_malformed_principal_id,
};

use crate::declaration::{
    DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
    DeclareRedbIdempotencyStorePayload, RedbDeclarationError, RedbDeclarationScopeKind,
    declare_redb_idempotency_store,
};
use crate::error::{
    RedbErrorCauseKind, RedbIdempotencyStoreCause, RedbStorageFailureDetail,
    RedbStorageFailureDetailParams, RedbStorageFailureKind,
};
use crate::settings::DEFAULT_CALL_DEADLINE_MILLIS;

use super::interface::{
    REDB_ADAPTER_INVOKE_SPAN_NAME, REDB_STORE_DIRECTORY_SEGMENT, REDB_STORE_FILE_SUFFIX,
    REDB_STORED_RECORD_FORMAT_VERSION, RedbIdempotencyStoreAdapter,
    RedbIdempotencyStoreAdapterConstructorParams,
};
use super::mock::{
    RedbIdempotencyStoreAdapterConstructorParamsOverrides,
    build_redb_idempotency_store_adapter_constructor_params, default_redb_filesystem_declaration,
};
use super::test_harness::{
    TEST_INITIAL_MONOTONIC_MILLIS, TEST_INITIAL_WALL_MILLIS, TestAdapterHarness,
    canonical_clock_declaration, holder_scoped_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn make_base_collaborators() -> (
    CallClockDeps,
    FilesystemDeclaration,
    FilesystemPortSubstitute,
    AtRestCipherDeclaration,
    AtRestCipherCallDeps,
) {
    let clock_decl = canonical_clock_declaration();
    let clock = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: clock_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: TEST_INITIAL_WALL_MILLIS,
        initial_monotonic_millis: TEST_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: 0,
        couple_retry_wait_to_wall_clock: false,
        queued_faults: Vec::new(),
    })
    .expect("clock valid");
    let clock_deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(clock),
            },
        )]),
    };
    let fs_decl = default_redb_filesystem_declaration(DEFAULT_CALL_DEADLINE_MILLIS);
    let integrity_key = boundary_wrappers::secret_wrapper::SecretWrapper::try_new(
        boundary_wrappers::secret_wrapper::SecretWrapperConstructorParams {
            form_descriptor: boundary_wrappers::secret_wrapper::SecretFormDescriptor::WrappingKey {
                declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
            },
            secret_bytes: vec![0x33_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES],
        },
    )
    .expect("key valid");
    let fs = FilesystemPortSubstitute::try_new(FilesystemPortSubstituteConstructorParams {
        declaration: fs_decl.clone(),
        initial_state: FilesystemSubstituteState::Healthy,
        integrity_key,
    })
    .expect("fs valid");
    let cipher_decl =
        AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
            identifier: AtRestCipherIdentifier::Aes256Gcm,
        });
    let cipher = Arc::new(
        InMemoryAtRestCipherPort::try_new(InMemoryAtRestCipherPortConstructorParams {
            declaration: cipher_decl.clone(),
            initial_state: AtRestSubstituteServiceState::Operational,
            deterministic_seed: [0x77_u8; 32],
            max_tracked_ciphertexts: 256,
        })
        .expect("cipher valid"),
    );
    let cipher_shared: SharedAtRestCipherPort = cipher;
    let cipher_deps = AtRestCipherCallDeps {
        members: BTreeMap::from([(AtRestCipherIdentifier::Aes256Gcm, cipher_shared)]),
    };
    (clock_deps, fs_decl, fs, cipher_decl, cipher_deps)
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-TRY-NEW-NON-HOLDER-SCOPED-REFUSED
/// Contract: RedbIdempotencyStoreAdapter::try_new refuses a StaticFullCapability declaration with ValueRefusal and ScopePlanParamsMismatch.
/// Arrange: a StaticFullCapability RedbIdempotencyStoreDeclaration alongside valid inner collaborators.
/// Act: call RedbIdempotencyStoreAdapter::try_new.
/// Assert: returns Err(RedbIdempotencyStoreError) with ValueRefusal and Declaration(ScopePlanParamsMismatch { scope_kind: StaticFullCapability }).
#[test]
fn try_new_refuses_static_full_capability_declaration() {
    // Arrange
    let static_decl = declare_redb_idempotency_store(
        &DeclareRedbIdempotencyStoreDeps {},
        DeclareRedbIdempotencyStoreParams {},
        DeclareRedbIdempotencyStorePayload::StaticFullCapability,
    )
    .expect("static declaration valid");
    let (clock_deps, fs_decl, fs, cipher_decl, cipher_deps) = make_base_collaborators();
    let params = build_redb_idempotency_store_adapter_constructor_params(
        clock_deps,
        Box::new(fs),
        cipher_deps,
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            declaration: Some(static_decl),
            holder_principal: None,
            filesystem_declaration: Some(fs_decl),
            at_rest_cipher_declaration: Some(cipher_decl),
        },
    );

    // Act
    let err = RedbIdempotencyStoreAdapter::try_new(params)
        .expect_err("StaticFullCapability declaration must be refused");

    // Assert
    assert_eq!(err.disposition(), IdempotencyStoreDisposition::ValueRefusal);
    assert_eq!(err.cause_kind(), RedbErrorCauseKind::Declaration);
    assert_eq!(
        err.cause(),
        &RedbIdempotencyStoreCause::Declaration(Box::new(
            RedbDeclarationError::ScopePlanParamsMismatch {
                scope_kind: RedbDeclarationScopeKind::StaticFullCapability,
            }
        ))
    );
    assert_eq!(
        err.operation_kind(),
        IdempotencyStoreStageOperationKind::AcquireStageLease.to_operation_kind()
    );
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-TRY-NEW-PRINCIPAL-RECEIPT-REFUSED
/// Contract: RedbIdempotencyStoreAdapter::try_new refuses a malformed or all-zero holder PrincipalId with ValueRefusal and Storage(CustodyInvariant).
/// Arrange: a HolderScoped declaration paired with a corrupted PrincipalId failing decode_receipt.
/// Act: call RedbIdempotencyStoreAdapter::try_new.
/// Assert: returns Err(RedbIdempotencyStoreError) with ValueRefusal and Storage(CustodyInvariant).
#[test]
fn try_new_refuses_corrupted_holder_principal_receipt() {
    // Arrange
    let (clock_deps, fs_decl, fs, cipher_decl, cipher_deps) = make_base_collaborators();
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let corrupted_principal = proptest::strategy::ValueTree::current(
        &proptest::strategy::Strategy::new_tree(
            &arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20),
            &mut runner,
        )
        .expect("malformed principal strategy generates"),
    );
    let params = build_redb_idempotency_store_adapter_constructor_params(
        clock_deps,
        Box::new(fs),
        cipher_deps,
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            declaration: Some(holder_scoped_declaration(
                "bad.principal",
                DEFAULT_CALL_DEADLINE_MILLIS,
            )),
            holder_principal: Some(corrupted_principal),
            filesystem_declaration: Some(fs_decl),
            at_rest_cipher_declaration: Some(cipher_decl),
        },
    );

    // Act
    let err = RedbIdempotencyStoreAdapter::try_new(params)
        .expect_err("corrupted principal receipt must be refused");

    // Assert
    assert_eq!(err.disposition(), IdempotencyStoreDisposition::ValueRefusal);
    assert_eq!(err.cause_kind(), RedbErrorCauseKind::Storage);
    assert_eq!(
        err.storage_failure(),
        Some(RedbStorageFailureDetail::new(
            RedbStorageFailureDetailParams {
                failure_kind: RedbStorageFailureKind::CustodyInvariant,
                table_kind: None,
            }
        ))
    );
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-TRY-NEW-INNER-COLLABORATOR-UNWIRED
/// Contract: RedbIdempotencyStoreAdapter::try_new refuses construction with PreEffectFailure preserving ClockError or AtRestCipherError(UnselectedIdentifier) when OsClock or Aes256Gcm is unwired.
/// Arrange: one constructor params omitting OsClock from clock_deps and one omitting Aes256Gcm from at_rest_cipher_deps.
/// Act: call RedbIdempotencyStoreAdapter::try_new on both parameter sets.
/// Assert: missing OsClock returns PreEffectFailure carrying ClockError(UnselectedIdentifier(OsClock)) and missing Aes256Gcm returns PreEffectFailure carrying AtRestCipherError(UnselectedIdentifier(Aes256Gcm)).
#[test]
fn try_new_refuses_unwired_inner_clock_or_cipher_collaborators() {
    // Arrange
    let (_, fs_decl_a, fs_a, cipher_decl_a, cipher_deps_a) = make_base_collaborators();
    let missing_clock_params = build_redb_idempotency_store_adapter_constructor_params(
        CallClockDeps {
            members: BTreeMap::new(),
        },
        Box::new(fs_a),
        cipher_deps_a,
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(fs_decl_a),
            at_rest_cipher_declaration: Some(cipher_decl_a),
            ..Default::default()
        },
    );
    let (clock_deps_b, fs_decl_b, fs_b, cipher_decl_b, _) = make_base_collaborators();
    let missing_cipher_params = build_redb_idempotency_store_adapter_constructor_params(
        clock_deps_b,
        Box::new(fs_b),
        AtRestCipherCallDeps {
            members: BTreeMap::new(),
        },
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(fs_decl_b),
            at_rest_cipher_declaration: Some(cipher_decl_b),
            ..Default::default()
        },
    );

    // Act
    let clock_err = RedbIdempotencyStoreAdapter::try_new(missing_clock_params)
        .expect_err("unwired OsClock must be refused");
    let cipher_err = RedbIdempotencyStoreAdapter::try_new(missing_cipher_params)
        .expect_err("unwired Aes256Gcm must be refused");

    // Assert
    assert_eq!(
        clock_err.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(clock_err.cause_kind(), RedbErrorCauseKind::Clock);
    assert_eq!(
        clock_err.clock_error(),
        Some(&ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::PreEffectFailure,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            }),
        }))
    );
    assert_eq!(
        cipher_err.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(cipher_err.cause_kind(), RedbErrorCauseKind::AtRestCipher);
    assert_eq!(
        cipher_err.at_rest_cipher_error(),
        Some(&AtRestCipherError::new(AtRestCipherErrorNewParams {
            operation: AtRestCipherOperation::Seal,
            failure: AtRestCipherTypedFailure::PreEffectRefusal {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                detail: AtRestLiveRefusalDetail::UnselectedIdentifier {
                    identifier: AtRestCipherIdentifier::Aes256Gcm,
                },
                recoverable_input: None,
            },
        }))
    );
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-TRY-NEW-INNER-DECLARATIONS-REFUSED
/// Contract: RedbIdempotencyStoreAdapter::try_new refuses incompatible inner ClockDeclaration or FilesystemDeclaration via verify_inner_declarations under ValueRefusal.
/// Arrange: one params with WallClockReadOnly clock declaration (missing MonotonicSample) and one with ConfigurationStore filesystem declaration.
/// Act: call RedbIdempotencyStoreAdapter::try_new on both invalid inner declarations.
/// Assert: both fail with ValueRefusal and RedbErrorCauseKind::Declaration preserving the exact RedbDeclarationError variant.
#[test]
fn try_new_refuses_incompatible_inner_declarations() {
    // Arrange
    let narrow_clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallClockReadOnly,
        accepted_request_forms: BTreeSet::from([ClockRequestForm::WallClockSample]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("narrow clock decl valid");
    let narrow_clock = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: narrow_clock_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: TEST_INITIAL_WALL_MILLIS,
        initial_monotonic_millis: TEST_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: 0,
        couple_retry_wait_to_wall_clock: false,
        queued_faults: Vec::new(),
    })
    .expect("clock sub valid");
    let bad_clock_deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: narrow_clock_decl,
                port: Box::new(narrow_clock),
            },
        )]),
    };
    let (_, fs_decl_a, fs_a, cipher_decl_a, cipher_deps_a) = make_base_collaborators();
    let bad_clock_params = build_redb_idempotency_store_adapter_constructor_params(
        bad_clock_deps,
        Box::new(fs_a),
        cipher_deps_a,
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(fs_decl_a),
            at_rest_cipher_declaration: Some(cipher_decl_a),
            ..Default::default()
        },
    );

    let (clock_deps_b, _, fs_b, cipher_decl_b, cipher_deps_b) = make_base_collaborators();
    let wrong_fs_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: false,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::new(),
        max_supported_io_bytes: 1_024,
        max_supported_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
    })
    .expect("wrong scope fs decl valid");
    let bad_fs_params = build_redb_idempotency_store_adapter_constructor_params(
        clock_deps_b,
        Box::new(fs_b),
        cipher_deps_b,
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(wrong_fs_decl),
            at_rest_cipher_declaration: Some(cipher_decl_b),
            ..Default::default()
        },
    );

    // Act
    let clock_decl_err = RedbIdempotencyStoreAdapter::try_new(bad_clock_params)
        .expect_err("insufficient clock authority scope must be refused");
    let fs_decl_err = RedbIdempotencyStoreAdapter::try_new(bad_fs_params)
        .expect_err("wrong filesystem holder scope must be refused");

    // Assert
    assert_eq!(
        clock_decl_err.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        clock_decl_err.declaration_error(),
        Some(&RedbDeclarationError::InvalidInnerClockAuthorityScope {
            expected_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            actual_scope: ClockAuthorityScope::WallClockReadOnly,
        })
    );
    assert_eq!(
        fs_decl_err.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        fs_decl_err.declaration_error(),
        Some(&RedbDeclarationError::InvalidInnerFilesystemHolderScope {
            expected_scope: FilesystemHolderScope::JobAndIdempotencyStore,
            actual_scope: FilesystemHolderScope::ConfigurationStore,
        })
    );
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-TRY-NEW-VALID-ACCESSORS-AND-DEBUG
/// Contract: valid construction performs zero host I/O, exposes declaration() and holder_principal(), satisfies Send + Sync + 'static, and renders secret-free Debug diagnostics across both adapter and constructor params.
/// Arrange: valid TestAdapterHarness with namespace "tmp" (proving leading "stores/" avoids reserved staging collision) and standalone constructor params.
/// Act: inspect constants, declaration(), holder_principal(), filesystem snapshot before any invoke, and Debug formatting.
/// Assert: constants match specification, zero filesystem entries exist pre-invoke, and Debug outputs include form descriptors while omitting port internals and raw bytes.
#[test]
fn try_new_valid_performs_zero_io_and_exposes_secret_free_debug_and_accessors() {
    // Arrange
    assert_send_sync_static::<RedbIdempotencyStoreAdapterConstructorParams>();
    assert_send_sync_static::<RedbIdempotencyStoreAdapter>();
    let harness = TestAdapterHarness::new("tmp");
    let (clock_deps, fs_decl, fs, cipher_decl, cipher_deps) = make_base_collaborators();
    let ctor_params = build_redb_idempotency_store_adapter_constructor_params(
        clock_deps,
        Box::new(fs),
        cipher_deps,
        RedbIdempotencyStoreAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(fs_decl),
            at_rest_cipher_declaration: Some(cipher_decl),
            ..Default::default()
        },
    );

    // Act
    let adapter_debug = format!("{:?}", harness.adapter);
    let params_debug = format!("{ctor_params:?}");
    let fs_snap = harness.filesystem.inspect_snapshot(
        filesystem_port::port_substitute::InspectFilesystemSubstituteSnapshotParams,
        filesystem_port::port_substitute::InspectFilesystemSubstituteSnapshotPayload,
    );

    // Assert
    assert_eq!(REDB_STORE_DIRECTORY_SEGMENT, "stores");
    assert_eq!(REDB_STORE_FILE_SUFFIX, ".redb");
    assert_eq!(REDB_STORED_RECORD_FORMAT_VERSION, 1_u8);
    assert_eq!(
        REDB_ADAPTER_INVOKE_SPAN_NAME,
        "adapter_idempotency_store_redb.invoke"
    );
    assert_eq!(
        harness
            .adapter
            .declaration()
            .holder_plan_params()
            .expect("holder plan params present")
            .namespace()
            .as_str(),
        "tmp"
    );
    assert_eq!(
        harness.adapter.holder_principal().form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(fs_snap.committed_regular_file_count, 0);
    assert!(adapter_debug.contains("RedbIdempotencyStoreAdapter"));
    assert!(adapter_debug.contains("EvmBytes20"));
    assert!(!adapter_debug.contains("filesystem_port"));
    assert!(!adapter_debug.contains("clock_deps"));
    assert!(params_debug.contains("RedbIdempotencyStoreAdapterConstructorParams"));
    assert!(params_debug.contains("EvmBytes20"));
    assert!(!params_debug.contains("filesystem_port"));
}

/// Covers: XA-03@v2, CR-07@v3, BRANCH-TRY-NEW-VALID-ACCESSORS-AND-DEBUG
/// Contract: dropping a woken-but-unpolled StoreCoordinator waiter forwards the wakeup to the next queued waiter without deadlock.
/// Arrange: an active StoreCoordinator turn guard and two queued AcquireTurnFuture waiters (waiter_b and waiter_c) armed with wake counters.
/// Act: drop the active turn guard (popping and waking waiter_b), drop waiter_b without polling it, then poll waiter_c.
/// Assert: dropping waiter_b immediately increments waiter_c's wake counter and waiter_c acquires the turn on its next poll.
#[test]
fn coordinator_forwards_wakeup_when_popped_waiter_is_cancelled_before_poll() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // Arrange
    let coordinator = super::interface::StoreCoordinator::new();
    let noop_arc = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker_b = Arc::new(CountWaker(AtomicUsize::new(0)));
    let waker_c = Arc::new(CountWaker(AtomicUsize::new(0)));
    let w_a = Waker::from(Arc::clone(&noop_arc));
    let w_b = Waker::from(Arc::clone(&waker_b));
    let w_c = Waker::from(Arc::clone(&waker_c));
    let mut cx_a = Context::from_waker(&w_a);
    let mut cx_b = Context::from_waker(&w_b);
    let mut cx_c = Context::from_waker(&w_c);

    let mut fut_a = Box::pin(coordinator.acquire_turn());
    let Poll::Ready(guard_a) = Pin::as_mut(&mut fut_a).poll(&mut cx_a) else {
        panic!("first turn must be immediately ready");
    };
    let mut fut_b = Box::pin(coordinator.acquire_turn());
    let mut fut_c = Box::pin(coordinator.acquire_turn());
    assert!(Pin::as_mut(&mut fut_b).poll(&mut cx_b).is_pending());
    assert!(Pin::as_mut(&mut fut_c).poll(&mut cx_c).is_pending());

    // Act
    drop(guard_a);
    assert_eq!(waker_b.0.load(Ordering::SeqCst), 1);
    assert_eq!(waker_c.0.load(Ordering::SeqCst), 0);
    drop(fut_b);
    let wake_c_after_cancel = waker_c.0.load(Ordering::SeqCst);
    let poll_c = Pin::as_mut(&mut fut_c).poll(&mut cx_c);

    // Assert
    assert_eq!(wake_c_after_cancel, 1);
    assert!(poll_c.is_ready());
}
