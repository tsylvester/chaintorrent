//! Static thread-safety (`Send + Sync + 'static`), four-slot function-pointer signature, function-mock, and success-return projection tests for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use crate::declaration::{
    SeedHostIdentifier, SeedHostOperationKind, SeedHostOutputFormOverrides,
    build_seed_host_output_form,
};

use super::interface::{
    ReconcileSeedHostFn, SeedHostReconcileDeps, SeedHostReconcileDomain, SeedHostReconcileError,
    SeedHostReconcileErrorInstrumentationView, SeedHostReconcileErrorKind,
    SeedHostReconcileFailureDisposition, SeedHostReconcileFuture, SeedHostReconcileOutputViolation,
    SeedHostReconcileOutputViolationKind, SeedHostReconcileParams, SeedHostReconcilePayload,
    SeedHostReconcileRegisteredMember, SeedHostReconcileResolutionKind,
    SeedHostReconcileSuccessReturn, SeedHostReconcileValidationError,
    SeedHostReconciledInFlightRecord, SeedHostSettledReplayRecord,
    SeedHostStoreRecordIntegrityError, SeedHostStoreRecordIntegrityKind,
};
use super::mock::{
    SeedHostReconcileParamsOverrides, SeedHostReconciledInFlightRecordOverrides,
    SeedHostSettledReplayRecordOverrides, build_seed_host_reconcile_deps,
    build_seed_host_reconcile_params, build_seed_host_reconcile_payload,
    build_seed_host_reconciled_in_flight_record, build_seed_host_settled_replay_record,
    mock_reconcile_seed_host,
};
use super::reconcile_seed_host;
use super::test_harness::{TestResult, poll_ready};

fn assert_send<T: Send>() {}
fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-UNSELECTED-SEED-HOST@v3
/// Contract: reconcile_seed_host satisfies ReconcileSeedHostFn, returns a Send future refusing unregistered members with UnselectedMember, and every public reconcile bundle, success record, and error type is Send + Sync + 'static.
/// Arrange: assign reconcile_seed_host to ReconcileSeedHostFn and build default empty-member deps, Owned params, and payload.
/// Act: evaluate static Send/Sync/'static bounds and poll entrypoint(&deps, params, payload) to completion.
/// Assert: every public reconcile type satisfies Send + Sync + 'static, SeedHostReconcileFuture satisfies Send, and entrypoint returns Err(UnselectedMember { identifier: Owned, declared_member_id: None }).
#[test]
fn reconcile_entrypoint_and_public_types_satisfy_signature_and_thread_safety_bounds() {
    // Arrange
    let entrypoint: ReconcileSeedHostFn = reconcile_seed_host;
    let deps = build_seed_host_reconcile_deps(Default::default());
    let params = build_seed_host_reconcile_params(Default::default());
    let payload = build_seed_host_reconcile_payload(Default::default());

    // Act
    assert_send::<SeedHostReconcileFuture<'_>>();
    assert_send_sync_static::<SeedHostReconcileDomain>();
    assert_send_sync_static::<SeedHostReconcileResolutionKind>();
    assert_send_sync_static::<SeedHostReconcileFailureDisposition>();
    assert_send_sync_static::<SeedHostReconcileErrorKind>();
    assert_send_sync_static::<SeedHostStoreRecordIntegrityKind>();
    assert_send_sync_static::<SeedHostReconcileOutputViolationKind>();
    assert_send_sync_static::<SeedHostReconcileRegisteredMember>();
    assert_send_sync_static::<SeedHostReconcileDeps>();
    assert_send_sync_static::<SeedHostReconcileParams>();
    assert_send_sync_static::<SeedHostReconcilePayload>();
    assert_send_sync_static::<SeedHostReconciledInFlightRecord>();
    assert_send_sync_static::<SeedHostSettledReplayRecord>();
    assert_send_sync_static::<SeedHostReconcileSuccessReturn>();
    assert_send_sync_static::<SeedHostReconcileValidationError>();
    assert_send_sync_static::<SeedHostStoreRecordIntegrityError>();
    assert_send_sync_static::<SeedHostReconcileOutputViolation>();
    assert_send_sync_static::<SeedHostReconcileErrorInstrumentationView>();
    assert_send_sync_static::<SeedHostReconcileError>();
    let outcome = poll_ready(entrypoint(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Err(SeedHostReconcileError::UnselectedMember {
            identifier: SeedHostIdentifier::Owned,
            declared_member_id: None,
        })
    );
} // reconcile_entrypoint_and_public_types_satisfy_signature_and_thread_safety_bounds

/// Covers: XA-03@v3, SW-03@v3, BRANCH-SUCCESS-RETURN-PROJECTIONS
/// Contract: SeedHostReconcileSuccessReturn projects both ReconciledInFlight and AlreadySettledReplay onto exact resolution_kind, stage_key, member_id, store_identifier, accepted_output_form, and typed optional record references, and mock_reconcile_seed_host matches ReconcileSeedHostFn.
/// Arrange: one SeedHostReconciledInFlightRecord, one SeedHostSettledReplayRecord, and mock_reconcile_seed_host bound as ReconcileSeedHostFn.
/// Act: invoke every projection method on both SeedHostReconcileSuccessReturn variants and poll mock_reconcile_seed_host.
/// Assert: ReconciledInFlight projects ReconciledInFlight resolution_kind with Some(reconciled)/None(settled), AlreadySettledReplay projects AlreadySettledReplay resolution_kind with None(reconciled)/Some(settled), shared fields match identically, and mock_reconcile_seed_host returns Ok aligned with (params, payload).
#[test]
fn success_return_projections_and_function_mock_align_both_variants() -> TestResult {
    // Arrange
    let in_flight_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            stage_identity_digest: Some([0x41_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let in_flight_output_form = build_seed_host_output_form(SeedHostOutputFormOverrides::default());
    let replay_output_form = build_seed_host_output_form(SeedHostOutputFormOverrides {
        operation: Some(SeedHostOperationKind::CompensateCustody),
        emitted_locator_form: Some(None),
        effective_holding_kind: Some(None),
        provisional_on_return: Some(false),
        ..Default::default()
    });
    let in_flight_record =
        build_seed_host_reconciled_in_flight_record(SeedHostReconciledInFlightRecordOverrides {
            stage_key: Some(in_flight_key),
            member_id: Some(SeedHostIdentifier::Rqbit),
            store_identifier: Some(IdempotencyStoreIdentifier::Redb),
            accepted_output_form: Some(in_flight_output_form),
            ..Default::default()
        });
    let replay_record =
        build_seed_host_settled_replay_record(SeedHostSettledReplayRecordOverrides {
            member_id: Some(SeedHostIdentifier::Owned),
            store_identifier: Some(IdempotencyStoreIdentifier::Redb),
            accepted_output_form: Some(replay_output_form),
            ..Default::default()
        });
    let in_flight_success =
        SeedHostReconcileSuccessReturn::ReconciledInFlight(Box::new(in_flight_record.clone()));
    let replay_success =
        SeedHostReconcileSuccessReturn::AlreadySettledReplay(Box::new(replay_record.clone()));
    let mock_fn: ReconcileSeedHostFn = mock_reconcile_seed_host;
    let deps = build_seed_host_reconcile_deps(Default::default());
    let params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        seed_host_identifier: Some(SeedHostIdentifier::Rqbit),
        ..Default::default()
    });
    let payload = build_seed_host_reconcile_payload(Default::default());

    // Act
    let in_flight_kind = in_flight_success.resolution_kind();
    let in_flight_stage_key = in_flight_success.stage_key();
    let in_flight_member = in_flight_success.member_id();
    let in_flight_store = in_flight_success.store_identifier();
    let in_flight_form = in_flight_success.accepted_output_form().clone();
    let in_flight_borrowed = in_flight_success.reconciled_in_flight().cloned();
    let in_flight_settled = in_flight_success.settled_replay().cloned();

    let replay_kind = replay_success.resolution_kind();
    let replay_stage_key = replay_success.stage_key();
    let replay_member = replay_success.member_id();
    let replay_store = replay_success.store_identifier();
    let replay_form = replay_success.accepted_output_form().clone();
    let replay_in_flight = replay_success.reconciled_in_flight().cloned();
    let replay_borrowed = replay_success.settled_replay().cloned();

    let mock_outcome = poll_ready(mock_fn(&deps, params.clone(), payload))?;

    // Assert
    assert_eq!(
        in_flight_kind,
        SeedHostReconcileResolutionKind::ReconciledInFlight
    );
    assert_eq!(in_flight_stage_key, in_flight_record.stage_key);
    assert_eq!(in_flight_member, SeedHostIdentifier::Rqbit);
    assert_eq!(in_flight_store, IdempotencyStoreIdentifier::Redb);
    assert_eq!(in_flight_form, in_flight_record.accepted_output_form);
    assert_eq!(in_flight_borrowed, Some(in_flight_record));
    assert_eq!(in_flight_settled, None);

    assert_eq!(
        replay_kind,
        SeedHostReconcileResolutionKind::AlreadySettledReplay
    );
    assert_eq!(replay_stage_key, replay_record.stage_key);
    assert_eq!(replay_member, SeedHostIdentifier::Owned);
    assert_eq!(replay_store, IdempotencyStoreIdentifier::Redb);
    assert_eq!(replay_form, replay_record.accepted_output_form);
    assert_eq!(replay_in_flight, None);
    assert_eq!(replay_borrowed, Some(replay_record));

    assert_eq!(
        mock_outcome.resolution_kind(),
        SeedHostReconcileResolutionKind::ReconciledInFlight
    );
    assert_eq!(mock_outcome.stage_key(), payload.stage_key);
    assert_eq!(mock_outcome.member_id(), params.seed_host_identifier);
    assert_eq!(mock_outcome.store_identifier(), params.store_identifier);
    Ok(())
} // success_return_projections_and_function_mock_align_both_variants
