//! Unit tests covering lapsed-lease store discovery and non-lapsed settled replay for [`super::reconcile_lifecycle`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, build_execution_stage_idempotency_key,
    build_input_fingerprint, build_observed_service_settlement,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, InFlightRecordLease,
    NamespacedExecutionStageKeyParams, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    NamespacedStageKey, ObservedSettlementOutcomeRecordOverrides, StageLeaseGrantParams,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams,
    PreCustodyMemberErrorParams, PreCustodyRefusalErrorParams, RecordNotFoundContext,
    RecordNotFoundFromKeyParams, ReplayedFailureErrorParams,
};
use idempotency_store_port::port::{LapsedRecordFilterOverrides, build_lapsed_record_filter};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
    build_idempotency_store_port_substitute,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    LifecycleDeclarationError, LifecycleIdentifier,
    LifecycleOutcomeProductConstructorParamsOverrides, LifecycleOutcomeToSettledSlotParams,
    LifecycleOutcomeView, LifecyclePrimaryMutationOperation, LifecycleServiceOutcomeViewOverrides,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_outcome_product,
    build_lifecycle_service_outcome_view, build_lifecycle_stage_plan_params,
};

use super::test_harness::{
    BASE_UNIX_MILLIS, LEASE_DURATION_MILLIS, SeedObservedFailureParams, SeedSettledOutputParams,
    advance_store_clock, poll_ready, seed_in_flight_stage_lease, seed_observed_failure,
    seed_settled_stage_output,
};
use super::test_port_harness::{RecordingSubscriber, ScriptedLifecyclePort};
use super::{
    LifecycleReconcileDepsOverrides, LifecycleReconcileError, LifecycleReconcileMemberOverrides,
    LifecycleReconcileParamsOverrides, LifecycleReconcilePayloadOverrides,
    LifecycleReconcileResolutionKind, LifecycleReconcileSuccessReturn, LifecycleReconcileTarget,
    LifecycleReconcileValidationError, build_lifecycle_reconcile_deps,
    build_lifecycle_reconcile_member, build_lifecycle_reconcile_params,
    build_lifecycle_reconcile_payload, reconcile_lifecycle,
};

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-STORE-DISCOVERY-OR-REPLAY-ERROR
/// Contract: store errors from ListLapsedRecords or non-lapsed ResumeStageByKey (RecordNotFound, LiveLeaseConflict, ReplayedFailure, or opaque member error) surface intact inside LifecycleReconcileError::IdempotencyStore without calling ILifecyclePort.
/// Arrange: real IdempotencyStorePortSubstitute seeded with unknown key, live lease key, observed-failure settled key, and PreCustodyUnavailable store state.
/// Act: invoke reconcile_lifecycle across all four cases.
/// Assert: every call equals the whole expected LifecycleReconcileError::IdempotencyStore error (preserving downcastable IdempotencyStoreSubstituteMemberError on the member-source case) with zero ILifecyclePort invocations.
#[test]
fn reconcile_surfaces_store_discovery_and_non_lapsed_replay_errors_intact() {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        Arc::new(substitute.clone()),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                shared_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let base_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        observed_at_unix_millis: Some(BASE_UNIX_MILLIS.saturating_add(1_000)),
        ..Default::default()
    });

    let live_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x13_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x24_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let live_token = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        base_payload.run_key,
        live_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x31_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );

    let replayed_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x14_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x25_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let replayed_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x32_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let tok_fail = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        base_payload.run_key,
        replayed_key,
        replayed_fp,
        None,
        BASE_UNIX_MILLIS,
    );
    let replayed_settled_at = BASE_UNIX_MILLIS.saturating_add(500);
    seed_observed_failure(
        &deps.idempotency_store,
        &params.store_call_params,
        SeedObservedFailureParams {
            run_key: base_payload.run_key,
            stage_key: replayed_key,
            fingerprint: replayed_fp,
            fencing_token: tok_fail,
            settled_at_unix_millis: replayed_settled_at,
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        },
    );
    let namespace = params.store_call_params.plan_params.namespace().clone();
    let expected_unknown_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                    record_key: NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                        namespace: namespace.clone(),
                        key: base_payload.stage_key.into_stage_idempotency_key(),
                    }),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let live_stage_lease = params
        .store_call_params
        .plan_params
        .timing_policy()
        .grant_stage_lease(StageLeaseGrantParams {
            stage_key: NamespacedStageKey::from_execution_key(NamespacedExecutionStageKeyParams {
                namespace: namespace.clone(),
                execution_key: live_key,
            }),
            active_fencing_token: live_token,
            granted_at_unix_millis: BASE_UNIX_MILLIS,
        })
        .expect("live stage lease witness must be valid");
    let expected_live_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                LiveLeaseConflictContext::from_in_flight_lease(LiveLeaseConflictFromLeaseParams {
                    lease: InFlightRecordLease::Stage(live_stage_lease),
                }),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_observed_record =
        build_observed_settlement_outcome_record(ObservedSettlementOutcomeRecordOverrides {
            namespace: Some(namespace),
            stage_key: Some(replayed_key.into_stage_idempotency_key()),
            input_fingerprint: Some(replayed_fp),
            deduplication_identity: Some(None),
            fencing_token: Some(tok_fail),
            settled_at_unix_millis: Some(replayed_settled_at),
            observed_settlement: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                    observed_at_unix_millis: Some(replayed_settled_at),
                    observed_fact_bytes: Some(vec![1_u8; 13]),
                },
            )),
            ..Default::default()
        });
    let expected_replayed_err =
        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            observed_outcome: expected_observed_record,
        });
    let expected_offline_member = IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
    };
    let expected_offline_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(expected_offline_member),
            unconsumed_single_use_slots: Vec::new(),
        });

    // Act
    let unknown_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        base_payload.clone(),
    ));
    let live_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(base_payload.run_key),
            stage_key: Some(live_key),
            observed_at_unix_millis: Some(BASE_UNIX_MILLIS.saturating_add(1_000)),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        }),
    ));
    let replayed_res = poll_ready(reconcile_lifecycle(
        &deps,
        params.clone(),
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(base_payload.run_key),
            stage_key: Some(replayed_key),
            observed_at_unix_millis: Some(BASE_UNIX_MILLIS.saturating_add(1_000)),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        }),
    ));
    let _ = substitute.transition_service_state(
        TransitionSubstituteStateParams {
            target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
        },
        TransitionSubstituteStatePayload,
    );
    let offline_res = poll_ready(reconcile_lifecycle(&deps, params, base_payload));

    // Assert
    assert_eq!(
        unknown_res,
        Err(LifecycleReconcileError::IdempotencyStore(Box::new(
            expected_unknown_err
        )))
    );
    assert_eq!(
        live_res,
        Err(LifecycleReconcileError::IdempotencyStore(Box::new(
            expected_live_err
        )))
    );
    assert_eq!(
        replayed_res,
        Err(LifecycleReconcileError::IdempotencyStore(Box::new(
            expected_replayed_err
        )))
    );
    assert_eq!(
        &offline_res,
        &Err(LifecycleReconcileError::IdempotencyStore(Box::new(
            expected_offline_err
        )))
    );
    let offline_store_err = offline_res
        .expect_err("offline store must fail")
        .into_idempotency_store_error()
        .expect("must carry IdempotencyStoreError");
    assert_eq!(
        offline_store_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(&expected_offline_member)
    );
    assert_eq!(port.call_count(), 0);
} // reconcile_surfaces_store_discovery_and_non_lapsed_replay_errors_intact

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-NON-LAPSED-ALREADY-SETTLED-REPLAY
/// Contract: already-settled stage keys replay validated LifecycleOutcomeProduct from slot 0 without calling ILifecyclePort, refuse malformed settled slot bytes with SettledOutcomeDecode, and refuse unexpected non-settled ResumeStageByKey decisions with UnexpectedStoreOutput.
/// Arrange: real IdempotencyStorePortSubstitute seeded with a settled valid LifecycleOutcomeProduct record, a settled corrupted-bytes record, and a lapsed record filtered out of ListLapsedRecords via lapsed_filter so non-lapsed ResumeStageByKey yields ReclaimedInFlight.
/// Act: invoke reconcile_lifecycle under a recording subscriber for the valid replay, and directly for the corrupted slot and unexpected non-settled ResumeStageByKey decision.
/// Assert: valid replay returns Ok(AlreadySettled) matching the seeded outcome and emits "already_settled_replay" tracing event; corrupted slot equals SettledOutcomeDecode(UnsupportedEncodingVersion { wire_code: 0xFF }); filtered lapsed key equals UnexpectedStoreOutput(ResumeStageByKey, ResumeStageByKey); ILifecyclePort called zero times.
#[test]
fn reconcile_replays_settled_output_and_refuses_corrupt_slot_or_wrong_store_output() {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        Arc::new(substitute.clone()),
                        IdempotencyStoreRegisteredMemberOverrides::default(),
                    ),
                )])),
            },
        )),
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                shared_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let valid_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x15_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x26_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let corrupt_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x16_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x27_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let filtered_lapsed_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x17_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x28_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
        },
    );
    let run_key =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default()).run_key;
    let valid_outcome =
        build_lifecycle_outcome_product(LifecycleOutcomeProductConstructorParamsOverrides {
            form_descriptor: Some(plan.computed_outcome_form()),
            view: Some(LifecycleOutcomeView::ServiceOutcome(
                build_lifecycle_service_outcome_view(LifecycleServiceOutcomeViewOverrides {
                    provisional: Some(false),
                    observed_at_unix_millis: Some(BASE_UNIX_MILLIS.saturating_add(1_000)),
                    ..Default::default()
                }),
            )),
        });
    let slot_bytes = valid_outcome
        .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0_u16 })
        .expect("slot packaging must succeed")
        .encoded_bytes()
        .to_vec();
    let valid_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x41_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let tok = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        valid_key,
        valid_fp,
        None,
        BASE_UNIX_MILLIS,
    );
    seed_settled_stage_output(
        &deps.idempotency_store,
        &params.store_call_params,
        SeedSettledOutputParams {
            run_key,
            stage_key: valid_key,
            fingerprint: valid_fp,
            fencing_token: tok,
            settled_at_unix_millis: BASE_UNIX_MILLIS.saturating_add(1_000),
            encoded_slot_bytes: slot_bytes,
        },
    );

    let corrupt_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x42_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let tok_corrupt = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        corrupt_key,
        corrupt_fp,
        None,
        BASE_UNIX_MILLIS,
    );
    seed_settled_stage_output(
        &deps.idempotency_store,
        &params.store_call_params,
        SeedSettledOutputParams {
            run_key,
            stage_key: corrupt_key,
            fingerprint: corrupt_fp,
            fencing_token: tok_corrupt,
            settled_at_unix_millis: BASE_UNIX_MILLIS.saturating_add(1_000),
            encoded_slot_bytes: vec![0xFF_u8; 4],
        },
    );

    let _ = seed_in_flight_stage_lease(
        &deps.idempotency_store,
        &params.store_call_params,
        run_key,
        filtered_lapsed_key,
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
            digest: Some(build_keyed_digest(KeyedDigestOverrides {
                bytes: Some([0x43_u8; KEYED_DIGEST_BYTE_LENGTH]),
            })),
        }),
        None,
        BASE_UNIX_MILLIS,
    );
    advance_store_clock(&substitute, LEASE_DURATION_MILLIS.saturating_add(1_000));
    let observed_at = BASE_UNIX_MILLIS.saturating_add(LEASE_DURATION_MILLIS.saturating_add(1_000));
    let valid_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(valid_key),
        observed_at_unix_millis: Some(observed_at),
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        ..Default::default()
    });
    let corrupt_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(corrupt_key),
        observed_at_unix_millis: Some(observed_at),
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        ..Default::default()
    });
    let excluding_filter = build_lapsed_record_filter(LapsedRecordFilterOverrides {
        principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        ..Default::default()
    });
    let filtered_lapsed_payload =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            run_key: Some(run_key),
            stage_key: Some(filtered_lapsed_key),
            observed_at_unix_millis: Some(observed_at),
            lapsed_filter: Some(Some(excluding_filter)),
            target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
            ..Default::default()
        });
    let capture = RecordingSubscriber::new_capture();

    // Act
    let valid_res = tracing::subscriber::with_default(capture.subscriber, || {
        poll_ready(reconcile_lifecycle(&deps, params.clone(), valid_payload))
    });
    let corrupt_res = poll_ready(reconcile_lifecycle(&deps, params.clone(), corrupt_payload));
    let unexpected_decision_res =
        poll_ready(reconcile_lifecycle(&deps, params, filtered_lapsed_payload));

    // Assert
    let ok = valid_res.expect("settled replay must succeed");
    assert_eq!(
        ok.resolution_kind(),
        LifecycleReconcileResolutionKind::AlreadySettledReplay
    );
    match ok {
        LifecycleReconcileSuccessReturn::AlreadySettled(replay) => {
            assert_eq!(replay.output.outcome, valid_outcome);
            assert_eq!(replay.settled_fencing_token, tok);
        }
        other @ (LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected AlreadySettled, got {other:?}")
        }
    }
    assert_eq!(
        corrupt_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::SettledOutcomeDecode(
                LifecycleDeclarationError::UnsupportedEncodingVersion { wire_code: 0xFF }
            )
        )))
    );
    assert_eq!(
        unexpected_decision_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            }
        )))
    );
    assert_eq!(port.call_count(), 0);
    let captured = capture.events.lock().expect("lock events");
    assert!(captured.iter().any(|e| {
        e.fields.get("resolution").map(String::as_str) == Some("already_settled_replay")
    }));
} // reconcile_replays_settled_output_and_refuses_corrupt_slot_or_wrong_store_output
