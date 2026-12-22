//! End-to-end stateful reconciliation tests wiring [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] behind `call_idempotency_store` with virtual-clock lease lapse and direct `tracing` verification for [`super::reconcile_first_finder_stage`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_observed_settlement_outcome, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallParams, IdempotencyStoreCallParamsOverrides, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, InputFingerprintRecord,
    ObservedSettlementOutcomeFormParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, SingleUseCustodySlot, build_idempotency_namespace,
    build_idempotency_outcome_record, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_input_fingerprint_record,
    build_single_use_custody_slot,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use crate::declaration::{FirstFinderCheckpointKind, FirstFinderStageIdentifier};
use crate::port::{
    BootstrapCompletedOutputOverrides, FirstFinderStageInvocationEnvelope, FirstFinderStageOutput,
    build_bootstrap_completed_output,
};

use super::interface::{FirstFinderReconcileRecordOutcome, FirstFinderReconcileTarget};
use super::mock::{
    FirstFinderReconcileScanBatchTargetOverrides, FirstFinderReconcileTargetKeyOverrides,
    FirstFinderStageReconcileDepsOverrides, FirstFinderStageReconcileMemberOverrides,
    FirstFinderStageReconcileParamsOverrides, FirstFinderStageReconcilePayloadOverrides,
    build_first_finder_reconcile_scan_batch_target, build_first_finder_reconcile_target_key,
    build_first_finder_stage_reconcile_deps, build_first_finder_stage_reconcile_member,
    build_first_finder_stage_reconcile_params, build_first_finder_stage_reconcile_payload,
};
use super::reconcile_first_finder_stage;
use super::test::{
    QueueStagePort, block_on_future, expect_reconciled, expect_settled_failure,
    run_with_tracing_capture,
};

struct AcquiredInFlightStage {
    fencing_token: FencingToken,
    composite_fingerprint: InputFingerprint,
}

struct AcquireStageCallInput {
    run_key: StageIdempotencyKey,
    stage_key: ExecutionStageIdempotencyKey,
    fingerprint_record: InputFingerprintRecord,
    custody_slots: Vec<SingleUseCustodySlot>,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
}

fn acquire_in_flight_stage(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    input: AcquireStageCallInput,
) -> Result<AcquiredInFlightStage, String> {
    let fingerprint_slots: Vec<_> = input
        .fingerprint_record
        .slots()
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let composite_fingerprint = input.fingerprint_record.composite_fingerprint();
    let custody_forms: Vec<_> = input
        .custody_slots
        .iter()
        .map(|slot| slot.slot_form())
        .collect();

    let payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: input.run_key,
            call_started_at_unix_millis: 1_700_000_000_000_u64,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: input.stage_key.scope_kind(),
            fingerprint_slots: fingerprint_slots.clone(),
            custody_slots: custody_forms.clone(),
            deduplication_form: None,
            expected_outcome_form: input.expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind: input.stage_key.scope_kind(),
                fingerprint_slots,
                custody_slots: custody_forms,
                deduplication_form: None,
                expected_outcome_form: input.expected_outcome_form.clone(),
            },
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: input.stage_key.into_stage_idempotency_key(),
                input_fingerprint: input.fingerprint_record,
                single_use_custody_inputs: input.custody_slots,
                deduplication_identity: None,
                expected_outcome_form: input.expected_outcome_form,
            })),
        },
    };
    let output = block_on_future(call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        payload,
    ))
    .map_err(|err| format!("acquire failed: {err}"))?;
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => Ok(AcquiredInFlightStage {
                fencing_token: grant.active_fencing_token,
                composite_fingerprint,
            }),
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                Err("expected LeaseGranted on fresh acquire".to_owned())
            }
        },
        other @ (IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(format!("unexpected acquire output: {other:?}"))
        }
    }
}

/// Covers: XA-03, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-RECONCILE-STAGE-COMPLETED-OR-CHECKPOINTED, BRANCH-RECONCILE-RESUME-SKIP-LIVE-LEASE-OR-ABSENT
/// Contract: Using real IdempotencyStorePortSubstitute with virtual clock advancement, ScanBatch skips unexpired leases, reclaims lapsed leases monotonically (1 -> 2), invokes stage port key-only with ResumeByKey, and emits span plus timing_policy.lease_duration_millis and reconcile.max_records_per_pass events.
/// Arrange: stateful IdempotencyStorePortSubstitute at T0 with lease_duration = 5_000ms, one in-flight stage lease with encrypted custody slot, and a stage port returning conformant BootstrapCompleted.
/// Act: run TargetKey before lapse (live lease), advance virtual clock by 6_000ms, and run ScanBatch with max_records_per_pass = 1 under tracing capture.
/// Assert: pre-lapse TargetKey records SkippedLiveLeaseConflict(1) without calling stage port; post-lapse ScanBatch reclaims token 1 -> 2, invokes stage port with ResumeByKey(token 2, recorded fingerprint), returns Reconciled, and emits the span and setting-named events.
#[test]
fn stateful_substitute_proves_virtual_clock_lapse_monotonic_reclaim_and_tracing()
-> Result<(), String> {
    // Arrange
    let initial_ts = 1_700_000_000_000_u64;
    let store_decl = build_idempotency_store_declaration(Default::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(initial_ts),
            ..Default::default()
        },
    );
    let namespace = build_idempotency_namespace(Default::default());
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000_u64,
            retention_duration_millis: 60_000_u64,
        })
        .map_err(|err| format!("expected valid timing policy: {err}"))?;
    let all_ops_store_params =
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(IdempotencyStoreIdentifier::Redb),
            plan_params: Some(IdempotencyStorePlanParams::from_operations(
                DerivedTablePlanParams {
                    namespace,
                    timing_policy,
                    primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    additional_tables: BTreeSet::new(),
                    primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                    additional_operations: BTreeSet::from([
                        IdempotencyStoreOperationKind::ResumeStageByKey,
                        IdempotencyStoreOperationKind::SettleStageOutcome,
                        IdempotencyStoreOperationKind::ListLapsedRecords,
                    ]),
                },
            )),
        });
    let expected_outcome_form = build_idempotency_outcome_record_form(Default::default());
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x61; 32]),
            stage_identity_digest: Some([0x61; 64]),
            ..Default::default()
        },
    );
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let custody_slot = build_single_use_custody_slot(Default::default());
    let custody_slot_form = custody_slot.slot_form();

    let store_arc: Arc<dyn IIdempotencyStorePort> = Arc::new(substitute.clone());
    let stage_output = FirstFinderStageOutput::BootstrapCompleted(Box::new(
        build_bootstrap_completed_output(BootstrapCompletedOutputOverrides {
            ciphertext_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )]),
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        }),
    ));
    let stage_port = QueueStagePort::new(vec![Ok(stage_output.clone())]);
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_arc,
                        IdempotencyStoreRegisteredMemberOverrides {
                            declaration: Some(store_decl),
                        },
                    ),
                )])),
            },
        )),
    });

    let acquired = acquire_in_flight_stage(
        &deps.idempotency_store,
        &all_ops_store_params,
        AcquireStageCallInput {
            run_key,
            stage_key,
            fingerprint_record: build_input_fingerprint_record(Default::default()),
            custody_slots: vec![custody_slot],
            expected_outcome_form: expected_outcome_form.clone(),
        },
    )?;
    assert_eq!(acquired.fencing_token, FencingToken::initial());

    let params =
        build_first_finder_stage_reconcile_params(FirstFinderStageReconcileParamsOverrides {
            store_call_params: Some(all_ops_store_params),
            expected_outcome_form: Some(expected_outcome_form),
            max_records_per_pass: Some(1_u16),
            ..Default::default()
        });
    let token_1 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });

    // Act 1: pre-lapse TargetKey hits live lease
    let pre_lapse_payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            call_started_at_unix_millis: Some(initial_ts),
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(stage_key),
                    custodied_input_slots: Some(vec![custody_slot_form]),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });
    let pre_lapse = block_on_future(reconcile_first_finder_stage(
        &deps,
        params.clone(),
        pre_lapse_payload,
    ));

    // Advance virtual clock past 5_000ms lease without sleeping
    let clock_res = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(6_000_u64),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    );
    assert!(clock_res.is_ok());

    // Act 2: post-lapse ScanBatch reclaims token 1 -> 2 and reconciles
    let scan_payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            call_started_at_unix_millis: Some(initial_ts.saturating_add(5_500_u64)),
            target: Some(FirstFinderReconcileTarget::ScanBatch(Box::new(
                build_first_finder_reconcile_scan_batch_target(
                    FirstFinderReconcileScanBatchTargetOverrides {
                        last_observed_checkpoint: Some(Some(
                            FirstFinderCheckpointKind::DeploymentIdAllocated,
                        )),
                        ..Default::default()
                    },
                ),
            ))),
            ..Default::default()
        });
    let captured = run_with_tracing_capture(|| {
        block_on_future(reconcile_first_finder_stage(&deps, params, scan_payload))
    });

    // Assert
    let pre_report = pre_lapse
        .map_err(|e| format!("expected SkippedLiveLeaseConflict pre-lapse report: {e}"))?;
    assert_eq!(
        pre_report.records,
        vec![
            FirstFinderReconcileRecordOutcome::SkippedLiveLeaseConflict {
                stage_key,
                active_fencing_token: FencingToken::initial(),
            }
        ]
    );

    let post_report = captured
        .value
        .map_err(|e| format!("expected post-lapse Reconciled report: {e}"))?;
    assert_eq!(post_report.reconciled_count(), 1);
    assert_eq!(
        post_report.observed_at_unix_millis,
        Some(initial_ts.saturating_add(6_000_u64))
    );
    let rec = expect_reconciled(&post_report.records[0])?;
    assert_eq!(rec.stage_key, stage_key);
    assert_eq!(rec.previous_lapsed_token, token_1);
    assert_eq!(rec.reclaimed_fencing_token, token_2);
    assert_eq!(rec.stage_output, stage_output);

    let calls = stage_port.take_recorded_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].params.lifecycle_action(),
        crate::port::FirstFinderStageLifecycleAction::Execute
    );
    match calls[0].payload.envelope() {
        FirstFinderStageInvocationEnvelope::ResumeByKey(resume) => {
            assert_eq!(resume.fencing_token(), Some(token_2));
            assert_eq!(
                resume.expected_input_fingerprint(),
                Some(acquired.composite_fingerprint)
            );
            assert_eq!(
                resume.last_observed_checkpoint(),
                Some(FirstFinderCheckpointKind::DeploymentIdAllocated)
            );
        }
        FirstFinderStageInvocationEnvelope::Fresh(_) => {
            return Err("expected ResumeByKey payload".to_owned());
        }
    }

    assert!(captured.telemetry.spans.iter().any(|s| {
        s.name == "first_finder_stage_reconcile"
            && s.fields.get("stage_member").map(String::as_str) == Some("bootstrap")
            && s.fields.get("target_kind").map(String::as_str) == Some("scan_batch")
    }));
    assert!(captured.telemetry.events.iter().any(|e| {
        e.get("setting").map(String::as_str) == Some("timing_policy.lease_duration_millis")
    }));
    assert!(captured.telemetry.events.iter().any(|e| {
        e.get("setting").map(String::as_str) == Some("reconcile.max_records_per_pass")
    }));
    assert!(captured.telemetry.events.iter().any(|e| {
        e.get("outcome").map(String::as_str) == Some("ok")
            && e.get("duration_millis").map(String::as_str) == Some("500")
    }));
    Ok(())
} // stateful_substitute_proves_virtual_clock_lapse_monotonic_reclaim_and_tracing

/// Covers: XA-03, FF-05, FF-07, BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE
/// Contract: Using real IdempotencyStorePortSubstitute settled with an ObservedServiceSettlement record, TargetKey reconciliation returns AlreadySettledObservedFailure carrying data-only ObservedSettlementOutcome without invoking IFirstFinderStagePort.
/// Arrange: stateful IdempotencyStorePortSubstitute where a stage acquires a lease and settles an ObservedServiceSettlement outcome record.
/// Act: invoke reconcile_first_finder_stage with TargetKey against the settled key.
/// Assert: returns Ok report carrying AlreadySettledObservedFailure matching the settled ObservedSettlementOutcome and zero stage port calls.
#[test]
fn stateful_substitute_replays_settled_observed_failure_without_stage_invocation()
-> Result<(), String> {
    // Arrange
    let initial_ts = 1_700_000_000_000_u64;
    let store_decl = build_idempotency_store_declaration(Default::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(initial_ts),
            ..Default::default()
        },
    );
    let namespace = build_idempotency_namespace(Default::default());
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000_u64,
            retention_duration_millis: 60_000_u64,
        })
        .map_err(|err| format!("expected valid timing policy: {err}"))?;
    let all_ops_store_params =
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(IdempotencyStoreIdentifier::Redb),
            plan_params: Some(IdempotencyStorePlanParams::from_operations(
                DerivedTablePlanParams {
                    namespace: namespace.clone(),
                    timing_policy,
                    primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    additional_tables: BTreeSet::new(),
                    primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                    additional_operations: BTreeSet::from([
                        IdempotencyStoreOperationKind::ResumeStageByKey,
                        IdempotencyStoreOperationKind::SettleStageOutcome,
                        IdempotencyStoreOperationKind::ListLapsedRecords,
                    ]),
                },
            )),
        });
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: None,
        },
    );
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            correlation_id: Some([0x62; 32]),
            stage_identity_digest: Some([0x62; 64]),
            ..Default::default()
        },
    );
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let store_arc: Arc<dyn IIdempotencyStorePort> = Arc::new(substitute);
    let stage_port = QueueStagePort::new(Vec::new());
    let deps = build_first_finder_stage_reconcile_deps(FirstFinderStageReconcileDepsOverrides {
        stage_members: Some(BTreeMap::from([(
            FirstFinderStageIdentifier::Bootstrap,
            build_first_finder_stage_reconcile_member(
                stage_port.clone(),
                FirstFinderStageReconcileMemberOverrides::default(),
            ),
        )])),
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        store_arc,
                        IdempotencyStoreRegisteredMemberOverrides {
                            declaration: Some(store_decl),
                        },
                    ),
                )])),
            },
        )),
    });

    let acquired = acquire_in_flight_stage(
        &deps.idempotency_store,
        &all_ops_store_params,
        AcquireStageCallInput {
            run_key,
            stage_key,
            fingerprint_record: build_input_fingerprint_record(Default::default()),
            custody_slots: Vec::new(),
            expected_outcome_form: observed_form.clone(),
        },
    )?;

    let observed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(acquired.fencing_token),
            settled_at_unix_millis: Some(initial_ts.saturating_add(1_000_u64)),
            ..Default::default()
        });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(acquired.fencing_token),
            settled_at_unix_millis: Some(observed_outcome.settled_at_unix_millis()),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                observed_outcome.observation().clone(),
            )),
            ..Default::default()
        });
    let outcome_record = build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
        namespace: Some(namespace),
        stage_key: Some(stage_key.into_stage_idempotency_key()),
        input_fingerprint: Some(acquired.composite_fingerprint),
        envelope: Some(envelope),
        output_slot_declarations: Some(Vec::new()),
        ..Default::default()
    });
    let fact_kind = observed_outcome.observation().fact_kind();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: initial_ts,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: observed_form.clone(),
            observed_fact_kind: Some(fact_kind),
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: observed_form.clone(),
                observed_fact_kind: Some(fact_kind),
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: acquired.fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let settle_res = block_on_future(call_idempotency_store(
        &deps.idempotency_store,
        all_ops_store_params.clone(),
        settle_payload,
    ));
    assert!(settle_res.is_ok());

    let params =
        build_first_finder_stage_reconcile_params(FirstFinderStageReconcileParamsOverrides {
            store_call_params: Some(all_ops_store_params),
            expected_outcome_form: Some(observed_form),
            ..Default::default()
        });
    let target_payload =
        build_first_finder_stage_reconcile_payload(FirstFinderStageReconcilePayloadOverrides {
            target: Some(FirstFinderReconcileTarget::TargetKey(Box::new(
                build_first_finder_reconcile_target_key(FirstFinderReconcileTargetKeyOverrides {
                    stage_key: Some(stage_key),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });

    // Act
    let report = block_on_future(reconcile_first_finder_stage(&deps, params, target_payload))
        .map_err(|e| format!("expected AlreadySettledObservedFailure report: {e}"))?;

    // Assert
    assert_eq!(report.already_settled_count(), 1);
    assert_eq!(stage_port.call_count(), 0);
    let summary = expect_settled_failure(&report.records[0])?;
    assert_eq!(summary.stage_key, stage_key);
    assert_eq!(summary.observed_outcome, observed_outcome);
    Ok(())
} // stateful_substitute_replays_settled_observed_failure_without_stage_invocation
