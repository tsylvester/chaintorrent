//! Unit tests covering `LapsedBatch` scan error/mismatch propagation, batch entry invariant refusals, `deduplication_summary` upstream descriptor projection, and successful empty and full-limit batch completion for [`super::reconcile_operator_escalation`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, InputFingerprintConstructorParams,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStoreOutputForm, IdempotencyStorePlanParams,
    build_idempotency_namespace, build_retention_and_lease_policy, build_single_use_custody_slot,
};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummaryOverrides, IdempotencyStoreError,
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams, PreCustodyMemberErrorParams,
    build_deduplication_descriptor_summary,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordsListedResponse,
    LapsedStageLeaseSummaryOverrides, StageLeaseRenewedResponseOverrides,
    build_lapsed_saga_run_summary, build_lapsed_stage_lease_summary,
    build_stage_lease_renewed_response,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, ProductKeyedDigestParams};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::{
    EscalationUpstreamDescriptorBindingsOverrides, build_escalation_upstream_descriptor_bindings,
};
use crate::declaration::{
    EscalationDiagnosticContextOverrides, EscalationProtocolProfile,
    HostUnresolvableLeaseAlertViewOverrides,
    OperatorEscalationAlertProductConstructorParamsOverrides, OperatorEscalationAlertView,
    OperatorEscalationIncidentKind, OperatorEscalationPlanParams,
    build_escalation_diagnostic_context, build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product,
};
use crate::port::{ReconcileIncidentOutputOverrides, build_reconcile_incident_output};

use super::interface::{
    EscalationDescriptorConflictField, EscalationReconcileResolutionKind,
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
    OperatorEscalationReconcileRequest, OperatorEscalationReconcileSuccessReturn,
};
use super::mock::{
    EscalationReconcileExecutionContextOverrides, LapsedEscalationBatchReconcileRequestOverrides,
    OperatorEscalationReconcileParamsOverrides, OperatorEscalationReconcilePayloadOverrides,
    build_escalation_digest_key_material, build_escalation_reconcile_execution_context,
    build_lapsed_escalation_batch_reconcile_request, build_operator_escalation_reconcile_params,
    build_operator_escalation_reconcile_payload,
};
use super::reconcile_operator_escalation;
use super::test_harness::{ScriptedEscalationPort, ScriptedStorePort, poll_future_with_telemetry};
use super::test_seed::{
    SeedStageLeaseParams, advance_substitute_past_lease, make_deps, make_store_call_deps_for_port,
    new_substitute_and_deps, output_products_slot0_form, seed_stage_lease,
};

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-BATCH-SCAN-STORE-ERROR-OR-MISMATCH
/// Contract: LapsedBatch propagates ListLapsedRecords store errors unchanged inside IdempotencyStore and refuses non-LapsedRecordsListed outputs with UnexpectedStoreOutput.
/// Arrange: (1) IdempotencyStorePortSubstitute transitioned to PreCustodyUnavailable, and (2) ScriptedStorePort returning StageLeaseRenewed on a ListLapsedRecords call.
/// Act: invoke reconcile_operator_escalation on LapsedBatch against both stores and invoke expect_lapsed_records_listed on a StageLeaseRenewed output.
/// Assert: unavailable store propagates whole-equal PreEffectFailure IdempotencyStoreError downcastable to StorageBackendOffline, mismatched call_idempotency_store response propagates whole-equal AmbiguousInFlight EmittedOutputForm refusal, expect_lapsed_records_listed returns UnexpectedStoreOutput { ListLapsedRecords, RenewStageLease }, and port calls remain 0.
#[test]
fn lapsed_batch_scan_propagates_store_error_and_refuses_mismatched_output() {
    // Arrange
    let (substitute, store_deps_err) = new_substitute_and_deps(1_700_000_000_000);
    let _ = substitute.transition_service_state(
        TransitionSubstituteStateParams {
            target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
        },
        TransitionSubstituteStatePayload,
    );
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps_err = make_deps(store_deps_err, port.handle(), None);

    let params = build_operator_escalation_reconcile_params(Default::default());
    let wrong_output_store = Arc::new(ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            StageLeaseRenewedResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::LapsedRecordsListed {
                    namespace: params.store_plan_params.namespace().clone(),
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    max_records: 16_u16,
                }),
                ..Default::default()
            },
        ))),
    )]));
    let deps_mismatch = make_deps(
        make_store_call_deps_for_port(wrong_output_store),
        port.handle(),
        None,
    );
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(Default::default()),
            )),
            ..Default::default()
        });
    let expected_unavailable =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                    operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_mismatch_store_err =
        IdempotencyStoreError::from_post_custody_emitted_output_refusal(
            PostCustodyEmittedOutputRefusalParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                declaration_error: None,
            },
        );

    // Act
    let (err_res, _) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_err,
        params.clone(),
        payload.clone(),
    ));
    let (mismatch_res, _) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_mismatch,
        params,
        payload,
    ));
    let direct_mismatch = super::descriptor_projection::expect_lapsed_records_listed(
        IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
            Default::default(),
        ))),
    );

    // Assert
    assert_eq!(
        err_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_unavailable)
        ))
    );
    match err_res {
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(err)) => {
            assert_eq!(
                err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
                Some(
                    &IdempotencyStoreSubstituteMemberError::StorageBackendOffline {
                        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                    }
                )
            );
        }
        other => panic!("expected IdempotencyStore StorageBackendOffline, got {other:?}"),
    }
    assert_eq!(
        mismatch_res,
        Err(OperatorEscalationReconcileErrorReturn::IdempotencyStore(
            Box::new(expected_mismatch_store_err)
        ))
    );
    assert_eq!(
        direct_mismatch,
        Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // lapsed_batch_scan_propagates_store_error_and_refuses_mismatched_output

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-BATCH-ENTRY-INVARIANT-REFUSAL
/// Contract: LapsedBatch refuses SagaRun entries, stage summaries carrying custodied_slot_summaries, and retry_alerts_by_key digest mismatches against stage_summary.input_fingerprint ahead of ResumeStageByKey.
/// Arrange: (1) ScriptedStorePort yielding LapsedRecordEntry::SagaRun, (2) real substitute with a lapsed stage carrying one SingleUseCustodySlot, and (3) real substitute with a lapsed stage whose recorded fingerprint differs from the retry_alerts_by_key digest witness fingerprint.
/// Act: invoke reconcile_operator_escalation on LapsedBatch for all three invariants.
/// Assert: returns UnexpectedSagaEntryInStageScan, UnexpectedSingleUseCustody(slot_count=1), and AlertDigestFingerprintMismatch respectively with zero port calls.
#[test]
fn lapsed_batch_entry_invariants_refuse_saga_entries_custody_and_digest_mismatch() {
    // Arrange
    let params = build_operator_escalation_reconcile_params(Default::default());
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));

    // (1) SagaRun entry in StageLeasesAndOutcomes scan
    let saga_summary = build_lapsed_saga_run_summary(Default::default());
    let saga_run_key = saga_summary.progress_record.run_key();
    let saga_store = Arc::new(ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::LapsedRecordsListed(Box::new(LapsedRecordsListedResponse {
            output_form: IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: params.store_plan_params.namespace().clone(),
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 16_u16,
            },
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            observed_at_unix_millis: 1_700_000_020_000,
            entries: vec![LapsedRecordEntry::SagaRun(Box::new(saga_summary))],
            next_cursor: None,
        })),
    )]));
    let deps_saga = make_deps(
        make_store_call_deps_for_port(saga_store),
        port.handle(),
        None,
    );

    // (2) Lapsed stage carrying single-use custody slot
    let (sub_custody, store_deps_custody) = new_substitute_and_deps(1_700_000_000_000);
    let stage_key_custody = build_stage_idempotency_key(Default::default());
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let _ = seed_stage_lease(SeedStageLeaseParams {
        store_deps: &store_deps_custody,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key: stage_key_custody,
        fingerprint: fp,
        expected_outcome_form: output_products_slot0_form(),
        deduplication_identity: None,
        single_use_custody_inputs: vec![build_single_use_custody_slot(Default::default())],
    });
    advance_substitute_past_lease(&sub_custody, &params.store_plan_params);
    let deps_custody = make_deps(store_deps_custody, port.handle(), None);

    // (3) Lapsed stage with mismatched retry_alerts_by_key digest fingerprint
    let (sub_fp, store_deps_fp) = new_substitute_and_deps(1_700_000_000_000);
    let stage_key_fp = build_stage_idempotency_key(Default::default());
    let recorded_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(KeyedDigest {
            bytes: [0xCD_u8; 64],
        }),
    });
    let _ = seed_stage_lease(SeedStageLeaseParams {
        store_deps: &store_deps_fp,
        store_plan_params: &params.store_plan_params,
        run_key,
        stage_key: stage_key_fp,
        fingerprint: recorded_fp,
        expected_outcome_form: output_products_slot0_form(),
        deduplication_identity: None,
        single_use_custody_inputs: Vec::new(),
    });
    advance_substitute_past_lease(&sub_fp, &params.store_plan_params);
    let deps_fp = make_deps(store_deps_fp, port.handle(), None);
    let retry_alert = build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(build_escalation_diagnostic_context(
                        EscalationDiagnosticContextOverrides {
                            idempotency_key: Some(stage_key_fp),
                            ..Default::default()
                        },
                    )),
                }),
            )),
            ..Default::default()
        },
    );
    let witness = build_escalation_digest_key_material(Default::default());
    let computed_fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: retry_alert
            .keyed_digest(ProductKeyedDigestParams {
                secret: &witness.key_secret,
                digest_key: &witness.digest_key,
                context: &witness.transcript_context,
            })
            .expect("valid digest"),
    })
    .expect("valid fp");
    assert_ne!(computed_fp, recorded_fp);

    // Act
    let (saga_res, _) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_saga,
        params.clone(),
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(Default::default()),
            )),
            ..Default::default()
        }),
    ));
    let (custody_res, _) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_custody,
        params.clone(),
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(Default::default()),
            )),
            ..Default::default()
        }),
    ));
    let (fp_res, _) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_fp,
        params,
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(
                    LapsedEscalationBatchReconcileRequestOverrides {
                        retry_alerts_by_key: Some(BTreeMap::from([(stage_key_fp, retry_alert)])),
                        ..Default::default()
                    },
                ),
            )),
            digest_witness: Some(Some(witness)),
            ..Default::default()
        }),
    ));

    // Assert
    assert_eq!(
        saga_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::UnexpectedSagaEntryInStageScan {
                run_key: saga_run_key,
            }
        ))
    );
    assert_eq!(
        custody_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody {
                stage_key: stage_key_custody,
                slot_count: 1,
            }
        ))
    );
    assert_eq!(
        fp_res,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch {
                expected_fingerprint: recorded_fp,
                computed_fingerprint: computed_fp,
            }
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // lapsed_batch_entry_invariants_refuse_saga_entries_custody_and_digest_mismatch

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-UPSTREAM-DESCRIPTOR-CONFLICT-OR-REFUSAL
/// Contract: LapsedBatch projects caip2_namespace and principal_form from LapsedStageLeaseSummary::deduplication_summary on BaseEvm/ChainPq profiles and refuses conflicts against payload.upstream_descriptors.
/// Arrange: BaseEvm LapsedBatch with a stage summary carrying ChainPq caip2_namespace paired with caller upstream_descriptors carrying Eip155.
/// Act: invoke reconcile_operator_escalation.
/// Assert: returns Err(Protocol(ConflictingUpstreamDescriptors { field_name: Caip2Namespace })) ahead of ResumeStageByKey.
#[test]
fn lapsed_batch_projects_deduplication_summary_and_refuses_conflict() {
    // Arrange
    let params =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            escalation_plan_params: Some(OperatorEscalationPlanParams {
                expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
                expected_protocol_profile: EscalationProtocolProfile::BaseEvm,
            }),
            ..Default::default()
        });
    let stage_summary = build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
        deduplication_summary: Some(Some(build_deduplication_descriptor_summary(
            DeduplicationDescriptorSummaryOverrides {
                caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
                principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                ..Default::default()
            },
        ))),
        custodied_slot_summaries: Some(Vec::new()),
        ..Default::default()
    });
    let store = Arc::new(ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::LapsedRecordsListed(Box::new(LapsedRecordsListedResponse {
            output_form: IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace: params.store_plan_params.namespace().clone(),
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                max_records: 16_u16,
            },
            table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            observed_at_unix_millis: 1_700_000_020_000,
            entries: vec![LapsedRecordEntry::StageLease(Box::new(stage_summary))],
            next_cursor: None,
        })),
    )]));
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps = make_deps(make_store_call_deps_for_port(store), port.handle(), None);
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(Default::default()),
            )),
            upstream_descriptors: Some(Some(build_escalation_upstream_descriptor_bindings(
                EscalationUpstreamDescriptorBindingsOverrides {
                    caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });

    // Act
    let (result, _) =
        poll_future_with_telemetry(reconcile_operator_escalation(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                field_name: EscalationDescriptorConflictField::Caip2Namespace,
            }
        ))
    );
    assert_eq!(port.reconcile_call_count(), 0);
} // lapsed_batch_projects_deduplication_summary_and_refuses_conflict

/// Covers: XA-03, XA-04@v2, BRANCH-RECONCILE-LAPSED-BATCH-COMPLETION-SUCCESS
/// Contract: LapsedBatch completes empty 0-entry batches and multi-entry batches reaching batch_limit, emitting declaration.max_scan_batch_records when entries.len() == batch_limit, preserving ascending reconciled_records and next_cursor, and computing saturating_sub duration_millis.
/// Arrange: (1) empty substitute store, and (2) substitute store with 3 lapsed leases queried with batch_limit=2 under AwaitRetry and scripted recorded_receipt=None responses.
/// Act: invoke reconcile_operator_escalation on both empty and bounded batches with telemetry capture.
/// Assert: empty batch returns 0 records and next_cursor=None without max_scan_batch_records event; full batch returns 2 ascending RetryPending records with next_cursor=Some(second_key), emits declaration.max_scan_batch_records and timing_policy.lease_duration_millis, and records positive duration_millis.
#[test]
fn lapsed_batch_completes_empty_and_full_limit_batches_with_setting_telemetry() {
    // Arrange
    let (sub_empty, store_deps_empty) = new_substitute_and_deps(1_700_000_010_000);
    let _ = &sub_empty;
    let port_empty = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let deps_empty = make_deps(store_deps_empty, port_empty.handle(), None);
    let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ]),
    });
    let params =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            store_plan_params: Some(store_plan_params.clone()),
            ..Default::default()
        });

    let (sub_full, store_deps_full) = new_substitute_and_deps(1_700_000_000_000);
    let run_key = build_escalation_reconcile_execution_context(Default::default()).run_key;
    let fp = build_input_fingerprint(Default::default());
    let key_1 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0x10_u8; 64]),
        ..Default::default()
    });
    let key_2 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0x20_u8; 64]),
        ..Default::default()
    });
    let key_3 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0x30_u8; 64]),
        ..Default::default()
    });
    for key in [key_3, key_1, key_2] {
        let _ = seed_stage_lease(SeedStageLeaseParams {
            store_deps: &store_deps_full,
            store_plan_params: &store_plan_params,
            run_key,
            stage_key: key,
            fingerprint: fp,
            expected_outcome_form: output_products_slot0_form(),
            deduplication_identity: None,
            single_use_custody_inputs: Vec::new(),
        });
    }
    advance_substitute_past_lease(&sub_full, &store_plan_params);
    let port_full = Arc::new(ScriptedEscalationPort::new(vec![
        Ok(build_reconcile_incident_output(
            ReconcileIncidentOutputOverrides {
                recorded_receipt: Some(None),
            },
        )),
        Ok(build_reconcile_incident_output(
            ReconcileIncidentOutputOverrides {
                recorded_receipt: Some(None),
            },
        )),
    ]));
    let deps_full = make_deps(store_deps_full, port_full.handle(), None);

    // Act
    let (empty_res, empty_tel) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_empty,
        params.clone(),
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(
                    LapsedEscalationBatchReconcileRequestOverrides {
                        batch_limit: Some(4_u16),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        }),
    ));
    let (full_res, full_tel) = poll_future_with_telemetry(reconcile_operator_escalation(
        &deps_full,
        params,
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            execution_context: Some(build_escalation_reconcile_execution_context(
                EscalationReconcileExecutionContextOverrides {
                    run_key: Some(run_key),
                    reconcile_started_at_unix_millis: Some(1_700_000_005_000),
                },
            )),
            request: Some(OperatorEscalationReconcileRequest::LapsedBatch(
                build_lapsed_escalation_batch_reconcile_request(
                    LapsedEscalationBatchReconcileRequestOverrides {
                        batch_limit: Some(2_u16),
                        ..Default::default()
                    },
                ),
            )),
            ..Default::default()
        }),
    ));

    // Assert
    match empty_res {
        Ok(OperatorEscalationReconcileSuccessReturn::LapsedBatch(report)) => {
            assert!(report.reconciled_records.is_empty());
            assert_eq!(report.next_cursor, None);
        }
        other => panic!("expected empty LapsedBatch report, got {other:?}"),
    }
    assert!(!empty_tel.has_setting_event("declaration.max_scan_batch_records"));

    match full_res {
        Ok(OperatorEscalationReconcileSuccessReturn::LapsedBatch(report)) => {
            assert_eq!(report.reconciled_records.len(), 2);
            assert_eq!(report.reconciled_records[0].stage_key(), key_1);
            assert_eq!(report.reconciled_records[1].stage_key(), key_2);
            assert_eq!(
                report.reconciled_records[0].resolution_kind(),
                EscalationReconcileResolutionKind::RetryPending
            );
            assert_eq!(
                report.reconciled_records[1].resolution_kind(),
                EscalationReconcileResolutionKind::RetryPending
            );
            assert_eq!(report.next_cursor, Some(key_2));
            assert_eq!(
                report.observed_at_unix_millis,
                1_700_000_000_000_u64.saturating_add(6_000_u64)
            );
            assert!(
                report.reconciled_records[0].stage_key() < report.reconciled_records[1].stage_key()
            );
        }
        other => panic!("expected full LapsedBatch report, got {other:?}"),
    }
    assert!(full_tel.has_setting_event("declaration.max_scan_batch_records"));
    assert!(full_tel.has_setting_event("timing_policy.lease_duration_millis"));
    assert_eq!(
        full_tel
            .last_event()
            .and_then(|e| e.get("duration_millis"))
            .map(String::as_str),
        Some("1000")
    );
    assert_eq!(
        port_full.recorded_payloads()[0].1.fencing_token,
        FencingToken::initial().advance().expect("token 2")
    );
} // lapsed_batch_completes_empty_and_full_limit_batches_with_setting_telemetry
