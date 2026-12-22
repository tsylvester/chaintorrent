//! Unit tests covering store scan failures, effective filter assembly, store output protocol violations, and empty-batch reconciliation for [`super::reconcile_lapsed_identity_stage_leases`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, ServiceDeduplicationForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, LeaseLapsedContext, LeaseLapsedContextConstructorParams,
    PreCustodyMemberErrorParams, PreCustodyRefusalErrorParams, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, build_sample_idempotency_member_error,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordFilter, LapsedRecordFilterOverrides,
    LapsedRecordsListedResponseOverrides, LapsedStageLeaseSummaryOverrides,
    StageLeaseRenewedResponseOverrides, build_lapsed_record_filter,
    build_lapsed_records_listed_response, build_lapsed_stage_lease_summary,
    build_stage_lease_renewed_response,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    IdentityCustodyCapability, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, build_identity_stage_plan_parameters,
    build_purge_revoked_device_plan_params, build_rotate_pq_key_commitment_plan_params,
};

use super::interface::IdentityStageReconcileError;
use super::mock::{
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    IdentityStageReconcileReportOverrides, build_identity_stage_reconcile_params,
    build_identity_stage_reconcile_payload, build_identity_stage_reconcile_report,
};
use super::reconcile_lapsed_identity_stage_leases;
use super::test_harness::{
    INITIAL_VIRTUAL_CLOCK_MILLIS, ScriptedIdentityStagePort, ScriptedStorePort, capture_tracing,
    make_stage_key, poll_ready, wire_reconcile_deps,
};

/// Covers: XA-03, LC-13, X33, BRANCH-RECONCILE-STORE-LIST-FAILED
/// Contract: `reconcile_lapsed_identity_stage_leases` assembles mandatory `X33`/`LC-13`/local effective filters, propagates `call_idempotency_store` failures inside `StoreListFailed` with intact opaque member-source downcasting, and emits secret-free outcome events carrying deterministic `duration_millis`, `store_disposition`, `store_refusal_kind`, and `refusal_detail` without invoking any stage member.
/// Arrange: (1) `RotatePqKeyCommitment` against a store returning an opaque `SampleIdempotencyMemberError`, (2) `BindIdentity` against a store returning `LeaseLapsed` observed 750ms after `call_started_at_unix_millis`, and (3) `PurgeRevokedDeviceLocalState` passing caller filter verbatim.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` for all three cases under `capture_tracing`.
/// Assert: all three resolve to whole-error `Err(StoreListFailed(...))`; opaque member error downcasts identically; `events_1` logs `store_disposition = "pre_effect_failure"`, `refusal_detail`, and `duration_millis = 0` while omitting the opaque member error secret; `events_2` logs `store_refusal_kind = "lease_lapsed"` and `duration_millis = 750`; captured `ListLapsedRecords` filters enforce `X33`, `LC-13`, and local-purge passthrough; and zero stage calls occur.
#[test]
fn reconcile_propagates_store_list_errors_and_applies_mandatory_effective_filters() {
    // Arrange — case 1: RotatePqKeyCommitment with opaque member store error
    let sample_err = build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
        code: Some(503),
        detail: Some("STORE_BACKEND_SECRET_99E1".to_owned()),
    });
    let store_err_1 = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(sample_err.clone()),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_err_1 = IdentityStageReconcileError::StoreListFailed(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(sample_err.clone()),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let bind_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let lapsed_key = make_stage_key(0x21, INITIAL_VIRTUAL_CLOCK_MILLIS);
    let lease_lapsed_ctx = LeaseLapsedContext::try_new(LeaseLapsedContextConstructorParams {
        namespace: bind_params.store_plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        stage_key: lapsed_key,
        lapsed_fencing_token: FencingToken::initial(),
        lease_expires_at_unix_millis: INITIAL_VIRTUAL_CLOCK_MILLIS + 500,
        observed_at_unix_millis: INITIAL_VIRTUAL_CLOCK_MILLIS + 750,
    })
    .expect("valid LeaseLapsedContext");
    let store_err_2 =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                lease_lapsed_ctx.clone(),
            )),
            unconsumed_single_use_slots: Vec::new(),
        });
    let expected_err_2 = IdentityStageReconcileError::StoreListFailed(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(lease_lapsed_ctx)),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let store_err_3 = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        source: Box::new(sample_err.clone()),
        unconsumed_single_use_slots: Vec::new(),
    });
    let expected_err_3 = IdentityStageReconcileError::StoreListFailed(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(sample_err.clone()),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let store_port =
        ScriptedStorePort::new(vec![Err(store_err_1), Err(store_err_2), Err(store_err_3)]);
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port.clone(), None, stage_port.clone(), None);
    let rotate_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(Default::default()),
            )),
            ..Default::default()
        },
    );
    let rotate_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(rotate_plan),
            ..Default::default()
        });
    let purge_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from([
                IdentityCustodyCapability::EnvelopeKey,
                IdentityCustodyCapability::DeviceRole,
            ])),
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(Default::default()),
                ),
            ),
            ..Default::default()
        },
    );
    let purge_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(purge_plan),
            ..Default::default()
        });
    let payload_base =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let purge_filter = build_lapsed_record_filter(LapsedRecordFilterOverrides {
        principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        ..Default::default()
    });
    let payload_purge =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(payload_base.execution_context),
            record_filter: Some(Some(purge_filter)),
            ..Default::default()
        });

    // Act
    let (res_1, _s1, events_1) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps,
            rotate_params,
            payload_base,
        ))
    });
    let (res_2, _s2, events_2) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps,
            bind_params,
            payload_base,
        ))
    });
    let res_3 = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        purge_params,
        payload_purge,
    ));

    // Assert
    let err_1 = res_1.expect_err("store list failed with opaque member source");
    assert_eq!(err_1, expected_err_1);
    assert_eq!(
        err_1.downcast_store_member_source_ref::<SampleIdempotencyMemberError>(),
        Some(&sample_err)
    );
    assert!(err_1.source().is_some());
    assert!(events_1.iter().any(|e| {
        e.fields.get("error_kind").map(String::as_str) == Some("store_list_failed")
            && e.fields.get("store_disposition").map(String::as_str) == Some("pre_effect_failure")
            && e.fields.get("store_refusal_kind").map(String::as_str) == Some("none")
            && e.fields
                .get("refusal_detail")
                .is_some_and(|detail| detail.contains("store_list_failed"))
            && e.fields.get("duration_millis").map(String::as_str) == Some("0")
    }));
    assert!(!events_1.iter().any(|e| {
        e.fields
            .values()
            .any(|v| v.contains("STORE_BACKEND_SECRET_99E1"))
    }));

    let err_2 = res_2.expect_err("store list failed with LeaseLapsed");
    assert_eq!(err_2, expected_err_2);
    assert!(events_2.iter().any(|e| {
        e.fields.get("error_kind").map(String::as_str) == Some("store_list_failed")
            && e.fields.get("store_disposition").map(String::as_str) == Some("pre_effect_failure")
            && e.fields.get("store_refusal_kind").map(String::as_str) == Some("lease_lapsed")
            && e.fields
                .get("refusal_detail")
                .is_some_and(|detail| detail.contains("store_list_failed"))
            && e.fields.get("duration_millis").map(String::as_str) == Some("750")
    }));

    let err_3 = res_3.expect_err("store list failed on local purge");
    assert_eq!(err_3, expected_err_3);
    assert_eq!(
        err_3.downcast_store_member_source_ref::<SampleIdempotencyMemberError>(),
        Some(&sample_err)
    );
    let filters = store_port.captured_filters();
    assert_eq!(filters.len(), 3);
    let rot_filter: LapsedRecordFilter = filters[0].expect("RotatePqKeyCommitment sets filter");
    assert_eq!(
        rot_filter.deduplication_form,
        Some(ServiceDeduplicationForm::KeyRotationCounter {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            signer_scheme: SignatureSchemeId::MlDsa87,
        })
    );
    assert_eq!(
        rot_filter.replay_keying_mode,
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );
    assert_eq!(
        rot_filter.pq_commitment_form,
        Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    );
    assert_eq!(
        rot_filter.rotation_signer_scheme,
        Some(SignatureSchemeId::MlDsa87)
    );
    assert_eq!(
        rot_filter.principal_form,
        Some(PrincipalIdFormDescriptor::ProtocolBytes64)
    );
    let bind_filter: LapsedRecordFilter = filters[1].expect("BindIdentity sets filter");
    assert_eq!(
        bind_filter.deduplication_form,
        Some(ServiceDeduplicationForm::ChainIntentNonce {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        bind_filter.replay_keying_mode,
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );
    assert_eq!(
        bind_filter.caip2_namespace,
        Some(Caip2ChainNamespace::Eip155)
    );
    assert_eq!(
        bind_filter.principal_form,
        Some(PrincipalIdFormDescriptor::EvmBytes20)
    );
    assert_eq!(filters[2], Some(purge_filter));
    assert!(stage_port.recorded_calls().is_empty());
} // reconcile_propagates_store_list_errors_and_applies_mandatory_effective_filters

/// Covers: XA-03, BRANCH-RECONCILE-STORE-OUTPUT-PROTOCOL-VIOLATION
/// Contract: `reconcile_lapsed_identity_stage_leases` refuses wrong table kinds, over-batch entry counts, non-ascending `StageIdempotencyKey` order, and wrong store output variants ahead of invoking any `IIdentityStagePort` member.
/// Arrange: scripted store returning (1) `LapsedRecordsListed` with `table_kind = SagaRuns`, (2) 3 entries when `max_lapsed_records_per_pass = 2`, (3) entry key <= `resume_after_key`, and (4) two entries in descending key order; plus a `StageLeaseRenewed` output for direct `validate_store_list_output` verification.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` on the four `LapsedRecordsListed` protocol violations and invoke `validate_store_list_output` on `StageLeaseRenewed`.
/// Assert: cases resolve to exact `StoreOutputTableMismatch`, `StoreBatchLimitExceeded`, `NonAscendingLapsedRecordOrder` (cursor and pair), and `UnexpectedStoreOutputVariant` errors, with zero `IIdentityStagePort::invoke` calls.
#[test]
fn reconcile_refuses_store_protocol_violations_ahead_of_stage_invocation() {
    // Arrange
    let params = build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
        max_lapsed_records_per_pass: Some(2),
        ..Default::default()
    });
    let ns = params.store_plan_params.namespace().clone();
    let expected_output_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: ns,
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: 2,
    };
    let key_1 = make_stage_key(0x11, INITIAL_VIRTUAL_CLOCK_MILLIS);
    let key_2 = make_stage_key(0x22, INITIAL_VIRTUAL_CLOCK_MILLIS);
    let key_3 = make_stage_key(0x33, INITIAL_VIRTUAL_CLOCK_MILLIS);

    // Case 1: LapsedRecordsListed with wrong table_kind
    let wrong_table_output = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(expected_output_form.clone()),
            table_kind: Some(IdempotencyRecordTableKind::SagaRuns),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(Vec::new()),
            next_cursor: Some(None),
        }),
    ));
    // Case 2: Over-batch entries (3 > max 2)
    let over_batch_output = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(expected_output_form.clone()),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(key_1),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(key_2),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(key_3),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
            ]),
            next_cursor: Some(None),
        }),
    ));
    // Case 3: Non-ascending relative to resume_after_key (entry key_1 <= cursor key_2)
    let cursor_violation_output = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(expected_output_form.clone()),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![LapsedRecordEntry::StageLease(Box::new(
                build_lapsed_stage_lease_summary(LapsedStageLeaseSummaryOverrides {
                    stage_key: Some(key_1),
                    deduplication_summary: Some(None),
                    ..Default::default()
                }),
            ))]),
            next_cursor: Some(None),
        }),
    ));
    // Case 4: Non-ascending between entries (key_2 followed by key_1)
    let pair_violation_output = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(expected_output_form),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 1_000),
            entries: Some(vec![
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(key_2),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
                LapsedRecordEntry::StageLease(Box::new(build_lapsed_stage_lease_summary(
                    LapsedStageLeaseSummaryOverrides {
                        stage_key: Some(key_1),
                        deduplication_summary: Some(None),
                        ..Default::default()
                    },
                ))),
            ]),
            next_cursor: Some(None),
        }),
    ));
    // Case 5: UnexpectedStoreOutputVariant via direct helper verification
    let wrong_variant_output = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        build_stage_lease_renewed_response(StageLeaseRenewedResponseOverrides::default()),
    ));

    let store_port = ScriptedStorePort::new(vec![
        Ok(wrong_table_output),
        Ok(over_batch_output),
        Ok(cursor_violation_output),
        Ok(pair_violation_output),
    ]);
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port, None, stage_port.clone(), None);
    let base_payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let cursor_payload =
        build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
            execution_context: Some(base_payload.execution_context),
            resume_after_key: Some(Some(key_2)),
            ..Default::default()
        });

    // Act
    let res_table = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params.clone(),
        base_payload,
    ));
    let res_batch = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params.clone(),
        base_payload,
    ));
    let res_cursor = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params.clone(),
        cursor_payload,
    ));
    let res_pair = poll_ready(reconcile_lapsed_identity_stage_leases(
        &deps,
        params,
        base_payload,
    ));
    let res_variant = super::validation::validate_store_list_output(
        wrong_variant_output,
        2,
        None,
        INITIAL_VIRTUAL_CLOCK_MILLIS,
    );

    // Assert
    assert_eq!(
        res_table,
        Err(IdentityStageReconcileError::StoreOutputTableMismatch {
            actual_table: IdempotencyRecordTableKind::SagaRuns,
        })
    );
    assert_eq!(
        res_batch,
        Err(IdentityStageReconcileError::StoreBatchLimitExceeded {
            actual_count: 3,
            max_records: 2,
        })
    );
    assert_eq!(
        res_cursor,
        Err(IdentityStageReconcileError::NonAscendingLapsedRecordOrder {
            previous_key: Box::new(key_2),
            offending_key: Box::new(key_1),
        })
    );
    assert_eq!(
        res_pair,
        Err(IdentityStageReconcileError::NonAscendingLapsedRecordOrder {
            previous_key: Box::new(key_2),
            offending_key: Box::new(key_1),
        })
    );
    assert_eq!(
        res_variant,
        Err(IdentityStageReconcileError::UnexpectedStoreOutputVariant {
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        })
    );
    assert!(stage_port.recorded_calls().is_empty());
} // reconcile_refuses_store_protocol_violations_ahead_of_stage_invocation

/// Covers: XA-03, BRANCH-RECONCILE-EMPTY-BATCH
/// Contract: when `ListLapsedRecords` returns an empty entry batch, `reconcile_lapsed_identity_stage_leases` invokes zero stage members, emits `"declaration.max_scan_batch_records"` iff `next_cursor.is_some()`, emits a secret-free outcome event with deterministic `duration_millis`, and returns an empty `IdentityStageReconcileReport`.
/// Arrange: scripted store returning two empty `LapsedRecordsListedResponse` batches (`next_cursor: None` and `next_cursor: Some(cursor)`), observed 250ms after `call_started_at_unix_millis`.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` under `capture_tracing` for both responses.
/// Assert: both resolve to exact empty reports with `observed_at_unix_millis` and `next_cursor` preserved, `duration_millis = 250`, `"declaration.max_scan_batch_records"` emitted exclusively when `next_cursor.is_some()`, and zero stage invocations.
#[test]
fn reconcile_returns_empty_report_and_signals_cursor_bound_when_present() {
    // Arrange
    let params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let output_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
        namespace: params.store_plan_params.namespace().clone(),
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: params.max_lapsed_records_per_pass,
    };
    let cursor_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let observed_at = INITIAL_VIRTUAL_CLOCK_MILLIS + 250;
    let empty_no_cursor = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form.clone()),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(observed_at),
            entries: Some(Vec::new()),
            next_cursor: Some(None),
        }),
    ));
    let empty_with_cursor = IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
            output_form: Some(output_form),
            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            observed_at_unix_millis: Some(observed_at),
            entries: Some(Vec::new()),
            next_cursor: Some(Some(cursor_key)),
        }),
    ));
    let store_port = ScriptedStorePort::new(vec![Ok(empty_no_cursor), Ok(empty_with_cursor)]);
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port, None, stage_port.clone(), None);
    let payload = build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let (res_none, _s1, events_none) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps,
            params.clone(),
            payload,
        ))
    });
    let (res_some, _s2, events_some) = capture_tracing(|| {
        poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps, params, payload,
        ))
    });

    // Assert
    let expected_none =
        build_identity_stage_reconcile_report(IdentityStageReconcileReportOverrides {
            observed_at_unix_millis: Some(observed_at),
            ..Default::default()
        });
    let expected_some =
        build_identity_stage_reconcile_report(IdentityStageReconcileReportOverrides {
            observed_at_unix_millis: Some(observed_at),
            next_cursor: Some(Some(cursor_key)),
            ..Default::default()
        });
    assert_eq!(res_none, Ok(expected_none));
    assert_eq!(res_some, Ok(expected_some));
    assert!(!events_none.iter().any(|e| {
        e.fields.get("setting").map(String::as_str) == Some("declaration.max_scan_batch_records")
    }));
    assert!(events_some.iter().any(|e| {
        e.fields.get("setting").map(String::as_str) == Some("declaration.max_scan_batch_records")
    }));
    assert!(events_none.iter().any(|e| {
        e.fields.get("duration_millis").map(String::as_str) == Some("250")
            && e.fields.get("scanned_count").map(String::as_str) == Some("0")
    }));
    assert!(stage_port.recorded_calls().is_empty());
} // reconcile_returns_empty_report_and_signals_cursor_bound_when_present
