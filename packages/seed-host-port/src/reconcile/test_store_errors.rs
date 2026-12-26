//! Unit tests for `idempotency-store-port` error propagation branch of [`super::reconcile_seed_host`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_observed_service_settlement, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreCallPayloadOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_call_payload,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeRecordConstructorParamsOverrides, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, SingleUseCustodyValue, build_idempotency_outcome_record,
    build_idempotency_outcome_record_form, build_input_fingerprint_record,
    build_observed_settlement_outcome_record, build_single_use_custody_slot,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, KeyPayloadMismatchContextConstructorParamsOverrides,
    LiveLeaseConflictContextConstructorParamsOverrides, PreCustodyMemberErrorParamsOverrides,
    PreCustodyRefusalErrorParamsOverrides, RecordNotFoundContextConstructorParamsOverrides,
    RecoveredDeploymentAllocationSlotOverrides, RecoveredSingleUseInputsOverrides,
    ReplayedFailureErrorParamsOverrides, build_key_payload_mismatch_context,
    build_live_lease_conflict_context, build_pre_custody_member_error_params,
    build_pre_custody_refusal_error_params, build_record_not_found_context,
    build_recovered_deployment_allocation_slot, build_recovered_single_use_inputs,
    build_replayed_failure_error_params,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayloadOverrides, SettleStageOutcomeRequestOverrides,
    StageLeaseAcquisitionDecision, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_settle_stage_outcome_request,
};
use idempotency_store_port::port_substitute::build_idempotency_store_port_substitute;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};

use crate::declaration::SeedHostIdentifier;

use super::interface::{SeedHostReconcileError, SeedHostReconcileFailureDisposition};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcileParamsOverrides,
    SeedHostReconcilePayloadOverrides, build_seed_host_reconcile_deps,
    build_seed_host_reconcile_params, build_seed_host_reconcile_payload,
    build_seed_host_reconcile_registered_member,
};
use super::reconcile_seed_host;
use super::test_harness::{ScriptedSeedHostPort, ScriptedStorePort, TestResult, poll_ready};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SampleStoreAdapterError(&'static str);

impl std::fmt::Display for SampleStoreAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SampleStoreAdapterError {}

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-STORE-CALL-ERROR-PROPAGATED@v3
/// Contract: reconcile_seed_host propagates IdempotencyStoreError unchanged across RecordNotFound, LiveLeaseConflict, KeyPayloadMismatch, ReplayedFailure, and opaque MemberSource with pre-custody single-use recovery without invoking ISeedHostPort.
/// Arrange: stateful IdempotencyStorePortSubstitute scenarios for absent record, live unexpired lease, mismatched expected_fingerprint, and settled ObservedSettlement replay, plus a ScriptedStorePort returning an opaque MemberSource error carrying a SingleUseCustodySlot.
/// Act: invoke reconcile_seed_host across all five store-error scenarios.
/// Assert: every error equals the whole expected SeedHostReconcileError::IdempotencyStore instance, carries exact failure_disposition, downcasts opaque MemberSource, and recovers exact constant-time-equal single-use inputs, while ISeedHostPort receives zero calls.
#[test]
fn reconcile_propagates_store_call_errors_unchanged_without_invoking_seed_host() -> TestResult {
    // Arrange — 1. RecordNotFound, 2. LiveLeaseConflict, 3. KeyPayloadMismatch, 4. ReplayedFailure
    let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let substitute = Arc::new(build_idempotency_store_port_substitute(Default::default()));
    let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        substitute.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
        )])),
    });
    let params = build_seed_host_reconcile_params(Default::default());
    let payload = build_seed_host_reconcile_payload(Default::default());
    let namespace = params.store_plan_params.namespace().clone();

    // Act 1: absent key -> RecordNotFound
    let not_found_err = poll_ready(reconcile_seed_host(&deps, params.clone(), payload))
        .err()
        .ok_or("expected RecordNotFound error")?;

    // Arrange 2 & 3: acquire active (unexpired) lease
    let fp_rec = build_input_fingerprint_record(Default::default());
    let acquire_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(payload.stage_key),
        input_fingerprint: Some(fp_rec.clone()),
        expected_outcome_form: Some(params.expected_outcome_form.clone()),
        ..Default::default()
    });
    let acquire_out = poll_ready(call_idempotency_store(
        &deps.idempotency_store,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(params.store_identifier),
            plan_params: Some(params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(payload.execution_context),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                        acquire_req,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;
    let grant = match acquire_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(g) => *g,
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                return Err("expected LeaseGranted during test setup".into());
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            return Err("unexpected store output during test setup".into());
        }
    };

    // Act 2: unexpired lease -> LiveLeaseConflict
    let live_conflict_err = poll_ready(reconcile_seed_host(&deps, params.clone(), payload))
        .err()
        .ok_or("expected LiveLeaseConflict error")?;

    // Act 3: divergent expected_fingerprint -> KeyPayloadMismatch
    let wrong_fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(KeyedDigest {
            bytes: [0xFE_u8; KEYED_DIGEST_BYTE_LENGTH],
        }),
    });
    let mismatch_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(payload.stage_key),
        expected_fingerprint: Some(Some(wrong_fp)),
        ..Default::default()
    });
    let mismatch_err = poll_ready(reconcile_seed_host(&deps, params.clone(), mismatch_payload))
        .err()
        .ok_or("expected KeyPayloadMismatch error")?;

    // Arrange 4: settle ObservedSettlement on a second key -> ReplayedFailure
    let replay_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        stage_identity_digest: Some([0x77_u8; 64]),
        ..Default::default()
    });
    let observed_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                allowed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            }),
        },
    );
    let replay_params = build_seed_host_reconcile_params(SeedHostReconcileParamsOverrides {
        expected_outcome_form: Some(observed_form.clone()),
        ..Default::default()
    });
    let replay_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(replay_key),
        ..Default::default()
    });
    let replay_fp = build_input_fingerprint_record(Default::default());
    let replay_acquire = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(replay_key),
        input_fingerprint: Some(replay_fp.clone()),
        expected_outcome_form: Some(observed_form),
        ..Default::default()
    });
    let _ = poll_ready(call_idempotency_store(
        &deps.idempotency_store,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(replay_params.store_identifier),
            plan_params: Some(replay_params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(replay_payload.execution_context),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                        replay_acquire,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;

    let observed_settlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_at_unix_millis: Some(replay_key.issued_at_unix_millis().saturating_add(500)),
            observed_fact_bytes: Some(vec![0x01_u8, 0x02_u8]),
        });
    let settled_at = replay_key.issued_at_unix_millis().saturating_add(1_000);
    let observed_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(settled_at),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                observed_settlement.clone(),
            )),
        });
    let observed_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(replay_params.store_plan_params.namespace().clone()),
            stage_key: Some(replay_key),
            input_fingerprint: Some(replay_fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(observed_env),
            output_slot_declarations: Some(Vec::new()),
        });
    let settle_req = build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
        fencing_token: Some(FencingToken::initial()),
        outcome_record: Some(observed_record),
        ..Default::default()
    });
    let _ = poll_ready(call_idempotency_store(
        &deps.idempotency_store,
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: Some(replay_params.store_identifier),
            plan_params: Some(replay_params.store_plan_params.clone()),
        }),
        build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
            execution_context: Some(replay_payload.execution_context),
            store_payload: Some(build_idempotency_store_payload(
                IdempotencyStorePayloadOverrides {
                    input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        settle_req,
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;

    // Act 4: settled ObservedSettlement -> ReplayedFailure
    let replayed_failure_err =
        poll_ready(reconcile_seed_host(&deps, replay_params, replay_payload))
            .err()
            .ok_or("expected ReplayedFailure error")?;

    // Arrange 5: scripted opaque store member error with pre-custody single-use recovery
    let dep_form = DeploymentIdFormDescriptor::CanonicalBytes64;
    let dep_bytes = [0x61_u8; BYTES64_IDENTIFIER_BYTES];
    let single_use_dep =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(dep_form),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(dep_bytes),
            })),
        });
    let expected_single_use_dep_a =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(dep_form),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(dep_bytes),
            })),
        });
    let expected_single_use_dep_b =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(dep_form),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(dep_bytes),
            })),
        });
    let dep_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(dep_form)),
        value: Some(SingleUseCustodyValue::DeploymentAllocation(single_use_dep)),
    });
    let expected_dep_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(dep_form)),
        value: Some(SingleUseCustodyValue::DeploymentAllocation(
            expected_single_use_dep_a,
        )),
    });
    let expected_recovered = build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides {
        raw_wrappers: Some(Vec::new()),
        deployment_allocations: Some(vec![build_recovered_deployment_allocation_slot(
            RecoveredDeploymentAllocationSlotOverrides {
                slot_index: Some(0_u16),
                slot_form: Some(dep_form),
                product: Some(expected_single_use_dep_b),
            },
        )]),
        ..Default::default()
    });
    let expected_store_member_err = SampleStoreAdapterError("redb io retryable failure");
    let store_err = IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(expected_store_member_err)),
            unconsumed_single_use_slots: Some(vec![dep_slot]),
        }),
    );
    let expected_member_outer = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(build_pre_custody_member_error_params(
            PreCustodyMemberErrorParamsOverrides {
                disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                source: Some(Box::new(expected_store_member_err)),
                unconsumed_single_use_slots: Some(vec![expected_dep_slot]),
            },
        )),
    ));
    let scripted_store = ScriptedStorePort::new(vec![Err(store_err)]);
    let scripted_seed = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
    let scripted_deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
        idempotency_store: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(
                        scripted_store.clone(),
                        Default::default(),
                    ),
                )])),
            },
        )),
        seed_hosts: Some(BTreeMap::from([(
            SeedHostIdentifier::Owned,
            build_seed_host_reconcile_registered_member(scripted_seed.clone(), Default::default()),
        )])),
    });

    // Act 5
    let member_err = poll_ready(reconcile_seed_host(&scripted_deps, params, payload))
        .err()
        .ok_or("expected opaque store MemberSource error")?;

    // Assert — whole outer errors, failure dispositions, opaque downcast, and single-use recovery
    let expected_not_found = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(build_pre_custody_refusal_error_params(
            PreCustodyRefusalErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                refusal: Some(IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(
                    build_record_not_found_context(
                        RecordNotFoundContextConstructorParamsOverrides {
                            namespace: Some(namespace.clone()),
                            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                            stage_key: Some(payload.stage_key),
                        },
                    ),
                ))),
                ..Default::default()
            },
        )),
    ));
    let expected_live_conflict = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(build_pre_custody_refusal_error_params(
            PreCustodyRefusalErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                refusal: Some(IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(
                    Box::new(build_live_lease_conflict_context(
                        LiveLeaseConflictContextConstructorParamsOverrides {
                            namespace: Some(namespace.clone()),
                            table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                            stage_key: Some(payload.stage_key),
                            active_fencing_token: Some(grant.active_fencing_token),
                            lease_expires_at_unix_millis: Some(grant.lease_expires_at_unix_millis),
                        },
                    )),
                )),
                ..Default::default()
            },
        )),
    ));
    let expected_mismatch = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_refusal(build_pre_custody_refusal_error_params(
            PreCustodyRefusalErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                refusal: Some(IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(
                    Box::new(build_key_payload_mismatch_context(
                        KeyPayloadMismatchContextConstructorParamsOverrides {
                            namespace: Some(namespace.clone()),
                            stage_key: Some(payload.stage_key),
                            recorded_fingerprint: Some(fp_rec.composite_fingerprint()),
                            presented_fingerprint: Some(wrong_fp),
                            recorded_deduplication: Some(None),
                            presented_deduplication: Some(None),
                        },
                    )),
                )),
                ..Default::default()
            },
        )),
    ));
    let expected_observed_outcome = build_observed_settlement_outcome_record(
        ObservedSettlementOutcomeRecordConstructorParamsOverrides {
            namespace: Some(namespace),
            stage_key: Some(replay_key),
            input_fingerprint: Some(replay_fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(settled_at),
            observed_settlement: Some(observed_settlement),
        },
    );
    let expected_replayed_failure = SeedHostReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_replayed_failure(build_replayed_failure_error_params(
            ReplayedFailureErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                observed_outcome: Some(expected_observed_outcome),
                ..Default::default()
            },
        )),
    ));

    assert_eq!(not_found_err, expected_not_found);
    assert_eq!(
        not_found_err.failure_disposition(),
        SeedHostReconcileFailureDisposition::CallerOrPlanRefusal
    );
    assert_eq!(live_conflict_err, expected_live_conflict);
    assert_eq!(
        live_conflict_err.failure_disposition(),
        SeedHostReconcileFailureDisposition::ContendedOrSupersededLease
    );
    assert_eq!(mismatch_err, expected_mismatch);
    assert_eq!(
        mismatch_err.failure_disposition(),
        SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
    );
    assert_eq!(replayed_failure_err, expected_replayed_failure);
    assert_eq!(
        replayed_failure_err.failure_disposition(),
        SeedHostReconcileFailureDisposition::AlreadySettledFailureReplay
    );
    assert_eq!(member_err, expected_member_outer);
    assert_eq!(
        member_err.failure_disposition(),
        SeedHostReconcileFailureDisposition::RetryableInFlightOrTransient
    );
    assert_eq!(
        member_err.downcast_idempotency_store_member_source::<SampleStoreAdapterError>(),
        Some(&expected_store_member_err)
    );
    let recovered = member_err
        .into_recovered_store_single_use_inputs()
        .ok_or("expected recovered store inputs")?;
    assert_eq!(recovered, expected_recovered);
    assert!(seed_port.recorded_calls().is_empty());
    assert!(scripted_seed.recorded_calls().is_empty());
    Ok(())
} // reconcile_propagates_store_call_errors_unchanged_without_invoking_seed_host
