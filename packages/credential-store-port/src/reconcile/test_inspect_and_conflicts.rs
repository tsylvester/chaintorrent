//! Unit tests for non-secret `inspect_slot` error/mismatch/fencing conflict, observed-already-applied settlement, and observed-conflict settlement in [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, OutputSlotCustodyMode, SettlementOutcomePayload,
};
use idempotency_store_port::port::{IdempotencyStoreOutput, StageResumeDecision};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, build_wrapping_key_slot_id,
};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectMemberErrorParams, SyntheticCredentialStoreMemberError,
    build_synthetic_credential_store_member_error,
};
use crate::port::{
    CredentialStoreObservedSlot, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation,
};

use super::engine::reconcile_credential_store;
use super::framing_and_telemetry::encode_observed_slot_fact;
use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreObservedConflictReason,
    CredentialStoreReconcileError, CredentialStoreReconcileResolution, FencedCredentialStoreError,
    FencedCredentialStoreErrorParams, OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH,
    OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH, ObservedSlotFencingConflictContext,
    SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH, SettledObservedConflictContext,
    SlotInspectionMismatchContext,
};
use super::mock::{
    CredentialStoreReconcilePayloadOverrides, build_credential_store_reconcile_params,
    build_credential_store_reconcile_payload,
};
use super::test_harness::{
    FinalizeParamsAndKey, ReconcileUnitTestReturn, ScriptedCredentialStorePort,
    inspect_substitute_snapshot, invoke_resume_on_substitute, make_default_deps,
    make_finalize_params_and_key, make_substitute, poll_ready, seed_lapsed_stage,
    with_trace_capture,
};

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-INSPECT-SLOT-KEYSTORE-ERROR, BRANCH-RECONCILE-INSPECT-SLOT-IDENTITY-MISMATCH, BRANCH-RECONCILE-OBSERVED-SLOT-FENCING-CONFLICT
/// Contract: inspect_slot errors seal as non-releasable FencedCredentialStoreError, mismatched inspection metadata fails with SlotInspectionIdentityMismatch, and higher observed fencing tokens fail with ObservedSlotFencingConflict while emitting timing_policy.lease_duration_millis on reclamation.
/// Arrange: three real lapsed RotateWrappingKey substitutes paired with inspect_slot returning (1) PreEffectFailure, (2) wrong member identifier, and (3) Occupied slot with higher fencing token.
/// Act: invoke reconcile_credential_store for each scenario under a TraceCapture subscriber.
/// Assert: exact errors are returned with has_unconsumed_inputs() == false and intact opaque member source downcasting, invoke is never called, custody remains active/unsettled in each substitute, and timing_policy.lease_duration_millis plus duration_millis events are emitted.
#[test]
fn inspect_slot_error_identity_mismatch_and_higher_fencing_token_fail_closed()
-> ReconcileUnitTestReturn {
    // Arrange
    let params = build_credential_store_reconcile_params(Default::default());
    let base_payload = build_credential_store_reconcile_payload(Default::default());
    let issued_at = base_payload.stage_key.issued_at_unix_millis();
    let lease_ms = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_payload.stage_key),
            call_started_at_unix_millis: Some(issued_at.saturating_add(lease_ms)),
            expected_fingerprint: None,
        });
    let stage_key = payload.stage_key.into_stage_idempotency_key();
    let active = FencingToken::initial().advance()?;
    let higher = active.advance()?;

    let inspect_err =
        CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            source: Box::new(build_synthetic_credential_store_member_error(
                Default::default(),
            )),
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        });
    let expected_inspect_err =
        CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            source: Box::new(build_synthetic_credential_store_member_error(
                Default::default(),
            )),
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        });

    let bad_identity_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::WindowsDpapi,
            holder_principal: params.stage_plan_params.holder_principal().clone(),
            target_slot_id: params.stage_plan_params.primary_target_slot_id(),
            fencing_token: active,
            observation: CredentialStoreSlotObservation::Absent,
        });
    let higher_fence_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: params.stage_plan_params.holder_principal().clone(),
            target_slot_id: params.stage_plan_params.primary_target_slot_id(),
            fencing_token: active,
            observation: CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
                lifecycle_state: WrappingKeySlotLifecycleState::Active,
                recorded_fencing_token: Some(higher),
            }),
        });

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        vec![
            Err(inspect_err),
            Ok(bad_identity_inspection),
            Ok(higher_fence_inspection),
        ],
        Vec::new(),
    ));
    let store_a = make_substitute(issued_at);
    let store_b = make_substitute(issued_at);
    let store_c = make_substitute(issued_at);
    let _ = seed_lapsed_stage(&store_a, &params, stage_key, Some(0x31), 25)?;
    let _ = seed_lapsed_stage(&store_b, &params, stage_key, Some(0x32), 25)?;
    let _ = seed_lapsed_stage(&store_c, &params, stage_key, Some(0x33), 25)?;
    let deps_a = make_default_deps(cred_port.clone(), store_a.clone());
    let deps_b = make_default_deps(cred_port.clone(), store_b.clone());
    let deps_c = make_default_deps(cred_port.clone(), store_c.clone());

    // Act
    let mut a = None;
    let mut b = None;
    let mut c = None;
    let capture = with_trace_capture(|| {
        a = Some(poll_ready(reconcile_credential_store(
            &deps_a,
            params.clone(),
            payload,
        )));
        b = Some(poll_ready(reconcile_credential_store(
            &deps_b,
            params.clone(),
            payload,
        )));
        c = Some(poll_ready(reconcile_credential_store(
            &deps_c,
            params.clone(),
            payload,
        )));
    });
    let r_err = a.ok_or("missing a")??;
    let r_id = b.ok_or("missing b")??;
    let r_fence = c.ok_or("missing c")??;
    let expected_member_err = build_synthetic_credential_store_member_error(Default::default());

    // Assert
    assert!(r_err.as_ref().is_err_and(|err| !err.has_unconsumed_inputs()
        && err.downcast_credential_store_member_source::<SyntheticCredentialStoreMemberError>()
            == Some(&expected_member_err)));
    assert!(r_id.as_ref().is_err_and(|err| !err.has_unconsumed_inputs()));
    assert!(
        r_fence
            .as_ref()
            .is_err_and(|err| !err.has_unconsumed_inputs())
    );
    assert_eq!(
        r_err,
        Err(CredentialStoreReconcileError::CredentialStore(Box::new(
            FencedCredentialStoreError::new(FencedCredentialStoreErrorParams {
                error: expected_inspect_err,
                unconsumed_inputs_releasable: false,
            })
        )))
    );
    assert_eq!(
        r_id,
        Err(
            CredentialStoreReconcileError::SlotInspectionIdentityMismatch(Box::new(
                SlotInspectionMismatchContext {
                    expected_identifier: CredentialStoreIdentifier::MacosKeychain,
                    actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
                    expected_holder_principal: params.stage_plan_params.holder_principal().clone(),
                    actual_holder_principal: params.stage_plan_params.holder_principal().clone(),
                    expected_target_slot_id: params.stage_plan_params.primary_target_slot_id(),
                    actual_target_slot_id: params.stage_plan_params.primary_target_slot_id(),
                    expected_fencing_token: active,
                    actual_fencing_token: active,
                }
            ))
        )
    );
    assert_eq!(
        r_fence,
        Err(CredentialStoreReconcileError::ObservedSlotFencingConflict(
            Box::new(ObservedSlotFencingConflictContext {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                target_slot_id: params.stage_plan_params.primary_target_slot_id(),
                active_fencing_token: active,
                observed_fencing_token: higher,
                observed_lifecycle_state: WrappingKeySlotLifecycleState::Active,
            })
        ))
    );
    assert!(cred_port.invoke_calls.lock().is_ok_and(|v| v.is_empty()));
    assert_eq!(
        inspect_substitute_snapshot(&store_a).active_encrypted_custody_slot_count,
        1
    );
    assert_eq!(
        inspect_substitute_snapshot(&store_b).active_encrypted_custody_slot_count,
        1
    );
    assert_eq!(
        inspect_substitute_snapshot(&store_c).active_encrypted_custody_slot_count,
        1
    );
    let events = capture.events.lock().map_err(|e| e.to_string())?;
    assert!(events.iter().any(|e| {
        e.fields.get("governed_setting").map(String::as_str)
            == Some("timing_policy.lease_duration_millis")
            && e.fields.get("reclaimed_fencing_token").map(String::as_str) == Some("2")
    }));
    assert!(events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("error")
            && e.fields.get("duration_millis").map(String::as_str) == Some("25")
    }));
    Ok(())
} // inspect_slot_error_identity_mismatch_and_higher_fencing_token_fail_closed

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-OBSERVED-ALREADY-APPLIED-SETTLED
/// Contract: When inspect_slot observes matching width and operation_kind.resulting_slot_state() with fencing_token <= active, reconciliation skips invoke, settles a 144-byte OutputProducts slot 0 witness under active_fencing_token in IdempotencyStorePortSubstitute, scrubs at-rest custody, and returns ObservedAlreadyApplied with Some(observed_slot).
/// Arrange: real lapsed RotateWrappingKey substitute where inspect_slot returns Occupied(Provisional, Bits256, Some(lapsed)).
/// Act: invoke reconcile_credential_store and then inspect the settled stage via ResumeStageByKey and snapshot.
/// Assert: resolves to Ok(ObservedAlreadyApplied) carrying Some(observed_slot), invoke was never called, at-rest custody was erased, and the real substitute replays a 144-byte PublicMultiUse slot 0 witness under active_fencing_token.
#[test]
fn observed_already_applied_skips_invoke_and_settles_144_byte_witness() -> ReconcileUnitTestReturn {
    // Arrange
    let params = build_credential_store_reconcile_params(Default::default());
    let base_payload = build_credential_store_reconcile_payload(Default::default());
    let issued_at = base_payload.stage_key.issued_at_unix_millis();
    let stage_key = base_payload.stage_key.into_stage_idempotency_key();
    let store = make_substitute(issued_at);
    let seeded = seed_lapsed_stage(&store, &params, stage_key, Some(0x44), 10)?;
    let payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_payload.stage_key),
            call_started_at_unix_millis: Some(seeded.granted_at_unix_millis),
            expected_fingerprint: None,
        });
    let expected_retention = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .retention_expires_at_unix_millis(seeded.granted_at_unix_millis)?;
    let observed_slot = CredentialStoreObservedSlot {
        wrapping_key_width: WrappingKeyWidthClass::Bits256,
        lifecycle_state: WrappingKeySlotLifecycleState::Provisional,
        recorded_fencing_token: Some(seeded.lapsed_token),
    };
    let inspection = CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
        member_identifier: CredentialStoreIdentifier::MacosKeychain,
        holder_principal: params.stage_plan_params.holder_principal().clone(),
        target_slot_id: params.stage_plan_params.primary_target_slot_id(),
        fencing_token: seeded.active_fencing_token,
        observation: CredentialStoreSlotObservation::Occupied(observed_slot),
    });

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        vec![Ok(inspection)],
        Vec::new(),
    ));
    let deps = make_default_deps(cred_port.clone(), store.clone());

    // Act
    let expected_slot_id = params.stage_plan_params.primary_target_slot_id();
    let outcome = poll_ready(reconcile_credential_store(&deps, params.clone(), payload))??;
    let replayed = invoke_resume_on_substitute(&store, &params, stage_key)??;
    let snapshot = inspect_substitute_snapshot(&store);

    // Assert
    let inspects = cred_port.inspect_calls.lock().map_err(|e| e.to_string())?;
    assert_eq!(inspects.len(), 1);
    assert_eq!(inspects[0].params.target_slot_id, expected_slot_id);
    assert_eq!(
        inspects[0].payload.fencing_token,
        seeded.active_fencing_token
    );
    drop(inspects);
    assert_eq!(
        outcome.resolution(),
        CredentialStoreReconcileResolution::ObservedAlreadyApplied
    );
    assert_eq!(outcome.settled_fencing_token(), seeded.active_fencing_token);
    assert_eq!(
        outcome.retention_expires_at_unix_millis(),
        expected_retention
    );
    assert_eq!(outcome.observed_slot(), Some(&observed_slot));
    assert!(cred_port.invoke_calls.lock().is_ok_and(|v| v.is_empty()));
    assert_eq!(snapshot.active_encrypted_custody_slot_count, 0);
    assert_eq!(snapshot.erased_encrypted_custody_slot_count, 1);
    match replayed {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => match resp.decision {
            StageResumeDecision::SettledReplay(replay) => {
                assert_eq!(
                    replay.outcome_record.fencing_token(),
                    seeded.active_fencing_token
                );
                match replay.outcome_record.envelope().payload() {
                    SettlementOutcomePayload::OutputProducts { slots } => {
                        assert_eq!(slots.len(), 1);
                        assert_eq!(
                            slots[0].slot_index(),
                            CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX
                        );
                        assert_eq!(
                            slots[0].custody_mode(),
                            OutputSlotCustodyMode::PublicMultiUse
                        );
                        assert_eq!(
                            slots[0].encoded_bytes().len(),
                            SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH
                        );
                    }
                    SettlementOutcomePayload::ObservedSettlement(_) => {
                        return Err("expected OutputProducts payload".into());
                    }
                }
            }
            StageResumeDecision::ReclaimedInFlight(_) => {
                return Err("expected SettledReplay after ObservedAlreadyApplied".into());
            }
        },
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            return Err("expected StageResumedOrReplay from substitute".into());
        }
    }
    Ok(())
} // observed_already_applied_skips_invoke_and_settles_144_byte_witness

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-OBSERVED-CONFLICT-SETTLED
/// Contract: MissingSourceSlot (68-byte absent fact), WrappingKeyWidthDisagreement (79-byte occupied fact), and IncompatibleLifecycleState (79-byte occupied fact) settle data-only ObservedServiceSettlement records in IdempotencyStorePortSubstitute and return SettledObservedConflict.
/// Arrange: three real lapsed substitutes — FinalizeWrappingKey observing Absent, RotateWrappingKey observing Occupied(Bits512), and RotateWrappingKey observing Occupied(Active, Bits256).
/// Act: invoke reconcile_credential_store for all three conflict scenarios.
/// Assert: each settles ObservedServiceSettlement with exact 68-byte or 79-byte fact width, scrubs at-rest custody, returns SettledObservedConflict with matching conflict_reason and fact_kind, and never calls invoke.
#[test]
fn observed_conflicts_settle_data_only_facts_across_all_three_reasons() -> ReconcileUnitTestReturn {
    // Arrange
    let rotate_params = build_credential_store_reconcile_params(Default::default());
    let base_rotate_payload = build_credential_store_reconcile_payload(Default::default());
    let rotate_stage_key = base_rotate_payload.stage_key.into_stage_idempotency_key();
    let rotate_issued_at = base_rotate_payload.stage_key.issued_at_unix_millis();

    let finalize_slot = build_wrapping_key_slot_id(Default::default());
    let FinalizeParamsAndKey {
        params: finalize_params,
        stage_key: finalize_key,
    } = make_finalize_params_and_key(finalize_slot);

    let missing_store = make_substitute(finalize_key.issued_at_unix_millis());
    let seeded_missing = seed_lapsed_stage(
        &missing_store,
        &finalize_params,
        finalize_key.into_stage_idempotency_key(),
        None,
        0,
    )?;
    let width_store = make_substitute(rotate_issued_at);
    let seeded_width = seed_lapsed_stage(
        &width_store,
        &rotate_params,
        rotate_stage_key,
        Some(0x51),
        0,
    )?;
    let state_store = make_substitute(rotate_issued_at);
    let seeded_state = seed_lapsed_stage(
        &state_store,
        &rotate_params,
        rotate_stage_key,
        Some(0x52),
        0,
    )?;

    let rotate_width_payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_rotate_payload.stage_key),
            call_started_at_unix_millis: Some(seeded_width.granted_at_unix_millis),
            expected_fingerprint: None,
        });
    let rotate_state_payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_rotate_payload.stage_key),
            call_started_at_unix_millis: Some(seeded_state.granted_at_unix_millis),
            expected_fingerprint: None,
        });
    let finalize_payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(finalize_key),
            call_started_at_unix_millis: Some(seeded_missing.granted_at_unix_millis),
            expected_fingerprint: None,
        });

    let absent_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: finalize_params.stage_plan_params.holder_principal().clone(),
            target_slot_id: finalize_slot,
            fencing_token: seeded_missing.active_fencing_token,
            observation: CredentialStoreSlotObservation::Absent,
        });
    let wrong_width_obs = CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
        wrapping_key_width: WrappingKeyWidthClass::Bits512,
        lifecycle_state: WrappingKeySlotLifecycleState::Provisional,
        recorded_fencing_token: Some(seeded_width.lapsed_token),
    });
    let bad_state_obs = CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
        wrapping_key_width: WrappingKeyWidthClass::Bits256,
        lifecycle_state: WrappingKeySlotLifecycleState::Active,
        recorded_fencing_token: None,
    });
    let wrong_width_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: rotate_params.stage_plan_params.holder_principal().clone(),
            target_slot_id: rotate_params.stage_plan_params.primary_target_slot_id(),
            fencing_token: seeded_width.active_fencing_token,
            observation: wrong_width_obs,
        });
    let bad_state_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: rotate_params.stage_plan_params.holder_principal().clone(),
            target_slot_id: rotate_params.stage_plan_params.primary_target_slot_id(),
            fencing_token: seeded_state.active_fencing_token,
            observation: bad_state_obs,
        });

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        vec![
            Ok(absent_inspection),
            Ok(wrong_width_inspection),
            Ok(bad_state_inspection),
        ],
        Vec::new(),
    ));
    let deps_missing = make_default_deps(cred_port.clone(), missing_store.clone());
    let deps_width = make_default_deps(cred_port.clone(), width_store.clone());
    let deps_state = make_default_deps(cred_port.clone(), state_store.clone());

    // Act
    let r_missing = poll_ready(reconcile_credential_store(
        &deps_missing,
        finalize_params.clone(),
        finalize_payload,
    ))?;
    let r_width = poll_ready(reconcile_credential_store(
        &deps_width,
        rotate_params.clone(),
        rotate_width_payload,
    ))?;
    let r_state = poll_ready(reconcile_credential_store(
        &deps_state,
        rotate_params.clone(),
        rotate_state_payload,
    ))?;

    // Assert
    let timing_policy = rotate_params
        .idempotency_store_params
        .plan_params
        .timing_policy();
    let rotate_slot = rotate_params.stage_plan_params.primary_target_slot_id();
    let cases = [
        (
            "missing_source_slot",
            r_missing,
            finalize_params.outcome_record_version,
            CredentialStoreOperationKind::FinalizeWrappingKey,
            finalize_slot,
            CredentialStoreSlotObservation::Absent,
            CredentialStoreObservedConflictReason::MissingSourceSlot {
                operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
            },
            ObservedSettlementFactKind::NoEffectObserved,
            OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH,
            seeded_missing.active_fencing_token,
            seeded_missing.granted_at_unix_millis,
        ),
        (
            "wrapping_key_width_disagreement",
            r_width,
            rotate_params.outcome_record_version,
            CredentialStoreOperationKind::RotateWrappingKey,
            rotate_slot,
            wrong_width_obs,
            CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
                expected_width: WrappingKeyWidthClass::Bits256,
                observed_width: WrappingKeyWidthClass::Bits512,
            },
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
            seeded_width.active_fencing_token,
            seeded_width.granted_at_unix_millis,
        ),
        (
            "incompatible_lifecycle_state",
            r_state,
            rotate_params.outcome_record_version,
            CredentialStoreOperationKind::RotateWrappingKey,
            rotate_slot,
            bad_state_obs,
            CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                observed_state: WrappingKeySlotLifecycleState::Active,
            },
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH,
            seeded_state.active_fencing_token,
            seeded_state.granted_at_unix_millis,
        ),
    ];
    for (
        name,
        actual,
        version,
        op_kind,
        slot_id,
        obs,
        reason,
        fact_kind,
        expected_len,
        case_active_token,
        case_granted_at,
    ) in cases
    {
        let fact_bytes = encode_observed_slot_fact(
            version,
            CredentialStoreIdentifier::MacosKeychain,
            op_kind,
            slot_id,
            obs,
        );
        assert_eq!(fact_bytes.len(), expected_len, "{name}");
        let observed_outcome =
            ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: version,
                fencing_token: case_active_token,
                settled_at_unix_millis: case_granted_at,
                observation: ObservedServiceSettlement::try_new(
                    ObservedServiceSettlementConstructorParams {
                        fact_kind,
                        observed_at_unix_millis: case_granted_at,
                        observed_fact_bytes: fact_bytes,
                    },
                )?,
            })?;
        assert_eq!(
            actual,
            Err(CredentialStoreReconcileError::SettledObservedConflict(
                Box::new(SettledObservedConflictContext {
                    conflict_reason: reason,
                    target_slot_id: slot_id,
                    observation: obs,
                    observed_outcome,
                    settled_fencing_token: case_active_token,
                    retention_expires_at_unix_millis: timing_policy
                        .retention_expires_at_unix_millis(case_granted_at)?,
                })
            )),
            "{name}"
        );
    }
    assert!(cred_port.invoke_calls.lock().is_ok_and(|v| v.is_empty()));
    assert_eq!(
        inspect_substitute_snapshot(&missing_store).active_encrypted_custody_slot_count,
        0
    );
    assert_eq!(
        inspect_substitute_snapshot(&width_store).active_encrypted_custody_slot_count,
        0
    );
    assert_eq!(
        inspect_substitute_snapshot(&state_store).active_encrypted_custody_slot_count,
        0
    );
    Ok(())
} // observed_conflicts_settle_data_only_facts_across_all_three_reasons
