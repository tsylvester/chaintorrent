//! Unit tests for successful `CallerFencedLease` re-execution and fenced `SettleStageOutcome` completion in [`super`].

use std::sync::Arc;

use idempotency_store_port::port::{IdempotencyStoreOutput, StageResumeDecision};

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreStagePlanParams, SlotTransitionOperationPlan,
    SlotTransitionStagePlanParamsOverrides, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
    build_distinct_wrapping_key_slot_pair, build_slot_transition_stage_plan_params,
};
use crate::port::{
    CredentialStoreLeaseAuthority, CredentialStoreObservedSlot, CredentialStoreOutput,
    CredentialStoreSlotInspection, CredentialStoreSlotInspectionParams,
    CredentialStoreSlotObservation, SlotTransitionOperationKind, SlotTransitionReceiptParams,
};

use super::engine::reconcile_credential_store;
use super::interface::CredentialStoreReconcileResolution;
use super::mock::{
    CredentialStoreReconcileParamsOverrides, CredentialStoreReconcilePayloadOverrides,
    build_credential_store_reconcile_params, build_credential_store_reconcile_payload,
};
use super::test_harness::{
    ReconcileUnitTestReturn, ScriptedCredentialStorePort, inspect_substitute_snapshot,
    invoke_resume_on_substitute, make_default_deps, make_substitute, poll_ready, seed_lapsed_stage,
    with_trace_capture,
};

/// Covers: XA-03, IW-04, CR-07, BRANCH-RECONCILE-REEXECUTED-AND-SETTLED-SUCCESS
/// Contract: Valid pre-effect slot states re-execute on ICredentialStorePort::invoke under CallerFencedLease, verify emitted output, settle OutputProducts slot 0 in IdempotencyStorePortSubstitute, emit the success outcome tracing event, and return ReexecutedOnKeystore across key-consuming and zero-custody operations.
/// Arrange: real lapsed RotateWrappingKey (Absent pre-effect with 1 raw wrapping key) and RetireWrappingKey (Occupied(Active) pre-effect with 0 custody slots) substitutes under a TraceCapture subscriber.
/// Act: invoke reconcile_credential_store for both operations and verify settled replay on each substitute.
/// Assert: both resolve to Ok(ReexecutedOnKeystore) with matching settled_fencing_token, expected observed_slot (None on Absent, Some(active_slot) on Retire), CallerFencedLease passed to invoke, at-rest custody erased on settlement, settled replay stored, and ok tracing event with deterministic duration_millis.
#[test]
fn reexecuted_and_settled_success_covers_key_consuming_and_zero_custody_operations()
-> ReconcileUnitTestReturn {
    // Arrange
    let rotate_params = build_credential_store_reconcile_params(Default::default());
    let base_payload = build_credential_store_reconcile_payload(Default::default());
    let issued_at = base_payload.stage_key.issued_at_unix_millis();
    let stage_key = base_payload.stage_key.into_stage_idempotency_key();
    let lease_ms = rotate_params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let rotate_payload =
        build_credential_store_reconcile_payload(CredentialStoreReconcilePayloadOverrides {
            stage_key: Some(base_payload.stage_key),
            call_started_at_unix_millis: Some(issued_at.saturating_add(lease_ms)),
            expected_fingerprint: None,
        });
    let slot_pair = build_distinct_wrapping_key_slot_pair(Default::default());

    let retire_params =
        build_credential_store_reconcile_params(CredentialStoreReconcileParamsOverrides {
            stage_plan_params: Some(CredentialStoreStagePlanParams::new_slot_transition(
                build_slot_transition_stage_plan_params(SlotTransitionStagePlanParamsOverrides {
                    operation: Some(SlotTransitionOperationPlan::RetireWrappingKey {
                        slot_pair,
                        expected_width: WrappingKeyWidthClass::Bits256,
                    }),
                    admits_crash_repetition: Some(true),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });

    let rotate_store = make_substitute(issued_at);
    let seeded_rotate =
        seed_lapsed_stage(&rotate_store, &rotate_params, stage_key, Some(0x91), 75)?;
    let retire_store = make_substitute(issued_at);
    let seeded_retire = seed_lapsed_stage(&retire_store, &retire_params, stage_key, None, 75)?;

    let lapsed = seeded_rotate.lapsed_token;
    let active = seeded_rotate.active_fencing_token;
    let retire_active = seeded_retire.active_fencing_token;

    let active_observed = CredentialStoreObservedSlot {
        wrapping_key_width: WrappingKeyWidthClass::Bits256,
        lifecycle_state: WrappingKeySlotLifecycleState::Active,
        recorded_fencing_token: Some(lapsed),
    };

    let rotate_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: rotate_params.stage_plan_params.holder_principal().clone(),
            target_slot_id: rotate_params.stage_plan_params.primary_target_slot_id(),
            fencing_token: active,
            observation: CredentialStoreSlotObservation::Absent,
        });
    let retire_inspection =
        CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: CredentialStoreIdentifier::MacosKeychain,
            holder_principal: retire_params.stage_plan_params.holder_principal().clone(),
            target_slot_id: retire_params.stage_plan_params.primary_target_slot_id(),
            fencing_token: retire_active,
            observation: CredentialStoreSlotObservation::Occupied(active_observed),
        });

    let rotate_output = CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
        member_identifier: CredentialStoreIdentifier::MacosKeychain,
        holder_principal: rotate_params.stage_plan_params.holder_principal().clone(),
        operation: SlotTransitionOperationKind::RotateWrappingKey,
        slot_pair,
        wrapping_key_width: WrappingKeyWidthClass::Bits256,
        settled_fencing_token: active,
    });
    let retire_output = CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
        member_identifier: CredentialStoreIdentifier::MacosKeychain,
        holder_principal: retire_params.stage_plan_params.holder_principal().clone(),
        operation: SlotTransitionOperationKind::RetireWrappingKey,
        slot_pair,
        wrapping_key_width: WrappingKeyWidthClass::Bits256,
        settled_fencing_token: retire_active,
    });

    let cred_port = Arc::new(ScriptedCredentialStorePort::new(
        vec![Ok(rotate_inspection), Ok(retire_inspection)],
        vec![Ok(rotate_output), Ok(retire_output)],
    ));
    let deps_rotate = make_default_deps(cred_port.clone(), rotate_store.clone());
    let deps_retire = make_default_deps(cred_port.clone(), retire_store.clone());

    // Act
    let mut a = None;
    let mut b = None;
    let capture = with_trace_capture(|| {
        a = Some(poll_ready(reconcile_credential_store(
            &deps_rotate,
            rotate_params.clone(),
            rotate_payload,
        )));
        b = Some(poll_ready(reconcile_credential_store(
            &deps_retire,
            retire_params.clone(),
            rotate_payload,
        )));
    });
    let res_rotate = a.ok_or("missing a")???;
    let res_retire = b.ok_or("missing b")???;
    let rotate_replay = invoke_resume_on_substitute(&rotate_store, &rotate_params, stage_key)??;
    let retire_replay = invoke_resume_on_substitute(&retire_store, &retire_params, stage_key)??;

    // Assert
    assert_eq!(
        res_rotate.resolution(),
        CredentialStoreReconcileResolution::ReexecutedOnKeystore
    );
    assert_eq!(res_rotate.observed_slot(), None);
    assert_eq!(res_rotate.settled_fencing_token(), active);
    assert_eq!(
        res_retire.resolution(),
        CredentialStoreReconcileResolution::ReexecutedOnKeystore
    );
    assert_eq!(res_retire.observed_slot(), Some(&active_observed));
    assert_eq!(res_retire.settled_fencing_token(), retire_active);
    let invokes = cred_port.invoke_calls.lock().map_err(|e| e.to_string())?;
    assert_eq!(invokes.len(), 2);
    assert_eq!(
        invokes[0].lease_authority,
        CredentialStoreLeaseAuthority::CallerFencedLease {
            fencing_token: active,
        }
    );
    assert_eq!(
        invokes[0].operation_kind,
        crate::declaration::CredentialStoreOperationKind::RotateWrappingKey
    );
    assert!(invokes[0].has_single_use_wrapping_key);
    assert_eq!(
        invokes[1].lease_authority,
        CredentialStoreLeaseAuthority::CallerFencedLease {
            fencing_token: retire_active,
        }
    );
    assert_eq!(
        invokes[1].operation_kind,
        crate::declaration::CredentialStoreOperationKind::RetireWrappingKey
    );
    assert!(!invokes[1].has_single_use_wrapping_key);
    let rotate_snap = inspect_substitute_snapshot(&rotate_store);
    let retire_snap = inspect_substitute_snapshot(&retire_store);
    assert_eq!(rotate_snap.active_encrypted_custody_slot_count, 0);
    assert_eq!(rotate_snap.erased_encrypted_custody_slot_count, 1);
    assert_eq!(retire_snap.active_encrypted_custody_slot_count, 0);
    assert!(matches!(
        rotate_replay,
        IdempotencyStoreOutput::StageResumedOrReplay(resp)
            if matches!(resp.decision, StageResumeDecision::SettledReplay(_))
    ));
    assert!(matches!(
        retire_replay,
        IdempotencyStoreOutput::StageResumedOrReplay(resp)
            if matches!(resp.decision, StageResumeDecision::SettledReplay(_))
    ));
    let events = capture.events.lock().map_err(|e| e.to_string())?;
    assert!(events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("ok")
            && e.fields.get("duration_millis").map(String::as_str) == Some("75")
            && e.fields.get("resolution").map(String::as_str) == Some("reexecuted_on_keystore")
    }));
    Ok(())
} // reexecuted_and_settled_success_covers_key_consuming_and_zero_custody_operations
