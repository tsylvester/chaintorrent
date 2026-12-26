//! Unit tests for `IRedirectPort::observe_settlement` and end-to-end `reconcile_redirect` recovery.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, ObservedSettlementFactKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::build_principal_id;

use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectConsentSlotForm, RedirectIdentifier,
    RedirectInputSlotForms, RedirectOperationKind, RedirectPresenceNonceLengthParamsOverrides,
    RedirectScope, RedirectScopeFormOverrides, RedirectScopedBinding, RedirectScopedBindingForm,
    build_redirect_presence_nonce_length, build_redirect_scope_form,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
};
use crate::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortParams,
    RedirectPortParamsOverrides, RedirectSettlementObservation, build_redirect_port_params,
};
use crate::reconcile::{
    RedirectReconcileDeps, RedirectReconcileMember, RedirectReconcileOutcome,
    RedirectReconcileParams, RedirectReconcilePayload, reconcile_redirect,
};

use super::test::{
    make_execution_key, make_presence_nonce, make_user_fresh_payload, make_user_plan, poll_ready,
};
use super::*;

pub(super) fn build_user_observe(
    key: boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
) -> (RedirectObserveParams, RedirectObservePayload) {
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let scope_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        backup_policy: Some(RedirectBackupPolicy::FailClosedOnConfigDrift),
        ..Default::default()
    });
    (
        RedirectObserveParams {
            plan_params: plan,
            expected_active_scope_form: scope_form,
            reclaimed_lease_token: fencing_token,
        },
        RedirectObservePayload {
            idempotency_key: key,
            recorded_input_fingerprint: build_input_fingerprint(Default::default()),
            authorizing_principal: build_principal_id(Default::default()),
            scoped_binding: RedirectScopedBinding::User,
            prior_snapshot: None,
        },
    )
}

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-OBSERVE-PAYLOAD-VALIDATION-REFUSED@v3, BRANCH-OBSERVE-PRE-CUSTODY-HOST-FAULT@v3, BRANCH-OBSERVE-COMMITTED-OUTPUT@v3, BRANCH-OBSERVE-SERVICE-STATE@v3, BRANCH-OBSERVE-UNAPPLIED-ON-HOST@v3
/// Contract: observe_settlement refuses invalid observe payloads and pre-custody host faults, returns CommittedOutput, ObservedServiceState (CounterpartyStateOccupied) for a recorded observation, an active ExternalDriftDuringInFlight state, or external drift over an execution recorded in flight, and returns UnappliedOnHost (caching a reclaimed context), all without mutating host configs; reconcile_redirect re-executes an execution interrupted before host mutation.
/// Arrange: substitutes in healthy, PreCustodyHostUnavailable, PreCustodyPermissionDenied, CrashAfterHostMutation, ExternalDriftDuringInFlight, and CrashBeforeHostMutation states.
/// Act: call observe_settlement for an invalid payload, pre-custody faults, a committed crash-after-mutation key, a recorded drift key, unrecorded keys on healthy and drift-active substitutes, and an in-flight key over a drifted host; run reconcile_redirect over CrashBeforeHostMutation.
/// Assert: each refusal equals its exact RedirectError (with downcast member source), each observation is its expected variant, each direct observe_settlement call leaves host_configs unchanged, the unrecorded healthy key caches one reclaimed context, and reconcile_redirect yields ReExecutedHostOutput for the originating key.
#[test]
fn observe_settlement_covers_validation_faults_committed_observed_and_unapplied() {
    // Arrange
    let tok_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let sub = build_redirect_port_substitute(Default::default());
    let (bad_params, bad_payload) = build_user_observe(
        make_execution_key(ExecutionIdempotencyScopeKind::SagaCompensation, 0x81),
        tok_2,
    );

    // Act
    let val_err = poll_ready(sub.observe_settlement(bad_params, bad_payload))
        .expect_err("invalid observe payload must refuse");

    let mut fault_results = Vec::new();
    for (state, expected_disp, expected_member) in [
        (
            RedirectSubstituteState::PreCustodyHostUnavailable,
            RedirectPreEffectDisposition::PreEffectFailure,
            RedirectSubstituteMemberError::HostConfigUnavailable {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
        ),
        (
            RedirectSubstituteState::PreCustodyPermissionDenied,
            RedirectPreEffectDisposition::ValueRefusal,
            RedirectSubstituteMemberError::ConfigPermissionDenied {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
        ),
    ] {
        let _ = sub.transition_service_state(
            TransitionRedirectSubstituteStateParams {
                target_state: state,
            },
            TransitionRedirectSubstituteStatePayload,
        );
        let (p, pay) = build_user_observe(
            make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x82),
            tok_2,
        );
        let err = poll_ready(sub.observe_settlement(p, pay))
            .expect_err("pre-custody host fault must fail observe_settlement");
        fault_results.push((err, expected_disp, expected_member));
    }

    let sub_snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // 3. CommittedOutput after CrashAfterHostMutation
    let sub_after =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::CrashAfterHostMutation),
            ..Default::default()
        });
    let after_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x83);
    let _ = poll_ready(sub_after.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            after_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x83, 32),
            },
            None,
        ),
    ))
    .expect_err("CrashAfterHostMutation must fail invoke");
    let _ = sub_after.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let sub_after_hosts_before = sub_after
        .inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        )
        .host_configs;
    let (obs_after_p, obs_after_pay) = build_user_observe(after_key, tok_2);
    let obs_after = poll_ready(sub_after.observe_settlement(obs_after_p, obs_after_pay))
        .expect("observe after CrashAfterHostMutation must return CommittedOutput");
    let sub_after_hosts_after = sub_after
        .inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        )
        .host_configs;

    // 4. ObservedServiceState after ExternalDriftDuringInFlight
    let sub_drift =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::ExternalDriftDuringInFlight),
            ..Default::default()
        });
    let drift_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x84);
    let _ = poll_ready(sub_drift.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            drift_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x84, 32),
            },
            None,
        ),
    ))
    .expect_err("ExternalDriftDuringInFlight must fail invoke");
    let _ = sub_drift.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let (obs_drift_p, obs_drift_pay) = build_user_observe(drift_key, tok_2);
    let obs_drift = poll_ready(sub_drift.observe_settlement(obs_drift_p, obs_drift_pay))
        .expect("observe after ExternalDriftDuringInFlight must return ObservedServiceState");
    let sub_drift_snap = sub_drift.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // 5. End-to-end reconcile_redirect over CrashBeforeHostMutation via RedirectPortSubstituteSubjectFactory
    let factory = build_redirect_port_substitute_subject_factory(Default::default());
    let prepared = factory
        .prepare_port_contract_subject(
            PrepareRedirectPortContractSubjectParams {
                initial_unix_millis: 1_700_000_000_000,
            },
            PrepareRedirectPortContractSubjectPayload {
                initial_host_configs: Vec::new(),
            },
        )
        .expect("prepare subject");
    let recon_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x85);
    let sub_direct =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::CrashBeforeHostMutation),
            idempotency_store: Some(prepared.idempotency_store.clone()),
            store_member: Some(prepared.store_member),
            store_plan_params: Some(prepared.store_plan_params.clone()),
            backing_store_substitute: Some(None),
            ..Default::default()
        });
    let _ = poll_ready(sub_direct.invoke(
        RedirectPortParams {
            plan_params: plan,
            reclaimed_lease_token: None,
        },
        make_user_fresh_payload(
            recon_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x85, 32),
            },
            None,
        ),
    ))
    .expect_err("CrashBeforeHostMutation leaves lease unsettled");
    let _ = sub_direct.transition_service_state(
        TransitionRedirectSubstituteStateParams {
            target_state: RedirectSubstituteState::Healthy,
        },
        TransitionRedirectSubstituteStatePayload,
    );
    let advanced_ts = prepared
        .driver
        .advance_subject_clock(
            AdvanceRedirectContractClockParams {
                delta_millis: 10_000,
            },
            AdvanceRedirectContractClockPayload,
        )
        .expect("advance store clock past lease");
    let run_key: StageIdempotencyKey =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        });
    let recon_deps = RedirectReconcileDeps {
        redirect_members: BTreeMap::from([(
            RedirectIdentifier::Npm,
            RedirectReconcileMember {
                declaration: prepared.declaration,
                port: Arc::new(sub_direct),
            },
        )]),
        idempotency_store: prepared.idempotency_store,
    };
    let recon_outcome = poll_ready(reconcile_redirect(
        &recon_deps,
        RedirectReconcileParams {
            redirect_member: RedirectIdentifier::Npm,
            redirect_plan_params: plan,
            store_member: prepared.store_member,
            store_plan_params: prepared.store_plan_params,
        },
        RedirectReconcilePayload {
            run_key,
            reconcile_started_at_unix_millis: advanced_ts,
            idempotency_key: recon_key,
            expected_input_fingerprint: None,
            input_slot_forms: RedirectInputSlotForms {
                scope_target: build_redirect_scope_form(RedirectScopeFormOverrides {
                    scoped_binding: Some(RedirectScopedBindingForm::User),
                    backup_policy: Some(RedirectBackupPolicy::FailClosedOnConfigDrift),
                    ..Default::default()
                }),
                consent_nonce: RedirectConsentSlotForm::PresenceConfirmed {
                    nonce_length: build_redirect_presence_nonce_length(
                        RedirectPresenceNonceLengthParamsOverrides {
                            declared_byte_length: Some(32),
                        },
                    ),
                },
                prior_snapshot: None,
            },
            authorizing_principal: build_principal_id(Default::default()),
            scoped_binding: RedirectScopedBinding::User,
            prior_snapshot: None,
        },
    ))
    .expect("reconcile_redirect over CrashBeforeHostMutation must re-execute and settle");

    // 6. UnappliedOnHost for an unrecorded key on a healthy substitute
    let sub_unapplied = build_redirect_port_substitute(Default::default());
    let unapplied_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x86);
    let (unapplied_p, unapplied_pay) = build_user_observe(unapplied_key, tok_2);
    let obs_unapplied = poll_ready(sub_unapplied.observe_settlement(unapplied_p, unapplied_pay))
        .expect("observe of an unrecorded key must return UnappliedOnHost");
    let sub_unapplied_snap = sub_unapplied.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // 7. ObservedServiceState for an unrecorded key while ExternalDriftDuringInFlight is active
    let sub_active_drift =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::ExternalDriftDuringInFlight),
            ..Default::default()
        });
    let active_drift_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x87);
    let (active_drift_p, active_drift_pay) = build_user_observe(active_drift_key, tok_2);
    let obs_active_drift =
        poll_ready(sub_active_drift.observe_settlement(active_drift_p, active_drift_pay))
            .expect("observe in ExternalDriftDuringInFlight must return ObservedServiceState");
    let sub_active_drift_snap = sub_active_drift.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // 8. ObservedServiceState after external drift over an execution recorded in flight
    let sub_in_flight =
        build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::CrashBeforeHostMutation),
            ..Default::default()
        });
    let in_flight_key = make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, 0x88);
    let _ = poll_ready(sub_in_flight.invoke(
        build_redirect_port_params(RedirectPortParamsOverrides {
            plan_params: Some(plan),
            ..Default::default()
        }),
        make_user_fresh_payload(
            in_flight_key,
            RedirectBackupPolicy::FailClosedOnConfigDrift,
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: make_presence_nonce(0x88, 32),
            },
            None,
        ),
    ))
    .expect_err("CrashBeforeHostMutation records the execution in flight");
    let _ = sub_in_flight
        .simulate_config_drift(
            build_simulate_redirect_config_drift_params(Default::default()),
            build_simulate_redirect_config_drift_payload(Default::default()),
        )
        .expect("drift simulation must succeed");
    let sub_in_flight_hosts_before = sub_in_flight
        .inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        )
        .host_configs;
    let (in_flight_p, in_flight_pay) = build_user_observe(in_flight_key, tok_2);
    let obs_in_flight = poll_ready(sub_in_flight.observe_settlement(in_flight_p, in_flight_pay))
        .expect("observe over a drifted in-flight execution must return ObservedServiceState");
    let sub_in_flight_hosts_after = sub_in_flight
        .inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        )
        .host_configs;

    // Assert
    assert_eq!(
        val_err,
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope,
                declaration_error: None,
            },
            unconsumed_single_use: None,
        })
    );
    for (err, expected_disp, expected_member) in fault_results {
        assert_eq!(
            err,
            RedirectError::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                disposition: expected_disp,
                member_source: Box::new(RedirectSubstituteMemberError::HostConfigUnavailable {
                    operation: RedirectOperationKind::BackupAndApply,
                    scope: RedirectScope::User,
                }),
                unconsumed_single_use: None,
            })
        );
        assert_eq!(
            err.downcast_member_source::<RedirectSubstituteMemberError>(),
            Some(&expected_member)
        );
    }
    assert!(sub_snap.host_configs.is_empty());
    assert_eq!(sub_after_hosts_after, sub_after_hosts_before);
    assert!(sub_drift_snap.host_configs.is_empty());
    assert!(matches!(
        obs_after,
        RedirectSettlementObservation::CommittedOutput(ref out)
            if out.backup_snapshot.originating_key() == after_key
    ));
    assert!(matches!(
        obs_drift,
        RedirectSettlementObservation::ObservedServiceState(ref s)
            if s.fact_kind() == ObservedSettlementFactKind::CounterpartyStateOccupied
    ));
    assert!(matches!(
        recon_outcome,
        RedirectReconcileOutcome::ReExecutedHostOutput(ref rec)
            if rec.output.backup_snapshot.originating_key() == recon_key
    ));
    assert_eq!(
        obs_unapplied,
        RedirectSettlementObservation::UnappliedOnHost
    );
    assert_eq!(sub_unapplied_snap.reclaimed_context_count, 1);
    assert!(sub_unapplied_snap.host_configs.is_empty());
    assert!(matches!(
        obs_active_drift,
        RedirectSettlementObservation::ObservedServiceState(ref s)
            if s.fact_kind() == ObservedSettlementFactKind::CounterpartyStateOccupied
    ));
    assert!(sub_active_drift_snap.host_configs.is_empty());
    assert!(matches!(
        obs_in_flight,
        RedirectSettlementObservation::ObservedServiceState(ref s)
            if s.fact_kind() == ObservedSettlementFactKind::CounterpartyStateOccupied
    ));
    assert_eq!(sub_in_flight_hosts_after, sub_in_flight_hosts_before);
} // observe_settlement_covers_validation_faults_committed_observed_and_unapplied
