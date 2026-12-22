//! Unit tests for unqueryable non-admitted lapsed-lease operator escalation in [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use idempotency_store_port::declaration::{
    ServiceDeduplicationIdentityOverrides, build_service_deduplication_identity,
};
use idempotency_store_port::error::DeduplicationDescriptorSummary;
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayload,
    build_inspect_substitute_snapshot_params,
};

use crate::declaration::{
    PublishStageFinalityMode, PublishStageIdentifier, PublishStageOperationKind,
};
use crate::port::PublishStageSettlementObservation;

use super::test_harness::{
    ScriptedPublishPort, SeedLeaseParams, StoreHarness, block_on_future,
    build_payload_at_initial_clock, reclaimed_token_after_initial,
};
use super::test_telemetry::with_captured_telemetry;
use super::{
    PublishStageEscalationReason, PublishStageReconcileOutcome,
    PublishStageReconcileResolutionKind, reconcile_publish_stage,
};

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-INDETERMINATE-ESCALATION
/// Contract: reconcile_publish_stage forbids unapproved repetition on IndeterminateUnqueryable when DeduplicatedByIdempotencyKey holds, emits timing_policy.lease_duration_millis, leaves the store lease unsettled, and returns a secret-free PublishStageEscalationReport projecting DeduplicationDescriptorSummary.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey) -> IPublishStagePort::observe_settlement.
/// Mocked: IdempotencyStorePortSubstitute holding a lapsed lease with a ServiceDeduplicationIdentity and ScriptedPublishPort returning IndeterminateUnqueryable.
/// Arrange: seed a lapsed lease carrying a ServiceDeduplicationIdentity and script observe_settlement(IndeterminateUnqueryable) under DeduplicatedByIdempotencyKey.
/// Act: invoke reconcile_publish_stage inside captured telemetry and inspect substitute snapshot.
/// Assert: returns RequiresOperatorEscalation with UnqueryableWithoutCrashRepetitionAdmission, exact DeduplicationDescriptorSummary::from_identity projection, zero invoke calls, 1 retained unsettled stage record, and timing_policy.lease_duration_millis + requires_operator_escalation events.
#[test]
fn indeterminate_without_crash_repetition_admission_escalates_secret_free() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let dedup_id =
        build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides::default());
    let expected_summary = DeduplicationDescriptorSummary::from_identity(&dedup_id);
    let (prev_tok, recorded_fp) = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: Some(dedup_id),
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let (port, port_state) = ScriptedPublishPort::new(
        Some(Ok(
            PublishStageSettlementObservation::IndeterminateUnqueryable,
        )),
        None,
    );
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });
    let snap = store.substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        InspectSubstituteSnapshotPayload,
    );

    // Assert
    let outcome = result.expect("indeterminate unqueryable must escalate via Ok");
    assert_eq!(
        outcome.resolution_kind(),
        PublishStageReconcileResolutionKind::RequiresOperatorEscalation
    );
    match outcome {
        PublishStageReconcileOutcome::RequiresOperatorEscalation(report) => {
            assert_eq!(
                report.operation,
                PublishStageOperationKind::PublishDeployment
            );
            assert_eq!(
                report.member_identifier,
                PublishStageIdentifier::ExplicitPublisher
            );
            assert_eq!(report.finality_mode, PublishStageFinalityMode::Compensable);
            assert_eq!(
                report.reclaimed_fencing_token,
                reclaimed_token_after_initial()
            );
            assert_eq!(report.previous_lapsed_token, prev_tok);
            assert_eq!(report.recorded_input_fingerprint, recorded_fp);
            assert_eq!(
                report.recorded_deduplication_summary,
                Some(expected_summary)
            );
            assert_eq!(
                report.reason,
                PublishStageEscalationReason::UnqueryableWithoutCrashRepetitionAdmission
            );
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::ReexecutedAndSettled(_) => {
            panic!("expected RequiresOperatorEscalation")
        }
    }
    assert!(port_state.lock().unwrap().invoke_calls.is_empty());
    assert_eq!(snap.stage_record_count, 1);
    assert!(telemetry.events.iter().any(|e| {
        e.get("resolution_kind").map(String::as_str) == Some("requires_operator_escalation")
    }));
    let policy_events = telemetry
        .events
        .iter()
        .filter(|e| {
            e.values()
                .any(|v| v == "timing_policy.lease_duration_millis")
        })
        .count();
    assert!(policy_events >= 2);
} // indeterminate_without_crash_repetition_admission_escalates_secret_free
