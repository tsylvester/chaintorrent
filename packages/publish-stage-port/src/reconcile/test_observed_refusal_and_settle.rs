//! Unit tests for observed definitive refusal validation and settlement (including single-use custody release) in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, ObservedSettlementFactKind, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyStoreDeclarationError,
    ProtocolProductCustodySlotParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SingleUseDeploymentIdConstructorParamsOverrides,
    build_single_use_deployment_id,
};

use crate::declaration::PublishStageOperationKind;
use crate::error::{
    BoxedMemberError, PostEffectMemberErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePostEffectDisposition, PublishStageRecoveryAction,
};
use crate::port::PublishStageSettlementObservation;

use super::test_harness::{
    INITIAL_STORE_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, ScriptedPublishPort, SeedLeaseParams,
    StoreHarness, block_on_future, build_observed_refusal_outcome, build_payload_at_initial_clock,
    reclaimed_token_after_initial,
};
use super::test_telemetry::with_captured_telemetry;
use super::{
    PublishStageReconcileOutcome, PublishStageReconcileParamsOverrides,
    PublishStageReconcilePayloadOverrides, PublishStageReconcileProtocolError,
    PublishStageReconcileResolutionKind, reconcile_publish_stage,
};

fn expected_custody_post_effect_err(
    disposition: PublishStagePostEffectDisposition,
    recovery_action: PublishStageRecoveryAction,
    source: BoxedMemberError,
) -> PublishStageError {
    PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
        disposition,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
        recovery_action,
        source,
    })
}

/// Covers: XA-03, BRANCH-RECONCILE-OBSERVED-REFUSAL-ENVELOPE-INVALID
/// Contract: reconcile_publish_stage refuses DefinitiveRefusal observations carrying a mismatched fencing token or a settlement timestamp preceding stage_key.issued_at_unix_millis ahead of SettleStageOutcome.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement.
/// Mocked: ScriptedPublishPort returning fencing-mismatched and causally-inverted DefinitiveRefusal observations.
/// Arrange: two lapsed leases paired with (a) fencing token sequence 8 != 2 and (b) settled_at_unix_millis strictly less than stage_key.issued_at_unix_millis.
/// Act: invoke reconcile_publish_stage on both cases.
/// Assert: each returns the whole expected SettledPostEffectFailure/IdempotencyCustody error with downcast SettlementEnvelopeFencingMismatch and InvalidOutcomeRecord(SettlementPrecedesKeyIssue) respectively.
#[test]
fn observed_refusal_invalid_envelope_cases_fail_closed() {
    // Arrange
    let store1 = StoreHarness::new();
    let payload1 = build_payload_at_initial_clock(Default::default());
    let _ = store1.seed_lease(SeedLeaseParams {
        stage_key: payload1.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let wrong_tok = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(8_u64),
    });
    let bad_fencing = build_observed_refusal_outcome(
        wrong_tok,
        ObservedSettlementFactKind::RevertedOnServiceState,
        INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS,
    );
    let (port1, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::DefinitiveRefusal(
            bad_fencing,
        ))),
        None,
    );
    let deps1 = store1.build_deps_with_port(port1, None);
    let params1 = store1.build_params(Default::default());

    let store2 = StoreHarness::new();
    let later_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x66_u8; CORRELATION_ID_BYTE_LENGTH]),
            issued_at_unix_millis: Some(INITIAL_STORE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let payload2 = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
        idempotency_key: Some(later_key),
        ..Default::default()
    });
    let _ = store2.seed_lease(SeedLeaseParams {
        stage_key: later_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let earlier_ts = INITIAL_STORE_UNIX_MILLIS - 1_000;
    let bad_ts = build_observed_refusal_outcome(
        reclaimed_token_after_initial(),
        ObservedSettlementFactKind::NoEffectObserved,
        earlier_ts,
    );
    let (port2, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::DefinitiveRefusal(
            bad_ts,
        ))),
        None,
    );
    let deps2 = store2.build_deps_with_port(port2, None);
    let params2 = store2.build_params(Default::default());

    // Act
    let err1 = block_on_future(reconcile_publish_stage(&deps1, params1, payload1))
        .expect_err("fencing mismatch refusal must fail closed");
    let err2 = block_on_future(reconcile_publish_stage(&deps2, params2, payload2))
        .expect_err("preceding timestamp refusal must fail closed");

    // Assert
    let proto1 = PublishStageReconcileProtocolError::SettlementEnvelopeFencingMismatch {
        expected_token: reclaimed_token_after_initial(),
        actual_token: wrong_tok,
    };
    let proto2 = PublishStageReconcileProtocolError::InvalidOutcomeRecord(
        IdempotencyStoreDeclarationError::SettlementPrecedesKeyIssue {
            issued_at_unix_millis: INITIAL_STORE_UNIX_MILLIS,
            settled_at_unix_millis: earlier_ts,
        },
    );
    assert_eq!(
        err1,
        expected_custody_post_effect_err(
            PublishStagePostEffectDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            Box::new(proto1.clone()),
        )
    );
    assert_eq!(
        err1.downcast_member_source::<PublishStageReconcileProtocolError>(),
        Some(&proto1)
    );
    assert_eq!(
        err2,
        expected_custody_post_effect_err(
            PublishStagePostEffectDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            Box::new(proto2.clone()),
        )
    );
    assert_eq!(
        err2.downcast_member_source::<PublishStageReconcileProtocolError>(),
        Some(&proto2)
    );
} // observed_refusal_invalid_envelope_cases_fail_closed

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-OBSERVED-DEFINITIVE-REFUSAL-SETTLED
/// Contract: reconcile_publish_stage persists a data-only ObservedServiceSettlement record under the reclaimed fencing token and returns released custodied single-use inputs by move on NoEffectObserved.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement -> call_idempotency_store(SettleStageOutcome).
/// Mocked: IdempotencyStorePortSubstitute holding a lapsed lease with a custodied SingleUseDeploymentId and ScriptedPublishPort returning DefinitiveRefusal(NoEffectObserved).
/// Arrange: seed a lapsed lease with a SingleUseDeploymentId in slot 0 and script observe_settlement to return DefinitiveRefusal(NoEffectObserved).
/// Act: invoke reconcile_publish_stage inside captured telemetry.
/// Assert: returns ObservedDefinitiveRefusalSettled carrying the exact ObservedSettlementOutcome and extracts by value the released SingleUseDeploymentId equal to the seeded allocation.
#[test]
fn observed_definitive_refusal_settles_and_releases_custodied_single_use_inputs() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let single_use_dep =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides::default());
    let expected_released_dep =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides::default());
    let custody_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0_u16,
            product: CustodyEligibleProtocolProduct::DeploymentAllocation(single_use_dep),
        });
    let (prev_tok, _) = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: vec![custody_slot],
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let reclaimed = reclaimed_token_after_initial();
    let observed = build_observed_refusal_outcome(
        reclaimed,
        ObservedSettlementFactKind::NoEffectObserved,
        INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100,
    );
    let (port, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::DefinitiveRefusal(
            observed.clone(),
        ))),
        None,
    );
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(PublishStageReconcileParamsOverrides {
        custodied_input_slots: Some(vec![SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        )]),
        ..Default::default()
    });

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });

    // Assert
    let outcome = result.expect("observed definitive refusal must settle cleanly");
    assert_eq!(
        outcome.resolution_kind(),
        PublishStageReconcileResolutionKind::ObservedDefinitiveRefusalSettled
    );
    match outcome {
        PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(mut refusal) => {
            assert_eq!(refusal.reclaimed_fencing_token, reclaimed);
            assert_eq!(refusal.previous_lapsed_token, prev_tok);
            assert_eq!(refusal.observed_outcome, observed);
            let released = refusal
                .settled_response
                .released_unconsumed_inputs
                .deployment_allocations
                .pop()
                .expect("NoEffectObserved must release the custodied SingleUseDeploymentId");
            assert_eq!(released.slot_index, 0_u16);
            assert_eq!(
                released.slot_form,
                DeploymentIdFormDescriptor::CanonicalBytes64
            );
            assert_eq!(released.product, expected_released_dep);
            assert!(
                refusal
                    .settled_response
                    .released_unconsumed_inputs
                    .deployment_allocations
                    .is_empty()
            );
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedOutputSettled(_)
        | PublishStageReconcileOutcome::ReexecutedAndSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected ObservedDefinitiveRefusalSettled")
        }
    }
    assert!(telemetry.events.iter().any(|e| {
        e.get("resolution_kind").map(String::as_str) == Some("observed_definitive_refusal_settled")
    }));
} // observed_definitive_refusal_settles_and_releases_custodied_single_use_inputs
