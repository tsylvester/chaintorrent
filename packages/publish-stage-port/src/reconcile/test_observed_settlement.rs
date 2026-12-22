//! Unit tests for reclaimed-lease `observe_settlement` error propagation and observed output validation and settlement (including `DerivePublisherKeys` claim-once output custody) in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;

use crate::declaration::{
    PublishStageOperationKind, PublishStagePlanParamsOverrides, build_publish_stage_plan_params,
};
use crate::error::{
    PostEffectMemberErrorParams, PreEffectRefusalErrorParams, PublishStageError,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};
use crate::port::{
    DerivePublisherKeysOutputOverrides, PublishDeploymentOutputOverrides, PublishStageOutput,
    PublishStageSettlementObservation, build_derive_publisher_keys_output,
    build_publish_deployment_output,
};

use super::test_harness::{
    INITIAL_STORE_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, ScriptedPublishPort, SeedLeaseParams,
    StoreHarness, block_on_future, build_encrypted_single_use_output_envelope,
    build_payload_at_initial_clock, build_public_output_envelope, reclaimed_token_after_initial,
};
use super::test_telemetry::with_captured_telemetry;
use super::{
    PublishStageReconcileOutcome, PublishStageReconcileParamsOverrides,
    PublishStageReconcilePayloadOverrides, PublishStageReconcileProtocolError,
    PublishStageReconcileResolutionKind, PublishStageReconciledOutputPayload,
    reconcile_publish_stage,
};

/// Covers: XA-03, BRANCH-RECONCILE-OBSERVE-ERROR
/// Contract: reconcile_publish_stage reclaims the lapsed lease, emits timing_policy.lease_duration_millis, and propagates observe_settlement Err(port_err) unchanged without mutating the store record.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement.
/// Mocked: IdempotencyStorePortSubstitute holding a lapsed lease and ScriptedPublishPort returning Err(port_err) from observe_settlement.
/// Arrange: seed a lapsed lease in IdempotencyStorePortSubstitute and configure ScriptedPublishPort to return PreEffectFailure on observe_settlement.
/// Act: invoke reconcile_publish_stage inside captured telemetry.
/// Assert: returns the exact port_err unchanged, emits timing_policy.lease_duration_millis, passes the reclaimed fencing token to observe_settlement, and leaves zero invoke calls.
#[test]
fn observe_settlement_error_propagates_unchanged() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let (_, fingerprint) = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let expected_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::PreEffectFailure,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
        recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
        detail: PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
            proof_class: None,
        },
        unconsumed_single_use_inputs: Vec::new(),
    });
    let scripted_err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: PublishStagePreEffectDisposition::PreEffectFailure,
        operation: PublishStageOperationKind::PublishDeployment,
        failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
        recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
        detail: PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
            proof_class: None,
        },
        unconsumed_single_use_inputs: Vec::new(),
    });
    let (port, port_state) = ScriptedPublishPort::new(Some(Err(scripted_err)), None);
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());

    // Act
    let (result, telemetry) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps, params, payload))
    });

    // Assert
    assert_eq!(result, Err(expected_err));
    assert!(telemetry.events.iter().any(|e| {
        e.values()
            .any(|v| v == "timing_policy.lease_duration_millis")
    }));
    let guard = port_state.lock().unwrap();
    assert_eq!(guard.observe_calls.len(), 1);
    assert_eq!(
        guard.observe_calls[0].1.fencing_token,
        reclaimed_token_after_initial()
    );
    assert_eq!(
        guard.observe_calls[0].1.recorded_input_fingerprint,
        fingerprint
    );
    assert!(guard.invoke_calls.is_empty());
} // observe_settlement_error_propagates_unchanged

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-OBSERVED-OUTPUT-OPERATION-MISMATCH
/// Contract: reconcile_publish_stage refuses an observed output whose operation differs from params.plan_params.operation() under SettledPostEffectFailure/ReceiptValidation with OutputOperationMismatch.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement.
/// Mocked: ScriptedPublishPort returning Settled(DerivePublisherKeys) for a PublishDeployment plan.
/// Arrange: seed a lapsed PublishDeployment lease and script observe_settlement to return DerivePublisherKeys output.
/// Act: invoke reconcile_publish_stage.
/// Assert: returns SettledPostEffectFailure/ReceiptValidation/InspectMemberDiagnosticsAndEscalate with downcast OutputOperationMismatch { PublishDeployment, DerivePublisherKeys }.
#[test]
fn observed_output_operation_mismatch_fails_closed() {
    // Arrange
    let store = StoreHarness::new();
    let payload = build_payload_at_initial_clock(Default::default());
    let _ = store.seed_lease(SeedLeaseParams {
        stage_key: payload.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let wrong_output = PublishStageOutput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides::default()),
    ));
    let (port, _) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::Settled(wrong_output))),
        None,
    );
    let deps = store.build_deps_with_port(port, None);
    let params = store.build_params(Default::default());

    // Act
    let err = block_on_future(reconcile_publish_stage(&deps, params, payload))
        .expect_err("operation mismatch must be refused");

    // Assert
    let expected_protocol_err = PublishStageReconcileProtocolError::OutputOperationMismatch {
        expected_operation: PublishStageOperationKind::PublishDeployment,
        actual_operation: PublishStageOperationKind::DerivePublisherKeys,
    };
    let expected_err =
        PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
            disposition: PublishStagePostEffectDisposition::SettledPostEffect,
            operation: PublishStageOperationKind::PublishDeployment,
            failed_capability: PublishStageFailedCapability::ReceiptValidation,
            recovery_action: PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
            source: Box::new(expected_protocol_err.clone()),
        });
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_member_source::<PublishStageReconcileProtocolError>(),
        Some(&expected_protocol_err)
    );
} // observed_output_operation_mismatch_fails_closed

/// Covers: XA-03, BRANCH-RECONCILE-OBSERVED-OUTPUT-ENVELOPE-INVALID
/// Contract: reconcile_publish_stage refuses observed outputs lacking a settlement_outcome_envelope, carrying a mismatched fencing token, or failing IdempotencyOutcomeRecord::try_new ahead of SettleStageOutcome.
/// Boundary: reconcile_publish_stage -> IPublishStagePort::observe_settlement.
/// Mocked: ScriptedPublishPort returning three invalid Settled(PublishDeployment) observations.
/// Arrange: three lapsed leases paired with (a) settlement_outcome_envelope: None, (b) fencing_token sequence 9 != 2, and (c) EncryptedSingleUseClaimOnce envelope slot disagreeing with PublicMultiUse declaration.
/// Act: invoke reconcile_publish_stage on all three cases.
/// Assert: each returns SettledPostEffectFailure/IdempotencyCustody with MissingSettlementOutcomeEnvelope, SettlementEnvelopeFencingMismatch, and InvalidOutcomeRecord(OutcomeSlotDeclarationMismatch) respectively.
#[test]
fn observed_output_invalid_envelope_cases_fail_closed() {
    // Arrange
    let wrong_token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(9_u64),
    });
    let reclaimed = reclaimed_token_after_initial();
    let settled_ts = INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100;
    let cases = [
        (
            0x41_u8,
            None,
            PublishStageReconcileProtocolError::MissingSettlementOutcomeEnvelope {
                operation: PublishStageOperationKind::PublishDeployment,
            },
        ),
        (
            0x42_u8,
            Some(build_public_output_envelope(wrong_token, settled_ts)),
            PublishStageReconcileProtocolError::SettlementEnvelopeFencingMismatch {
                expected_token: reclaimed,
                actual_token: wrong_token,
            },
        ),
        (
            0x43_u8,
            Some(build_encrypted_single_use_output_envelope(
                reclaimed, settled_ts,
            )),
            PublishStageReconcileProtocolError::InvalidOutcomeRecord(
                IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch,
            ),
        ),
    ];

    // Act & Assert
    for (corr_byte, envelope, expected_protocol_err) in cases {
        let store = StoreHarness::new();
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
                ..Default::default()
            },
        );
        let payload = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
            idempotency_key: Some(key),
            ..Default::default()
        });
        let _ = store.seed_lease(SeedLeaseParams {
            stage_key: key,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            custody_inputs: Vec::new(),
            deduplication_identity: None,
            composite_fingerprint: None,
            lapse_lease: true,
        });
        let output = PublishStageOutput::PublishDeployment(Box::new(
            build_publish_deployment_output(PublishDeploymentOutputOverrides {
                settlement_outcome_envelope: Some(envelope),
                ..Default::default()
            }),
        ));
        let (port, _) = ScriptedPublishPort::new(
            Some(Ok(PublishStageSettlementObservation::Settled(output))),
            None,
        );
        let deps = store.build_deps_with_port(port, None);
        let params = store.build_params(Default::default());

        let err = block_on_future(reconcile_publish_stage(&deps, params, payload))
            .expect_err("invalid observed output envelope must be refused");
        let expected_err =
            PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                disposition: PublishStagePostEffectDisposition::SettledPostEffect,
                operation: PublishStageOperationKind::PublishDeployment,
                failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                recovery_action: PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                source: Box::new(expected_protocol_err.clone()),
            });
        assert_eq!(err, expected_err);
        assert_eq!(
            err.downcast_member_source::<PublishStageReconcileProtocolError>(),
            Some(&expected_protocol_err)
        );
    }
} // observed_output_invalid_envelope_cases_fail_closed

/// Covers: PC-01, PC-02, PC-03, FF-09, XA-03, BRANCH-RECONCILE-OBSERVED-OUTPUT-SETTLED
/// Contract: reconcile_publish_stage persists valid observed outputs under the reclaimed fencing token, returning Complete for PublicMultiUse operations and CustodiedDeriveKeys with slot-0 encrypted single-use output custody for DerivePublisherKeys.
/// Boundary: reconcile_publish_stage -> call_idempotency_store(ResumeStageByKey) -> IPublishStagePort::observe_settlement -> call_idempotency_store(SettleStageOutcome).
/// Mocked: IdempotencyStorePortSubstitute and ScriptedPublishPort for both PublishDeployment and DerivePublisherKeys.
/// Arrange: seed one lapsed PublishDeployment lease and one lapsed DerivePublisherKeys lease, scripting observe_settlement with valid fenced output envelopes.
/// Act: invoke reconcile_publish_stage on both leases.
/// Assert: PublishDeployment resolves to ObservedOutputSettled(Complete(_)) with zero output custody slots; DerivePublisherKeys resolves to ObservedOutputSettled(CustodiedDeriveKeys(_)) with 1 encrypted at-rest output custody confirmation at slot 0.
#[test]
fn observed_output_settles_public_and_custodied_derive_keys() {
    // Arrange 1: PublicMultiUse PublishDeployment
    let store_pub = StoreHarness::new();
    let payload_pub = build_payload_at_initial_clock(Default::default());
    let (prev_tok_pub, _) = store_pub.seed_lease(SeedLeaseParams {
        stage_key: payload_pub.idempotency_key,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let reclaimed = reclaimed_token_after_initial();
    let settled_ts = INITIAL_STORE_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS + 100;
    let pub_output = PublishStageOutput::PublishDeployment(Box::new(
        build_publish_deployment_output(PublishDeploymentOutputOverrides {
            settlement_outcome_envelope: Some(Some(build_public_output_envelope(
                reclaimed, settled_ts,
            ))),
            ..Default::default()
        }),
    ));
    let (port_pub, state_pub) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::Settled(pub_output))),
        None,
    );
    let deps_pub = store_pub.build_deps_with_port(port_pub, None);
    let params_pub = store_pub.build_params(Default::default());

    // Arrange 2: EncryptedSingleUseClaimOnce DerivePublisherKeys
    let store_drv = StoreHarness::new();
    let drv_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x55_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let payload_drv = build_payload_at_initial_clock(PublishStageReconcilePayloadOverrides {
        idempotency_key: Some(drv_key),
        ..Default::default()
    });
    let (prev_tok_drv, _) = store_drv.seed_lease(SeedLeaseParams {
        stage_key: drv_key,
        custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        custody_inputs: Vec::new(),
        deduplication_identity: None,
        composite_fingerprint: None,
        lapse_lease: true,
    });
    let drv_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::DerivePublisherKeys),
        ..Default::default()
    });
    let drv_output = PublishStageOutput::DerivePublisherKeys(Box::new(
        build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
            settlement_outcome_envelope: Some(Some(build_encrypted_single_use_output_envelope(
                reclaimed, settled_ts,
            ))),
            ..Default::default()
        }),
    ));
    let (port_drv, state_drv) = ScriptedPublishPort::new(
        Some(Ok(PublishStageSettlementObservation::Settled(drv_output))),
        None,
    );
    let deps_drv = store_drv.build_deps_with_port(port_drv, None);
    let params_drv = store_drv.build_params(PublishStageReconcileParamsOverrides {
        plan_params: Some(drv_plan),
        ..Default::default()
    });

    // Act
    let (res_pub, telemetry_pub) = with_captured_telemetry(|| {
        block_on_future(reconcile_publish_stage(&deps_pub, params_pub, payload_pub))
    });
    let res_drv = block_on_future(reconcile_publish_stage(&deps_drv, params_drv, payload_drv));

    // Assert
    let out_pub = res_pub.expect("PublishDeployment observed output must settle");
    assert_eq!(
        out_pub.resolution_kind(),
        PublishStageReconcileResolutionKind::ObservedOutputSettled
    );
    match out_pub {
        PublishStageReconcileOutcome::ObservedOutputSettled(settled) => {
            assert_eq!(settled.reclaimed_fencing_token, reclaimed);
            assert_eq!(settled.previous_lapsed_token, prev_tok_pub);
            assert!(matches!(
                settled.settled_output,
                PublishStageReconciledOutputPayload::Complete(_)
            ));
            assert!(
                settled
                    .settled_response
                    .output_custody_confirmations
                    .is_empty()
            );
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::ReexecutedAndSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected ObservedOutputSettled")
        }
    }
    assert!(telemetry_pub.events.iter().any(|e| {
        e.get("resolution_kind").map(String::as_str) == Some("observed_output_settled")
    }));
    assert!(state_pub.lock().unwrap().invoke_calls.is_empty());

    let out_drv = res_drv.expect("DerivePublisherKeys observed output must settle");
    match out_drv {
        PublishStageReconcileOutcome::ObservedOutputSettled(settled) => {
            assert_eq!(settled.reclaimed_fencing_token, reclaimed);
            assert_eq!(settled.previous_lapsed_token, prev_tok_drv);
            assert!(matches!(
                settled.settled_output,
                PublishStageReconciledOutputPayload::CustodiedDeriveKeys(_)
            ));
            assert_eq!(
                settled.settled_response.output_custody_confirmations.len(),
                1
            );
            assert_eq!(
                settled.settled_response.output_custody_confirmations[0].slot_index,
                0_u16
            );
            assert!(settled.settled_response.output_custody_confirmations[0].encrypted_at_rest);
        }
        PublishStageReconcileOutcome::AlreadySettledReplay(_)
        | PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(_)
        | PublishStageReconcileOutcome::ReexecutedAndSettled(_)
        | PublishStageReconcileOutcome::RequiresOperatorEscalation(_) => {
            panic!("expected ObservedOutputSettled")
        }
    }
    assert!(state_drv.lock().unwrap().invoke_calls.is_empty());
} // observed_output_settles_public_and_custodied_derive_keys
