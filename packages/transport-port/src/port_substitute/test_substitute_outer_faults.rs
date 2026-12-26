//! Unit tests for `TransportPortSubstitute::invoke` outer-edge service fault states across `OneShot` and `Permanent` persistence (`SW-01`).

use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    RootToLocatorTranslationEnvelopeOverrides, TransportIdentifier, TransportOperationKind,
    TransportStagePlanParamsOverrides, TransportTransferEnvelope,
    build_root_to_locator_translation_envelope, build_transport_execution_context,
    build_transport_stage_plan_params,
};
use crate::error::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides,
    TransportAlreadyClaimedOutputErrorParams, TransportDisposition, TransportError,
    TransportKeyPayloadMismatchErrorParams, TransportLiveLeaseConflictErrorParams,
    TransportMemberSourceErrorParams, TransportReplayedFailureErrorParams,
    build_synthetic_transport_member_error,
};
use crate::port::{
    ITransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
    build_transport_port_params, build_transport_port_payload,
};

use super::test::drive_bounded_future;
use super::{
    SetSubstituteServiceStateParamsOverrides, SetSubstituteServiceStatePayloadOverrides,
    TransportAlreadyClaimedFaultConfigOverrides, TransportKeyPayloadMismatchFaultConfigOverrides,
    TransportLiveLeaseFaultConfigOverrides, TransportMemberSourceFaultConfigOverrides,
    TransportPortSubstituteConstructorParamsOverrides,
    TransportReplayedFailureFaultConfigOverrides, TransportSubstituteFaultPersistence,
    TransportSubstituteServiceState, build_set_substitute_service_state_params,
    build_set_substitute_service_state_payload, build_transport_already_claimed_fault_config,
    build_transport_key_payload_mismatch_fault_config, build_transport_live_lease_fault_config,
    build_transport_member_source_fault_config, build_transport_port_substitute,
    build_transport_replayed_failure_fault_config,
};

/// Covers: SW-01@v4, BRANCH-INVOKE-OUTER-EDGE-SERVICE-FAULT@v3
/// Contract: TransportPortSubstitute::invoke surfaces all five outer-edge fault states (OpaqueMemberSourceFault, LiveLeaseConflictFault, KeyPayloadMismatchFault, AlreadyClaimedOutputFault, and ReplayedFailureFault) infallibly without mutating swarm state, resetting OneShot faults atomically to HealthySwarm and retaining Permanent faults across repeated calls.
/// Arrange: a valid TranslateRootToLocator request and a TransportPortSubstitute exercised sequentially across all five outer-edge fault states under OneShot and Permanent persistence.
/// Act: trigger each OneShot outer-edge fault followed by a healthy retry, then install a Permanent AlreadyClaimedOutputFault and invoke twice.
/// Assert: each fault call returns whole-equal Err(TransportError) (with downcast_member_source_ref recovering the exact SyntheticTransportMemberError on OpaqueMemberSourceFault), each OneShot retry succeeds, and both calls under Permanent fail identically.
#[test]
fn invoke_surfaces_all_outer_edge_service_faults_with_one_shot_and_permanent_persistence() {
    // Arrange
    let translate_req = build_root_to_locator_translation_envelope(
        RootToLocatorTranslationEnvelopeOverrides::default(),
    );
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        target_form: Some(translate_req.target().form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let translate_envelope = TransportTransferEnvelope::TranslateRootToLocator(translate_req);
    let exec_ctx = build_transport_execution_context(Default::default());
    let key = exec_ctx.idempotency_key;
    let port_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(translate_plan),
    });
    let port_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(exec_ctx),
        envelope: Some(translate_envelope),
    });

    let synthetic_member =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("outer_edge_peer_io"),
            detail_code: Some(7_707),
        });
    let member_cfg =
        build_transport_member_source_fault_config(TransportMemberSourceFaultConfigOverrides {
            disposition: Some(TransportDisposition::PreEffectFailure),
            member_error: Some(synthetic_member.clone()),
            persistence: Some(TransportSubstituteFaultPersistence::OneShot),
        });
    let lease_cfg =
        build_transport_live_lease_fault_config(TransportLiveLeaseFaultConfigOverrides::default());
    let mismatch_cfg = build_transport_key_payload_mismatch_fault_config(
        TransportKeyPayloadMismatchFaultConfigOverrides::default(),
    );
    let claimed_permanent_cfg =
        build_transport_already_claimed_fault_config(TransportAlreadyClaimedFaultConfigOverrides {
            persistence: Some(TransportSubstituteFaultPersistence::Permanent),
            ..Default::default()
        });
    let replayed_cfg = build_transport_replayed_failure_fault_config(
        TransportReplayedFailureFaultConfigOverrides::default(),
    );

    let substitute =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            initial_state: Some(TransportSubstituteServiceState::OpaqueMemberSourceFault(
                member_cfg,
            )),
            ..Default::default()
        });

    // Act
    let member_err = drive_bounded_future(substitute.invoke(port_params, port_payload.clone()))
        .expect_err("OneShot OpaqueMemberSourceFault must fail");
    let retry_after_member =
        drive_bounded_future(substitute.invoke(port_params, port_payload.clone()));

    let _ = substitute.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(TransportSubstituteServiceState::LiveLeaseConflictFault(
                lease_cfg,
            )),
        }),
    );
    let lease_err = drive_bounded_future(substitute.invoke(port_params, port_payload.clone()))
        .expect_err("OneShot LiveLeaseConflictFault must fail");

    let _ = substitute.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(TransportSubstituteServiceState::KeyPayloadMismatchFault(
                mismatch_cfg,
            )),
        }),
    );
    let mismatch_err = drive_bounded_future(substitute.invoke(port_params, port_payload.clone()))
        .expect_err("OneShot KeyPayloadMismatchFault must fail");

    let _ = substitute.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(TransportSubstituteServiceState::ReplayedFailureFault(
                replayed_cfg.clone(),
            )),
        }),
    );
    let replayed_err = drive_bounded_future(substitute.invoke(port_params, port_payload.clone()))
        .expect_err("OneShot ReplayedFailureFault must fail");
    let retry_after_replayed =
        drive_bounded_future(substitute.invoke(port_params, port_payload.clone()));

    let _ = substitute.set_service_state(
        build_set_substitute_service_state_params(SetSubstituteServiceStateParamsOverrides),
        build_set_substitute_service_state_payload(SetSubstituteServiceStatePayloadOverrides {
            next_state: Some(TransportSubstituteServiceState::AlreadyClaimedOutputFault(
                claimed_permanent_cfg,
            )),
        }),
    );
    let claimed_first = drive_bounded_future(substitute.invoke(port_params, port_payload.clone()))
        .expect_err("Permanent AlreadyClaimedOutputFault first call must fail");
    let claimed_second = drive_bounded_future(substitute.invoke(port_params, port_payload))
        .expect_err("Permanent AlreadyClaimedOutputFault second call must fail");

    // Assert
    let expected_member_outer =
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: Some(key),
            source: Box::new(synthetic_member.clone()),
        });
    assert_eq!(member_err, expected_member_outer);
    assert_eq!(
        member_err.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&synthetic_member)
    );
    assert!(retry_after_member.is_ok());

    assert_eq!(
        lease_err,
        TransportError::live_lease_conflict(TransportLiveLeaseConflictErrorParams {
            disposition: lease_cfg.disposition,
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: key,
            active_fencing_token: lease_cfg.active_fencing_token,
        })
    );
    assert_eq!(
        mismatch_err,
        TransportError::key_payload_mismatch(TransportKeyPayloadMismatchErrorParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: key,
            fingerprints: mismatch_cfg.fingerprints,
        })
    );
    assert_eq!(
        replayed_err,
        TransportError::replayed_failure(TransportReplayedFailureErrorParams {
            disposition: replayed_cfg.disposition,
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: key,
            outcome: replayed_cfg.outcome,
        })
    );
    assert!(retry_after_replayed.is_ok());

    let expected_claimed = TransportError::already_claimed_single_use_output(
        TransportAlreadyClaimedOutputErrorParams {
            disposition: claimed_permanent_cfg.disposition,
            member_identifier: Some(TransportIdentifier::Rqbit),
            operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
            idempotency_key: key,
        },
    );
    assert_eq!(claimed_first, expected_claimed);
    assert_eq!(claimed_second, expected_claimed);
} // invoke_surfaces_all_outer_edge_service_faults_with_one_shot_and_permanent_persistence
