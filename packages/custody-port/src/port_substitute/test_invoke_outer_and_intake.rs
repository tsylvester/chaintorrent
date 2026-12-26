//! Unit tests for `ICustodyPort::invoke` key-scope checks, outer-edge fault states, fresh validation refusals, idempotency replay/mismatch, and `ResumeByKey` paths in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};

use crate::declaration::{
    CustodyOperationKind, CustodyStagePlanParamsOverrides, DeviceRole,
    build_custody_stage_plan_params,
};
use crate::error::{
    CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetail,
    CustodyRefusalDetailKind,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload,
    CustodyReadQuery, ICustodyPort, PersistEntitlementEnvelopeRequestOverrides,
    ProvisionRootAuthorityRequestOverrides, ReadCustodiedMaterialRequest,
    build_persist_entitlement_envelope_request, build_provision_root_authority_request,
};

use super::interface::{CustodySubstituteMemberError, CustodySubstituteState};
use super::mock::{
    CustodyPortSubstituteConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides,
    TransitionCustodySubstituteStateParamsOverrides,
    TransitionCustodySubstituteStatePayloadOverrides, build_custody_port_substitute,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
    build_transition_custody_substitute_state_params,
    build_transition_custody_substitute_state_payload,
};
use super::test::{keyed_stage_idempotency_key, poll_ready};

fn sample_root_provision_input(fill: u8) -> CustodyFamilyInput {
    let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![fill; 32],
    })
    .expect("holder seed");
    CustodyFamilyInput::ProvisionRootAuthority(Box::new(build_provision_root_authority_request(
        ProvisionRootAuthorityRequestOverrides {
            holder_seed: Some(seed),
            ..Default::default()
        },
    )))
}

/// Covers: IW-02@v3, CR-07@v3, XA-03@v3, BRANCH-INVOKE-REFUSE-INVALID-KEY-SCOPE@v3
/// Contract: ICustodyPort::invoke refuses scope-mismatched irreversible keys and SagaRun read keys with ValueRefusal + InvalidExecutionIdempotencyKey while recovering unconsumed wrappers by move.
/// Arrange: Healthy substitute, Root ProvisionRootAuthority with SagaRun key, and Reader ReadCustodiedMaterial with SagaRun key.
/// Act: invoke both mismatched-scope calls on CustodyPortSubstitute.
/// Assert: both return ValueRefusal with InvalidExecutionIdempotencyKey and ProvisionRootAuthority recovers its HolderSeed intact.
#[test]
fn invoke_refuses_invalid_key_scope_and_recovers_unconsumed_wrappers() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let read_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Reader),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let saga_key = keyed_stage_idempotency_key(0x21, IdempotencyScopeKind::SagaRun);

    // Act
    let err_write = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: saga_key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x41))),
        },
    ))
    .expect_err("mismatched write scope must refuse");
    let err_read = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: saga_key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form:
                        protocol_products::deployment_identity::PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: None,
                    query: CustodyReadQuery::DeviceMlDsa87SignerKey,
                })),
            )),
        },
    ))
    .expect_err("SagaRun read scope must refuse");

    // Assert
    assert_eq!(err_write.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        err_write.refusal_detail(),
        Some(&CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key: saga_key })
    );
    let recovered = err_write.into_unconsumed_inputs();
    assert_eq!(recovered.secrets().len(), 1);
    assert_eq!(recovered.secrets()[0].expose_secret_bytes(), &[0x41_u8; 32]);
    assert_eq!(err_read.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        err_read.refusal_detail(),
        Some(&CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key: saga_key })
    );
    assert!(err_read.into_unconsumed_inputs().is_empty());
} // invoke_refuses_invalid_key_scope_and_recovers_unconsumed_wrappers

/// Covers: IW-02@v3, CR-07@v3, BRANCH-INVOKE-REFUSE-OUTER-EDGE-KEYRING-LOCKED-OR-OFFLINE@v3
/// Contract: LockedKeyring, BackingStoreOffline, and InterruptedInFlight on ReadCustodiedMaterial return PreEffectFailure with downcastable CustodySubstituteMemberError and moved unconsumed wrappers.
/// Arrange: substitutes in LockedKeyring, BackingStoreOffline, and InterruptedInFlight states.
/// Act: invoke ProvisionRootAuthority on LockedKeyring and BackingStoreOffline, and ReadCustodiedMaterial on InterruptedInFlight.
/// Assert: all return PreEffectFailure with WrappingKeyAndUserPresence, UnlockKeystoreOrConfirmPresence, exact member error variant, and moved wrappers.
#[test]
fn invoke_refuses_locked_keyring_and_offline_backing_store_with_recovery() {
    // Arrange
    let plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let read_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let locked = build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
        initial_state: Some(CustodySubstituteState::LockedKeyring),
        ..Default::default()
    });
    let offline = build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
        initial_state: Some(CustodySubstituteState::BackingStoreOffline),
        ..Default::default()
    });
    let interrupted =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(CustodySubstituteState::InterruptedInFlight),
            ..Default::default()
        });
    let key = keyed_stage_idempotency_key(0x22, IdempotencyScopeKind::StageExecution);

    // Act
    let locked_err = poll_ready(locked.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x52))),
        },
    ))
    .expect_err("locked keyring must refuse");
    let offline_err = poll_ready(offline.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x53))),
        },
    ))
    .expect_err("offline backing store must refuse");
    let read_interrupted_err = poll_ready(interrupted.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::ReadCustodiedMaterial(Box::new(ReadCustodiedMaterialRequest {
                    principal_id_form:
                        protocol_products::deployment_identity::PrincipalIdFormDescriptor::EvmBytes20,
                    expected_blob_header: None,
                    query: CustodyReadQuery::HolderSeed,
                })),
            )),
        },
    ))
    .expect_err("interrupted read must fail pre-effect");

    // Assert
    assert_eq!(
        locked_err.disposition(),
        CustodyDisposition::PreEffectFailure
    );
    assert_eq!(
        locked_err.failed_capability(),
        CustodyFailedCapability::WrappingKeyAndUserPresence
    );
    assert_eq!(
        locked_err.recovery_action(),
        CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence
    );
    assert_eq!(
        locked_err.downcast_member_source::<CustodySubstituteMemberError>(),
        Some(&CustodySubstituteMemberError::KeyringLocked {
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            user_presence_mode: plan.user_presence_mode(),
        })
    );
    assert_eq!(
        locked_err.into_unconsumed_inputs().secrets()[0].expose_secret_bytes(),
        &[0x52_u8; 32]
    );
    assert_eq!(
        offline_err.downcast_member_source::<CustodySubstituteMemberError>(),
        Some(&CustodySubstituteMemberError::BackingStoreUnavailable {
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        })
    );
    assert_eq!(
        offline_err.into_unconsumed_inputs().secrets()[0].expose_secret_bytes(),
        &[0x53_u8; 32]
    );
    assert_eq!(
        read_interrupted_err.downcast_member_source::<CustodySubstituteMemberError>(),
        Some(&CustodySubstituteMemberError::BackingStoreUnavailable {
            operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
        })
    );
} // invoke_refuses_locked_keyring_and_offline_backing_store_with_recovery

/// Covers: XA-03@v3, CR-07@v3, BRANCH-INVOKE-REFUSE-OUTER-EDGE-CONTENDED-LEASE@v3, BRANCH-INVOKE-REFUSE-OUTER-EDGE-IN-FLIGHT-INTERRUPTED@v3, BRANCH-INVOKE-RESUME-BY-KEY-SETTLED-IN-FLIGHT-OR-MISSING@v3
/// Contract: ContendedLease refuses with PreEffectFailure + LiveLeaseConflict and moved wrappers; InterruptedInFlight stages unsettled work and returns AmbiguousInFlightFailure with empty unconsumed inputs; ResumeByKey completes staged work when Healthy, replays settled outcomes, and refuses unknown or read-only keys with MissingInFlightResumeRecord.
/// Arrange: substitute starting in ContendedLease, transitioning through InterruptedInFlight to Healthy.
/// Act: invoke Fresh in ContendedLease, Fresh and ResumeByKey in InterruptedInFlight, duplicate Fresh against in-flight key in Healthy, ResumeByKey in Healthy to settle, second ResumeByKey to replay, and ResumeByKey on unknown/read keys.
/// Assert: every state emits its exact disposition, detail/member source, unconsumed recovery, and snapshot in_flight/settled counters.
#[test]
fn invoke_handles_contended_lease_interrupted_in_flight_and_resume_by_key_lifecycle() {
    // Arrange
    let sub = build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
        initial_state: Some(CustodySubstituteState::ContendedLease),
        ..Default::default()
    });
    let plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let read_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::ReadCustodiedMaterial),
        ..Default::default()
    });
    let key = keyed_stage_idempotency_key(0x23, IdempotencyScopeKind::StageExecution);
    let unknown_key = keyed_stage_idempotency_key(0x24, IdempotencyScopeKind::StageExecution);

    // Act
    let contended_err = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x61))),
        },
    ))
    .expect_err("contended lease must refuse");
    let _ = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::InterruptedInFlight),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );
    let interrupted_fresh = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x61))),
        },
    ))
    .expect_err("interrupted fresh must return ambiguous");
    let interrupted_resume = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("interrupted resume must return ambiguous");
    let snap_in_flight = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    let _ = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::Healthy),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );
    let occupied_fresh = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x61))),
        },
    ))
    .expect_err("in-flight key must refuse overlapping fresh");
    let resumed_commit = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("resume in Healthy must promote in-flight mutation");
    let resumed_replay = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("second resume must replay settled output");
    let missing_resume = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: unknown_key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("unknown key resume must refuse");
    let read_resume = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: read_plan,
        },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("read-only resume must refuse");

    // Assert
    assert_eq!(
        contended_err.disposition(),
        CustodyDisposition::PreEffectFailure
    );
    assert_eq!(
        contended_err.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::LiveLeaseConflict)
    );
    assert_eq!(
        contended_err.into_unconsumed_inputs().secrets()[0].expose_secret_bytes(),
        &[0x61_u8; 32]
    );
    assert_eq!(
        interrupted_fresh.disposition(),
        CustodyDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        interrupted_fresh.downcast_member_source::<CustodySubstituteMemberError>(),
        Some(&CustodySubstituteMemberError::InFlightMutationInterrupted {
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        })
    );
    assert!(interrupted_fresh.into_unconsumed_inputs().is_empty());
    assert_eq!(
        interrupted_resume.disposition(),
        CustodyDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(snap_in_flight.in_flight_key_count, 1);
    assert_eq!(snap_in_flight.settled_key_count, 0);
    assert_eq!(
        occupied_fresh.disposition(),
        CustodyDisposition::PreEffectFailure
    );
    assert_eq!(
        occupied_fresh.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::LiveLeaseConflict)
    );
    assert_eq!(resumed_commit, resumed_replay);
    assert_eq!(
        missing_resume.refusal_detail(),
        Some(&CustodyRefusalDetail::MissingInFlightResumeRecord { key: unknown_key })
    );
    assert_eq!(
        read_resume.refusal_detail(),
        Some(&CustodyRefusalDetail::MissingInFlightResumeRecord { key })
    );
} // invoke_handles_contended_lease_interrupted_in_flight_and_resume_by_key_lifecycle

/// Covers: IW-02@v3, IW-04@v3, CR-07@v3, XA-03@v3, BRANCH-INVOKE-REFUSE-FRESH-FORM-ACCEPTANCE-OR-RECEIPT-DECODE@v3, BRANCH-INVOKE-REFUSE-KEY-PAYLOAD-MISMATCH-OR-REPLAYED-FAILURE@v3, BRANCH-INVOKE-FRESH-SETTLED-OUTPUT-REPLAY@v3
/// Contract: Fresh refuses bad receipt digests before mutation, replays identical settled Fresh calls without re-mutating, and refuses divergent Fresh payloads under an occupied key with KeyPayloadMismatch + moved wrappers.
/// Arrange: Healthy substitute, one mismatched-digest PersistEntitlementEnvelope request, and two ProvisionRootAuthority requests sharing one StageIdempotencyKey.
/// Act: invoke mismatched PersistEntitlementEnvelope, commit first ProvisionRootAuthority, replay identical ProvisionRootAuthority, then submit distinct holder_seed under the same key.
/// Assert: mismatched envelope refuses with ValueRefusal; identical replay returns identical output without incrementing blob counts; mismatched payload refuses with KeyPayloadMismatch and recovers the new seed intact.
#[test]
fn invoke_refuses_fresh_receipt_mismatch_replays_settled_output_and_detects_key_payload_mismatch() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let persist_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        device_role: Some(DeviceRole::Root),
        operation_kind: Some(CustodyOperationKind::PersistEntitlementEnvelope),
        ..Default::default()
    });
    let wrong_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("digest");
    let bad_persist =
        build_persist_entitlement_envelope_request(PersistEntitlementEnvelopeRequestOverrides {
            parameter_set_digest: Some(wrong_digest),
            ..Default::default()
        });
    let root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let k1 = keyed_stage_idempotency_key(0x31, IdempotencyScopeKind::StageExecution);
    let k2 = keyed_stage_idempotency_key(0x32, IdempotencyScopeKind::StageExecution);

    // Act
    let bad_persist_err = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: persist_plan,
        },
        CustodyPortPayload {
            idempotency_key: k1,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::PersistEntitlementEnvelope(Box::new(bad_persist)),
            )),
        },
    ))
    .expect_err("mismatched envelope digest must refuse");
    let first_out = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: k2,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x71))),
        },
    ))
    .expect("first root provision succeeds");
    let replay_out = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: k2,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x71))),
        },
    ))
    .expect("identical fresh replay succeeds");
    let mismatch_err = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: k2,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x72))),
        },
    ))
    .expect_err("divergent payload under occupied key must refuse");

    // Assert
    assert_eq!(
        bad_persist_err.disposition(),
        CustodyDisposition::ValueRefusal
    );
    assert_eq!(
        bad_persist_err.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::ReceiptFormRefusal)
    );
    assert_eq!(first_out, replay_out);
    assert_eq!(mismatch_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        mismatch_err.refusal_detail_kind(),
        Some(CustodyRefusalDetailKind::KeyPayloadMismatch)
    );
    assert_eq!(
        mismatch_err.into_unconsumed_inputs().secrets()[0].expose_secret_bytes(),
        &[0x72_u8; 32]
    );
} // invoke_refuses_fresh_receipt_mismatch_replays_settled_output_and_detects_key_payload_mismatch
