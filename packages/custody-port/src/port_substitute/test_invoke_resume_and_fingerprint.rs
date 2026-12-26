//! Unit tests for `ResumeByKey` fault/operation-mismatch guards and full-request `InputFingerprint` mismatch detection in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};

use crate::declaration::{
    CustodyIdentifier, CustodyOperationKind, CustodyStagePlanParamsOverrides,
    build_custody_stage_plan_params,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, PreCustodyDisposition,
    PreCustodyRefusalDetail,
};
use crate::port::{
    CustodyFamilyInput, CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload,
    ICustodyPort, ProvisionRootAuthorityRequestOverrides,
    RecoverRootFromHolderSeedRequestOverrides, build_provision_root_authority_request,
    build_recover_root_from_holder_seed_request,
};

use super::interface::CustodySubstituteState;
use super::invoke_fingerprint::fingerprint_fresh_request;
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
use super::test::{
    empty_unconsumed_inputs, keyed_stage_idempotency_key, marker_wrapping_key, poll_ready,
};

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

/// Covers: XA-03@v3, BRANCH-INVOKE-RESUME-BY-KEY-SETTLED-IN-FLIGHT-OR-MISSING@v3
/// Contract: ResumeByKey over a settled committed key replays the committed output in a recovery-conflict fault state.
/// Arrange: substitute holding a committed RecoverRootFromHolderSeed under one key, then transitioned to RecoveryPrincipalConflict.
/// Act: invoke ResumeByKey under the committed key.
/// Assert: the resumed output equals the committed output.
#[test]
fn invoke_resume_by_key_replays_committed_output_under_fault_state() {
    // Arrange
    let sub =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides::default());
    let plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
        ..Default::default()
    });
    let key = keyed_stage_idempotency_key(0x33, IdempotencyScopeKind::StageExecution);
    let committed = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(
                CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
                    build_recover_root_from_holder_seed_request(
                        RecoverRootFromHolderSeedRequestOverrides::default(),
                    ),
                )),
            )),
        },
    ))
    .expect("recovery commits");
    let _ = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::RecoveryPrincipalConflict),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );

    // Act
    let resumed = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ));

    // Assert
    assert_eq!(resumed, Ok(committed));
} // invoke_resume_by_key_replays_committed_output_under_fault_state

/// Covers: XA-03@v3, BRANCH-INVOKE-RESUME-BY-KEY-SETTLED-IN-FLIGHT-OR-MISSING@v3
/// Contract: ResumeByKey naming another operation than the in-flight record under its key is refused with MissingInFlightResumeRecord and keeps the record.
/// Arrange: substitute holding an interrupted in-flight ProvisionRootAuthority, then transitioned to RecoveryPrincipalConflict.
/// Act: invoke ResumeByKey under the same key with a RecoverRootFromHolderSeed plan.
/// Assert: the whole outer error equals MissingInFlightResumeRecord and the snapshot counts one in-flight key.
#[test]
fn invoke_resume_by_key_keeps_in_flight_record_of_another_operation() {
    // Arrange
    let sub = build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
        initial_state: Some(CustodySubstituteState::InterruptedInFlight),
        ..Default::default()
    });
    let root_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides::default());
    let recover_plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
        ..Default::default()
    });
    let key = keyed_stage_idempotency_key(0x34, IdempotencyScopeKind::StageExecution);
    let _ = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: root_plan,
        },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(sample_root_provision_input(0x81))),
        },
    ))
    .expect_err("interrupted fresh stages in flight");
    let _ = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::RecoveryPrincipalConflict),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );

    // Act
    let resumed = poll_ready(sub.invoke(
        CustodyPortParams {
            plan_params: recover_plan,
        },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::ResumeByKey,
        },
    ));

    // Assert
    assert_eq!(
        resumed,
        Err(CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
            spec: CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
                unconsumed_inputs: empty_unconsumed_inputs(),
            },
        }))
    );
    let snapshot = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    assert_eq!(snapshot.in_flight_key_count, 1);
} // invoke_resume_by_key_keeps_in_flight_record_of_another_operation

/// Covers: XA-03@v3, BRANCH-INVOKE-REFUSE-KEY-PAYLOAD-MISMATCH-OR-REPLAYED-FAILURE@v3
/// Contract: a Fresh request differing from the settled one only in chain_recovered_envelopes is refused as KeyPayloadMismatch with its wrappers returned.
/// Arrange: substitute holding a committed recovery with one chain-recovered envelope under one key, and a second request with none.
/// Act: invoke the second request under the same key.
/// Assert: the whole outer error equals KeyPayloadMismatch over both fingerprints with the second request's unconsumed inputs.
#[test]
fn invoke_refuses_key_reuse_with_different_chain_recovered_envelopes() {
    // Arrange
    let wrapping_key = marker_wrapping_key(b"fingerprint-wrapping-key-0000001");
    let sub = build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
        wrapping_key: Some(wrapping_key.clone()),
        ..Default::default()
    });
    let plan = build_custody_stage_plan_params(CustodyStagePlanParamsOverrides {
        operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
        ..Default::default()
    });
    let key = keyed_stage_idempotency_key(0x35, IdempotencyScopeKind::StageExecution);
    let first = CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_request(
            RecoverRootFromHolderSeedRequestOverrides::default(),
        ),
    ));
    let second = CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_request(RecoverRootFromHolderSeedRequestOverrides {
            chain_recovered_envelopes: Some(Vec::new()),
            ..Default::default()
        }),
    ));
    let recorded_fingerprint =
        fingerprint_fresh_request(&wrapping_key, plan, &first).expect("first fingerprint");
    let presented_fingerprint =
        fingerprint_fresh_request(&wrapping_key, plan, &second).expect("second fingerprint");
    let _ = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(first)),
        },
    ))
    .expect("first recovery commits");

    // Act
    let reused = poll_ready(sub.invoke(
        CustodyPortParams { plan_params: plan },
        CustodyPortPayload {
            idempotency_key: key,
            envelope: CustodyInvocationEnvelope::Fresh(Box::new(second)),
        },
    ));

    // Assert
    let expected_unconsumed = CustodyFamilyInput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_request(RecoverRootFromHolderSeedRequestOverrides {
            chain_recovered_envelopes: Some(Vec::new()),
            ..Default::default()
        }),
    ))
    .into_unconsumed_inputs();
    assert_eq!(
        reused,
        Err(CustodyError::new(CustodyErrorInfallibleParams {
            member_identifier: Some(CustodyIdentifier::Keyring),
            operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
            spec: CustodyErrorSpec::PreCustodyRefusal {
                disposition: PreCustodyDisposition::ValueRefusal,
                detail: PreCustodyRefusalDetail::KeyPayloadMismatch {
                    key: Box::new(key),
                    recorded_fingerprint,
                    presented_fingerprint,
                },
                unconsumed_inputs: expected_unconsumed,
            },
        }))
    );
} // invoke_refuses_key_reuse_with_different_chain_recovered_envelopes
