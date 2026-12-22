//! Unit test proving uniform `BTreeMap<IdentityStageIdentifier, Box<dyn IIdentityStagePort>>` dispatch across all 11 `Fresh` operations and key-only `ResumeByKey` resumption in [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, build_compatibility_suite_id,
    build_deployment_id, build_parameter_set_digest,
};

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, BindIdentityFreshInputOverrides,
    CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    CoordinateQ17gPairingPlanParamsOverrides, DeviceMutationFreshInputOverrides,
    IdentityLocalPurgeTarget, IdentityStageFreshInput, IdentityStageIdentifier,
    IdentityStageInvocationEnvelope, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationPlanParams, IdentityStageOutput, IdentityStageOutputFormDescriptor,
    IdentityStagePayload, IdentityStagePayloadOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, IdentityStagePortParams,
    IdentityStagePortParamsOverrides, MIN_CUSTODY_ADAPTER_VERSION,
    PurgeRevokedDeviceFreshInputConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityFreshInputOverrides, RecoverIdentityPlanParamsOverrides,
    RegisterEnvelopeKeysFreshInputOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RescopeDevicePlanParamsOverrides, RevokeDevicePlanParamsOverrides,
    RotateAuthorityFreshInputConstructorParamsOverrides, RotateAuthorityPlanParamsOverrides,
    RotatePqKeyCommitmentFreshInputOverrides, RotatePqKeyCommitmentPlanParamsOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_admit_device_plan_params,
    build_bind_identity_fresh_input, build_coordinate_q17g_pairing_fresh_input,
    build_coordinate_q17g_pairing_plan_params, build_device_mutation_fresh_input,
    build_identity_stage_member_declaration, build_identity_stage_payload,
    build_identity_stage_plan_parameters, build_identity_stage_port_params,
    build_purge_revoked_device_fresh_input, build_purge_revoked_device_plan_params,
    build_recover_identity_fresh_input, build_recover_identity_plan_params,
    build_register_envelope_keys_fresh_input, build_register_envelope_keys_plan_params,
    build_rescope_device_plan_params, build_revoke_device_plan_params,
    build_rotate_authority_fresh_input, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_fresh_input, build_rotate_pq_key_commitment_plan_params,
    build_upgrade_custody_in_place_fresh_input, build_upgrade_custody_in_place_plan_params,
};

use super::interface::IIdentityStagePort;
use super::interface_types::{IdentityStageCallFuture, IdentityStageCallReturn};
use super::test::{DeclarativeIdentityStagePort, poll_immediate};

struct CancelTrackingFuture {
    dropped: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
}

impl Drop for CancelTrackingFuture {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl Future for CancelTrackingFuture {
    type Output = IdentityStageCallReturn;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _ = self.committed.load(Ordering::SeqCst);
        Poll::Pending
    }
}

struct PendingCancelPort {
    dropped: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
}

impl IIdentityStagePort for PendingCancelPort {
    fn invoke<'a>(
        &'a self,
        _params: IdentityStagePortParams,
        _payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        Box::pin(CancelTrackingFuture {
            dropped: Arc::clone(&self.dropped),
            committed: Arc::clone(&self.committed),
        })
    }
}

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33
/// Contract: BTreeMap<IdentityStageIdentifier, Box<dyn IIdentityStagePort>> dispatches all 11 Fresh operations uniformly through one cohesive invoke method and resumes a settled operation via key-only ResumeByKey without re-supplying single-use inputs.
/// Arrange: a dispatch BTreeMap containing IdentityStageIdentifier::AccountLifecycle mapped to Box<dyn IIdentityStagePort>, valid Fresh inputs for all 11 operations, and a ResumeByKey payload sharing the RotateAuthority ExecutionStageIdempotencyKey.
/// Act: dispatch all 11 Fresh operations through the boxed trait object and then dispatch ResumeByKey under the settled key.
/// Assert: every Fresh operation returns its exact matching IdentityStageOutput variant honoring purge, custody-upgrade version advancement, and authority-rotation preservation invariants, and ResumeByKey returns the exact settled RotatedAuthority output.
#[test]
fn i_identity_stage_port_dispatches_all_eleven_fresh_operations_and_resume_by_key_over_btreemap() {
    // Arrange
    let mut ports: BTreeMap<IdentityStageIdentifier, Box<dyn IIdentityStagePort>> = BTreeMap::new();
    ports.insert(
        IdentityStageIdentifier::AccountLifecycle,
        Box::new(DeclarativeIdentityStagePort {
            declaration: build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
            ),
            settled: Mutex::new(BTreeMap::new()),
        }),
    );
    let port = ports
        .get(&IdentityStageIdentifier::AccountLifecycle)
        .expect("AccountLifecycle registered");
    let shared_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );

    let cases: Vec<(
        IdentityStageOperationPlanParams,
        IdentityStageFreshInput,
        IdentityStageOutputFormDescriptor,
    )> = vec![
        (
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            )
            .operation_params()
            .clone(),
            IdentityStageFreshInput::BindIdentity(build_bind_identity_fresh_input(
                BindIdentityFreshInputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::BoundIdentity,
        ),
        (
            IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(
                    RegisterEnvelopeKeysPlanParamsOverrides::default(),
                ),
            ),
            IdentityStageFreshInput::RegisterEnvelopeKeys(
                build_register_envelope_keys_fresh_input(
                    RegisterEnvelopeKeysFreshInputOverrides::default(),
                ),
            ),
            IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys,
        ),
        (
            IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            ),
            IdentityStageFreshInput::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_fresh_input(
                    RotatePqKeyCommitmentFreshInputOverrides::default(),
                ),
            ),
            IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment,
        ),
        (
            IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_plan_params(
                    CoordinateQ17gPairingPlanParamsOverrides::default(),
                ),
            ),
            IdentityStageFreshInput::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_fresh_input(
                    CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
                ),
            ),
            IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
        ),
        (
            IdentityStageOperationPlanParams::AdmitDevice(build_admit_device_plan_params(
                AdmitDevicePlanParamsOverrides::default(),
            )),
            IdentityStageFreshInput::AdmitDevice(build_device_mutation_fresh_input(
                DeviceMutationFreshInputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::AdmittedDevice,
        ),
        (
            IdentityStageOperationPlanParams::RescopeDevice(build_rescope_device_plan_params(
                RescopeDevicePlanParamsOverrides::default(),
            )),
            IdentityStageFreshInput::RescopeDevice(build_device_mutation_fresh_input(
                DeviceMutationFreshInputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RescopedDevice,
        ),
        (
            IdentityStageOperationPlanParams::RevokeDevice(build_revoke_device_plan_params(
                RevokeDevicePlanParamsOverrides::default(),
            )),
            IdentityStageFreshInput::RevokeDevice(build_device_mutation_fresh_input(
                DeviceMutationFreshInputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RevokedDevice,
        ),
        (
            IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_plan_params(
                    PurgeRevokedDevicePlanParamsOverrides::default(),
                ),
            ),
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_fresh_input(
                    PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default(),
                ),
            ),
            IdentityStageOutputFormDescriptor::PurgedRevokedDevice,
        ),
        (
            IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides::default(),
                ),
            ),
            IdentityStageFreshInput::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_fresh_input(
                    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default(),
                ),
            ),
            IdentityStageOutputFormDescriptor::UpgradedCustody,
        ),
        (
            IdentityStageOperationPlanParams::RecoverIdentity(build_recover_identity_plan_params(
                RecoverIdentityPlanParamsOverrides::default(),
            )),
            IdentityStageFreshInput::RecoverIdentity(build_recover_identity_fresh_input(
                RecoverIdentityFreshInputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RecoveredIdentity,
        ),
        (
            IdentityStageOperationPlanParams::RotateAuthority(build_rotate_authority_plan_params(
                RotateAuthorityPlanParamsOverrides::default(),
            )),
            IdentityStageFreshInput::RotateAuthority(build_rotate_authority_fresh_input(
                RotateAuthorityFreshInputConstructorParamsOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RotatedAuthority,
        ),
    ];

    // Act
    let mut outputs = Vec::with_capacity(cases.len());
    let mut expected_forms = Vec::with_capacity(cases.len());
    for (op_params, fresh_input, expected_form) in cases {
        let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides {
            plan_params: Some(build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(op_params),
                    ..IdentityStagePlanParametersConstructorParamsOverrides::default()
                },
            )),
        });
        let output = poll_immediate(port.invoke(
            params,
            build_identity_stage_payload(IdentityStagePayloadOverrides {
                idempotency_key: Some(shared_key),
                envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                    fresh_input,
                ))),
            }),
        ))
        .expect("valid Fresh invocation succeeds");
        outputs.push(output);
        expected_forms.push(expected_form);
    }
    let resumed = poll_immediate(port.invoke(
        build_identity_stage_port_params(IdentityStagePortParamsOverrides {
            plan_params: Some(build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                        build_rotate_authority_plan_params(
                            RotateAuthorityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..IdentityStagePlanParametersConstructorParamsOverrides::default()
                },
            )),
        }),
        build_identity_stage_payload(IdentityStagePayloadOverrides {
            idempotency_key: Some(shared_key),
            envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect("ResumeByKey returns settled output");

    // Assert
    let actual_forms: Vec<_> = outputs
        .iter()
        .map(IdentityStageOutput::form_descriptor)
        .collect();
    assert_eq!(actual_forms, expected_forms);
    let last_output = outputs.last().expect("11 outputs produced");
    assert_eq!(&resumed, last_output);
    match &outputs[7] {
        IdentityStageOutput::PurgedRevokedDevice(purged) => {
            assert!(
                purged
                    .purged_targets()
                    .contains(&IdentityLocalPurgeTarget::PersistedEnvelopes)
            );
            assert!(
                purged
                    .purged_targets()
                    .contains(&IdentityLocalPurgeTarget::RecipientEnvelopeSecrets)
            );
        }
        IdentityStageOutput::BoundIdentity(_)
        | IdentityStageOutput::RegisteredEnvelopeKeys(_)
        | IdentityStageOutput::RotatedPqKeyCommitment(_)
        | IdentityStageOutput::PairedReaderEnvelopeSync(_)
        | IdentityStageOutput::AdmittedDevice(_)
        | IdentityStageOutput::RescopedDevice(_)
        | IdentityStageOutput::RevokedDevice(_)
        | IdentityStageOutput::UpgradedCustody(_)
        | IdentityStageOutput::RecoveredIdentity(_)
        | IdentityStageOutput::RotatedAuthority(_) => {
            panic!("expected PurgedRevokedDevice at index 7")
        }
    }
    match &outputs[8] {
        IdentityStageOutput::UpgradedCustody(upgraded) => {
            assert!(upgraded.retired_previous_adapter_version() >= MIN_CUSTODY_ADAPTER_VERSION);
            assert!(
                upgraded.active_adapter_version() > upgraded.retired_previous_adapter_version()
            );
        }
        IdentityStageOutput::BoundIdentity(_)
        | IdentityStageOutput::RegisteredEnvelopeKeys(_)
        | IdentityStageOutput::RotatedPqKeyCommitment(_)
        | IdentityStageOutput::PairedReaderEnvelopeSync(_)
        | IdentityStageOutput::AdmittedDevice(_)
        | IdentityStageOutput::RescopedDevice(_)
        | IdentityStageOutput::RevokedDevice(_)
        | IdentityStageOutput::PurgedRevokedDevice(_)
        | IdentityStageOutput::RecoveredIdentity(_)
        | IdentityStageOutput::RotatedAuthority(_) => {
            panic!("expected UpgradedCustody at index 8")
        }
    }
    match &outputs[10] {
        IdentityStageOutput::RotatedAuthority(rotated) => {
            assert_ne!(rotated.previous_authority(), rotated.successor_authority());
            assert_eq!(
                rotated.preserved_parameter_set(),
                &build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
            );
            assert_eq!(
                rotated.preserved_suite(),
                &build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides::default()
                )
            );
            assert_eq!(
                rotated.preserved_deployment(),
                &build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
            );
        }
        IdentityStageOutput::BoundIdentity(_)
        | IdentityStageOutput::RegisteredEnvelopeKeys(_)
        | IdentityStageOutput::RotatedPqKeyCommitment(_)
        | IdentityStageOutput::PairedReaderEnvelopeSync(_)
        | IdentityStageOutput::AdmittedDevice(_)
        | IdentityStageOutput::RescopedDevice(_)
        | IdentityStageOutput::RevokedDevice(_)
        | IdentityStageOutput::PurgedRevokedDevice(_)
        | IdentityStageOutput::UpgradedCustody(_)
        | IdentityStageOutput::RecoveredIdentity(_) => {
            panic!("expected RotatedAuthority at index 10")
        }
    }
} // i_identity_stage_port_dispatches_all_eleven_fresh_operations_and_resume_by_key_over_btreemap

/// Covers: IW-02, IW-04, IW-05, LC-13
/// Contract: dropping an in-flight Poll::Pending IdentityStageCallFuture cleanly runs Drop with zero committed irreversible effect.
/// Arrange: a PendingCancelPort boxed as Box<dyn IIdentityStagePort> tracking drop and commit flags.
/// Act: invoke the port, poll once observing Poll::Pending, and drop the future.
/// Assert: the first poll returns Poll::Pending, the drop flag transitions to true on drop, and the commit flag remains false.
#[test]
fn i_identity_stage_port_pending_future_preserves_cancel_safety_on_drop() {
    // Arrange
    let dropped = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicBool::new(false));
    let port: Box<dyn IIdentityStagePort> = Box::new(PendingCancelPort {
        dropped: Arc::clone(&dropped),
        committed: Arc::clone(&committed),
    });
    let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides::default());
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides::default());

    // Act
    let mut future = port.invoke(params, payload);
    let mut cx = Context::from_waker(Waker::noop());
    let first_poll = future.as_mut().poll(&mut cx);
    let dropped_before_cancel = dropped.load(Ordering::SeqCst);
    drop(future);
    let dropped_after_cancel = dropped.load(Ordering::SeqCst);
    let committed_after_cancel = committed.load(Ordering::SeqCst);

    // Assert
    assert!(matches!(first_poll, Poll::Pending));
    assert!(!dropped_before_cancel);
    assert!(dropped_after_cancel);
    assert!(!committed_after_cancel);
} // i_identity_stage_port_pending_future_preserves_cancel_safety_on_drop
