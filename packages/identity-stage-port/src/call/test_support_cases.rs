//! Shared `#[cfg(test)]` future poller, 11-operation plan/fresh-input/case builders, and single-operation declaration builders for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    build_compatibility_statement_product,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_pop_statement_product,
};

use crate::declaration::{
    AdmitDevicePlanParamsOverrides, BindIdentityFreshInputOverrides,
    CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    CoordinateQ17gPairingPlanParamsOverrides, DeviceMutationFreshInputOverrides,
    IdentityCustodyCapability, IdentityStageFreshInput, IdentityStageInvocationEnvelope,
    IdentityStageMemberDeclaration, IdentityStageMemberDeclarationConstructorParamsOverrides,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStagePayloadOverrides,
    IdentityStagePlanParameters, IdentityStagePlanParametersConstructorParamsOverrides,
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
    build_identity_stage_plan_parameters, build_purge_revoked_device_fresh_input,
    build_purge_revoked_device_plan_params, build_recover_identity_fresh_input,
    build_recover_identity_plan_params, build_register_envelope_keys_fresh_input,
    build_register_envelope_keys_plan_params, build_rescope_device_plan_params,
    build_revoke_device_plan_params, build_rotate_authority_fresh_input,
    build_rotate_authority_plan_params, build_rotate_pq_key_commitment_fresh_input,
    build_rotate_pq_key_commitment_plan_params, build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_plan_params,
};

use super::interface_contract::IdentityStageContractCase;
use super::mock::{IdentityStageContractCaseOverrides, build_identity_stage_contract_case};

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut boxed: Pin<Box<F>> = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match boxed.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
    }
}

pub(super) fn distinct_idempotency_key(seed_byte: u8) -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([seed_byte; 32]),
        ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
    })
}

pub(super) fn build_plan_for_operation(
    operation: IdentityStageOperationKind,
) -> IdentityStagePlanParameters {
    match operation {
        IdentityStageOperationKind::BindIdentity => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides::default(),
        ),
        IdentityStageOperationKind::RegisterEnvelopeKeys => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                    IdentityCustodyCapability::EnvelopeKey,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                    build_register_envelope_keys_plan_params(
                        RegisterEnvelopeKeysPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::RotatePqKeyCommitment => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                    build_rotate_pq_key_commitment_plan_params(
                        RotatePqKeyCommitmentPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::CoordinateQ17gPairing => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::MultiDevice,
                    IdentityCustodyCapability::DeviceRole,
                    IdentityCustodyCapability::UserPresence,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                    build_coordinate_q17g_pairing_plan_params(
                        CoordinateQ17gPairingPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::AdmitDevice => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                    IdentityCustodyCapability::MultiDevice,
                    IdentityCustodyCapability::DeviceRole,
                    IdentityCustodyCapability::DeviceAdmission,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                    build_admit_device_plan_params(AdmitDevicePlanParamsOverrides::default()),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::RescopeDevice => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                    IdentityCustodyCapability::MultiDevice,
                    IdentityCustodyCapability::DeviceRole,
                    IdentityCustodyCapability::DeviceAdmission,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::RescopeDevice(
                    build_rescope_device_plan_params(RescopeDevicePlanParamsOverrides::default()),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::RevokeDevice => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                    IdentityCustodyCapability::MultiDevice,
                    IdentityCustodyCapability::DeviceRole,
                    IdentityCustodyCapability::DeviceAdmission,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                    build_revoke_device_plan_params(RevokeDevicePlanParamsOverrides::default()),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                        IdentityCustodyCapability::DeviceRole,
                    ])),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                            build_purge_revoked_device_plan_params(
                                PurgeRevokedDevicePlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..IdentityStagePlanParametersConstructorParamsOverrides::default()
                },
            )
        }
        IdentityStageOperationKind::UpgradeCustodyInPlace => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::InPlaceUpgrade,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                    build_upgrade_custody_in_place_plan_params(
                        UpgradeCustodyInPlacePlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::RecoverIdentity => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::EnvelopeKey,
                    IdentityCustodyCapability::DeviceRole,
                    IdentityCustodyCapability::Recovery,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                    build_recover_identity_plan_params(
                        RecoverIdentityPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
        IdentityStageOperationKind::RotateAuthority => build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                required_custody_capabilities: Some(BTreeSet::from([
                    IdentityCustodyCapability::Signing,
                ])),
                operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                    build_rotate_authority_plan_params(
                        RotateAuthorityPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        ),
    }
}

pub(super) fn build_fresh_input_for_operation(
    operation: IdentityStageOperationKind,
) -> IdentityStageFreshInput {
    match operation {
        IdentityStageOperationKind::BindIdentity => IdentityStageFreshInput::BindIdentity(
            build_bind_identity_fresh_input(BindIdentityFreshInputOverrides::default()),
        ),
        IdentityStageOperationKind::RegisterEnvelopeKeys => {
            IdentityStageFreshInput::RegisterEnvelopeKeys(build_register_envelope_keys_fresh_input(
                RegisterEnvelopeKeysFreshInputOverrides {
                    envelope_public_key: Some(build_envelope_public_key_product(
                        EnvelopePublicKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                            ),
                            view: None,
                        },
                    )),
                    pop_statement: Some(build_pop_statement_product(
                        PopStatementProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                            ),
                            view: None,
                        },
                    )),
                    compatibility_statement: Some(build_compatibility_statement_product(
                        CompatibilityStatementConstructorParamsOverrides {
                            form_descriptor: Some(
                                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                            ),
                            view: None,
                        },
                    )),
                    ..RegisterEnvelopeKeysFreshInputOverrides::default()
                },
            ))
        }
        IdentityStageOperationKind::RotatePqKeyCommitment => {
            IdentityStageFreshInput::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_fresh_input(
                    RotatePqKeyCommitmentFreshInputOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::CoordinateQ17gPairing => {
            IdentityStageFreshInput::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_fresh_input(
                    CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::AdmitDevice => IdentityStageFreshInput::AdmitDevice(
            build_device_mutation_fresh_input(DeviceMutationFreshInputOverrides::default()),
        ),
        IdentityStageOperationKind::RescopeDevice => IdentityStageFreshInput::RescopeDevice(
            build_device_mutation_fresh_input(DeviceMutationFreshInputOverrides::default()),
        ),
        IdentityStageOperationKind::RevokeDevice => IdentityStageFreshInput::RevokeDevice(
            build_device_mutation_fresh_input(DeviceMutationFreshInputOverrides::default()),
        ),
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState => {
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_fresh_input(
                    PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::UpgradeCustodyInPlace => {
            IdentityStageFreshInput::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_fresh_input(
                    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default(),
                ),
            )
        }
        IdentityStageOperationKind::RecoverIdentity => IdentityStageFreshInput::RecoverIdentity(
            build_recover_identity_fresh_input(RecoverIdentityFreshInputOverrides {
                recipient_envelope_public_key: Some(build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        view: None,
                    },
                )),
                ..RecoverIdentityFreshInputOverrides::default()
            }),
        ),
        IdentityStageOperationKind::RotateAuthority => {
            IdentityStageFreshInput::RotateAuthority(build_rotate_authority_fresh_input(
                RotateAuthorityFreshInputConstructorParamsOverrides::default(),
            ))
        }
    }
}

pub(super) fn build_case_for_operation(
    operation: IdentityStageOperationKind,
    key_byte: u8,
) -> IdentityStageContractCase {
    build_identity_stage_contract_case(IdentityStageContractCaseOverrides {
        plan_params: Some(build_plan_for_operation(operation)),
        payload: Some(build_identity_stage_payload(
            IdentityStagePayloadOverrides {
                idempotency_key: Some(distinct_idempotency_key(key_byte)),
                envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                    build_fresh_input_for_operation(operation),
                ))),
            },
        )),
    })
}

pub(super) fn build_all_eleven_fresh_cases() -> Vec<IdentityStageContractCase> {
    IdentityStageOperationKind::ALL
        .iter()
        .enumerate()
        .map(|(idx, &op)| {
            let key_byte = u8::try_from(idx.saturating_add(1)).unwrap_or(0xFF);
            build_case_for_operation(op, key_byte)
        })
        .collect()
}

pub(super) fn build_resume_case_for_operation(
    operation: IdentityStageOperationKind,
    key_byte: u8,
) -> IdentityStageContractCase {
    build_identity_stage_contract_case(IdentityStageContractCaseOverrides {
        plan_params: Some(build_plan_for_operation(operation)),
        payload: Some(build_identity_stage_payload(
            IdentityStagePayloadOverrides {
                idempotency_key: Some(distinct_idempotency_key(key_byte)),
                envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
            },
        )),
    })
}

pub(super) fn build_single_op_declaration(
    operation: IdentityStageOperationKind,
) -> IdentityStageMemberDeclaration {
    build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::from([operation])),
            ..IdentityStageMemberDeclarationConstructorParamsOverrides::default()
        },
    )
}
