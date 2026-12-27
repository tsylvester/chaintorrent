//! Deterministic settled `OutputProducts` replay construction aligned with `account_lifecycle_output_form_bundle` and [`AccountLifecycleResumeDefaults`] for [`super`].

use std::collections::BTreeSet;

use identity_stage_port::declaration::{
    BoundIdentityOutput, DeviceRegistryMutationOutput, IdentityLocalPurgeTarget,
    IdentityStageOperationPlanParams, IdentityStageOutput, IdentityStageOutputFormBundle,
    IdentityStagePlanParameters, MIN_CUSTODY_ADAPTER_VERSION, PairedReaderEnvelopeSyncOutput,
    PairedReaderEnvelopeSyncOutputConstructorParams, PurgedRevokedDeviceOutput,
    PurgedRevokedDeviceOutputConstructorParams, RecoveredIdentityOutput,
    RegisteredEnvelopeKeysOutput, RevokedDeviceOutput, RotatedAuthorityOutput,
    RotatedAuthorityOutputConstructorParams, RotatedPqKeyCommitmentOutput, UpgradedCustodyOutput,
    UpgradedCustodyOutputConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier,
};

use crate::error::{IdentityLifecycleError, LifecycleStageRefusal};

use super::interface::AccountLifecycleResumeDefaults;

fn align_principal(
    default_principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
    fill: u8,
) -> Result<PrincipalId, IdentityLifecycleError> {
    if default_principal.form_descriptor() == expected_form {
        return Ok(default_principal.clone());
    }
    match expected_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                }),
            })
            .map_err(|_| {
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                }),
            })
            .map_err(|_| {
                IdentityLifecycleError::LifecycleStage(
                    LifecycleStageRefusal::MissingInFlightCheckpoint,
                )
            })
        }
    }
}

pub(super) fn build_replayed_output(
    defaults: &AccountLifecycleResumeDefaults,
    plan_params: &IdentityStagePlanParameters,
    output_form_bundle: IdentityStageOutputFormBundle,
) -> Result<IdentityStageOutput, IdentityLifecycleError> {
    let principal = align_principal(
        &defaults.principal,
        plan_params.expected_principal_form(),
        0x11_u8,
    )?;
    match plan_params.operation_params() {
        IdentityStageOperationPlanParams::BindIdentity(_) => {
            Ok(IdentityStageOutput::BoundIdentity(BoundIdentityOutput {
                principal,
                handshake_key_commitment: defaults.handshake_key_commitment.clone(),
                pq_key_commitment: defaults.pq_key_commitment.clone(),
                did_document_anchor: defaults.did_document_anchor.clone(),
                output_form_bundle,
            }))
        }
        IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_) => Ok(
            IdentityStageOutput::RegisteredEnvelopeKeys(RegisteredEnvelopeKeysOutput {
                principal,
                envelope_public_key: defaults.envelope_public_key.clone(),
                output_form_bundle,
            }),
        ),
        IdentityStageOperationPlanParams::RotatePqKeyCommitment(_) => Ok(
            IdentityStageOutput::RotatedPqKeyCommitment(RotatedPqKeyCommitmentOutput {
                principal,
                pq_key_commitment: defaults.pq_key_commitment.clone(),
                output_form_bundle,
            }),
        ),
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(_) => {
            PairedReaderEnvelopeSyncOutput::try_new(
                PairedReaderEnvelopeSyncOutputConstructorParams {
                    principal,
                    pairwise_envelope: defaults.pairwise_envelope.clone(),
                    output_form_bundle,
                },
            )
            .map(IdentityStageOutput::PairedReaderEnvelopeSync)
            .map_err(IdentityLifecycleError::StageDeclaration)
        }
        IdentityStageOperationPlanParams::AdmitDevice(p) => Ok(
            IdentityStageOutput::AdmittedDevice(DeviceRegistryMutationOutput {
                principal,
                device_key_commitment: defaults.handshake_key_commitment.clone(),
                target_device_role: p.target_device_role,
                active_permissions: p.granted_permissions.clone(),
                output_form_bundle,
            }),
        ),
        IdentityStageOperationPlanParams::RescopeDevice(p) => Ok(
            IdentityStageOutput::RescopedDevice(DeviceRegistryMutationOutput {
                principal,
                device_key_commitment: defaults.handshake_key_commitment.clone(),
                target_device_role: p.target_device_role,
                active_permissions: p.updated_permissions.clone(),
                output_form_bundle,
            }),
        ),
        IdentityStageOperationPlanParams::RevokeDevice(_) => {
            Ok(IdentityStageOutput::RevokedDevice(RevokedDeviceOutput {
                principal,
                device_key_commitment: defaults.handshake_key_commitment.clone(),
                revocation_tier: SettlementTierIdentifier::Hard,
                output_form_bundle,
            }))
        }
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_) => {
            PurgedRevokedDeviceOutput::try_new(PurgedRevokedDeviceOutputConstructorParams {
                principal,
                device_key_commitment: defaults.handshake_key_commitment.clone(),
                purged_targets: BTreeSet::from([
                    IdentityLocalPurgeTarget::PersistedEnvelopes,
                    IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                ]),
                output_form_bundle,
            })
            .map(IdentityStageOutput::PurgedRevokedDevice)
            .map_err(IdentityLifecycleError::StageDeclaration)
        }
        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(p) => {
            let prev = p
                .target_adapter_version
                .saturating_sub(1_u32)
                .max(MIN_CUSTODY_ADAPTER_VERSION);
            UpgradedCustodyOutput::try_new(UpgradedCustodyOutputConstructorParams {
                principal,
                retired_previous_adapter_version: prev,
                active_adapter_version: p.target_adapter_version,
                output_form_bundle,
            })
            .map(IdentityStageOutput::UpgradedCustody)
            .map_err(IdentityLifecycleError::StageDeclaration)
        }
        IdentityStageOperationPlanParams::RecoverIdentity(_) => Ok(
            IdentityStageOutput::RecoveredIdentity(RecoveredIdentityOutput {
                principal,
                pq_key_commitment: defaults.pq_key_commitment.clone(),
                envelope_public_key: defaults.envelope_public_key.clone(),
                output_form_bundle,
            }),
        ),
        IdentityStageOperationPlanParams::RotateAuthority(_) => {
            let successor = align_principal(
                &defaults.successor_principal,
                plan_params.expected_principal_form(),
                0x77_u8,
            )?;
            RotatedAuthorityOutput::try_new(RotatedAuthorityOutputConstructorParams {
                previous_authority: principal,
                successor_authority: successor,
                successor_pq_key_commitment: defaults.pq_key_commitment.clone(),
                preserved_parameter_set: defaults.parameter_set.clone(),
                preserved_suite: defaults.suite.clone(),
                preserved_deployment: defaults.deployment.clone(),
                output_form_bundle,
            })
            .map(IdentityStageOutput::RotatedAuthority)
            .map_err(IdentityLifecycleError::StageDeclaration)
        }
    }
}
