//! Shared `#[cfg(any(test, feature = "test-support"))]` output conformance, owning product `decode_receipt` verification, and domain-invariant enforcement for producer and consumer contract runners in [`super`].

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams, DeploymentId,
    DeploymentIdReceiptParams, ParameterSetDigest, ParameterSetDigestReceiptParams,
    PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductReceiptParams, EnvelopePublicKeyProductReceiptParams,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    IdentityDevicePermission, IdentityDeviceRole, IdentityLocalPurgeTarget,
    IdentityStageFreshInput, IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStageOutputFormBundle, IdentityStagePlanParameters, MIN_CUSTODY_ADAPTER_VERSION,
};
use crate::error::IdentityStageError;

use super::interface::IdentityStageCallOutputMismatchError;
use super::interface_contract::{
    IdentityStageConformanceDefect, IdentityStageContractCheck, IdentityStageContractError,
};
pub(super) use super::secret_scan::{
    collect_secret_samples_from_fresh, contains_leaked_secret_bytes, error_diagnostics_leak_secrets,
};

pub(super) struct FreshInvariantSnapshot {
    pub preserved_authority: Option<(ParameterSetDigest, CompatibilitySuiteId, DeploymentId)>,
}

impl FreshInvariantSnapshot {
    pub(super) fn from_fresh(input: &IdentityStageFreshInput) -> Self {
        let preserved_authority = match input {
            IdentityStageFreshInput::RotateAuthority(rot) => Some((
                rot.preserved_parameter_set().clone(),
                rot.preserved_suite().clone(),
                rot.preserved_deployment().clone(),
            )),
            IdentityStageFreshInput::BindIdentity(_)
            | IdentityStageFreshInput::RegisterEnvelopeKeys(_)
            | IdentityStageFreshInput::RotatePqKeyCommitment(_)
            | IdentityStageFreshInput::CoordinateQ17gPairing(_)
            | IdentityStageFreshInput::AdmitDevice(_)
            | IdentityStageFreshInput::RescopeDevice(_)
            | IdentityStageFreshInput::RevokeDevice(_)
            | IdentityStageFreshInput::PurgeRevokedDeviceLocalState(_)
            | IdentityStageFreshInput::UpgradeCustodyInPlace(_)
            | IdentityStageFreshInput::RecoverIdentity(_) => None,
        };
        Self {
            preserved_authority,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum CallFailureContext {
    ProducerFresh,
    ConsumerFresh,
    Resume,
}

pub(super) fn classify_call_error(
    case_index: usize,
    context: CallFailureContext,
    err: &IdentityStageError,
) -> IdentityStageContractError {
    if let Some(mismatch) = err.downcast_member_source_ref::<IdentityStageCallOutputMismatchError>()
    {
        let defect = match mismatch {
            IdentityStageCallOutputMismatchError::DescriptorOperation { .. }
            | IdentityStageCallOutputMismatchError::BundleOperation { .. } => {
                IdentityStageConformanceDefect::OutputOperationMismatch
            }
            IdentityStageCallOutputMismatchError::PrincipalForm { .. } => {
                IdentityStageConformanceDefect::OutputFormBundleMismatch
            }
        };
        return IdentityStageContractError::OutputConformanceViolation {
            case_index,
            check: IdentityStageContractCheck::ProducerOutputFormConformance,
            defect,
        };
    }

    let disposition = err.disposition();
    let refusal_detail = err.refusal_detail().cloned();
    let has_member_source = err.has_member_source();
    match context {
        CallFailureContext::ProducerFresh => IdentityStageContractError::ProducerCallFailed {
            case_index,
            disposition,
            refusal_detail,
            has_member_source,
        },
        CallFailureContext::ConsumerFresh => {
            IdentityStageContractError::ConsumerAcceptedCaseFailed {
                case_index,
                disposition,
                refusal_detail,
                has_member_source,
            }
        }
        CallFailureContext::Resume => IdentityStageContractError::ResumeCallFailed {
            case_index,
            disposition,
            refusal_detail,
            has_member_source,
        },
    }
}

fn receipt_err(
    case_index: usize,
    defect: IdentityStageConformanceDefect,
) -> IdentityStageContractError {
    IdentityStageContractError::OutputConformanceViolation {
        case_index,
        check: IdentityStageContractCheck::ProducerOutputReceiptDecoding,
        defect,
    }
}

fn form_err(
    case_index: usize,
    defect: IdentityStageConformanceDefect,
) -> IdentityStageContractError {
    IdentityStageContractError::OutputConformanceViolation {
        case_index,
        check: IdentityStageContractCheck::ProducerOutputFormConformance,
        defect,
    }
}

pub(super) fn verify_output_conformance(
    case_index: usize,
    plan_params: &IdentityStagePlanParameters,
    expected_bundle: Option<&IdentityStageOutputFormBundle>,
    fresh_snapshot: Option<&FreshInvariantSnapshot>,
    output: &IdentityStageOutput,
    secrets: &[Vec<u8>],
) -> Result<(), IdentityStageContractError> {
    if output.form_descriptor().operation_kind() != plan_params.operation_kind() {
        return Err(form_err(
            case_index,
            IdentityStageConformanceDefect::OutputOperationMismatch,
        ));
    }
    if let Some(expected) = expected_bundle
        && output.output_form_bundle() != expected
    {
        return Err(form_err(
            case_index,
            IdentityStageConformanceDefect::OutputFormBundleMismatch,
        ));
    }

    let expected_principal_form = plan_params.expected_principal_form();
    match output {
        IdentityStageOutput::BoundIdentity(b) => {
            b.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            b.handshake_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: b.handshake_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::HandshakeCommitmentReceiptDecodeFailed,
                    )
                })?;
            b.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: b.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PqKeyCommitmentReceiptDecodeFailed,
                    )
                })?;
            b.did_document_anchor
                .decode_receipt(DidDocumentAnchorReceiptParams {
                    accepted_form: b.did_document_anchor.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::DidAnchorReceiptDecodeFailed,
                    )
                })?;
        }
        IdentityStageOutput::RegisteredEnvelopeKeys(r) => {
            r.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            r.envelope_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: r.envelope_public_key.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::EnvelopePublicKeyReceiptDecodeFailed,
                    )
                })?;
        }
        IdentityStageOutput::RotatedPqKeyCommitment(r) => {
            r.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            r.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PqKeyCommitmentReceiptDecodeFailed,
                    )
                })?;
        }
        IdentityStageOutput::PairedReaderEnvelopeSync(p) => {
            p.principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            p.pairwise_envelope()
                .decode_receipt(EnvelopeProductReceiptParams {
                    accepted_form: p.pairwise_envelope().form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PairwiseSyncEnvelopeReceiptDecodeFailed,
                    )
                })?;
        }
        IdentityStageOutput::AdmittedDevice(d) | IdentityStageOutput::RescopedDevice(d) => {
            d.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            d.device_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: d.device_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::HandshakeCommitmentReceiptDecodeFailed,
                    )
                })?;
            if d.target_device_role == IdentityDeviceRole::Reader
                && d.active_permissions
                    .contains(&IdentityDevicePermission::ControlBranch)
            {
                return Err(form_err(
                    case_index,
                    IdentityStageConformanceDefect::DeviceMutationInvariantMismatch,
                ));
            }
            let expected_role_and_perms = match plan_params.operation_params() {
                IdentityStageOperationPlanParams::AdmitDevice(a) => {
                    Some((a.target_device_role, &a.granted_permissions))
                }
                IdentityStageOperationPlanParams::RescopeDevice(r) => {
                    Some((r.target_device_role, &r.updated_permissions))
                }
                IdentityStageOperationPlanParams::BindIdentity(_)
                | IdentityStageOperationPlanParams::RegisterEnvelopeKeys(_)
                | IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
                | IdentityStageOperationPlanParams::CoordinateQ17gPairing(_)
                | IdentityStageOperationPlanParams::RevokeDevice(_)
                | IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(_)
                | IdentityStageOperationPlanParams::UpgradeCustodyInPlace(_)
                | IdentityStageOperationPlanParams::RecoverIdentity(_)
                | IdentityStageOperationPlanParams::RotateAuthority(_) => None,
            };
            if let Some((expected_role, expected_perms)) = expected_role_and_perms
                && (d.target_device_role != expected_role
                    || &d.active_permissions != expected_perms)
            {
                return Err(form_err(
                    case_index,
                    IdentityStageConformanceDefect::DeviceMutationInvariantMismatch,
                ));
            }
        }
        IdentityStageOutput::RevokedDevice(d) => {
            d.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            d.device_key_commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: d.device_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::HandshakeCommitmentReceiptDecodeFailed,
                    )
                })?;
        }
        IdentityStageOutput::PurgedRevokedDevice(p) => {
            p.principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            p.device_key_commitment()
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: p.device_key_commitment().form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::HandshakeCommitmentReceiptDecodeFailed,
                    )
                })?;
            if !p
                .purged_targets()
                .contains(&IdentityLocalPurgeTarget::PersistedEnvelopes)
                || !p
                    .purged_targets()
                    .contains(&IdentityLocalPurgeTarget::RecipientEnvelopeSecrets)
            {
                return Err(form_err(
                    case_index,
                    IdentityStageConformanceDefect::CustodyUpgradeOrPurgeInvariantMismatch,
                ));
            }
        }
        IdentityStageOutput::UpgradedCustody(u) => {
            u.principal()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            if let IdentityStageOperationPlanParams::UpgradeCustodyInPlace(up) =
                plan_params.operation_params()
                && (u.retired_previous_adapter_version() < MIN_CUSTODY_ADAPTER_VERSION
                    || u.active_adapter_version() <= u.retired_previous_adapter_version()
                    || u.active_adapter_version() != up.target_adapter_version)
            {
                return Err(form_err(
                    case_index,
                    IdentityStageConformanceDefect::CustodyUpgradeOrPurgeInvariantMismatch,
                ));
            }
        }
        IdentityStageOutput::RecoveredIdentity(r) => {
            r.principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            r.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.pq_key_commitment.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PqKeyCommitmentReceiptDecodeFailed,
                    )
                })?;
            r.envelope_public_key
                .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                    accepted_form: r.envelope_public_key.form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::EnvelopePublicKeyReceiptDecodeFailed,
                    )
                })?;
        }
        IdentityStageOutput::RotatedAuthority(r) => {
            r.previous_authority()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            r.successor_authority()
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PrincipalReceiptDecodeFailed,
                    )
                })?;
            r.successor_pq_key_commitment()
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: r.successor_pq_key_commitment().form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PqKeyCommitmentReceiptDecodeFailed,
                    )
                })?;
            r.preserved_parameter_set()
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: r.preserved_parameter_set().form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PreservedAuthorityBindingReceiptDecodeFailed,
                    )
                })?;
            r.preserved_suite()
                .decode_receipt(CompatibilitySuiteIdReceiptParams {
                    accepted_form: r.preserved_suite().form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PreservedAuthorityBindingReceiptDecodeFailed,
                    )
                })?;
            r.preserved_deployment()
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: r.preserved_deployment().form_descriptor(),
                })
                .map_err(|_| {
                    receipt_err(
                        case_index,
                        IdentityStageConformanceDefect::PreservedAuthorityBindingReceiptDecodeFailed,
                    )
                })?;
            if r.previous_authority() == r.successor_authority() {
                return Err(receipt_err(
                    case_index,
                    IdentityStageConformanceDefect::PreservedAuthorityBindingReceiptDecodeFailed,
                ));
            }
            if let Some(snapshot) = fresh_snapshot
                && let Some((expected_param, expected_suite, expected_deploy)) =
                    &snapshot.preserved_authority
                && (r.preserved_parameter_set() != expected_param
                    || r.preserved_suite() != expected_suite
                    || r.preserved_deployment() != expected_deploy)
            {
                return Err(receipt_err(
                    case_index,
                    IdentityStageConformanceDefect::PreservedAuthorityBindingReceiptDecodeFailed,
                ));
            }
        }
    }

    let output_debug = format!("{output:?}");
    if contains_leaked_secret_bytes(&output_debug, secrets) {
        return Err(IdentityStageContractError::OutputConformanceViolation {
            case_index,
            check: IdentityStageContractCheck::ProducerSecretFreeDiagnostics,
            defect: IdentityStageConformanceDefect::DiagnosticSecretLeak,
        });
    }

    Ok(())
}
