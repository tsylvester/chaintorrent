//! Single-case async verifiers across all eight [`WalletPortContractCheck`] invariants for [`super::port_contract`].

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentReceiptParams, SignedIntentView, signature_byte_bounds_for_scheme,
};

use crate::call::{WalletCallDeps, WalletCallParams, WalletCallPayload, call_wallet};
use crate::declaration::{
    AssembleSignedIntentParams, WalletIdentifier, WalletInput, WalletSessionBindingReceiptParams,
    WalletSigningRequestReceiptParams, WalletSigningRequestView,
};
use crate::error::{WalletDisposition, WalletError, WalletRecoveryAction, WalletRefusalDetail};
use crate::port::{WalletInvocationEnvelope, WalletPortParams, WalletPortPayload};

use super::diagnostics::summarize_wallet_error_refusal;
use super::interface::WalletPortContractCheck;
use super::interface_contract::{WalletPortContractDeps, WalletPortContractError};
use super::port_contract_seed::PreparedPortCase;

fn materialize_ticket(
    check: WalletPortContractCheck,
    bytes: &[u8],
) -> Result<SingleUseWrapper, WalletPortContractError> {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        },
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .map_err(|err| WalletPortContractError::FixtureConstructionFailed {
        check,
        reason: format!("presence ticket materialization failed: {err}"),
    })
}

fn materialize_secret(
    check: WalletPortContractCheck,
    bytes: &[u8],
    forbidden_custody_secret: bool,
) -> Result<SecretWrapper, WalletPortContractError> {
    let form_descriptor = if forbidden_custody_secret {
        SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: bytes.len(),
        }
    } else {
        SecretFormDescriptor::VerificationSecret {
            declared_byte_length: bytes.len(),
        }
    };
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes: bytes.to_vec(),
    })
    .map_err(|err| WalletPortContractError::FixtureConstructionFailed {
        check,
        reason: format!("secret materialization failed: {err}"),
    })
}

fn verify_recovered_ticket(
    check: WalletPortContractCheck,
    expected_ticket: Option<SingleUseWrapper>,
    err: WalletError,
) -> Result<(), WalletPortContractError> {
    if let Some(expected) = expected_ticket {
        let expected_form = expected.form_descriptor();
        let recovered = err.into_unconsumed_presence_ticket();
        if recovered.as_ref() != Some(&expected) {
            return Err(
                WalletPortContractError::UnconsumedPresenceTicketLostOrAltered {
                    check,
                    expected_form,
                    actual_form: recovered.map(|t| t.form_descriptor()),
                },
            );
        }
    }
    Ok(())
}

fn verify_unsigned_frame_preserved(
    check: WalletPortContractCheck,
    request_view: &WalletSigningRequestView,
    signed_view: &SignedIntentView,
) -> Result<(), WalletPortContractError> {
    let sig_len = signature_byte_bounds_for_scheme(request_view.expected_signer_scheme()).min_bytes;
    let reference = request_view
        .assemble_signed_intent(AssembleSignedIntentParams {
            signature_bytes: vec![0xA5_u8; sig_len],
        })
        .map_err(|err| WalletPortContractError::OutputConformanceFailed {
            check,
            reason: format!("reference signed intent assembly failed: {err}"),
        })?;
    let reference_view = reference
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: reference.form_descriptor(),
        })
        .map_err(|err| WalletPortContractError::OutputConformanceFailed {
            check,
            reason: format!("reference signed intent decode failed: {err}"),
        })?;
    let expected_frame = reference_view.encode_unsigned_frame().map_err(|err| {
        WalletPortContractError::OutputConformanceFailed {
            check,
            reason: format!("reference unsigned frame encode failed: {err}"),
        }
    })?;
    let actual_frame = signed_view.encode_unsigned_frame().map_err(|err| {
        WalletPortContractError::OutputConformanceFailed {
            check,
            reason: format!("emitted unsigned frame encode failed: {err}"),
        }
    })?;
    let signer_matches = match (request_view, signed_view) {
        (WalletSigningRequestView::BaseEip712(req), SignedIntentView::EvmEip712(emitted)) => {
            emitted.signer_scheme == req.expected_signer_scheme
                && emitted.signer_key_commitment == req.expected_signer_key_commitment
        }
        (
            WalletSigningRequestView::ChainPqSignIntent(req),
            SignedIntentView::PqNativeMlDsa87(emitted),
        ) => {
            emitted.signer_scheme == req.expected_signer_scheme
                && emitted.signer_key_commitment == req.expected_signer_key_commitment
        }
        (WalletSigningRequestView::BaseEip712(_), SignedIntentView::PqNativeMlDsa87(_))
        | (WalletSigningRequestView::ChainPqSignIntent(_), SignedIntentView::EvmEip712(_)) => false,
    };
    if expected_frame != actual_frame || !signer_matches {
        return Err(WalletPortContractError::OutputConformanceFailed {
            check,
            reason: "emitted SignedIntentProduct altered unsigned intent frame or signer fields"
                .to_owned(),
        });
    }
    Ok(())
}

pub(super) async fn execute_port_case(
    deps: &WalletPortContractDeps,
    ready_call_deps: &WalletCallDeps,
    identifier: WalletIdentifier,
    case: &PreparedPortCase,
) -> Result<(), WalletPortContractError> {
    let check = case.check;
    let (inbound_ticket, expected_ticket) = match case.presence_ticket_bytes.as_deref() {
        Some(bytes) => (
            Some(materialize_ticket(check, bytes)?),
            Some(materialize_ticket(check, bytes)?),
        ),
        None => (None, None),
    };
    let expected_commit_receipt = inbound_ticket
        .as_ref()
        .map(|ticket| SingleUseCommitReceipt {
            form_descriptor: ticket.form_descriptor(),
            commit_mode: SingleUseCommitMode::OutputEmission,
        });
    let session_auth_token = match case.session_auth_bytes.as_deref() {
        Some(bytes) => Some(materialize_secret(
            check,
            bytes,
            case.forbidden_custody_secret,
        )?),
        None => None,
    };
    let input = WalletInput {
        operation: case.plan_params.operation(),
        session_binding: case.session_binding.clone(),
        signing_request: case.signing_request.clone(),
        signer_key_commitment: case.signer_key_commitment.clone(),
        pq_rotation_anchor: case.pq_rotation_anchor.clone(),
        presence_ticket: inbound_ticket,
        session_auth_token,
    };

    match check {
        WalletPortContractCheck::ActiveSessionInspection
        | WalletPortContractCheck::ExplicitNonceIntentSigning => {
            let decoded_req = match case.signing_request.as_ref() {
                Some(req) => Some(
                    req.decode_receipt(WalletSigningRequestReceiptParams {
                        accepted_form: req.form_descriptor(),
                    })
                    .map_err(|err| {
                        WalletPortContractError::FixtureConstructionFailed {
                            check,
                            reason: format!("input signing_request decode failed: {err}"),
                        }
                    })?,
                ),
                None => None,
            };
            let expected_forms = case.plan_params.expected_output_forms();
            let output = call_wallet(
                ready_call_deps,
                WalletCallParams {
                    identifier,
                    plan_params: case.plan_params.clone(),
                },
                WalletCallPayload {
                    execution_context: case.execution_context,
                    envelope: WalletInvocationEnvelope::Fresh(input),
                },
            )
            .await
            .map_err(|err| WalletPortContractError::ExpectedSuccessRefused {
                check,
                disposition: err.disposition(),
                failed_capability: err.failed_capability(),
                recovery_action: err.recovery_action(),
            })?;
            let _verified = output
                .verified_session
                .decode_receipt(WalletSessionBindingReceiptParams {
                    accepted_form: expected_forms.verified_session_form,
                })
                .map_err(|err| WalletPortContractError::OutputConformanceFailed {
                    check,
                    reason: format!("verified_session decode failed: {err}"),
                })?;
            if let Some(expected_intent_form) = expected_forms.emitted_signed_intent_form {
                let Some(ref signed_intent) = output.signed_intent else {
                    return Err(WalletPortContractError::OutputConformanceFailed {
                        check,
                        reason: "missing emitted SignedIntentProduct".to_owned(),
                    });
                };
                let signed_view = signed_intent
                    .decode_receipt(SignedIntentReceiptParams {
                        accepted_form: expected_intent_form,
                    })
                    .map_err(|err| WalletPortContractError::OutputConformanceFailed {
                        check,
                        reason: format!("signed_intent decode failed: {err}"),
                    })?;
                if let Some(ref req_view) = decoded_req {
                    verify_unsigned_frame_preserved(check, req_view, &signed_view)?;
                }
            } else if output.signed_intent.is_some() {
                return Err(WalletPortContractError::OutputConformanceFailed {
                    check,
                    reason: "InspectActiveSession unexpectedly emitted SignedIntentProduct"
                        .to_owned(),
                });
            }
            if output.presence_commit_receipt != expected_commit_receipt {
                return Err(WalletPortContractError::OutputConformanceFailed {
                    check,
                    reason: "presence_commit_receipt disagreed with OutputEmission expectation"
                        .to_owned(),
                });
            }
            Ok(())
        }
        WalletPortContractCheck::SigningOnlySecretIsolation
        | WalletPortContractCheck::NamespaceAndSchemeScoping
        | WalletPortContractCheck::AccessScopeAndReceiptGate
        | WalletPortContractCheck::ChainOrAccountMismatch
        | WalletPortContractCheck::UserPromptRejection
        | WalletPortContractCheck::PreEffectFaultTicketRecovery => {
            let port = match check {
                WalletPortContractCheck::SigningOnlySecretIsolation
                | WalletPortContractCheck::NamespaceAndSchemeScoping
                | WalletPortContractCheck::AccessScopeAndReceiptGate => {
                    Arc::clone(&deps.ready_member.port)
                }
                WalletPortContractCheck::ChainOrAccountMismatch => {
                    Arc::clone(&deps.chain_or_account_mismatch_port)
                }
                WalletPortContractCheck::UserPromptRejection => {
                    Arc::clone(&deps.user_rejection_port)
                }
                WalletPortContractCheck::PreEffectFaultTicketRecovery => {
                    Arc::clone(&deps.pre_effect_fault_port)
                }
                WalletPortContractCheck::ActiveSessionInspection
                | WalletPortContractCheck::ExplicitNonceIntentSigning => {
                    Arc::clone(&deps.ready_member.port)
                }
            };
            let result = port
                .invoke(
                    WalletPortParams {
                        plan_params: case.plan_params.clone(),
                    },
                    WalletPortPayload {
                        execution_context: case.execution_context,
                        envelope: WalletInvocationEnvelope::Fresh(input),
                    },
                )
                .await;
            let err = match result {
                Ok(output) => {
                    return Err(WalletPortContractError::ExpectedRefusalSucceeded {
                        check,
                        operation: output.operation,
                    });
                }
                Err(err) => err,
            };

            let (expected_disposition, expected_recovery_action, detail_ok) = match check {
                WalletPortContractCheck::SigningOnlySecretIsolation => (
                    WalletDisposition::ValueRefusal,
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    matches!(
                        err.refusal_detail(),
                        Some(WalletRefusalDetail::SecretIsolation { .. })
                    ),
                ),
                WalletPortContractCheck::NamespaceAndSchemeScoping => (
                    WalletDisposition::ValueRefusal,
                    WalletRecoveryAction::SelectConfiguredMember,
                    matches!(
                        err.refusal_detail(),
                        Some(
                            WalletRefusalDetail::NamespaceOrProtocol { .. }
                                | WalletRefusalDetail::ReceiptFormRefusal { .. }
                                | WalletRefusalDetail::SignerAuthority { .. }
                        )
                    ),
                ),
                WalletPortContractCheck::AccessScopeAndReceiptGate => (
                    WalletDisposition::ValueRefusal,
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    matches!(
                        err.refusal_detail(),
                        Some(
                            WalletRefusalDetail::DeclarationValidation { .. }
                                | WalletRefusalDetail::AccessScope { .. }
                                | WalletRefusalDetail::ReceiptFormRefusal { .. }
                        )
                    ),
                ),
                WalletPortContractCheck::ChainOrAccountMismatch => (
                    WalletDisposition::ValueRefusal,
                    WalletRecoveryAction::SwitchChainOrAccount,
                    matches!(
                        err.refusal_detail(),
                        Some(WalletRefusalDetail::ChainOrAccountMismatch { .. })
                    ),
                ),
                WalletPortContractCheck::UserPromptRejection => (
                    WalletDisposition::ValueRefusal,
                    WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
                    matches!(
                        err.refusal_detail(),
                        Some(WalletRefusalDetail::UserPromptRejected { .. })
                    ),
                ),
                WalletPortContractCheck::PreEffectFaultTicketRecovery => (
                    WalletDisposition::PreEffectFailure,
                    WalletRecoveryAction::InspectTransportOrReconcileKey,
                    err.has_member_source()
                        || matches!(
                            err.refusal_detail(),
                            Some(WalletRefusalDetail::DeclarationValidation { .. })
                        ),
                ),
                WalletPortContractCheck::ActiveSessionInspection
                | WalletPortContractCheck::ExplicitNonceIntentSigning => (
                    WalletDisposition::ValueRefusal,
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    false,
                ),
            };

            if err.disposition() != expected_disposition
                || err.recovery_action() != expected_recovery_action
            {
                return Err(WalletPortContractError::UnexpectedRefusalClassification {
                    check,
                    expected_disposition,
                    actual_disposition: err.disposition(),
                    expected_recovery_action,
                    actual_recovery_action: err.recovery_action(),
                });
            }
            if !detail_ok {
                return Err(WalletPortContractError::UnexpectedRefusalDetail {
                    check,
                    actual_refusal_summary: summarize_wallet_error_refusal(&err),
                });
            }
            verify_recovered_ticket(check, expected_ticket, err)
        }
    }
}
