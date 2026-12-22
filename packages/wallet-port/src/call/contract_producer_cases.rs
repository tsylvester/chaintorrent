//! Single-case execution, unsigned-intent transcript verification, and seeded producer-contract case builders for [`super::contract_producer`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUsePayloadKind,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentReceiptParams, SignedIntentView, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    AssembleSignedIntentParams, WalletIdentifier, WalletInput, WalletMemberDeclaration,
    WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionBindingReceiptParams, WalletSessionFormDescriptor,
    WalletSigningRequest, WalletSigningRequestReceiptParams, WalletSigningRequestView,
    build_wallet_execution_context,
};
use crate::port::WalletInvocationEnvelope;

use super::contract_active_session::{
    PinnedActiveSession, build_aligned_handshake_commitment, build_pinned_plan_params,
    select_pinned_action_and_contract,
};
use super::contract_fixtures::{
    build_scoped_plan_params, materialize_presence_ticket_bytes, materialize_session_auth_bytes,
    synthesize_scoped_handshake_commitment, synthesize_scoped_pq_anchor, synthesize_scoped_session,
    synthesize_scoped_signing_request,
};
use super::contract_types::derive_case_seed;
use super::dispatch::call_wallet;
use super::interface::{WalletCallDeps, WalletCallParams, WalletCallPayload};
use super::interface_contract::{
    WalletProducerContractCheck, WalletProducerContractError, WalletProducerRegressionCase,
};

fn verify_unsigned_fields_and_frame(
    check: WalletProducerContractCheck,
    request_view: &WalletSigningRequestView,
    signed_view: &SignedIntentView,
) -> Result<(), WalletProducerContractError> {
    let expected_nonce = request_view.intent_nonce();
    let actual_nonce = signed_view.intent_nonce();
    let sig_len = signature_byte_bounds_for_scheme(request_view.expected_signer_scheme()).min_bytes;
    let reference_intent = request_view
        .assemble_signed_intent(AssembleSignedIntentParams {
            signature_bytes: vec![0xA5_u8; sig_len],
        })
        .map_err(|err| WalletProducerContractError::SeedGenerationFailed {
            check,
            reason: format!("reference signed intent assembly failed: {err}"),
        })?;
    let reference_view = reference_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: reference_intent.form_descriptor(),
        })
        .map_err(
            |err| WalletProducerContractError::SignedIntentConformanceFailed {
                check,
                error: Box::new(err),
            },
        )?;
    let expected_frame = reference_view.encode_unsigned_frame().map_err(|err| {
        WalletProducerContractError::SignedIntentConformanceFailed {
            check,
            error: Box::new(err),
        }
    })?;
    let actual_frame = signed_view.encode_unsigned_frame().map_err(|err| {
        WalletProducerContractError::SignedIntentConformanceFailed {
            check,
            error: Box::new(err),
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
        return Err(WalletProducerContractError::UnsignedFieldsAltered {
            check: WalletProducerContractCheck::UnsignedIntentTranscriptInvariance,
            expected_nonce,
            actual_nonce,
        });
    }
    Ok(())
}

pub(super) async fn run_single_producer_case(
    call_deps: &WalletCallDeps,
    identifier: WalletIdentifier,
    case: &WalletProducerRegressionCase,
) -> Result<(), WalletProducerContractError> {
    let check = case.check;
    let presence_ticket = match case.presence_ticket_bytes.as_deref() {
        Some(bytes) => Some(materialize_presence_ticket_bytes(bytes).map_err(|reason| {
            WalletProducerContractError::SeedGenerationFailed { check, reason }
        })?),
        None => None,
    };
    let expected_commit_receipt = presence_ticket
        .as_ref()
        .map(|ticket| SingleUseCommitReceipt {
            form_descriptor: ticket.form_descriptor(),
            commit_mode: SingleUseCommitMode::OutputEmission,
        });
    let session_auth_token = match case.session_auth_bytes.as_deref() {
        Some(bytes) => Some(materialize_session_auth_bytes(bytes).map_err(|reason| {
            WalletProducerContractError::SeedGenerationFailed { check, reason }
        })?),
        None => None,
    };

    let decoded_request_view = match case.signing_request.as_ref() {
        Some(req) => Some(
            req.decode_receipt(WalletSigningRequestReceiptParams {
                accepted_form: req.form_descriptor(),
            })
            .map_err(|err| WalletProducerContractError::SeedGenerationFailed {
                check,
                reason: format!("input signing_request failed decode_receipt: {err}"),
            })?,
        ),
        None => None,
    };

    let expected_forms = case.plan_params.expected_output_forms();
    let payload = WalletCallPayload {
        execution_context: case.execution_context,
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: case.plan_params.operation(),
            session_binding: case.session_binding.clone(),
            signing_request: case.signing_request.clone(),
            signer_key_commitment: case.signer_key_commitment.clone(),
            pq_rotation_anchor: case.pq_rotation_anchor.clone(),
            presence_ticket,
            session_auth_token,
        }),
    };
    let output = call_wallet(
        call_deps,
        WalletCallParams {
            identifier,
            plan_params: case.plan_params.clone(),
        },
        payload,
    )
    .await
    .map_err(|err| WalletProducerContractError::AcceptedCallRefused {
        check,
        disposition: err.disposition(),
        failed_capability: err.failed_capability(),
    })?;

    let actual_forms = output.output_forms();
    if actual_forms != expected_forms {
        return Err(WalletProducerContractError::OutputFormMismatch {
            check,
            expected_forms: Box::new(expected_forms),
            actual_forms: Box::new(actual_forms),
        });
    }
    let _verified_session = output
        .verified_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: expected_forms.verified_session_form,
        })
        .map_err(
            |err| WalletProducerContractError::VerifiedSessionConformanceFailed {
                check,
                error: Box::new(err),
            },
        )?;

    if let Some(expected_intent_form) = expected_forms.emitted_signed_intent_form {
        let Some(signed_intent) = output.signed_intent.as_ref() else {
            return Err(WalletProducerContractError::OutputFormMismatch {
                check,
                expected_forms: Box::new(expected_forms),
                actual_forms: Box::new(actual_forms),
            });
        };
        let signed_view = signed_intent
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: expected_intent_form,
            })
            .map_err(
                |err| WalletProducerContractError::SignedIntentConformanceFailed {
                    check,
                    error: Box::new(err),
                },
            )?;
        if let Some(ref req_view) = decoded_request_view {
            verify_unsigned_fields_and_frame(check, req_view, &signed_view)?;
        }
    }

    if output.presence_commit_receipt != expected_commit_receipt {
        return Err(WalletProducerContractError::PresenceCommitReceiptMismatch {
            check: WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
            expected: expected_commit_receipt,
            actual: output.presence_commit_receipt,
        });
    }
    Ok(())
}

pub(super) fn select_pq_anchor_form(
    declaration: &WalletMemberDeclaration,
    requirement: WalletPqAnchorRequirement,
    case_index: u32,
) -> Option<PqKeyCommitmentFormDescriptor> {
    let accepted: Vec<PqKeyCommitmentFormDescriptor> = declaration
        .accepted_pq_anchor_forms()
        .iter()
        .copied()
        .filter(|&form| requirement.admits_form(Some(form)))
        .collect();
    if accepted.is_empty() {
        return None;
    }
    match requirement {
        WalletPqAnchorRequirement::NotRequired => {
            let parity = case_index.checked_rem(2_u32).unwrap_or(0_u32);
            if parity == 0_u32 {
                None
            } else {
                let idx = usize::try_from(case_index.checked_div(2_u32).unwrap_or(0_u32))
                    .unwrap_or(0_usize)
                    .checked_rem(accepted.len())
                    .unwrap_or(0_usize);
                Some(accepted[idx])
            }
        }
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
        | WalletPqAnchorRequirement::RotationGuardedMlDsa87 => {
            let idx = usize::try_from(case_index)
                .unwrap_or(0_usize)
                .checked_rem(accepted.len())
                .unwrap_or(0_usize);
            Some(accepted[idx])
        }
    }
}

pub(super) fn build_seeded_producer_case(
    declaration: &WalletMemberDeclaration,
    session_form: WalletSessionFormDescriptor,
    pinned_active: Option<&PinnedActiveSession>,
    operation: WalletOperationKind,
    base_seed: [u8; 32],
    case_index: u32,
) -> Result<WalletProducerRegressionCase, WalletProducerContractError> {
    let admits_public_ticket = declaration
        .accepted_presence_ticket_payload_kinds()
        .contains(&SingleUsePayloadKind::Public);
    let include_ticket =
        admits_public_ticket && case_index.checked_rem(2_u32).unwrap_or(0_u32) == 1_u32;
    let presence_ticket_policy = if include_ticket {
        WalletPresenceTicketPolicy::MandatoryConfirmation
    } else {
        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce
    };
    let check = match (operation, include_ticket) {
        (
            WalletOperationKind::InspectActiveSession
            | WalletOperationKind::SignExplicitNonceIntent,
            true,
        ) => WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
        (WalletOperationKind::InspectActiveSession, false) => {
            WalletProducerContractCheck::InspectActiveSessionOutput
        }
        (WalletOperationKind::SignExplicitNonceIntent, false) => {
            WalletProducerContractCheck::SignExplicitNonceIntentOutput
        }
    };
    let include_auth = declaration.session_auth_policy()
        == WalletSessionAuthPolicy::MemoryOnlyVerificationToken
        && case_index.checked_rem(2_u32).unwrap_or(0_u32) == 1_u32;
    let session_auth_policy = declaration.session_auth_policy();

    let (plan_params, account, contract, action, scheme, session_binding, sampled_commitment) =
        match pinned_active {
            Some(pinned) => {
                let plan_params = build_pinned_plan_params(
                    pinned,
                    operation,
                    presence_ticket_policy,
                    session_auth_policy,
                    declaration.call_bounds(),
                )
                .map_err(|reason| {
                    WalletProducerContractError::SeedGenerationFailed { check, reason }
                })?;
                let (action, contract) =
                    select_pinned_action_and_contract(pinned, case_index).map_err(|reason| {
                        WalletProducerContractError::SeedGenerationFailed { check, reason }
                    })?;
                (
                    plan_params,
                    pinned.view.active_account.clone(),
                    contract,
                    action,
                    pinned.view.signer_scheme,
                    pinned.session_binding.clone(),
                    pinned.view.signer_key_commitment,
                )
            }
            None => {
                let (plan_params, account, contract, action, scheme) = build_scoped_plan_params(
                    declaration,
                    session_form,
                    operation,
                    presence_ticket_policy,
                    session_auth_policy,
                    declaration.call_bounds(),
                )
                .map_err(|reason| WalletProducerContractError::SeedGenerationFailed {
                    check,
                    reason,
                })?;
                let sess_seed = derive_case_seed(base_seed, 0x11_u8, case_index);
                let (session_binding, sampled_commitment) =
                    synthesize_scoped_session(sess_seed, session_form, &account, scheme).map_err(
                        |reason| WalletProducerContractError::SeedGenerationFailed {
                            check,
                            reason,
                        },
                    )?;
                (
                    plan_params,
                    account,
                    contract,
                    action,
                    scheme,
                    session_binding,
                    sampled_commitment,
                )
            }
        };

    let signing_request: Option<WalletSigningRequest> = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => {
            let req_seed = derive_case_seed(base_seed, 0x22_u8, case_index);
            let req_form = session_form.compatible_signing_request_form();
            Some(
                synthesize_scoped_signing_request(
                    req_seed,
                    req_form,
                    &account,
                    &contract,
                    action,
                    scheme,
                    sampled_commitment,
                )
                .map_err(|reason| {
                    WalletProducerContractError::SeedGenerationFailed { check, reason }
                })?,
            )
        }
    };

    let accepted_hc: Vec<HandshakeKeyCommitmentFormDescriptor> = declaration
        .accepted_signer_commitment_forms()
        .iter()
        .copied()
        .filter(|&form| form.admits_scheme(scheme))
        .collect();
    let signer_key_commitment = if accepted_hc.is_empty()
        || case_index.checked_rem(2_u32).unwrap_or(0_u32) == 0_u32
    {
        None
    } else {
        let hc_idx = usize::try_from(case_index.checked_div(2_u32).unwrap_or(0_u32))
            .unwrap_or(0_usize)
            .checked_rem(accepted_hc.len())
            .unwrap_or(0_usize);
        if pinned_active.is_some() {
            Some(
                build_aligned_handshake_commitment(accepted_hc[hc_idx], scheme, sampled_commitment)
                    .map_err(|reason| WalletProducerContractError::SeedGenerationFailed {
                        check,
                        reason,
                    })?,
            )
        } else {
            let hc_seed = derive_case_seed(base_seed, 0x33_u8, case_index);
            synthesize_scoped_handshake_commitment(
                hc_seed,
                accepted_hc[hc_idx],
                scheme,
                Some(sampled_commitment),
            )
            .map_err(|reason| WalletProducerContractError::SeedGenerationFailed { check, reason })?
        }
    };

    let pq_rotation_anchor =
        match select_pq_anchor_form(declaration, plan_params.pq_anchor_requirement(), case_index) {
            Some(pq_form) => {
                let pq_seed = derive_case_seed(base_seed, 0x44_u8, case_index);
                Some(
                    synthesize_scoped_pq_anchor(pq_seed, pq_form).map_err(|reason| {
                        WalletProducerContractError::SeedGenerationFailed { check, reason }
                    })?,
                )
            }
            None => None,
        };

    let presence_ticket_bytes = include_ticket.then(|| {
        let salt = u8::try_from(case_index.checked_rem(251_u32).unwrap_or(0_u32))
            .unwrap_or(1_u8)
            .saturating_add(1_u8);
        vec![salt; 16]
    });
    let session_auth_bytes = include_auth.then(|| {
        let salt = u8::try_from(case_index.checked_rem(241_u32).unwrap_or(0_u32))
            .unwrap_or(1_u8)
            .saturating_add(7_u8);
        vec![salt; 16]
    });

    Ok(WalletProducerRegressionCase {
        check,
        plan_params,
        execution_context: build_wallet_execution_context(Default::default()),
        session_binding,
        signing_request,
        signer_key_commitment,
        pq_rotation_anchor,
        presence_ticket_bytes,
        session_auth_bytes,
    })
}
