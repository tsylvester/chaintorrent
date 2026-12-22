//! Full-slot receipt decoding and cross-slot verification, synthetic oversized RPC response ceiling helper, deterministic non-zero signature synthesis, and audit recording helpers for [`super::substitute_invoke`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, IntentActionKind, IntentNonce, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountId, MAX_WALLET_RPC_RESPONSE_CEILING_BYTES, WalletDeclarationError, WalletInput,
    WalletInputForms, WalletInputSlot, WalletMemberDeclaration, WalletOperationKind,
    WalletSessionBindingReceiptParams, WalletSessionBindingView, WalletSigningRequestReceiptParams,
    WalletSigningRequestView, WalletStagePlanParams,
};
use crate::error::{
    LiveWalletRefusalDetail, WalletAccessScopeRefusal, WalletRecoveryAction, WalletRefusedSlot,
};

use super::interface::{
    MAX_WALLET_SUBSTITUTE_RECORDED_CALLS, WALLET_SUBSTITUTE_SIGNATURE_DOMAIN_TAG,
    WalletPortSubstituteInnerState, WalletSubstituteCallOutcome, WalletSubstituteRecordedCall,
};

pub(super) struct DecodedInputSlots {
    pub(super) session_view: WalletSessionBindingView,
    pub(super) request_view: Option<WalletSigningRequestView>,
}

pub(super) struct CallAuditMeta {
    pub(super) operation: WalletOperationKind,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) target_chain_id: Caip2ChainId,
    pub(super) expected_signer_account: Caip10AccountId,
    pub(super) intent_nonce: Option<IntentNonce>,
    pub(super) action_kind: Option<IntentActionKind>,
    pub(super) signer_scheme: Option<SignatureSchemeId>,
    pub(super) had_presence_ticket: bool,
    pub(super) presence_ticket_committed: bool,
    pub(super) outcome: WalletSubstituteCallOutcome,
}

pub(super) fn record_call(state: &mut WalletPortSubstituteInnerState, meta: CallAuditMeta) {
    state.total_calls = state.total_calls.saturating_add(1_u64);
    let call_sequence = state.total_calls;
    if state.recorded_calls.len() < MAX_WALLET_SUBSTITUTE_RECORDED_CALLS {
        state.recorded_calls.push(WalletSubstituteRecordedCall {
            call_sequence,
            operation: meta.operation,
            execution_key: meta.execution_key,
            input_fingerprint: meta.input_fingerprint,
            target_chain_id: meta.target_chain_id,
            expected_signer_account: meta.expected_signer_account,
            intent_nonce: meta.intent_nonce,
            action_kind: meta.action_kind,
            signer_scheme: meta.signer_scheme,
            had_presence_ticket: meta.had_presence_ticket,
            presence_ticket_committed: meta.presence_ticket_committed,
            outcome: meta.outcome,
        });
    } else {
        state.history_truncated = true;
    }
}

pub(super) fn decode_and_check_cross_slots(
    declaration: &WalletMemberDeclaration,
    plan_params: &WalletStagePlanParams,
    input: &WalletInput,
    input_forms: WalletInputForms,
) -> Result<DecodedInputSlots, (WalletRecoveryAction, LiveWalletRefusalDetail)> {
    let session_view = input
        .session_binding
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: plan_params.expected_session_form(),
        })
        .map_err(|err| {
            (
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::DeclarationValidation {
                    error: Box::new(err),
                },
            )
        })?;

    let request_view = match (
        &input.signing_request,
        plan_params.expected_signing_request_form(),
    ) {
        (Some(req), Some(accepted_form)) => Some(
            req.decode_receipt(WalletSigningRequestReceiptParams { accepted_form })
                .map_err(|err| {
                    (
                        WalletRecoveryAction::CorrectRequestOrAccessScope,
                        LiveWalletRefusalDetail::DeclarationValidation {
                            error: Box::new(err),
                        },
                    )
                })?,
        ),
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err((
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::ReceiptFormRefusal {
                    refused_slot: WalletRefusedSlot::Input {
                        slot: WalletInputSlot::SigningRequest,
                    },
                },
            ));
        }
    };

    let signer_hc_view = match &input.signer_key_commitment {
        Some(hc) => Some(
            hc.decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: hc.form_descriptor(),
            })
            .map_err(|err| {
                (
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    LiveWalletRefusalDetail::DeclarationValidation {
                        error: Box::new(WalletDeclarationError::KeyCommitment(err)),
                    },
                )
            })?,
        ),
        None => None,
    };

    if let Some(ref pq_anchor) = input.pq_rotation_anchor {
        let _pq_view = pq_anchor
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: pq_anchor.form_descriptor(),
            })
            .map_err(|err| {
                (
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    LiveWalletRefusalDetail::DeclarationValidation {
                        error: Box::new(WalletDeclarationError::KeyCommitment(err)),
                    },
                )
            })?;
    }

    if let Some(ref ticket) = input.presence_ticket {
        let _ticket_bytes = ticket
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: ticket.form_descriptor(),
            })
            .map_err(|err| {
                (
                    WalletRecoveryAction::CorrectRequestOrAccessScope,
                    LiveWalletRefusalDetail::DeclarationValidation {
                        error: Box::new(WalletDeclarationError::SingleUseWrapper(err)),
                    },
                )
            })?;
    }

    let first_action = request_view.as_ref().map_or_else(
        || {
            plan_params
                .allowed_actions()
                .iter()
                .next()
                .copied()
                .unwrap_or(IntentActionKind::Lock)
        },
        WalletSigningRequestView::action_kind,
    );

    if session_view.active_chain_id != *plan_params.target_chain_id()
        || session_view.active_account != *plan_params.expected_signer_account()
    {
        return Err((
            WalletRecoveryAction::SwitchChainOrAccount,
            LiveWalletRefusalDetail::ChainOrAccountMismatch {
                expected_chain_id: Box::new(plan_params.target_chain_id().clone()),
                actual_chain_id: Box::new(session_view.active_chain_id),
                expected_account: Box::new(plan_params.expected_signer_account().clone()),
                actual_account: Box::new(session_view.active_account),
            },
        ));
    }

    if !declaration
        .supported_signing_schemes()
        .contains(&session_view.signer_scheme)
        || !plan_params
            .allowed_signing_schemes()
            .contains(&session_view.signer_scheme)
    {
        return Err((
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SignerAuthority {
                action_kind: first_action,
                actual_scheme: session_view.signer_scheme,
                pq_anchor_form: input_forms.pq_rotation_anchor_form,
                signer_commitment_form: input_forms.signer_commitment_form,
            },
        ));
    }

    if let Some(ref req_view) = request_view {
        let req_chain = req_view.caip2_chain_id();
        if req_chain != session_view.active_chain_id
            || *req_view.expected_signer_account() != session_view.active_account
        {
            return Err((
                WalletRecoveryAction::SwitchChainOrAccount,
                LiveWalletRefusalDetail::ChainOrAccountMismatch {
                    expected_chain_id: Box::new(session_view.active_chain_id),
                    actual_chain_id: Box::new(req_chain),
                    expected_account: Box::new(session_view.active_account),
                    actual_account: Box::new(req_view.expected_signer_account().clone()),
                },
            ));
        }
        let target_contract = req_view.target_contract_principal().map_err(|err| {
            (
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::DeclarationValidation {
                    error: Box::new(WalletDeclarationError::DeploymentIdentity(err)),
                },
            )
        })?;
        if !plan_params
            .allowed_target_contracts()
            .contains(&target_contract)
            || !declaration
                .access_scope()
                .admits_target_contract(&target_contract)
        {
            return Err((
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::AccessScope {
                    violation: WalletAccessScopeRefusal::TargetContract {
                        target_contract: Box::new(target_contract),
                        expected_principal_form: plan_params
                            .expected_signing_protocol()
                            .principal_form(),
                    },
                },
            ));
        }
        let action_kind = req_view.action_kind();
        if !plan_params.allowed_actions().contains(&action_kind)
            || !declaration.access_scope().admits_action(action_kind)
        {
            return Err((
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::AccessScope {
                    violation: WalletAccessScopeRefusal::Action { action_kind },
                },
            ));
        }
        let req_scheme = req_view.expected_signer_scheme();
        if req_scheme != session_view.signer_scheme
            || !plan_params.allowed_signing_schemes().contains(&req_scheme)
            || !declaration
                .supported_signing_schemes()
                .contains(&req_scheme)
            || req_view.expected_signer_key_commitment() != &session_view.signer_key_commitment
        {
            return Err((
                WalletRecoveryAction::CorrectRequestOrAccessScope,
                LiveWalletRefusalDetail::SignerAuthority {
                    action_kind,
                    actual_scheme: req_scheme,
                    pq_anchor_form: input_forms.pq_rotation_anchor_form,
                    signer_commitment_form: input_forms.signer_commitment_form,
                },
            ));
        }
    }

    if let Some(ref hc_view) = signer_hc_view
        && (hc_view.scheme_id != session_view.signer_scheme
            || hc_view.commitment != session_view.signer_key_commitment)
    {
        return Err((
            WalletRecoveryAction::CorrectRequestOrAccessScope,
            LiveWalletRefusalDetail::SignerAuthority {
                action_kind: first_action,
                actual_scheme: hc_view.scheme_id,
                pq_anchor_form: input_forms.pq_rotation_anchor_form,
                signer_commitment_form: input_forms.signer_commitment_form,
            },
        ));
    }

    Ok(DecodedInputSlots {
        session_view,
        request_view,
    })
}

pub(super) fn trigger_rpc_response_ceiling_error(
    plan_params: &WalletStagePlanParams,
) -> WalletDeclarationError {
    let bounds = plan_params.call_bounds();
    let max_bytes = usize::try_from(bounds.max_rpc_response_bytes()).unwrap_or(0_usize);
    let ceiling_cap =
        usize::try_from(MAX_WALLET_RPC_RESPONSE_CEILING_BYTES).unwrap_or(65_536_usize);
    let oversized_len = match (
        max_bytes.checked_add(1_usize),
        ceiling_cap.checked_add(1_usize),
    ) {
        (Some(next_max), Some(next_cap)) => next_max.min(next_cap),
        (Some(next_max), None) => next_max,
        (None, Some(next_cap)) => next_cap,
        (None, None) => ceiling_cap,
    };
    let synthetic = vec![0x5A_u8; oversized_len];
    match bounds.admit_raw_rpc_response_bytes(&synthetic) {
        Err(err) => err,
        Ok(_) => WalletDeclarationError::WalletRpcResponseExceedsCeiling {
            ceiling_bytes: bounds.max_rpc_response_bytes(),
            actual_bytes: oversized_len,
        },
    }
}

fn mix_u64(state: u64, byte: u8) -> u64 {
    state
        .wrapping_mul(0x0000_0100_0000_01B3_u64)
        .wrapping_add(u64::from(byte))
        .rotate_left(7)
}

fn absorb_slice(mut acc: [u64; 4], bytes: &[u8]) -> [u64; 4] {
    for (idx, &byte) in bytes.iter().enumerate() {
        let lane = idx.checked_rem(4_usize).unwrap_or(0_usize);
        acc[lane] = mix_u64(acc[lane], byte);
    }
    acc
}

pub(super) fn synthesize_substitute_signature(
    signature_seed: [u8; 32],
    request_view: &WalletSigningRequestView,
) -> Vec<u8> {
    let sig_len = signature_byte_bounds_for_scheme(request_view.expected_signer_scheme()).min_bytes;
    let mut acc: [u64; 4] = [
        0xCBF2_9CE4_8422_2325_u64,
        0x8422_2325_CBF2_9CE4_u64,
        0x9E37_79B9_7F4A_7C15_u64,
        0xBF58_476D_1CE4_E5B9_u64,
    ];
    acc = absorb_slice(acc, WALLET_SUBSTITUTE_SIGNATURE_DOMAIN_TAG);
    acc = absorb_slice(acc, &signature_seed);
    acc = absorb_slice(acc, &[request_view.form_descriptor().wire_code()]);
    acc = absorb_slice(acc, request_view.expected_signer_scheme().name().as_bytes());
    acc = absorb_slice(acc, request_view.expected_signer_key_commitment());
    acc = absorb_slice(acc, &request_view.intent_nonce().counter().to_be_bytes());
    acc = absorb_slice(acc, &request_view.expires_at_unix_seconds().to_be_bytes());
    acc = absorb_slice(acc, request_view.action_kind().name().as_bytes());
    match request_view {
        WalletSigningRequestView::BaseEip712(v) => {
            acc = absorb_slice(acc, &v.chain_id.chain_id().to_be_bytes());
            acc = absorb_slice(acc, &v.target_contract);
            acc = absorb_slice(acc, &v.acting_identity);
            acc = absorb_slice(acc, &v.eip712_domain_separator);
            acc = absorb_slice(acc, &v.eip712_struct_hash);
            acc = absorb_slice(acc, &v.call_payload);
        }
        WalletSigningRequestView::ChainPqSignIntent(v) => {
            acc = absorb_slice(acc, &v.chain_id.chain_id().to_be_bytes());
            acc = absorb_slice(acc, &v.target_contract);
            acc = absorb_slice(acc, &v.acting_identity);
            acc = absorb_slice(acc, &v.unsigned_intent_digest);
            acc = absorb_slice(acc, &v.call_payload);
        }
    }

    let mut out = Vec::with_capacity(sig_len);
    let mut counter: u64 = 0_u64;
    while out.len() < sig_len {
        let ctr_bytes = counter.to_be_bytes();
        let block = absorb_slice(acc, &ctr_bytes);
        for word in block {
            for byte in word.to_be_bytes() {
                if out.len() < sig_len {
                    out.push(byte);
                }
            }
        }
        counter = counter.wrapping_add(1_u64);
    }
    if out.iter().all(|&b| b == 0_u8)
        && let Some(first) = out.first_mut()
    {
        *first = 0xA5_u8;
    }
    out
}
