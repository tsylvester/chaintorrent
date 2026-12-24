//! Explicit-`IntentNonce` unsigned-intent, signed-intent assembly, and transcript-extraction handlers for [`super::test_fixture::ReferenceTestChainFormsPort`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    DeploymentHashCardReceiptParams, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::deployment_identity::{
    ContentTermsProductReceiptParams, PaymentAssetIdReceiptParams, PrincipalIdReceiptParams,
    VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, ClaimVoucherView, EIP712_HASH_BYTES, IntentActionKind,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{PqKeyCommitmentReceiptParams, ReplayKeyingModeIdentifier};

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use crate::declaration::{
    ChainFormsDeclaration, ChainFormsOperationInputForms, ChainFormsOperationKind,
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptProduct, ChainIntentTranscriptView, ChainStatementTranscriptReceiptParams,
    EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, EvmIntentTranscriptView, PQ_QRVM_WORD_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES, PqIntentTranscriptView,
};
use crate::error::{ChainFormsInputSlot, ChainFormsSingleUseInput};
use crate::port::{
    EncodeUnsignedIntentTranscriptInvocationEnvelope, EncodeUnsignedIntentTranscriptOutput,
    EncodeUnsignedIntentTranscriptParams, EncodeUnsignedIntentTranscriptPayload,
    EncodeUnsignedIntentTranscriptReturn, IntentClaimVoucherAttachment,
    IntentContentTermsAttachment, IntentDeploymentAllocationAttachment, IntentHashCardAttachment,
    IntentPaymentAssetAttachment, IntentPqCommitmentAttachment, IntentReleaseSetAttachment,
    IntentSingleUseAttachments, IntentStatementTranscriptAttachment,
};

use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

fn extract_intent_single_use(
    attachments: IntentSingleUseAttachments,
) -> Vec<ChainFormsSingleUseInput> {
    let mut recovered = Vec::new();
    match attachments.deployment_allocation {
        IntentDeploymentAllocationAttachment::Absent => (),
        IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
            recovered.push(ChainFormsSingleUseInput::BoundaryWrapper(wrapper));
        }
    }
    match attachments.claim_voucher {
        IntentClaimVoucherAttachment::Absent => (),
        IntentClaimVoucherAttachment::ClaimVoucher(voucher) => {
            recovered.push(ChainFormsSingleUseInput::ClaimVoucher(voucher));
        }
    }
    recovered
}

impl ReferenceTestChainFormsPort {
    pub(super) fn handle_encode_unsigned_intent_transcript(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        let op = ChainFormsOperationKind::EncodeUnsignedIntentTranscript;
        let stage_key = payload.idempotency_key;
        let EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(boxed_input) = payload.envelope
        else {
            return Err(self.resume_error(op, stage_key));
        };
        let input = *boxed_input;
        if let TestPortFaultMode::MemberFailure(ref err) = self.fault {
            return Err(self.member_source_error(
                op,
                stage_key,
                err.clone(),
                extract_intent_single_use(input.single_use_attachments),
            ));
        }
        let inspection = match &input.single_use_attachments.deployment_allocation {
            IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
                ChainFormsSingleUseInspection::ReceiptWrapper(wrapper.form_descriptor())
            }
            IntentDeploymentAllocationAttachment::Absent => {
                ChainFormsSingleUseInspection::FoldDeclarationOnly
            }
        };
        if accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: ChainFormsDeclaration::for_identifier(self.member),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
                    params.input_forms,
                ),
                single_use_inspection: inspection,
            },
        )
        .is_err()
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::Caip2ChainId,
                extract_intent_single_use(input.single_use_attachments),
            ));
        }

        let bounds_invalid = input.expires_at_unix_seconds == 0
            || input.call_payload.len() < MIN_INTENT_CALL_PAYLOAD_BYTES
            || input.call_payload.len() > MAX_INTENT_CALL_PAYLOAD_BYTES
            || input.intent_nonce.replay_mode() != ReplayKeyingModeIdentifier::IntentCounter
            || input.caip2_chain_id.namespace() != self.member.caip2_namespace();
        if bounds_invalid && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::IntentCallPayload,
                extract_intent_single_use(input.single_use_attachments),
            ));
        }

        let p_form = self.member.principal_form();
        let target_ok = input
            .target_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: p_form,
            })
            .is_ok();
        let acting_ok = input
            .acting_identity
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: p_form,
            })
            .is_ok();
        if !target_ok && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::TargetContract,
                extract_intent_single_use(input.single_use_attachments),
            ));
        }
        if !acting_ok && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::ActingIdentity,
                extract_intent_single_use(input.single_use_attachments),
            ));
        }

        let attachments_ok = self.verify_intent_attachments(&params, &input);
        if !attachments_ok && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::DeploymentAllocation,
                extract_intent_single_use(input.single_use_attachments),
            ));
        }

        let seed = input
            .call_payload
            .first()
            .copied()
            .unwrap_or(0x31)
            .wrapping_add(u8::try_from(input.intent_nonce.counter() & 0xFF).unwrap_or(0));
        let fill = self.next_jitter_or(seed);
        let safe_expiry = input.expires_at_unix_seconds.max(1);
        let safe_payload = if input.call_payload.is_empty() {
            vec![0xAA]
        } else if input.call_payload.len() > MAX_INTENT_CALL_PAYLOAD_BYTES {
            input.call_payload[..MAX_INTENT_CALL_PAYLOAD_BYTES].to_vec()
        } else {
            input.call_payload
        };

        let transcript_form = self.member.intent_transcript_form();
        let view = match transcript_form {
            ChainIntentTranscriptFormDescriptor::EvmEip712 => {
                ChainIntentTranscriptView::EvmEip712(EvmIntentTranscriptView {
                    caip2_chain_id: input.caip2_chain_id,
                    target_contract: input.target_contract,
                    acting_identity: input.acting_identity,
                    action_kind: input.action_kind,
                    intent_nonce: input.intent_nonce,
                    expires_at_unix_seconds: safe_expiry,
                    call_payload: safe_payload,
                    eip712_domain_separator: [fill; EIP712_HASH_BYTES],
                    eip712_struct_hash: [fill; EIP712_HASH_BYTES],
                    eip712_signing_digest: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                    unsigned_txid: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                    canonical_unsigned_transcript_bytes: vec![
                        fill;
                        EVM_WORD_BYTES.saturating_mul(2)
                    ],
                })
            }
            ChainIntentTranscriptFormDescriptor::PqMlDsa87 => {
                ChainIntentTranscriptView::PqMlDsa87(PqIntentTranscriptView {
                    caip2_chain_id: input.caip2_chain_id,
                    target_contract: input.target_contract,
                    acting_identity: input.acting_identity,
                    action_kind: input.action_kind,
                    intent_nonce: input.intent_nonce,
                    expires_at_unix_seconds: safe_expiry,
                    call_payload: safe_payload,
                    unsigned_intent_digest: [fill; PQ_TRANSCRIPT_DIGEST_BYTES],
                    unsigned_txid: [fill; PQ_TRANSCRIPT_DIGEST_BYTES],
                    canonical_unsigned_transcript_bytes: vec![fill; PQ_QRVM_WORD_BYTES],
                })
            }
        };
        let intent_transcript =
            ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                form_descriptor: transcript_form,
                view,
            })
            .expect("reference unsigned intent transcript encodes cleanly");
        let returned_single_use_attachments =
            if matches!(self.fault, TestPortFaultMode::DropSingleUseAttachment) {
                IntentSingleUseAttachments {
                    deployment_allocation: IntentDeploymentAllocationAttachment::Absent,
                    claim_voucher: IntentClaimVoucherAttachment::Absent,
                }
            } else {
                input.single_use_attachments
            };
        Ok(EncodeUnsignedIntentTranscriptOutput {
            intent_transcript_form: transcript_form,
            word_layout: self.member.word_layout(),
            caip2_namespace: self.member.caip2_namespace(),
            intent_transcript,
            returned_single_use_attachments,
        })
    }

    fn verify_intent_attachments(
        &self,
        params: &EncodeUnsignedIntentTranscriptParams,
        input: &crate::port::EncodeUnsignedIntentTranscriptInput,
    ) -> bool {
        let att = &input.protocol_attachments;
        let admitted_release_set = match &att.release_compatibility_set {
            IntentReleaseSetAttachment::Unconstrained => None,
            IntentReleaseSetAttachment::AdmittedSet(set) => {
                if set
                    .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                        accepted_form: params.plan_params.release_compatibility_form,
                    })
                    .is_err()
                {
                    return false;
                }
                Some(set)
            }
        };
        if let IntentHashCardAttachment::HashCard(ref hc) = att.hash_card
            && hc
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc.form_descriptor(),
                    admitted_release_set,
                })
                .is_err()
        {
            return false;
        }
        if let IntentContentTermsAttachment::Terms(ref ct) = att.content_terms
            && ct
                .decode_receipt(ContentTermsProductReceiptParams {
                    accepted_form: ct.form_descriptor(),
                })
                .is_err()
        {
            return false;
        }
        if let IntentPaymentAssetAttachment::PaymentAsset(ref pa) = att.payment_asset
            && pa
                .decode_receipt(PaymentAssetIdReceiptParams {
                    accepted_form: pa.form_descriptor(),
                })
                .is_err()
        {
            return false;
        }
        if let IntentStatementTranscriptAttachment::Transcript(ref st) = att.statement_transcript
            && (st.form_descriptor().chain_forms_identifier() != self.member
                || st
                    .decode_receipt(ChainStatementTranscriptReceiptParams {
                        accepted_form: st.form_descriptor(),
                    })
                    .is_err())
        {
            return false;
        }
        if let IntentPqCommitmentAttachment::PqCommitment(ref pq) = att.pq_key_commitment
            && pq
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: pq.form_descriptor(),
                })
                .is_err()
        {
            return false;
        }
        match input.action_kind {
            IntentActionKind::RegisterDeployment => {
                let IntentDeploymentAllocationAttachment::SingleUseAllocation(ref wrapper) =
                    input.single_use_attachments.deployment_allocation
                else {
                    return false;
                };
                let raw = wrapper.expose_secret_bytes();
                if raw.len() != VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
                    || raw[0] != 1_u8
                    || raw[1..].iter().all(|&b| b == 0)
                {
                    return false;
                }
            }
            IntentActionKind::ClaimEscrow => {
                let IntentClaimVoucherAttachment::ClaimVoucher(ref voucher) =
                    input.single_use_attachments.claim_voucher
                else {
                    return false;
                };
                let Ok(voucher_view) = voucher.decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: self.member.claim_voucher_form(),
                }) else {
                    return false;
                };
                let voucher_chain_id = match voucher_view {
                    ClaimVoucherView::BaseDualSigned(v) => v.chain_id,
                    ClaimVoucherView::PqPureMlDsa87(v) => v.chain_id,
                };
                if voucher_chain_id != input.caip2_chain_id.chain_id() {
                    return false;
                }
            }
            IntentActionKind::BindHandshakeKey
            | IntentActionKind::RotatePqKeyCommitment
            | IntentActionKind::AdmitDevice
            | IntentActionKind::RescopeDevice
            | IntentActionKind::RevokeDevice
            | IntentActionKind::RegisterEnvelopeKeys
            | IntentActionKind::RequestGrants
            | IntentActionKind::WithdrawGrantRequests
            | IntentActionKind::Grant
            | IntentActionKind::Mint
            | IntentActionKind::Lock
            | IntentActionKind::Deliver
            | IntentActionKind::WithdrawLapsedLock
            | IntentActionKind::Replace
            | IntentActionKind::RegisterAsset
            | IntentActionKind::AddSidecar
            | IntentActionKind::RegisterParameterSet
            | IntentActionKind::RetireParameterSet
            | IntentActionKind::RegisterEscrow
            | IntentActionKind::TransferAuthority
            | IntentActionKind::RotateSourceKey
            | IntentActionKind::RevokeSourceKey
            | IntentActionKind::RotateVerifierKey
            | IntentActionKind::RevokeVerifierKey => (),
        }
        true
    }
}
