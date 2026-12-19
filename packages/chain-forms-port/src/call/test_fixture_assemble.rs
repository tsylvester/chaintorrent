//! Signed-intent assembly handler for [`super::test_fixture::ReferenceTestChainFormsPort`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentView, PqSignedIntentView, SignedIntentConstructorParams, SignedIntentProduct,
    SignedIntentView, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use crate::declaration::{
    ChainFormsDeclaration, ChainFormsOperationInputForms, ChainFormsOperationKind,
    ChainIntentTranscriptReceiptParams, ChainIntentTranscriptView,
};
use crate::error::ChainFormsInputSlot;
use crate::port::{
    AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentOutput, AssembleSignedIntentParams,
    AssembleSignedIntentPayload, AssembleSignedIntentReturn, IntentSignerKeyCommitmentInput,
};

use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

impl ReferenceTestChainFormsPort {
    pub(super) fn handle_assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        let op = ChainFormsOperationKind::AssembleSignedIntent;
        let stage_key = payload.idempotency_key;
        let AssembleSignedIntentInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(self.resume_error(op, stage_key));
        };
        if let TestPortFaultMode::MemberFailure(ref err) = self.fault {
            return Err(self.member_source_error(op, stage_key, err.clone(), Vec::new()));
        }
        if accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: ChainFormsDeclaration::for_identifier(self.member),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::AssembleSignedIntent(
                    params.input_forms,
                ),
                single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .is_err()
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::UnsignedIntentTranscript,
                Vec::new(),
            ));
        }

        let Ok(tr_view) =
            input
                .intent_transcript
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: self.member.intent_transcript_form(),
                })
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::UnsignedIntentTranscript,
                Vec::new(),
            ));
        };

        let signer_commit_bytes = match &input.signer_key_commitment {
            IntentSignerKeyCommitmentInput::Handshake(hk) => {
                match hk.decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: hk.form_descriptor(),
                }) {
                    Ok(v) if v.scheme_id == input.signer_scheme => v.commitment,
                    Ok(_) | Err(_) => {
                        return Err(self.value_refusal_with_recovery(
                            op,
                            stage_key,
                            ChainFormsInputSlot::SignerKeyCommitment,
                            Vec::new(),
                        ));
                    }
                }
            }
            IntentSignerKeyCommitmentInput::PqAnchor(pq) => {
                match pq.decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: pq.form_descriptor(),
                }) {
                    Ok(PqKeyCommitmentView::InitialAnchor(v))
                        if v.scheme_id == input.signer_scheme =>
                    {
                        v.commitment
                    }
                    Ok(PqKeyCommitmentView::RotationGuarded(v))
                        if v.scheme_id == input.signer_scheme =>
                    {
                        v.new_commitment
                    }
                    Ok(_) | Err(_) => {
                        return Err(self.value_refusal_with_recovery(
                            op,
                            stage_key,
                            ChainFormsInputSlot::SignerKeyCommitment,
                            Vec::new(),
                        ));
                    }
                }
            }
        };

        let bounds = signature_byte_bounds_for_scheme(input.signer_scheme);
        let sig_invalid = !(bounds.min_bytes..=bounds.max_bytes)
            .contains(&input.signature_bytes.len())
            || input.signature_bytes.iter().all(|&b| b == 0);
        if sig_invalid && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::IntentSignature,
                Vec::new(),
            ));
        }
        let safe_sig = if sig_invalid {
            vec![0x77; bounds.min_bytes]
        } else {
            input.signature_bytes
        };

        let signed_form = self.member.signed_intent_form();
        let (caip2_chain_id, intent_nonce, signed_view) = match tr_view {
            ChainIntentTranscriptView::EvmEip712(evm) => {
                if evm.action_kind != params.input_forms.action_kind {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::UnsignedIntentTranscript,
                        Vec::new(),
                    ));
                }
                let PrincipalIdView::EvmBytes20(t_v) = evm
                    .target_contract
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
                    })
                    .expect("EVM target principal decodes")
                else {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::TargetContract,
                        Vec::new(),
                    ));
                };
                let PrincipalIdView::EvmBytes20(a_v) = evm
                    .acting_identity
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
                    })
                    .expect("EVM acting principal decodes")
                else {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::ActingIdentity,
                        Vec::new(),
                    ));
                };
                let mut domain_sep = evm.eip712_domain_separator;
                if matches!(self.fault, TestPortFaultMode::NonDeterministicOutput) {
                    domain_sep[0] = self.next_jitter_or(domain_sep[0]);
                }
                let chain_id = evm.caip2_chain_id.chain_id();
                (
                    evm.caip2_chain_id,
                    evm.intent_nonce,
                    SignedIntentView::EvmEip712(EvmSignedIntentView {
                        chain_id,
                        target_contract: t_v.bytes,
                        acting_identity: a_v.bytes,
                        action_kind: evm.action_kind,
                        intent_nonce: evm.intent_nonce,
                        expires_at_unix_seconds: evm.expires_at_unix_seconds,
                        eip712_domain_separator: domain_sep,
                        eip712_struct_hash: evm.eip712_struct_hash,
                        call_payload: evm.call_payload,
                        signer_scheme: input.signer_scheme,
                        signer_key_commitment: signer_commit_bytes,
                        signature_bytes: safe_sig,
                    }),
                )
            }
            ChainIntentTranscriptView::PqMlDsa87(pq) => {
                if pq.action_kind != params.input_forms.action_kind {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::UnsignedIntentTranscript,
                        Vec::new(),
                    ));
                }
                let PrincipalIdView::ProtocolBytes64(t_v) = pq
                    .target_contract
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    })
                    .expect("PQ target principal decodes")
                else {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::TargetContract,
                        Vec::new(),
                    ));
                };
                let PrincipalIdView::ProtocolBytes64(a_v) = pq
                    .acting_identity
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    })
                    .expect("PQ acting principal decodes")
                else {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::ActingIdentity,
                        Vec::new(),
                    ));
                };
                let mut digest = pq.unsigned_intent_digest;
                if matches!(self.fault, TestPortFaultMode::NonDeterministicOutput) {
                    digest[0] = self.next_jitter_or(digest[0]);
                }
                let chain_id = pq.caip2_chain_id.chain_id();
                (
                    pq.caip2_chain_id,
                    pq.intent_nonce,
                    SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                        chain_id,
                        target_contract: t_v.bytes,
                        acting_identity: a_v.bytes,
                        action_kind: pq.action_kind,
                        intent_nonce: pq.intent_nonce,
                        expires_at_unix_seconds: pq.expires_at_unix_seconds,
                        unsigned_intent_digest: digest,
                        call_payload: pq.call_payload,
                        signer_scheme: input.signer_scheme,
                        signer_key_commitment: signer_commit_bytes,
                        signature_bytes: safe_sig,
                    }),
                )
            }
        };
        let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
            form_descriptor: signed_form,
            view: signed_view,
        })
        .expect("reference SignedIntentProduct encodes cleanly");
        let target_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: signed_intent
                .expose_for_custody()
                .expect("public signed intent custody bytes")
                .len(),
        };
        Ok(AssembleSignedIntentOutput {
            signed_intent_form: signed_form,
            target_single_use_form,
            caip2_chain_id,
            intent_nonce,
            signer_scheme: input.signer_scheme,
            signed_intent,
        })
    }
}
