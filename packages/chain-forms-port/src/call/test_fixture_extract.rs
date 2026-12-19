//! Signed-intent transcript extraction handler for [`super::test_fixture::ReferenceTestChainFormsPort`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentReceiptParams, SignedIntentView,
    build_signed_intent_product,
};

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use crate::declaration::{
    ChainExtractIntentInputForms, ChainFormsDeclaration, ChainFormsOperationInputForms,
    ChainFormsOperationKind, ChainIntentTranscriptConstructorParams,
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptProduct, ChainIntentTranscriptView,
    EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, EvmIntentTranscriptView, PQ_QRVM_WORD_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES, PqIntentTranscriptView,
};
use crate::error::{ChainFormsInputSlot, ChainFormsSingleUseInput};
use crate::port::{
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptOutput,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, ExtractedIntentSignerSummary,
};

use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

impl ReferenceTestChainFormsPort {
    pub(super) fn handle_extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        let op = ChainFormsOperationKind::ExtractSignedIntentTranscript;
        let stage_key = payload.idempotency_key;
        let ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(self.resume_error(op, stage_key));
        };
        if let TestPortFaultMode::MemberFailure(ref err) = self.fault {
            return Err(self.member_source_error(
                op,
                stage_key,
                err.clone(),
                vec![ChainFormsSingleUseInput::SignedIntent(input.signed_intent)],
            ));
        }
        if accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: ChainFormsDeclaration::for_identifier(self.member),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                    ChainExtractIntentInputForms {
                        signed_intent_form: params.accepted_signed_intent_form,
                        word_layout: params.plan_params.expected_word_layout,
                        caip2_namespace: params.plan_params.expected_caip2_namespace,
                        principal_form: params.plan_params.expected_principal_form,
                    },
                ),
                single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .is_err()
            || input.signed_intent.form_descriptor() != params.accepted_signed_intent_form
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::SignedIntent,
                vec![ChainFormsSingleUseInput::SignedIntent(input.signed_intent)],
            ));
        }

        let Ok(view) = input
            .signed_intent
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: params.accepted_signed_intent_form,
            })
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::SignedIntent,
                vec![ChainFormsSingleUseInput::SignedIntent(input.signed_intent)],
            ));
        };

        match view {
            SignedIntentView::EvmEip712(evm) => {
                if !self
                    .member
                    .admits_intent_signer_scheme(evm.signer_scheme, evm.action_kind)
                {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::IntentSignature,
                        vec![ChainFormsSingleUseInput::SignedIntent(input.signed_intent)],
                    ));
                }
                let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: self.member.caip2_namespace(),
                    chain_id: evm.chain_id,
                })
                .expect("decoded nonzero chain_id builds Caip2ChainId");
                let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: evm.target_contract,
                    }),
                })
                .expect("decoded nonzero 20B target builds PrincipalId");
                let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: evm.acting_identity,
                    }),
                })
                .expect("decoded nonzero 20B acting builds PrincipalId");
                let fill = self.next_jitter_or(evm.eip712_struct_hash[0]);
                let intent_transcript =
                    ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                        form_descriptor: ChainIntentTranscriptFormDescriptor::EvmEip712,
                        view: ChainIntentTranscriptView::EvmEip712(EvmIntentTranscriptView {
                            caip2_chain_id: caip2_chain_id.clone(),
                            target_contract: target_contract.clone(),
                            acting_identity: acting_identity.clone(),
                            action_kind: evm.action_kind,
                            intent_nonce: evm.intent_nonce,
                            expires_at_unix_seconds: evm.expires_at_unix_seconds,
                            call_payload: evm.call_payload,
                            eip712_domain_separator: evm.eip712_domain_separator,
                            eip712_struct_hash: evm.eip712_struct_hash,
                            eip712_signing_digest: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                            unsigned_txid: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                            canonical_unsigned_transcript_bytes: vec![
                                fill;
                                EVM_WORD_BYTES
                                    .saturating_mul(2)
                            ],
                        }),
                    })
                    .expect("extracted EVM intent transcript encodes cleanly");
                let returned_intent =
                    if matches!(self.fault, TestPortFaultMode::DropSingleUseAttachment) {
                        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                            view: None,
                        })
                    } else {
                        input.signed_intent
                    };
                Ok(ExtractSignedIntentTranscriptOutput {
                    intent_transcript_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                    word_layout: self.member.word_layout(),
                    intent_transcript,
                    signer_summary: ExtractedIntentSignerSummary {
                        caip2_chain_id,
                        target_contract,
                        acting_identity,
                        action_kind: evm.action_kind,
                        intent_nonce: evm.intent_nonce,
                        expires_at_unix_seconds: evm.expires_at_unix_seconds,
                        signer_scheme: evm.signer_scheme,
                        signer_key_commitment_bytes: evm.signer_key_commitment,
                    },
                    signed_intent: returned_intent,
                })
            }
            SignedIntentView::PqNativeMlDsa87(pq) => {
                let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: self.member.caip2_namespace(),
                    chain_id: pq.chain_id,
                })
                .expect("decoded nonzero chain_id builds Caip2ChainId");
                let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.target_contract,
                    }),
                })
                .expect("decoded nonzero 64B target builds PrincipalId");
                let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.acting_identity,
                    }),
                })
                .expect("decoded nonzero 64B acting builds PrincipalId");
                let fill = self.next_jitter_or(pq.unsigned_intent_digest[0]);
                let intent_transcript =
                    ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                        form_descriptor: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                        view: ChainIntentTranscriptView::PqMlDsa87(PqIntentTranscriptView {
                            caip2_chain_id: caip2_chain_id.clone(),
                            target_contract: target_contract.clone(),
                            acting_identity: acting_identity.clone(),
                            action_kind: pq.action_kind,
                            intent_nonce: pq.intent_nonce,
                            expires_at_unix_seconds: pq.expires_at_unix_seconds,
                            call_payload: pq.call_payload,
                            unsigned_intent_digest: pq.unsigned_intent_digest,
                            unsigned_txid: [fill; PQ_TRANSCRIPT_DIGEST_BYTES],
                            canonical_unsigned_transcript_bytes: vec![fill; PQ_QRVM_WORD_BYTES],
                        }),
                    })
                    .expect("extracted PQ intent transcript encodes cleanly");
                let returned_intent =
                    if matches!(self.fault, TestPortFaultMode::DropSingleUseAttachment) {
                        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                            view: None,
                        })
                    } else {
                        input.signed_intent
                    };
                Ok(ExtractSignedIntentTranscriptOutput {
                    intent_transcript_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                    word_layout: self.member.word_layout(),
                    intent_transcript,
                    signer_summary: ExtractedIntentSignerSummary {
                        caip2_chain_id,
                        target_contract,
                        acting_identity,
                        action_kind: pq.action_kind,
                        intent_nonce: pq.intent_nonce,
                        expires_at_unix_seconds: pq.expires_at_unix_seconds,
                        signer_scheme: pq.signer_scheme,
                        signer_key_commitment_bytes: pq.signer_key_commitment,
                    },
                    signed_intent: returned_intent,
                })
            }
        }
    }
}
