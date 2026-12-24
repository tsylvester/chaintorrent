//! `IChainFormsPort::assemble_signed_intent` and `IChainFormsPort::extract_signed_intent_transcript` implementations for [`EvmChainFormsConcrete`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use std::time::Instant;

use chain_forms_port::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use chain_forms_port::declaration::{
    ChainExtractIntentInputForms, ChainFormsOperationInputForms, ChainFormsOperationKind,
    ChainFormsOperationOutputForms, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptProduct, ChainIntentTranscriptReceiptParams, ChainIntentTranscriptView,
    ChainWordLayout, EvmIntentTranscriptView,
};
use chain_forms_port::error::{ChainFormsInputSlot, ChainFormsSingleUseInput};
use chain_forms_port::port::{
    AssembleSignedIntentInput, AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentOutput,
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    ExtractSignedIntentTranscriptInput, ExtractSignedIntentTranscriptInvocationEnvelope,
    ExtractSignedIntentTranscriptOutput, ExtractSignedIntentTranscriptParams,
    ExtractSignedIntentTranscriptPayload, ExtractSignedIntentTranscriptReturn,
    ExtractedIntentSignerSummary, IntentSignerKeyCommitmentInput,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, EvmSignedIntentView, SignedIntentConstructorParams,
    SignedIntentFormDescriptor, SignedIntentProduct, SignedIntentReceiptParams, SignedIntentView,
    signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use crate::declaration::EvmIntentSignerCheckParams;
use crate::error::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorDetail, EvmCodecStage, EvmIntentFieldDefect,
};

use super::interface::{
    EvmChainFormsConcrete, EvmUnsignedTranscriptFrameInput, InternalConcreteReturn,
};
use super::support::{
    acceptance_slot_for_refusal, build_member_value_refusal_error, build_resume_by_key_error,
    compute_eip712_signing_digest, decode_evm_principal_bytes, emit_success_event,
    encode_unsigned_intent_transcript_frame, enter_operation_span, is_all_zero,
};

struct ExtractedTranscriptParts {
    intent_transcript: ChainIntentTranscriptProduct,
    signer_summary: ExtractedIntentSignerSummary,
}

impl EvmChainFormsConcrete {
    pub(super) fn handle_assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        let operation = ChainFormsOperationKind::AssembleSignedIntent;
        let stage_key = payload.idempotency_key;
        let span = enter_operation_span(operation, stage_key);
        let _entered = span.enter();
        let started_at = Instant::now();

        let AssembleSignedIntentInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(build_resume_by_key_error(started_at, operation, stage_key));
        };

        match self.assemble_signed_intent_fresh(params, input) {
            Ok(output) => {
                emit_success_event(started_at, operation, output.signed_intent_form.name());
                Ok(output)
            }
            Err(detail) => Err(build_member_value_refusal_error(
                started_at,
                operation,
                stage_key,
                detail,
                Vec::new(),
            )),
        }
    }

    fn assemble_signed_intent_fresh(
        &self,
        params: AssembleSignedIntentParams,
        input: AssembleSignedIntentInput,
    ) -> InternalConcreteReturn<AssembleSignedIntentOutput> {
        let forms = params.input_forms;
        if params.expected_signed_intent_form != SignedIntentFormDescriptor::EvmEip712 {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }
        if input.intent_transcript.form_descriptor()
            != ChainIntentTranscriptFormDescriptor::EvmEip712
            || forms.intent_transcript_form != ChainIntentTranscriptFormDescriptor::EvmEip712
        {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::UnsignedIntentTranscript,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }
        match (forms.signer_commitment_form, &input.signer_key_commitment) {
            (
                ChainIntentSignerCommitmentForm::Handshake(expected),
                IntentSignerKeyCommitmentInput::Handshake(hk),
            ) if hk.form_descriptor() == expected => {}
            (
                ChainIntentSignerCommitmentForm::PqAnchor(expected),
                IntentSignerKeyCommitmentInput::PqAnchor(pq),
            ) if pq.form_descriptor() == expected => {}
            (
                ChainIntentSignerCommitmentForm::Handshake(_)
                | ChainIntentSignerCommitmentForm::PqAnchor(_),
                IntentSignerKeyCommitmentInput::Handshake(_)
                | IntentSignerKeyCommitmentInput::PqAnchor(_),
            ) => {
                return Err(EvmChainFormsErrorDetail::SignerAuthority {
                    authority_class: self
                        .declaration
                        .intent_signer_authority_class(forms.action_kind),
                    slot: ChainFormsInputSlot::SignerKeyCommitment,
                    defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
                });
            }
        }
        if input.signer_scheme != forms.signer_scheme {
            return Err(EvmChainFormsErrorDetail::SignerAuthority {
                authority_class: self
                    .declaration
                    .intent_signer_authority_class(forms.action_kind),
                slot: ChainFormsInputSlot::IntentSignature,
                defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
            });
        }

        let computed = accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: self.declaration.port_declaration(),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::AssembleSignedIntent(forms),
                single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .map_err(|source| EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: acceptance_slot_for_refusal(&source),
            source,
        })?;
        match computed {
            ChainFormsOperationOutputForms::AssembledSignedIntent(
                SignedIntentFormDescriptor::EvmEip712,
            ) => {}
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_) => {
                return Err(EvmChainFormsErrorDetail::Eip712Intent {
                    slot: ChainFormsInputSlot::SignedIntent,
                    defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
                });
            }
        }

        let decoded_tr = input
            .intent_transcript
            .decode_receipt(ChainIntentTranscriptReceiptParams {
                accepted_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
            })
            .map_err(EvmChainFormsErrorDetail::PortDeclaration)?;
        let ChainIntentTranscriptView::EvmEip712(tx_view) = decoded_tr else {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::UnsignedIntentTranscript,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        };
        if tx_view.action_kind != forms.action_kind {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::UnsignedIntentTranscript,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }
        if tx_view.caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155 {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::Caip2ChainId,
                defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
            });
        }

        let target_bytes = decode_evm_principal_bytes(
            &tx_view.target_contract,
            ChainFormsInputSlot::TargetContract,
        )?;
        let acting_bytes = decode_evm_principal_bytes(
            &tx_view.acting_identity,
            ChainFormsInputSlot::ActingIdentity,
        )?;
        let authority_class = self
            .declaration
            .admit_intent_signer_scheme(EvmIntentSignerCheckParams {
                scheme_id: input.signer_scheme,
                action_kind: tx_view.action_kind,
            })
            .map_err(EvmChainFormsErrorDetail::Declaration)?;

        let signer_key_commitment = match &input.signer_key_commitment {
            IntentSignerKeyCommitmentInput::Handshake(hk) => {
                let hk_view = hk
                    .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                        accepted_form: hk.form_descriptor(),
                    })
                    .map_err(|_| EvmChainFormsErrorDetail::SignerAuthority {
                        authority_class,
                        slot: ChainFormsInputSlot::SignerKeyCommitment,
                        defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
                    })?;
                if hk_view.scheme_id != input.signer_scheme {
                    return Err(EvmChainFormsErrorDetail::SignerAuthority {
                        authority_class,
                        slot: ChainFormsInputSlot::SignerKeyCommitment,
                        defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
                    });
                }
                hk_view.commitment
            }
            IntentSignerKeyCommitmentInput::PqAnchor(pq) => {
                let pq_view = pq
                    .decode_receipt(PqKeyCommitmentReceiptParams {
                        accepted_form: pq.form_descriptor(),
                    })
                    .map_err(|_| EvmChainFormsErrorDetail::SignerAuthority {
                        authority_class,
                        slot: ChainFormsInputSlot::SignerKeyCommitment,
                        defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
                    })?;
                match pq_view {
                    PqKeyCommitmentView::InitialAnchor(v) if v.scheme_id == input.signer_scheme => {
                        v.commitment
                    }
                    PqKeyCommitmentView::RotationGuarded(v)
                        if v.scheme_id == input.signer_scheme =>
                    {
                        v.previous_commitment
                    }
                    PqKeyCommitmentView::InitialAnchor(_)
                    | PqKeyCommitmentView::RotationGuarded(_) => {
                        return Err(EvmChainFormsErrorDetail::SignerAuthority {
                            authority_class,
                            slot: ChainFormsInputSlot::SignerKeyCommitment,
                            defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
                        });
                    }
                }
            }
        };

        let bounds = signature_byte_bounds_for_scheme(input.signer_scheme);
        let sig_len = input.signature_bytes.len();
        if !(bounds.min_bytes..=bounds.max_bytes).contains(&sig_len) {
            return Err(EvmChainFormsErrorDetail::WireLengthOutOfBounds {
                slot: ChainFormsInputSlot::IntentSignature,
                actual_byte_length: sig_len,
                min_byte_length: bounds.min_bytes,
                max_byte_length: bounds.max_bytes,
            });
        }
        if is_all_zero(&input.signature_bytes) {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::IntentSignature,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }

        let signed_intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
            form_descriptor: SignedIntentFormDescriptor::EvmEip712,
            view: SignedIntentView::EvmEip712(EvmSignedIntentView {
                chain_id: tx_view.caip2_chain_id.chain_id(),
                target_contract: target_bytes,
                acting_identity: acting_bytes,
                action_kind: tx_view.action_kind,
                intent_nonce: tx_view.intent_nonce,
                expires_at_unix_seconds: tx_view.expires_at_unix_seconds,
                eip712_domain_separator: tx_view.eip712_domain_separator,
                eip712_struct_hash: tx_view.eip712_struct_hash,
                call_payload: tx_view.call_payload,
                signer_scheme: input.signer_scheme,
                signer_key_commitment,
                signature_bytes: input.signature_bytes,
            }),
        })
        .map_err(|_| EvmChainFormsErrorDetail::PrivateCodec {
            stage: EvmCodecStage::SignedIntentAssembly,
            slot: ChainFormsInputSlot::SignedIntent,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        })?;
        let custody_len = signed_intent
            .expose_for_custody()
            .map_err(|_| EvmChainFormsErrorDetail::PrivateCodec {
                stage: EvmCodecStage::SignedIntentAssembly,
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?
            .len();
        let target_single_use_form = input
            .intent_transcript
            .target_signed_intent_single_use_form(custody_len);

        Ok(AssembleSignedIntentOutput {
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            target_single_use_form,
            caip2_chain_id: tx_view.caip2_chain_id,
            intent_nonce: tx_view.intent_nonce,
            signer_scheme: input.signer_scheme,
            signed_intent,
        })
    }

    pub(super) fn handle_extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        let operation = ChainFormsOperationKind::ExtractSignedIntentTranscript;
        let stage_key = payload.idempotency_key;
        let span = enter_operation_span(operation, stage_key);
        let _entered = span.enter();
        let started_at = Instant::now();

        let ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(build_resume_by_key_error(started_at, operation, stage_key));
        };

        match self.extract_signed_intent_borrow(params, &input) {
            Ok(parts) => {
                emit_success_event(
                    started_at,
                    operation,
                    ChainIntentTranscriptFormDescriptor::EvmEip712.name(),
                );
                Ok(ExtractSignedIntentTranscriptOutput {
                    intent_transcript_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                    word_layout: ChainWordLayout::EvmWords256,
                    intent_transcript: parts.intent_transcript,
                    signer_summary: parts.signer_summary,
                    signed_intent: input.signed_intent,
                })
            }
            Err(detail) => Err(build_member_value_refusal_error(
                started_at,
                operation,
                stage_key,
                detail,
                vec![ChainFormsSingleUseInput::SignedIntent(input.signed_intent)],
            )),
        }
    }

    fn extract_signed_intent_borrow(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        input: &ExtractSignedIntentTranscriptInput,
    ) -> InternalConcreteReturn<ExtractedTranscriptParts> {
        if params.accepted_signed_intent_form != SignedIntentFormDescriptor::EvmEip712 {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }
        if params.expected_intent_transcript_form != ChainIntentTranscriptFormDescriptor::EvmEip712
        {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::UnsignedIntentTranscript,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }
        if input.signed_intent.form_descriptor() != params.accepted_signed_intent_form {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        }

        let computed = accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: self.declaration.port_declaration(),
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
        .map_err(|source| EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: acceptance_slot_for_refusal(&source),
            source,
        })?;
        match computed {
            ChainFormsOperationOutputForms::ExtractedIntentTranscript(
                ChainIntentTranscriptFormDescriptor::EvmEip712,
            ) => {}
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_) => {
                return Err(EvmChainFormsErrorDetail::Eip712Intent {
                    slot: ChainFormsInputSlot::UnsignedIntentTranscript,
                    defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
                });
            }
        }

        let decoded_signed = input
            .signed_intent
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: SignedIntentFormDescriptor::EvmEip712,
            })
            .map_err(|_| EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            })?;
        let caip2_chain_id = decoded_signed.caip2_chain_id().map_err(|_| {
            EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::Caip2ChainId,
                defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
            }
        })?;
        if caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155 {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::Caip2ChainId,
                defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
            });
        }
        let SignedIntentView::EvmEip712(signed_view) = decoded_signed else {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::SignedIntent,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            });
        };

        let _ = self
            .declaration
            .admit_intent_signer_scheme(EvmIntentSignerCheckParams {
                scheme_id: signed_view.signer_scheme,
                action_kind: signed_view.action_kind,
            })
            .map_err(EvmChainFormsErrorDetail::Declaration)?;

        let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: signed_view.target_contract,
            }),
        })
        .map_err(|_| EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::TargetContract,
            defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
        })?;
        let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: signed_view.acting_identity,
            }),
        })
        .map_err(|_| EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::ActingIdentity,
            defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
        })?;

        let eip712_signing_digest = compute_eip712_signing_digest(
            signed_view.eip712_domain_separator,
            signed_view.eip712_struct_hash,
        );
        let framed = encode_unsigned_intent_transcript_frame(
            &self.codec,
            EvmUnsignedTranscriptFrameInput {
                chain_id: signed_view.chain_id,
                target_contract: signed_view.target_contract,
                acting_identity: signed_view.acting_identity,
                action_kind_code: signed_view.action_kind.wire_code(),
                intent_nonce_counter: signed_view.intent_nonce.counter(),
                expires_at_unix_seconds: signed_view.expires_at_unix_seconds,
                eip712_domain_separator: signed_view.eip712_domain_separator,
                eip712_struct_hash: signed_view.eip712_struct_hash,
                eip712_signing_digest,
                call_payload: &signed_view.call_payload,
            },
        )?;

        let intent_transcript =
            ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
                form_descriptor: ChainIntentTranscriptFormDescriptor::EvmEip712,
                view: ChainIntentTranscriptView::EvmEip712(EvmIntentTranscriptView {
                    caip2_chain_id: caip2_chain_id.clone(),
                    target_contract: target_contract.clone(),
                    acting_identity: acting_identity.clone(),
                    action_kind: signed_view.action_kind,
                    intent_nonce: signed_view.intent_nonce,
                    expires_at_unix_seconds: signed_view.expires_at_unix_seconds,
                    call_payload: signed_view.call_payload,
                    eip712_domain_separator: signed_view.eip712_domain_separator,
                    eip712_struct_hash: signed_view.eip712_struct_hash,
                    eip712_signing_digest,
                    unsigned_txid: framed.unsigned_txid,
                    canonical_unsigned_transcript_bytes: framed.canonical_unsigned_transcript_bytes,
                }),
            })
            .map_err(EvmChainFormsErrorDetail::PortDeclaration)?;

        Ok(ExtractedTranscriptParts {
            intent_transcript,
            signer_summary: ExtractedIntentSignerSummary {
                caip2_chain_id,
                target_contract,
                acting_identity,
                action_kind: signed_view.action_kind,
                intent_nonce: signed_view.intent_nonce,
                expires_at_unix_seconds: signed_view.expires_at_unix_seconds,
                signer_scheme: signed_view.signer_scheme,
                signer_key_commitment_bytes: signed_view.signer_key_commitment,
            },
        })
    }
}
