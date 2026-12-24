//! `IChainFormsPort::encode_unsigned_intent_transcript` implementation for [`EvmChainFormsConcrete`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use std::time::Instant;

use chain_forms_port::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use chain_forms_port::declaration::{
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainIntentTranscriptConstructorParams, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptProduct, ChainIntentTranscriptView, ChainWordLayout,
    ContentTermsFormExpectation, EvmIntentTranscriptView, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use chain_forms_port::error::ChainFormsInputSlot;
use chain_forms_port::port::{
    EncodeUnsignedIntentTranscriptInput, EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptOutput, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentReleaseSetAttachment, IntentStatementTranscriptAttachment,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::error::{EvmChainFormsErrorDetail, EvmIntentFieldDefect};

use super::intent_eip712::{
    compute_eip712_domain_separator, compute_eip712_struct_hash, fold_optional_attachments,
    intent_field_refusal,
};
use super::interface::{
    EvmChainFormsConcrete, EvmUnsignedTranscriptFrameInput, InternalConcreteReturn,
};
use super::support::{
    acceptance_slot_for_refusal, build_member_value_refusal_error, build_resume_by_key_error,
    compute_eip712_signing_digest, decode_evm_principal_bytes, emit_success_event,
    encode_unsigned_intent_transcript_frame, enter_operation_span, extract_intent_single_use,
};

impl EvmChainFormsConcrete {
    pub(super) fn handle_encode_unsigned_intent_transcript(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        let operation = ChainFormsOperationKind::EncodeUnsignedIntentTranscript;
        let stage_key = payload.idempotency_key;
        let span = enter_operation_span(operation, stage_key);
        let _entered = span.enter();
        let started_at = Instant::now();

        let EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(boxed_input) = payload.envelope
        else {
            return Err(build_resume_by_key_error(started_at, operation, stage_key));
        };
        let input = *boxed_input;

        match self.encode_unsigned_intent_borrow_and_build(params, &input) {
            Ok(intent_transcript) => {
                emit_success_event(
                    started_at,
                    operation,
                    ChainIntentTranscriptFormDescriptor::EvmEip712.name(),
                );
                Ok(EncodeUnsignedIntentTranscriptOutput {
                    intent_transcript_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                    word_layout: ChainWordLayout::EvmWords256,
                    caip2_namespace: Caip2ChainNamespace::Eip155,
                    intent_transcript,
                    returned_single_use_attachments: input.single_use_attachments,
                })
            }
            Err(detail) => Err(build_member_value_refusal_error(
                started_at,
                operation,
                stage_key,
                detail,
                extract_intent_single_use(input.single_use_attachments),
            )),
        }
    }

    fn verify_unsigned_intent_pre_decode(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        input: &EncodeUnsignedIntentTranscriptInput,
    ) -> InternalConcreteReturn<()> {
        let forms = params.input_forms;
        if params.expected_intent_transcript_form != ChainIntentTranscriptFormDescriptor::EvmEip712
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::UnsignedIntentTranscript,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }
        if input.caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155
            || forms.caip2_namespace != Caip2ChainNamespace::Eip155
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::Caip2ChainId,
                EvmIntentFieldDefect::InvalidCaip2ChainReference,
            ));
        }
        if input.intent_nonce.replay_mode() != ReplayKeyingModeIdentifier::IntentCounter
            || forms.replay_mode != ReplayKeyingModeIdentifier::IntentCounter
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::IntentNonce,
                EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
            ));
        }
        if input.target_contract.form_descriptor() != PrincipalIdFormDescriptor::EvmBytes20
            || input.target_contract.form_descriptor() != forms.target_contract_form
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::TargetContract,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }
        if input.acting_identity.form_descriptor() != PrincipalIdFormDescriptor::EvmBytes20
            || input.acting_identity.form_descriptor() != forms.acting_identity_form
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::ActingIdentity,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }
        if input.action_kind != forms.action_kind {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::IntentCallPayload,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }

        let att = &input.protocol_attachments;
        if let IntentReleaseSetAttachment::AdmittedSet(ref set) = att.release_compatibility_set
            && set.form_descriptor() != params.plan_params.release_compatibility_form
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::CompatibilitySuite,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }
        match (forms.hash_card_form, &att.hash_card) {
            (HashCardFormExpectation::Unconstrained, IntentHashCardAttachment::Unattached) => {}
            (
                HashCardFormExpectation::Required(expected),
                IntentHashCardAttachment::HashCard(hc),
            ) if hc.form_descriptor() == expected => {}
            (HashCardFormExpectation::Unconstrained, IntentHashCardAttachment::HashCard(_))
            | (HashCardFormExpectation::Required(_), IntentHashCardAttachment::Unattached)
            | (HashCardFormExpectation::Required(_), IntentHashCardAttachment::HashCard(_)) => {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::DeploymentHashCard,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            }
        }
        match (forms.content_terms_form, &att.content_terms) {
            (
                ContentTermsFormExpectation::Unconstrained,
                IntentContentTermsAttachment::Unattached,
            ) => {}
            (
                ContentTermsFormExpectation::Required(expected),
                IntentContentTermsAttachment::Terms(ct),
            ) if ct.form_descriptor() == expected => {}
            (
                ContentTermsFormExpectation::Unconstrained,
                IntentContentTermsAttachment::Terms(_),
            )
            | (
                ContentTermsFormExpectation::Required(_),
                IntentContentTermsAttachment::Unattached,
            )
            | (ContentTermsFormExpectation::Required(_), IntentContentTermsAttachment::Terms(_)) => {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::ContentTerms,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            }
        }
        match (forms.payment_asset_form, &att.payment_asset) {
            (
                PaymentAssetFormExpectation::Unconstrained,
                IntentPaymentAssetAttachment::Unattached,
            ) => {}
            (
                PaymentAssetFormExpectation::Required(expected),
                IntentPaymentAssetAttachment::PaymentAsset(pa),
            ) if pa.form_descriptor() == expected => {}
            (
                PaymentAssetFormExpectation::Unconstrained,
                IntentPaymentAssetAttachment::PaymentAsset(_),
            )
            | (
                PaymentAssetFormExpectation::Required(_),
                IntentPaymentAssetAttachment::Unattached,
            )
            | (
                PaymentAssetFormExpectation::Required(_),
                IntentPaymentAssetAttachment::PaymentAsset(_),
            ) => {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::PaymentAssetId,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            }
        }
        if let IntentStatementTranscriptAttachment::Transcript(ref st) = att.statement_transcript
            && st.form_descriptor().word_layout() != ChainWordLayout::EvmWords256
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::StatementTranscript,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }
        if input.action_kind == IntentActionKind::RotatePqKeyCommitment {
            match &att.pq_key_commitment {
                IntentPqCommitmentAttachment::PqCommitment(pq)
                    if pq.form_descriptor()
                        == PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {}
                IntentPqCommitmentAttachment::Unattached
                | IntentPqCommitmentAttachment::PqCommitment(_) => {
                    return Err(intent_field_refusal(
                        ChainFormsInputSlot::PqKeyCommitment,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    ));
                }
            }
        } else if let IntentPqCommitmentAttachment::PqCommitment(pq) = &att.pq_key_commitment
            && pq.form_descriptor() != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::PqKeyCommitment,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }

        let single_use_inspection = if input.action_kind == IntentActionKind::RegisterDeployment {
            match &input.single_use_attachments.deployment_allocation {
                IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
                    ChainFormsSingleUseInspection::ReceiptWrapper(wrapper.form_descriptor())
                }
                IntentDeploymentAllocationAttachment::Absent => {
                    return Err(intent_field_refusal(
                        ChainFormsInputSlot::DeploymentAllocation,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    ));
                }
            }
        } else {
            match &input.single_use_attachments.deployment_allocation {
                IntentDeploymentAllocationAttachment::Absent => {
                    ChainFormsSingleUseInspection::FoldDeclarationOnly
                }
                IntentDeploymentAllocationAttachment::SingleUseAllocation(_) => {
                    return Err(intent_field_refusal(
                        ChainFormsInputSlot::DeploymentAllocation,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    ));
                }
            }
        };

        if input.action_kind == IntentActionKind::ClaimEscrow {
            match &input.single_use_attachments.claim_voucher {
                IntentClaimVoucherAttachment::ClaimVoucher(voucher)
                    if voucher.form_descriptor() == forms.claim_voucher_form
                        && voucher.form_descriptor()
                            == ClaimVoucherFormDescriptor::BaseDualSigned => {}
                IntentClaimVoucherAttachment::Absent
                | IntentClaimVoucherAttachment::ClaimVoucher(_) => {
                    return Err(intent_field_refusal(
                        ChainFormsInputSlot::ClaimVoucher,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    ));
                }
            }
        } else if matches!(
            input.single_use_attachments.claim_voucher,
            IntentClaimVoucherAttachment::ClaimVoucher(_)
        ) {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::ClaimVoucher,
                EvmIntentFieldDefect::TranscriptBindingMismatch,
            ));
        }

        let computed = accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: self.declaration.port_declaration(),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(forms),
                single_use_inspection,
            },
        )
        .map_err(|source| EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: acceptance_slot_for_refusal(&source),
            source,
        })?;
        match computed {
            ChainFormsOperationOutputForms::UnsignedIntentTranscript(
                ChainIntentTranscriptFormDescriptor::EvmEip712,
            ) => Ok(()),
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_) => {
                Err(intent_field_refusal(
                    ChainFormsInputSlot::UnsignedIntentTranscript,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ))
            }
        }
    }

    fn encode_unsigned_intent_borrow_and_build(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        input: &EncodeUnsignedIntentTranscriptInput,
    ) -> InternalConcreteReturn<ChainIntentTranscriptProduct> {
        self.verify_unsigned_intent_pre_decode(params, input)?;

        if input.expires_at_unix_seconds == 0 {
            return Err(intent_field_refusal(
                ChainFormsInputSlot::IntentCallPayload,
                EvmIntentFieldDefect::InvalidExpiryTimestamp,
            ));
        }
        let payload_len = input.call_payload.len();
        if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES).contains(&payload_len) {
            return Err(EvmChainFormsErrorDetail::WireLengthOutOfBounds {
                slot: ChainFormsInputSlot::IntentCallPayload,
                actual_byte_length: payload_len,
                min_byte_length: MIN_INTENT_CALL_PAYLOAD_BYTES,
                max_byte_length: MAX_INTENT_CALL_PAYLOAD_BYTES,
            });
        }

        let target_bytes = decode_evm_principal_bytes(
            &input.target_contract,
            ChainFormsInputSlot::TargetContract,
        )?;
        let acting_bytes = decode_evm_principal_bytes(
            &input.acting_identity,
            ChainFormsInputSlot::ActingIdentity,
        )?;
        let attachments_digest = fold_optional_attachments(params, input)?;

        let eip712_domain_separator =
            compute_eip712_domain_separator(input.caip2_chain_id.chain_id(), target_bytes);
        let eip712_struct_hash =
            compute_eip712_struct_hash(input, target_bytes, acting_bytes, attachments_digest);
        let eip712_signing_digest =
            compute_eip712_signing_digest(eip712_domain_separator, eip712_struct_hash);

        let framed = encode_unsigned_intent_transcript_frame(
            &self.codec,
            EvmUnsignedTranscriptFrameInput {
                chain_id: input.caip2_chain_id.chain_id(),
                target_contract: target_bytes,
                acting_identity: acting_bytes,
                action_kind_code: input.action_kind.wire_code(),
                intent_nonce_counter: input.intent_nonce.counter(),
                expires_at_unix_seconds: input.expires_at_unix_seconds,
                eip712_domain_separator,
                eip712_struct_hash,
                eip712_signing_digest,
                call_payload: &input.call_payload,
            },
        )?;

        ChainIntentTranscriptProduct::try_new(ChainIntentTranscriptConstructorParams {
            form_descriptor: ChainIntentTranscriptFormDescriptor::EvmEip712,
            view: ChainIntentTranscriptView::EvmEip712(EvmIntentTranscriptView {
                caip2_chain_id: input.caip2_chain_id.clone(),
                target_contract: input.target_contract.clone(),
                acting_identity: input.acting_identity.clone(),
                action_kind: input.action_kind,
                intent_nonce: input.intent_nonce,
                expires_at_unix_seconds: input.expires_at_unix_seconds,
                call_payload: input.call_payload.clone(),
                eip712_domain_separator,
                eip712_struct_hash,
                eip712_signing_digest,
                unsigned_txid: framed.unsigned_txid,
                canonical_unsigned_transcript_bytes: framed.canonical_unsigned_transcript_bytes,
            }),
        })
        .map_err(EvmChainFormsErrorDetail::PortDeclaration)
    }
}
