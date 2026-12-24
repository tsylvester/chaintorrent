//! Borrow-only pre-decode slot-descriptor inspection across all five `chain-forms-port` operations for [`super::dispatch`].

use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::acceptance::ChainFormsSingleUseInspection;
use crate::declaration::{
    ChainExtractIntentInputForms, ChainFormsOperationInputForms, ChainIdentityInputForms,
    ChainIntentSignerCommitmentForm, ChainStatementInputForms, ContentTermsFormExpectation,
    HashCardFormExpectation, PaymentAssetFormExpectation,
};
use crate::error::ChainFormsInputSlot;
use crate::port::{
    ChainFormsInput, ChainFormsOperationParams, DerivePrincipalInput,
    EncodeStatementTranscriptInput, IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentReleaseSetAttachment, IntentSignerKeyCommitmentInput,
    IntentStatementTranscriptAttachment,
};

use super::interface::{PreDecodeAcceptanceRequest, PreDecodeInspectionOutcome};

fn inspect_derive_principal(
    op_params: &crate::port::DerivePrincipalParams,
    input: &ChainFormsInput,
) -> PreDecodeInspectionOutcome {
    let lead_slot = match op_params.input_forms {
        ChainIdentityInputForms::EvmBytes20(_) => ChainFormsInputSlot::HandshakeKeyCommitment,
        ChainIdentityInputForms::PqBytes64Native(_) => ChainFormsInputSlot::PqKeyCommitment,
    };
    let ChainFormsInput::DerivePrincipal(derive_input) = input else {
        return PreDecodeInspectionOutcome::MismatchedSlot(lead_slot);
    };
    match (op_params.input_forms, derive_input) {
        (ChainIdentityInputForms::EvmBytes20(forms), DerivePrincipalInput::EvmAccount(evm)) => {
            if evm.compatibility_statement.form_descriptor()
                != op_params.expected_compatibility_form
            {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::CompatibilitySuite,
                );
            }
            if evm.handshake_key_commitment.form_descriptor() != forms.handshake_commitment_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::HandshakeKeyCommitment,
                );
            }
            if evm.pq_key_commitment.form_descriptor() != forms.pq_anchor_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::PqKeyCommitment,
                );
            }
            if evm.did_document_anchor.form_descriptor() != forms.did_anchor_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::DidDocumentAnchor,
                );
            }
        }
        (
            ChainIdentityInputForms::PqBytes64Native(forms),
            DerivePrincipalInput::PqNativePrincipal(pq),
        ) => {
            if pq.compatibility_statement.form_descriptor() != op_params.expected_compatibility_form
            {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::CompatibilitySuite,
                );
            }
            if pq.pq_key_commitment.form_descriptor() != forms.pq_anchor_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::PqKeyCommitment,
                );
            }
            if pq.did_document_anchor.form_descriptor() != forms.did_anchor_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::DidDocumentAnchor,
                );
            }
        }
        (ChainIdentityInputForms::EvmBytes20(_), DerivePrincipalInput::PqNativePrincipal(_))
        | (ChainIdentityInputForms::PqBytes64Native(_), DerivePrincipalInput::EvmAccount(_)) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(
                ChainFormsInputSlot::HandshakeKeyCommitment,
            );
        }
    }
    PreDecodeInspectionOutcome::Matched(PreDecodeAcceptanceRequest {
        plan_params: op_params.plan_params,
        input_forms: ChainFormsOperationInputForms::DerivePrincipal(op_params.input_forms),
        single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
    })
}

fn inspect_statement_transcript(
    op_params: &crate::port::EncodeStatementTranscriptParams,
    input: &ChainFormsInput,
) -> PreDecodeInspectionOutcome {
    let lead_slot = match op_params.input_forms {
        ChainStatementInputForms::DeliveryStatement(_) => ChainFormsInputSlot::DeliveryStatement,
        ChainStatementInputForms::RecipientPopRegistration(_) => ChainFormsInputSlot::PopStatement,
    };
    let ChainFormsInput::EncodeStatementTranscript(stmt_input) = input else {
        return PreDecodeInspectionOutcome::MismatchedSlot(lead_slot);
    };
    match (op_params.input_forms, stmt_input) {
        (
            ChainStatementInputForms::DeliveryStatement(forms),
            EncodeStatementTranscriptInput::DeliverySettlement(delivery),
        ) => {
            if delivery.caip2_chain_id.namespace() != op_params.plan_params.expected_caip2_namespace
            {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::Caip2ChainId,
                );
            }
            if delivery.compatibility_statement.form_descriptor()
                != forms.compatibility_statement_form
                || delivery.compatibility_statement.form_descriptor()
                    != op_params.expected_compatibility_form
            {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::CompatibilitySuite,
                );
            }
            if delivery.delivery_statement.form_descriptor() != forms.statement_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::DeliveryStatement,
                );
            }
        }
        (
            ChainStatementInputForms::RecipientPopRegistration(forms),
            EncodeStatementTranscriptInput::RecipientPopRegistration(pop),
        ) => {
            if pop.caip2_chain_id.namespace() != op_params.plan_params.expected_caip2_namespace {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::Caip2ChainId,
                );
            }
            if pop.compatibility_statement.form_descriptor() != forms.compatibility_statement_form
                || pop.compatibility_statement.form_descriptor()
                    != op_params.expected_compatibility_form
            {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::CompatibilitySuite,
                );
            }
            if pop.registry_contract.form_descriptor() != forms.principal_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::TargetContract,
                );
            }
            if pop.registrant_pq_key_commitment.form_descriptor() != forms.pq_anchor_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::PqKeyCommitment,
                );
            }
            if pop.pop_statement.form_descriptor() != forms.pop_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::PopStatement,
                );
            }
        }
        (
            ChainStatementInputForms::DeliveryStatement(_),
            EncodeStatementTranscriptInput::RecipientPopRegistration(_),
        ) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(
                ChainFormsInputSlot::DeliveryStatement,
            );
        }
        (
            ChainStatementInputForms::RecipientPopRegistration(_),
            EncodeStatementTranscriptInput::DeliverySettlement(_),
        ) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::PopStatement);
        }
    }
    PreDecodeInspectionOutcome::Matched(PreDecodeAcceptanceRequest {
        plan_params: op_params.plan_params,
        input_forms: ChainFormsOperationInputForms::EncodeStatementTranscript(
            op_params.input_forms,
        ),
        single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
    })
}

fn inspect_unsigned_intent(
    op_params: &crate::port::EncodeUnsignedIntentTranscriptParams,
    input: &ChainFormsInput,
) -> PreDecodeInspectionOutcome {
    let ChainFormsInput::EncodeUnsignedIntentTranscript(boxed_input) = input else {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::Caip2ChainId);
    };
    let forms = op_params.input_forms;
    if boxed_input.caip2_chain_id.namespace() != forms.caip2_namespace {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::Caip2ChainId);
    }
    if boxed_input.target_contract.form_descriptor() != forms.target_contract_form {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::TargetContract);
    }
    if boxed_input.acting_identity.form_descriptor() != forms.acting_identity_form {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::ActingIdentity);
    }
    if boxed_input.action_kind != forms.action_kind {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::IntentCallPayload);
    }
    if boxed_input.intent_nonce.replay_mode() != forms.replay_mode {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::IntentNonce);
    }
    let att = &boxed_input.protocol_attachments;
    match &att.release_compatibility_set {
        IntentReleaseSetAttachment::Unconstrained => (),
        IntentReleaseSetAttachment::AdmittedSet(set) => {
            if set.form_descriptor() != op_params.plan_params.release_compatibility_form {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::CompatibilitySuite,
                );
            }
        }
    }
    match (forms.hash_card_form, &att.hash_card) {
        (HashCardFormExpectation::Unconstrained, IntentHashCardAttachment::Unattached) => (),
        (HashCardFormExpectation::Required(expected), IntentHashCardAttachment::HashCard(hc))
            if hc.form_descriptor() == expected => {}
        (HashCardFormExpectation::Unconstrained, IntentHashCardAttachment::HashCard(_))
        | (HashCardFormExpectation::Required(_), IntentHashCardAttachment::Unattached)
        | (HashCardFormExpectation::Required(_), IntentHashCardAttachment::HashCard(_)) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(
                ChainFormsInputSlot::DeploymentHashCard,
            );
        }
    }
    match (forms.content_terms_form, &att.content_terms) {
        (ContentTermsFormExpectation::Unconstrained, IntentContentTermsAttachment::Unattached) => {}
        (
            ContentTermsFormExpectation::Required(expected),
            IntentContentTermsAttachment::Terms(ct),
        ) if ct.form_descriptor() == expected => {}
        (ContentTermsFormExpectation::Unconstrained, IntentContentTermsAttachment::Terms(_))
        | (ContentTermsFormExpectation::Required(_), IntentContentTermsAttachment::Unattached)
        | (ContentTermsFormExpectation::Required(_), IntentContentTermsAttachment::Terms(_)) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::ContentTerms);
        }
    }
    match (forms.payment_asset_form, &att.payment_asset) {
        (PaymentAssetFormExpectation::Unconstrained, IntentPaymentAssetAttachment::Unattached) => {}
        (
            PaymentAssetFormExpectation::Required(expected),
            IntentPaymentAssetAttachment::PaymentAsset(pa),
        ) if pa.form_descriptor() == expected => {}
        (
            PaymentAssetFormExpectation::Unconstrained,
            IntentPaymentAssetAttachment::PaymentAsset(_),
        )
        | (PaymentAssetFormExpectation::Required(_), IntentPaymentAssetAttachment::Unattached)
        | (
            PaymentAssetFormExpectation::Required(_),
            IntentPaymentAssetAttachment::PaymentAsset(_),
        ) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::PaymentAssetId);
        }
    }
    match &att.statement_transcript {
        IntentStatementTranscriptAttachment::Unattached => (),
        IntentStatementTranscriptAttachment::Transcript(st) => {
            if st.form_descriptor().word_layout() != forms.word_layout {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::StatementTranscript,
                );
            }
        }
    }
    if boxed_input.action_kind == IntentActionKind::RotatePqKeyCommitment {
        match &att.pq_key_commitment {
            IntentPqCommitmentAttachment::PqCommitment(pq)
                if pq.form_descriptor()
                    == PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {}
            IntentPqCommitmentAttachment::Unattached
            | IntentPqCommitmentAttachment::PqCommitment(_) => {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::PqKeyCommitment,
                );
            }
        }
    } else if let IntentPqCommitmentAttachment::PqCommitment(pq) = &att.pq_key_commitment
        && pq.form_descriptor() != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::PqKeyCommitment);
    }

    let su = &boxed_input.single_use_attachments;
    let single_use_inspection = if boxed_input.action_kind == IntentActionKind::RegisterDeployment {
        match &su.deployment_allocation {
            IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
                ChainFormsSingleUseInspection::ReceiptWrapper(wrapper.form_descriptor())
            }
            IntentDeploymentAllocationAttachment::Absent => {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::DeploymentAllocation,
                );
            }
        }
    } else {
        match &su.deployment_allocation {
            IntentDeploymentAllocationAttachment::Absent => {
                ChainFormsSingleUseInspection::FoldDeclarationOnly
            }
            IntentDeploymentAllocationAttachment::SingleUseAllocation(_) => {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::DeploymentAllocation,
                );
            }
        }
    };

    if boxed_input.action_kind == IntentActionKind::ClaimEscrow {
        match &su.claim_voucher {
            IntentClaimVoucherAttachment::ClaimVoucher(voucher)
                if voucher.form_descriptor() == forms.claim_voucher_form => {}
            IntentClaimVoucherAttachment::Absent
            | IntentClaimVoucherAttachment::ClaimVoucher(_) => {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::ClaimVoucher,
                );
            }
        }
    } else {
        match &su.claim_voucher {
            IntentClaimVoucherAttachment::Absent => (),
            IntentClaimVoucherAttachment::ClaimVoucher(_) => {
                return PreDecodeInspectionOutcome::MismatchedSlot(
                    ChainFormsInputSlot::ClaimVoucher,
                );
            }
        }
    }

    PreDecodeInspectionOutcome::Matched(PreDecodeAcceptanceRequest {
        plan_params: op_params.plan_params,
        input_forms: ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(forms),
        single_use_inspection,
    })
}

fn inspect_assemble_signed_intent(
    op_params: &crate::port::AssembleSignedIntentParams,
    input: &ChainFormsInput,
) -> PreDecodeInspectionOutcome {
    let ChainFormsInput::AssembleSignedIntent(assemble_input) = input else {
        return PreDecodeInspectionOutcome::MismatchedSlot(
            ChainFormsInputSlot::UnsignedIntentTranscript,
        );
    };
    let forms = op_params.input_forms;
    if assemble_input.intent_transcript.form_descriptor() != forms.intent_transcript_form {
        return PreDecodeInspectionOutcome::MismatchedSlot(
            ChainFormsInputSlot::UnsignedIntentTranscript,
        );
    }
    match (
        forms.signer_commitment_form,
        &assemble_input.signer_key_commitment,
    ) {
        (
            ChainIntentSignerCommitmentForm::Handshake(expected_hk),
            IntentSignerKeyCommitmentInput::Handshake(hk),
        ) if hk.form_descriptor() == expected_hk => {}
        (
            ChainIntentSignerCommitmentForm::PqAnchor(expected_pq),
            IntentSignerKeyCommitmentInput::PqAnchor(pq),
        ) if pq.form_descriptor() == expected_pq => {}
        (
            ChainIntentSignerCommitmentForm::Handshake(_)
            | ChainIntentSignerCommitmentForm::PqAnchor(_),
            IntentSignerKeyCommitmentInput::Handshake(_)
            | IntentSignerKeyCommitmentInput::PqAnchor(_),
        ) => {
            return PreDecodeInspectionOutcome::MismatchedSlot(
                ChainFormsInputSlot::SignerKeyCommitment,
            );
        }
    }
    if assemble_input.signer_scheme != forms.signer_scheme {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::IntentSignature);
    }
    PreDecodeInspectionOutcome::Matched(PreDecodeAcceptanceRequest {
        plan_params: op_params.plan_params,
        input_forms: ChainFormsOperationInputForms::AssembleSignedIntent(forms),
        single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
    })
}

fn inspect_extract_signed_intent(
    op_params: &crate::port::ExtractSignedIntentTranscriptParams,
    input: &ChainFormsInput,
) -> PreDecodeInspectionOutcome {
    let ChainFormsInput::ExtractSignedIntentTranscript(extract_input) = input else {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::SignedIntent);
    };
    if extract_input.signed_intent.form_descriptor() != op_params.accepted_signed_intent_form {
        return PreDecodeInspectionOutcome::MismatchedSlot(ChainFormsInputSlot::SignedIntent);
    }
    PreDecodeInspectionOutcome::Matched(PreDecodeAcceptanceRequest {
        plan_params: op_params.plan_params,
        input_forms: ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
            ChainExtractIntentInputForms {
                signed_intent_form: op_params.accepted_signed_intent_form,
                word_layout: op_params.plan_params.expected_word_layout,
                caip2_namespace: op_params.plan_params.expected_caip2_namespace,
                principal_form: op_params.plan_params.expected_principal_form,
            },
        ),
        single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
    })
}

pub(super) fn inspect_pre_decode_slots(
    operation_params: &ChainFormsOperationParams,
    input: &ChainFormsInput,
) -> PreDecodeInspectionOutcome {
    match operation_params {
        ChainFormsOperationParams::DerivePrincipal(op) => inspect_derive_principal(op, input),
        ChainFormsOperationParams::EncodeStatementTranscript(op) => {
            inspect_statement_transcript(op, input)
        }
        ChainFormsOperationParams::EncodeUnsignedIntentTranscript(op) => {
            inspect_unsigned_intent(op, input)
        }
        ChainFormsOperationParams::AssembleSignedIntent(op) => {
            inspect_assemble_signed_intent(op, input)
        }
        ChainFormsOperationParams::ExtractSignedIntentTranscript(op) => {
            inspect_extract_signed_intent(op, input)
        }
    }
}
