//! Statement-transcript handlers for [`super::test_fixture::ReferenceTestChainFormsPort`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::CompatibilityStatementReceiptParams;
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContext, DeliveryStatementReceiptParams, DeliveryStatementView,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementProductReceiptParams, PopStatementView,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration, ChainFormsOperationInputForms,
    ChainFormsOperationKind, ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptConstructorParams, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptProduct, ChainStatementTranscriptView, DeliveryStatementInputForms,
    DeliveryTranscriptMetadataView, EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES,
    EvmConjunctiveDeliveryTranscriptView, EvmRecipientPopTranscriptView,
    EvmStandardDeliveryTranscriptView, PQ_QRVM_WORD_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
    PqConjunctiveDeliveryTranscriptView, PqRecipientPopTranscriptView,
    PqUnchainedDeliveryTranscriptView, RecipientPopInputForms,
};
use crate::error::ChainFormsInputSlot;
use crate::port::{
    DeliveryStatementTranscriptInput, DeliveryStatementTranscriptSummary,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptPayload, EncodeStatementTranscriptReturn, RecipientPopTranscriptInput,
    RecipientPopTranscriptSummary, StatementTranscriptBindingSummary,
};

use super::test_fixture::{ReferenceTestChainFormsPort, TestPortFaultMode};

impl ReferenceTestChainFormsPort {
    pub(super) fn handle_encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        let op = ChainFormsOperationKind::EncodeStatementTranscript;
        let stage_key = payload.idempotency_key;
        let EncodeStatementTranscriptInvocationEnvelope::Fresh(input) = payload.envelope else {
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
                input_forms: ChainFormsOperationInputForms::EncodeStatementTranscript(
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
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        }
        match (&params.input_forms, input) {
            (
                ChainStatementInputForms::DeliveryStatement(forms),
                EncodeStatementTranscriptInput::DeliverySettlement(delivery),
            ) => self.encode_delivery_transcript(params, forms, delivery, stage_key),
            (
                ChainStatementInputForms::RecipientPopRegistration(forms),
                EncodeStatementTranscriptInput::RecipientPopRegistration(pop),
            ) => self.encode_pop_transcript(params, forms, pop, stage_key),
            (
                ChainStatementInputForms::DeliveryStatement(_),
                EncodeStatementTranscriptInput::RecipientPopRegistration(_),
            )
            | (
                ChainStatementInputForms::RecipientPopRegistration(_),
                EncodeStatementTranscriptInput::DeliverySettlement(_),
            ) => Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::DeliveryStatement,
                Vec::new(),
            )),
        }
    }

    fn encode_delivery_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        forms: &DeliveryStatementInputForms,
        delivery: DeliveryStatementTranscriptInput,
        stage_key: StageIdempotencyKey,
    ) -> EncodeStatementTranscriptReturn {
        let op = ChainFormsOperationKind::EncodeStatementTranscript;
        if delivery.caip2_chain_id.namespace() != self.member.caip2_namespace() {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::Caip2ChainId,
                Vec::new(),
            ));
        }
        let Ok(compat_view) =
            delivery
                .compatibility_statement
                .decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: forms.compatibility_statement_form,
                })
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        };
        let Ok(stmt_view) =
            delivery
                .delivery_statement
                .decode_receipt(DeliveryStatementReceiptParams {
                    accepted_form: forms.statement_form,
                })
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::DeliveryStatement,
                Vec::new(),
            ));
        };
        let (common, shared_t3): (
            &DeliveryStatementCommonContext,
            [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
        ) = match &stmt_view {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
            | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
                (&v.common, [0x91; PQ_TRANSCRIPT_DIGEST_BYTES])
            }
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
            | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => {
                (&v.common, [0x91; PQ_TRANSCRIPT_DIGEST_BYTES])
            }
            DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(v)
            | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(v)
            | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(v)
            | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(v) => {
                (&v.common, [0x91; PQ_TRANSCRIPT_DIGEST_BYTES])
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => {
                (&v.common, v.shared_t3_context_digest)
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => {
                (&v.common, v.shared_t3_context_digest)
            }
        };
        let keyed_scheme_mismatch =
            matches!(forms.asset_root_form, MerkleRootForm::PlaintextKeyed { .. })
                && common.asset_root.scheme_id() != compat_view.commitment_scheme();
        let delivery_compat_mismatch = compat_view.chain_forms()
            != self.member.to_suite_chain_forms()
            || compat_view.suite_id() != &common.suite_id
            || compat_view.capability_choice() != forms.statement_form.capability_choice()
            || compat_view.credential_form() != forms.statement_form.credential_form()
            || compat_view.identity_scope() != forms.statement_form.identity_scope()
            || compat_view.verifier_form() != forms.statement_form.verifier_form()
            || compat_view.statement_version() != forms.statement_form.statement_version()
            || compat_view.envelope_algebra() != forms.statement_form.envelope_algebra()
            || delivery.caip2_chain_id.chain_id() != common.chain_id
            || keyed_scheme_mismatch;
        if delivery_compat_mismatch
            && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed)
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        }
        let fill = self.next_jitter_or(u8::try_from(common.chain_id & 0xFF).unwrap_or(0x41));
        let metadata = DeliveryTranscriptMetadataView {
            chain_id: delivery.caip2_chain_id.chain_id(),
            suite_id: common.suite_id.clone(),
            statement_form: forms.statement_form,
            verifier_form: forms.verifier_form,
            credential_form: forms.credential_form,
            identity_scope: forms.credential_form.identity_scope(),
            purpose: common.purpose,
            entitlement_contract: common.entitlement_contract.clone(),
            asset_root_scheme: common.asset_root.scheme_id(),
            asset_root: common.asset_root,
            parameter_set_digest: common.parameter_set_digest.clone(),
            source_entitlement: common.source_entitlement.clone(),
            target_entitlement: common.target_entitlement.clone(),
            old_interval: common.old_interval.clone(),
            new_interval: common.new_interval.clone(),
            author_principal: common.author_principal.clone(),
            recipient_principal: common.recipient_principal.clone(),
            recipient_pq_key_commitment: common.recipient_pq_key_commitment.clone(),
            expiry_unix_seconds: common.expiry_unix_seconds,
        };
        let summary = StatementTranscriptBindingSummary::DeliverySettlement(Box::new(
            DeliveryStatementTranscriptSummary {
                suite_id: metadata.suite_id.clone(),
                capability_choice: forms.credential_form.capability_choice(),
                credential_form: forms.credential_form,
                identity_scope: metadata.identity_scope,
                verifier_form: forms.verifier_form,
                statement_version: forms.verifier_form.statement_version(),
                purpose: metadata.purpose,
                asset_root_scheme: metadata.asset_root_scheme,
                asset_root: metadata.asset_root,
                parameter_set_digest: metadata.parameter_set_digest.clone(),
                source_entitlement: metadata.source_entitlement.clone(),
                target_entitlement: metadata.target_entitlement.clone(),
                old_interval: metadata.old_interval.clone(),
                new_interval: metadata.new_interval.clone(),
                author_principal: metadata.author_principal.clone(),
                recipient_principal: metadata.recipient_principal.clone(),
            },
        ));
        let ChainStatementTranscriptFormDescriptor::Delivery(del_form) =
            params.expected_transcript_form
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::DeliveryStatement,
                Vec::new(),
            ));
        };
        let view = match del_form {
            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr => {
                ChainStatementTranscriptView::EvmChainedSchnorr(EvmStandardDeliveryTranscriptView {
                    metadata,
                    transcript_digest: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                    canonical_transcript_bytes: vec![fill; EVM_WORD_BYTES.saturating_mul(2)],
                })
            }
            ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22 => {
                ChainStatementTranscriptView::EvmUnchainedLnp22(EvmStandardDeliveryTranscriptView {
                    metadata,
                    transcript_digest: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                    canonical_transcript_bytes: vec![fill; EVM_WORD_BYTES.saturating_mul(2)],
                })
            }
            ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive => {
                ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                    EvmConjunctiveDeliveryTranscriptView {
                        metadata,
                        shared_t3_context_digest: shared_t3,
                        transcript_digest: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                        canonical_transcript_bytes: vec![fill; EVM_WORD_BYTES.saturating_mul(2)],
                    },
                )
            }
            ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22 => {
                ChainStatementTranscriptView::PqUnchainedLnp22(PqUnchainedDeliveryTranscriptView {
                    metadata,
                    transcript_digest: [fill; PQ_TRANSCRIPT_DIGEST_BYTES],
                    canonical_transcript_bytes: vec![fill; PQ_QRVM_WORD_BYTES],
                })
            }
            ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive => {
                ChainStatementTranscriptView::PqAlternativeDConjunctive(
                    PqConjunctiveDeliveryTranscriptView {
                        metadata,
                        shared_t3_context_digest: shared_t3,
                        transcript_digest: [fill; PQ_TRANSCRIPT_DIGEST_BYTES],
                        canonical_transcript_bytes: vec![fill; PQ_QRVM_WORD_BYTES],
                    },
                )
            }
        };
        let transcript =
            ChainStatementTranscriptProduct::try_new(ChainStatementTranscriptConstructorParams {
                form_descriptor: params.expected_transcript_form,
                view,
            })
            .expect("reference delivery transcript view encodes cleanly");
        Ok(EncodeStatementTranscriptOutput {
            transcript_form: params.expected_transcript_form,
            word_layout: self.member.word_layout(),
            transcript,
            summary,
        })
    }

    fn encode_pop_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        forms: &RecipientPopInputForms,
        pop: RecipientPopTranscriptInput,
        stage_key: StageIdempotencyKey,
    ) -> EncodeStatementTranscriptReturn {
        let op = ChainFormsOperationKind::EncodeStatementTranscript;
        if pop.caip2_chain_id.namespace() != self.member.caip2_namespace() {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::Caip2ChainId,
                Vec::new(),
            ));
        }
        let Ok(compat_view) =
            pop.compatibility_statement
                .decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: forms.compatibility_statement_form,
                })
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        };
        if pop
            .registry_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: forms.principal_form,
            })
            .is_err()
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::TargetContract,
                Vec::new(),
            ));
        }
        if pop
            .registrant_pq_key_commitment
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            })
            .is_err()
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::PqKeyCommitment,
                Vec::new(),
            ));
        }
        let Ok(pop_view) = pop
            .pop_statement
            .decode_receipt(PopStatementProductReceiptParams {
                accepted_form: forms.pop_form,
            })
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::PopStatement,
                Vec::new(),
            ));
        };
        let (suite_id, recipient_principal, public_key_digest) = match pop_view {
            PopStatementView::MlweCat5T1ShortKeyPop(v)
            | PopStatementView::MlweCat3T1ShortKeyPop(v) => {
                (v.suite_id, v.recipient_principal, v.public_key_digest)
            }
            PopStatementView::SchnorrBls12_381Pop(v) => {
                (v.suite_id, v.recipient_principal, v.public_key_digest)
            }
            PopStatementView::SchnorrBn254Pop(v) => {
                (v.suite_id, v.recipient_principal, v.public_key_digest)
            }
            PopStatementView::AlternativeDDualPop(v) => {
                (v.suite_id, v.recipient_principal, v.public_key_digest)
            }
            PopStatementView::MlKem1024PairwiseDeviceBinding(_)
            | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => {
                return Err(self.value_refusal_with_recovery(
                    op,
                    stage_key,
                    ChainFormsInputSlot::PopStatement,
                    Vec::new(),
                ));
            }
        };
        let expected_algebra = forms.pop_form.envelope_algebra();
        let pop_compat_mismatch = compat_view.chain_forms() != self.member.to_suite_chain_forms()
            || compat_view.suite_id() != &suite_id
            || compat_view.envelope_algebra() != expected_algebra
            || expected_algebra
                .capability_choice()
                .is_none_or(|cap| compat_view.capability_choice() != cap)
            || recipient_principal.form_descriptor() != forms.principal_form;
        if pop_compat_mismatch
            && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed)
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        }
        let fill = self.next_jitter_or(public_key_digest[0]);
        let registry_contract = pop.registry_contract;
        let pq_anchor = pop.registrant_pq_key_commitment;
        let ChainStatementTranscriptFormDescriptor::RecipientPop(pop_tr_form) =
            params.expected_transcript_form
        else {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::PopStatement,
                Vec::new(),
            ));
        };
        let view = match pop_tr_form {
            ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr
            | ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
            | ChainPopTranscriptFormDescriptor::EvmAlternativeDDual => {
                ChainStatementTranscriptView::EvmRecipientPop(EvmRecipientPopTranscriptView {
                    pop_form: pop_tr_form,
                    source_pop_form: forms.pop_form,
                    chain_id: pop.caip2_chain_id.chain_id(),
                    suite_id: suite_id.clone(),
                    registry_contract,
                    recipient_principal: recipient_principal.clone(),
                    recipient_pq_key_commitment: pq_anchor.clone(),
                    public_key_digest,
                    transcript_digest: [fill; EVM_TRANSCRIPT_DIGEST_BYTES],
                    canonical_transcript_bytes: vec![fill; EVM_WORD_BYTES.saturating_mul(2)],
                })
            }
            ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey
            | ChainPopTranscriptFormDescriptor::PqAlternativeDDual => {
                ChainStatementTranscriptView::PqRecipientPop(PqRecipientPopTranscriptView {
                    pop_form: pop_tr_form,
                    source_pop_form: forms.pop_form,
                    chain_id: pop.caip2_chain_id.chain_id(),
                    suite_id: suite_id.clone(),
                    registry_contract,
                    recipient_principal: recipient_principal.clone(),
                    recipient_pq_key_commitment: pq_anchor.clone(),
                    public_key_digest,
                    transcript_digest: [fill; PQ_TRANSCRIPT_DIGEST_BYTES],
                    canonical_transcript_bytes: vec![fill; PQ_QRVM_WORD_BYTES],
                })
            }
        };
        let transcript =
            ChainStatementTranscriptProduct::try_new(ChainStatementTranscriptConstructorParams {
                form_descriptor: params.expected_transcript_form,
                view,
            })
            .expect("reference PoP transcript view encodes cleanly");
        let envelope_algebra = forms.pop_form.envelope_algebra();
        let summary = StatementTranscriptBindingSummary::RecipientPopRegistration(
            RecipientPopTranscriptSummary {
                suite_id,
                envelope_algebra,
                public_key_form: EnvelopePublicKeyFormDescriptor::from_algebra(envelope_algebra),
                pop_form: forms.pop_form,
                registrant_principal: recipient_principal,
                registrant_pq_key_commitment: pq_anchor,
            },
        );
        Ok(EncodeStatementTranscriptOutput {
            transcript_form: params.expected_transcript_form,
            word_layout: self.member.word_layout(),
            transcript,
            summary,
        })
    }
}
