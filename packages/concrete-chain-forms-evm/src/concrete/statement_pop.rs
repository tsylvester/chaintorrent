//! On-chain recipient PoP registration statement-transcript encoding (`encode_recipient_pop_fresh`) for [`super::statement`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use chain_forms_port::declaration::{
    CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG, ChainStatementTranscriptConstructorParams,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptProduct,
    ChainStatementTranscriptView, ChainWordLayout, EvmRecipientPopTranscriptView,
    RecipientPopInputForms,
};
use chain_forms_port::error::ChainFormsInputSlot;
use chain_forms_port::port::{
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams, RecipientPopTranscriptInput,
    RecipientPopTranscriptSummary, StatementTranscriptBindingSummary,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementProductReceiptParams, PopStatementView,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::{EvmPopTranscriptFamily, EvmPopTranscriptResolveParams};
use crate::error::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorDetail, EvmCodecStage, EvmIntentFieldDefect,
};

use super::interface::{EvmChainFormsConcrete, InternalConcreteReturn};
use super::support::{
    decode_evm_principal_bytes, decode_initial_pq_anchor_bytes, encode_evm_abi_frame,
    keccak256_bytes32,
};

const POP_TRANSCRIPT_MAX_ABI_BYTES: usize = 1_024;

impl EvmChainFormsConcrete {
    pub(super) fn encode_recipient_pop_fresh(
        &self,
        params: EncodeStatementTranscriptParams,
        forms: RecipientPopInputForms,
        pop: RecipientPopTranscriptInput,
    ) -> InternalConcreteReturn<EncodeStatementTranscriptOutput> {
        if pop.caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155 {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::Caip2ChainId,
                defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
            });
        }
        if pop.compatibility_statement.form_descriptor() != params.expected_compatibility_form
            || pop.compatibility_statement.form_descriptor() != forms.compatibility_statement_form
        {
            return Err(EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        if pop.registry_contract.form_descriptor() != PrincipalIdFormDescriptor::EvmBytes20
            || pop.registry_contract.form_descriptor() != forms.principal_form
        {
            return Err(EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::TargetContract,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        if pop.registrant_pq_key_commitment.form_descriptor()
            != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
            || pop.registrant_pq_key_commitment.form_descriptor() != forms.pq_anchor_form
        {
            return Err(EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::PqKeyCommitment,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        if pop.pop_statement.form_descriptor() != forms.pop_form {
            return Err(EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::PopStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        self.verify_statement_acceptance(params)?;

        let pop_family = self
            .declaration
            .resolve_pop_transcript_family(EvmPopTranscriptResolveParams {
                pop_form: forms.pop_form,
            })
            .map_err(EvmChainFormsErrorDetail::Declaration)?;
        let compat = pop
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: forms.compatibility_statement_form,
            })
            .map_err(|_| EvmChainFormsErrorDetail::PopTranscript {
                family: pop_family,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?;
        let registry_bytes =
            decode_evm_principal_bytes(&pop.registry_contract, ChainFormsInputSlot::TargetContract)
                .map_err(|_| EvmChainFormsErrorDetail::PopTranscript {
                    family: pop_family,
                    slot: ChainFormsInputSlot::TargetContract,
                    defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                })?;
        let registrant_pq_bytes = decode_initial_pq_anchor_bytes(
            &pop.registrant_pq_key_commitment,
            ChainFormsInputSlot::PqKeyCommitment,
        )
        .map_err(|_| EvmChainFormsErrorDetail::PopTranscript {
            family: pop_family,
            slot: ChainFormsInputSlot::PqKeyCommitment,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        })?;
        let pop_view = pop
            .pop_statement
            .decode_receipt(PopStatementProductReceiptParams {
                accepted_form: forms.pop_form,
            })
            .map_err(|_| EvmChainFormsErrorDetail::PopTranscript {
                family: pop_family,
                slot: ChainFormsInputSlot::PopStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?;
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
                return Err(EvmChainFormsErrorDetail::PopTranscript {
                    family: pop_family,
                    slot: ChainFormsInputSlot::PopStatement,
                    defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                });
            }
        };

        let envelope_algebra = forms.pop_form.envelope_algebra();
        if compat.chain_forms() != SuiteChainFormsIdentifier::Evm
            || !self
                .declaration
                .admits_capability_choice(compat.capability_choice())
            || compat.suite_id() != &suite_id
            || compat.envelope_algebra() != envelope_algebra
            || envelope_algebra.capability_choice() != Some(compat.capability_choice())
        {
            return Err(EvmChainFormsErrorDetail::PopTranscript {
                family: pop_family,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        let recipient_bytes =
            decode_evm_principal_bytes(&recipient_principal, ChainFormsInputSlot::PopStatement)
                .map_err(|_| EvmChainFormsErrorDetail::PopTranscript {
                    family: pop_family,
                    slot: ChainFormsInputSlot::PopStatement,
                    defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                })?;
        let suite_id_bytes = suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| EvmChainFormsErrorDetail::PopTranscript {
                family: pop_family,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?
            .bytes;

        let public_key_form = EnvelopePublicKeyFormDescriptor::from_algebra(envelope_algebra);
        let tag_len = CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.len();
        let canonical_transcript_bytes = encode_evm_abi_frame(
            &self.codec,
            EvmCodecStage::PopTranscriptEncoding,
            ChainFormsInputSlot::PopStatement,
            vec![
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: tag_len,
                    max_bytes: tag_len,
                }),
                FieldDescriptor::Uint64,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint8,
                FieldDescriptor::Bytes20,
                FieldDescriptor::Bytes20,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Bytes64,
            ],
            vec![
                FieldValue::Bytes(CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.to_vec()),
                FieldValue::Uint64(pop.caip2_chain_id.chain_id()),
                FieldValue::Bytes64(suite_id_bytes),
                FieldValue::Uint8(forms.pop_form.wire_code()),
                FieldValue::Uint8(envelope_algebra.wire_code()),
                FieldValue::Uint8(public_key_form.wire_code()),
                FieldValue::Bytes20(registry_bytes),
                FieldValue::Bytes20(recipient_bytes),
                FieldValue::Bytes64(registrant_pq_bytes),
                FieldValue::Bytes64(public_key_digest),
            ],
            POP_TRANSCRIPT_MAX_ABI_BYTES,
        )?;
        let transcript_digest = keccak256_bytes32(&canonical_transcript_bytes);

        let port_pop_form = pop_family.to_port_descriptor();
        let transcript_form = ChainStatementTranscriptFormDescriptor::RecipientPop(port_pop_form);
        let transcript =
            ChainStatementTranscriptProduct::try_new(ChainStatementTranscriptConstructorParams {
                form_descriptor: transcript_form,
                view: ChainStatementTranscriptView::EvmRecipientPop(
                    EvmRecipientPopTranscriptView {
                        pop_form: port_pop_form,
                        source_pop_form: forms.pop_form,
                        chain_id: pop.caip2_chain_id.chain_id(),
                        suite_id: suite_id.clone(),
                        registry_contract: pop.registry_contract,
                        recipient_principal: recipient_principal.clone(),
                        recipient_pq_key_commitment: pop.registrant_pq_key_commitment.clone(),
                        public_key_digest,
                        transcript_digest,
                        canonical_transcript_bytes,
                    },
                ),
            })
            .map_err(EvmChainFormsErrorDetail::PortDeclaration)?;

        Ok(EncodeStatementTranscriptOutput {
            transcript_form,
            word_layout: ChainWordLayout::EvmWords256,
            transcript,
            summary: StatementTranscriptBindingSummary::RecipientPopRegistration(
                RecipientPopTranscriptSummary {
                    suite_id,
                    envelope_algebra,
                    public_key_form,
                    pop_form: forms.pop_form,
                    registrant_principal: recipient_principal,
                    registrant_pq_key_commitment: pop.registrant_pq_key_commitment,
                },
            ),
        })
    }
}
