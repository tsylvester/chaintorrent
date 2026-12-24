//! `IChainFormsPort::encode_statement_transcript` implementation for [`EvmChainFormsConcrete`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::time::Instant;

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use chain_forms_port::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use chain_forms_port::declaration::{
    CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG, ChainFormsIdentifier, ChainFormsOperationInputForms,
    ChainFormsOperationKind, ChainFormsOperationOutputForms, ChainStatementInputForms,
    ChainStatementTranscriptConstructorParams, ChainStatementTranscriptFormDescriptor,
    ChainStatementTranscriptProduct, ChainStatementTranscriptView, ChainWordLayout,
    DeliveryStatementInputForms, DeliveryTranscriptMetadataView,
    EvmConjunctiveDeliveryTranscriptView, EvmStandardDeliveryTranscriptView,
};
use chain_forms_port::error::ChainFormsInputSlot;
use chain_forms_port::port::{
    DeliveryStatementTranscriptInput, DeliveryStatementTranscriptSummary,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptOutput, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptPayload, EncodeStatementTranscriptReturn,
    StatementTranscriptBindingSummary,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, SuiteChainFormsIdentifier,
};
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContext, DeliveryStatementReceiptParams, DeliveryStatementView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdReceiptParams, IntervalIndexReceiptParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    EvmDeliveryTranscriptFamily, EvmDeliveryTranscriptResolveParams, EvmPopTranscriptFamily,
};
use crate::error::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorDetail, EvmCodecStage, EvmIntentFieldDefect,
};

use super::interface::{EvmChainFormsConcrete, InternalConcreteReturn};
use super::support::{
    acceptance_slot_for_refusal, build_member_value_refusal_error, build_resume_by_key_error,
    decode_evm_entitlement_bytes, decode_evm_principal_bytes, decode_initial_pq_anchor_bytes,
    emit_success_event, encode_evm_abi_frame, enter_operation_span, is_all_zero, keccak256_bytes32,
};

const DELIVERY_TRANSCRIPT_MAX_ABI_BYTES: usize = 2_048;

struct DecodedDeliveryViewParts<'a> {
    common: &'a DeliveryStatementCommonContext,
    previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

fn decompose_delivery_view(view: &DeliveryStatementView) -> DecodedDeliveryViewParts<'_> {
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
            DecodedDeliveryViewParts {
                common: &v.common,
                previous_envelope_digest: None,
                shared_t3_context_digest: None,
            }
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => {
            DecodedDeliveryViewParts {
                common: &v.common,
                previous_envelope_digest: Some(v.previous_envelope_digest),
                shared_t3_context_digest: None,
            }
        }
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(v)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(v) => DecodedDeliveryViewParts {
            common: &v.common,
            previous_envelope_digest: None,
            shared_t3_context_digest: None,
        },
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(v) => {
            DecodedDeliveryViewParts {
                common: &v.common,
                previous_envelope_digest: None,
                shared_t3_context_digest: Some(v.shared_t3_context_digest),
            }
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(v)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(v) => {
            DecodedDeliveryViewParts {
                common: &v.common,
                previous_envelope_digest: Some(v.previous_envelope_digest),
                shared_t3_context_digest: Some(v.shared_t3_context_digest),
            }
        }
    }
}

impl EvmChainFormsConcrete {
    pub(super) fn handle_encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        let operation = ChainFormsOperationKind::EncodeStatementTranscript;
        let stage_key = payload.idempotency_key;
        let span = enter_operation_span(operation, stage_key);
        let _entered = span.enter();
        let started_at = Instant::now();

        let EncodeStatementTranscriptInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(build_resume_by_key_error(started_at, operation, stage_key));
        };

        match self.encode_statement_fresh(params, input) {
            Ok(output) => {
                emit_success_event(started_at, operation, output.transcript_form.name());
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

    fn encode_statement_fresh(
        &self,
        params: EncodeStatementTranscriptParams,
        input: EncodeStatementTranscriptInput,
    ) -> InternalConcreteReturn<EncodeStatementTranscriptOutput> {
        if params.expected_transcript_form.chain_forms_identifier() != ChainFormsIdentifier::Evm {
            return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::StatementTranscript,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        match (params.input_forms, input) {
            (
                ChainStatementInputForms::DeliveryStatement(forms),
                EncodeStatementTranscriptInput::DeliverySettlement(delivery),
            ) => self.encode_delivery_statement_fresh(params, forms, delivery),
            (
                ChainStatementInputForms::RecipientPopRegistration(forms),
                EncodeStatementTranscriptInput::RecipientPopRegistration(pop),
            ) => self.encode_recipient_pop_fresh(params, forms, pop),
            (
                ChainStatementInputForms::DeliveryStatement(_),
                EncodeStatementTranscriptInput::RecipientPopRegistration(_),
            ) => Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            }),
            (
                ChainStatementInputForms::RecipientPopRegistration(_),
                EncodeStatementTranscriptInput::DeliverySettlement(_),
            ) => Err(EvmChainFormsErrorDetail::PopTranscript {
                family: EvmPopTranscriptFamily::ClassicalSchnorr,
                slot: ChainFormsInputSlot::PopStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            }),
        }
    }

    pub(super) fn verify_statement_acceptance(
        &self,
        params: EncodeStatementTranscriptParams,
    ) -> InternalConcreteReturn<()> {
        let computed = accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: self.declaration.port_declaration(),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::EncodeStatementTranscript(
                    params.input_forms,
                ),
                single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .map_err(|source| EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: acceptance_slot_for_refusal(&source),
            source,
        })?;
        match computed {
            ChainFormsOperationOutputForms::StatementTranscript(computed_form)
                if computed_form == params.expected_transcript_form =>
            {
                Ok(())
            }
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_) => {
                Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                    family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                    slot: ChainFormsInputSlot::StatementTranscript,
                    defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                })
            }
        }
    }

    fn encode_delivery_statement_fresh(
        &self,
        params: EncodeStatementTranscriptParams,
        forms: DeliveryStatementInputForms,
        delivery: DeliveryStatementTranscriptInput,
    ) -> InternalConcreteReturn<EncodeStatementTranscriptOutput> {
        if delivery.caip2_chain_id.namespace() != Caip2ChainNamespace::Eip155 {
            return Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot: ChainFormsInputSlot::Caip2ChainId,
                defect: EvmIntentFieldDefect::InvalidCaip2ChainReference,
            });
        }
        if delivery.compatibility_statement.form_descriptor() != params.expected_compatibility_form
            || delivery.compatibility_statement.form_descriptor()
                != forms.compatibility_statement_form
        {
            return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        if delivery.delivery_statement.form_descriptor() != forms.statement_form {
            return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }
        self.verify_statement_acceptance(params)?;

        let compat = delivery
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: forms.compatibility_statement_form,
            })
            .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?;
        let stmt_view = delivery
            .delivery_statement
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: forms.statement_form,
            })
            .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
                family: EvmDeliveryTranscriptFamily::ChainedSchnorr,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?;
        let parts = decompose_delivery_view(&stmt_view);
        let common = parts.common;
        let family = self
            .declaration
            .resolve_delivery_transcript_family(EvmDeliveryTranscriptResolveParams {
                statement_form: forms.statement_form,
                purpose: common.purpose,
            })
            .map_err(EvmChainFormsErrorDetail::Declaration)?;

        let keyed_mismatch = matches!(forms.asset_root_form, MerkleRootForm::PlaintextKeyed { .. })
            && common.asset_root.scheme_id() != compat.commitment_scheme();
        if compat.chain_forms() != SuiteChainFormsIdentifier::Evm
            || !self
                .declaration
                .admits_capability_choice(compat.capability_choice())
            || compat.suite_id() != &common.suite_id
            || delivery.caip2_chain_id.chain_id() != common.chain_id
            || common.purpose != forms.purpose
            || compat.capability_choice() != forms.statement_form.capability_choice()
            || compat.credential_form() != forms.statement_form.credential_form()
            || compat.identity_scope() != forms.statement_form.identity_scope()
            || compat.verifier_form() != forms.statement_form.verifier_form()
            || compat.statement_version() != forms.statement_form.statement_version()
            || compat.envelope_algebra() != forms.statement_form.envelope_algebra()
            || !self
                .declaration
                .admits_commitment_scheme(compat.commitment_scheme())
            || !self
                .declaration
                .admits_commitment_scheme(common.asset_root.scheme_id())
            || forms.asset_root_form.scheme_id() != Some(common.asset_root.scheme_id())
            || keyed_mismatch
        {
            return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                family,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            });
        }

        let suite_id_bytes = common
            .suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
                family,
                slot: ChainFormsInputSlot::CompatibilitySuite,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?
            .bytes;
        let contract_bytes = decode_evm_principal_bytes(
            &common.entitlement_contract,
            ChainFormsInputSlot::TargetContract,
        )
        .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
            family,
            slot: ChainFormsInputSlot::TargetContract,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        })?;
        let param_digest_bytes = common
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
                family,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?
            .bytes;
        let source_ent_bytes = decode_evm_entitlement_bytes(
            &common.source_entitlement,
            ChainFormsInputSlot::DeliveryStatement,
        )?;
        let target_ent_bytes = decode_evm_entitlement_bytes(
            &common.target_entitlement,
            ChainFormsInputSlot::DeliveryStatement,
        )?;
        let old_interval = common
            .old_interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: forms.old_interval_form,
            })
            .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
                family,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?
            .interval;
        let new_interval = common
            .new_interval
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: forms.new_interval_form,
            })
            .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
                family,
                slot: ChainFormsInputSlot::DeliveryStatement,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })?
            .interval;
        let author_bytes = decode_evm_principal_bytes(
            &common.author_principal,
            ChainFormsInputSlot::ActingIdentity,
        )
        .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
            family,
            slot: ChainFormsInputSlot::ActingIdentity,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        })?;
        let recipient_bytes = decode_evm_principal_bytes(
            &common.recipient_principal,
            ChainFormsInputSlot::DeliveryStatement,
        )
        .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
            family,
            slot: ChainFormsInputSlot::DeliveryStatement,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        })?;
        let recipient_pq_bytes = decode_initial_pq_anchor_bytes(
            &common.recipient_pq_key_commitment,
            ChainFormsInputSlot::PqKeyCommitment,
        )
        .map_err(|_| EvmChainFormsErrorDetail::DeliveryTranscript {
            family,
            slot: ChainFormsInputSlot::PqKeyCommitment,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        })?;

        let tag_len = CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.len();
        let mut descriptors = vec![
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: tag_len,
                max_bytes: tag_len,
            }),
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint256,
            FieldDescriptor::Uint256,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
        ];
        let mut fields = vec![
            FieldValue::Bytes(CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.to_vec()),
            FieldValue::Uint64(common.chain_id),
            FieldValue::Bytes64(suite_id_bytes),
            FieldValue::Uint8(forms.statement_form.wire_code()),
            FieldValue::Uint8(forms.verifier_form.wire_code()),
            FieldValue::Uint8(forms.credential_form.wire_code()),
            FieldValue::Uint8(forms.statement_form.identity_scope().wire_code()),
            FieldValue::Uint16(common.purpose.wire_code()),
            FieldValue::Bytes20(contract_bytes),
            FieldValue::Uint8(common.asset_root.scheme_id().wire_code()),
            FieldValue::Bytes64(common.asset_root.to_bytes()),
            FieldValue::Bytes64(param_digest_bytes),
            FieldValue::Uint256(source_ent_bytes),
            FieldValue::Uint256(target_ent_bytes),
            FieldValue::Uint64(old_interval),
            FieldValue::Uint64(new_interval),
            FieldValue::Bytes20(author_bytes),
            FieldValue::Bytes20(recipient_bytes),
            FieldValue::Bytes64(recipient_pq_bytes),
            FieldValue::Uint64(common.expiry_unix_seconds),
        ];
        if let Some(shared_t3) = parts.shared_t3_context_digest {
            if is_all_zero(&shared_t3) {
                return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                    family,
                    slot: ChainFormsInputSlot::DeliveryStatement,
                    defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                });
            }
            descriptors.push(FieldDescriptor::Bytes64);
            fields.push(FieldValue::Bytes64(shared_t3));
        }
        if forms.statement_form.chains_previous_envelope() {
            let Some(prev_digest) = parts.previous_envelope_digest else {
                return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                    family,
                    slot: ChainFormsInputSlot::DeliveryStatement,
                    defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                });
            };
            descriptors.push(FieldDescriptor::Bytes64);
            fields.push(FieldValue::Bytes64(prev_digest));
        }

        let canonical_transcript_bytes = encode_evm_abi_frame(
            &self.codec,
            EvmCodecStage::DeliveryTranscriptEncoding,
            ChainFormsInputSlot::DeliveryStatement,
            descriptors,
            fields,
            DELIVERY_TRANSCRIPT_MAX_ABI_BYTES,
        )?;
        let transcript_digest = keccak256_bytes32(&canonical_transcript_bytes);

        let metadata = DeliveryTranscriptMetadataView {
            chain_id: common.chain_id,
            suite_id: common.suite_id.clone(),
            statement_form: forms.statement_form,
            verifier_form: forms.verifier_form,
            credential_form: forms.credential_form,
            identity_scope: forms.statement_form.identity_scope(),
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
                capability_choice: forms.statement_form.capability_choice(),
                credential_form: metadata.credential_form,
                identity_scope: metadata.identity_scope,
                verifier_form: metadata.verifier_form,
                statement_version: forms.statement_form.statement_version(),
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
        let transcript_form =
            ChainStatementTranscriptFormDescriptor::Delivery(family.to_port_descriptor());
        let transcript_view = match family {
            EvmDeliveryTranscriptFamily::ChainedSchnorr => {
                ChainStatementTranscriptView::EvmChainedSchnorr(EvmStandardDeliveryTranscriptView {
                    metadata,
                    transcript_digest,
                    canonical_transcript_bytes,
                })
            }
            EvmDeliveryTranscriptFamily::UnchainedLnp22 => {
                ChainStatementTranscriptView::EvmUnchainedLnp22(EvmStandardDeliveryTranscriptView {
                    metadata,
                    transcript_digest,
                    canonical_transcript_bytes,
                })
            }
            EvmDeliveryTranscriptFamily::AlternativeDConjunctive => {
                let Some(shared_t3_context_digest) = parts.shared_t3_context_digest else {
                    return Err(EvmChainFormsErrorDetail::DeliveryTranscript {
                        family,
                        slot: ChainFormsInputSlot::DeliveryStatement,
                        defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
                    });
                };
                ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                    EvmConjunctiveDeliveryTranscriptView {
                        metadata,
                        shared_t3_context_digest,
                        transcript_digest,
                        canonical_transcript_bytes,
                    },
                )
            }
        };
        let transcript =
            ChainStatementTranscriptProduct::try_new(ChainStatementTranscriptConstructorParams {
                form_descriptor: transcript_form,
                view: transcript_view,
            })
            .map_err(EvmChainFormsErrorDetail::PortDeclaration)?;

        Ok(EncodeStatementTranscriptOutput {
            transcript_form,
            word_layout: ChainWordLayout::EvmWords256,
            transcript,
            summary,
        })
    }
}
