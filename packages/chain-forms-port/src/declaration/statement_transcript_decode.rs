//! Receipt-decoder conformance check [`ChainStatementTranscriptProduct::decode_receipt`] for [`super`].

use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::digest_and_wire::{
    FrameCursor, decode_asset_root, decode_entitlement_product, decode_initial_pq_anchor,
    decode_interval_product, decode_param_digest_product, decode_principal_product,
    decode_suite_id_product,
};
use super::interface::{
    CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG, ChainDeliveryTranscriptFormDescriptor,
    ChainFormsEncodingVersion, ChainFormsIdentifier, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, EVM_TRANSCRIPT_DIGEST_BYTES,
    MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES,
};
use super::interface_error::ChainFormsDeclarationError;
use super::interface_products::{
    ChainStatementTranscriptConstructorParams, ChainStatementTranscriptDecodeReceiptReturn,
    ChainStatementTranscriptProduct, ChainStatementTranscriptReceiptParams,
    ChainStatementTranscriptView, DeliveryTranscriptMetadataView,
    EvmConjunctiveDeliveryTranscriptView, EvmRecipientPopTranscriptView,
    EvmStandardDeliveryTranscriptView, PqConjunctiveDeliveryTranscriptView,
    PqRecipientPopTranscriptView, PqUnchainedDeliveryTranscriptView,
};

const fn principal_byte_len(form: PrincipalIdFormDescriptor) -> usize {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => EVM_PRINCIPAL_ID_BYTES,
        PrincipalIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    }
}

const fn entitlement_byte_len(form: EntitlementIdFormDescriptor) -> usize {
    match form {
        EntitlementIdFormDescriptor::EvmUint256 => EVM_UINT256_ENTITLEMENT_ID_BYTES,
        EntitlementIdFormDescriptor::ProtocolBytes64 => BYTES64_IDENTIFIER_BYTES,
    }
}

fn decode_delivery_view(
    cursor: &mut FrameCursor<'_>,
    delivery_form: ChainDeliveryTranscriptFormDescriptor,
) -> ChainStatementTranscriptDecodeReceiptReturn {
    let expected_principal_form = delivery_form.principal_form();
    let expected_entitlement_form = delivery_form.entitlement_form();
    let p_len = principal_byte_len(expected_principal_form);
    let e_len = entitlement_byte_len(expected_entitlement_form);

    let chain_id = cursor.read_u64_be()?;
    let suite_bytes = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let stmt_code = cursor.read_u8()?;
    let vf_code = cursor.read_u8()?;
    let cf_code = cursor.read_u8()?;
    let scope_code = cursor.read_u8()?;
    let purpose_code = cursor.read_u16_be()?;
    let principal_form_code = cursor.read_u8()?;
    let wire_principal_form = PrincipalIdFormDescriptor::try_from_wire_code(principal_form_code)
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
    if wire_principal_form != expected_principal_form {
        return Err(ChainFormsDeclarationError::InvalidPrincipalByteWidth {
            form_descriptor: expected_principal_form,
            actual_bytes: principal_byte_len(wire_principal_form),
        });
    }
    let contract_raw = cursor.read_slice(p_len)?;
    let root_scheme_code = cursor.read_u8()?;
    let root_bytes = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let param_digest_bytes = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let entitlement_form_code = cursor.read_u8()?;
    let wire_entitlement_form =
        EntitlementIdFormDescriptor::try_from_wire_code(entitlement_form_code)
            .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
    if wire_entitlement_form != expected_entitlement_form {
        return Err(ChainFormsDeclarationError::InvalidEntitlementByteWidth {
            form_descriptor: expected_entitlement_form,
            actual_bytes: entitlement_byte_len(wire_entitlement_form),
        });
    }
    let source_ent_raw = cursor.read_slice(e_len)?;
    let target_ent_raw = cursor.read_slice(e_len)?;
    let old_interval_raw = cursor.read_u64_be()?;
    let new_interval_raw = cursor.read_u64_be()?;
    let author_raw = cursor.read_slice(p_len)?;
    let recipient_raw = cursor.read_slice(p_len)?;
    let pq_scheme_code = cursor.read_u16_be()?;
    let pq_commitment_bytes = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let expiry_unix_seconds = cursor.read_u64_be()?;

    let statement_form = DeliveryStatementFormDescriptor::try_from_wire_code(stmt_code)
        .map_err(ChainFormsDeclarationError::DeliveryStatements)?;
    let verifier_form = VerifierForm::try_from_wire_code(vf_code)
        .map_err(ChainFormsDeclarationError::DeliveryStatements)?;
    let credential_form = CredentialForm::try_from_wire_code(cf_code)
        .map_err(ChainFormsDeclarationError::CredentialForms)?;
    let identity_scope = IdentityScope::try_from_wire_code(scope_code)
        .map_err(ChainFormsDeclarationError::CredentialForms)?;
    let purpose = DeliveryPurpose::try_from_wire_code(purpose_code)
        .map_err(ChainFormsDeclarationError::DeliveryStatements)?;
    let asset_root_scheme = CommitmentSchemeId::try_from_wire_code(root_scheme_code)
        .map_err(ChainFormsDeclarationError::MerkleCommitment)?;
    let pq_scheme = SignatureSchemeId::try_from_wire_code(pq_scheme_code)
        .map_err(ChainFormsDeclarationError::KeyCommitment)?;

    let metadata = DeliveryTranscriptMetadataView {
        chain_id,
        suite_id: decode_suite_id_product(suite_bytes)?,
        statement_form,
        verifier_form,
        credential_form,
        identity_scope,
        purpose,
        entitlement_contract: decode_principal_product(expected_principal_form, contract_raw)?,
        asset_root_scheme,
        asset_root: decode_asset_root(asset_root_scheme, root_bytes)?,
        parameter_set_digest: decode_param_digest_product(param_digest_bytes)?,
        source_entitlement: decode_entitlement_product(expected_entitlement_form, source_ent_raw)?,
        target_entitlement: decode_entitlement_product(expected_entitlement_form, target_ent_raw)?,
        old_interval: decode_interval_product(old_interval_raw)?,
        new_interval: decode_interval_product(new_interval_raw)?,
        author_principal: decode_principal_product(expected_principal_form, author_raw)?,
        recipient_principal: decode_principal_product(expected_principal_form, recipient_raw)?,
        recipient_pq_key_commitment: decode_initial_pq_anchor(pq_scheme, pq_commitment_bytes)?,
        expiry_unix_seconds,
    };

    match delivery_form {
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr => {
            let transcript_digest = cursor.read_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::EvmChainedSchnorr(
                EvmStandardDeliveryTranscriptView {
                    metadata,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22 => {
            let transcript_digest = cursor.read_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::EvmUnchainedLnp22(
                EvmStandardDeliveryTranscriptView {
                    metadata,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
        ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive => {
            let shared_t3_context_digest =
                cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
            let transcript_digest = cursor.read_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::EvmAlternativeDConjunctive(
                EvmConjunctiveDeliveryTranscriptView {
                    metadata,
                    shared_t3_context_digest,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
        ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22 => {
            let transcript_digest = cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::PqUnchainedLnp22(
                PqUnchainedDeliveryTranscriptView {
                    metadata,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
        ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive => {
            let shared_t3_context_digest =
                cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
            let transcript_digest = cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::PqAlternativeDConjunctive(
                PqConjunctiveDeliveryTranscriptView {
                    metadata,
                    shared_t3_context_digest,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
    }
}

fn decode_pop_view(
    cursor: &mut FrameCursor<'_>,
    expected_pop_form: ChainPopTranscriptFormDescriptor,
) -> ChainStatementTranscriptDecodeReceiptReturn {
    let expected_outer = ChainStatementTranscriptFormDescriptor::RecipientPop(expected_pop_form);
    let pop_form_code = cursor.read_u8()?;
    let wire_pop_form = ChainPopTranscriptFormDescriptor::try_from_wire_code(pop_form_code)?;
    if wire_pop_form != expected_pop_form {
        return Err(
            ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                expected_form: expected_outer,
                actual_form: ChainStatementTranscriptFormDescriptor::RecipientPop(wire_pop_form),
            },
        );
    }
    let source_pop_code = cursor.read_u8()?;
    let source_pop_form = PopStatementFormDescriptor::try_from_wire_code(source_pop_code)
        .map_err(ChainFormsDeclarationError::EnvelopeForms)?;
    let chain_id = cursor.read_u64_be()?;
    let suite_bytes = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let principal_form_code = cursor.read_u8()?;
    let wire_principal_form = PrincipalIdFormDescriptor::try_from_wire_code(principal_form_code)
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
    let expected_principal_form = expected_pop_form.principal_form();
    if wire_principal_form != expected_principal_form {
        return Err(ChainFormsDeclarationError::InvalidPrincipalByteWidth {
            form_descriptor: expected_principal_form,
            actual_bytes: principal_byte_len(wire_principal_form),
        });
    }
    let p_len = principal_byte_len(expected_principal_form);
    let registry_raw = cursor.read_slice(p_len)?;
    let recipient_raw = cursor.read_slice(p_len)?;
    let pq_scheme_code = cursor.read_u16_be()?;
    let pq_commitment_bytes = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let public_key_digest = cursor.read_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>()?;
    let pq_scheme = SignatureSchemeId::try_from_wire_code(pq_scheme_code)
        .map_err(ChainFormsDeclarationError::KeyCommitment)?;

    let suite_id = decode_suite_id_product(suite_bytes)?;
    let registry_contract = decode_principal_product(expected_principal_form, registry_raw)?;
    let recipient_principal = decode_principal_product(expected_principal_form, recipient_raw)?;
    let recipient_pq_key_commitment = decode_initial_pq_anchor(pq_scheme, pq_commitment_bytes)?;

    match expected_pop_form.chain_forms_identifier() {
        ChainFormsIdentifier::Evm => {
            let transcript_digest = cursor.read_fixed_bytes::<EVM_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::EvmRecipientPop(
                EvmRecipientPopTranscriptView {
                    pop_form: expected_pop_form,
                    source_pop_form,
                    chain_id,
                    suite_id,
                    registry_contract,
                    recipient_principal,
                    recipient_pq_key_commitment,
                    public_key_digest,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
        ChainFormsIdentifier::Pq => {
            let transcript_digest = cursor.read_fixed_bytes::<PQ_TRANSCRIPT_DIGEST_BYTES>()?;
            let canonical_transcript_bytes = cursor.read_u32_prefixed_slice()?.to_vec();
            Ok(ChainStatementTranscriptView::PqRecipientPop(
                PqRecipientPopTranscriptView {
                    pop_form: expected_pop_form,
                    source_pop_form,
                    chain_id,
                    suite_id,
                    registry_contract,
                    recipient_principal,
                    recipient_pq_key_commitment,
                    public_key_digest,
                    transcript_digest,
                    canonical_transcript_bytes,
                },
            ))
        }
    }
}

impl ChainStatementTranscriptProduct {
    /// Receipt-decoder conformance check validating `params.accepted_form`, `ChainFormsEncodingVersion::V1`, domain framing, no trailing bytes, upstream product invariants, word alignment, and canonical `V1` re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: ChainStatementTranscriptReceiptParams,
    ) -> ChainStatementTranscriptDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(
                ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        let Some(&leading_byte) = self.encoding.first() else {
            return Err(ChainFormsDeclarationError::EmptyProductEncoding);
        };
        let version =
            ChainFormsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
                ChainFormsDeclarationError::UnsupportedEncodingVersion {
                    wire_code: leading_byte,
                }
            })?;
        match version {
            ChainFormsEncodingVersion::V1 => {}
        }
        if self.encoding.len() > MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES {
            return Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
                actual_bytes: self.encoding.len(),
                max_bytes: MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
            });
        }

        let mut cursor = FrameCursor::new(&self.encoding, 1);
        cursor.expect_domain_tag(CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG)?;
        let wire_form_code = cursor.read_u8()?;
        let wire_form = ChainStatementTranscriptFormDescriptor::try_from_wire_code(wire_form_code)?;
        if wire_form != params.accepted_form {
            return Err(
                ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: wire_form,
                },
            );
        }

        let view = match params.accepted_form {
            ChainStatementTranscriptFormDescriptor::Delivery(delivery_form) => {
                decode_delivery_view(&mut cursor, delivery_form)?
            }
            ChainStatementTranscriptFormDescriptor::RecipientPop(pop_form) => {
                decode_pop_view(&mut cursor, pop_form)?
            }
        };
        cursor.finish_no_trailing()?;

        let reencoded = Self::try_new(ChainStatementTranscriptConstructorParams {
            form_descriptor: params.accepted_form,
            view: view.clone(),
        })?;
        if reencoded.encoding != self.encoding {
            return Err(ChainFormsDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }
}
