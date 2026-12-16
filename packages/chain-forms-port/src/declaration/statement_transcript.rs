//! [`ChainStatementTranscriptProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), and chunk-folded `KMAC256` keyed digest (`keyed_digest`).

use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::ProductKeyedDigestParams;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
};

use super::digest_and_wire::{
    PRODUCT_TAG_STATEMENT_TRANSCRIPT, checked_add_len, checked_u32_len,
    compute_public_keyed_digest, extract_entitlement_bytes, extract_initial_pq_anchor,
    extract_interval_u64, extract_param_digest_bytes, extract_principal_bytes,
    extract_suite_id_bytes, is_all_zero,
};
use super::interface::{
    CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG, ChainDeliveryTranscriptFormDescriptor,
    ChainFormsEncodingVersion, ChainFormsIdentifier, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout, InternalBytesReturn,
    InternalUnitReturn, MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
    MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES, MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES,
};
use super::interface_error::ChainFormsDeclarationError;
use super::interface_products::{
    ChainFormsKeyedDigestReturn, ChainStatementTranscriptConstructorParams,
    ChainStatementTranscriptProduct, ChainStatementTranscriptTryNewReturn,
    ChainStatementTranscriptView, DeliveryTranscriptMetadataView,
};

pub(super) fn validate_purpose_transitions(
    purpose: DeliveryPurpose,
    source_entitlement_bytes: &[u8],
    target_entitlement_bytes: &[u8],
    old_interval: u64,
    new_interval: u64,
    author_principal_bytes: &[u8],
    recipient_principal_bytes: &[u8],
) -> InternalUnitReturn {
    let entitlements_distinct = source_entitlement_bytes != target_entitlement_bytes;
    if entitlements_distinct != purpose.requires_distinct_entitlements() {
        return Err(ChainFormsDeclarationError::EntitlementRelationViolation { purpose });
    }
    let valid_interval = match purpose {
        DeliveryPurpose::Mint => {
            purpose.records_genesis_new_interval() && old_interval == 0 && new_interval == 0
        }
        DeliveryPurpose::Grant => purpose.records_genesis_new_interval() && new_interval == 0,
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
            !purpose.records_genesis_new_interval()
                && old_interval.checked_add(1) == Some(new_interval)
        }
    };
    if !valid_interval {
        return Err(ChainFormsDeclarationError::IntervalTransitionViolation {
            purpose,
            old_interval,
            new_interval,
        });
    }
    if purpose.requires_distinct_principals() && author_principal_bytes == recipient_principal_bytes
    {
        return Err(ChainFormsDeclarationError::SelfTransferPrincipalRefused { purpose });
    }
    Ok(())
}

pub(super) fn validate_statement_wire_slice(
    word_layout: ChainWordLayout,
    canonical_transcript_bytes: &[u8],
) -> InternalUnitReturn {
    let actual_bytes = canonical_transcript_bytes.len();
    if !(MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES..=MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES)
        .contains(&actual_bytes)
    {
        return Err(
            ChainFormsDeclarationError::StatementTranscriptWireLengthOutOfBounds {
                min_bytes: MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES,
                max_bytes: MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES,
                actual_bytes,
            },
        );
    }
    if !word_layout.is_word_aligned(actual_bytes) {
        return Err(ChainFormsDeclarationError::TranscriptNotWordAligned {
            word_layout,
            word_bytes: word_layout.word_bytes(),
            actual_bytes,
        });
    }
    if is_all_zero(canonical_transcript_bytes) {
        return Err(ChainFormsDeclarationError::ZeroCanonicalTranscriptBytes);
    }
    Ok(())
}

fn serialize_delivery_transcript(
    outer_form: ChainStatementTranscriptFormDescriptor,
    delivery_form: ChainDeliveryTranscriptFormDescriptor,
    metadata: &DeliveryTranscriptMetadataView,
    shared_t3_context_digest: Option<&[u8]>,
    transcript_digest: &[u8],
    canonical_transcript_bytes: &[u8],
) -> InternalBytesReturn {
    let chain_forms = delivery_form.chain_forms_identifier();
    if !delivery_form.admits_statement_form(metadata.statement_form) {
        return Err(
            ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                chain_forms,
                statement_form: metadata.statement_form,
            },
        );
    }
    if metadata.verifier_form != metadata.statement_form.verifier_form()
        || metadata.credential_form != metadata.statement_form.credential_form()
        || metadata.identity_scope != metadata.statement_form.identity_scope()
    {
        return Err(ChainFormsDeclarationError::DeliveryCollaboratorMismatch {
            statement_form: metadata.statement_form,
            verifier_form: metadata.verifier_form,
            credential_form: metadata.credential_form,
            identity_scope: metadata.identity_scope,
        });
    }
    if !metadata.statement_form.admits_purpose(metadata.purpose) {
        return Err(
            ChainFormsDeclarationError::PurposeDisallowedForStatementForm {
                statement_form: metadata.statement_form,
                purpose: metadata.purpose,
            },
        );
    }
    if metadata.chain_id == 0 {
        return Err(ChainFormsDeclarationError::ZeroChainId);
    }
    if metadata.expiry_unix_seconds == 0 {
        return Err(ChainFormsDeclarationError::ZeroSettlementExpiry);
    }
    if metadata.asset_root_scheme != metadata.asset_root.scheme_id() {
        return Err(ChainFormsDeclarationError::AssetRootSchemeMismatch {
            declared_scheme: metadata.asset_root_scheme,
            actual_scheme: metadata.asset_root.scheme_id(),
        });
    }
    if matches!(
        (chain_forms, metadata.asset_root_scheme),
        (ChainFormsIdentifier::Pq, CommitmentSchemeId::Blake3Bao1k)
    ) {
        return Err(ChainFormsDeclarationError::AssetRootSchemeMismatch {
            declared_scheme: metadata.asset_root_scheme,
            actual_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        });
    }

    let principal_form = delivery_form.principal_form();
    let entitlement_form = delivery_form.entitlement_form();
    let suite_bytes = extract_suite_id_bytes(&metadata.suite_id)?;
    let contract_bytes = extract_principal_bytes(&metadata.entitlement_contract, principal_form)?;
    let validated_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: metadata.asset_root.scheme_id(),
        bytes: metadata.asset_root.to_bytes(),
    })
    .map_err(ChainFormsDeclarationError::MerkleCommitment)?;
    let param_digest_bytes = extract_param_digest_bytes(&metadata.parameter_set_digest)?;
    let source_ent_bytes =
        extract_entitlement_bytes(&metadata.source_entitlement, entitlement_form)?;
    let target_ent_bytes =
        extract_entitlement_bytes(&metadata.target_entitlement, entitlement_form)?;
    let old_interval = extract_interval_u64(&metadata.old_interval)?;
    let new_interval = extract_interval_u64(&metadata.new_interval)?;
    let author_bytes = extract_principal_bytes(&metadata.author_principal, principal_form)?;
    let recipient_bytes = extract_principal_bytes(&metadata.recipient_principal, principal_form)?;
    let pq_anchor = extract_initial_pq_anchor(&metadata.recipient_pq_key_commitment)?;

    validate_purpose_transitions(
        metadata.purpose,
        &source_ent_bytes,
        &target_ent_bytes,
        old_interval,
        new_interval,
        &author_bytes,
        &recipient_bytes,
    )?;

    if let Some(shared_t3) = shared_t3_context_digest
        && is_all_zero(shared_t3)
    {
        return Err(ChainFormsDeclarationError::ZeroSharedT3ContextDigest);
    }
    if is_all_zero(transcript_digest) {
        return Err(ChainFormsDeclarationError::ZeroTranscriptDigest);
    }
    validate_statement_wire_slice(delivery_form.word_layout(), canonical_transcript_bytes)?;

    let wire_len_u32 = checked_u32_len(canonical_transcript_bytes.len())?;
    let shared_len = shared_t3_context_digest.map_or(0, <[u8]>::len);
    let mut cap = checked_add_len(1, CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.len())?;
    cap = checked_add_len(cap, 1)?;
    cap = checked_add_len(cap, 8)?;
    cap = checked_add_len(cap, suite_bytes.len())?;
    cap = checked_add_len(cap, 6)?;
    cap = checked_add_len(cap, 1)?;
    cap = checked_add_len(cap, contract_bytes.len())?;
    cap = checked_add_len(cap, 1)?;
    cap = checked_add_len(cap, 64)?;
    cap = checked_add_len(cap, param_digest_bytes.len())?;
    cap = checked_add_len(cap, 1)?;
    cap = checked_add_len(cap, source_ent_bytes.len())?;
    cap = checked_add_len(cap, target_ent_bytes.len())?;
    cap = checked_add_len(cap, 16)?;
    cap = checked_add_len(cap, author_bytes.len())?;
    cap = checked_add_len(cap, recipient_bytes.len())?;
    cap = checked_add_len(cap, 2)?;
    cap = checked_add_len(cap, pq_anchor.commitment.len())?;
    cap = checked_add_len(cap, 8)?;
    cap = checked_add_len(cap, shared_len)?;
    cap = checked_add_len(cap, transcript_digest.len())?;
    cap = checked_add_len(cap, 4)?;
    cap = checked_add_len(cap, canonical_transcript_bytes.len())?;
    if cap > MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES {
        return Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
            actual_bytes: cap,
            max_bytes: MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
        });
    }

    let mut out = Vec::with_capacity(cap);
    out.push(ChainFormsEncodingVersion::V1.wire_code());
    out.extend_from_slice(CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG);
    out.push(outer_form.wire_code());
    out.extend_from_slice(&metadata.chain_id.to_be_bytes());
    out.extend_from_slice(&suite_bytes);
    out.push(metadata.statement_form.wire_code());
    out.push(metadata.verifier_form.wire_code());
    out.push(metadata.credential_form.wire_code());
    out.push(metadata.identity_scope.wire_code());
    out.extend_from_slice(&metadata.purpose.wire_code().to_be_bytes());
    out.push(principal_form.wire_code());
    out.extend_from_slice(&contract_bytes);
    out.push(validated_root.scheme_id().wire_code());
    out.extend_from_slice(&validated_root.to_bytes());
    out.extend_from_slice(&param_digest_bytes);
    out.push(entitlement_form.wire_code());
    out.extend_from_slice(&source_ent_bytes);
    out.extend_from_slice(&target_ent_bytes);
    out.extend_from_slice(&old_interval.to_be_bytes());
    out.extend_from_slice(&new_interval.to_be_bytes());
    out.extend_from_slice(&author_bytes);
    out.extend_from_slice(&recipient_bytes);
    out.extend_from_slice(&pq_anchor.scheme_code.to_be_bytes());
    out.extend_from_slice(&pq_anchor.commitment);
    out.extend_from_slice(&metadata.expiry_unix_seconds.to_be_bytes());
    if let Some(shared_t3) = shared_t3_context_digest {
        out.extend_from_slice(shared_t3);
    }
    out.extend_from_slice(transcript_digest);
    out.extend_from_slice(&wire_len_u32.to_be_bytes());
    out.extend_from_slice(canonical_transcript_bytes);
    Ok(out)
}

struct PopTranscriptWireParts<'a> {
    outer_form: ChainStatementTranscriptFormDescriptor,
    pop_form: ChainPopTranscriptFormDescriptor,
    source_pop_form: protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor,
    chain_id: u64,
    suite_id: &'a protocol_products::deployment_identity::CompatibilitySuiteId,
    registry_contract: &'a protocol_products::deployment_identity::PrincipalId,
    recipient_principal: &'a protocol_products::deployment_identity::PrincipalId,
    recipient_pq_key_commitment: &'a protocol_products::key_commitment::PqKeyCommitment,
    public_key_digest: &'a [u8],
    transcript_digest: &'a [u8],
    canonical_transcript_bytes: &'a [u8],
}

fn serialize_pop_transcript(parts: PopTranscriptWireParts<'_>) -> InternalBytesReturn {
    if !parts
        .source_pop_form
        .envelope_algebra()
        .is_recipient_delivery_algebra()
    {
        return Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain {
            pop_form: parts.source_pop_form,
        });
    }
    if !parts.pop_form.admits_pop_form(parts.source_pop_form) {
        return Err(ChainFormsDeclarationError::UnsupportedPopFormForChain {
            chain_forms: parts.pop_form.chain_forms_identifier(),
            pop_form: parts.source_pop_form,
        });
    }
    if parts.chain_id == 0 {
        return Err(ChainFormsDeclarationError::ZeroChainId);
    }
    let principal_form = parts.pop_form.principal_form();
    let suite_bytes = extract_suite_id_bytes(parts.suite_id)?;
    let registry_bytes = extract_principal_bytes(parts.registry_contract, principal_form)?;
    let recipient_bytes = extract_principal_bytes(parts.recipient_principal, principal_form)?;
    let pq_anchor = extract_initial_pq_anchor(parts.recipient_pq_key_commitment)?;

    if is_all_zero(parts.public_key_digest) || is_all_zero(parts.transcript_digest) {
        return Err(ChainFormsDeclarationError::ZeroTranscriptDigest);
    }
    validate_statement_wire_slice(
        parts.pop_form.word_layout(),
        parts.canonical_transcript_bytes,
    )?;

    let wire_len_u32 = checked_u32_len(parts.canonical_transcript_bytes.len())?;
    let mut cap = checked_add_len(1, CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG.len())?;
    cap = checked_add_len(cap, 11)?;
    cap = checked_add_len(cap, suite_bytes.len())?;
    cap = checked_add_len(cap, 1)?;
    cap = checked_add_len(cap, registry_bytes.len())?;
    cap = checked_add_len(cap, recipient_bytes.len())?;
    cap = checked_add_len(cap, 2)?;
    cap = checked_add_len(cap, pq_anchor.commitment.len())?;
    cap = checked_add_len(cap, parts.public_key_digest.len())?;
    cap = checked_add_len(cap, parts.transcript_digest.len())?;
    cap = checked_add_len(cap, 4)?;
    cap = checked_add_len(cap, parts.canonical_transcript_bytes.len())?;
    if cap > MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES {
        return Err(ChainFormsDeclarationError::EncodedLengthExceedsCeiling {
            actual_bytes: cap,
            max_bytes: MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
        });
    }

    let mut out = Vec::with_capacity(cap);
    out.push(ChainFormsEncodingVersion::V1.wire_code());
    out.extend_from_slice(CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG);
    out.push(parts.outer_form.wire_code());
    out.push(parts.pop_form.wire_code());
    out.push(parts.source_pop_form.wire_code());
    out.extend_from_slice(&parts.chain_id.to_be_bytes());
    out.extend_from_slice(&suite_bytes);
    out.push(principal_form.wire_code());
    out.extend_from_slice(&registry_bytes);
    out.extend_from_slice(&recipient_bytes);
    out.extend_from_slice(&pq_anchor.scheme_code.to_be_bytes());
    out.extend_from_slice(&pq_anchor.commitment);
    out.extend_from_slice(parts.public_key_digest);
    out.extend_from_slice(parts.transcript_digest);
    out.extend_from_slice(&wire_len_u32.to_be_bytes());
    out.extend_from_slice(parts.canonical_transcript_bytes);
    Ok(out)
}

impl ChainStatementTranscriptProduct {
    /// Validates descriptor, source statement/PoP form, chain addressing widths, purpose transitions, non-zero digests, and word alignment, then encodes a `V1`-prefixed canonical statement transcript.
    pub fn try_new(
        params: ChainStatementTranscriptConstructorParams,
    ) -> ChainStatementTranscriptTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(
                ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                    expected_form: params.form_descriptor,
                    actual_form,
                },
            );
        }
        let encoding = match &params.view {
            ChainStatementTranscriptView::EvmChainedSchnorr(view) => serialize_delivery_transcript(
                params.form_descriptor,
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
                &view.metadata,
                None,
                &view.transcript_digest,
                &view.canonical_transcript_bytes,
            )?,
            ChainStatementTranscriptView::EvmUnchainedLnp22(view) => serialize_delivery_transcript(
                params.form_descriptor,
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
                &view.metadata,
                None,
                &view.transcript_digest,
                &view.canonical_transcript_bytes,
            )?,
            ChainStatementTranscriptView::EvmAlternativeDConjunctive(view) => {
                serialize_delivery_transcript(
                    params.form_descriptor,
                    ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
                    &view.metadata,
                    Some(&view.shared_t3_context_digest),
                    &view.transcript_digest,
                    &view.canonical_transcript_bytes,
                )?
            }
            ChainStatementTranscriptView::PqUnchainedLnp22(view) => serialize_delivery_transcript(
                params.form_descriptor,
                ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
                &view.metadata,
                None,
                &view.transcript_digest,
                &view.canonical_transcript_bytes,
            )?,
            ChainStatementTranscriptView::PqAlternativeDConjunctive(view) => {
                serialize_delivery_transcript(
                    params.form_descriptor,
                    ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
                    &view.metadata,
                    Some(&view.shared_t3_context_digest),
                    &view.transcript_digest,
                    &view.canonical_transcript_bytes,
                )?
            }
            ChainStatementTranscriptView::EvmRecipientPop(view) => {
                if view.pop_form.chain_forms_identifier() != ChainFormsIdentifier::Evm {
                    return Err(
                        ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                            expected_form: params.form_descriptor,
                            actual_form: ChainStatementTranscriptFormDescriptor::RecipientPop(
                                view.pop_form,
                            ),
                        },
                    );
                }
                serialize_pop_transcript(PopTranscriptWireParts {
                    outer_form: params.form_descriptor,
                    pop_form: view.pop_form,
                    source_pop_form: view.source_pop_form,
                    chain_id: view.chain_id,
                    suite_id: &view.suite_id,
                    registry_contract: &view.registry_contract,
                    recipient_principal: &view.recipient_principal,
                    recipient_pq_key_commitment: &view.recipient_pq_key_commitment,
                    public_key_digest: &view.public_key_digest,
                    transcript_digest: &view.transcript_digest,
                    canonical_transcript_bytes: &view.canonical_transcript_bytes,
                })?
            }
            ChainStatementTranscriptView::PqRecipientPop(view) => {
                if view.pop_form.chain_forms_identifier() != ChainFormsIdentifier::Pq {
                    return Err(
                        ChainFormsDeclarationError::StatementTranscriptFormMismatch {
                            expected_form: params.form_descriptor,
                            actual_form: ChainStatementTranscriptFormDescriptor::RecipientPop(
                                view.pop_form,
                            ),
                        },
                    );
                }
                serialize_pop_transcript(PopTranscriptWireParts {
                    outer_form: params.form_descriptor,
                    pop_form: view.pop_form,
                    source_pop_form: view.source_pop_form,
                    chain_id: view.chain_id,
                    suite_id: &view.suite_id,
                    registry_contract: &view.registry_contract,
                    recipient_principal: &view.recipient_principal,
                    recipient_pq_key_commitment: &view.recipient_pq_key_commitment,
                    public_key_digest: &view.public_key_digest,
                    transcript_digest: &view.transcript_digest,
                    canonical_transcript_bytes: &view.canonical_transcript_bytes,
                })?
            }
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the closed [`ChainStatementTranscriptFormDescriptor`] without decoding `self.encoding`.
    #[must_use]
    pub const fn form_descriptor(&self) -> ChainStatementTranscriptFormDescriptor {
        self.form_descriptor
    }

    /// Computes a chunk-folded domain-separated `64`-byte `NIST SP 800-185` `KMAC256` fingerprint over `self.encoding`.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ChainFormsKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_STATEMENT_TRANSCRIPT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
