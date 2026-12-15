//! [`DeliveryStatementProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), and chunk-folded `KMAC256` keyed digest (`keyed_digest`).

use canonical_codec::field_frame::FieldValue;

use crate::credential_forms::IdentityScope;
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use crate::merkle_commitment::{MerkleRoot, MerkleRootConstructorParams};

use super::common_and_digest::{
    PRODUCT_TAG_DELIVERY_STATEMENT, are_addressing_widths_compatible, compute_public_keyed_digest,
    encode_versioned_evm_frame, extract_entitlement_bytes, extract_initial_pq_anchor,
    extract_interval_u64, extract_param_digest_bytes, extract_principal_bytes,
    extract_suite_id_bytes, validate_purpose_transitions,
};
use super::interface::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, InternalFieldsReturn, InternalUnitReturn,
};
use super::interface_error::DeliveryStatementsError;
use super::interface_products::{
    DeliveryKeyedDigestReturn, DeliveryStatementCommonContext, DeliveryStatementConstructorParams,
    DeliveryStatementProduct, DeliveryStatementTryNewReturn, DeliveryStatementView,
};
use super::subframes_encode::{
    encode_validated_envelope_subframe, encode_validated_public_key_subframe,
};

fn validate_inner_view_metadata(
    form: DeliveryStatementFormDescriptor,
    view: &DeliveryStatementView,
) -> InternalUnitReturn {
    let expected_vf = form.verifier_form();
    let expected_cf = form.credential_form();
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(m)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(m)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(m)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(m) => {
            if m.verifier_form != expected_vf {
                return Err(DeliveryStatementsError::VerifierFormMismatch {
                    expected_verifier_form: expected_vf,
                    actual_verifier_form: m.verifier_form,
                });
            }
            if m.credential_form != expected_cf {
                return Err(DeliveryStatementsError::CredentialFormMismatch {
                    expected_form: expected_cf,
                    actual_form: m.credential_form,
                });
            }
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(m) => {
            if m.verifier_form != expected_vf {
                return Err(DeliveryStatementsError::VerifierFormMismatch {
                    expected_verifier_form: expected_vf,
                    actual_verifier_form: m.verifier_form,
                });
            }
            if m.credential_form != expected_cf {
                return Err(DeliveryStatementsError::CredentialFormMismatch {
                    expected_form: expected_cf,
                    actual_form: m.credential_form,
                });
            }
        }
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(m)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(m)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(m)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(m) => {
            if m.verifier_form != expected_vf {
                return Err(DeliveryStatementsError::VerifierFormMismatch {
                    expected_verifier_form: expected_vf,
                    actual_verifier_form: m.verifier_form,
                });
            }
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(m)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(m) => {
            if m.verifier_form != expected_vf {
                return Err(DeliveryStatementsError::VerifierFormMismatch {
                    expected_verifier_form: expected_vf,
                    actual_verifier_form: m.verifier_form,
                });
            }
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(m)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(m) => {
            if m.verifier_form != expected_vf {
                return Err(DeliveryStatementsError::VerifierFormMismatch {
                    expected_verifier_form: expected_vf,
                    actual_verifier_form: m.verifier_form,
                });
            }
        }
    }
    Ok(())
}

fn previous_envelope_digest_of(
    view: &DeliveryStatementView,
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(m)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(m) => {
            Some(m.previous_envelope_digest)
        }
        DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(m)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(m) => {
            Some(m.previous_envelope_digest)
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(_) => None,
    }
}

fn serialize_common_header_fields(
    form: DeliveryStatementFormDescriptor,
    common: &DeliveryStatementCommonContext,
) -> InternalFieldsReturn {
    let principal_form = common.entitlement_contract.form_descriptor();
    let author_form = common.author_principal.form_descriptor();
    if author_form != principal_form {
        return Err(DeliveryStatementsError::PrincipalFormMismatch {
            expected_form: principal_form,
            actual_form: author_form,
        });
    }
    let recipient_form = common.recipient_principal.form_descriptor();
    if recipient_form != principal_form {
        return Err(DeliveryStatementsError::PrincipalFormMismatch {
            expected_form: principal_form,
            actual_form: recipient_form,
        });
    }
    let entitlement_form = common.source_entitlement.form_descriptor();
    let target_ent_form = common.target_entitlement.form_descriptor();
    if target_ent_form != entitlement_form {
        return Err(DeliveryStatementsError::EntitlementFormMismatch {
            expected_form: entitlement_form,
            actual_form: target_ent_form,
        });
    }
    if !are_addressing_widths_compatible(principal_form, entitlement_form) {
        return Err(
            DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths {
                principal_form,
                entitlement_form,
            },
        );
    }
    let pq_anchor = extract_initial_pq_anchor(&common.recipient_pq_key_commitment)?;

    let suite_bytes = extract_suite_id_bytes(&common.suite_id)?;
    let contract_bytes = extract_principal_bytes(&common.entitlement_contract, principal_form)?;
    let validated_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: common.asset_root.scheme_id(),
        bytes: common.asset_root.to_bytes(),
    })
    .map_err(DeliveryStatementsError::MerkleCommitment)?;
    let param_digest_bytes = extract_param_digest_bytes(&common.parameter_set_digest)?;
    let source_ent_bytes = extract_entitlement_bytes(&common.source_entitlement, entitlement_form)?;
    let target_ent_bytes = extract_entitlement_bytes(&common.target_entitlement, entitlement_form)?;
    let old_interval = extract_interval_u64(&common.old_interval)?;
    let new_interval = extract_interval_u64(&common.new_interval)?;
    let author_bytes = extract_principal_bytes(&common.author_principal, principal_form)?;
    let recipient_bytes = extract_principal_bytes(&common.recipient_principal, principal_form)?;

    validate_purpose_transitions(
        common.purpose,
        &source_ent_bytes,
        &target_ent_bytes,
        old_interval,
        new_interval,
        &author_bytes,
        &recipient_bytes,
    )?;

    Ok(vec![
        FieldValue::Uint16(form.statement_version().wire_code()),
        FieldValue::Uint8(form.verifier_form().wire_code()),
        FieldValue::Uint8(form.credential_form().wire_code()),
        FieldValue::Uint8(form.identity_scope().wire_code()),
        FieldValue::Uint16(common.purpose.wire_code()),
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Uint64(common.chain_id),
        FieldValue::Uint8(principal_form.wire_code()),
        FieldValue::Bytes(contract_bytes),
        FieldValue::Uint8(validated_root.scheme_id().wire_code()),
        FieldValue::Bytes64(validated_root.to_bytes()),
        FieldValue::Bytes64(param_digest_bytes),
        FieldValue::Uint8(entitlement_form.wire_code()),
        FieldValue::Bytes(source_ent_bytes),
        FieldValue::Bytes(target_ent_bytes),
        FieldValue::Uint64(old_interval),
        FieldValue::Uint64(new_interval),
        FieldValue::Bytes(author_bytes),
        FieldValue::Bytes(recipient_bytes),
        FieldValue::Uint16(pq_anchor.scheme_code),
        FieldValue::Bytes64(pq_anchor.commitment),
        FieldValue::Uint64(common.expiry_unix_seconds),
    ])
}

impl DeliveryStatementProduct {
    /// Validates and canonically ABI-encodes a [`DeliveryStatementView`] under `params.form_descriptor`.
    pub fn try_new(params: DeliveryStatementConstructorParams) -> DeliveryStatementTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(DeliveryStatementsError::DeliveryStatementFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        validate_inner_view_metadata(params.form_descriptor, &params.view)?;

        let purpose = params.view.purpose();
        if !params.form_descriptor.admits_purpose(purpose) {
            if purpose == DeliveryPurpose::Grant
                && params.form_descriptor.identity_scope() == IdentityScope::Entitlement
            {
                return Err(
                    DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                        credential_form: params.form_descriptor.credential_form(),
                        identity_scope: IdentityScope::Entitlement,
                    },
                );
            }
            return Err(DeliveryStatementsError::PurposeDisallowedForForm { purpose });
        }

        let common = params.view.common();
        if common.chain_id == 0 {
            return Err(DeliveryStatementsError::ZeroChainId);
        }
        if common.expiry_unix_seconds == 0 {
            return Err(DeliveryStatementsError::ZeroSettlementExpiry);
        }
        if params.view.shared_t3_context_digest() == Some([0_u8; BYTES64_IDENTIFIER_BYTES]) {
            return Err(DeliveryStatementsError::ZeroSharedT3ContextDigest);
        }
        if previous_envelope_digest_of(&params.view) == Some([0_u8; BYTES64_IDENTIFIER_BYTES]) {
            return Err(DeliveryStatementsError::ZeroPreviousEnvelopeDigest);
        }

        let mut fields = serialize_common_header_fields(params.form_descriptor, common)?;
        let pk_form = params.form_descriptor.recipient_public_key_form();
        let env_form = params.form_descriptor.envelope_form();
        let schema = params.form_descriptor.schema()?;

        match &params.view {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(m)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(m)
            | DeliveryStatementView::ChainedSchnorrBn254AssetMint(m)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(m) => {
                let recipient_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.recipient_envelope_public_key,
                )?;
                let new_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.new_envelope,
                )?;
                fields.push(FieldValue::Bytes(recipient_pk_bytes));
                fields.push(FieldValue::Bytes(new_env_bytes));
            }
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(m)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(m)
            | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(m)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(m) => {
                let author_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.author_envelope_public_key,
                )?;
                let recipient_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.recipient_envelope_public_key,
                )?;
                let prev_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.previous_envelope,
                )?;
                let new_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.new_envelope,
                )?;
                if m.previous_envelope == m.new_envelope || prev_env_bytes == new_env_bytes {
                    return Err(DeliveryStatementsError::UnchangedChainedEnvelope);
                }
                fields.push(FieldValue::Bytes(author_pk_bytes));
                fields.push(FieldValue::Bytes(recipient_pk_bytes));
                fields.push(FieldValue::Bytes64(m.previous_envelope_digest));
                fields.push(FieldValue::Bytes(prev_env_bytes));
                fields.push(FieldValue::Bytes(new_env_bytes));
            }
            DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(m)
            | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(m)
            | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(m)
            | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(m) => {
                let recipient_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.recipient_envelope_public_key,
                )?;
                let new_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.new_envelope,
                )?;
                fields.push(FieldValue::Bytes(recipient_pk_bytes));
                fields.push(FieldValue::Bytes(new_env_bytes));
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(m)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(m) => {
                let recipient_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.recipient_envelope_public_key,
                )?;
                let new_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.new_envelope,
                )?;
                fields.push(FieldValue::Bytes64(m.shared_t3_context_digest));
                fields.push(FieldValue::Bytes(recipient_pk_bytes));
                fields.push(FieldValue::Bytes(new_env_bytes));
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(m)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(m) => {
                let author_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.author_envelope_public_key,
                )?;
                let recipient_pk_bytes = encode_validated_public_key_subframe(
                    pk_form,
                    &m.common.suite_id,
                    &m.recipient_envelope_public_key,
                )?;
                let prev_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.previous_envelope,
                )?;
                let new_env_bytes = encode_validated_envelope_subframe(
                    env_form,
                    &m.common.parameter_set_digest,
                    &m.new_envelope,
                )?;
                if m.previous_envelope == m.new_envelope || prev_env_bytes == new_env_bytes {
                    return Err(DeliveryStatementsError::UnchangedChainedEnvelope);
                }
                fields.push(FieldValue::Bytes64(m.shared_t3_context_digest));
                fields.push(FieldValue::Bytes(author_pk_bytes));
                fields.push(FieldValue::Bytes(recipient_pk_bytes));
                fields.push(FieldValue::Bytes64(m.previous_envelope_digest));
                fields.push(FieldValue::Bytes(prev_env_bytes));
                fields.push(FieldValue::Bytes(new_env_bytes));
            }
        }

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`DeliveryStatementFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeliveryStatementFormDescriptor {
        self.form_descriptor
    }

    /// Computes a chunk-folded domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secrets or private `encoding` bytes.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> DeliveryKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_DELIVERY_STATEMENT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
