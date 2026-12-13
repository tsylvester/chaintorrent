//! [`DeliveryStatementProduct::decode_receipt`] receipt-decoder conformance check across all `14` closed statement form descriptors.

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{CredentialForm, IdentityScope};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use crate::key_commitment::SignatureSchemeId;
use crate::merkle_commitment::CommitmentSchemeId;

use super::common_and_digest::{
    are_addressing_widths_compatible, decode_asset_root, decode_entitlement_product,
    decode_evm_frame, decode_initial_pq_anchor, decode_interval_product,
    decode_param_digest_product, decode_principal_product, decode_suite_id_product,
    validate_purpose_transitions,
};
use super::interface::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    InternalCommonContextReturn, InternalValidatedStatementHeaderReturn,
    ValidatedStatementHeaderWire, VerifierForm,
};
use super::interface_error::DeliveryStatementsError;
use super::interface_products::{
    AlternativeDConjunctiveMintStatementView, AlternativeDConjunctiveTransferStatementView,
    ChainedSchnorrMintStatementView, ChainedSchnorrTransferStatementView,
    DeliveryStatementCommonContext, DeliveryStatementDecodeReceiptReturn, DeliveryStatementProduct,
    DeliveryStatementReceiptParams, DeliveryStatementView, UnchainedLnp22StatementView,
};
use super::subframes::{decode_and_bind_envelope_subframe, decode_and_bind_public_key_subframe};

fn validate_statement_wire_header(
    accepted_form: DeliveryStatementFormDescriptor,
    fields: &[FieldValue],
) -> InternalValidatedStatementHeaderReturn {
    let [
        FieldValue::Uint16(raw_version),
        FieldValue::Uint8(raw_verifier_form),
        FieldValue::Uint8(raw_credential_form),
        FieldValue::Uint8(raw_identity_scope),
        FieldValue::Uint16(raw_purpose),
        _,
        _,
        FieldValue::Uint8(raw_principal_form),
        _,
        FieldValue::Uint8(raw_asset_root_scheme),
        _,
        _,
        FieldValue::Uint8(raw_entitlement_form),
        _,
        _,
        _,
        _,
        _,
        _,
        FieldValue::Uint16(raw_pq_anchor_scheme),
        _,
        _,
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 22,
                actual_fields: fields.len(),
            },
        ));
    };

    let actual_version = DeliveryStatementVersion::try_from_wire_code(*raw_version)?;
    let expected_version = accepted_form.statement_version();
    if actual_version != expected_version {
        return Err(DeliveryStatementsError::DeliveryStatementVersionMismatch {
            expected_version,
            actual_version,
        });
    }

    let actual_verifier_form = VerifierForm::try_from_wire_code(*raw_verifier_form)?;
    let expected_verifier_form = accepted_form.verifier_form();
    if actual_verifier_form != expected_verifier_form {
        return Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form,
            actual_verifier_form,
        });
    }

    let actual_cf = CredentialForm::try_from_wire_code(*raw_credential_form)
        .map_err(DeliveryStatementsError::CredentialForms)?;
    let expected_cf = accepted_form.credential_form();
    if actual_cf != expected_cf {
        return Err(DeliveryStatementsError::CredentialFormMismatch {
            expected_form: expected_cf,
            actual_form: actual_cf,
        });
    }

    let actual_scope = IdentityScope::try_from_wire_code(*raw_identity_scope)
        .map_err(DeliveryStatementsError::CredentialForms)?;
    let expected_scope = accepted_form.identity_scope();
    if actual_scope != expected_scope {
        return Err(DeliveryStatementsError::IdentityScopeMismatch {
            expected_scope,
            actual_scope,
        });
    }

    let purpose = DeliveryPurpose::try_from_wire_code(*raw_purpose)?;
    if !accepted_form.admits_purpose(purpose) {
        if purpose == DeliveryPurpose::Grant && expected_scope == IdentityScope::EntitlementScope {
            return Err(
                DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form: expected_cf,
                    identity_scope: IdentityScope::EntitlementScope,
                },
            );
        }
        return Err(DeliveryStatementsError::PurposeDisallowedForForm { purpose });
    }

    let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(*raw_principal_form)
        .map_err(DeliveryStatementsError::DeploymentIdentity)?;
    let asset_root_scheme = CommitmentSchemeId::try_from_wire_code(*raw_asset_root_scheme)
        .map_err(DeliveryStatementsError::MerkleCommitment)?;
    let entitlement_form = EntitlementIdFormDescriptor::try_from_wire_code(*raw_entitlement_form)
        .map_err(DeliveryStatementsError::DeploymentIdentity)?;
    let pq_anchor_scheme = SignatureSchemeId::try_from_wire_code(*raw_pq_anchor_scheme)
        .map_err(DeliveryStatementsError::KeyCommitment)?;

    if !are_addressing_widths_compatible(principal_form, entitlement_form) {
        return Err(
            DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths {
                principal_form,
                entitlement_form,
            },
        );
    }

    Ok(ValidatedStatementHeaderWire {
        purpose,
        principal_form,
        asset_root_scheme,
        entitlement_form,
        pq_anchor_scheme,
    })
}

fn decode_common_context(
    hdr: &ValidatedStatementHeaderWire,
    fields: &[FieldValue],
) -> InternalCommonContextReturn {
    let [
        _,
        _,
        _,
        _,
        _,
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Uint64(chain_id),
        _,
        FieldValue::Bytes(contract_raw),
        _,
        FieldValue::Bytes64(asset_root_bytes),
        FieldValue::Bytes64(param_digest_bytes),
        _,
        FieldValue::Bytes(source_ent_raw),
        FieldValue::Bytes(target_ent_raw),
        FieldValue::Uint64(old_interval_val),
        FieldValue::Uint64(new_interval_val),
        FieldValue::Bytes(author_raw),
        FieldValue::Bytes(recipient_raw),
        _,
        FieldValue::Bytes64(pq_commitment_bytes),
        FieldValue::Uint64(expiry_unix_seconds),
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 22,
                actual_fields: fields.len(),
            },
        ));
    };

    if *chain_id == 0 {
        return Err(DeliveryStatementsError::ZeroChainId);
    }
    if *expiry_unix_seconds == 0 {
        return Err(DeliveryStatementsError::ZeroSettlementExpiry);
    }

    let suite_id = decode_suite_id_product(*suite_bytes)?;
    let entitlement_contract = decode_principal_product(hdr.principal_form, contract_raw)?;
    let asset_root = decode_asset_root(hdr.asset_root_scheme, *asset_root_bytes)?;
    let parameter_set_digest = decode_param_digest_product(*param_digest_bytes)?;
    let source_entitlement = decode_entitlement_product(hdr.entitlement_form, source_ent_raw)?;
    let target_entitlement = decode_entitlement_product(hdr.entitlement_form, target_ent_raw)?;
    let old_interval = decode_interval_product(*old_interval_val)?;
    let new_interval = decode_interval_product(*new_interval_val)?;
    let author_principal = decode_principal_product(hdr.principal_form, author_raw)?;
    let recipient_principal = decode_principal_product(hdr.principal_form, recipient_raw)?;
    let recipient_pq_key_commitment =
        decode_initial_pq_anchor(hdr.pq_anchor_scheme, *pq_commitment_bytes)?;

    validate_purpose_transitions(
        hdr.purpose,
        source_ent_raw,
        target_ent_raw,
        *old_interval_val,
        *new_interval_val,
        author_raw,
        recipient_raw,
    )?;

    Ok(DeliveryStatementCommonContext {
        purpose: hdr.purpose,
        suite_id,
        chain_id: *chain_id,
        entitlement_contract,
        asset_root,
        parameter_set_digest,
        source_entitlement,
        target_entitlement,
        old_interval,
        new_interval,
        author_principal,
        recipient_principal,
        recipient_pq_key_commitment,
        expiry_unix_seconds: *expiry_unix_seconds,
    })
}

impl DeliveryStatementProduct {
    /// Receipt-decoder conformance check returning [`DeliveryStatementView`].
    pub fn decode_receipt(
        &self,
        params: DeliveryStatementReceiptParams,
    ) -> DeliveryStatementDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeliveryStatementsError::DeliveryStatementFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }

        let schema = params.accepted_form.schema()?;
        let frame = decode_evm_frame(schema, &self.encoding)?;
        let all_fields = frame.fields();
        let Some(header_fields) = all_fields.get(..22) else {
            return Err(DeliveryStatementsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 22,
                    actual_fields: frame.field_count(),
                },
            ));
        };
        let Some(trailing_fields) = all_fields.get(22..) else {
            return Err(DeliveryStatementsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 22,
                    actual_fields: frame.field_count(),
                },
            ));
        };

        let hdr = validate_statement_wire_header(params.accepted_form, header_fields)?;
        let common = decode_common_context(&hdr, header_fields)?;
        let pk_form = params.accepted_form.recipient_public_key_form();
        let env_form = params.accepted_form.envelope_form();
        let vf = params.accepted_form.verifier_form();
        let cf = params.accepted_form.credential_form();

        match params.accepted_form {
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
            | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
            | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
            | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
                let [
                    FieldValue::Bytes(recipient_pk_raw),
                    FieldValue::Bytes(new_env_raw),
                ] = trailing_fields
                else {
                    return Err(DeliveryStatementsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 24,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let recipient_envelope_public_key = decode_and_bind_public_key_subframe(
                    pk_form,
                    &common.suite_id,
                    recipient_pk_raw,
                )?;
                let new_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    new_env_raw,
                )?;
                let inner = ChainedSchnorrMintStatementView {
                    verifier_form: vf,
                    credential_form: cf,
                    common,
                    recipient_envelope_public_key,
                    new_envelope,
                };
                match params.accepted_form {
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => Ok(
                        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(inner),
                    ),
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
                        Ok(DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(inner))
                    }
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => {
                        Ok(DeliveryStatementView::ChainedSchnorrBn254AssetMint(inner))
                    }
                    _ => Ok(DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(
                        inner,
                    )),
                }
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
            | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
            | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
            | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
                let [
                    FieldValue::Bytes(author_pk_raw),
                    FieldValue::Bytes(recipient_pk_raw),
                    FieldValue::Bytes64(prev_digest),
                    FieldValue::Bytes(prev_env_raw),
                    FieldValue::Bytes(new_env_raw),
                ] = trailing_fields
                else {
                    return Err(DeliveryStatementsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 27,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                if *prev_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeliveryStatementsError::ZeroPreviousEnvelopeDigest);
                }
                let author_envelope_public_key =
                    decode_and_bind_public_key_subframe(pk_form, &common.suite_id, author_pk_raw)?;
                let recipient_envelope_public_key = decode_and_bind_public_key_subframe(
                    pk_form,
                    &common.suite_id,
                    recipient_pk_raw,
                )?;
                let previous_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    prev_env_raw,
                )?;
                let new_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    new_env_raw,
                )?;
                if previous_envelope == new_envelope || prev_env_raw == new_env_raw {
                    return Err(DeliveryStatementsError::UnchangedChainedEnvelope);
                }
                let inner = ChainedSchnorrTransferStatementView {
                    verifier_form: vf,
                    credential_form: cf,
                    common,
                    author_envelope_public_key,
                    recipient_envelope_public_key,
                    previous_envelope_digest: *prev_digest,
                    previous_envelope,
                    new_envelope,
                };
                match params.accepted_form {
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => Ok(
                        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(inner),
                    ),
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
                        Ok(
                            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(
                                inner,
                            ),
                        )
                    }
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => Ok(
                        DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(inner),
                    ),
                    _ => Ok(DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(inner)),
                }
            }
            DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset
            | DeliveryStatementFormDescriptor::UnchainedLnp22RegimeAAsset => {
                let [
                    FieldValue::Bytes(recipient_pk_raw),
                    FieldValue::Bytes(new_env_raw),
                ] = trailing_fields
                else {
                    return Err(DeliveryStatementsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 24,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let recipient_envelope_public_key = decode_and_bind_public_key_subframe(
                    pk_form,
                    &common.suite_id,
                    recipient_pk_raw,
                )?;
                let new_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    new_env_raw,
                )?;
                let inner = UnchainedLnp22StatementView {
                    verifier_form: vf,
                    common,
                    recipient_envelope_public_key,
                    new_envelope,
                };
                match params.accepted_form {
                    DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset => {
                        Ok(DeliveryStatementView::UnchainedLnp22RegimeBAsset(inner))
                    }
                    _ => Ok(DeliveryStatementView::UnchainedLnp22RegimeAAsset(inner)),
                }
            }
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
                let [
                    FieldValue::Bytes64(t3_digest),
                    FieldValue::Bytes(recipient_pk_raw),
                    FieldValue::Bytes(new_env_raw),
                ] = trailing_fields
                else {
                    return Err(DeliveryStatementsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 25,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                if *t3_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeliveryStatementsError::ZeroSharedT3ContextDigest);
                }
                let recipient_envelope_public_key = decode_and_bind_public_key_subframe(
                    pk_form,
                    &common.suite_id,
                    recipient_pk_raw,
                )?;
                let new_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    new_env_raw,
                )?;
                let inner = AlternativeDConjunctiveMintStatementView {
                    verifier_form: vf,
                    common,
                    shared_t3_context_digest: *t3_digest,
                    recipient_envelope_public_key,
                    new_envelope,
                };
                match params.accepted_form {
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => Ok(
                        DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(inner),
                    ),
                    _ => Ok(DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(
                        inner,
                    )),
                }
            }
            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
                let [
                    FieldValue::Bytes64(t3_digest),
                    FieldValue::Bytes(author_pk_raw),
                    FieldValue::Bytes(recipient_pk_raw),
                    FieldValue::Bytes64(prev_digest),
                    FieldValue::Bytes(prev_env_raw),
                    FieldValue::Bytes(new_env_raw),
                ] = trailing_fields
                else {
                    return Err(DeliveryStatementsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 28,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                if *t3_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeliveryStatementsError::ZeroSharedT3ContextDigest);
                }
                if *prev_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(DeliveryStatementsError::ZeroPreviousEnvelopeDigest);
                }
                let author_envelope_public_key =
                    decode_and_bind_public_key_subframe(pk_form, &common.suite_id, author_pk_raw)?;
                let recipient_envelope_public_key = decode_and_bind_public_key_subframe(
                    pk_form,
                    &common.suite_id,
                    recipient_pk_raw,
                )?;
                let previous_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    prev_env_raw,
                )?;
                let new_envelope = decode_and_bind_envelope_subframe(
                    env_form,
                    &common.parameter_set_digest,
                    new_env_raw,
                )?;
                if previous_envelope == new_envelope || prev_env_raw == new_env_raw {
                    return Err(DeliveryStatementsError::UnchangedChainedEnvelope);
                }
                let inner = AlternativeDConjunctiveTransferStatementView {
                    verifier_form: vf,
                    common,
                    shared_t3_context_digest: *t3_digest,
                    author_envelope_public_key,
                    recipient_envelope_public_key,
                    previous_envelope_digest: *prev_digest,
                    previous_envelope,
                    new_envelope,
                };
                match params.accepted_form {
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
                        Ok(DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(inner))
                    }
                    _ => Ok(DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(inner)),
                }
            }
        }
    }
}
