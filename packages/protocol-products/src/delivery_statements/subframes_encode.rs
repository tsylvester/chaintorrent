//! Canonical `1`-byte-versioned `EvmAbiCodec` serialization for embedded [`EnvelopePublicKeyProduct`] and [`EnvelopeProduct`] sub-frames inside [`super::DeliveryStatementProduct`].

use canonical_codec::field_frame::FieldValue;

use crate::credential_forms::CredentialForm;
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ENCODING_VERSION_TAG_BYTES, ParameterSetDigest,
};
use crate::envelope_and_pop_forms::{
    EnvelopeFormsEncodingVersion, EnvelopeProduct, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParams, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, EnvelopeView,
};

use super::common_and_digest::{
    encode_evm_frame, extract_param_digest_bytes, extract_suite_id_bytes,
};
use super::interface::InternalBytesReturn;
use super::interface_error::DeliveryStatementsError;

pub(super) fn prepend_envelope_forms_v1(abi_bytes: Vec<u8>) -> InternalBytesReturn {
    let total_len = ENCODING_VERSION_TAG_BYTES
        .checked_add(abi_bytes.len())
        .ok_or(DeliveryStatementsError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes: abi_bytes.len(),
        })?;
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(EnvelopeFormsEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&abi_bytes);
    Ok(versioned)
}

struct PublicKeySubframeBody {
    suite_id: CompatibilitySuiteId,
    payload_fields: Vec<FieldValue>,
}

pub(super) fn encode_validated_public_key_subframe(
    pk_form: EnvelopePublicKeyFormDescriptor,
    expected_suite_id: &CompatibilitySuiteId,
    product: &EnvelopePublicKeyProduct,
) -> InternalBytesReturn {
    let view = product
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: pk_form,
        })
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let schema = pk_form
        .schema()
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let alg_code = pk_form.envelope_algebra().wire_code();

    let body = match view {
        EnvelopePublicKeyView::ModuleLweCat5Recipient(m)
        | EnvelopePublicKeyView::ModuleLweCat3Recipient(m) => PublicKeySubframeBody {
            suite_id: m.suite_id,
            payload_fields: vec![
                FieldValue::Bytes32(m.matrix_seed_b),
                FieldValue::Bytes(m.public_vector_t_b),
            ],
        },
        EnvelopePublicKeyView::ElGamalBls12_381Recipient(m) => PublicKeySubframeBody {
            suite_id: m.suite_id,
            payload_fields: vec![
                FieldValue::Bytes(m.pk1_g1.to_vec()),
                FieldValue::Bytes(m.pk2_g2.to_vec()),
            ],
        },
        EnvelopePublicKeyView::ElGamalBn254Recipient(m) => PublicKeySubframeBody {
            suite_id: m.suite_id,
            payload_fields: vec![
                FieldValue::Bytes(m.pk1_g1.to_vec()),
                FieldValue::Bytes(m.pk2_g2.to_vec()),
            ],
        },
        EnvelopePublicKeyView::AlternativeDDualRecipient(m) => PublicKeySubframeBody {
            suite_id: m.suite_id,
            payload_fields: vec![
                FieldValue::Bytes32(m.matrix_seed_b),
                FieldValue::Bytes(m.public_vector_t_b),
                FieldValue::Bytes(m.pk1_g1.to_vec()),
                FieldValue::Bytes(m.pk2_g2.to_vec()),
            ],
        },
        EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
            return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
        }
    };

    if &body.suite_id != expected_suite_id {
        return Err(DeliveryStatementsError::PublicKeySuiteMismatch);
    }
    let suite_bytes = extract_suite_id_bytes(&body.suite_id)?;
    let mut fields = vec![
        FieldValue::Uint8(alg_code),
        FieldValue::Bytes64(suite_bytes),
    ];
    fields.extend(body.payload_fields);

    prepend_envelope_forms_v1(encode_evm_frame(schema, fields)?)
}

struct EnvelopeSubframeBody {
    credential_form_code: u8,
    parameter_set_digest: ParameterSetDigest,
    recipient_public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    ciphertext_fields: Vec<FieldValue>,
}

pub(super) fn encode_validated_envelope_subframe(
    env_form: EnvelopeProductFormDescriptor,
    expected_param_digest: &ParameterSetDigest,
    product: &EnvelopeProduct,
) -> InternalBytesReturn {
    let view = product
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: env_form,
        })
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let schema = env_form
        .schema()
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let alg_code = env_form.envelope_algebra().wire_code();

    let body = match view {
        EnvelopeView::C12MpCat5AssetMlwe(m) | EnvelopeView::C12MpCat3AssetMlwe(m) => {
            let credential_form_code = match env_form {
                EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => {
                    CredentialForm::C12MpCat5Asset.wire_code()
                }
                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => {
                    CredentialForm::C12MpCat3Asset.wire_code()
                }
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
                | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
                | EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
                | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal
                | EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
                | EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
                | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                    return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
                }
            };
            EnvelopeSubframeBody {
                credential_form_code,
                parameter_set_digest: m.parameter_set_digest,
                recipient_public_key_digest: m.recipient_public_key_digest,
                ciphertext_fields: vec![
                    FieldValue::Bytes(m.kem_ciphertext_ct_kem),
                    FieldValue::Bytes(m.payload_stream_ct_pay),
                ],
            }
        }
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(m)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(m) => EnvelopeSubframeBody {
            credential_form_code: m.credential_form.wire_code(),
            parameter_set_digest: m.parameter_set_digest,
            recipient_public_key_digest: m.recipient_public_key_digest,
            ciphertext_fields: vec![
                FieldValue::Bytes(m.c1_g1.to_vec()),
                FieldValue::Bytes(m.c2_g1.to_vec()),
                FieldValue::Bytes(m.d1_g2.to_vec()),
                FieldValue::Bytes(m.d2_g2.to_vec()),
            ],
        },
        EnvelopeView::BonehBoyenBn254AssetElGamal(m)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(m) => EnvelopeSubframeBody {
            credential_form_code: m.credential_form.wire_code(),
            parameter_set_digest: m.parameter_set_digest,
            recipient_public_key_digest: m.recipient_public_key_digest,
            ciphertext_fields: vec![
                FieldValue::Bytes(m.c1_g1.to_vec()),
                FieldValue::Bytes(m.c2_g1.to_vec()),
                FieldValue::Bytes(m.d1_g2.to_vec()),
                FieldValue::Bytes(m.d2_g2.to_vec()),
            ],
        },
        EnvelopeView::AlternativeDDualEntitlement(m) => EnvelopeSubframeBody {
            credential_form_code: CredentialForm::AlternativeDDualEntitlement.wire_code(),
            parameter_set_digest: m.parameter_set_digest,
            recipient_public_key_digest: m.recipient_public_key_digest,
            ciphertext_fields: vec![
                FieldValue::Bytes(m.kem_ciphertext_ct_kem),
                FieldValue::Bytes(m.payload_stream_ct_pay),
                FieldValue::Bytes(m.c1_g1.to_vec()),
                FieldValue::Bytes(m.c2_g1.to_vec()),
                FieldValue::Bytes(m.d1_g2.to_vec()),
                FieldValue::Bytes(m.d2_g2.to_vec()),
            ],
        },
        EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
            return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
        }
    };

    if &body.parameter_set_digest != expected_param_digest {
        return Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch);
    }
    let digest_bytes = extract_param_digest_bytes(&body.parameter_set_digest)?;
    let mut fields = vec![
        FieldValue::Uint8(alg_code),
        FieldValue::Uint8(body.credential_form_code),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes64(body.recipient_public_key_digest),
    ];
    fields.extend(body.ciphertext_fields);

    prepend_envelope_forms_v1(encode_evm_frame(schema, fields)?)
}
