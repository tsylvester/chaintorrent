//! [`EnvelopeProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), and `KMAC256` keyed digest (`keyed_digest`).

use canonical_codec::field_frame::FieldValue;

use crate::credential_forms::CredentialForm;
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};

use super::interface::{
    AES_256_GCM_NONCE_BYTES, EnvelopeProductFormDescriptor, InternalUnitReturn,
};
use super::interface_envelope_and_error::{
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductTryNewReturn, EnvelopeView,
};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::EnvelopeKeyedDigestReturn;
use super::products_public_key::{
    PRODUCT_TAG_ENVELOPE, compute_public_keyed_digest, encode_versioned_evm_frame,
    extract_initial_pq_anchor, extract_param_digest_bytes, is_non_empty_all_zero,
    validate_eip2537_coordinate_padding, validate_p384_uncompressed_sec1,
};

pub(super) fn validate_bls_envelope_points(
    c1: &[u8],
    c2: &[u8],
    d1: &[u8],
    d2: &[u8],
) -> InternalUnitReturn {
    if is_non_empty_all_zero(c1)
        || is_non_empty_all_zero(c2)
        || is_non_empty_all_zero(d1)
        || is_non_empty_all_zero(d2)
    {
        return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
    }
    validate_eip2537_coordinate_padding(c1)?;
    validate_eip2537_coordinate_padding(c2)?;
    validate_eip2537_coordinate_padding(d1)?;
    validate_eip2537_coordinate_padding(d2)?;
    Ok(())
}

impl EnvelopeProduct {
    /// Validates and canonically ABI-encodes a wrapped-credential or `Q17g` pairwise `envelope_secrets`-sync [`EnvelopeView`].
    pub fn try_new(params: EnvelopeProductConstructorParams) -> EnvelopeProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(EnvelopeFormsError::EnvelopeProductFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let alg_code = params.form_descriptor.envelope_algebra().wire_code();
        let schema = params.form_descriptor.schema()?;

        let fields = match params.view {
            EnvelopeView::C12MpCat5AssetMlwe(m) | EnvelopeView::C12MpCat3AssetMlwe(m) => {
                let expected_cf = if params.form_descriptor
                    == EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
                {
                    CredentialForm::C12MpCat5Asset
                } else {
                    CredentialForm::C12MpCat3Asset
                };
                if m.recipient_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.kem_ciphertext_ct_kem)
                    || is_non_empty_all_zero(&m.payload_stream_ct_pay)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(expected_cf.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(m.recipient_public_key_digest),
                    FieldValue::Bytes(m.kem_ciphertext_ct_kem),
                    FieldValue::Bytes(m.payload_stream_ct_pay),
                ]
            }
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(m)
            | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(m) => {
                let expected_cf = if params.form_descriptor
                    == EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
                {
                    CredentialForm::BonehBoyenBls12_381Asset
                } else {
                    CredentialForm::BonehBoyenBls12_381Entitlement
                };
                if m.credential_form != expected_cf {
                    return Err(EnvelopeFormsError::CredentialFormMismatch {
                        expected_form: expected_cf,
                        actual_form: m.credential_form,
                    });
                }
                if m.recipient_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                validate_bls_envelope_points(&m.c1_g1, &m.c2_g1, &m.d1_g2, &m.d2_g2)?;
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(expected_cf.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(m.recipient_public_key_digest),
                    FieldValue::Bytes(m.c1_g1.to_vec()),
                    FieldValue::Bytes(m.c2_g1.to_vec()),
                    FieldValue::Bytes(m.d1_g2.to_vec()),
                    FieldValue::Bytes(m.d2_g2.to_vec()),
                ]
            }
            EnvelopeView::BonehBoyenBn254AssetElGamal(m)
            | EnvelopeView::BonehBoyenBn254EntitlementElGamal(m) => {
                let expected_cf = if params.form_descriptor
                    == EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
                {
                    CredentialForm::BonehBoyenBn254Asset
                } else {
                    CredentialForm::BonehBoyenBn254Entitlement
                };
                if m.credential_form != expected_cf {
                    return Err(EnvelopeFormsError::CredentialFormMismatch {
                        expected_form: expected_cf,
                        actual_form: m.credential_form,
                    });
                }
                if m.recipient_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.c1_g1)
                    || is_non_empty_all_zero(&m.c2_g1)
                    || is_non_empty_all_zero(&m.d1_g2)
                    || is_non_empty_all_zero(&m.d2_g2)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(expected_cf.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(m.recipient_public_key_digest),
                    FieldValue::Bytes(m.c1_g1.to_vec()),
                    FieldValue::Bytes(m.c2_g1.to_vec()),
                    FieldValue::Bytes(m.d1_g2.to_vec()),
                    FieldValue::Bytes(m.d2_g2.to_vec()),
                ]
            }
            EnvelopeView::AlternativeDDualEntitlement(m) => {
                if m.recipient_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.kem_ciphertext_ct_kem)
                    || is_non_empty_all_zero(&m.payload_stream_ct_pay)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                validate_bls_envelope_points(&m.c1_g1, &m.c2_g1, &m.d1_g2, &m.d2_g2)?;
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(CredentialForm::AlternativeDDualEntitlement.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(m.recipient_public_key_digest),
                    FieldValue::Bytes(m.kem_ciphertext_ct_kem),
                    FieldValue::Bytes(m.payload_stream_ct_pay),
                    FieldValue::Bytes(m.c1_g1.to_vec()),
                    FieldValue::Bytes(m.c2_g1.to_vec()),
                    FieldValue::Bytes(m.d1_g2.to_vec()),
                    FieldValue::Bytes(m.d2_g2.to_vec()),
                ]
            }
            EnvelopeView::MlKem1024PairwiseSecretSync(m) => {
                let root = extract_initial_pq_anchor(&m.root_pq_key_commitment)?;
                let reader = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                if m.root_pq_key_commitment == m.reader_pq_key_commitment {
                    return Err(EnvelopeFormsError::SelfPairingDeviceCommitmentRefused);
                }
                if m.transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.mlkem_ciphertext_ct)
                    || m.aes_gcm_nonce == [0_u8; AES_256_GCM_NONCE_BYTES]
                    || is_non_empty_all_zero(&m.wrapped_envelope_secrets_ciphertext)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(root.scheme_code),
                    FieldValue::Bytes64(root.commitment),
                    FieldValue::Uint16(reader.scheme_code),
                    FieldValue::Bytes64(reader.commitment),
                    FieldValue::Bytes64(m.transcript_digest),
                    FieldValue::Bytes(m.mlkem_ciphertext_ct),
                    FieldValue::Bytes(m.aes_gcm_nonce.to_vec()),
                    FieldValue::Bytes(m.wrapped_envelope_secrets_ciphertext),
                ]
            }
            EnvelopeView::MlKem1024P384PairwiseSecretSync(m) => {
                let root = extract_initial_pq_anchor(&m.root_pq_key_commitment)?;
                let reader = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                if m.root_pq_key_commitment == m.reader_pq_key_commitment {
                    return Err(EnvelopeFormsError::SelfPairingDeviceCommitmentRefused);
                }
                if m.transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.mlkem_ciphertext_ct)
                    || is_non_empty_all_zero(&m.p384_ephemeral_public_key_sec1)
                    || m.aes_gcm_nonce == [0_u8; AES_256_GCM_NONCE_BYTES]
                    || is_non_empty_all_zero(&m.wrapped_envelope_secrets_ciphertext)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                validate_p384_uncompressed_sec1(
                    &m.p384_ephemeral_public_key_sec1,
                    EnvelopeFormsError::ZeroEnvelopeComponent,
                )?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(root.scheme_code),
                    FieldValue::Bytes64(root.commitment),
                    FieldValue::Uint16(reader.scheme_code),
                    FieldValue::Bytes64(reader.commitment),
                    FieldValue::Bytes64(m.transcript_digest),
                    FieldValue::Bytes(m.mlkem_ciphertext_ct),
                    FieldValue::Bytes(m.p384_ephemeral_public_key_sec1),
                    FieldValue::Bytes(m.aes_gcm_nonce.to_vec()),
                    FieldValue::Bytes(m.wrapped_envelope_secrets_ciphertext),
                ]
            }
        };

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`EnvelopeProductFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EnvelopeProductFormDescriptor {
        self.form_descriptor
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secrets.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> EnvelopeKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_ENVELOPE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
