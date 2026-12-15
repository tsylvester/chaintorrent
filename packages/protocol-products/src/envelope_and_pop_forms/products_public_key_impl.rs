//! [`EnvelopePublicKeyProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), receipt-decoder conformance check (`decode_receipt`), and `KMAC256` keyed digest (`keyed_digest`).

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use crate::deployment_identity::ProductKeyedDigestParams;

use super::interface::{EnvelopePublicKeyFormDescriptor, MLWE_MATRIX_SEED_B_BYTES};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::{
    AlternativeDPublicKeyView, ElGamalBls12_381PublicKeyView, ElGamalBn254PublicKeyView,
    EnvelopeKeyedDigestReturn, EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams,
    EnvelopePublicKeyProductDecodeReceiptReturn, EnvelopePublicKeyProductReceiptParams,
    EnvelopePublicKeyProductTryNewReturn, EnvelopePublicKeyView,
    MlKem1024P384PairwisePublicKeyView, MlKem1024PairwisePublicKeyView, MlweEnvelopePublicKeyView,
};
use super::products_public_key::{
    PRODUCT_TAG_PUBLIC_KEY, compute_public_keyed_digest, copy_fixed_array,
    decode_initial_pq_anchor, decode_suite_id_product, decode_versioned_evm_frame,
    encode_versioned_evm_frame, extract_initial_pq_anchor, extract_suite_id_bytes,
    is_non_empty_all_zero, validate_eip2537_coordinate_padding, validate_fips203_ml_kem_1024_ek,
    validate_p384_uncompressed_sec1, validate_wire_algebra_tag,
};

impl EnvelopePublicKeyProduct {
    /// Validates and canonically ABI-encodes a recipient or `Q17g` pairwise [`EnvelopePublicKeyView`].
    pub fn try_new(
        params: EnvelopePublicKeyProductConstructorParams,
    ) -> EnvelopePublicKeyProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let alg_code = params.form_descriptor.envelope_algebra().wire_code();
        let schema = params.form_descriptor.schema()?;

        let fields = match params.view {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(m)
            | EnvelopePublicKeyView::ModuleLweCat3Recipient(m) => {
                if m.matrix_seed_b == [0_u8; MLWE_MATRIX_SEED_B_BYTES]
                    || is_non_empty_all_zero(&m.public_vector_t_b)
                {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes32(m.matrix_seed_b),
                    FieldValue::Bytes(m.public_vector_t_b),
                ]
            }
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(m) => {
                if is_non_empty_all_zero(&m.pk1_g1) || is_non_empty_all_zero(&m.pk2_g2) {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                validate_eip2537_coordinate_padding(&m.pk1_g1)?;
                validate_eip2537_coordinate_padding(&m.pk2_g2)?;
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(m.pk1_g1.to_vec()),
                    FieldValue::Bytes(m.pk2_g2.to_vec()),
                ]
            }
            EnvelopePublicKeyView::ElGamalBn254Recipient(m) => {
                if is_non_empty_all_zero(&m.pk1_g1) || is_non_empty_all_zero(&m.pk2_g2) {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(m.pk1_g1.to_vec()),
                    FieldValue::Bytes(m.pk2_g2.to_vec()),
                ]
            }
            EnvelopePublicKeyView::AlternativeDDualRecipient(m) => {
                if m.matrix_seed_b == [0_u8; MLWE_MATRIX_SEED_B_BYTES]
                    || is_non_empty_all_zero(&m.public_vector_t_b)
                    || is_non_empty_all_zero(&m.pk1_g1)
                    || is_non_empty_all_zero(&m.pk2_g2)
                {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                validate_eip2537_coordinate_padding(&m.pk1_g1)?;
                validate_eip2537_coordinate_padding(&m.pk2_g2)?;
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes32(m.matrix_seed_b),
                    FieldValue::Bytes(m.public_vector_t_b),
                    FieldValue::Bytes(m.pk1_g1.to_vec()),
                    FieldValue::Bytes(m.pk2_g2.to_vec()),
                ]
            }
            EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(m) => {
                let pq = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                validate_fips203_ml_kem_1024_ek(&m.encapsulation_key_ek)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(pq.scheme_code),
                    FieldValue::Bytes64(pq.commitment),
                    FieldValue::Bytes(m.encapsulation_key_ek),
                ]
            }
            EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(m) => {
                let pq = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                if is_non_empty_all_zero(&m.encapsulation_key_ek)
                    || is_non_empty_all_zero(&m.p384_public_key_sec1)
                {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                validate_fips203_ml_kem_1024_ek(&m.encapsulation_key_ek)?;
                validate_p384_uncompressed_sec1(
                    &m.p384_public_key_sec1,
                    EnvelopeFormsError::ZeroPublicKeyComponent,
                )?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(pq.scheme_code),
                    FieldValue::Bytes64(pq.commitment),
                    FieldValue::Bytes(m.encapsulation_key_ek),
                    FieldValue::Bytes(m.p384_public_key_sec1),
                ]
            }
        };

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`EnvelopePublicKeyFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EnvelopePublicKeyFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`EnvelopePublicKeyView`].
    pub fn decode_receipt(
        &self,
        params: EnvelopePublicKeyProductReceiptParams,
    ) -> EnvelopePublicKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(EnvelopeFormsError::EnvelopePublicKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        let expected_algebra = params.accepted_form.envelope_algebra();

        match params.accepted_form {
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
            | EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes32(seed_b),
                    FieldValue::Bytes(vec_tb),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                if *seed_b == [0_u8; MLWE_MATRIX_SEED_B_BYTES] || is_non_empty_all_zero(vec_tb) {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                let inner = MlweEnvelopePublicKeyView {
                    suite_id,
                    matrix_seed_b: *seed_b,
                    public_vector_t_b: vec_tb.clone(),
                };
                if params.accepted_form == EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient {
                    Ok(EnvelopePublicKeyView::ModuleLweCat5Recipient(inner))
                } else {
                    Ok(EnvelopePublicKeyView::ModuleLweCat3Recipient(inner))
                }
            }
            EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(pk1_raw),
                    FieldValue::Bytes(pk2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                if is_non_empty_all_zero(pk1_raw) || is_non_empty_all_zero(pk2_raw) {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                validate_eip2537_coordinate_padding(pk1_raw)?;
                validate_eip2537_coordinate_padding(pk2_raw)?;
                Ok(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                    ElGamalBls12_381PublicKeyView {
                        suite_id,
                        pk1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(pk1_raw, 2)?,
                        pk2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(pk2_raw, 3)?,
                    },
                ))
            }
            EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(pk1_raw),
                    FieldValue::Bytes(pk2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                if is_non_empty_all_zero(pk1_raw) || is_non_empty_all_zero(pk2_raw) {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                Ok(EnvelopePublicKeyView::ElGamalBn254Recipient(
                    ElGamalBn254PublicKeyView {
                        suite_id,
                        pk1_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(pk1_raw, 2)?,
                        pk2_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(pk2_raw, 3)?,
                    },
                ))
            }
            EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes32(seed_b),
                    FieldValue::Bytes(vec_tb),
                    FieldValue::Bytes(pk1_raw),
                    FieldValue::Bytes(pk2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                if *seed_b == [0_u8; MLWE_MATRIX_SEED_B_BYTES]
                    || is_non_empty_all_zero(vec_tb)
                    || is_non_empty_all_zero(pk1_raw)
                    || is_non_empty_all_zero(pk2_raw)
                {
                    return Err(EnvelopeFormsError::ZeroPublicKeyComponent);
                }
                validate_eip2537_coordinate_padding(pk1_raw)?;
                validate_eip2537_coordinate_padding(pk2_raw)?;
                Ok(EnvelopePublicKeyView::AlternativeDDualRecipient(
                    AlternativeDPublicKeyView {
                        suite_id,
                        matrix_seed_b: *seed_b,
                        public_vector_t_b: vec_tb.clone(),
                        pk1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(pk1_raw, 4)?,
                        pk2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(pk2_raw, 5)?,
                    },
                ))
            }
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(anchor_bytes),
                    FieldValue::Bytes(ek_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let reader_pq_key_commitment =
                    decode_initial_pq_anchor(*scheme_code, *anchor_bytes)?;
                validate_fips203_ml_kem_1024_ek(ek_raw)?;
                Ok(EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
                    MlKem1024PairwisePublicKeyView {
                        reader_pq_key_commitment,
                        encapsulation_key_ek: ek_raw.clone(),
                    },
                ))
            }
            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(anchor_bytes),
                    FieldValue::Bytes(ek_raw),
                    FieldValue::Bytes(p384_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let reader_pq_key_commitment =
                    decode_initial_pq_anchor(*scheme_code, *anchor_bytes)?;
                validate_fips203_ml_kem_1024_ek(ek_raw)?;
                validate_p384_uncompressed_sec1(
                    p384_raw,
                    EnvelopeFormsError::ZeroPublicKeyComponent,
                )?;
                Ok(EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(
                    MlKem1024P384PairwisePublicKeyView {
                        reader_pq_key_commitment,
                        encapsulation_key_ek: ek_raw.clone(),
                        p384_public_key_sec1: p384_raw.clone(),
                    },
                ))
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secrets.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> EnvelopeKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_PUBLIC_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
