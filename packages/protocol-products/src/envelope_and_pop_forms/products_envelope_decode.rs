//! [`EnvelopeProduct::decode_receipt`] receipt-decoder conformance check across all nine recipient credential-delivery and `Q17g` pairwise secret-sync forms.

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm,
};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    AES_256_GCM_NONCE_BYTES, EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
    InternalUnitReturn,
};
use super::interface_envelope_and_error::{
    AlternativeDEnvelopeView, ElGamalBls12_381EnvelopeView, ElGamalBn254EnvelopeView,
    EnvelopeProduct, EnvelopeProductDecodeReceiptReturn, EnvelopeProductReceiptParams,
    EnvelopeView, MlKem1024P384PairwiseEnvelopeView, MlKem1024PairwiseEnvelopeView,
    MlweCredentialEnvelopeView,
};
use super::interface_error::EnvelopeFormsError;
use super::products_envelope::validate_bls_envelope_points;
use super::products_public_key::{
    copy_fixed_array, decode_initial_pq_anchor, decode_param_digest_product,
    decode_versioned_evm_frame, is_non_empty_all_zero, validate_p384_uncompressed_sec1,
    validate_wire_algebra_tag,
};

fn validate_recipient_envelope_header(
    raw_algebra: u8,
    raw_credential_form: u8,
    expected_algebra: EnvelopeAlgebraIdentifier,
    expected_credential_form: CredentialForm,
) -> InternalUnitReturn {
    let actual_algebra = EnvelopeAlgebraIdentifier::try_from_wire_code(raw_algebra)?;
    let actual_cf = CredentialForm::try_from_wire_code(raw_credential_form)
        .map_err(EnvelopeFormsError::CredentialForms)?;
    if !actual_algebra.admits_credential_form(actual_cf) {
        return Err(EnvelopeFormsError::IncompatibleCredentialFormForAlgebra {
            envelope_algebra: actual_algebra,
            credential_form: actual_cf,
        });
    }
    if actual_algebra != expected_algebra {
        return Err(EnvelopeFormsError::EnvelopeAlgebraMismatch {
            expected_algebra,
            actual_algebra,
        });
    }
    if actual_cf != expected_credential_form {
        return Err(EnvelopeFormsError::CredentialFormMismatch {
            expected_form: expected_credential_form,
            actual_form: actual_cf,
        });
    }
    Ok(())
}

impl EnvelopeProduct {
    /// Receipt-decoder conformance check returning [`EnvelopeView`].
    pub fn decode_receipt(
        &self,
        params: EnvelopeProductReceiptParams,
    ) -> EnvelopeProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(EnvelopeFormsError::EnvelopeProductFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        let expected_algebra = params.accepted_form.envelope_algebra();

        match params.accepted_form {
            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
            | EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => {
                let expected_cf =
                    if params.accepted_form == EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe {
                        CredentialForm::C12MpCat5Asset
                    } else {
                        CredentialForm::C12MpCat3Asset
                    };
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(rec_pk_digest),
                    FieldValue::Bytes(ct_kem),
                    FieldValue::Bytes(ct_pay),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_recipient_envelope_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    expected_cf,
                )?;
                let parameter_set_digest = decode_param_digest_product(*digest_bytes)?;
                if *rec_pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(ct_kem)
                    || is_non_empty_all_zero(ct_pay)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                let inner = MlweCredentialEnvelopeView {
                    parameter_set_digest,
                    recipient_public_key_digest: *rec_pk_digest,
                    kem_ciphertext_ct_kem: ct_kem.clone(),
                    payload_stream_ct_pay: ct_pay.clone(),
                };
                if params.accepted_form == EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe {
                    Ok(EnvelopeView::C12MpCat5AssetMlwe(inner))
                } else {
                    Ok(EnvelopeView::C12MpCat3AssetMlwe(inner))
                }
            }
            EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
                let expected_cf = if params.accepted_form
                    == EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
                {
                    CredentialForm::BonehBoyenBls12_381Asset
                } else {
                    CredentialForm::BonehBoyenBls12_381Entitlement
                };
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(rec_pk_digest),
                    FieldValue::Bytes(c1_raw),
                    FieldValue::Bytes(c2_raw),
                    FieldValue::Bytes(d1_raw),
                    FieldValue::Bytes(d2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 8,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_recipient_envelope_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    expected_cf,
                )?;
                let parameter_set_digest = decode_param_digest_product(*digest_bytes)?;
                if *rec_pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                validate_bls_envelope_points(c1_raw, c2_raw, d1_raw, d2_raw)?;
                let inner = ElGamalBls12_381EnvelopeView {
                    credential_form: expected_cf,
                    parameter_set_digest,
                    recipient_public_key_digest: *rec_pk_digest,
                    c1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c1_raw, 4)?,
                    c2_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c2_raw, 5)?,
                    d1_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d1_raw, 6)?,
                    d2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d2_raw, 7)?,
                };
                if params.accepted_form
                    == EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
                {
                    Ok(EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner))
                } else {
                    Ok(EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner))
                }
            }
            EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
                let expected_cf = if params.accepted_form
                    == EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
                {
                    CredentialForm::BonehBoyenBn254Asset
                } else {
                    CredentialForm::BonehBoyenBn254Entitlement
                };
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(rec_pk_digest),
                    FieldValue::Bytes(c1_raw),
                    FieldValue::Bytes(c2_raw),
                    FieldValue::Bytes(d1_raw),
                    FieldValue::Bytes(d2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 8,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_recipient_envelope_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    expected_cf,
                )?;
                let parameter_set_digest = decode_param_digest_product(*digest_bytes)?;
                if *rec_pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(c1_raw)
                    || is_non_empty_all_zero(c2_raw)
                    || is_non_empty_all_zero(d1_raw)
                    || is_non_empty_all_zero(d2_raw)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                let inner = ElGamalBn254EnvelopeView {
                    credential_form: expected_cf,
                    parameter_set_digest,
                    recipient_public_key_digest: *rec_pk_digest,
                    c1_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(c1_raw, 4)?,
                    c2_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(c2_raw, 5)?,
                    d1_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(d1_raw, 6)?,
                    d2_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(d2_raw, 7)?,
                };
                if params.accepted_form
                    == EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
                {
                    Ok(EnvelopeView::BonehBoyenBn254AssetElGamal(inner))
                } else {
                    Ok(EnvelopeView::BonehBoyenBn254EntitlementElGamal(inner))
                }
            }
            EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes64(rec_pk_digest),
                    FieldValue::Bytes(ct_kem),
                    FieldValue::Bytes(ct_pay),
                    FieldValue::Bytes(c1_raw),
                    FieldValue::Bytes(c2_raw),
                    FieldValue::Bytes(d1_raw),
                    FieldValue::Bytes(d2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 10,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_recipient_envelope_header(
                    *raw_alg,
                    *raw_cf,
                    expected_algebra,
                    CredentialForm::AlternativeDDualEntitlement,
                )?;
                let parameter_set_digest = decode_param_digest_product(*digest_bytes)?;
                if *rec_pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(ct_kem)
                    || is_non_empty_all_zero(ct_pay)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                validate_bls_envelope_points(c1_raw, c2_raw, d1_raw, d2_raw)?;
                Ok(EnvelopeView::AlternativeDDualEntitlement(
                    AlternativeDEnvelopeView {
                        parameter_set_digest,
                        recipient_public_key_digest: *rec_pk_digest,
                        kem_ciphertext_ct_kem: ct_kem.clone(),
                        payload_stream_ct_pay: ct_pay.clone(),
                        c1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c1_raw, 6)?,
                        c2_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c2_raw, 7)?,
                        d1_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d1_raw, 8)?,
                        d2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d2_raw, 9)?,
                    },
                ))
            }
            EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(root_scheme),
                    FieldValue::Bytes64(root_comm),
                    FieldValue::Uint16(reader_scheme),
                    FieldValue::Bytes64(reader_comm),
                    FieldValue::Bytes64(transcript_digest),
                    FieldValue::Bytes(ct_mlkem),
                    FieldValue::Bytes(nonce_raw),
                    FieldValue::Bytes(wrapped_secrets),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 9,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let root_pq_key_commitment = decode_initial_pq_anchor(*root_scheme, *root_comm)?;
                let reader_pq_key_commitment =
                    decode_initial_pq_anchor(*reader_scheme, *reader_comm)?;
                if root_pq_key_commitment == reader_pq_key_commitment {
                    return Err(EnvelopeFormsError::SelfPairingDeviceCommitmentRefused);
                }
                if *transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(ct_mlkem)
                    || is_non_empty_all_zero(nonce_raw)
                    || is_non_empty_all_zero(wrapped_secrets)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                Ok(EnvelopeView::MlKem1024PairwiseSecretSync(
                    MlKem1024PairwiseEnvelopeView {
                        root_pq_key_commitment,
                        reader_pq_key_commitment,
                        transcript_digest: *transcript_digest,
                        mlkem_ciphertext_ct: ct_mlkem.clone(),
                        aes_gcm_nonce: copy_fixed_array::<AES_256_GCM_NONCE_BYTES>(nonce_raw, 7)?,
                        wrapped_envelope_secrets_ciphertext: wrapped_secrets.clone(),
                    },
                ))
            }
            EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(root_scheme),
                    FieldValue::Bytes64(root_comm),
                    FieldValue::Uint16(reader_scheme),
                    FieldValue::Bytes64(reader_comm),
                    FieldValue::Bytes64(transcript_digest),
                    FieldValue::Bytes(ct_mlkem),
                    FieldValue::Bytes(p384_raw),
                    FieldValue::Bytes(nonce_raw),
                    FieldValue::Bytes(wrapped_secrets),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 10,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let root_pq_key_commitment = decode_initial_pq_anchor(*root_scheme, *root_comm)?;
                let reader_pq_key_commitment =
                    decode_initial_pq_anchor(*reader_scheme, *reader_comm)?;
                if root_pq_key_commitment == reader_pq_key_commitment {
                    return Err(EnvelopeFormsError::SelfPairingDeviceCommitmentRefused);
                }
                if *transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(ct_mlkem)
                    || is_non_empty_all_zero(p384_raw)
                    || is_non_empty_all_zero(nonce_raw)
                    || is_non_empty_all_zero(wrapped_secrets)
                {
                    return Err(EnvelopeFormsError::ZeroEnvelopeComponent);
                }
                validate_p384_uncompressed_sec1(
                    p384_raw,
                    EnvelopeFormsError::ZeroEnvelopeComponent,
                )?;
                Ok(EnvelopeView::MlKem1024P384PairwiseSecretSync(
                    MlKem1024P384PairwiseEnvelopeView {
                        root_pq_key_commitment,
                        reader_pq_key_commitment,
                        transcript_digest: *transcript_digest,
                        mlkem_ciphertext_ct: ct_mlkem.clone(),
                        p384_ephemeral_public_key_sec1: p384_raw.clone(),
                        aes_gcm_nonce: copy_fixed_array::<AES_256_GCM_NONCE_BYTES>(nonce_raw, 8)?,
                        wrapped_envelope_secrets_ciphertext: wrapped_secrets.clone(),
                    },
                ))
            }
        }
    }
}
