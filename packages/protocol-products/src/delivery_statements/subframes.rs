//! Canonical `1`-byte-versioned `EvmAbiCodec` receipt-conformance decoding for embedded [`EnvelopePublicKeyProduct`] and [`EnvelopeProduct`] sub-frames inside [`super::DeliveryStatementProduct`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm,
};
use crate::deployment_identity::{CompatibilitySuiteId, ParameterSetDigest};
use crate::envelope_and_pop_forms::{
    AlternativeDEnvelopeView, AlternativeDPublicKeyView, ElGamalBls12_381EnvelopeView,
    ElGamalBls12_381PublicKeyView, ElGamalBn254EnvelopeView, ElGamalBn254PublicKeyView,
    EnvelopeFormsEncodingVersion, EnvelopeFormsError, EnvelopeProduct,
    EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeView,
    MlweCredentialEnvelopeView, MlweEnvelopePublicKeyView,
};

use super::common_and_digest::{
    copy_fixed_array, decode_evm_frame, decode_param_digest_product, decode_suite_id_product,
    encode_evm_frame,
};
use super::interface::{InternalEnvelopeProductReturn, InternalPublicKeyProductReturn};
use super::interface_error::DeliveryStatementsError;
use super::subframes_encode::prepend_envelope_forms_v1;

fn strip_envelope_forms_v1(raw_subframe: &[u8]) -> Result<&[u8], DeliveryStatementsError> {
    let Some((&leading_byte, abi_bytes)) = raw_subframe.split_first() else {
        return Err(DeliveryStatementsError::EnvelopeForms(
            EnvelopeFormsError::EmptyProductEncoding,
        ));
    };
    let version = EnvelopeFormsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
        DeliveryStatementsError::EnvelopeForms(EnvelopeFormsError::UnsupportedEncodingVersion {
            wire_code: leading_byte,
        })
    })?;
    match version {
        EnvelopeFormsEncodingVersion::V1 => Ok(abi_bytes),
    }
}

struct DecodedPublicKeySubframeCandidate {
    view: EnvelopePublicKeyView,
    suite_id: CompatibilitySuiteId,
}

struct DecodedEnvelopeSubframeCandidate {
    view: EnvelopeView,
    parameter_set_digest: ParameterSetDigest,
}

fn decode_mlwe_public_key_candidate(
    fields: &[FieldValue],
    wrap: fn(MlweEnvelopePublicKeyView) -> EnvelopePublicKeyView,
) -> Result<DecodedPublicKeySubframeCandidate, DeliveryStatementsError> {
    let [
        FieldValue::Uint8(_),
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Bytes32(seed_b),
        FieldValue::Bytes(vec_tb),
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 4,
                actual_fields: fields.len(),
            },
        ));
    };
    let suite = decode_suite_id_product(*suite_bytes)?;
    Ok(DecodedPublicKeySubframeCandidate {
        view: wrap(MlweEnvelopePublicKeyView {
            suite_id: suite.clone(),
            matrix_seed_b: *seed_b,
            public_vector_t_b: vec_tb.clone(),
        }),
        suite_id: suite,
    })
}

pub(super) fn decode_and_bind_public_key_subframe(
    pk_form: EnvelopePublicKeyFormDescriptor,
    expected_suite_id: &CompatibilitySuiteId,
    raw_subframe: &[u8],
) -> InternalPublicKeyProductReturn {
    let abi_bytes = strip_envelope_forms_v1(raw_subframe)?;
    let schema = pk_form
        .schema()
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let frame = decode_evm_frame(schema.clone(), abi_bytes)?;
    let expected_alg = pk_form.envelope_algebra().wire_code();

    let mut canonical_fields = frame.fields().to_vec();
    if let Some(first) = canonical_fields.first_mut() {
        *first = FieldValue::Uint8(expected_alg);
    }
    let reencoded = prepend_envelope_forms_v1(encode_evm_frame(schema, canonical_fields)?)?;
    if reencoded.as_slice() != raw_subframe {
        return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
    }

    let candidate = match pk_form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            decode_mlwe_public_key_candidate(
                frame.fields(),
                EnvelopePublicKeyView::ModuleLweCat5Recipient,
            )?
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            decode_mlwe_public_key_candidate(
                frame.fields(),
                EnvelopePublicKeyView::ModuleLweCat3Recipient,
            )?
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Bytes64(suite_bytes),
                FieldValue::Bytes(pk1_raw),
                FieldValue::Bytes(pk2_raw),
            ] = frame.fields()
            else {
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 4,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let suite = decode_suite_id_product(*suite_bytes)?;
            DecodedPublicKeySubframeCandidate {
                view: EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                    ElGamalBls12_381PublicKeyView {
                        suite_id: suite.clone(),
                        pk1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(pk1_raw, 2)?,
                        pk2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(pk2_raw, 3)?,
                    },
                ),
                suite_id: suite,
            }
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Bytes64(suite_bytes),
                FieldValue::Bytes(pk1_raw),
                FieldValue::Bytes(pk2_raw),
            ] = frame.fields()
            else {
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 4,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let suite = decode_suite_id_product(*suite_bytes)?;
            DecodedPublicKeySubframeCandidate {
                view: EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
                    suite_id: suite.clone(),
                    pk1_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(pk1_raw, 2)?,
                    pk2_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(pk2_raw, 3)?,
                }),
                suite_id: suite,
            }
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Bytes64(suite_bytes),
                FieldValue::Bytes32(seed_b),
                FieldValue::Bytes(vec_tb),
                FieldValue::Bytes(pk1_raw),
                FieldValue::Bytes(pk2_raw),
            ] = frame.fields()
            else {
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 6,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let suite = decode_suite_id_product(*suite_bytes)?;
            DecodedPublicKeySubframeCandidate {
                view: EnvelopePublicKeyView::AlternativeDDualRecipient(AlternativeDPublicKeyView {
                    suite_id: suite.clone(),
                    matrix_seed_b: *seed_b,
                    public_vector_t_b: vec_tb.clone(),
                    pk1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(pk1_raw, 4)?,
                    pk2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(pk2_raw, 5)?,
                }),
                suite_id: suite,
            }
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
        }
    };

    let product = EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor: pk_form,
        view: candidate.view,
    })
    .map_err(DeliveryStatementsError::EnvelopeForms)?;

    if &candidate.suite_id != expected_suite_id {
        return Err(DeliveryStatementsError::PublicKeySuiteMismatch);
    }
    Ok(product)
}

fn decode_mlwe_envelope_candidate(
    fields: &[FieldValue],
    wrap: fn(MlweCredentialEnvelopeView) -> EnvelopeView,
) -> Result<DecodedEnvelopeSubframeCandidate, DeliveryStatementsError> {
    let [
        FieldValue::Uint8(_),
        FieldValue::Uint8(_),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes64(rec_pk_digest),
        FieldValue::Bytes(ct_kem),
        FieldValue::Bytes(ct_pay),
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 6,
                actual_fields: fields.len(),
            },
        ));
    };
    let param_digest = decode_param_digest_product(*digest_bytes)?;
    Ok(DecodedEnvelopeSubframeCandidate {
        view: wrap(MlweCredentialEnvelopeView {
            parameter_set_digest: param_digest.clone(),
            recipient_public_key_digest: *rec_pk_digest,
            kem_ciphertext_ct_kem: ct_kem.clone(),
            payload_stream_ct_pay: ct_pay.clone(),
        }),
        parameter_set_digest: param_digest,
    })
}

fn decode_bls_envelope_candidate(
    fields: &[FieldValue],
    expected_cf: CredentialForm,
    wrap: fn(ElGamalBls12_381EnvelopeView) -> EnvelopeView,
) -> Result<DecodedEnvelopeSubframeCandidate, DeliveryStatementsError> {
    let [
        FieldValue::Uint8(_),
        FieldValue::Uint8(_),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes64(rec_pk_digest),
        FieldValue::Bytes(c1_raw),
        FieldValue::Bytes(c2_raw),
        FieldValue::Bytes(d1_raw),
        FieldValue::Bytes(d2_raw),
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 8,
                actual_fields: fields.len(),
            },
        ));
    };
    let param_digest = decode_param_digest_product(*digest_bytes)?;
    Ok(DecodedEnvelopeSubframeCandidate {
        view: wrap(ElGamalBls12_381EnvelopeView {
            credential_form: expected_cf,
            parameter_set_digest: param_digest.clone(),
            recipient_public_key_digest: *rec_pk_digest,
            c1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c1_raw, 4)?,
            c2_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c2_raw, 5)?,
            d1_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d1_raw, 6)?,
            d2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d2_raw, 7)?,
        }),
        parameter_set_digest: param_digest,
    })
}

fn decode_bn254_envelope_candidate(
    fields: &[FieldValue],
    expected_cf: CredentialForm,
    wrap: fn(ElGamalBn254EnvelopeView) -> EnvelopeView,
) -> Result<DecodedEnvelopeSubframeCandidate, DeliveryStatementsError> {
    let [
        FieldValue::Uint8(_),
        FieldValue::Uint8(_),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes64(rec_pk_digest),
        FieldValue::Bytes(c1_raw),
        FieldValue::Bytes(c2_raw),
        FieldValue::Bytes(d1_raw),
        FieldValue::Bytes(d2_raw),
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 8,
                actual_fields: fields.len(),
            },
        ));
    };
    let param_digest = decode_param_digest_product(*digest_bytes)?;
    Ok(DecodedEnvelopeSubframeCandidate {
        view: wrap(ElGamalBn254EnvelopeView {
            credential_form: expected_cf,
            parameter_set_digest: param_digest.clone(),
            recipient_public_key_digest: *rec_pk_digest,
            c1_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(c1_raw, 4)?,
            c2_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(c2_raw, 5)?,
            d1_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(d1_raw, 6)?,
            d2_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(d2_raw, 7)?,
        }),
        parameter_set_digest: param_digest,
    })
}

pub(super) fn decode_and_bind_envelope_subframe(
    env_form: EnvelopeProductFormDescriptor,
    expected_param_digest: &ParameterSetDigest,
    raw_subframe: &[u8],
) -> InternalEnvelopeProductReturn {
    let abi_bytes = strip_envelope_forms_v1(raw_subframe)?;
    let schema = env_form
        .schema()
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let frame = decode_evm_frame(schema.clone(), abi_bytes)?;
    let expected_alg = env_form.envelope_algebra().wire_code();
    let Some(expected_cf) = env_form.credential_form() else {
        return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
    };

    let mut canonical_fields = frame.fields().to_vec();
    if let Some(first) = canonical_fields.get_mut(0) {
        *first = FieldValue::Uint8(expected_alg);
    }
    if let Some(second) = canonical_fields.get_mut(1) {
        *second = FieldValue::Uint8(expected_cf.wire_code());
    }
    let reencoded = prepend_envelope_forms_v1(encode_evm_frame(schema, canonical_fields)?)?;
    if reencoded.as_slice() != raw_subframe {
        return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
    }

    let candidate = match env_form {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => {
            decode_mlwe_envelope_candidate(frame.fields(), EnvelopeView::C12MpCat5AssetMlwe)?
        }
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => {
            decode_mlwe_envelope_candidate(frame.fields(), EnvelopeView::C12MpCat3AssetMlwe)?
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            decode_bls_envelope_candidate(
                frame.fields(),
                expected_cf,
                EnvelopeView::BonehBoyenBls12_381AssetElGamal,
            )?
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            decode_bls_envelope_candidate(
                frame.fields(),
                expected_cf,
                EnvelopeView::BonehBoyenBls12_381EntitlementElGamal,
            )?
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
            decode_bn254_envelope_candidate(
                frame.fields(),
                expected_cf,
                EnvelopeView::BonehBoyenBn254AssetElGamal,
            )?
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            decode_bn254_envelope_candidate(
                frame.fields(),
                expected_cf,
                EnvelopeView::BonehBoyenBn254EntitlementElGamal,
            )?
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Uint8(_),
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
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 10,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let param_digest = decode_param_digest_product(*digest_bytes)?;
            DecodedEnvelopeSubframeCandidate {
                view: EnvelopeView::AlternativeDDualEntitlement(AlternativeDEnvelopeView {
                    parameter_set_digest: param_digest.clone(),
                    recipient_public_key_digest: *rec_pk_digest,
                    kem_ciphertext_ct_kem: ct_kem.clone(),
                    payload_stream_ct_pay: ct_pay.clone(),
                    c1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c1_raw, 6)?,
                    c2_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c2_raw, 7)?,
                    d1_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d1_raw, 8)?,
                    d2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d2_raw, 9)?,
                }),
                parameter_set_digest: param_digest,
            }
        }
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
        }
    };

    let product = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor: env_form,
        view: candidate.view,
    })
    .map_err(DeliveryStatementsError::EnvelopeForms)?;

    if &candidate.parameter_set_digest != expected_param_digest {
        return Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch);
    }
    Ok(product)
}
