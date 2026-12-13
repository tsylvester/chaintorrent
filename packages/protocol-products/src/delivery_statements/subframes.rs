//! Canonical `EvmAbiCodec` serialization and receipt-conformance decoding for embedded [`EnvelopePublicKeyProduct`] and [`EnvelopeProduct`] sub-frames inside [`super::DeliveryStatementProduct`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm,
};
use crate::deployment_identity::{CompatibilitySuiteId, ParameterSetDigest};
use crate::envelope_and_pop_forms::{
    AlternativeDEnvelopeView, AlternativeDPublicKeyView, ElGamalBls12_381EnvelopeView,
    ElGamalBls12_381PublicKeyView, ElGamalBn254EnvelopeView, ElGamalBn254PublicKeyView,
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParams, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyProductReceiptParams,
    EnvelopePublicKeyView, EnvelopeView, MlweCredentialEnvelopeView, MlweEnvelopePublicKeyView,
};

use super::common_and_digest::{
    copy_fixed_array, decode_evm_frame, decode_param_digest_product, decode_suite_id_product,
    encode_evm_frame, extract_param_digest_bytes, extract_suite_id_bytes,
};
use super::interface::{
    InternalBytesReturn, InternalEnvelopeProductReturn, InternalPublicKeyProductReturn,
};
use super::interface_error::DeliveryStatementsError;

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

    let fields = match view {
        EnvelopePublicKeyView::ModuleLweRecipient(m) => {
            if &m.suite_id != expected_suite_id {
                return Err(DeliveryStatementsError::PublicKeySuiteMismatch);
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
            if &m.suite_id != expected_suite_id {
                return Err(DeliveryStatementsError::PublicKeySuiteMismatch);
            }
            let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Bytes64(suite_bytes),
                FieldValue::Bytes(m.pk1_g1.to_vec()),
                FieldValue::Bytes(m.pk2_g2.to_vec()),
            ]
        }
        EnvelopePublicKeyView::ElGamalBn254Recipient(m) => {
            if &m.suite_id != expected_suite_id {
                return Err(DeliveryStatementsError::PublicKeySuiteMismatch);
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
            if &m.suite_id != expected_suite_id {
                return Err(DeliveryStatementsError::PublicKeySuiteMismatch);
            }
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
        EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
            return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
        }
    };

    encode_evm_frame(schema, fields)
}

struct DecodedPublicKeySubframeCandidate {
    view: EnvelopePublicKeyView,
    suite_id: CompatibilitySuiteId,
}

struct DecodedEnvelopeSubframeCandidate {
    view: EnvelopeView,
    parameter_set_digest: ParameterSetDigest,
}

pub(super) fn decode_and_bind_public_key_subframe(
    pk_form: EnvelopePublicKeyFormDescriptor,
    expected_suite_id: &CompatibilitySuiteId,
    raw_subframe: &[u8],
) -> InternalPublicKeyProductReturn {
    let schema = pk_form
        .schema()
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let frame = decode_evm_frame(schema.clone(), raw_subframe)?;
    let expected_alg = pk_form.envelope_algebra().wire_code();

    let mut canonical_fields = frame.fields().to_vec();
    if let Some(first) = canonical_fields.first_mut() {
        *first = FieldValue::Uint8(expected_alg);
    }
    let reencoded = encode_evm_frame(schema, canonical_fields)?;
    if reencoded.as_slice() != raw_subframe {
        return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
    }

    let candidate = match pk_form {
        EnvelopePublicKeyFormDescriptor::ModuleLweRecipient => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Bytes64(suite_bytes),
                FieldValue::Bytes32(seed_b),
                FieldValue::Bytes(vec_tb),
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
                view: EnvelopePublicKeyView::ModuleLweRecipient(MlweEnvelopePublicKeyView {
                    suite_id: suite.clone(),
                    matrix_seed_b: *seed_b,
                    public_vector_t_b: vec_tb.clone(),
                }),
                suite_id: suite,
            }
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

    let fields = match view {
        EnvelopeView::C12MpAssetMlwe(m) => {
            if &m.parameter_set_digest != expected_param_digest {
                return Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch);
            }
            let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(CredentialForm::C12MpAsset.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes64(m.recipient_public_key_digest),
                FieldValue::Bytes(m.kem_ciphertext_ct_kem),
                FieldValue::Bytes(m.payload_stream_ct_pay),
            ]
        }
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(m)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(m) => {
            if &m.parameter_set_digest != expected_param_digest {
                return Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch);
            }
            let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(m.credential_form.wire_code()),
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
            if &m.parameter_set_digest != expected_param_digest {
                return Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch);
            }
            let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
            vec![
                FieldValue::Uint8(alg_code),
                FieldValue::Uint8(m.credential_form.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes64(m.recipient_public_key_digest),
                FieldValue::Bytes(m.c1_g1.to_vec()),
                FieldValue::Bytes(m.c2_g1.to_vec()),
                FieldValue::Bytes(m.d1_g2.to_vec()),
                FieldValue::Bytes(m.d2_g2.to_vec()),
            ]
        }
        EnvelopeView::AlternativeDDualEntitlement(m) => {
            if &m.parameter_set_digest != expected_param_digest {
                return Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch);
            }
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
        EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
            return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
        }
    };

    encode_evm_frame(schema, fields)
}

pub(super) fn decode_and_bind_envelope_subframe(
    env_form: EnvelopeProductFormDescriptor,
    expected_param_digest: &ParameterSetDigest,
    raw_subframe: &[u8],
) -> InternalEnvelopeProductReturn {
    let schema = env_form
        .schema()
        .map_err(DeliveryStatementsError::EnvelopeForms)?;
    let frame = decode_evm_frame(schema.clone(), raw_subframe)?;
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
    let reencoded = encode_evm_frame(schema, canonical_fields)?;
    if reencoded.as_slice() != raw_subframe {
        return Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe);
    }

    let candidate = match env_form {
        EnvelopeProductFormDescriptor::C12MpAssetMlwe => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Uint8(_),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes64(rec_pk_digest),
                FieldValue::Bytes(ct_kem),
                FieldValue::Bytes(ct_pay),
            ] = frame.fields()
            else {
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 6,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let param_digest = decode_param_digest_product(*digest_bytes)?;
            DecodedEnvelopeSubframeCandidate {
                view: EnvelopeView::C12MpAssetMlwe(MlweCredentialEnvelopeView {
                    parameter_set_digest: param_digest.clone(),
                    recipient_public_key_digest: *rec_pk_digest,
                    kem_ciphertext_ct_kem: ct_kem.clone(),
                    payload_stream_ct_pay: ct_pay.clone(),
                }),
                parameter_set_digest: param_digest,
            }
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Uint8(_),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes64(rec_pk_digest),
                FieldValue::Bytes(c1_raw),
                FieldValue::Bytes(c2_raw),
                FieldValue::Bytes(d1_raw),
                FieldValue::Bytes(d2_raw),
            ] = frame.fields()
            else {
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 8,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let param_digest = decode_param_digest_product(*digest_bytes)?;
            let inner = ElGamalBls12_381EnvelopeView {
                credential_form: expected_cf,
                parameter_set_digest: param_digest.clone(),
                recipient_public_key_digest: *rec_pk_digest,
                c1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c1_raw, 4)?,
                c2_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(c2_raw, 5)?,
                d1_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d1_raw, 6)?,
                d2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(d2_raw, 7)?,
            };
            let wrapped = match env_form {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
                    EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner)
                }
                _ => EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner),
            };
            DecodedEnvelopeSubframeCandidate {
                view: wrapped,
                parameter_set_digest: param_digest,
            }
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
        | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            let [
                FieldValue::Uint8(_),
                FieldValue::Uint8(_),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes64(rec_pk_digest),
                FieldValue::Bytes(c1_raw),
                FieldValue::Bytes(c2_raw),
                FieldValue::Bytes(d1_raw),
                FieldValue::Bytes(d2_raw),
            ] = frame.fields()
            else {
                return Err(DeliveryStatementsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: 8,
                        actual_fields: frame.field_count(),
                    },
                ));
            };
            let param_digest = decode_param_digest_product(*digest_bytes)?;
            let inner = ElGamalBn254EnvelopeView {
                credential_form: expected_cf,
                parameter_set_digest: param_digest.clone(),
                recipient_public_key_digest: *rec_pk_digest,
                c1_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(c1_raw, 4)?,
                c2_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(c2_raw, 5)?,
                d1_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(d1_raw, 6)?,
                d2_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(d2_raw, 7)?,
            };
            let wrapped = match env_form {
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
                    EnvelopeView::BonehBoyenBn254AssetElGamal(inner)
                }
                _ => EnvelopeView::BonehBoyenBn254EntitlementElGamal(inner),
            };
            DecodedEnvelopeSubframeCandidate {
                view: wrapped,
                parameter_set_digest: param_digest,
            }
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
