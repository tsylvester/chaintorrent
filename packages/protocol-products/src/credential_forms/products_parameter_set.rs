//! `ParameterSetProduct` form encoder, receipt-decoder conformance check, and `KMAC256` keyed digest.

use canonical_codec::field_frame::{CanonicalCodecError, FieldFrame, FieldValue};

pub(super) use super::codec_and_digest::{
    PRODUCT_TAG_CREDENTIAL, PRODUCT_TAG_ISSUANCE_SECRET, PRODUCT_TAG_PARAMETER_SET,
    PRODUCT_TAG_REISSUE_WITNESS, PRODUCT_TAG_SINGLE_USE_CREDENTIAL, compute_public_keyed_digest,
    compute_secret_wrapper_keyed_digest, compute_single_use_wrapper_keyed_digest, copy_fixed_array,
    decode_digest_product, decode_versioned_evm_frame, encode_versioned_evm_frame,
    extract_digest_bytes, is_non_empty_all_zero, validate_eip2537_coordinate_padding,
    validate_two_tag_wire_header,
};
#[cfg(test)]
pub(super) use super::codec_and_digest::{
    checked_public_chunk_dimensions, checked_public_transcript_dimensions,
    checked_secret_transcript_dimensions,
};
use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope, InternalAdmissionReturn,
    InternalUnitReturn, ParameterSetFormDescriptor,
};
use super::interface_products::{
    AlternativeDParameterSetMaterialView, BonehBoyenBls12_381ParameterSetMaterialView,
    BonehBoyenBn254ParameterSetMaterialView, C12MpParameterSetMaterialView,
    CredentialKeyedDigestReturn, CredentialPublicKeyedDigestParams, ParameterSetProduct,
    ParameterSetProductConstructorParams, ParameterSetProductDecodeReceiptReturn,
    ParameterSetProductReceiptParams, ParameterSetProductTryNewReturn, ParameterSetView,
};
use super::interface_witness_and_error::CredentialFormsError;

fn validate_bls12_381_parameter_points(
    g1: &[u8],
    u0: &[u8],
    u1: &[u8],
    g2: &[u8],
    hpub: &[u8],
) -> InternalUnitReturn {
    if is_non_empty_all_zero(g1)
        || is_non_empty_all_zero(u0)
        || is_non_empty_all_zero(u1)
        || is_non_empty_all_zero(g2)
        || is_non_empty_all_zero(hpub)
    {
        return Err(CredentialFormsError::ZeroParameterSetComponent);
    }
    validate_eip2537_coordinate_padding(g1)?;
    validate_eip2537_coordinate_padding(u0)?;
    validate_eip2537_coordinate_padding(u1)?;
    validate_eip2537_coordinate_padding(g2)?;
    validate_eip2537_coordinate_padding(hpub)
}

fn decode_c12_mp_parameter_set_material(
    frame: &FieldFrame,
    expected_cf: CredentialForm,
    expected_scope: IdentityScope,
) -> InternalAdmissionReturn<C12MpParameterSetMaterialView> {
    let [
        FieldValue::Uint8(raw_cf),
        FieldValue::Uint8(raw_scope),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes(matrix_a),
        FieldValue::Bytes(syndrome_u),
        FieldValue::Bytes(hint_z_pub),
    ] = frame.fields()
    else {
        return Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 6,
                actual_fields: frame.field_count(),
            },
        ));
    };
    validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
    let parameter_set_digest = decode_digest_product(*digest_bytes)?;
    if is_non_empty_all_zero(matrix_a)
        || is_non_empty_all_zero(syndrome_u)
        || is_non_empty_all_zero(hint_z_pub)
    {
        return Err(CredentialFormsError::ZeroParameterSetComponent);
    }
    Ok(C12MpParameterSetMaterialView {
        parameter_set_digest,
        matrix_a_bytes: matrix_a.clone(),
        target_syndrome_u_bytes: syndrome_u.clone(),
        public_hint_z_pub_bytes: hint_z_pub.clone(),
    })
}

fn decode_bls12_381_parameter_set_material(
    frame: &FieldFrame,
    expected_cf: CredentialForm,
    expected_scope: IdentityScope,
) -> InternalAdmissionReturn<BonehBoyenBls12_381ParameterSetMaterialView> {
    let [
        FieldValue::Uint8(raw_cf),
        FieldValue::Uint8(raw_scope),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes(g1),
        FieldValue::Bytes(u0),
        FieldValue::Bytes(u1),
        FieldValue::Bytes(g2),
        FieldValue::Bytes(hpub),
    ] = frame.fields()
    else {
        return Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 8,
                actual_fields: frame.field_count(),
            },
        ));
    };
    validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
    let parameter_set_digest = decode_digest_product(*digest_bytes)?;
    validate_bls12_381_parameter_points(g1, u0, u1, g2, hpub)?;
    Ok(BonehBoyenBls12_381ParameterSetMaterialView {
        parameter_set_digest,
        g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(g1, 3)?,
        u0: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(u0, 4)?,
        u1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(u1, 5)?,
        g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(g2, 6)?,
        hpub: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(hpub, 7)?,
    })
}

fn decode_bn254_parameter_set_material(
    frame: &FieldFrame,
    expected_cf: CredentialForm,
    expected_scope: IdentityScope,
) -> InternalAdmissionReturn<BonehBoyenBn254ParameterSetMaterialView> {
    let [
        FieldValue::Uint8(raw_cf),
        FieldValue::Uint8(raw_scope),
        FieldValue::Bytes64(digest_bytes),
        FieldValue::Bytes(g1),
        FieldValue::Bytes(u0),
        FieldValue::Bytes(u1),
        FieldValue::Bytes(g2),
        FieldValue::Bytes(hpub),
    ] = frame.fields()
    else {
        return Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 8,
                actual_fields: frame.field_count(),
            },
        ));
    };
    validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
    let parameter_set_digest = decode_digest_product(*digest_bytes)?;
    if is_non_empty_all_zero(g1)
        || is_non_empty_all_zero(u0)
        || is_non_empty_all_zero(u1)
        || is_non_empty_all_zero(g2)
        || is_non_empty_all_zero(hpub)
    {
        return Err(CredentialFormsError::ZeroParameterSetComponent);
    }
    Ok(BonehBoyenBn254ParameterSetMaterialView {
        parameter_set_digest,
        g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(g1, 3)?,
        u0: copy_fixed_array::<BN254_EIP196_G1_BYTES>(u0, 4)?,
        u1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(u1, 5)?,
        g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(g2, 6)?,
        hpub: copy_fixed_array::<BN254_EIP197_G2_BYTES>(hpub, 7)?,
    })
}

impl ParameterSetProduct {
    /// Validates and canonically ABI-encodes public parameter-set material under `params.form_descriptor`.
    pub fn try_new(
        params: ParameterSetProductConstructorParams,
    ) -> ParameterSetProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(CredentialFormsError::ParameterSetFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let cf_code = params.form_descriptor.credential_form().wire_code();
        let scope_code = params.form_descriptor.identity_scope().wire_code();
        let schema = params.form_descriptor.schema()?;

        let fields = match params.view {
            ParameterSetView::C12MpCat5Asset(m) | ParameterSetView::C12MpCat3Asset(m) => {
                if is_non_empty_all_zero(&m.matrix_a_bytes)
                    || is_non_empty_all_zero(&m.target_syndrome_u_bytes)
                    || is_non_empty_all_zero(&m.public_hint_z_pub_bytes)
                {
                    return Err(CredentialFormsError::ZeroParameterSetComponent);
                }
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.matrix_a_bytes),
                    FieldValue::Bytes(m.target_syndrome_u_bytes),
                    FieldValue::Bytes(m.public_hint_z_pub_bytes),
                ]
            }
            ParameterSetView::BonehBoyenBls12_381Asset(m)
            | ParameterSetView::BonehBoyenBls12_381Entitlement(m) => {
                validate_bls12_381_parameter_points(&m.g1, &m.u0, &m.u1, &m.g2, &m.hpub)?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.g1.to_vec()),
                    FieldValue::Bytes(m.u0.to_vec()),
                    FieldValue::Bytes(m.u1.to_vec()),
                    FieldValue::Bytes(m.g2.to_vec()),
                    FieldValue::Bytes(m.hpub.to_vec()),
                ]
            }
            ParameterSetView::BonehBoyenBn254Asset(m)
            | ParameterSetView::BonehBoyenBn254Entitlement(m) => {
                if is_non_empty_all_zero(&m.g1)
                    || is_non_empty_all_zero(&m.u0)
                    || is_non_empty_all_zero(&m.u1)
                    || is_non_empty_all_zero(&m.g2)
                    || is_non_empty_all_zero(&m.hpub)
                {
                    return Err(CredentialFormsError::ZeroParameterSetComponent);
                }
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.g1.to_vec()),
                    FieldValue::Bytes(m.u0.to_vec()),
                    FieldValue::Bytes(m.u1.to_vec()),
                    FieldValue::Bytes(m.g2.to_vec()),
                    FieldValue::Bytes(m.hpub.to_vec()),
                ]
            }
            ParameterSetView::AlternativeDDualEntitlement(m) => {
                if is_non_empty_all_zero(&m.matrix_a_bytes)
                    || is_non_empty_all_zero(&m.target_syndrome_u_bytes)
                    || is_non_empty_all_zero(&m.public_hint_z_pub_bytes)
                {
                    return Err(CredentialFormsError::ZeroParameterSetComponent);
                }
                validate_bls12_381_parameter_points(&m.g1, &m.u0, &m.u1, &m.g2, &m.hpub)?;
                let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(cf_code),
                    FieldValue::Uint8(scope_code),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.matrix_a_bytes),
                    FieldValue::Bytes(m.target_syndrome_u_bytes),
                    FieldValue::Bytes(m.public_hint_z_pub_bytes),
                    FieldValue::Bytes(m.g1.to_vec()),
                    FieldValue::Bytes(m.u0.to_vec()),
                    FieldValue::Bytes(m.u1.to_vec()),
                    FieldValue::Bytes(m.g2.to_vec()),
                    FieldValue::Bytes(m.hpub.to_vec()),
                ]
            }
        };

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`ParameterSetFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> ParameterSetFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check validating private `V1`-prefixed `EvmAbiCodec` bytes under `params.accepted_form`.
    pub fn decode_receipt(
        &self,
        params: ParameterSetProductReceiptParams,
    ) -> ParameterSetProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CredentialFormsError::ParameterSetFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        let frame = decode_versioned_evm_frame(schema, &self.encoding)?;
        let expected_cf = params.accepted_form.credential_form();
        let expected_scope = params.accepted_form.identity_scope();

        match params.accepted_form {
            ParameterSetFormDescriptor::C12MpCat5Asset => Ok(ParameterSetView::C12MpCat5Asset(
                decode_c12_mp_parameter_set_material(&frame, expected_cf, expected_scope)?,
            )),
            ParameterSetFormDescriptor::C12MpCat3Asset => Ok(ParameterSetView::C12MpCat3Asset(
                decode_c12_mp_parameter_set_material(&frame, expected_cf, expected_scope)?,
            )),
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset => {
                Ok(ParameterSetView::BonehBoyenBls12_381Asset(
                    decode_bls12_381_parameter_set_material(&frame, expected_cf, expected_scope)?,
                ))
            }
            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => {
                Ok(ParameterSetView::BonehBoyenBls12_381Entitlement(
                    decode_bls12_381_parameter_set_material(&frame, expected_cf, expected_scope)?,
                ))
            }
            ParameterSetFormDescriptor::BonehBoyenBn254Asset => {
                Ok(ParameterSetView::BonehBoyenBn254Asset(
                    decode_bn254_parameter_set_material(&frame, expected_cf, expected_scope)?,
                ))
            }
            ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => {
                Ok(ParameterSetView::BonehBoyenBn254Entitlement(
                    decode_bn254_parameter_set_material(&frame, expected_cf, expected_scope)?,
                ))
            }
            ParameterSetFormDescriptor::AlternativeDDualEntitlement => {
                let [
                    FieldValue::Uint8(raw_cf),
                    FieldValue::Uint8(raw_scope),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(matrix_a),
                    FieldValue::Bytes(syndrome_u),
                    FieldValue::Bytes(hint_z_pub),
                    FieldValue::Bytes(g1),
                    FieldValue::Bytes(u0),
                    FieldValue::Bytes(u1),
                    FieldValue::Bytes(g2),
                    FieldValue::Bytes(hpub),
                ] = frame.fields()
                else {
                    return Err(CredentialFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 11,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_two_tag_wire_header(*raw_cf, *raw_scope, expected_cf, expected_scope)?;
                let parameter_set_digest = decode_digest_product(*digest_bytes)?;
                if is_non_empty_all_zero(matrix_a)
                    || is_non_empty_all_zero(syndrome_u)
                    || is_non_empty_all_zero(hint_z_pub)
                {
                    return Err(CredentialFormsError::ZeroParameterSetComponent);
                }
                validate_bls12_381_parameter_points(g1, u0, u1, g2, hpub)?;
                Ok(ParameterSetView::AlternativeDDualEntitlement(
                    AlternativeDParameterSetMaterialView {
                        parameter_set_digest,
                        matrix_a_bytes: matrix_a.clone(),
                        target_syndrome_u_bytes: syndrome_u.clone(),
                        public_hint_z_pub_bytes: hint_z_pub.clone(),
                        g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(g1, 6)?,
                        u0: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(u0, 7)?,
                        u1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(u1, 8)?,
                        g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(g2, 9)?,
                        hpub: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(hpub, 10)?,
                    },
                ))
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint folding `32_768`-byte encoding slices without exposing secrets.
    pub fn keyed_digest(
        &self,
        params: CredentialPublicKeyedDigestParams<'_>,
    ) -> CredentialKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_PARAMETER_SET,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
