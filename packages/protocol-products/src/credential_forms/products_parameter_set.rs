//! Shared `EvmAbiCodec` framing, `EIP-2537` coordinate-padding verification, `KMAC256` keyed-digest helpers, and `ParameterSetProduct` form encoder and receipt decoder.

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretWrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};

use crate::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};

use super::interface::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CREDENTIAL_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION, CredentialForm, EIP2537_FP_WORD_BYTES,
    EIP2537_FP_ZERO_PAD_BYTES, IdentityScope, InternalBytes64Return, InternalBytesReturn,
    InternalDigestReturn, InternalFixedBytesReturn, InternalFrameReturn, InternalUnitReturn,
    MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES, MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
    ParameterSetFormDescriptor,
};
use super::interface_products::{
    AlternativeDParameterSetMaterialView, BonehBoyenBls12_381ParameterSetMaterialView,
    BonehBoyenBn254ParameterSetMaterialView, C12MpParameterSetMaterialView,
    CredentialKeyedDigestReturn, CredentialPublicKeyedDigestParams,
    CredentialSecretKeyedDigestParams, ParameterSetProduct, ParameterSetProductConstructorParams,
    ParameterSetProductDecodeReceiptReturn, ParameterSetProductReceiptParams,
    ParameterSetProductTryNewReturn, ParameterSetView,
};
use super::interface_witness_and_error::CredentialFormsError;

pub(super) const PRODUCT_TAG_PARAMETER_SET: u8 = 1;
pub(super) const PRODUCT_TAG_ISSUANCE_SECRET: u8 = 2;
pub(super) const PRODUCT_TAG_CREDENTIAL: u8 = 3;
pub(super) const PRODUCT_TAG_SINGLE_USE_CREDENTIAL: u8 = 4;
pub(super) const PRODUCT_TAG_REISSUE_WITNESS: u8 = 5;

pub(super) fn encode_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(CredentialFormsError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map(|encoded| encoded.bytes)
        .map_err(CredentialFormsError::CanonicalCodec)
}

pub(super) fn decode_evm_frame(schema: FieldFrameSchema, bytes: &[u8]) -> InternalFrameReturn {
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .decode_frame(DecodeFrameParams { schema }, DecodeFramePayload { bytes })
        .map(|decoded| decoded.frame)
        .map_err(CredentialFormsError::CanonicalCodec)
}

pub(super) fn extract_digest_bytes(digest: &ParameterSetDigest) -> InternalBytes64Return {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(CredentialFormsError::DeploymentIdentity)
}

pub(super) fn decode_digest_product(
    bytes: [u8; crate::deployment_identity::BYTES64_IDENTIFIER_BYTES],
) -> InternalDigestReturn {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(CredentialFormsError::DeploymentIdentity)
}

pub(super) fn is_non_empty_all_zero(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|&byte| byte == 0)
}

pub(super) fn validate_eip2537_coordinate_padding(point_bytes: &[u8]) -> InternalUnitReturn {
    if point_bytes.is_empty() || !point_bytes.len().is_multiple_of(EIP2537_FP_WORD_BYTES) {
        return Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding);
    }
    for word in point_bytes.as_chunks::<EIP2537_FP_WORD_BYTES>().0 {
        if word[..EIP2537_FP_ZERO_PAD_BYTES]
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding);
        }
    }
    Ok(())
}

pub(super) fn validate_two_tag_wire_header(
    raw_credential_form: u8,
    raw_identity_scope: u8,
    expected_credential_form: CredentialForm,
    expected_identity_scope: IdentityScope,
) -> InternalUnitReturn {
    let actual_form = CredentialForm::try_from_wire_code(raw_credential_form)?;
    if actual_form != expected_credential_form {
        return Err(CredentialFormsError::CredentialFormMismatch {
            expected_form: expected_credential_form,
            actual_form,
        });
    }
    let actual_scope = IdentityScope::try_from_wire_code(raw_identity_scope)?;
    if actual_scope != expected_identity_scope {
        return Err(CredentialFormsError::IdentityScopeMismatch {
            expected_scope: expected_identity_scope,
            actual_scope,
        });
    }
    Ok(())
}

fn build_digest_transcript_prefix(
    product_kind_tag: u8,
    form_wire_code: u8,
    context: &[u8],
) -> InternalBytesReturn {
    if context.len() > MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES {
        return Err(CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        });
    }
    let context_len_u32 = u32::try_from(context.len()).map_err(|_| {
        CredentialFormsError::DigestContextExceedsMaximum {
            actual_bytes: context.len(),
            max_bytes: MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES,
        }
    })?;
    let mut transcript = Vec::with_capacity(6_usize.saturating_add(context.len()));
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(context);
    Ok(transcript)
}

pub(super) fn compute_public_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: CredentialPublicKeyedDigestParams<'_>,
) -> CredentialKeyedDigestReturn {
    let mut transcript =
        build_digest_transcript_prefix(product_kind_tag, form_wire_code, params.context)?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| {
        CredentialFormsError::CanonicalCodec(CanonicalCodecError::EncodedFrameExceedsLimit {
            max_encoded_bytes: MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES,
            actual_bytes: encoding.len(),
        })
    })?;
    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_CREDENTIAL_FORMS_DIGEST_CONTEXT_BYTES)
        .enumerate()
    {
        let chunk_idx_u32 = u32::try_from(chunk_index).map_err(|_| {
            CredentialFormsError::CanonicalCodec(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES,
                actual_bytes: encoding.len(),
            })
        })?;
        let mut chunk_ctx = Vec::with_capacity(
            8_usize
                .saturating_add(KEYED_DIGEST_BYTE_LENGTH)
                .saturating_add(chunk.len()),
        );
        chunk_ctx.extend_from_slice(&encoding_len_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&chunk_idx_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&prev_digest);
        chunk_ctx.extend_from_slice(chunk);
        let chunk_digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CREDENTIAL_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(CredentialFormsError::SecretWrapper)?;
        prev_digest = chunk_digest.bytes;
    }
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(&prev_digest);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CredentialFormsError::SecretWrapper)
}

pub(super) fn compute_secret_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SecretWrapper,
    params: CredentialSecretKeyedDigestParams<'_>,
) -> CredentialKeyedDigestReturn {
    let transcript =
        build_digest_transcript_prefix(product_kind_tag, form_wire_code, params.context)?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CredentialFormsError::SecretWrapper)
}

pub(super) fn compute_single_use_wrapper_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    wrapper: &SingleUseWrapper,
    params: CredentialSecretKeyedDigestParams<'_>,
) -> CredentialKeyedDigestReturn {
    let transcript =
        build_digest_transcript_prefix(product_kind_tag, form_wire_code, params.context)?;
    wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: CREDENTIAL_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(CredentialFormsError::SingleUseWrapper)
}

pub(super) fn copy_fixed_array<const N: usize>(
    slice: &[u8],
    expected_index: usize,
) -> InternalFixedBytesReturn<N> {
    <[u8; N]>::try_from(slice).map_err(|_| {
        CredentialFormsError::CanonicalCodec(CanonicalCodecError::FieldLengthOutOfBounds {
            index: expected_index,
            min_bytes: N,
            max_bytes: N,
            actual_bytes: slice.len(),
        })
    })
}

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
            ParameterSetView::C12MpAsset(m) => {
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

        let encoding = encode_evm_frame(schema, fields)?;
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

    /// Receipt-decoder conformance check validating private `EvmAbiCodec` bytes under `params.accepted_form`.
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
        let frame = decode_evm_frame(schema, &self.encoding)?;
        let expected_cf = params.accepted_form.credential_form();
        let expected_scope = params.accepted_form.identity_scope();

        match params.accepted_form {
            ParameterSetFormDescriptor::C12MpAsset => {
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
                Ok(ParameterSetView::C12MpAsset(
                    C12MpParameterSetMaterialView {
                        parameter_set_digest,
                        matrix_a_bytes: matrix_a.clone(),
                        target_syndrome_u_bytes: syndrome_u.clone(),
                        public_hint_z_pub_bytes: hint_z_pub.clone(),
                    },
                ))
            }
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
            | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => {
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
                let material = BonehBoyenBls12_381ParameterSetMaterialView {
                    parameter_set_digest,
                    g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(g1, 3)?,
                    u0: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(u0, 4)?,
                    u1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(u1, 5)?,
                    g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(g2, 6)?,
                    hpub: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(hpub, 7)?,
                };
                match params.accepted_form {
                    ParameterSetFormDescriptor::BonehBoyenBls12_381Asset => {
                        Ok(ParameterSetView::BonehBoyenBls12_381Asset(material))
                    }
                    _ => Ok(ParameterSetView::BonehBoyenBls12_381Entitlement(material)),
                }
            }
            ParameterSetFormDescriptor::BonehBoyenBn254Asset
            | ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => {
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
                let material = BonehBoyenBn254ParameterSetMaterialView {
                    parameter_set_digest,
                    g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(g1, 3)?,
                    u0: copy_fixed_array::<BN254_EIP196_G1_BYTES>(u0, 4)?,
                    u1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(u1, 5)?,
                    g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(g2, 6)?,
                    hpub: copy_fixed_array::<BN254_EIP197_G2_BYTES>(hpub, 7)?,
                };
                match params.accepted_form {
                    ParameterSetFormDescriptor::BonehBoyenBn254Asset => {
                        Ok(ParameterSetView::BonehBoyenBn254Asset(material))
                    }
                    _ => Ok(ParameterSetView::BonehBoyenBn254Entitlement(material)),
                }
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
