//! Shared `1`-byte versioned `EvmAbiCodec` framing, identity/geometry wire helpers, `EIP-2537` coordinate-padding verification, and `CapsuleProduct` form encoder and receipt decoder.

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};
use zeroize::Zeroize;

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
    IdentityScope,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use crate::piece_geometry::{GroupIndex, GroupIndexConstructorParams};

use super::interface::{
    CapsuleAndKeyFormsEncodingVersion, CapsuleFormDescriptor, ENCODING_VERSION_TAG_BYTES,
    InternalBytes64Return, InternalBytesReturn, InternalCapsuleTailReturn,
    InternalDeploymentIdReturn, InternalDigestReturn, InternalFixedBytesReturn,
    InternalFrameReturn, InternalGroupIndexReturn, InternalIndexReturn, InternalUnitReturn,
    SerializedCapsuleTail,
};
use super::interface_error::CapsuleAndKeyFormsError;
use super::interface_products::{
    AlternativeDCapsuleMaterialView, BonehBoyenBls12_381CapsuleMaterialView,
    BonehBoyenBn254CapsuleMaterialView, C12MpCapsuleMaterialView, CapsuleKeyedDigestReturn,
    CapsuleProduct, CapsuleProductConstructorParams, CapsuleProductDecodeReceiptReturn,
    CapsuleProductReceiptParams, CapsuleProductTryNewReturn, CapsulePublicKeyedDigestParams,
    CapsuleView,
};
use super::keyed_digest::{PRODUCT_TAG_CAPSULE, compute_public_keyed_digest};

pub(super) fn checked_field_sum(lhs: usize, rhs: usize) -> InternalIndexReturn {
    lhs.checked_add(rhs)
        .ok_or(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: lhs,
            encoding_bytes: rhs,
        })
}

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(CapsuleAndKeyFormsError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    let mut encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(CapsuleAndKeyFormsError::CanonicalCodec)?;
    let Some(total_len) = ENCODING_VERSION_TAG_BYTES.checked_add(encoded.bytes.len()) else {
        let encoding_bytes = encoded.bytes.len();
        encoded.bytes.zeroize();
        return Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes,
        });
    };
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(CapsuleAndKeyFormsEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&encoded.bytes);
    encoded.bytes.zeroize();
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_frame(
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&leading_byte, abi_bytes)) = bytes.split_first() else {
        return Err(CapsuleAndKeyFormsError::EmptyProductEncoding);
    };
    let version =
        CapsuleAndKeyFormsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
            CapsuleAndKeyFormsError::UnsupportedEncodingVersion {
                wire_code: leading_byte,
            }
        })?;
    match version {
        CapsuleAndKeyFormsEncodingVersion::V1 => {
            let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
            codec
                .decode_frame(
                    DecodeFrameParams { schema },
                    DecodeFramePayload { bytes: abi_bytes },
                )
                .map(|decoded| decoded.frame)
                .map_err(CapsuleAndKeyFormsError::CanonicalCodec)
        }
    }
}

pub(super) fn extract_deployment_id_bytes(deployment_id: &DeploymentId) -> InternalBytes64Return {
    deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(CapsuleAndKeyFormsError::DeploymentIdentity)
}

pub(super) fn decode_deployment_id_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalDeploymentIdReturn {
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes },
    })
    .map_err(CapsuleAndKeyFormsError::DeploymentIdentity)
}

pub(super) fn extract_digest_bytes(digest: &ParameterSetDigest) -> InternalBytes64Return {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(CapsuleAndKeyFormsError::DeploymentIdentity)
}

pub(super) fn decode_digest_product(bytes: [u8; BYTES64_IDENTIFIER_BYTES]) -> InternalDigestReturn {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(CapsuleAndKeyFormsError::DeploymentIdentity)
}

pub(super) fn decode_group_index_value(raw_index: u64) -> InternalGroupIndexReturn {
    GroupIndex::try_new(GroupIndexConstructorParams { index: raw_index })
        .map_err(CapsuleAndKeyFormsError::PieceGeometry)
}

pub(super) fn copy_fixed_array<const N: usize>(
    slice: &[u8],
    expected_index: usize,
) -> InternalFixedBytesReturn<N> {
    <[u8; N]>::try_from(slice).map_err(|_| {
        CapsuleAndKeyFormsError::CanonicalCodec(CanonicalCodecError::FieldLengthOutOfBounds {
            index: expected_index,
            min_bytes: N,
            max_bytes: N,
            actual_bytes: slice.len(),
        })
    })
}

pub(super) fn is_non_empty_all_zero(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|&byte| byte == 0)
}

pub(super) fn validate_eip2537_coordinate_padding(point_bytes: &[u8]) -> InternalUnitReturn {
    if point_bytes.is_empty() || !point_bytes.len().is_multiple_of(EIP2537_FP_WORD_BYTES) {
        return Err(CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding);
    }
    for word in point_bytes.as_chunks::<EIP2537_FP_WORD_BYTES>().0 {
        if word[..EIP2537_FP_ZERO_PAD_BYTES]
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding);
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
    let actual_form = CredentialForm::try_from_wire_code(raw_credential_form)
        .map_err(CapsuleAndKeyFormsError::CredentialForms)?;
    if actual_form != expected_credential_form {
        return Err(CapsuleAndKeyFormsError::CredentialFormMismatch {
            expected_form: expected_credential_form,
            actual_form,
        });
    }
    let actual_scope = IdentityScope::try_from_wire_code(raw_identity_scope)
        .map_err(CapsuleAndKeyFormsError::CredentialForms)?;
    if actual_scope != expected_identity_scope {
        return Err(CapsuleAndKeyFormsError::IdentityScopeMismatch {
            expected_scope: expected_identity_scope,
            actual_scope,
        });
    }
    Ok(())
}

fn validate_bls12_381_capsule_points(
    point_u_g2: &[u8],
    point_v_g1: &[u8],
    point_w_g1: &[u8],
) -> InternalUnitReturn {
    if is_non_empty_all_zero(point_u_g2)
        || is_non_empty_all_zero(point_v_g1)
        || is_non_empty_all_zero(point_w_g1)
    {
        return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
    }
    validate_eip2537_coordinate_padding(point_u_g2)?;
    validate_eip2537_coordinate_padding(point_v_g1)?;
    validate_eip2537_coordinate_padding(point_w_g1)
}

pub(super) fn validate_and_serialize_capsule_tail(view: CapsuleView) -> InternalCapsuleTailReturn {
    match view {
        CapsuleView::C12MpCat5Asset(m) | CapsuleView::C12MpCat3Asset(m) => {
            if m.c_a_bytes.is_empty()
                || m.c_u_bytes.is_empty()
                || is_non_empty_all_zero(&m.c_a_bytes)
                || is_non_empty_all_zero(&m.c_u_bytes)
            {
                return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
            }
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            Ok(SerializedCapsuleTail {
                digest_bytes,
                tail_fields: vec![
                    FieldValue::Bytes(m.c_a_bytes),
                    FieldValue::Bytes(m.c_u_bytes),
                ],
            })
        }
        CapsuleView::BonehBoyenBls12_381Asset(m)
        | CapsuleView::BonehBoyenBls12_381Entitlement(m) => {
            validate_bls12_381_capsule_points(&m.point_u_g2, &m.point_v_g1, &m.point_w_g1)?;
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            Ok(SerializedCapsuleTail {
                digest_bytes,
                tail_fields: vec![
                    FieldValue::Bytes(m.point_u_g2.to_vec()),
                    FieldValue::Bytes(m.point_v_g1.to_vec()),
                    FieldValue::Bytes(m.point_w_g1.to_vec()),
                ],
            })
        }
        CapsuleView::BonehBoyenBn254Asset(m) | CapsuleView::BonehBoyenBn254Entitlement(m) => {
            if is_non_empty_all_zero(&m.point_u_g2)
                || is_non_empty_all_zero(&m.point_v_g1)
                || is_non_empty_all_zero(&m.point_w_g1)
            {
                return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
            }
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            Ok(SerializedCapsuleTail {
                digest_bytes,
                tail_fields: vec![
                    FieldValue::Bytes(m.point_u_g2.to_vec()),
                    FieldValue::Bytes(m.point_v_g1.to_vec()),
                    FieldValue::Bytes(m.point_w_g1.to_vec()),
                ],
            })
        }
        CapsuleView::AlternativeDDualEntitlement(m) => {
            if m.c_a_bytes.is_empty()
                || m.c_u_bytes.is_empty()
                || is_non_empty_all_zero(&m.c_a_bytes)
                || is_non_empty_all_zero(&m.c_u_bytes)
            {
                return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
            }
            validate_bls12_381_capsule_points(&m.point_u_g2, &m.point_v_g1, &m.point_w_g1)?;
            let digest_bytes = extract_digest_bytes(&m.parameter_set_digest)?;
            Ok(SerializedCapsuleTail {
                digest_bytes,
                tail_fields: vec![
                    FieldValue::Bytes(m.c_a_bytes),
                    FieldValue::Bytes(m.c_u_bytes),
                    FieldValue::Bytes(m.point_u_g2.to_vec()),
                    FieldValue::Bytes(m.point_v_g1.to_vec()),
                    FieldValue::Bytes(m.point_w_g1.to_vec()),
                ],
            })
        }
    }
}

fn decode_c12_mp_capsule_material(
    parameter_set_digest: ParameterSetDigest,
    tail_fields: &[FieldValue],
    base_index: usize,
) -> Result<C12MpCapsuleMaterialView, CapsuleAndKeyFormsError> {
    let [FieldValue::Bytes(c_a), FieldValue::Bytes(c_u)] = tail_fields else {
        return Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: checked_field_sum(base_index, 2)?,
                actual_fields: checked_field_sum(base_index, tail_fields.len())?,
            },
        ));
    };
    if is_non_empty_all_zero(c_a) || is_non_empty_all_zero(c_u) {
        return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
    }
    Ok(C12MpCapsuleMaterialView {
        parameter_set_digest,
        c_a_bytes: c_a.clone(),
        c_u_bytes: c_u.clone(),
    })
}

fn decode_bls12_381_capsule_material(
    parameter_set_digest: ParameterSetDigest,
    tail_fields: &[FieldValue],
    base_index: usize,
) -> Result<BonehBoyenBls12_381CapsuleMaterialView, CapsuleAndKeyFormsError> {
    let [
        FieldValue::Bytes(u_bytes),
        FieldValue::Bytes(v_bytes),
        FieldValue::Bytes(w_bytes),
    ] = tail_fields
    else {
        return Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: checked_field_sum(base_index, 3)?,
                actual_fields: checked_field_sum(base_index, tail_fields.len())?,
            },
        ));
    };
    validate_bls12_381_capsule_points(u_bytes, v_bytes, w_bytes)?;
    Ok(BonehBoyenBls12_381CapsuleMaterialView {
        parameter_set_digest,
        point_u_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(u_bytes, base_index)?,
        point_v_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(
            v_bytes,
            checked_field_sum(base_index, 1)?,
        )?,
        point_w_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(
            w_bytes,
            checked_field_sum(base_index, 2)?,
        )?,
    })
}

fn decode_bn254_capsule_material(
    parameter_set_digest: ParameterSetDigest,
    tail_fields: &[FieldValue],
    base_index: usize,
) -> Result<BonehBoyenBn254CapsuleMaterialView, CapsuleAndKeyFormsError> {
    let [
        FieldValue::Bytes(u_bytes),
        FieldValue::Bytes(v_bytes),
        FieldValue::Bytes(w_bytes),
    ] = tail_fields
    else {
        return Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: checked_field_sum(base_index, 3)?,
                actual_fields: checked_field_sum(base_index, tail_fields.len())?,
            },
        ));
    };
    if is_non_empty_all_zero(u_bytes)
        || is_non_empty_all_zero(v_bytes)
        || is_non_empty_all_zero(w_bytes)
    {
        return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
    }
    Ok(BonehBoyenBn254CapsuleMaterialView {
        parameter_set_digest,
        point_u_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(u_bytes, base_index)?,
        point_v_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(
            v_bytes,
            checked_field_sum(base_index, 1)?,
        )?,
        point_w_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(
            w_bytes,
            checked_field_sum(base_index, 2)?,
        )?,
    })
}

pub(super) fn decode_capsule_from_tail(
    accepted_form: CapsuleFormDescriptor,
    parameter_set_digest: ParameterSetDigest,
    tail_fields: &[FieldValue],
    base_index: usize,
) -> CapsuleProductDecodeReceiptReturn {
    match accepted_form {
        CapsuleFormDescriptor::C12MpCat5Asset => Ok(CapsuleView::C12MpCat5Asset(
            decode_c12_mp_capsule_material(parameter_set_digest, tail_fields, base_index)?,
        )),
        CapsuleFormDescriptor::C12MpCat3Asset => Ok(CapsuleView::C12MpCat3Asset(
            decode_c12_mp_capsule_material(parameter_set_digest, tail_fields, base_index)?,
        )),
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset => {
            Ok(CapsuleView::BonehBoyenBls12_381Asset(
                decode_bls12_381_capsule_material(parameter_set_digest, tail_fields, base_index)?,
            ))
        }
        CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => {
            Ok(CapsuleView::BonehBoyenBls12_381Entitlement(
                decode_bls12_381_capsule_material(parameter_set_digest, tail_fields, base_index)?,
            ))
        }
        CapsuleFormDescriptor::BonehBoyenBn254Asset => Ok(CapsuleView::BonehBoyenBn254Asset(
            decode_bn254_capsule_material(parameter_set_digest, tail_fields, base_index)?,
        )),
        CapsuleFormDescriptor::BonehBoyenBn254Entitlement => {
            Ok(CapsuleView::BonehBoyenBn254Entitlement(
                decode_bn254_capsule_material(parameter_set_digest, tail_fields, base_index)?,
            ))
        }
        CapsuleFormDescriptor::AlternativeDDualEntitlement => {
            let [
                FieldValue::Bytes(c_a),
                FieldValue::Bytes(c_u),
                FieldValue::Bytes(u_bytes),
                FieldValue::Bytes(v_bytes),
                FieldValue::Bytes(w_bytes),
            ] = tail_fields
            else {
                return Err(CapsuleAndKeyFormsError::CanonicalCodec(
                    CanonicalCodecError::FieldCountMismatch {
                        expected_fields: checked_field_sum(base_index, 5)?,
                        actual_fields: checked_field_sum(base_index, tail_fields.len())?,
                    },
                ));
            };
            if is_non_empty_all_zero(c_a) || is_non_empty_all_zero(c_u) {
                return Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent);
            }
            validate_bls12_381_capsule_points(u_bytes, v_bytes, w_bytes)?;
            Ok(CapsuleView::AlternativeDDualEntitlement(
                AlternativeDCapsuleMaterialView {
                    parameter_set_digest,
                    c_a_bytes: c_a.clone(),
                    c_u_bytes: c_u.clone(),
                    point_u_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(
                        u_bytes,
                        checked_field_sum(base_index, 2)?,
                    )?,
                    point_v_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(
                        v_bytes,
                        checked_field_sum(base_index, 3)?,
                    )?,
                    point_w_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(
                        w_bytes,
                        checked_field_sum(base_index, 4)?,
                    )?,
                },
            ))
        }
    }
}

impl CapsuleProduct {
    /// Validates and canonically version-frames and ABI-encodes public capsule material under `params.form_descriptor`.
    pub fn try_new(params: CapsuleProductConstructorParams) -> CapsuleProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(CapsuleAndKeyFormsError::CapsuleFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let schema = params.form_descriptor.schema()?;
        let serialized = validate_and_serialize_capsule_tail(params.view)?;
        let mut fields =
            Vec::with_capacity(checked_field_sum(3_usize, serialized.tail_fields.len())?);
        fields.push(FieldValue::Uint8(
            params.form_descriptor.credential_form().wire_code(),
        ));
        fields.push(FieldValue::Uint8(
            params.form_descriptor.identity_scope().wire_code(),
        ));
        fields.push(FieldValue::Bytes64(serialized.digest_bytes));
        fields.extend(serialized.tail_fields);
        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`CapsuleFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> CapsuleFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check returning [`CapsuleView`].
    pub fn decode_receipt(
        &self,
        params: CapsuleProductReceiptParams,
    ) -> CapsuleProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CapsuleAndKeyFormsError::CapsuleFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let schema = params.accepted_form.schema()?;
        let frame = decode_versioned_evm_frame(schema, &self.encoding)?;
        let [
            FieldValue::Uint8(raw_cf),
            FieldValue::Uint8(raw_scope),
            FieldValue::Bytes64(digest_bytes),
            tail_fields @ ..,
        ] = frame.fields()
        else {
            return Err(CapsuleAndKeyFormsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 5,
                    actual_fields: frame.field_count(),
                },
            ));
        };
        validate_two_tag_wire_header(
            *raw_cf,
            *raw_scope,
            params.accepted_form.credential_form(),
            params.accepted_form.identity_scope(),
        )?;
        let parameter_set_digest = decode_digest_product(*digest_bytes)?;
        decode_capsule_from_tail(params.accepted_form, parameter_set_digest, tail_fields, 3)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint over this public capsule encoding.
    pub fn keyed_digest(
        &self,
        params: CapsulePublicKeyedDigestParams<'_>,
    ) -> CapsuleKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_CAPSULE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
