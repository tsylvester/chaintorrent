//! Checked `u32le`-length-delimited canonical framing primitives and lossless constituent boundary-product sub-frame encoders/decoders for [`super`].

use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, AlternativeDCapsuleMaterialView,
    BonehBoyenBls12_381CapsuleMaterialView, BonehBoyenBn254CapsuleMaterialView,
    C12MpCapsuleMaterialView, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParams, CapsuleProductReceiptParams, CapsuleView,
    SidecarEntryFormDescriptor, SidecarEntryProduct, SidecarEntryProductConstructorParams,
    SidecarEntryView, SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex, GroupIndexConstructorParams};

use super::interface::{
    SIDECAR_ENTRY_LENGTH_PREFIX_BYTES, SIDECAR_OBJECT_VERSION_TAG_BYTES,
    SidecarObjectEncodingVersion, SidecarStageDeclarationError,
};
use super::interface_error::{
    DecodedCapsuleSubframe, InternalAdmissionReturn, InternalBytesReturn, InternalUnitCheckReturn,
};

pub(super) struct FrameReader<'a> {
    slice: &'a [u8],
    offset: usize,
}

impl<'a> FrameReader<'a> {
    pub(super) const fn new(slice: &'a [u8]) -> Self {
        Self { slice, offset: 0 }
    }

    pub(super) fn read_u8(&mut self) -> InternalAdmissionReturn<u8> {
        let next = self
            .offset
            .checked_add(1)
            .ok_or(SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        let byte = *self
            .slice
            .get(self.offset)
            .ok_or(SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        self.offset = next;
        Ok(byte)
    }

    pub(super) fn read_exact_slice(&mut self, len: usize) -> InternalAdmissionReturn<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        let sub = self
            .slice
            .get(self.offset..end)
            .ok_or(SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        self.offset = end;
        Ok(sub)
    }

    pub(super) fn read_u32le(&mut self) -> InternalAdmissionReturn<u32> {
        let raw = self.read_exact_slice(4)?;
        let mut arr = [0_u8; 4];
        arr.copy_from_slice(raw);
        Ok(u32::from_le_bytes(arr))
    }

    pub(super) fn read_u64le(&mut self) -> InternalAdmissionReturn<u64> {
        let raw = self.read_exact_slice(8)?;
        let mut arr = [0_u8; 8];
        arr.copy_from_slice(raw);
        Ok(u64::from_le_bytes(arr))
    }

    pub(super) fn read_u128le(&mut self) -> InternalAdmissionReturn<u128> {
        let raw = self.read_exact_slice(16)?;
        let mut arr = [0_u8; 16];
        arr.copy_from_slice(raw);
        Ok(u128::from_le_bytes(arr))
    }

    pub(super) fn read_length_delimited(&mut self) -> InternalAdmissionReturn<&'a [u8]> {
        let len_u32 = self.read_u32le()?;
        let len = usize::try_from(len_u32)
            .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        self.read_exact_slice(len)
    }

    pub(super) fn read_delimited_bytes64(
        &mut self,
    ) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
        let raw = self.read_length_delimited()?;
        if raw.len() != BYTES64_IDENTIFIER_BYTES {
            return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
        }
        let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
        out.copy_from_slice(raw);
        Ok(out)
    }

    pub(super) fn read_delimited_bytes32(&mut self) -> InternalAdmissionReturn<[u8; 32]> {
        let raw = self.read_length_delimited()?;
        if raw.len() != 32 {
            return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
        }
        let mut out = [0_u8; 32];
        out.copy_from_slice(raw);
        Ok(out)
    }

    pub(super) fn finish_exact(self) -> InternalUnitCheckReturn {
        if self.offset != self.slice.len() {
            return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
        }
        Ok(())
    }
}

pub(super) fn push_checked_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> InternalUnitCheckReturn {
    let _new_len = buf
        .len()
        .checked_add(bytes.len())
        .ok_or(SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    buf.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn push_length_delimited(buf: &mut Vec<u8>, payload: &[u8]) -> InternalUnitCheckReturn {
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    let framed = SIDECAR_ENTRY_LENGTH_PREFIX_BYTES
        .checked_add(payload.len())
        .ok_or(SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    let _new_len = buf
        .len()
        .checked_add(framed)
        .ok_or(SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(payload);
    Ok(())
}

pub(super) fn wrap_outer_v1_frame(body: &[u8], ceiling: usize) -> InternalBytesReturn {
    let body_u32 = u32::try_from(body.len())
        .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    let prefix = SIDECAR_OBJECT_VERSION_TAG_BYTES
        .checked_add(SIDECAR_ENTRY_LENGTH_PREFIX_BYTES)
        .ok_or(SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    let total = prefix
        .checked_add(body.len())
        .ok_or(SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    if total > ceiling {
        return Err(
            SidecarStageDeclarationError::SidecarCanonicalBytesExceedCeiling {
                actual_bytes: total,
                max_bytes: ceiling,
            },
        );
    }
    let mut out = Vec::with_capacity(total);
    out.push(SidecarObjectEncodingVersion::V1.wire_tag());
    out.extend_from_slice(&body_u32.to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub(super) fn unwrap_outer_v1_frame(
    encoding: &[u8],
    ceiling: usize,
) -> InternalAdmissionReturn<&[u8]> {
    let Some((&first_byte, rest)) = encoding.split_first() else {
        return Err(SidecarStageDeclarationError::EmptyCanonicalEncoding);
    };
    let SidecarObjectEncodingVersion::V1 =
        SidecarObjectEncodingVersion::try_from_wire_tag(first_byte)?;
    if encoding.len() > ceiling {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let mut reader = FrameReader::new(rest);
    let body = reader.read_length_delimited()?;
    reader.finish_exact()?;
    Ok(body)
}

pub(super) fn decode_deployment_id_bytes(
    dep_id: &DeploymentId,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    dep_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(SidecarStageDeclarationError::DeploymentIdentity)
}

pub(super) fn encode_deployment_id_bytes(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalAdmissionReturn<DeploymentId> {
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes },
    })
    .map_err(SidecarStageDeclarationError::DeploymentIdentity)
}

pub(super) fn decode_suite_id_bytes(
    suite_id: &CompatibilitySuiteId,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(SidecarStageDeclarationError::DeploymentIdentity)
}

pub(super) fn encode_suite_id_bytes(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalAdmissionReturn<CompatibilitySuiteId> {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .map_err(SidecarStageDeclarationError::DeploymentIdentity)
}

pub(super) fn decode_parameter_set_digest_bytes(
    digest: &ParameterSetDigest,
) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(SidecarStageDeclarationError::DeploymentIdentity)
}

pub(super) fn encode_parameter_set_digest_bytes(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalAdmissionReturn<ParameterSetDigest> {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(SidecarStageDeclarationError::DeploymentIdentity)
}

fn read_fixed_array<const N: usize>(
    reader: &mut FrameReader<'_>,
) -> InternalAdmissionReturn<[u8; N]> {
    let raw = reader.read_length_delimited()?;
    if raw.len() != N {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let mut arr = [0_u8; N];
    arr.copy_from_slice(raw);
    Ok(arr)
}

pub(super) fn encode_capsule_view_subframe(view: &CapsuleView) -> InternalBytesReturn {
    let mut buf = Vec::new();
    push_checked_bytes(&mut buf, &[view.form_descriptor().wire_code()])?;
    let digest_bytes = decode_parameter_set_digest_bytes(view.parameter_set_digest())?;
    push_length_delimited(&mut buf, &digest_bytes)?;
    match view {
        CapsuleView::C12MpCat5Asset(mat) | CapsuleView::C12MpCat3Asset(mat) => {
            push_length_delimited(&mut buf, &mat.c_a_bytes)?;
            push_length_delimited(&mut buf, &mat.c_u_bytes)?;
        }
        CapsuleView::BonehBoyenBls12_381Asset(mat)
        | CapsuleView::BonehBoyenBls12_381Entitlement(mat) => {
            push_length_delimited(&mut buf, &mat.point_u_g2)?;
            push_length_delimited(&mut buf, &mat.point_v_g1)?;
            push_length_delimited(&mut buf, &mat.point_w_g1)?;
        }
        CapsuleView::BonehBoyenBn254Asset(mat) | CapsuleView::BonehBoyenBn254Entitlement(mat) => {
            push_length_delimited(&mut buf, &mat.point_u_g2)?;
            push_length_delimited(&mut buf, &mat.point_v_g1)?;
            push_length_delimited(&mut buf, &mat.point_w_g1)?;
        }
        CapsuleView::AlternativeDDualEntitlement(mat) => {
            push_length_delimited(&mut buf, &mat.c_a_bytes)?;
            push_length_delimited(&mut buf, &mat.c_u_bytes)?;
            push_length_delimited(&mut buf, &mat.point_u_g2)?;
            push_length_delimited(&mut buf, &mat.point_v_g1)?;
            push_length_delimited(&mut buf, &mat.point_w_g1)?;
        }
    }
    Ok(buf)
}

pub(super) fn decode_capsule_view_subframe(
    raw: &[u8],
    expected_form: CapsuleFormDescriptor,
) -> InternalAdmissionReturn<CapsuleView> {
    let mut reader = FrameReader::new(raw);
    let form_code = reader.read_u8()?;
    let decoded_form = CapsuleFormDescriptor::try_from_wire_code(form_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if decoded_form != expected_form {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let parameter_set_digest = encode_parameter_set_digest_bytes(reader.read_delimited_bytes64()?)?;
    let view = match expected_form {
        CapsuleFormDescriptor::C12MpCat5Asset => {
            let c_a_bytes = reader.read_length_delimited()?.to_vec();
            let c_u_bytes = reader.read_length_delimited()?.to_vec();
            CapsuleView::C12MpCat5Asset(C12MpCapsuleMaterialView {
                parameter_set_digest,
                c_a_bytes,
                c_u_bytes,
            })
        }
        CapsuleFormDescriptor::C12MpCat3Asset => {
            let c_a_bytes = reader.read_length_delimited()?.to_vec();
            let c_u_bytes = reader.read_length_delimited()?.to_vec();
            CapsuleView::C12MpCat3Asset(C12MpCapsuleMaterialView {
                parameter_set_digest,
                c_a_bytes,
                c_u_bytes,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset => {
            let point_u_g2 = read_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(&mut reader)?;
            let point_v_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(&mut reader)?;
            let point_w_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(&mut reader)?;
            CapsuleView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest,
                point_u_g2,
                point_v_g1,
                point_w_g1,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => {
            let point_u_g2 = read_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(&mut reader)?;
            let point_v_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(&mut reader)?;
            let point_w_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(&mut reader)?;
            CapsuleView::BonehBoyenBls12_381Entitlement(BonehBoyenBls12_381CapsuleMaterialView {
                parameter_set_digest,
                point_u_g2,
                point_v_g1,
                point_w_g1,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBn254Asset => {
            let point_u_g2 = read_fixed_array::<BN254_EIP197_G2_BYTES>(&mut reader)?;
            let point_v_g1 = read_fixed_array::<BN254_EIP196_G1_BYTES>(&mut reader)?;
            let point_w_g1 = read_fixed_array::<BN254_EIP196_G1_BYTES>(&mut reader)?;
            CapsuleView::BonehBoyenBn254Asset(BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest,
                point_u_g2,
                point_v_g1,
                point_w_g1,
            })
        }
        CapsuleFormDescriptor::BonehBoyenBn254Entitlement => {
            let point_u_g2 = read_fixed_array::<BN254_EIP197_G2_BYTES>(&mut reader)?;
            let point_v_g1 = read_fixed_array::<BN254_EIP196_G1_BYTES>(&mut reader)?;
            let point_w_g1 = read_fixed_array::<BN254_EIP196_G1_BYTES>(&mut reader)?;
            CapsuleView::BonehBoyenBn254Entitlement(BonehBoyenBn254CapsuleMaterialView {
                parameter_set_digest,
                point_u_g2,
                point_v_g1,
                point_w_g1,
            })
        }
        CapsuleFormDescriptor::AlternativeDDualEntitlement => {
            let c_a_bytes = reader.read_length_delimited()?.to_vec();
            let c_u_bytes = reader.read_length_delimited()?.to_vec();
            let point_u_g2 = read_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(&mut reader)?;
            let point_v_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(&mut reader)?;
            let point_w_g1 = read_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(&mut reader)?;
            CapsuleView::AlternativeDDualEntitlement(AlternativeDCapsuleMaterialView {
                parameter_set_digest,
                c_a_bytes,
                c_u_bytes,
                point_u_g2,
                point_v_g1,
                point_w_g1,
            })
        }
    };
    reader.finish_exact()?;
    Ok(view)
}

pub(super) fn decode_capsule_product_subframe(
    raw: &[u8],
    expected_form: CapsuleFormDescriptor,
) -> InternalAdmissionReturn<DecodedCapsuleSubframe> {
    let view = decode_capsule_view_subframe(raw, expected_form)?;
    let product = CapsuleProduct::try_new(CapsuleProductConstructorParams {
        form_descriptor: expected_form,
        view,
    })
    .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
    let verified_view = product
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
    Ok(DecodedCapsuleSubframe {
        view: verified_view,
        product,
    })
}

pub(super) fn encode_sidecar_entry_view_subframe(
    entry_form: SidecarEntryFormDescriptor,
    view: &SidecarEntryView,
) -> InternalBytesReturn {
    let dep_bytes = decode_deployment_id_bytes(&view.deployment_id)?;
    let capsule_bytes = encode_capsule_view_subframe(&view.capsule)?;
    let mut buf = Vec::new();
    push_checked_bytes(
        &mut buf,
        &[
            entry_form.wire_code(),
            view.wrap_suite.wire_code(),
            view.counter_layout.wire_code(),
        ],
    )?;
    push_length_delimited(&mut buf, &dep_bytes)?;
    push_checked_bytes(&mut buf, &view.group_index.index().to_le_bytes())?;
    push_length_delimited(&mut buf, &view.wrapped_key_bytes)?;
    push_length_delimited(&mut buf, &capsule_bytes)?;
    Ok(buf)
}

pub(super) fn decode_sidecar_entry_product_subframe(
    raw: &[u8],
    expected_form: SidecarEntryFormDescriptor,
) -> InternalAdmissionReturn<SidecarEntryProduct> {
    let mut reader = FrameReader::new(raw);
    let form_code = reader.read_u8()?;
    let suite_code = reader.read_u8()?;
    let layout_code = reader.read_u8()?;
    let decoded_form = SidecarEntryFormDescriptor::try_from_wire_code(form_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let wrap_suite = SidecarWrapSuiteIdentifier::try_from_wire_code(suite_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let counter_layout = CounterLayout::try_from_wire_code(layout_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if decoded_form != expected_form {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let deployment_id = encode_deployment_id_bytes(reader.read_delimited_bytes64()?)?;
    let group_index_raw = reader.read_u64le()?;
    let group_index = GroupIndex::try_new(GroupIndexConstructorParams {
        index: group_index_raw,
    })
    .map_err(SidecarStageDeclarationError::PieceGeometry)?;
    let wrapped_key_bytes: [u8; AES_256_PIECE_GROUP_KEY_BYTES] = reader.read_delimited_bytes32()?;
    let capsule_raw = reader.read_length_delimited()?;
    reader.finish_exact()?;

    let decoded_capsule =
        decode_capsule_product_subframe(capsule_raw, expected_form.capsule_form())?;
    SidecarEntryProduct::try_new(SidecarEntryProductConstructorParams {
        form_descriptor: expected_form,
        view: SidecarEntryView {
            wrap_suite,
            counter_layout,
            deployment_id,
            group_index,
            capsule: decoded_capsule.view,
            wrapped_key_bytes,
        },
    })
    .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)
}

pub(super) use super::canonical_wire_merkle::{
    decode_piece_geometry_subframe, decode_sidecar_locator_subframe,
    decode_sidecar_outboard_subframe, decode_sidecar_root_subframe, encode_piece_geometry_subframe,
    encode_sidecar_locator_subframe, encode_sidecar_outboard_subframe,
    encode_sidecar_root_subframe,
};
