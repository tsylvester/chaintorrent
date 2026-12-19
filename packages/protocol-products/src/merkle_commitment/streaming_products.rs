//! Form encoders and receipt-decoder conformance checks for [`MerkleOutboardProduct`] and
//! [`MerkleVerifiedSliceProduct`].

use canonical_codec::field_frame::{
    FieldValue, MERKLE_U64LE_BYTES, MerkleU64LeLength, MerkleU64LeLengthConstructorParams,
};

use super::codec_framing::{
    decode_canonical_frame, decode_versioned_canonical_frame, encode_canonical_frame,
    encode_versioned_canonical_frame, outboard_frame_schema, slice_v1_frame_schema,
    slice_v2_frame_schema,
};
use super::interface::{
    CommitmentSchemeId, DecodeMerkleOutboardReturn, DecodeMerkleVerifiedSliceReturn,
    LeafGeometryParams, MAX_OUTBOARD_PAYLOAD_BYTES, MAX_SLICE_PROOF_BYTES,
    MAX_VERIFIED_SLICE_BYTES, MerkleCommitmentEncodingVersion, MerkleCommitmentError,
    MerkleOutboardProductTryNewReturn, MerkleRoot, MerkleRootConstructorParams,
    MerkleVerifiedSliceProductTryNewReturn, PlaintextRootDisclosureMode, SliceGeometryParams,
};
use super::interface_products::{
    DecodeMerkleOutboardParams, DecodeMerkleOutboardSuccessReturn, DecodeMerkleVerifiedSliceParams,
    DecodeMerkleVerifiedSliceSuccessReturn, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView,
};

pub(super) fn parse_merkle_u64le_prefix(bytes: &[u8]) -> Result<u64, MerkleCommitmentError> {
    let prefix_slice = bytes.get(..MERKLE_U64LE_BYTES).unwrap_or(bytes);
    MerkleU64LeLength::try_new(MerkleU64LeLengthConstructorParams {
        little_endian_bytes: prefix_slice.to_vec(),
    })
    .map(|parsed| parsed.value())
    .map_err(MerkleCommitmentError::EndianBoundary)
}

fn required_outboard_payload_u64(
    scheme_id: CommitmentSchemeId,
    total_byte_length: u64,
) -> Option<u64> {
    let leaf_count = scheme_id.total_leaf_count(total_byte_length);
    let parent_nodes = leaf_count.checked_sub(1)?;
    let parent_bytes = u64::try_from(scheme_id.parent_node_byte_length()).ok()?;
    let header_bytes = u64::try_from(MERKLE_U64LE_BYTES).ok()?;
    parent_nodes
        .checked_mul(parent_bytes)?
        .checked_add(header_bytes)
}

fn validate_outboard_view(
    form: MerkleOutboardForm,
    view: &MerkleOutboardView,
) -> Result<(), MerkleCommitmentError> {
    if matches!(form, MerkleOutboardForm::PlaintextPublic { .. }) {
        if view.scheme_id != CommitmentSchemeId::CtMerkle512_4kV1 {
            return Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme_id: view.scheme_id,
            });
        }
        if view.root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
            return Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme_id: view.root.scheme_id(),
            });
        }
    }
    if view.scheme_id != form.scheme_id()
        || view.disclosure_mode != form.disclosure_mode()
        || view.root.scheme_id() != form.scheme_id()
    {
        return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
    }
    let prefix_total_bytes = parse_merkle_u64le_prefix(&view.outboard_bytes)?;
    if prefix_total_bytes != view.total_byte_length {
        return Err(MerkleCommitmentError::OutboardLengthPrefixMismatch {
            declared_total_bytes: view.total_byte_length,
            prefix_total_bytes,
        });
    }
    let Some(expected_bytes) = view
        .scheme_id
        .expected_outboard_byte_length(view.total_byte_length)
    else {
        let Some(required_payload_bytes) =
            required_outboard_payload_u64(view.scheme_id, view.total_byte_length)
        else {
            return Err(MerkleCommitmentError::OutboardExceedsMaxPayloadBytes {
                max_payload_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
                required_payload_bytes: u64::MAX,
            });
        };
        return Err(MerkleCommitmentError::OutboardExceedsMaxPayloadBytes {
            max_payload_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            required_payload_bytes,
        });
    };
    if view.outboard_bytes.len() != expected_bytes {
        return Err(MerkleCommitmentError::OutboardByteLengthMismatch {
            expected_bytes,
            actual_bytes: view.outboard_bytes.len(),
        });
    }
    Ok(())
}

fn build_outboard_frame_fields(
    form: MerkleOutboardForm,
    view: &MerkleOutboardView,
) -> Vec<FieldValue> {
    vec![
        FieldValue::Uint8(form.role().wire_code()),
        FieldValue::Uint8(form.scheme_id().wire_code()),
        FieldValue::Uint8(
            form.disclosure_mode()
                .map_or(0_u8, PlaintextRootDisclosureMode::wire_code),
        ),
        FieldValue::Bytes64(view.root.to_bytes()),
        FieldValue::Uint64(view.total_byte_length),
        FieldValue::Bytes(view.outboard_bytes.clone()),
    ]
}

impl MerkleOutboardProduct {
    /// Validates `(params.form, params.view)` and encodes a canonical [`MerkleOutboardProduct`].
    pub fn try_new(
        params: MerkleOutboardProductConstructorParams,
    ) -> MerkleOutboardProductTryNewReturn {
        validate_outboard_view(params.form, &params.view)?;
        let schema = outboard_frame_schema()?;
        let fields = build_outboard_frame_fields(params.form, &params.view);
        let canonical_bytes = encode_canonical_frame(params.form.codec_kind(), schema, fields)?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns the closed [`MerkleOutboardForm`] descriptor of this product.
    #[must_use]
    pub const fn form(&self) -> MerkleOutboardForm {
        self.form
    }

    /// Validates `params.accepted_form`, canonical framing, header tags, and Bao pre-order outboard invariants.
    pub fn decode_receipt(&self, params: DecodeMerkleOutboardParams) -> DecodeMerkleOutboardReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(MerkleCommitmentError::FormDescriptorMismatch);
        }
        let schema = outboard_frame_schema()?;
        let frame =
            decode_canonical_frame(accepted.codec_kind(), schema.clone(), &self.canonical_bytes)?;
        let [
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disclosure_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total_byte_length),
            FieldValue::Bytes(outboard_bytes),
        ] = frame.fields()
        else {
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        };
        let expected_disclosure = accepted
            .disclosure_mode()
            .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
        if *role_code != accepted.role().wire_code()
            || *scheme_code != accepted.scheme_id().wire_code()
            || *disclosure_code != expected_disclosure
        {
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        }
        let root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: accepted.scheme_id(),
            bytes: *root_bytes,
        })?;
        let view = MerkleOutboardView {
            scheme_id: accepted.scheme_id(),
            disclosure_mode: accepted.disclosure_mode(),
            root,
            total_byte_length: *total_byte_length,
            outboard_bytes: outboard_bytes.clone(),
        };
        validate_outboard_view(accepted, &view)?;
        let reencoded = encode_canonical_frame(
            accepted.codec_kind(),
            schema,
            build_outboard_frame_fields(accepted, &view),
        )?;
        if reencoded != self.canonical_bytes {
            return Err(MerkleCommitmentError::NonCanonicalReencoding);
        }
        Ok(DecodeMerkleOutboardSuccessReturn { view })
    }
}

fn validate_slice_view(
    form: MerkleVerifiedSliceForm,
    view: &MerkleVerifiedSliceView,
) -> Result<(), MerkleCommitmentError> {
    if matches!(form, MerkleVerifiedSliceForm::PlaintextPublic { .. }) {
        if view.scheme_id != CommitmentSchemeId::CtMerkle512_4kV1 {
            return Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme_id: view.scheme_id,
            });
        }
        if view.root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
            return Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme_id: view.root.scheme_id(),
            });
        }
    }
    if view.scheme_id != form.scheme_id()
        || view.disclosure_mode != form.disclosure_mode()
        || view.root.scheme_id() != form.scheme_id()
    {
        return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
    }

    let range_err = || MerkleCommitmentError::SliceRangeOutOfBounds {
        total_byte_length: view.total_byte_length,
        slice_start: view.slice_start,
        slice_byte_length: view.slice_bytes.len(),
    };
    let (expected_first, expected_last, expected_spanned, slice_end) =
        if view.total_byte_length == 0 {
            if view.slice_start != 0 || !view.slice_bytes.is_empty() {
                return Err(range_err());
            }
            (0_u64, 0_u64, 1_u32, 0_u64)
        } else {
            if view.slice_bytes.is_empty() || view.slice_bytes.len() > MAX_VERIFIED_SLICE_BYTES {
                return Err(range_err());
            }
            let Ok(slice_len_u64) = u64::try_from(view.slice_bytes.len()) else {
                return Err(range_err());
            };
            let Some(slice_end) = view.slice_start.checked_add(slice_len_u64) else {
                return Err(range_err());
            };
            if slice_end > view.total_byte_length {
                return Err(range_err());
            }
            let leaf_bytes_u64 = u64::try_from(view.scheme_id.leaf_byte_length()).unwrap_or(1_u64);
            let Some(first) = view.slice_start.checked_div(leaf_bytes_u64) else {
                return Err(range_err());
            };
            let Some(last_byte) = slice_end.checked_sub(1_u64) else {
                return Err(range_err());
            };
            let Some(last) = last_byte.checked_div(leaf_bytes_u64) else {
                return Err(range_err());
            };
            let spanned = last
                .checked_sub(first)
                .and_then(|diff| diff.checked_add(1_u64))
                .and_then(|cnt| u32::try_from(cnt).ok())
                .unwrap_or(u32::MAX);
            (first, last, spanned, slice_end)
        };

    if view.first_leaf_index != expected_first || view.spanned_leaf_count != expected_spanned {
        return Err(MerkleCommitmentError::SliceLeafGeometryMismatch {
            expected_first_leaf_index: expected_first,
            actual_first_leaf_index: view.first_leaf_index,
            expected_spanned_leaves: expected_spanned,
            actual_spanned_leaves: view.spanned_leaf_count,
        });
    }
    let expected_final_leaf_bytes = view
        .scheme_id
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: view.total_byte_length,
            leaf_index: expected_last,
        })
        .unwrap_or(0);
    if view.final_leaf_byte_length != expected_final_leaf_bytes {
        return Err(MerkleCommitmentError::SliceFinalLeafLengthMismatch {
            expected_final_leaf_bytes,
            actual_final_leaf_bytes: view.final_leaf_byte_length,
        });
    }
    let (expected_leading_prefix_bytes, expected_trailing_suffix_bytes) = if view.total_byte_length
        == 0
    {
        (0_usize, 0_usize)
    } else {
        let leaf_bytes_u64 = u64::try_from(view.scheme_id.leaf_byte_length()).unwrap_or(1_u64);
        let Some(first_leaf_start) = expected_first.checked_mul(leaf_bytes_u64) else {
            return Err(range_err());
        };
        let Some(leading_u64) = view.slice_start.checked_sub(first_leaf_start) else {
            return Err(range_err());
        };
        let Ok(leading_len) = usize::try_from(leading_u64) else {
            return Err(range_err());
        };
        let Some(last_leaf_start) = expected_last.checked_mul(leaf_bytes_u64) else {
            return Err(range_err());
        };
        let Some(last_leaf_end) = last_leaf_start.checked_add(u64::from(expected_final_leaf_bytes))
        else {
            return Err(range_err());
        };
        let Some(trailing_u64) = last_leaf_end.checked_sub(slice_end) else {
            return Err(range_err());
        };
        let Ok(trailing_len) = usize::try_from(trailing_u64) else {
            return Err(range_err());
        };
        (leading_len, trailing_len)
    };
    if view.leading_leaf_prefix_bytes.len() != expected_leading_prefix_bytes
        || view.trailing_leaf_suffix_bytes.len() != expected_trailing_suffix_bytes
    {
        return Err(MerkleCommitmentError::SliceBoundaryWitnessLengthMismatch {
            expected_leading_prefix_bytes,
            actual_leading_prefix_bytes: view.leading_leaf_prefix_bytes.len(),
            expected_trailing_suffix_bytes,
            actual_trailing_suffix_bytes: view.trailing_leaf_suffix_bytes.len(),
        });
    }
    let prefix_total_bytes = parse_merkle_u64le_prefix(&view.proof_bytes)?;
    if prefix_total_bytes != view.total_byte_length {
        return Err(MerkleCommitmentError::SliceProofLengthPrefixMismatch {
            declared_total_bytes: view.total_byte_length,
            prefix_total_bytes,
        });
    }
    let Some(expected_proof_bytes) =
        view.scheme_id
            .expected_slice_proof_byte_length(SliceGeometryParams {
                total_byte_length: view.total_byte_length,
                first_leaf_index: expected_first,
                last_leaf_index: expected_last,
            })
    else {
        return Err(MerkleCommitmentError::SliceProofByteLengthMismatch {
            expected_proof_bytes: MAX_SLICE_PROOF_BYTES,
            actual_proof_bytes: view.proof_bytes.len(),
        });
    };
    if view.proof_bytes.len() != expected_proof_bytes {
        return Err(MerkleCommitmentError::SliceProofByteLengthMismatch {
            expected_proof_bytes,
            actual_proof_bytes: view.proof_bytes.len(),
        });
    }
    Ok(())
}

fn build_slice_v1_frame_fields(
    form: MerkleVerifiedSliceForm,
    view: &MerkleVerifiedSliceView,
) -> Vec<FieldValue> {
    vec![
        FieldValue::Uint8(form.role().wire_code()),
        FieldValue::Uint8(form.scheme_id().wire_code()),
        FieldValue::Uint8(
            form.disclosure_mode()
                .map_or(0_u8, PlaintextRootDisclosureMode::wire_code),
        ),
        FieldValue::Bytes64(view.root.to_bytes()),
        FieldValue::Uint64(view.total_byte_length),
        FieldValue::Uint64(view.slice_start),
        FieldValue::Uint64(view.first_leaf_index),
        FieldValue::Uint32(view.spanned_leaf_count),
        FieldValue::Uint32(view.final_leaf_byte_length),
        FieldValue::Bytes(view.proof_bytes.clone()),
        FieldValue::Bytes(view.slice_bytes.clone()),
    ]
}

fn build_slice_v2_frame_fields(
    form: MerkleVerifiedSliceForm,
    view: &MerkleVerifiedSliceView,
) -> Vec<FieldValue> {
    let mut fields = build_slice_v1_frame_fields(form, view);
    fields.push(FieldValue::Bytes(view.leading_leaf_prefix_bytes.clone()));
    fields.push(FieldValue::Bytes(view.trailing_leaf_suffix_bytes.clone()));
    fields
}

impl MerkleVerifiedSliceProduct {
    /// Validates `(params.form, params.view)` and encodes a canonical `V2` `13`-field [`MerkleVerifiedSliceProduct`].
    pub fn try_new(
        params: MerkleVerifiedSliceProductConstructorParams,
    ) -> MerkleVerifiedSliceProductTryNewReturn {
        validate_slice_view(params.form, &params.view)?;
        let schema = slice_v2_frame_schema()?;
        let fields = build_slice_v2_frame_fields(params.form, &params.view);
        let canonical_bytes = encode_versioned_canonical_frame(
            MerkleCommitmentEncodingVersion::V2,
            params.form.codec_kind(),
            schema,
            fields,
        )?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns the closed [`MerkleVerifiedSliceForm`] descriptor of this product.
    #[must_use]
    pub const fn form(&self) -> MerkleVerifiedSliceForm {
        self.form
    }

    /// Validates `params.accepted_form`, `V1`/`V2` canonical framing, header tags, leaf geometry, pre-EOF final-leaf
    /// length, boundary-leaf witness byte lengths, and Bao pre-order slice-proof invariants.
    pub fn decode_receipt(
        &self,
        params: DecodeMerkleVerifiedSliceParams,
    ) -> DecodeMerkleVerifiedSliceReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(MerkleCommitmentError::FormDescriptorMismatch);
        }
        let (version, schema, frame) = decode_versioned_canonical_frame(
            accepted.codec_kind(),
            &self.canonical_bytes,
            |ver| match ver {
                MerkleCommitmentEncodingVersion::V1 => slice_v1_frame_schema(),
                MerkleCommitmentEncodingVersion::V2 => slice_v2_frame_schema(),
            },
        )?;
        let (
            role_code,
            scheme_code,
            disclosure_code,
            root_bytes,
            total_byte_length,
            slice_start,
            first_leaf_index,
            spanned_leaf_count,
            final_leaf_byte_length,
            proof_bytes,
            slice_bytes,
            leading_leaf_prefix_bytes,
            trailing_leaf_suffix_bytes,
        ) = match version {
            MerkleCommitmentEncodingVersion::V1 => {
                let [
                    FieldValue::Uint8(role_code),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Uint8(disclosure_code),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total_byte_length),
                    FieldValue::Uint64(slice_start),
                    FieldValue::Uint64(first_leaf_index),
                    FieldValue::Uint32(spanned_leaf_count),
                    FieldValue::Uint32(final_leaf_byte_length),
                    FieldValue::Bytes(proof_bytes),
                    FieldValue::Bytes(slice_bytes),
                ] = frame.fields()
                else {
                    return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
                };
                (
                    *role_code,
                    *scheme_code,
                    *disclosure_code,
                    *root_bytes,
                    *total_byte_length,
                    *slice_start,
                    *first_leaf_index,
                    *spanned_leaf_count,
                    *final_leaf_byte_length,
                    proof_bytes.clone(),
                    slice_bytes.clone(),
                    Vec::new(),
                    Vec::new(),
                )
            }
            MerkleCommitmentEncodingVersion::V2 => {
                let [
                    FieldValue::Uint8(role_code),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Uint8(disclosure_code),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total_byte_length),
                    FieldValue::Uint64(slice_start),
                    FieldValue::Uint64(first_leaf_index),
                    FieldValue::Uint32(spanned_leaf_count),
                    FieldValue::Uint32(final_leaf_byte_length),
                    FieldValue::Bytes(proof_bytes),
                    FieldValue::Bytes(slice_bytes),
                    FieldValue::Bytes(leading_leaf_prefix_bytes),
                    FieldValue::Bytes(trailing_leaf_suffix_bytes),
                ] = frame.fields()
                else {
                    return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
                };
                (
                    *role_code,
                    *scheme_code,
                    *disclosure_code,
                    *root_bytes,
                    *total_byte_length,
                    *slice_start,
                    *first_leaf_index,
                    *spanned_leaf_count,
                    *final_leaf_byte_length,
                    proof_bytes.clone(),
                    slice_bytes.clone(),
                    leading_leaf_prefix_bytes.clone(),
                    trailing_leaf_suffix_bytes.clone(),
                )
            }
        };
        let expected_disclosure = accepted
            .disclosure_mode()
            .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
        if role_code != accepted.role().wire_code()
            || scheme_code != accepted.scheme_id().wire_code()
            || disclosure_code != expected_disclosure
        {
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        }
        let root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: accepted.scheme_id(),
            bytes: root_bytes,
        })?;
        let view = MerkleVerifiedSliceView {
            scheme_id: accepted.scheme_id(),
            disclosure_mode: accepted.disclosure_mode(),
            root,
            total_byte_length,
            slice_start,
            first_leaf_index,
            spanned_leaf_count,
            final_leaf_byte_length,
            proof_bytes,
            slice_bytes,
            leading_leaf_prefix_bytes,
            trailing_leaf_suffix_bytes,
        };
        validate_slice_view(accepted, &view)?;
        let reencoded_fields = match version {
            MerkleCommitmentEncodingVersion::V1 => build_slice_v1_frame_fields(accepted, &view),
            MerkleCommitmentEncodingVersion::V2 => build_slice_v2_frame_fields(accepted, &view),
        };
        let reencoded = encode_versioned_canonical_frame(
            version,
            accepted.codec_kind(),
            schema,
            reencoded_fields,
        )?;
        if reencoded != self.canonical_bytes {
            return Err(MerkleCommitmentError::NonCanonicalReencoding);
        }
        Ok(DecodeMerkleVerifiedSliceSuccessReturn { view })
    }
}
