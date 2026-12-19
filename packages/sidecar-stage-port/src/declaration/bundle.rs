//! [`HeaderSidecarBundleView::encode_canonical_merkle_bytes`] and [`HeaderSidecarBundle`] form encoder (`try_new`) and receipt-decoder conformance check (`decode_receipt`).

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProductReceiptParams,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::{CounterLayout, DecodePieceGeometryReceiptParams};

use super::canonical_wire::{
    FrameReader, decode_deployment_id_bytes, decode_parameter_set_digest_bytes,
    decode_piece_geometry_subframe, decode_sidecar_entry_product_subframe,
    decode_sidecar_outboard_subframe, decode_sidecar_root_subframe, encode_deployment_id_bytes,
    encode_parameter_set_digest_bytes, encode_piece_geometry_subframe,
    encode_sidecar_entry_view_subframe, encode_sidecar_outboard_subframe,
    encode_sidecar_root_subframe, push_checked_bytes, push_length_delimited, unwrap_outer_v1_frame,
    wrap_outer_v1_frame,
};
use super::interface::{
    CanonicalSidecarMerkleBytesReturn, DecodeHeaderSidecarBundleParams,
    DecodeHeaderSidecarBundleReturn, DecodeKeyedVerificationSidecarEntryParams,
    HeaderSidecarBundle, HeaderSidecarBundleConstructorParams, HeaderSidecarBundleForm,
    HeaderSidecarBundleTryNewReturn, HeaderSidecarBundleView, KeyedVerificationSidecarEntry,
    MAX_HEADER_SIDECAR_BUNDLE_ENCODED_BYTES, MAX_SIDECAR_GROUPS_PER_BUILD,
    MAX_SIDECAR_SWARM_OBJECT_BYTES, SIDECAR_OBJECT_HEADER_FIXED_BYTES,
    SidecarObjectEncodingVersion, SidecarStageDeclarationError,
};
use super::interface_error::{
    DecodedMerkleStreamParts, InternalAdmissionReturn, InternalBytesReturn,
};

impl HeaderSidecarBundleView {
    /// Produces the `1`-byte [`SidecarObjectEncodingVersion::V1`]-prefixed [`SIDECAR_OBJECT_HEADER_FIXED_BYTES`]-headed canonical swarm Merkle byte stream hashed into `sidecar_root`.
    pub fn encode_canonical_merkle_bytes(
        &self,
        form: HeaderSidecarBundleForm,
    ) -> CanonicalSidecarMerkleBytesReturn {
        form.validate()?;
        if self.entries.len() > MAX_SIDECAR_GROUPS_PER_BUILD {
            return Err(
                SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling {
                    actual_entries: self.entries.len(),
                    max_entries: MAX_SIDECAR_GROUPS_PER_BUILD,
                },
            );
        }
        let dep_bytes = decode_deployment_id_bytes(&self.deployment_id)?;
        let digest_bytes = decode_parameter_set_digest_bytes(&self.parameter_set_digest)?;
        let geom_view = self
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: form.piece_geometry_form,
            })
            .map_err(SidecarStageDeclarationError::PieceGeometry)?;
        let expected_groups = geom_view.geometry.group_count();
        let actual_groups_u64 = u64::try_from(self.entries.len())
            .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
        if actual_groups_u64 != expected_groups {
            return Err(
                SidecarStageDeclarationError::GroupEntryCountDisagreesWithGeometry {
                    expected_groups,
                    actual_entries: self.entries.len(),
                },
            );
        }
        if self.keyed_verification_entry.is_some() != form.requires_keyed_verification_entry() {
            return Err(
                SidecarStageDeclarationError::KeyedVerificationPresenceDisagreement {
                    disclosure_mode: form.plaintext_disclosure_mode,
                    has_keyed_entry: self.keyed_verification_entry.is_some(),
                },
            );
        }

        let mut entry_table_bytes = Vec::new();
        for (slot_idx, entry) in self.entries.iter().enumerate() {
            let expected_idx = u64::try_from(slot_idx)
                .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
            let entry_view = entry
                .decode_receipt(SidecarEntryProductReceiptParams {
                    accepted_form: form.entry_form,
                })
                .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
            if entry_view.group_index.index() != expected_idx {
                return Err(
                    SidecarStageDeclarationError::NonContiguousOrMismatchedGroupEntry {
                        expected_group_index: expected_idx,
                        actual_group_index: entry_view.group_index.index(),
                    },
                );
            }
            let entry_dep_bytes = decode_deployment_id_bytes(&entry_view.deployment_id)?;
            let entry_digest_bytes =
                decode_parameter_set_digest_bytes(entry_view.capsule.parameter_set_digest())?;
            if entry_dep_bytes != dep_bytes
                || entry_digest_bytes != digest_bytes
                || entry_view.counter_layout != form.counter_layout()
                || entry_view.wrap_suite != form.wrap_suite()
            {
                return Err(
                    SidecarStageDeclarationError::EntryBindingDisagreesWithSidecarHeader {
                        group_index: expected_idx,
                    },
                );
            }
            let entry_subframe = encode_sidecar_entry_view_subframe(form.entry_form, &entry_view)?;
            push_length_delimited(&mut entry_table_bytes, &entry_subframe)?;
        }

        if let Some(ref keyed_entry) = self.keyed_verification_entry {
            let keyed_view =
                keyed_entry.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                    accepted_form: form.entry_form,
                })?;
            let keyed_dep_bytes = decode_deployment_id_bytes(&keyed_view.deployment_id)?;
            let keyed_digest_bytes =
                decode_parameter_set_digest_bytes(&keyed_view.parameter_set_digest)?;
            if keyed_digest_bytes != digest_bytes {
                return Err(
                    SidecarStageDeclarationError::KeyedVerificationParameterSetDisagreement,
                );
            }
            if keyed_dep_bytes != dep_bytes || keyed_view.wrap_suite != form.wrap_suite() {
                return Err(
                    SidecarStageDeclarationError::EntryBindingDisagreesWithSidecarHeader {
                        group_index: expected_groups,
                    },
                );
            }
            push_length_delimited(&mut entry_table_bytes, &keyed_entry.encoding)?;
        }

        let entry_table_len_u64 = u64::try_from(entry_table_bytes.len())
            .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
        let total_merkle_len = SIDECAR_OBJECT_HEADER_FIXED_BYTES
            .checked_add(entry_table_bytes.len())
            .ok_or(SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
        if total_merkle_len > MAX_SIDECAR_SWARM_OBJECT_BYTES {
            return Err(
                SidecarStageDeclarationError::SidecarCanonicalBytesExceedCeiling {
                    actual_bytes: total_merkle_len,
                    max_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
                },
            );
        }

        let mut out = Vec::with_capacity(total_merkle_len);
        push_checked_bytes(
            &mut out,
            &[
                SidecarObjectEncodingVersion::V1.wire_tag(),
                form.entry_form.wire_code(),
                form.counter_layout().wire_code(),
                form.deployment_commitment_scheme.wire_code(),
                form.plaintext_disclosure_mode.wire_code(),
            ],
        )?;
        push_checked_bytes(&mut out, &dep_bytes)?;
        push_checked_bytes(&mut out, &digest_bytes)?;
        push_checked_bytes(&mut out, &expected_groups.to_le_bytes())?;
        push_checked_bytes(&mut out, &entry_table_len_u64.to_le_bytes())?;
        push_checked_bytes(&mut out, &entry_table_bytes)?;
        Ok(out)
    }
}

fn encode_bundle_v1(
    form: HeaderSidecarBundleForm,
    view: &HeaderSidecarBundleView,
) -> InternalBytesReturn {
    let canonical_merkle_bytes = view.encode_canonical_merkle_bytes(form)?;
    let expected_merkle_len_u64 = u64::try_from(canonical_merkle_bytes.len())
        .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    let encoded_geom =
        encode_piece_geometry_subframe(form.piece_geometry_form, &view.piece_geometry)?;
    let encoded_root = encode_sidecar_root_subframe(form.sidecar_root_form(), &view.sidecar_root)?;
    let encoded_outboard =
        encode_sidecar_outboard_subframe(form.sidecar_outboard_form(), &view.sidecar_outboard)?;
    if encoded_outboard.view.root != encoded_root.root
        || encoded_outboard.view.total_byte_length != expected_merkle_len_u64
    {
        return Err(
            SidecarStageDeclarationError::OutboardRootOrLengthDisagreement {
                expected_bytes: expected_merkle_len_u64,
                actual_bytes: encoded_outboard.view.total_byte_length,
            },
        );
    }

    let mut body = Vec::new();
    push_length_delimited(&mut body, &canonical_merkle_bytes)?;
    push_length_delimited(&mut body, &encoded_geom.bytes)?;
    push_length_delimited(&mut body, &encoded_root.bytes)?;
    push_length_delimited(&mut body, &encoded_outboard.bytes)?;
    wrap_outer_v1_frame(&body, MAX_HEADER_SIDECAR_BUNDLE_ENCODED_BYTES)
}

fn decode_canonical_merkle_bytes(
    merkle_bytes: &[u8],
    form: HeaderSidecarBundleForm,
) -> InternalAdmissionReturn<DecodedMerkleStreamParts> {
    if merkle_bytes.is_empty() {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    if merkle_bytes.len() > MAX_SIDECAR_SWARM_OBJECT_BYTES {
        return Err(
            SidecarStageDeclarationError::SidecarCanonicalBytesExceedCeiling {
                actual_bytes: merkle_bytes.len(),
                max_bytes: MAX_SIDECAR_SWARM_OBJECT_BYTES,
            },
        );
    }
    let SidecarObjectEncodingVersion::V1 =
        SidecarObjectEncodingVersion::try_from_wire_tag(merkle_bytes[0])?;
    if merkle_bytes.len() < SIDECAR_OBJECT_HEADER_FIXED_BYTES {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let mut reader = FrameReader::new(merkle_bytes);
    let _ver = reader.read_u8()?;
    let entry_code = reader.read_u8()?;
    let layout_code = reader.read_u8()?;
    let scheme_code = reader.read_u8()?;
    let disclosure_code = reader.read_u8()?;

    let decoded_entry_form = SidecarEntryFormDescriptor::try_from_wire_code(entry_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let decoded_layout = CounterLayout::try_from_wire_code(layout_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let decoded_scheme = CommitmentSchemeId::try_from_wire_code(scheme_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let decoded_disclosure = PlaintextRootDisclosureMode::try_from_wire_code(disclosure_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if decoded_entry_form != form.entry_form
        || decoded_layout != form.counter_layout()
        || decoded_scheme != form.deployment_commitment_scheme
        || decoded_disclosure != form.plaintext_disclosure_mode
    {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }

    let dep_slice = reader.read_exact_slice(64)?;
    let mut dep_arr = [0_u8; 64];
    dep_arr.copy_from_slice(dep_slice);
    let deployment_id = encode_deployment_id_bytes(dep_arr)?;

    let digest_slice = reader.read_exact_slice(64)?;
    let mut digest_arr = [0_u8; 64];
    digest_arr.copy_from_slice(digest_slice);
    let parameter_set_digest = encode_parameter_set_digest_bytes(digest_arr)?;

    let group_count_u64 = reader.read_u64le()?;
    let entry_table_len_u64 = reader.read_u64le()?;
    let entry_table_len = usize::try_from(entry_table_len_u64)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let group_count = usize::try_from(group_count_u64)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if group_count > MAX_SIDECAR_GROUPS_PER_BUILD {
        return Err(
            SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling {
                actual_entries: group_count,
                max_entries: MAX_SIDECAR_GROUPS_PER_BUILD,
            },
        );
    }
    let table_slice = reader.read_exact_slice(entry_table_len)?;
    reader.finish_exact()?;

    let mut table_reader = FrameReader::new(table_slice);
    let mut entries = Vec::with_capacity(group_count);
    for _ in 0..group_count {
        let entry_raw = table_reader.read_length_delimited()?;
        let entry_product = decode_sidecar_entry_product_subframe(entry_raw, form.entry_form)?;
        entries.push(entry_product);
    }
    let keyed_verification_entry = if form.requires_keyed_verification_entry() {
        let keyed_raw = table_reader.read_length_delimited()?;
        let candidate = KeyedVerificationSidecarEntry {
            form: form.entry_form,
            encoding: keyed_raw.to_vec(),
        };
        let _verified = candidate.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
            accepted_form: form.entry_form,
        })?;
        Some(candidate)
    } else {
        None
    };
    table_reader.finish_exact()?;

    Ok(DecodedMerkleStreamParts {
        deployment_id,
        parameter_set_digest,
        entries,
        keyed_verification_entry,
    })
}

impl HeaderSidecarBundle {
    /// Validates `form`, group-count ceilings, Option C1 `Keyed` parity, contiguous `0..group_count` per-group entries, checked `MAX_SIDECAR_SWARM_OBJECT_BYTES` framing, and `sidecar_outboard` parity to construct a [`HeaderSidecarBundle`].
    pub fn try_new(
        params: HeaderSidecarBundleConstructorParams,
    ) -> HeaderSidecarBundleTryNewReturn {
        let encoding = encode_bundle_v1(params.form, &params.view)?;
        Ok(Self {
            form: params.form,
            encoding,
        })
    }

    /// Returns the closed [`HeaderSidecarBundleForm`] of this bundle without exposing private encoding bytes.
    #[must_use]
    pub const fn form(&self) -> HeaderSidecarBundleForm {
        self.form
    }

    /// Receipt-decoder conformance check validating `accepted_form`, `SidecarObjectEncodingVersion::V1` `u32le` framing, constituent receipts, outboard root/length parity, and canonical re-encoding byte equality.
    pub fn decode_receipt(
        &self,
        params: DecodeHeaderSidecarBundleParams,
    ) -> DecodeHeaderSidecarBundleReturn {
        if params.accepted_form != self.form {
            return Err(
                SidecarStageDeclarationError::BundleReceiptFormDisagreement {
                    expected_form: params.accepted_form,
                    actual_form: self.form,
                },
            );
        }
        params.accepted_form.validate()?;
        let body = unwrap_outer_v1_frame(&self.encoding, MAX_HEADER_SIDECAR_BUNDLE_ENCODED_BYTES)?;
        let mut reader = FrameReader::new(body);
        let merkle_raw = reader.read_length_delimited()?;
        let geom_raw = reader.read_length_delimited()?;
        let root_raw = reader.read_length_delimited()?;
        let outboard_raw = reader.read_length_delimited()?;
        reader.finish_exact()?;

        let parts = decode_canonical_merkle_bytes(merkle_raw, params.accepted_form)?;
        let piece_geometry =
            decode_piece_geometry_subframe(geom_raw, params.accepted_form.piece_geometry_form)?;
        let sidecar_root =
            decode_sidecar_root_subframe(root_raw, params.accepted_form.sidecar_root_form())?;
        let sidecar_outboard = decode_sidecar_outboard_subframe(
            outboard_raw,
            params.accepted_form.sidecar_outboard_form(),
        )?;

        let view = HeaderSidecarBundleView {
            deployment_id: parts.deployment_id,
            parameter_set_digest: parts.parameter_set_digest,
            piece_geometry,
            entries: parts.entries,
            keyed_verification_entry: parts.keyed_verification_entry,
            sidecar_root,
            sidecar_outboard,
        };
        let reencoded = encode_bundle_v1(params.accepted_form, &view)?;
        if reencoded != self.encoding {
            return Err(SidecarStageDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }
}
