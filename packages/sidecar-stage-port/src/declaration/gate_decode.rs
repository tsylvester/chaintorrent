//! [`ValidatedSidecarGateProduct`] `V1` canonical frame encoder and receipt-decoder conformance check (`decode_receipt`) for [`super`].

use protocol_products::capsule_and_key_forms::{
    CapsuleProductReceiptParams, SidecarEntryProductReceiptParams,
};
use protocol_products::compatibility_suite::{
    MAX_LOCATORS_PER_SWARM_OBJECT, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
use protocol_products::piece_geometry::{
    GroupIndex, GroupIndexConstructorParams, ResolveGroupSpanParams,
};
use protocol_products::swarm_locators::{
    SwarmLocatorKind, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::canonical_wire::{
    FrameReader, decode_deployment_id_bytes, decode_parameter_set_digest_bytes,
    decode_piece_geometry_subframe, decode_sidecar_entry_product_subframe,
    decode_sidecar_locator_subframe, decode_sidecar_root_subframe, decode_suite_id_bytes,
    encode_deployment_id_bytes, encode_parameter_set_digest_bytes, encode_piece_geometry_subframe,
    encode_sidecar_entry_view_subframe, encode_sidecar_locator_subframe,
    encode_sidecar_root_subframe, encode_suite_id_bytes, push_checked_bytes, push_length_delimited,
    unwrap_outer_v1_frame, wrap_outer_v1_frame,
};
use super::interface::{
    DecodeKeyedVerificationSidecarEntryParams, DecodeValidatedSidecarGateParams,
    DecodeValidatedSidecarGateReturn, KeyedVerificationSidecarEntry, MAX_SIDECAR_GROUPS_PER_BUILD,
    MAX_VALIDATED_SIDECAR_GATE_ENCODED_BYTES, SidecarLocatorSetKind, SidecarReleaseAdmissionPolicy,
    SidecarStageDeclarationError, SidecarValidationPhase, SidecarValidationTargetScope,
    ValidatedSidecarGateForm, ValidatedSidecarGateProduct, ValidatedSidecarGateView,
};
use super::interface_error::{InternalBytesReturn, InternalUnitCheckReturn};

const fn release_policy_wire_tags(policy: SidecarReleaseAdmissionPolicy) -> [u8; 2] {
    match policy {
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(rf) => [1_u8, rf.wire_code()],
        SidecarReleaseAdmissionPolicy::StandaloneStatement => [2_u8, 0_u8],
    }
}

pub(super) fn verify_view_internal_invariants(
    form: ValidatedSidecarGateForm,
    view: &ValidatedSidecarGateView,
    live_card_locators: Option<&[SwarmLocatorView]>,
) -> InternalBytesReturn {
    let dep_bytes = decode_deployment_id_bytes(&view.deployment_id)?;
    let suite_bytes = decode_suite_id_bytes(&view.compatibility_suite_id)?;
    let encoded_geom =
        encode_piece_geometry_subframe(form.piece_geometry_form, &view.piece_geometry)?;
    let geometry = encoded_geom.geometry;
    let geom_subframe = encoded_geom.bytes;

    match form.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => {
            if view.target_group_index.is_some() {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                    },
                );
            }
            let max_groups_u64 = u64::try_from(MAX_SIDECAR_GROUPS_PER_BUILD)
                .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
            if geometry.group_count() > max_groups_u64 {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                    },
                );
            }
        }
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => {
            let Some(target_idx) = view.target_group_index else {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                    },
                );
            };
            if geometry
                .resolve_group(ResolveGroupSpanParams {
                    group_index: target_idx,
                })
                .is_err()
            {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                    },
                );
            }
        }
    }

    let digest_bytes = decode_parameter_set_digest_bytes(&view.parameter_set_digest)?;
    let encoded_root = encode_sidecar_root_subframe(form.sidecar_root_form(), &view.sidecar_root)?;
    let sidecar_root_val = encoded_root.root;
    let root_subframe = encoded_root.bytes;

    if view.authenticated_locators.is_empty()
        || view.authenticated_locators.len() > MAX_LOCATORS_PER_SWARM_OBJECT
    {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            },
        );
    }
    let mut seen_locator_views: Vec<SwarmLocatorView> =
        Vec::with_capacity(view.authenticated_locators.len());
    let mut locator_subframes: Vec<Vec<u8>> = Vec::with_capacity(view.authenticated_locators.len());
    let mut has_bt = false;
    let mut has_merkle = false;
    let expected_target = SwarmLocatorTargetView::DeploymentSidecar {
        deployment_id: view.deployment_id.clone(),
        parameter_set_digest: view.parameter_set_digest.clone(),
        object_root: sidecar_root_val,
    };
    for locator in &view.authenticated_locators {
        let encoded_loc = encode_sidecar_locator_subframe(form, locator)?;
        let loc_view = encoded_loc.view;
        let loc_subframe = encoded_loc.bytes;
        if loc_view.target != expected_target || seen_locator_views.contains(&loc_view) {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                },
            );
        }
        if let Some(card_locs) = live_card_locators
            && !card_locs.contains(&loc_view)
        {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                },
            );
        }
        match loc_view.addressing.locator_kind() {
            SwarmLocatorKind::BitTorrentV1 => has_bt = true,
            SwarmLocatorKind::MerkleStreamNative => has_merkle = true,
        }
        seen_locator_views.push(loc_view);
        locator_subframes.push(loc_subframe);
    }
    let locator_set_satisfied = match form.locator_set_kind {
        SidecarLocatorSetKind::BitTorrentV1Only => has_bt && !has_merkle,
        SidecarLocatorSetKind::MerkleStreamNativeOnly => has_merkle && !has_bt,
        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream => has_bt && has_merkle,
    };
    if !locator_set_satisfied {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            },
        );
    }

    if view.validated_entries.len() > MAX_SIDECAR_GROUPS_PER_BUILD {
        return Err(
            SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling {
                actual_entries: view.validated_entries.len(),
                max_entries: MAX_SIDECAR_GROUPS_PER_BUILD,
            },
        );
    }
    let requires_keyed = match form.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Keyed => true,
        PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => false,
    };
    if view.validated_keyed_verification_entry.is_some() != requires_keyed {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
            },
        );
    }
    if let Some(ref keyed_entry) = view.validated_keyed_verification_entry {
        let keyed_view = keyed_entry.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
            accepted_form: form.entry_form,
        })?;
        if keyed_view.deployment_id != view.deployment_id
            || keyed_view.parameter_set_digest != view.parameter_set_digest
            || keyed_view.wrap_suite != form.wrap_suite()
        {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
                },
            );
        }
    }

    let mut entry_subframes: Vec<Vec<u8>> = Vec::with_capacity(view.validated_entries.len());
    match form.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => {
            let actual_u64 = u64::try_from(view.validated_entries.len())
                .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
            if actual_u64 != geometry.group_count() {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
                    },
                );
            }
            for (slot_idx, entry) in view.validated_entries.iter().enumerate() {
                let expected_idx = u64::try_from(slot_idx).map_err(|_| {
                    SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow
                })?;
                let sub = verify_and_encode_gate_entry(
                    form,
                    entry,
                    &dep_bytes,
                    &digest_bytes,
                    expected_idx,
                )?;
                entry_subframes.push(sub);
            }
        }
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => {
            let Some(target_idx) = view.target_group_index else {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::ManifestGeometryAndExtentBounds,
                    },
                );
            };
            let [single_entry] = view.validated_entries.as_slice() else {
                return Err(
                    SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                        phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
                    },
                );
            };
            let sub = verify_and_encode_gate_entry(
                form,
                single_entry,
                &dep_bytes,
                &digest_bytes,
                target_idx.index(),
            )?;
            entry_subframes.push(sub);
        }
    }

    let rel_tags = release_policy_wire_tags(form.release_admission_policy);
    let header_tags = [
        form.hash_card_form.wire_code(),
        rel_tags[0],
        rel_tags[1],
        form.entry_form.wire_code(),
        form.deployment_commitment_scheme.wire_code(),
        form.merkle_codec_kind.wire_code(),
        form.swarm_codec_kind.wire_code(),
        form.plaintext_disclosure_mode.wire_code(),
        form.locator_set_kind.wire_code(),
        form.target_scope.wire_code(),
    ];

    let mut body = Vec::new();
    push_checked_bytes(&mut body, &header_tags)?;
    push_length_delimited(&mut body, &dep_bytes)?;
    push_length_delimited(&mut body, &suite_bytes)?;
    push_length_delimited(&mut body, &digest_bytes)?;
    push_length_delimited(&mut body, &geom_subframe)?;
    push_length_delimited(&mut body, &root_subframe)?;

    let loc_count_u32 = u32::try_from(locator_subframes.len())
        .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    push_checked_bytes(&mut body, &loc_count_u32.to_le_bytes())?;
    for loc_sub in &locator_subframes {
        push_length_delimited(&mut body, loc_sub)?;
    }

    let entry_count_u32 = u32::try_from(entry_subframes.len())
        .map_err(|_| SidecarStageDeclarationError::SidecarCanonicalByteLengthOverflow)?;
    push_checked_bytes(&mut body, &entry_count_u32.to_le_bytes())?;
    for entry_sub in &entry_subframes {
        push_length_delimited(&mut body, entry_sub)?;
    }

    match view.validated_keyed_verification_entry {
        Some(ref ke) => {
            push_checked_bytes(&mut body, &[1_u8])?;
            push_length_delimited(&mut body, &ke.encoding)?;
        }
        None => {
            push_checked_bytes(&mut body, &[0_u8])?;
        }
    }

    match view.target_group_index {
        Some(g_idx) => {
            push_checked_bytes(&mut body, &[1_u8])?;
            push_checked_bytes(&mut body, &g_idx.index().to_le_bytes())?;
        }
        None => {
            push_checked_bytes(&mut body, &[0_u8])?;
        }
    }

    wrap_outer_v1_frame(&body, MAX_VALIDATED_SIDECAR_GATE_ENCODED_BYTES)
}

fn verify_and_encode_gate_entry(
    form: ValidatedSidecarGateForm,
    entry: &protocol_products::capsule_and_key_forms::SidecarEntryProduct,
    expected_dep_bytes: &[u8; 64],
    expected_digest_bytes: &[u8; 64],
    expected_group_index: u64,
) -> InternalBytesReturn {
    let entry_view = entry
        .decode_receipt(SidecarEntryProductReceiptParams {
            accepted_form: form.entry_form,
        })
        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
    let extracted_capsule = entry_view
        .extract_capsule()
        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;
    let _capsule_view = extracted_capsule
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: form.entry_form.capsule_form(),
        })
        .map_err(SidecarStageDeclarationError::CapsuleAndKeyForms)?;

    let entry_dep_bytes = decode_deployment_id_bytes(&entry_view.deployment_id)?;
    let entry_digest_bytes =
        decode_parameter_set_digest_bytes(entry_view.capsule.parameter_set_digest())?;
    if entry_view.group_index.index() != expected_group_index
        || &entry_dep_bytes != expected_dep_bytes
        || &entry_digest_bytes != expected_digest_bytes
        || entry_view.counter_layout != form.counter_layout()
        || entry_view.wrap_suite != form.wrap_suite()
    {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::EntryAndCapsuleWellFormedness,
            },
        );
    }
    encode_sidecar_entry_view_subframe(form.entry_form, &entry_view)
}

fn check_release_policy_wire_tags(
    policy: SidecarReleaseAdmissionPolicy,
    policy_tag: u8,
    rel_form_tag: u8,
) -> InternalUnitCheckReturn {
    match policy {
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(expected_rf) => {
            if policy_tag != 1_u8 {
                return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
            }
            let decoded_rf =
                ReleaseCompatibilitySetFormDescriptor::try_from_wire_code(rel_form_tag)
                    .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
            if decoded_rf != expected_rf {
                return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
            }
        }
        SidecarReleaseAdmissionPolicy::StandaloneStatement => {
            if policy_tag != 2_u8 || rel_form_tag != 0_u8 {
                return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
            }
        }
    }
    Ok(())
}

impl ValidatedSidecarGateProduct {
    /// Receipt-decoder conformance check validating `accepted_form`, `SidecarObjectEncodingVersion::V1` `u32le` framing, constituent receipts, phase invariants, and canonical re-encoding byte equality.
    pub fn decode_receipt(
        &self,
        params: DecodeValidatedSidecarGateParams,
    ) -> DecodeValidatedSidecarGateReturn {
        if params.accepted_form != self.form {
            return Err(SidecarStageDeclarationError::GateReceiptFormDisagreement {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        params.accepted_form.validate()?;
        let body = unwrap_outer_v1_frame(&self.encoding, MAX_VALIDATED_SIDECAR_GATE_ENCODED_BYTES)?;
        let mut reader = FrameReader::new(body);
        let hc_tag = reader.read_u8()?;
        let rel_policy_tag = reader.read_u8()?;
        let rel_form_tag = reader.read_u8()?;
        let entry_tag = reader.read_u8()?;
        let scheme_tag = reader.read_u8()?;
        let merkle_codec_tag = reader.read_u8()?;
        let swarm_codec_tag = reader.read_u8()?;
        let disclosure_tag = reader.read_u8()?;
        let locator_set_tag = reader.read_u8()?;
        let scope_tag = reader.read_u8()?;

        check_release_policy_wire_tags(
            params.accepted_form.release_admission_policy,
            rel_policy_tag,
            rel_form_tag,
        )?;
        if hc_tag != params.accepted_form.hash_card_form.wire_code()
            || entry_tag != params.accepted_form.entry_form.wire_code()
            || scheme_tag
                != params
                    .accepted_form
                    .deployment_commitment_scheme
                    .wire_code()
            || merkle_codec_tag != params.accepted_form.merkle_codec_kind.wire_code()
            || swarm_codec_tag != params.accepted_form.swarm_codec_kind.wire_code()
            || disclosure_tag != params.accepted_form.plaintext_disclosure_mode.wire_code()
            || locator_set_tag != params.accepted_form.locator_set_kind.wire_code()
            || scope_tag != params.accepted_form.target_scope.wire_code()
        {
            return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
        }

        let deployment_id = encode_deployment_id_bytes(reader.read_delimited_bytes64()?)?;
        let compatibility_suite_id = encode_suite_id_bytes(reader.read_delimited_bytes64()?)?;
        let parameter_set_digest =
            encode_parameter_set_digest_bytes(reader.read_delimited_bytes64()?)?;
        let geom_raw = reader.read_length_delimited()?;
        let root_raw = reader.read_length_delimited()?;
        let piece_geometry =
            decode_piece_geometry_subframe(geom_raw, params.accepted_form.piece_geometry_form)?;
        let sidecar_root =
            decode_sidecar_root_subframe(root_raw, params.accepted_form.sidecar_root_form())?;

        let loc_count_u32 = reader.read_u32le()?;
        let loc_count = usize::try_from(loc_count_u32)
            .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        if loc_count == 0 || loc_count > MAX_LOCATORS_PER_SWARM_OBJECT {
            return Err(
                SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                    phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
                },
            );
        }
        let mut authenticated_locators = Vec::with_capacity(loc_count);
        for _ in 0..loc_count {
            let loc_raw = reader.read_length_delimited()?;
            let loc_prod = decode_sidecar_locator_subframe(loc_raw, params.accepted_form)?;
            authenticated_locators.push(loc_prod);
        }

        let entry_count_u32 = reader.read_u32le()?;
        let entry_count = usize::try_from(entry_count_u32)
            .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
        if entry_count > MAX_SIDECAR_GROUPS_PER_BUILD {
            return Err(
                SidecarStageDeclarationError::GroupEntryCountExceedsBuildCeiling {
                    actual_entries: entry_count,
                    max_entries: MAX_SIDECAR_GROUPS_PER_BUILD,
                },
            );
        }
        let mut validated_entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let entry_raw = reader.read_length_delimited()?;
            let entry_prod =
                decode_sidecar_entry_product_subframe(entry_raw, params.accepted_form.entry_form)?;
            validated_entries.push(entry_prod);
        }

        let has_keyed = reader.read_u8()?;
        let validated_keyed_verification_entry = match has_keyed {
            0_u8 => None,
            1_u8 => {
                let keyed_raw = reader.read_length_delimited()?;
                let candidate = KeyedVerificationSidecarEntry {
                    form: params.accepted_form.entry_form,
                    encoding: keyed_raw.to_vec(),
                };
                let _verified =
                    candidate.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                        accepted_form: params.accepted_form.entry_form,
                    })?;
                Some(candidate)
            }
            2_u8..=u8::MAX => return Err(SidecarStageDeclarationError::MalformedCanonicalFrame),
        };

        let has_target_group = reader.read_u8()?;
        let target_group_index = match has_target_group {
            0_u8 => None,
            1_u8 => {
                let raw_idx = reader.read_u64le()?;
                let g_idx = GroupIndex::try_new(GroupIndexConstructorParams { index: raw_idx })
                    .map_err(SidecarStageDeclarationError::PieceGeometry)?;
                Some(g_idx)
            }
            2_u8..=u8::MAX => return Err(SidecarStageDeclarationError::MalformedCanonicalFrame),
        };
        reader.finish_exact()?;

        let view = ValidatedSidecarGateView {
            deployment_id,
            compatibility_suite_id,
            parameter_set_digest,
            piece_geometry,
            sidecar_root,
            authenticated_locators,
            validated_entries,
            validated_keyed_verification_entry,
            target_group_index,
        };
        let reencoded = verify_view_internal_invariants(params.accepted_form, &view, None)?;
        if reencoded != self.encoding {
            return Err(SidecarStageDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }
}
