//! Lossless constituent `PieceGeometryProduct`, `MerkleRootProduct`, `MerkleOutboardProduct`, and `SwarmLocatorProduct` sub-frame encoders/decoders for [`super`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, DecodePieceGeometryReceiptParams,
    EncodePieceGeometryParams, ExtentWireWidth, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGeometryWireEncoding,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, DecodeSwarmLocatorParams,
    MerkleStreamLocatorView, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::canonical_wire::{
    FrameReader, decode_deployment_id_bytes, decode_parameter_set_digest_bytes,
    encode_deployment_id_bytes, encode_parameter_set_digest_bytes, push_checked_bytes,
    push_length_delimited,
};
use super::interface::{
    SidecarStageDeclarationError, SidecarValidationPhase, ValidatedSidecarGateForm,
};
use super::interface_error::{
    EncodedPieceGeometrySubframe, EncodedSidecarLocatorSubframe, EncodedSidecarOutboardSubframe,
    EncodedSidecarRootSubframe, InternalAdmissionReturn,
};

const fn wire_encoding_tag(enc: PieceGeometryWireEncoding) -> u8 {
    match enc {
        PieceGeometryWireEncoding::FieldFrame => 1_u8,
        PieceGeometryWireEncoding::EvmAbi => 2_u8,
    }
}

const fn extent_width_tag(width: ExtentWireWidth) -> u8 {
    match width {
        ExtentWireWidth::SixtyFour => 1_u8,
        ExtentWireWidth::TwoFiftySix => 2_u8,
    }
}

pub(super) fn encode_piece_geometry_subframe(
    form: PieceGeometryForm,
    product: &PieceGeometryProduct,
) -> InternalAdmissionReturn<EncodedPieceGeometrySubframe> {
    let view = product
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: form,
        })
        .map_err(SidecarStageDeclarationError::PieceGeometry)?;
    let mut buf = Vec::with_capacity(27);
    push_checked_bytes(
        &mut buf,
        &[
            wire_encoding_tag(form.wire_encoding()),
            form.counter_layout().wire_code(),
            extent_width_tag(form.extent_width()),
        ],
    )?;
    push_checked_bytes(&mut buf, &view.geometry.piece_size().bytes().to_le_bytes())?;
    push_checked_bytes(
        &mut buf,
        &view.geometry.piece_group_size().bytes().to_le_bytes(),
    )?;
    push_checked_bytes(
        &mut buf,
        &view
            .geometry
            .addressable_extent()
            .total_bytes()
            .to_le_bytes(),
    )?;
    Ok(EncodedPieceGeometrySubframe {
        geometry: view.geometry,
        bytes: buf,
    })
}

pub(super) fn decode_piece_geometry_subframe(
    raw: &[u8],
    expected_form: PieceGeometryForm,
) -> InternalAdmissionReturn<PieceGeometryProduct> {
    let mut reader = FrameReader::new(raw);
    let wire_tag = reader.read_u8()?;
    let layout_tag = reader.read_u8()?;
    let width_tag = reader.read_u8()?;
    if wire_tag != wire_encoding_tag(expected_form.wire_encoding())
        || layout_tag != expected_form.counter_layout().wire_code()
        || width_tag != extent_width_tag(expected_form.extent_width())
    {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let piece_bytes = reader.read_u32le()?;
    let group_bytes = reader.read_u32le()?;
    let total_bytes = reader.read_u128le()?;
    reader.finish_exact()?;

    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes })
        .map_err(SidecarStageDeclarationError::PieceGeometry)?;
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: group_bytes })
            .map_err(SidecarStageDeclarationError::PieceGeometry)?;
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: expected_form.counter_layout(),
        total_bytes,
    })
    .map_err(SidecarStageDeclarationError::PieceGeometry)?;
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .map_err(SidecarStageDeclarationError::PieceGeometry)?;
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: expected_form,
        view: PieceGeometryView { geometry },
    })
    .map_err(SidecarStageDeclarationError::PieceGeometry)
}

pub(super) fn encode_sidecar_root_subframe(
    expected_form: MerkleRootForm,
    product: &MerkleRootProduct,
) -> InternalAdmissionReturn<EncodedSidecarRootSubframe> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: expected_form,
        })
        .map_err(SidecarStageDeclarationError::MerkleCommitment)?;
    let MerkleRootView::Sidecar { scheme_id, root } = decoded.view else {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    };
    let mut buf = Vec::with_capacity(66);
    push_checked_bytes(
        &mut buf,
        &[
            scheme_id.wire_code(),
            expected_form.codec_kind().wire_code(),
        ],
    )?;
    push_checked_bytes(&mut buf, root.as_bytes())?;
    Ok(EncodedSidecarRootSubframe { root, bytes: buf })
}

pub(super) fn decode_sidecar_root_subframe(
    raw: &[u8],
    expected_form: MerkleRootForm,
) -> InternalAdmissionReturn<MerkleRootProduct> {
    let MerkleRootForm::Sidecar {
        scheme_id: expected_scheme,
        codec_kind: expected_codec,
    } = expected_form
    else {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    };
    let mut reader = FrameReader::new(raw);
    let scheme_tag = reader.read_u8()?;
    let codec_tag = reader.read_u8()?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(scheme_tag)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let codec_kind = MerkleCodecKind::try_from_wire_code(codec_tag)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if scheme_id != expected_scheme || codec_kind != expected_codec {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let bytes_slice = reader.read_exact_slice(MERKLE_ROOT_BYTE_LENGTH)?;
    reader.finish_exact()?;
    let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    bytes.copy_from_slice(bytes_slice);
    let root = MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(SidecarStageDeclarationError::MerkleCommitment)?;
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: expected_form,
        view: MerkleRootView::Sidecar { scheme_id, root },
    })
    .map_err(SidecarStageDeclarationError::MerkleCommitment)
}

pub(super) fn encode_sidecar_outboard_subframe(
    expected_form: MerkleOutboardForm,
    product: &MerkleOutboardProduct,
) -> InternalAdmissionReturn<EncodedSidecarOutboardSubframe> {
    let decoded = product
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: expected_form,
        })
        .map_err(SidecarStageDeclarationError::MerkleCommitment)?;
    let view = decoded.view;
    let mut buf = Vec::new();
    push_checked_bytes(
        &mut buf,
        &[
            view.scheme_id.wire_code(),
            expected_form.codec_kind().wire_code(),
        ],
    )?;
    push_checked_bytes(&mut buf, view.root.as_bytes())?;
    push_checked_bytes(&mut buf, &view.total_byte_length.to_le_bytes())?;
    push_length_delimited(&mut buf, &view.outboard_bytes)?;
    Ok(EncodedSidecarOutboardSubframe { view, bytes: buf })
}

pub(super) fn decode_sidecar_outboard_subframe(
    raw: &[u8],
    expected_form: MerkleOutboardForm,
) -> InternalAdmissionReturn<MerkleOutboardProduct> {
    let MerkleOutboardForm::Sidecar {
        scheme_id: expected_scheme,
        codec_kind: expected_codec,
    } = expected_form
    else {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    };
    let mut reader = FrameReader::new(raw);
    let scheme_tag = reader.read_u8()?;
    let codec_tag = reader.read_u8()?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(scheme_tag)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    let codec_kind = MerkleCodecKind::try_from_wire_code(codec_tag)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if scheme_id != expected_scheme || codec_kind != expected_codec {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let root_slice = reader.read_exact_slice(MERKLE_ROOT_BYTE_LENGTH)?;
    let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    root_bytes.copy_from_slice(root_slice);
    let total_byte_length = reader.read_u64le()?;
    let outboard_bytes = reader.read_length_delimited()?.to_vec();
    reader.finish_exact()?;

    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: root_bytes,
    })
    .map_err(SidecarStageDeclarationError::MerkleCommitment)?;
    let view = MerkleOutboardView {
        scheme_id,
        disclosure_mode: None,
        root,
        total_byte_length,
        outboard_bytes,
    };
    MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
        form: expected_form,
        view,
    })
    .map_err(SidecarStageDeclarationError::MerkleCommitment)
}

pub(super) fn encode_sidecar_locator_subframe(
    gate_form: ValidatedSidecarGateForm,
    locator: &SwarmLocatorProduct,
) -> InternalAdmissionReturn<EncodedSidecarLocatorSubframe> {
    let kind = locator.form().locator_kind();
    let Some(expected_form) = gate_form.locator_form_for_kind(kind) else {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            },
        );
    };
    let decoded = locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: expected_form,
        })
        .map_err(SidecarStageDeclarationError::SwarmLocators)?;
    let SwarmLocatorTargetView::DeploymentSidecar {
        ref deployment_id,
        ref parameter_set_digest,
        object_root,
    } = decoded.view.target
    else {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            },
        );
    };
    let dep_bytes = decode_deployment_id_bytes(deployment_id)?;
    let digest_bytes = decode_parameter_set_digest_bytes(parameter_set_digest)?;
    let mut buf = Vec::new();
    push_checked_bytes(
        &mut buf,
        &[
            kind.wire_code(),
            gate_form.deployment_commitment_scheme.wire_code(),
            gate_form.swarm_codec_kind.wire_code(),
        ],
    )?;
    push_length_delimited(&mut buf, &dep_bytes)?;
    push_length_delimited(&mut buf, &digest_bytes)?;
    push_checked_bytes(&mut buf, object_root.as_bytes())?;
    match decoded.view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(ref bt) => {
            push_checked_bytes(&mut buf, &bt.btih)?;
            push_length_delimited(&mut buf, bt.magnet_uri.as_bytes())?;
        }
        SwarmLocatorPayloadView::MerkleStreamNative(ref ms) => match ms.relay_hint_uri {
            Some(ref uri) => {
                push_checked_bytes(&mut buf, &[1_u8])?;
                push_length_delimited(&mut buf, uri.as_bytes())?;
            }
            None => {
                push_checked_bytes(&mut buf, &[0_u8])?;
            }
        },
    }
    Ok(EncodedSidecarLocatorSubframe {
        view: decoded.view,
        bytes: buf,
    })
}

pub(super) fn decode_sidecar_locator_subframe(
    raw: &[u8],
    gate_form: ValidatedSidecarGateForm,
) -> InternalAdmissionReturn<SwarmLocatorProduct> {
    let mut reader = FrameReader::new(raw);
    let kind_code = reader.read_u8()?;
    let scheme_code = reader.read_u8()?;
    let codec_code = reader.read_u8()?;
    let kind = SwarmLocatorKind::try_from_wire_code(kind_code)
        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?;
    if scheme_code != gate_form.deployment_commitment_scheme.wire_code()
        || codec_code != gate_form.swarm_codec_kind.wire_code()
    {
        return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
    }
    let Some(expected_form) = gate_form.locator_form_for_kind(kind) else {
        return Err(
            SidecarStageDeclarationError::ValidationPhaseInvariantFailed {
                phase: SidecarValidationPhase::LiveParameterSetAndSidecarRoot,
            },
        );
    };
    let deployment_id = encode_deployment_id_bytes(reader.read_delimited_bytes64()?)?;
    let parameter_set_digest = encode_parameter_set_digest_bytes(reader.read_delimited_bytes64()?)?;
    let root_slice = reader.read_exact_slice(MERKLE_ROOT_BYTE_LENGTH)?;
    let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    root_bytes.copy_from_slice(root_slice);
    let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: gate_form.deployment_commitment_scheme,
        bytes: root_bytes,
    })
    .map_err(SidecarStageDeclarationError::MerkleCommitment)?;

    let addressing = match kind {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih_slice = reader.read_exact_slice(BTIH_V1_BYTE_LENGTH)?;
            let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
            btih.copy_from_slice(btih_slice);
            let uri_bytes = reader.read_length_delimited()?;
            let magnet_uri = std::str::from_utf8(uri_bytes)
                .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?
                .to_owned();
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri })
        }
        SwarmLocatorKind::MerkleStreamNative => {
            let has_hint = reader.read_u8()?;
            let relay_hint_uri = match has_hint {
                0_u8 => None,
                1_u8 => {
                    let hint_bytes = reader.read_length_delimited()?;
                    let uri = std::str::from_utf8(hint_bytes)
                        .map_err(|_| SidecarStageDeclarationError::MalformedCanonicalFrame)?
                        .to_owned();
                    Some(uri)
                }
                2_u8..=u8::MAX => {
                    return Err(SidecarStageDeclarationError::MalformedCanonicalFrame);
                }
            };
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView { relay_hint_uri })
        }
    };
    reader.finish_exact()?;

    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: expected_form,
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::DeploymentSidecar {
                deployment_id,
                parameter_set_digest,
                object_root,
            },
            addressing,
        },
    })
    .map_err(SidecarStageDeclarationError::SwarmLocators)
}
