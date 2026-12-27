//! Reusable `test-support` builders for form descriptors and [`SwarmObjectTarget`], plus internal product-synthesizing helpers.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdView, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestView, build_deployment_id,
    build_deployment_id_view, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, LeafGeometryParams, MerkleCodecKind, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardView,
    MerkleOutboardViewOverrides, MerkleRoot, MerkleRootConstructorParamsOverrides,
    MerkleRootProduct, MerkleRootProductConstructorParamsOverrides, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceView, MerkleVerifiedSliceViewOverrides, SliceGeometryParams,
    build_merkle_outboard_product, build_merkle_outboard_view, build_merkle_root,
    build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, DecodePieceGeometryReceiptParams,
    ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParamsOverrides,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceIndexConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    ResolvePieceSpanParams, build_addressable_extent, build_piece_geometry,
    build_piece_geometry_product, build_piece_index, build_piece_size,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorViewOverrides, CandidatePeerEndpoint,
    CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerView, CandidatePeerViewOverrides,
    DiscoverySourceId, Ipv4PeerEndpointOverrides, MerkleStreamLocatorViewOverrides, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView, SwarmLocatorView,
    build_bit_torrent_v1_locator_view, build_candidate_peer_product, build_candidate_peer_view,
    build_ipv4_peer_endpoint, build_merkle_stream_locator_view, build_swarm_locator_product,
};

use super::interface::{
    TransportFieldOrigin, TransportInputSlot, TransportLocatorTranslationForm, TransportObjectKind,
    TransportObjectTargetForm, TransportOutputFieldInheritance,
};
use super::interface_products::{
    SwarmObjectIdentity, SwarmObjectTarget, SwarmObjectTargetConstructorParams,
    SwarmObjectTargetView, ValidateSwarmObjectTargetParams, VerifiedPieceBatchPayload,
    VerifiedTransportPiece,
};
use super::mock_pieces_and_translation::build_slices_for_piece_span;

pub(super) const DEFAULT_TARGET_TOTAL_BYTES: u128 = 32_768;
pub(super) const DEFAULT_OUTBOARD_FILL_BYTE: u8 = 0x71;
pub(super) const DEFAULT_PROOF_FILL_BYTE: u8 = 0x63;
pub(super) const DEFAULT_SLICE_FILL_BYTE: u8 = 0x42;

pub(super) fn default_identity_for_kind(object_kind: TransportObjectKind) -> SwarmObjectIdentity {
    match object_kind {
        TransportObjectKind::DeploymentCiphertext => SwarmObjectIdentity::DeploymentCiphertext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        TransportObjectKind::HeaderSidecar => SwarmObjectIdentity::HeaderSidecar {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ),
        },
        TransportObjectKind::RootScopedCiphertext => SwarmObjectIdentity::RootScopedCiphertext,
    }
}

pub(super) fn build_outboard_for_target(target: &SwarmObjectTarget) -> MerkleOutboardProduct {
    let form = target.form().merkle_outboard_form();
    let scheme_id = form.scheme_id();
    let total_byte_length = target.total_byte_length();
    let expected_len = scheme_id
        .expected_outboard_byte_length(total_byte_length)
        .expect("target byte extent fits pre-order Bao outboard payload ceiling");
    let mut outboard_bytes = vec![DEFAULT_OUTBOARD_FILL_BYTE; expected_len];
    outboard_bytes[..8].copy_from_slice(&total_byte_length.to_le_bytes());
    let view: MerkleOutboardView = build_merkle_outboard_view(MerkleOutboardViewOverrides {
        scheme_id: Some(scheme_id),
        disclosure_mode: Some(form.disclosure_mode()),
        root: Some(target.decoded_root()),
        total_byte_length: Some(total_byte_length),
        outboard_bytes: Some(outboard_bytes),
    });
    build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_root_leaf_slice_for_target(
    target: &SwarmObjectTarget,
) -> MerkleVerifiedSliceProduct {
    let form: MerkleVerifiedSliceForm = target.form().merkle_verified_slice_form();
    let scheme_id = form.scheme_id();
    let mut proof_bytes = vec![
        DEFAULT_PROOF_FILL_BYTE;
        scheme_id
            .expected_slice_proof_byte_length(SliceGeometryParams {
                total_byte_length: 0,
                first_leaf_index: 0,
                last_leaf_index: 0,
            })
            .expect("empty root leaf slice proof fits ceiling")
    ];
    proof_bytes[..8].copy_from_slice(&0_u64.to_le_bytes());
    let view: MerkleVerifiedSliceView =
        build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
            scheme_id: Some(scheme_id),
            disclosure_mode: Some(form.disclosure_mode()),
            root: Some(target.decoded_root()),
            total_byte_length: Some(0),
            slice_start: Some(0),
            first_leaf_index: Some(0),
            spanned_leaf_count: Some(1),
            final_leaf_byte_length: Some(0),
            proof_bytes: Some(proof_bytes),
            slice_bytes: Some(Vec::new()),
            ..Default::default()
        });
    build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_slice_for_target_window(
    target: &SwarmObjectTarget,
    slice_start: u64,
    slice_byte_length: usize,
    fill_byte: u8,
) -> MerkleVerifiedSliceProduct {
    let form = target.form().merkle_verified_slice_form();
    let scheme_id = form.scheme_id();
    let total_byte_length = target.total_byte_length();
    let leaf_bytes_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf width fits u64");
    let first_leaf_index = slice_start / leaf_bytes_u64;
    let slice_end = slice_start + u64::try_from(slice_byte_length).expect("slice len fits u64");
    let last_leaf_index = (slice_end - 1) / leaf_bytes_u64;
    let spanned_leaf_count =
        u32::try_from(last_leaf_index - first_leaf_index + 1).expect("spanned leaves fit u32");
    let final_leaf_byte_length = scheme_id
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length,
            leaf_index: last_leaf_index,
        })
        .expect("final leaf index lies in object range");
    let proof_len = scheme_id
        .expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length,
            first_leaf_index,
            last_leaf_index,
        })
        .expect("slice proof length fits ceiling");
    let mut proof_bytes = vec![DEFAULT_PROOF_FILL_BYTE; proof_len];
    proof_bytes[..8].copy_from_slice(&total_byte_length.to_le_bytes());
    let view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        scheme_id: Some(scheme_id),
        disclosure_mode: Some(form.disclosure_mode()),
        root: Some(target.decoded_root()),
        total_byte_length: Some(total_byte_length),
        slice_start: Some(slice_start),
        first_leaf_index: Some(first_leaf_index),
        spanned_leaf_count: Some(spanned_leaf_count),
        final_leaf_byte_length: Some(final_leaf_byte_length),
        proof_bytes: Some(proof_bytes),
        slice_bytes: Some(vec![fill_byte; slice_byte_length]),
        ..Default::default()
    });
    build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_complete_payload_for_target(
    target: &SwarmObjectTarget,
) -> VerifiedPieceBatchPayload {
    if target.piece_count() == 0 {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
            root_leaf_slice: build_root_leaf_slice_for_target(target),
        }
    } else {
        let geometry = target
            .piece_geometry_product()
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: target.form().geometry_form,
            })
            .expect("target piece geometry decodes cleanly")
            .geometry;
        let capacity = usize::try_from(target.piece_count()).unwrap_or(0);
        let mut pieces = Vec::with_capacity(capacity);
        for idx in 0..target.piece_count() {
            let piece_index =
                build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(idx) });
            let span = geometry
                .resolve_piece(ResolvePieceSpanParams { piece_index })
                .expect("piece index lies within target piece_count");
            let offset_u64 = u64::try_from(span.byte_offset).expect("target byte offset fits u64");
            let len_usize =
                usize::try_from(span.byte_length).expect("piece byte length fits usize");
            let verified_slices = build_slices_for_piece_span(
                target,
                offset_u64,
                len_usize,
                1,
                DEFAULT_SLICE_FILL_BYTE,
            );
            pieces.push(VerifiedTransportPiece {
                target_form: target.form(),
                object_root: target.decoded_root(),
                total_byte_length: target.total_byte_length(),
                piece_index,
                piece_byte_offset: offset_u64,
                piece_byte_length: span.byte_length,
                verified_slices,
            });
        }
        VerifiedPieceBatchPayload::Pieces { pieces }
    }
}

pub(super) fn build_locator_for_target(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    swarm_codec_kind: SwarmCodecKind,
    distinct_tag: u8,
) -> SwarmLocatorProduct {
    let form: SwarmLocatorForm = target
        .form()
        .expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let locator_target = match target.identity() {
        SwarmObjectIdentity::RootScopedCiphertext => SwarmLocatorTargetView::RootOnly {
            object_root: target.decoded_root(),
        },
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: target.decoded_root(),
        },
    };
    let non_zero_tag = if distinct_tag == 0 {
        0x3A_u8
    } else {
        distinct_tag
    };
    let addressing = match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => SwarmLocatorPayloadView::BitTorrentV1(
            build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                btih: Some([non_zero_tag; BTIH_V1_BYTE_LENGTH]),
                magnet_uri: None,
            }),
        ),
        SwarmLocatorKind::MerkleStreamNative => SwarmLocatorPayloadView::MerkleStreamNative(
            build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                relay_hint_uri: Some(Some(format!(
                    "https://relay-{non_zero_tag}.chaintorrent.example:443"
                ))),
            }),
        ),
    };
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(SwarmLocatorView {
            target: locator_target,
            addressing,
        }),
    })
}

pub(super) fn build_candidate_peer_for_target(
    target: &SwarmObjectTarget,
    policy: CandidatePeerPolicy,
    swarm_codec_kind: SwarmCodecKind,
    port: u16,
    source_id: DiscoverySourceId,
) -> CandidatePeerProduct {
    let form = match policy {
        CandidatePeerPolicy::ObservedUnfiltered => CandidatePeerForm::ObservedUnfiltered {
            scheme_id: target.form().commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target.form().commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted => CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: target.form().commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
    };
    let view: CandidatePeerView = build_candidate_peer_view(CandidatePeerViewOverrides {
        source_id: Some(source_id),
        object_root: Some(target.decoded_root()),
        endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
            Ipv4PeerEndpointOverrides {
                octets: Some([1, 1, 1, 1]),
                port: Some(port),
            },
        ))),
    });
    build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(view),
    })
}

/// Optional field overrides for [`build_transport_output_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportOutputFieldInheritanceOverrides {
    /// Optional replacement `object_kind_origin`.
    pub object_kind_origin: Option<TransportFieldOrigin>,
    /// Optional replacement `commitment_scheme_origin`.
    pub commitment_scheme_origin: Option<TransportFieldOrigin>,
    /// Optional replacement `merkle_codec_origin`.
    pub merkle_codec_origin: Option<TransportFieldOrigin>,
    /// Optional replacement `geometry_form_origin`.
    pub geometry_form_origin: Option<TransportFieldOrigin>,
    /// Optional replacement `locator_kind_origin`.
    pub locator_kind_origin: Option<TransportFieldOrigin>,
    /// Optional replacement `swarm_codec_origin`.
    pub swarm_codec_origin: Option<TransportFieldOrigin>,
}

/// Builds a valid [`TransportOutputFieldInheritance`] instance with documented defaults.
pub fn build_transport_output_field_inheritance(
    overrides: TransportOutputFieldInheritanceOverrides,
) -> TransportOutputFieldInheritance {
    let target_slot = TransportFieldOrigin::InputSlot(TransportInputSlot::ObjectTarget);
    TransportOutputFieldInheritance {
        object_kind_origin: overrides.object_kind_origin.unwrap_or(target_slot),
        commitment_scheme_origin: overrides.commitment_scheme_origin.unwrap_or(target_slot),
        merkle_codec_origin: overrides.merkle_codec_origin.unwrap_or(target_slot),
        geometry_form_origin: overrides.geometry_form_origin.unwrap_or(target_slot),
        locator_kind_origin: overrides
            .locator_kind_origin
            .unwrap_or(TransportFieldOrigin::StagePlanParams),
        swarm_codec_origin: overrides
            .swarm_codec_origin
            .unwrap_or(TransportFieldOrigin::StagePlanParams),
    }
}

/// Optional field overrides for [`build_transport_object_target_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportObjectTargetFormOverrides {
    /// Optional replacement [`TransportObjectKind`].
    pub object_kind: Option<TransportObjectKind>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement [`MerkleCodecKind`].
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement [`PieceGeometryForm`].
    pub geometry_form: Option<PieceGeometryForm>,
}

/// Builds a valid [`TransportObjectTargetForm`] defaulting to `DeploymentCiphertext` + `CtMerkle512_4kV1` + `FieldFrame`.
pub fn build_transport_object_target_form(
    overrides: TransportObjectTargetFormOverrides,
) -> TransportObjectTargetForm {
    TransportObjectTargetForm {
        object_kind: overrides
            .object_kind
            .unwrap_or(TransportObjectKind::DeploymentCiphertext),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
        geometry_form: overrides
            .geometry_form
            .unwrap_or(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
    }
}

/// Optional field overrides for [`build_transport_locator_translation_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportLocatorTranslationFormOverrides {
    /// Optional replacement [`TransportObjectTargetForm`].
    pub target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmLocatorKind`].
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement [`SwarmCodecKind`].
    pub swarm_codec_kind: Option<SwarmCodecKind>,
}

/// Builds a valid [`TransportLocatorTranslationForm`] with documented defaults.
pub fn build_transport_locator_translation_form(
    overrides: TransportLocatorTranslationFormOverrides,
) -> TransportLocatorTranslationForm {
    TransportLocatorTranslationForm {
        target_form: overrides
            .target_form
            .unwrap_or_else(|| build_transport_object_target_form(Default::default())),
        locator_kind: overrides
            .locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: overrides
            .swarm_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
    }
}

/// Optional field overrides for [`build_swarm_object_target_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwarmObjectTargetConstructorParamsOverrides {
    /// Optional replacement [`TransportObjectTargetForm`].
    pub form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmObjectIdentity`].
    pub identity: Option<SwarmObjectIdentity>,
    /// Optional replacement [`MerkleRootProduct`].
    pub object_root: Option<MerkleRootProduct>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
}

/// Builds valid [`SwarmObjectTargetConstructorParams`] aligning `identity`, `object_root`, and `piece_geometry` to `form`.
pub fn build_swarm_object_target_constructor_params(
    overrides: SwarmObjectTargetConstructorParamsOverrides,
) -> SwarmObjectTargetConstructorParams {
    let form = overrides
        .form
        .unwrap_or_else(|| build_transport_object_target_form(Default::default()));
    let identity = overrides
        .identity
        .unwrap_or_else(|| default_identity_for_kind(form.object_kind));
    let object_root = overrides.object_root.unwrap_or_else(|| {
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(form.merkle_root_form()),
            view: None,
        })
    });
    let piece_geometry = overrides.piece_geometry.unwrap_or_else(|| {
        let piece_size = build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MIN_PIECE_SIZE_BYTES),
        });
        let extent = build_addressable_extent(AddressableExtentConstructorParamsOverrides {
            counter_layout: Some(form.geometry_form.counter_layout()),
            total_bytes: Some(DEFAULT_TARGET_TOTAL_BYTES),
        });
        let geometry = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: Some(piece_size),
            piece_group_size: None,
            addressable_extent: Some(extent),
        });
        build_piece_geometry_product(
            protocol_products::piece_geometry::PieceGeometryProductOverrides {
                form: Some(form.geometry_form),
                view: Some(PieceGeometryView { geometry }),
            },
        )
    });
    SwarmObjectTargetConstructorParams {
        form,
        identity,
        object_root,
        piece_geometry,
    }
}

/// Optional field overrides for [`build_swarm_object_target`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwarmObjectTargetOverrides {
    /// Optional replacement [`TransportObjectTargetForm`].
    pub form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmObjectIdentity`].
    pub identity: Option<SwarmObjectIdentity>,
    /// Optional replacement [`MerkleRootProduct`].
    pub object_root: Option<MerkleRootProduct>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
}

/// Builds a valid real [`SwarmObjectTarget`] via [`SwarmObjectTarget::try_new`].
pub fn build_swarm_object_target(overrides: SwarmObjectTargetOverrides) -> SwarmObjectTarget {
    SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: overrides.form,
            identity: overrides.identity,
            object_root: overrides.object_root,
            piece_geometry: overrides.piece_geometry,
        },
    ))
    .expect("built SwarmObjectTargetConstructorParams satisfy SwarmObjectTarget invariants")
}

/// Optional field overrides for [`build_validate_swarm_object_target_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidateSwarmObjectTargetParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<TransportObjectTargetForm>,
}

/// Builds [`ValidateSwarmObjectTargetParams`] with documented defaults.
pub fn build_validate_swarm_object_target_params(
    overrides: ValidateSwarmObjectTargetParamsOverrides,
) -> ValidateSwarmObjectTargetParams {
    ValidateSwarmObjectTargetParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or_else(|| build_transport_object_target_form(Default::default())),
    }
}

/// Optional field overrides for [`build_swarm_object_target_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmObjectTargetViewOverrides {
    /// Optional replacement [`TransportObjectTargetForm`].
    pub form: Option<TransportObjectTargetForm>,
    /// Optional replacement `Option<DeploymentIdView>`.
    pub deployment_id: Option<Option<DeploymentIdView>>,
    /// Optional replacement `Option<ParameterSetDigestView>`.
    pub parameter_set_digest: Option<Option<ParameterSetDigestView>>,
    /// Optional replacement [`MerkleRoot`].
    pub object_root: Option<MerkleRoot>,
    /// Optional replacement [`PieceGeometry`].
    pub geometry: Option<PieceGeometry>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
}

/// Builds a valid [`SwarmObjectTargetView`] with documented defaults.
pub fn build_swarm_object_target_view(
    overrides: SwarmObjectTargetViewOverrides,
) -> SwarmObjectTargetView {
    let form = overrides
        .form
        .unwrap_or_else(|| build_transport_object_target_form(Default::default()));
    let default_dep = match form.object_kind {
        TransportObjectKind::DeploymentCiphertext | TransportObjectKind::HeaderSidecar => Some(
            build_deployment_id_view(DeploymentIdViewOverrides::default()),
        ),
        TransportObjectKind::RootScopedCiphertext => None,
    };
    let default_param = match form.object_kind {
        TransportObjectKind::HeaderSidecar => {
            Some(build_parameter_set_digest_view(Default::default()))
        }
        TransportObjectKind::DeploymentCiphertext | TransportObjectKind::RootScopedCiphertext => {
            None
        }
    };
    let geometry = overrides.geometry.unwrap_or_else(|| {
        let extent = build_addressable_extent(AddressableExtentConstructorParamsOverrides {
            counter_layout: Some(form.geometry_form.counter_layout()),
            total_bytes: Some(DEFAULT_TARGET_TOTAL_BYTES),
        });
        build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            addressable_extent: Some(extent),
            ..Default::default()
        })
    });
    let total_byte_length = overrides.total_byte_length.unwrap_or_else(|| {
        geometry
            .addressable_extent()
            .total_bytes_u64()
            .expect("default extent fits u64")
    });
    SwarmObjectTargetView {
        form,
        deployment_id: overrides.deployment_id.unwrap_or(default_dep),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or(default_param),
        object_root: overrides.object_root.unwrap_or_else(|| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(form.commitment_scheme_id),
                bytes: None,
            })
        }),
        geometry,
        total_byte_length,
    }
}
