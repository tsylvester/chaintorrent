//! Multi-sample deterministic seeded `proptest` form builders, single-instance unified builders, and sample-batch
//! emitters for [`SwarmObjectTarget`] and [`TransportTransferEnvelope`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{arb_deployment_id, arb_parameter_set_digest};
use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParams, arb_merkle_root_product,
};
use protocol_products::piece_geometry::{
    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AddressableExtent, AddressableExtentConstructorParams,
    CounterLayout, DecodePieceGeometryReceiptParams, EncodePieceGeometryParams,
    MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm,
    PieceGeometryProduct, PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams,
    PieceIndexConstructorParamsOverrides, PieceSize, PieceSizeConstructorParams,
    ResolvePieceSpanParams, arb_piece_geometry_product, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerDeduplicationKey, CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProduct, CandidatePeerProductConstructorParams, CandidatePeerView,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, DiscoverySourceId, Ipv4PeerEndpoint,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::interface::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_TRANSPORT_PIECE_PAYLOAD_BYTES, TransportObjectKind,
    TransportObjectTargetForm,
};
use super::interface_envelopes::{TransportFamilyOutput, TransportTransferEnvelope};
use super::interface_products::{
    SwarmObjectIdentity, SwarmObjectTarget, SwarmObjectTargetConstructorParams,
    SwarmObjectTargetView, VerifiedPieceBatchPayload, VerifiedTransportPiece,
};
use super::mock::{
    DEFAULT_SLICE_FILL_BYTE, build_candidate_peer_for_target, build_locator_for_target,
    build_root_leaf_slice_for_target,
};
use super::mock_envelopes::build_piece_acquisition_transfer_envelope;
use super::mock_outputs::build_verified_piece_acquisition_output;
use super::mock_pieces_and_translation::build_slices_for_piece_span;

pub use super::mock_proptest_envelopes::{
    arb_transport_transfer_envelope, arb_transport_transfer_envelope_for_form,
};
pub use super::mock_proptest_samples::build_transport_transfer_envelope_form_samples;

pub(super) const DEFAULT_FORM_SAMPLE_SEED: [u8; 32] = [0x54_u8; 32];
pub(super) const DEFAULT_SAMPLES_PER_FORM: usize = 2;

/// Seed and per-form seeded-sample count parameters for `build_transport_transfer_envelope_form_samples` and
/// `build_transport_family_output_form_samples`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportFormSampleParams {
    /// Deterministic `32`-byte ChaCha RNG seed driving reproducible sample generation.
    pub seed: [u8; 32],
    /// Count of deterministic ChaCha-seeded interior samples appended after explicit boundary extremes.
    pub samples_per_form: usize,
}

/// Optional field overrides for [`build_transport_form_sample_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportFormSampleParamsOverrides {
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `samples_per_form`.
    pub samples_per_form: Option<usize>,
}

/// Builds [`TransportFormSampleParams`] with documented deterministic defaults (`2` seeded samples per form).
pub fn build_transport_form_sample_params(
    overrides: TransportFormSampleParamsOverrides,
) -> TransportFormSampleParams {
    TransportFormSampleParams {
        seed: overrides.seed.unwrap_or(DEFAULT_FORM_SAMPLE_SEED),
        samples_per_form: overrides
            .samples_per_form
            .unwrap_or(DEFAULT_SAMPLES_PER_FORM),
    }
}

/// Optional field overrides for [`build_transport_transfer_envelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportTransferEnvelopeOverrides {
    /// Optional replacement [`TransportTransferEnvelope`].
    pub envelope: Option<TransportTransferEnvelope>,
}

/// Builds a valid single-instance [`TransportTransferEnvelope`] defaulting to `AcquireVerifiedPieces` aligned with
/// [`super::build_transport_stage_plan_params`].
pub fn build_transport_transfer_envelope(
    overrides: TransportTransferEnvelopeOverrides,
) -> TransportTransferEnvelope {
    overrides.envelope.unwrap_or_else(|| {
        TransportTransferEnvelope::AcquireVerifiedPieces(build_piece_acquisition_transfer_envelope(
            Default::default(),
        ))
    })
}

/// Optional field overrides for [`build_transport_family_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportFamilyOutputOverrides {
    /// Optional replacement [`TransportFamilyOutput`].
    pub output: Option<TransportFamilyOutput>,
}

/// Builds a valid single-instance [`TransportFamilyOutput`] defaulting to `VerifiedPiecesAcquired` aligned with
/// [`super::build_transport_stage_plan_params`].
pub fn build_transport_family_output(
    overrides: TransportFamilyOutputOverrides,
) -> TransportFamilyOutput {
    overrides.output.unwrap_or_else(|| {
        TransportFamilyOutput::VerifiedPiecesAcquired(build_verified_piece_acquisition_output(
            Default::default(),
        ))
    })
}

pub(super) fn draw_seeded_samples<T: std::fmt::Debug>(
    strategy: &BoxedStrategy<T>,
    params: TransportFormSampleParams,
    salt: u8,
) -> Vec<T> {
    let mut salted_seed = params.seed;
    salted_seed[0] ^= salt;
    let cases_u32 = u32::try_from(params.samples_per_form).unwrap_or(u32::MAX);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: cases_u32,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &salted_seed),
    );
    let mut out = Vec::with_capacity(params.samples_per_form);
    for _ in 0..params.samples_per_form {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("transport declaration form strategy produces a seeded value tree");
        out.push(tree.current());
    }
    out
}

pub(super) fn form_streaming_u64_ceiling(geometry_form: PieceGeometryForm) -> u64 {
    match geometry_form.counter_layout() {
        CounterLayout::NinetySixIvThirtyTwo => {
            u64::try_from(AES_CTR_96_32_MAX_ADDRESSABLE_BYTES).expect("64 GiB ceiling fits u64")
        }
        CounterLayout::SixtyFourIvSixtyFour => u64::MAX,
    }
}

pub(super) fn max_piece_size_u32() -> u32 {
    u32::try_from(MAX_TRANSPORT_PIECE_PAYLOAD_BYTES).expect("16 MiB piece ceiling fits u32")
}

pub(super) fn encode_geometry_for_form(
    geometry_form: PieceGeometryForm,
    piece_bytes: u32,
    group_bytes: u32,
    total_bytes: u64,
) -> PieceGeometryProduct {
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes })
        .expect("piece_bytes is a valid power-of-two CAN piece width");
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: group_bytes })
            .expect("group_bytes is a positive multiple of piece_bytes");
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout: geometry_form.counter_layout(),
        total_bytes: u128::from(total_bytes),
    })
    .expect("total_bytes fits counter_layout addressable ceiling");
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .expect("piece, group, and extent form valid PieceGeometry");
    PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geometry_form,
        view: PieceGeometryView { geometry },
    })
    .expect("valid PieceGeometry encodes into PieceGeometryProduct")
}

pub(super) fn arb_identity_for_kind(
    object_kind: TransportObjectKind,
) -> BoxedStrategy<SwarmObjectIdentity> {
    match object_kind {
        TransportObjectKind::DeploymentCiphertext => arb_deployment_id()
            .prop_map(|deployment_id| SwarmObjectIdentity::DeploymentCiphertext { deployment_id })
            .boxed(),
        TransportObjectKind::HeaderSidecar => (arb_deployment_id(), arb_parameter_set_digest())
            .prop_map(
                |(deployment_id, parameter_set_digest)| SwarmObjectIdentity::HeaderSidecar {
                    deployment_id,
                    parameter_set_digest,
                },
            )
            .boxed(),
        TransportObjectKind::RootScopedCiphertext => {
            Just(SwarmObjectIdentity::RootScopedCiphertext).boxed()
        }
    }
}

fn geometry_fits_transport_target(
    geometry_form: PieceGeometryForm,
    product: &PieceGeometryProduct,
) -> bool {
    let Ok(decoded) = product.decode_receipt(DecodePieceGeometryReceiptParams {
        accepted_form: geometry_form,
    }) else {
        return false;
    };
    decoded
        .geometry
        .addressable_extent()
        .total_bytes_u64()
        .is_some()
        && usize::try_from(decoded.geometry.piece_size().bytes())
            .is_ok_and(|bytes| bytes <= MAX_TRANSPORT_PIECE_PAYLOAD_BYTES)
}

fn arb_transport_piece_geometry_for_form(
    geometry_form: PieceGeometryForm,
) -> BoxedStrategy<PieceGeometryProduct> {
    let max_piece = max_piece_size_u32();
    let max_batch_bytes = u64::from(MIN_PIECE_SIZE_BYTES)
        * u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT).expect("batch ceiling fits u64");
    let streaming_ceiling = form_streaming_u64_ceiling(geometry_form);
    let upstream_filtered = arb_piece_geometry_product(geometry_form).prop_filter(
        "transport targets require u64 streaming extent and <= 16 MiB piece size",
        move |prod| geometry_fits_transport_target(geometry_form, prod),
    );
    prop_oneof![
        Just(encode_geometry_for_form(
            geometry_form,
            MIN_PIECE_SIZE_BYTES,
            MIN_PIECE_SIZE_BYTES,
            0,
        )),
        Just(encode_geometry_for_form(
            geometry_form,
            MIN_PIECE_SIZE_BYTES,
            MIN_PIECE_SIZE_BYTES,
            1,
        )),
        Just(encode_geometry_for_form(
            geometry_form,
            MIN_PIECE_SIZE_BYTES,
            MIN_PIECE_SIZE_BYTES,
            u64::from(MIN_PIECE_SIZE_BYTES),
        )),
        Just(encode_geometry_for_form(
            geometry_form,
            MIN_PIECE_SIZE_BYTES,
            MIN_PIECE_SIZE_BYTES,
            max_batch_bytes,
        )),
        Just(encode_geometry_for_form(
            geometry_form,
            max_piece,
            max_piece,
            u64::from(max_piece),
        )),
        Just(encode_geometry_for_form(
            geometry_form,
            max_piece,
            max_piece,
            streaming_ceiling,
        )),
        upstream_filtered,
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting valid [`SwarmObjectTarget`] instances for `form`.
pub fn arb_swarm_object_target_for_form(
    form: TransportObjectTargetForm,
) -> BoxedStrategy<SwarmObjectTarget> {
    (
        arb_identity_for_kind(form.object_kind),
        arb_merkle_root_product(form.merkle_root_form()),
        arb_transport_piece_geometry_for_form(form.geometry_form),
    )
        .prop_map(move |(identity, object_root, piece_geometry)| {
            SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
                form,
                identity,
                object_root,
                piece_geometry,
            })
            .expect("generated target components satisfy SwarmObjectTarget::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering all `96` closed [`TransportObjectTargetForm::ALL`] variants.
pub fn arb_swarm_object_target() -> BoxedStrategy<SwarmObjectTarget> {
    (0_usize..TransportObjectTargetForm::ALL.len())
        .prop_flat_map(|idx| arb_swarm_object_target_for_form(TransportObjectTargetForm::ALL[idx]))
        .boxed()
}

pub(super) fn locator_target_view_for_target(target: &SwarmObjectTarget) -> SwarmLocatorTargetView {
    match target.identity() {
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
    }
}

pub(super) fn rebind_locator_to_target(
    target: &SwarmObjectTarget,
    locator_form: SwarmLocatorForm,
    sample_locator: &SwarmLocatorProduct,
) -> SwarmLocatorProduct {
    let decoded = sample_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: locator_form,
        })
        .expect("arb_swarm_locator_product_for_form sample decodes cleanly");
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: locator_form,
        view: SwarmLocatorView {
            target: locator_target_view_for_target(target),
            addressing: decoded.view.addressing,
        },
    })
    .expect("target-rebound SwarmLocatorView encodes into SwarmLocatorProduct")
}

pub(super) fn build_locator_set_for_target(
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    swarm_codec_kind: SwarmCodecKind,
    primary_sample: &SwarmLocatorProduct,
    desired_count: usize,
) -> Vec<SwarmLocatorProduct> {
    let count = desired_count.clamp(1, MAX_TRANSPORT_LOCATOR_SET_COUNT);
    let locator_form = target
        .form()
        .expected_swarm_locator_form(locator_kind, swarm_codec_kind);
    let mut out = Vec::with_capacity(count);
    out.push(rebind_locator_to_target(
        target,
        locator_form,
        primary_sample,
    ));
    let mut tag: u8 = 1;
    while out.len() < count {
        let candidate = build_locator_for_target(target, locator_kind, swarm_codec_kind, tag);
        if !out.contains(&candidate) {
            out.push(candidate);
        }
        tag = tag.saturating_add(1);
    }
    out
}

pub(super) fn rebind_peer_to_target(
    target: &SwarmObjectTarget,
    peer_form: CandidatePeerForm,
    sample_peer: &CandidatePeerProduct,
) -> (CandidatePeerProduct, CandidatePeerDeduplicationKey) {
    let decoded = sample_peer
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: peer_form,
        })
        .expect("arb_candidate_peer_product_for_form sample decodes cleanly");
    let rebound_view = CandidatePeerView {
        source_id: decoded.view.source_id,
        object_root: target.decoded_root(),
        endpoint: decoded.view.endpoint,
    };
    let dedup_key = rebound_view.deduplication_key();
    let product = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
        form: peer_form,
        view: rebound_view,
    })
    .expect("target-rebound CandidatePeerView encodes into CandidatePeerProduct");
    (product, dedup_key)
}

pub(super) fn build_peer_set_for_target(
    target: &SwarmObjectTarget,
    policy: CandidatePeerPolicy,
    swarm_codec_kind: SwarmCodecKind,
    primary_sample: &CandidatePeerProduct,
    desired_count: usize,
) -> Vec<CandidatePeerProduct> {
    let count = desired_count.min(MAX_TRANSPORT_CANDIDATE_PEERS);
    if count == 0 {
        return Vec::new();
    }
    let peer_form = match policy {
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target.form().commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted | CandidatePeerPolicy::ObservedUnfiltered => {
            CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: target.form().commitment_scheme_id,
                codec_kind: swarm_codec_kind,
            }
        }
    };
    let mut out = Vec::with_capacity(count);
    let mut seen: BTreeSet<CandidatePeerDeduplicationKey> = BTreeSet::new();
    let (first, first_key) = rebind_peer_to_target(target, peer_form, primary_sample);
    let _ = seen.insert(first_key);
    out.push(first);

    let sources = DiscoverySourceId::ALL;
    let mut port: u16 = 10_000;
    let mut idx: usize = 0;
    while out.len() < count {
        let source = sources[idx % sources.len()];
        let candidate = build_candidate_peer_for_target(
            target,
            peer_form.policy(),
            swarm_codec_kind,
            port,
            source,
        );
        let key = CandidatePeerDeduplicationKey {
            object_root: target.decoded_root(),
            endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [1, 1, 1, 1],
                port,
            }),
        };
        if seen.insert(key) {
            out.push(candidate);
        }
        port = port.saturating_add(1);
        idx += 1;
    }
    out
}

pub(super) fn slice_fill_from_sample(
    target: &SwarmObjectTarget,
    sample_slice: &protocol_products::merkle_commitment::MerkleVerifiedSliceProduct,
) -> u8 {
    let slice_form = target.form().merkle_verified_slice_form();
    sample_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice_form,
        })
        .ok()
        .and_then(|decoded| decoded.view.slice_bytes.first().copied())
        .unwrap_or(DEFAULT_SLICE_FILL_BYTE)
}

fn build_verified_piece_with_geometry(
    target: &SwarmObjectTarget,
    geometry: &PieceGeometry,
    piece_index_u64: u64,
    desired_slices: usize,
    fill_byte: u8,
) -> VerifiedTransportPiece {
    let piece_index = build_piece_index(PieceIndexConstructorParamsOverrides {
        index: Some(piece_index_u64),
    });
    let span = geometry
        .resolve_piece(ResolvePieceSpanParams { piece_index })
        .expect("piece_index_u64 lies strictly below target.piece_count()");
    let offset_u64 = u64::try_from(span.byte_offset).expect("target piece offset fits u64");
    let len_usize = usize::try_from(span.byte_length).expect("piece byte length fits usize");
    let verified_slices =
        build_slices_for_piece_span(target, offset_u64, len_usize, desired_slices, fill_byte);
    VerifiedTransportPiece {
        target_form: target.form(),
        object_root: target.decoded_root(),
        total_byte_length: target.total_byte_length(),
        piece_index,
        piece_byte_offset: offset_u64,
        piece_byte_length: span.byte_length,
        verified_slices,
    }
}

pub(super) fn build_verified_piece_with_slices(
    target: &SwarmObjectTarget,
    target_view: &SwarmObjectTargetView,
    piece_index_u64: u64,
    desired_slices: usize,
    fill_byte: u8,
) -> VerifiedTransportPiece {
    build_verified_piece_with_geometry(
        target,
        &target_view.geometry,
        piece_index_u64,
        desired_slices,
        fill_byte,
    )
}

pub(super) fn build_payload_for_piece_indices(
    target: &SwarmObjectTarget,
    piece_indices: &[u64],
    desired_slices_per_piece: usize,
    fill_byte: u8,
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
            .expect("validated SwarmObjectTarget geometry decodes cleanly")
            .geometry;
        let pieces = piece_indices
            .iter()
            .enumerate()
            .map(|(i, &idx)| {
                build_verified_piece_with_geometry(
                    target,
                    &geometry,
                    idx,
                    desired_slices_per_piece,
                    fill_byte.wrapping_add(u8::try_from(i % 251).unwrap_or(0)),
                )
            })
            .collect();
        VerifiedPieceBatchPayload::Pieces { pieces }
    }
}

pub(super) fn build_target_for_explicit_extent(
    form: TransportObjectTargetForm,
    identity: SwarmObjectIdentity,
    object_root: protocol_products::merkle_commitment::MerkleRootProduct,
    piece_bytes: u32,
    total_bytes: u64,
) -> SwarmObjectTarget {
    let piece_geometry =
        encode_geometry_for_form(form.geometry_form, piece_bytes, piece_bytes, total_bytes);
    SwarmObjectTarget::try_new(SwarmObjectTargetConstructorParams {
        form,
        identity,
        object_root,
        piece_geometry,
    })
    .expect("explicit transport-bounded geometry constructs valid SwarmObjectTarget")
}

pub(super) fn select_ascending_window(
    piece_count: u64,
    desired_len: usize,
    start_seed: u64,
) -> Vec<u64> {
    if piece_count == 0 {
        return Vec::new();
    }
    let max_take_u64 = piece_count
        .min(u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT).expect("piece batch ceiling fits u64"));
    let max_take = usize::try_from(max_take_u64).expect("bounded piece batch fits usize");
    let count = desired_len.clamp(1, max_take);
    let count_u64 = u64::try_from(count).expect("window count fits u64");
    let max_start = piece_count - count_u64;
    let start = if max_start == 0 {
        0
    } else {
        start_seed % (max_start.saturating_add(1))
    };
    (0..count_u64).map(|offset| start + offset).collect()
}
