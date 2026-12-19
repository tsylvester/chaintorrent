//! Deterministic boundary and seeded sample-batch emitters for [`TransportTransferEnvelope`] and
//! [`TransportFamilyOutput`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndex, PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, CandidatePeerProduct, DiscoverySourceId, MAX_RELAY_HINT_URI_BYTES,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorProduct,
};

use super::interface::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_VERIFIED_SLICES_PER_PIECE, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm,
};
use super::interface_envelopes::{
    ObjectSeedingEnvelopeConstructorParams, ObjectSeedingTransferEnvelope,
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, TransportFamilyOutput,
    TransportTransferEnvelope,
};
use super::interface_products::{
    SwarmObjectTarget, TransportLocatorTranslationConstructorParams,
    TransportLocatorTranslationProduct,
};
use super::mock::{
    SwarmObjectTargetOverrides, build_candidate_peer_for_target, build_locator_for_target,
    build_outboard_for_target, build_swarm_object_target,
};
use super::mock_proptest::{
    TransportFormSampleParams, build_locator_set_for_target, build_payload_for_piece_indices,
    build_peer_set_for_target, build_target_for_explicit_extent, draw_seeded_samples,
    form_streaming_u64_ceiling, max_piece_size_u32, select_ascending_window,
};
use super::mock_proptest_envelopes::{
    arb_transport_transfer_envelope_for_form, normalize_admitted_envelope_form,
};
use super::mock_proptest_outputs::{
    AcqOutSampleSliceSpec, arb_transport_family_output_for_form, mk_acq_out_sample,
    mk_seed_out_sample,
};

struct BoundaryTargetSet {
    empty_t: SwarmObjectTarget,
    single_t: SwarmObjectTarget,
    max_pay_t: SwarmObjectTarget,
    max_batch_t: SwarmObjectTarget,
    ceiling_t: SwarmObjectTarget,
}

fn max_length_relay_hint_uri() -> String {
    let base = "https://relay.chaintorrent.example:65535/";
    let pad = MAX_RELAY_HINT_URI_BYTES.saturating_sub(base.len());
    format!("{base}{}", "r".repeat(pad))
}

fn build_boundary_targets(
    target_form: super::interface::TransportObjectTargetForm,
) -> BoundaryTargetSet {
    let base = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(target_form),
        ..Default::default()
    });
    let id = base.identity().clone();
    let root = base.object_root_product().clone();
    let max_piece = max_piece_size_u32();
    let max_batch_bytes = u64::from(MIN_PIECE_SIZE_BYTES)
        * u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT).expect("batch ceiling fits u64");
    let empty_t = build_target_for_explicit_extent(
        target_form,
        id.clone(),
        root.clone(),
        MIN_PIECE_SIZE_BYTES,
        0,
    );
    let single_t = build_target_for_explicit_extent(
        target_form,
        id.clone(),
        root.clone(),
        MIN_PIECE_SIZE_BYTES,
        u64::from(MIN_PIECE_SIZE_BYTES),
    );
    let max_pay_t = build_target_for_explicit_extent(
        target_form,
        id.clone(),
        root.clone(),
        max_piece,
        u64::from(max_piece),
    );
    let max_batch_t = build_target_for_explicit_extent(
        target_form,
        id.clone(),
        root.clone(),
        MIN_PIECE_SIZE_BYTES,
        max_batch_bytes,
    );
    let ceiling_t = build_target_for_explicit_extent(
        target_form,
        id,
        root,
        MIN_PIECE_SIZE_BYTES,
        form_streaming_u64_ceiling(target_form.geometry_form),
    );
    BoundaryTargetSet {
        empty_t,
        single_t,
        max_pay_t,
        max_batch_t,
        ceiling_t,
    }
}

fn mk_translate_sample(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    indices: &[u64],
    slices: usize,
    fill: u8,
    relay_hint_uri: Option<String>,
) -> TransportTransferEnvelope {
    TransportTransferEnvelope::TranslateRootToLocator(
        RootToLocatorTranslationEnvelope::try_new(
            RootToLocatorTranslationEnvelopeConstructorParams {
                form,
                target: target.clone(),
                outboard: build_outboard_for_target(target),
                verified_payload: build_payload_for_piece_indices(target, indices, slices, fill),
                relay_hint_uri,
            },
        )
        .expect("boundary translation envelope sample is valid"),
    )
}

fn mk_acquire_sample(
    form: TransportTransferEnvelopeForm,
    target: SwarmObjectTarget,
    locators: Vec<SwarmLocatorProduct>,
    selection: PieceAcquisitionSelection,
    candidate_peers: Vec<CandidatePeerProduct>,
) -> TransportTransferEnvelope {
    TransportTransferEnvelope::AcquireVerifiedPieces(
        PieceAcquisitionTransferEnvelope::try_new(PieceAcquisitionEnvelopeConstructorParams {
            form,
            target,
            locators,
            selection,
            candidate_peers,
        })
        .expect("boundary acquisition envelope sample is valid"),
    )
}

fn mk_seed_sample(
    form: TransportTransferEnvelopeForm,
    target: &SwarmObjectTarget,
    locators: Vec<SwarmLocatorProduct>,
    indices: &[u64],
    slices: usize,
    fill: u8,
    candidate_peers: Vec<CandidatePeerProduct>,
) -> TransportTransferEnvelope {
    TransportTransferEnvelope::StageVerifiedObjectForSeeding(
        ObjectSeedingTransferEnvelope::try_new(ObjectSeedingEnvelopeConstructorParams {
            form,
            target: target.clone(),
            locators,
            outboard: build_outboard_for_target(target),
            verified_payload: build_payload_for_piece_indices(target, indices, slices, fill),
            candidate_peers,
        })
        .expect("boundary seeding envelope sample is valid"),
    )
}

/// Emits deterministic boundary extremes (`0`-byte `EmptyObjectRootLeaf`, single-piece,
/// `MAX_TRANSPORT_LOCATOR_SET_COUNT`, `MAX_TRANSPORT_CANDIDATE_PEERS`, `MAX_TRANSPORT_PIECE_BATCH_COUNT`,
/// `MAX_VERIFIED_SLICES_PER_PIECE`, and `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` within the `u64` streaming extent ceiling)
/// plus `params.samples_per_form` ChaCha-seeded interior [`TransportTransferEnvelope`] samples for `form`.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARATION-FORM-SAMPLES-PASS-RECEIPT@v2
/// // Contract: build_transport_transfer_envelope_form_samples emits boundary and seeded envelopes that all pass validate_receipt under their declared form.
/// // Arrange: default AcquireVerifiedPieces TransportTransferEnvelopeForm and TransportFormSampleParams with 1 seeded sample.
/// // Act: emit form samples via build_transport_transfer_envelope_form_samples and validate each sample's receipt.
/// // Assert: sample batch is non-empty and every sample returns Ok from validate_receipt.
/// use transport_port::declaration::{
///     TransportDeclarationError, TransportFormSampleParamsOverrides,
///     ValidateTransportTransferEnvelopeParams, build_transport_form_sample_params,
///     build_transport_stage_plan_params, build_transport_transfer_envelope_form_samples,
/// };
///
/// // Arrange
/// let form = build_transport_stage_plan_params(Default::default()).expected_input_form();
/// let params = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
///     seed: Some([0x21_u8; 32]),
///     samples_per_form: Some(1),
/// });
///
/// // Act
/// let samples = build_transport_transfer_envelope_form_samples(form, params);
///
/// // Assert
/// assert!(!samples.is_empty());
/// for sample in &samples {
///     let view = sample.validate_receipt(ValidateTransportTransferEnvelopeParams {
///         accepted_form: sample.form(),
///     })?;
///     assert_eq!(sample.form(), form);
///     let _ = view;
/// }
/// # Ok::<(), TransportDeclarationError>(())
/// ```
pub fn build_transport_transfer_envelope_form_samples(
    form: TransportTransferEnvelopeForm,
    params: TransportFormSampleParams,
) -> Vec<TransportTransferEnvelope> {
    let admitted_form = normalize_admitted_envelope_form(form);
    let BoundaryTargetSet {
        empty_t,
        single_t,
        max_pay_t,
        max_batch_t,
        ceiling_t,
    } = build_boundary_targets(admitted_form.target_form());

    let mut samples = Vec::new();
    match admitted_form {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind,
            ..
        } => {
            let (min_hint, max_hint) = match emitted_locator_kind {
                SwarmLocatorKind::BitTorrentV1 => (None, None),
                SwarmLocatorKind::MerkleStreamNative => (
                    Some(String::from("iroh://a.b")),
                    Some(max_length_relay_hint_uri()),
                ),
            };
            let all_batch: Vec<u64> = (0..max_batch_t.piece_count()).collect();
            samples.push(mk_translate_sample(
                admitted_form,
                &empty_t,
                &[],
                1,
                0x11,
                None,
            ));
            samples.push(mk_translate_sample(
                admitted_form,
                &single_t,
                &[0],
                MAX_VERIFIED_SLICES_PER_PIECE,
                0x22,
                min_hint,
            ));
            samples.push(mk_translate_sample(
                admitted_form,
                &max_pay_t,
                &[0],
                MAX_VERIFIED_SLICES_PER_PIECE,
                0x33,
                max_hint,
            ));
            samples.push(mk_translate_sample(
                admitted_form,
                &max_batch_t,
                &all_batch,
                1,
                0x44,
                None,
            ));
        }
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => {
            samples.extend(build_acquire_boundary_samples(
                admitted_form,
                accepted_locator_kind,
                swarm_codec_kind,
                candidate_peer_policy,
                [empty_t, single_t, max_pay_t, ceiling_t],
            ));
        }
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => {
            let loc_empty = build_locator_for_target(&empty_t, locator_kind, swarm_codec_kind, 1);
            samples.push(mk_seed_sample(
                admitted_form,
                &empty_t,
                vec![loc_empty],
                &[],
                1,
                0x11,
                Vec::new(),
            ));
            let seed_loc = build_locator_for_target(&max_pay_t, locator_kind, swarm_codec_kind, 10);
            let max_locs = build_locator_set_for_target(
                &max_pay_t,
                locator_kind,
                swarm_codec_kind,
                &seed_loc,
                MAX_TRANSPORT_LOCATOR_SET_COUNT,
            );
            let seed_peer = build_candidate_peer_for_target(
                &max_pay_t,
                candidate_peer_policy,
                swarm_codec_kind,
                6_881,
                DiscoverySourceId::Tracker,
            );
            let max_peers = build_peer_set_for_target(
                &max_pay_t,
                candidate_peer_policy,
                swarm_codec_kind,
                &seed_peer,
                MAX_TRANSPORT_CANDIDATE_PEERS,
            );
            samples.push(mk_seed_sample(
                admitted_form,
                &max_pay_t,
                max_locs,
                &[0],
                MAX_VERIFIED_SLICES_PER_PIECE,
                0x55,
                max_peers,
            ));
            let all_batch: Vec<u64> = (0..max_batch_t.piece_count()).collect();
            let loc_batch =
                build_locator_for_target(&max_batch_t, locator_kind, swarm_codec_kind, 3);
            samples.push(mk_seed_sample(
                admitted_form,
                &max_batch_t,
                vec![loc_batch],
                &all_batch,
                1,
                0x66,
                Vec::new(),
            ));
        }
    }

    let strategy = arb_transport_transfer_envelope_for_form(admitted_form);
    samples.extend(draw_seeded_samples(&strategy, params, 0x3D));
    samples
}

fn build_acquire_boundary_samples(
    form: TransportTransferEnvelopeForm,
    locator_kind: SwarmLocatorKind,
    codec_kind: SwarmCodecKind,
    policy: CandidatePeerPolicy,
    [empty_t, single_t, max_pay_t, ceiling_t]: [SwarmObjectTarget; 4],
) -> Vec<TransportTransferEnvelope> {
    let idx0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let loc_max = build_locator_for_target(&max_pay_t, locator_kind, codec_kind, 3);
    let loc_empty = build_locator_for_target(&empty_t, locator_kind, codec_kind, 1);
    let loc_single = build_locator_for_target(&single_t, locator_kind, codec_kind, 2);
    let peer_single = build_candidate_peer_for_target(
        &single_t,
        policy,
        codec_kind,
        6_881,
        DiscoverySourceId::Dht,
    );
    let seed_loc = build_locator_for_target(&ceiling_t, locator_kind, codec_kind, 10);
    let max_locs = build_locator_set_for_target(
        &ceiling_t,
        locator_kind,
        codec_kind,
        &seed_loc,
        MAX_TRANSPORT_LOCATOR_SET_COUNT,
    );
    let seed_peer = build_candidate_peer_for_target(
        &ceiling_t,
        policy,
        codec_kind,
        6_881,
        DiscoverySourceId::Local,
    );
    let max_peers = build_peer_set_for_target(
        &ceiling_t,
        policy,
        codec_kind,
        &seed_peer,
        MAX_TRANSPORT_CANDIDATE_PEERS,
    );
    let max_indices: Vec<PieceIndex> =
        select_ascending_window(ceiling_t.piece_count(), MAX_TRANSPORT_PIECE_BATCH_COUNT, 0)
            .into_iter()
            .map(|idx| build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(idx) }))
            .collect();

    vec![
        mk_acquire_sample(
            form,
            max_pay_t,
            vec![loc_max],
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![idx0],
            },
            Vec::new(),
        ),
        mk_acquire_sample(
            form,
            empty_t,
            vec![loc_empty],
            PieceAcquisitionSelection::EmptyObjectRootLeaf,
            Vec::new(),
        ),
        mk_acquire_sample(
            form,
            single_t,
            vec![loc_single],
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![idx0],
            },
            vec![peer_single],
        ),
        mk_acquire_sample(
            form,
            ceiling_t,
            max_locs,
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: max_indices,
            },
            max_peers,
        ),
    ]
}

/// Emits deterministic boundary extremes (`0`-byte `EmptyObjectRootLeaf`, single-piece,
/// `MAX_TRANSPORT_LOCATOR_SET_COUNT`, `MAX_TRANSPORT_PIECE_BATCH_COUNT`, `MAX_VERIFIED_SLICES_PER_PIECE`, and
/// `MAX_TRANSPORT_PIECE_PAYLOAD_BYTES` within the `u64` streaming extent ceiling) plus `params.samples_per_form`
/// ChaCha-seeded interior [`TransportFamilyOutput`] samples for `form`.
pub fn build_transport_family_output_form_samples(
    form: TransportVerifiedOutputForm,
    params: TransportFormSampleParams,
) -> Vec<TransportFamilyOutput> {
    let target_form = form.target_form();
    let BoundaryTargetSet {
        empty_t,
        single_t,
        max_pay_t,
        max_batch_t,
        ceiling_t,
    } = build_boundary_targets(target_form);
    let identity = empty_t.identity().clone();
    let root_prod = empty_t.object_root_product().clone();
    let max_batch_bytes = max_batch_t.total_byte_length();

    let mut samples = Vec::new();
    match form {
        TransportVerifiedOutputForm::LocatorTranslation(translation_form) => {
            for (idx, target) in [empty_t, max_pay_t, ceiling_t].into_iter().enumerate() {
                let tag = u8::try_from(idx + 1).unwrap_or(1);
                let locator = build_locator_for_target(
                    &target,
                    translation_form.locator_kind,
                    translation_form.swarm_codec_kind,
                    tag,
                );
                samples.push(TransportFamilyOutput::LocatorTranslated(
                    TransportLocatorTranslationProduct::try_new(
                        TransportLocatorTranslationConstructorParams {
                            form: translation_form,
                            target,
                            locator,
                        },
                    )
                    .expect("translation output boundary sample is valid"),
                ));
            }
        }
        TransportVerifiedOutputForm::VerifiedPieceBatch {
            locator_kind,
            swarm_codec_kind,
            ..
        } => {
            let max_batch_t = build_target_for_explicit_extent(
                target_form,
                identity,
                root_prod,
                MIN_PIECE_SIZE_BYTES,
                max_batch_bytes + u64::from(MIN_PIECE_SIZE_BYTES),
            );
            let batch_indices: Vec<u64> = (0..u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT)
                .expect("batch fits u64"))
                .collect();
            samples.push(mk_acq_out_sample(
                form,
                &empty_t,
                locator_kind,
                swarm_codec_kind,
                1,
                &[],
                AcqOutSampleSliceSpec {
                    slices: 1,
                    fill: 0x11,
                    remaining_unfetched_piece_count: 0,
                },
            ));
            samples.push(mk_acq_out_sample(
                form,
                &single_t,
                locator_kind,
                swarm_codec_kind,
                2,
                &[0],
                AcqOutSampleSliceSpec {
                    slices: MAX_VERIFIED_SLICES_PER_PIECE,
                    fill: 0x22,
                    remaining_unfetched_piece_count: 0,
                },
            ));
            samples.push(mk_acq_out_sample(
                form,
                &max_pay_t,
                locator_kind,
                swarm_codec_kind,
                3,
                &[0],
                AcqOutSampleSliceSpec {
                    slices: MAX_VERIFIED_SLICES_PER_PIECE,
                    fill: 0x33,
                    remaining_unfetched_piece_count: 0,
                },
            ));
            samples.push(mk_acq_out_sample(
                form,
                &max_batch_t,
                locator_kind,
                swarm_codec_kind,
                4,
                &batch_indices,
                AcqOutSampleSliceSpec {
                    slices: 1,
                    fill: 0x44,
                    remaining_unfetched_piece_count: 1,
                },
            ));
        }
        TransportVerifiedOutputForm::StagedSeedReceipt {
            locator_kind,
            swarm_codec_kind,
            ..
        } => {
            let loc_empty = build_locator_for_target(&empty_t, locator_kind, swarm_codec_kind, 1);
            samples.push(mk_seed_out_sample(form, empty_t, vec![loc_empty], 0, true));
            let two_piece_t = build_target_for_explicit_extent(
                target_form,
                identity,
                root_prod,
                MIN_PIECE_SIZE_BYTES,
                u64::from(MIN_PIECE_SIZE_BYTES) * 2,
            );
            let seed_loc =
                build_locator_for_target(&two_piece_t, locator_kind, swarm_codec_kind, 10);
            let max_locs = build_locator_set_for_target(
                &two_piece_t,
                locator_kind,
                swarm_codec_kind,
                &seed_loc,
                MAX_TRANSPORT_LOCATOR_SET_COUNT,
            );
            samples.push(mk_seed_out_sample(form, two_piece_t, max_locs, 1, false));
            let ceiling_pieces = ceiling_t.piece_count();
            let loc_ceil = build_locator_for_target(&ceiling_t, locator_kind, swarm_codec_kind, 3);
            samples.push(mk_seed_out_sample(
                form,
                ceiling_t,
                vec![loc_ceil],
                ceiling_pieces,
                true,
            ));
        }
    }

    let strategy = arb_transport_family_output_for_form(form);
    samples.extend(draw_seeded_samples(&strategy, params, 0x91));
    samples
}
