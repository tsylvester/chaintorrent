//! Deterministic persisted minimal regression fixtures for [`TransportTransferEnvelope`] and
//! [`TransportFamilyOutput`], replayed ahead of seeded `proptest` runs.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, MalformedPieceGeometryStrategyParams,
    PieceGeometryForm, PieceIndexConstructorParamsOverrides, arb_malformed_piece_geometry_product,
    build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
    arb_malformed_candidate_peer_product_for_form, arb_malformed_swarm_locator_product_for_form,
};

use super::interface::{
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_VERIFIED_SLICES_PER_PIECE, TransportObjectKind,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};
use super::interface_envelopes::{
    PieceAcquisitionSelection, TransportFamilyOutput, TransportTransferEnvelope,
};
use super::interface_products::{SwarmObjectIdentity, VerifiedPieceBatchPayload};
use super::mock::{
    SwarmObjectTargetOverrides, TransportLocatorTranslationFormOverrides,
    TransportObjectTargetFormOverrides, build_complete_payload_for_target,
    build_locator_for_target, build_outboard_for_target, build_slice_for_target_window,
    build_swarm_object_target, build_transport_locator_translation_form,
    build_transport_object_target_form,
};
use super::mock_malformed::{
    alternate_root_target, build_nine_locators, build_over_max_peers,
    encode_geometry_u128_for_form, raw_acq_out, raw_acquire_env, raw_piece_with_slices,
    raw_seed_env, raw_seed_out, raw_target_with_overrides, raw_translate_env, raw_translate_out,
};
use super::mock_proptest::encode_geometry_for_form;

fn deterministic_draw<T: std::fmt::Debug>(
    strategy: proptest::prelude::BoxedStrategy<T>,
    seed_byte: u8,
) -> T {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    );
    strategy
        .new_tree(&mut runner)
        .expect("malformed regression fixture strategy builds deterministic value tree")
        .current()
}

/// Returns deterministic persisted minimal malformed and out-of-bound [`TransportTransferEnvelope`] regression
/// fixtures, replayed ahead of seeded `proptest` generation.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, SW-06@v2, EC-02@v2, BRANCH-DECLARATION-MALFORMED-SAMPLES-FAIL-RECEIPT
/// // Contract: malformed_transport_transfer_envelope_regression_fixtures emits persisted malformed and out-of-bound envelopes that all fail validate_receipt under their outer form descriptor.
/// // Arrange: load deterministic envelope regression fixtures via malformed_transport_transfer_envelope_regression_fixtures.
/// // Act: invoke TransportTransferEnvelope::validate_receipt on each fixture under its own form().
/// // Assert: fixture corpus is non-empty and every fixture returns Err(TransportDeclarationError).
/// use transport_port::declaration::{
///     ValidateTransportTransferEnvelopeParams,
///     malformed_transport_transfer_envelope_regression_fixtures,
/// };
///
/// // Arrange
/// let fixtures = malformed_transport_transfer_envelope_regression_fixtures();
///
/// // Act & Assert
/// assert!(!fixtures.is_empty());
/// for fixture in &fixtures {
///     let result = fixture.validate_receipt(ValidateTransportTransferEnvelopeParams {
///         accepted_form: fixture.form(),
///     });
///     assert!(result.is_err());
/// }
/// ```
pub fn malformed_transport_transfer_envelope_regression_fixtures() -> Vec<TransportTransferEnvelope>
{
    let sidecar_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(sidecar_form),
        ..Default::default()
    });
    let wide_geom_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let wide_target_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        geometry_form: Some(wide_geom_form),
        ..Default::default()
    });
    let wide_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(wide_target_form),
        ..Default::default()
    });
    let alt_sidecar = alternate_root_target(&sidecar_target, 0xB7);

    let translate_bt_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: sidecar_form,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let translate_ms_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: sidecar_form,
        emitted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let translate_wide_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: wide_target_form,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let acquire_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: sidecar_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let acquire_unfiltered_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: sidecar_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::ObservedUnfiltered,
    };
    let seed_form = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form: sidecar_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let seed_unfiltered_form = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form: sidecar_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::ObservedUnfiltered,
    };

    let valid_ob = build_outboard_for_target(&sidecar_target);
    let valid_payload = build_complete_payload_for_target(&sidecar_target);
    let valid_loc = build_locator_for_target(
        &sidecar_target,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x1A,
    );
    let idx0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let idx1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let valid_sel = PieceAcquisitionSelection::MissingPieces {
        piece_indices: vec![idx0],
    };
    let min_piece_usize =
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize");
    let one_slice = build_slice_for_target_window(&sidecar_target, 0, min_piece_usize, 0x22);
    let p0 = raw_piece_with_slices(&sidecar_target, 0, vec![one_slice.clone()]);
    let p1 = raw_piece_with_slices(
        &sidecar_target,
        1,
        vec![build_slice_for_target_window(
            &sidecar_target,
            u64::from(MIN_PIECE_SIZE_BYTES),
            min_piece_usize,
            0x23,
        )],
    );

    let bad_dep = deterministic_draw(
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        0x11,
    );
    let bad_param = deterministic_draw(
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        0x12,
    );
    let bad_root = deterministic_draw(
        arb_malformed_merkle_root_product(sidecar_form.merkle_root_form()),
        0x13,
    );
    let bad_geom = deterministic_draw(
        arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
            form: sidecar_form.geometry_form,
        }),
        0x14,
    );
    let bad_ob = deterministic_draw(
        arb_malformed_merkle_outboard_product(sidecar_form.merkle_outboard_form()),
        0x15,
    );
    let bad_slice = deterministic_draw(
        arb_malformed_merkle_verified_slice_product(sidecar_form.merkle_verified_slice_form()),
        0x16,
    );
    let bad_loc = deterministic_draw(
        arb_malformed_swarm_locator_product_for_form(acquire_form.locator_form()),
        0x17,
    );
    let bad_peer = deterministic_draw(
        arb_malformed_candidate_peer_product_for_form(CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: sidecar_form.commitment_scheme_id,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        0x18,
    );

    let over_u64_geom =
        encode_geometry_u128_for_form(wide_geom_form, 1_048_576, u128::from(u64::MAX) + 1);
    let over_piece_geom = encode_geometry_for_form(
        sidecar_form.geometry_form,
        33_554_432,
        33_554_432,
        33_554_432,
    );
    let nine_locs = build_nine_locators(
        &sidecar_target,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
    );
    let over_peers = build_over_max_peers(
        &sidecar_target,
        CandidatePeerPolicy::GlobalUnicastAdmitted,
        SwarmCodecKind::FieldFrame,
    );
    let over_sel: Vec<_> = (0..=u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT)
        .expect("batch ceiling fits u64"))
        .map(|i| build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(i) }))
        .collect();

    let mut fixtures = Vec::with_capacity(25);
    for bad_target in [
        raw_target_with_overrides(
            &sidecar_target,
            SwarmObjectIdentity::HeaderSidecar {
                deployment_id: bad_dep,
                parameter_set_digest: build_parameter_set_digest(Default::default()),
            },
            sidecar_target.object_root_product().clone(),
            sidecar_target.piece_geometry_product().clone(),
        ),
        raw_target_with_overrides(
            &sidecar_target,
            SwarmObjectIdentity::HeaderSidecar {
                deployment_id: build_deployment_id(Default::default()),
                parameter_set_digest: bad_param,
            },
            sidecar_target.object_root_product().clone(),
            sidecar_target.piece_geometry_product().clone(),
        ),
        raw_target_with_overrides(
            &sidecar_target,
            sidecar_target.identity().clone(),
            bad_root,
            sidecar_target.piece_geometry_product().clone(),
        ),
        raw_target_with_overrides(
            &sidecar_target,
            sidecar_target.identity().clone(),
            sidecar_target.object_root_product().clone(),
            bad_geom,
        ),
        raw_target_with_overrides(
            &sidecar_target,
            sidecar_target.identity().clone(),
            sidecar_target.object_root_product().clone(),
            over_piece_geom,
        ),
    ] {
        fixtures.push(raw_translate_env(
            translate_bt_form,
            bad_target,
            valid_ob.clone(),
            valid_payload.clone(),
            None,
        ));
    }
    fixtures.push(raw_translate_env(
        translate_wide_form,
        raw_target_with_overrides(
            &wide_target,
            wide_target.identity().clone(),
            wide_target.object_root_product().clone(),
            over_u64_geom,
        ),
        build_outboard_for_target(&wide_target),
        build_complete_payload_for_target(&wide_target),
        None,
    ));
    for (form, ob, hint) in [
        (translate_bt_form, bad_ob, None),
        (
            translate_bt_form,
            build_outboard_for_target(&alt_sidecar),
            None,
        ),
        (
            translate_bt_form,
            valid_ob.clone(),
            Some(String::from("https://relay.chaintorrent.example:443")),
        ),
        (
            translate_ms_form,
            valid_ob.clone(),
            Some(String::from("https://192.0.2.1:443")),
        ),
    ] {
        fixtures.push(raw_translate_env(
            form,
            sidecar_target.clone(),
            ob,
            valid_payload.clone(),
            hint,
        ));
    }
    for pieces in [
        vec![
            raw_piece_with_slices(&sidecar_target, 0, vec![bad_slice]),
            p1.clone(),
        ],
        vec![
            raw_piece_with_slices(&sidecar_target, 0, Vec::new()),
            p1.clone(),
        ],
        vec![
            raw_piece_with_slices(
                &sidecar_target,
                0,
                vec![one_slice; MAX_VERIFIED_SLICES_PER_PIECE + 1],
            ),
            p1.clone(),
        ],
        vec![p1, p0],
    ] {
        fixtures.push(raw_translate_env(
            translate_bt_form,
            sidecar_target.clone(),
            valid_ob.clone(),
            VerifiedPieceBatchPayload::Pieces { pieces },
            None,
        ));
    }
    for (form, locs, sel, peers) in [
        (
            acquire_unfiltered_form,
            vec![valid_loc.clone()],
            valid_sel.clone(),
            Vec::new(),
        ),
        (acquire_form, Vec::new(), valid_sel.clone(), Vec::new()),
        (acquire_form, nine_locs, valid_sel.clone(), Vec::new()),
        (acquire_form, vec![bad_loc], valid_sel.clone(), Vec::new()),
        (
            acquire_form,
            vec![valid_loc.clone()],
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: Vec::new(),
            },
            Vec::new(),
        ),
        (
            acquire_form,
            vec![valid_loc.clone()],
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: over_sel,
            },
            Vec::new(),
        ),
        (
            acquire_form,
            vec![valid_loc.clone()],
            PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![idx1, idx0],
            },
            Vec::new(),
        ),
        (
            acquire_form,
            vec![valid_loc.clone()],
            valid_sel.clone(),
            vec![bad_peer],
        ),
        (acquire_form, vec![valid_loc.clone()], valid_sel, over_peers),
    ] {
        fixtures.push(raw_acquire_env(
            form,
            sidecar_target.clone(),
            locs,
            sel,
            peers,
        ));
    }
    fixtures.push(raw_seed_env(
        seed_unfiltered_form,
        sidecar_target.clone(),
        vec![valid_loc.clone()],
        valid_ob,
        valid_payload.clone(),
        Vec::new(),
    ));
    fixtures.push(raw_seed_env(
        seed_form,
        sidecar_target,
        vec![valid_loc],
        build_outboard_for_target(&alt_sidecar),
        valid_payload,
        Vec::new(),
    ));
    fixtures
}

/// Returns deterministic persisted minimal malformed and out-of-bound [`TransportFamilyOutput`] regression fixtures,
/// replayed ahead of seeded `proptest` generation.
pub fn malformed_transport_family_output_regression_fixtures() -> Vec<TransportFamilyOutput> {
    let sidecar_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(sidecar_form),
        ..Default::default()
    });
    let alt_sidecar = alternate_root_target(&sidecar_target, 0xC9);
    let translation_form =
        build_transport_locator_translation_form(TransportLocatorTranslationFormOverrides {
            target_form: Some(sidecar_form),
            locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        });
    let acq_out_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form: sidecar_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let seed_out_form = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form: sidecar_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };

    let valid_loc = build_locator_for_target(
        &sidecar_target,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x31,
    );
    let wrong_target_loc = build_locator_for_target(
        &alt_sidecar,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x32,
    );
    let bad_loc = deterministic_draw(
        arb_malformed_swarm_locator_product_for_form(translation_form.swarm_locator_form()),
        0x41,
    );
    let bad_root = deterministic_draw(
        arb_malformed_merkle_root_product(sidecar_form.merkle_root_form()),
        0x42,
    );
    let bad_slice = deterministic_draw(
        arb_malformed_merkle_verified_slice_product(sidecar_form.merkle_verified_slice_form()),
        0x43,
    );

    let min_piece_usize =
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize");
    let one_slice = build_slice_for_target_window(&sidecar_target, 0, min_piece_usize, 0x51);
    let p0 = raw_piece_with_slices(&sidecar_target, 0, vec![one_slice.clone()]);
    let p1 = raw_piece_with_slices(
        &sidecar_target,
        1,
        vec![build_slice_for_target_window(
            &sidecar_target,
            u64::from(MIN_PIECE_SIZE_BYTES),
            min_piece_usize,
            0x52,
        )],
    );
    let nine_locs = build_nine_locators(
        &sidecar_target,
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
    );
    let over_batch = vec![p0.clone(); MAX_TRANSPORT_PIECE_BATCH_COUNT + 1];

    let mut out = vec![
        raw_translate_out(
            translation_form,
            raw_target_with_overrides(
                &sidecar_target,
                sidecar_target.identity().clone(),
                bad_root,
                sidecar_target.piece_geometry_product().clone(),
            ),
            valid_loc.clone(),
        ),
        raw_translate_out(translation_form, sidecar_target.clone(), bad_loc.clone()),
        raw_translate_out(
            translation_form,
            sidecar_target.clone(),
            wrong_target_loc.clone(),
        ),
    ];
    for (loc, pieces, rem) in [
        (wrong_target_loc.clone(), vec![p0.clone()], 1),
        (
            valid_loc.clone(),
            vec![raw_piece_with_slices(&sidecar_target, 0, vec![bad_slice])],
            1,
        ),
        (
            valid_loc.clone(),
            vec![raw_piece_with_slices(&sidecar_target, 0, Vec::new())],
            1,
        ),
        (
            valid_loc.clone(),
            vec![raw_piece_with_slices(
                &sidecar_target,
                0,
                vec![one_slice; MAX_VERIFIED_SLICES_PER_PIECE + 1],
            )],
            1,
        ),
        (valid_loc.clone(), Vec::new(), 2),
        (valid_loc.clone(), over_batch, 0),
        (valid_loc.clone(), vec![p1, p0.clone()], 0),
        (valid_loc.clone(), vec![p0], 5),
    ] {
        out.push(raw_acq_out(
            acq_out_form,
            sidecar_target.clone(),
            loc,
            VerifiedPieceBatchPayload::Pieces { pieces },
            rem,
        ));
    }
    for (locs, staged, complete) in [
        (Vec::new(), 2, true),
        (nine_locs, 2, true),
        (vec![valid_loc.clone(), valid_loc.clone()], 2, true),
        (vec![bad_loc], 2, true),
        (vec![wrong_target_loc], 2, true),
        (vec![valid_loc.clone()], 3, false),
        (vec![valid_loc], 1, true),
    ] {
        out.push(raw_seed_out(
            seed_out_form,
            sidecar_target.clone(),
            locs,
            staged,
            complete,
        ));
    }
    out
}
