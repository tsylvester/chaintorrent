//! Owning-package form-conformance and shrinking malformed-encoding refusal tests for `transport-port::declaration`
//! multi-sample seeded `proptest` builders, boundary-sample emitters, and persisted regression fixtures.

#![allow(clippy::expect_used)]

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use super::interface_declaration::{InternalProptestRunReturn, InternalUnitReturn};
use super::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
    MAX_VERIFIED_SLICES_PER_PIECE, PieceAcquisitionSelection, TransportFamilyOutput,
    TransportFamilyOutputOverrides, TransportFormSampleParamsOverrides,
    TransportLocatorTranslationFormOverrides, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportTransferEnvelope, TransportTransferEnvelopeForm,
    TransportTransferEnvelopeOverrides, TransportVerifiedOutputForm,
    ValidateAcquisitionOutputAgainstRequestParamsOverrides,
    ValidateSeedStagingOutputAgainstRequestParamsOverrides,
    ValidateSwarmObjectTargetParamsOverrides, ValidateTransportFamilyOutputParamsOverrides,
    ValidateTransportTransferEnvelopeParamsOverrides, VerifiedPieceBatchPayload,
    arb_malformed_swarm_object_target_for_form, arb_malformed_transport_family_output,
    arb_malformed_transport_family_output_for_form, arb_malformed_transport_transfer_envelope,
    arb_malformed_transport_transfer_envelope_for_form,
    arb_mismatched_transport_output_for_envelope, arb_swarm_object_target,
    arb_swarm_object_target_for_form, arb_transport_family_output,
    arb_transport_family_output_for_envelope, arb_transport_family_output_for_form,
    arb_transport_transfer_envelope, arb_transport_transfer_envelope_for_form,
    build_transport_family_output, build_transport_family_output_form_samples,
    build_transport_form_sample_params, build_transport_locator_translation_form,
    build_transport_object_target_form, build_transport_stage_plan_params,
    build_transport_transfer_envelope, build_transport_transfer_envelope_form_samples,
    build_validate_acquisition_output_against_request_params,
    build_validate_seed_staging_output_against_request_params,
    build_validate_swarm_object_target_params, build_validate_transport_family_output_params,
    build_validate_transport_transfer_envelope_params,
    malformed_transport_family_output_regression_fixtures,
    malformed_transport_transfer_envelope_regression_fixtures,
};

fn seeded_persistent_runner(cases: u32, seed_byte: u8) -> TestRunner {
    let config = Config {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    )
}

fn run_expecting_ok<T: std::fmt::Debug>(
    runner: &mut TestRunner,
    strategy: proptest::prelude::BoxedStrategy<T>,
    check: impl Fn(&T) -> InternalUnitReturn,
) -> InternalProptestRunReturn<T> {
    runner.run(&strategy, |item| {
        check(&item).map_err(|err| TestCaseError::fail(err.to_string()))
    })
}

fn run_expecting_err<T: std::fmt::Debug>(
    runner: &mut TestRunner,
    strategy: proptest::prelude::BoxedStrategy<T>,
    check: impl Fn(&T) -> InternalUnitReturn,
) -> InternalProptestRunReturn<T> {
    runner.run(&strategy, |item| match check(&item) {
        Err(_) => Ok(()),
        Ok(()) => Err(TestCaseError::fail("malformed sample unexpectedly passed")),
    })
}

fn check_target_receipt(
    target: &super::SwarmObjectTarget,
    accepted_form: super::TransportObjectTargetForm,
) -> InternalUnitReturn {
    target
        .validate_receipt(build_validate_swarm_object_target_params(
            ValidateSwarmObjectTargetParamsOverrides {
                accepted_form: Some(accepted_form),
            },
        ))
        .map(|_| ())
}

fn check_envelope_receipt(
    env: &TransportTransferEnvelope,
    accepted_form: TransportTransferEnvelopeForm,
) -> InternalUnitReturn {
    env.validate_receipt(build_validate_transport_transfer_envelope_params(
        ValidateTransportTransferEnvelopeParamsOverrides {
            accepted_form: Some(accepted_form),
        },
    ))
    .map(|_| ())
}

fn check_output_receipt(
    out: &TransportFamilyOutput,
    accepted_form: TransportVerifiedOutputForm,
) -> InternalUnitReturn {
    out.validate_receipt(build_validate_transport_family_output_params(
        ValidateTransportFamilyOutputParamsOverrides {
            accepted_form: Some(accepted_form),
        },
    ))
    .map(|_| ())
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARATION-FORM-SAMPLES-PASS-RECEIPT@v2
/// Contract: single-instance builders, boundary-sample batch emitters, per-form and all-form seeded proptest strategies, and relational output strategies emit targets, envelopes, and outputs across declared bounds that pass validate_receipt and validate_against_request.
/// Arrange: representative closed target, envelope, and output forms (DeploymentCiphertext, HeaderSidecar, RootScopedCiphertext across CtMerkle512_4kV1 and Blake3Bao1k, FieldFrame and EvmAbi, BitTorrentV1 and MerkleStreamNative), TransportFormSampleParams, and FileFailurePersistence TestRunners.
/// Act: build single-instance defaults, emit boundary+seeded form sample batches, and run arb_swarm_object_target_for_form, arb_swarm_object_target, arb_transport_transfer_envelope_for_form, arb_transport_transfer_envelope, arb_transport_family_output_for_form, arb_transport_family_output, and arb_transport_family_output_for_envelope.
/// Assert: single-instance defaults align with default stage plan forms, boundary sample batches hit 0-byte EmptyObjectRootLeaf, 8 locators, 256 candidate peers, 1024-piece batch, 16 slices per piece, and 16 MiB piece payload ceiling, every emitted target/envelope/output passes validate_receipt under its form, and every relational output passes validate_against_request.
#[test]
fn multi_sample_seeded_form_builders_and_relational_outputs_pass_receipt_and_request_conformance() {
    // Arrange
    let plan = build_transport_stage_plan_params(Default::default());
    let default_env =
        build_transport_transfer_envelope(TransportTransferEnvelopeOverrides::default());
    let default_out = build_transport_family_output(TransportFamilyOutputOverrides::default());
    let sample_params = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
        seed: Some([0x7A_u8; 32]),
        samples_per_form: Some(2),
    });
    let sidecar_target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides {
            object_kind: Some(TransportObjectKind::HeaderSidecar),
            commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
            merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
            geometry_form: Some(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            }),
        });
    let translate_ms_form = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form: sidecar_target_form,
        emitted_locator_kind: SwarmLocatorKind::MerkleStreamNative,
        emitted_swarm_codec_kind: SwarmCodecKind::EvmAbi,
    };
    let acquire_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: sidecar_target_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::LocalNetworkAdmitted,
    };
    let seed_form = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form: plan.target_form(),
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let out_translate_form = TransportVerifiedOutputForm::LocatorTranslation(
        build_transport_locator_translation_form(TransportLocatorTranslationFormOverrides {
            target_form: Some(sidecar_target_form),
            locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
            swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        }),
    );
    let out_acquire_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form: plan.target_form(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let out_seed_form = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form: sidecar_target_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };

    // Act
    let translate_samples =
        build_transport_transfer_envelope_form_samples(translate_ms_form, sample_params);
    let acquire_samples =
        build_transport_transfer_envelope_form_samples(acquire_form, sample_params);
    let seed_samples = build_transport_transfer_envelope_form_samples(seed_form, sample_params);
    let out_translate_samples =
        build_transport_family_output_form_samples(out_translate_form, sample_params);
    let out_acquire_samples =
        build_transport_family_output_form_samples(out_acquire_form, sample_params);
    let out_seed_samples = build_transport_family_output_form_samples(out_seed_form, sample_params);

    let mut target_runner = seeded_persistent_runner(24, 0x11);
    let per_target_res = run_expecting_ok(
        &mut target_runner,
        arb_swarm_object_target_for_form(sidecar_target_form),
        |target| check_target_receipt(target, sidecar_target_form),
    );
    let all_target_res =
        run_expecting_ok(&mut target_runner, arb_swarm_object_target(), |target| {
            check_target_receipt(target, target.form())
        });

    let mut env_runner = seeded_persistent_runner(24, 0x22);
    let per_env_res = run_expecting_ok(
        &mut env_runner,
        arb_transport_transfer_envelope_for_form(acquire_form),
        |env| check_envelope_receipt(env, acquire_form),
    );
    let all_env_res = run_expecting_ok(&mut env_runner, arb_transport_transfer_envelope(), |env| {
        check_envelope_receipt(env, env.form())
    });

    let mut out_runner = seeded_persistent_runner(24, 0x33);
    let per_out_res = run_expecting_ok(
        &mut out_runner,
        arb_transport_family_output_for_form(out_acquire_form),
        |out| check_output_receipt(out, out_acquire_form),
    );
    let all_out_res = run_expecting_ok(&mut out_runner, arb_transport_family_output(), |out| {
        check_output_receipt(out, out.form())
    });

    let rel_translate_env = &translate_samples[1];
    let rel_acquire_env = &acquire_samples[1];
    let rel_seed_env = &seed_samples[1];
    let mut rel_runner = seeded_persistent_runner(12, 0x44);
    let rel_trans_res = run_expecting_ok(
        &mut rel_runner,
        arb_transport_family_output_for_envelope(rel_translate_env),
        |out| validate_output_against_envelope(rel_translate_env, out),
    );
    let rel_acq_res = run_expecting_ok(
        &mut rel_runner,
        arb_transport_family_output_for_envelope(rel_acquire_env),
        |out| validate_output_against_envelope(rel_acquire_env, out),
    );
    let rel_seed_res = run_expecting_ok(
        &mut rel_runner,
        arb_transport_family_output_for_envelope(rel_seed_env),
        |out| validate_output_against_envelope(rel_seed_env, out),
    );

    // Assert
    assert_eq!(default_env.form(), plan.expected_input_form());
    assert_eq!(default_out.form(), plan.computed_output_form());
    assert!(
        default_env
            .validate_receipt(build_validate_transport_transfer_envelope_params(
                ValidateTransportTransferEnvelopeParamsOverrides {
                    accepted_form: Some(default_env.form()),
                },
            ))
            .is_ok()
    );
    assert!(
        default_out
            .validate_receipt(build_validate_transport_family_output_params(
                ValidateTransportFamilyOutputParamsOverrides {
                    accepted_form: Some(default_out.form()),
                },
            ))
            .is_ok()
    );

    let mut saw_empty_root_leaf = false;
    let mut saw_max_locators = false;
    let mut saw_max_peers = false;
    let mut saw_max_piece_batch = false;
    let mut saw_max_slices_per_piece = false;
    let mut saw_max_piece_payload = false;

    for sample in translate_samples
        .iter()
        .chain(acquire_samples.iter())
        .chain(seed_samples.iter())
    {
        assert!(
            sample
                .validate_receipt(build_validate_transport_transfer_envelope_params(
                    ValidateTransportTransferEnvelopeParamsOverrides {
                        accepted_form: Some(sample.form()),
                    },
                ))
                .is_ok()
        );
        if sample.target().total_byte_length() == 0 {
            saw_empty_root_leaf = true;
        }
        if usize::try_from(sample.target().piece_size_bytes())
            == Ok(MAX_TRANSPORT_PIECE_PAYLOAD_BYTES)
        {
            saw_max_piece_payload = true;
        }
        match sample {
            TransportTransferEnvelope::TranslateRootToLocator(env) => {
                if let VerifiedPieceBatchPayload::Pieces { pieces } = env.verified_payload() {
                    if pieces.len() == MAX_TRANSPORT_PIECE_BATCH_COUNT {
                        saw_max_piece_batch = true;
                    }
                    if pieces
                        .iter()
                        .any(|p| p.verified_slices().len() == MAX_VERIFIED_SLICES_PER_PIECE)
                    {
                        saw_max_slices_per_piece = true;
                    }
                }
            }
            TransportTransferEnvelope::AcquireVerifiedPieces(env) => {
                if env.locators().len() == MAX_TRANSPORT_LOCATOR_SET_COUNT {
                    saw_max_locators = true;
                }
                if env.candidate_peers().len() == MAX_TRANSPORT_CANDIDATE_PEERS {
                    saw_max_peers = true;
                }
                if let PieceAcquisitionSelection::MissingPieces { piece_indices } = env.selection()
                    && piece_indices.len() == MAX_TRANSPORT_PIECE_BATCH_COUNT
                {
                    saw_max_piece_batch = true;
                }
            }
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(env) => {
                if env.locators().len() == MAX_TRANSPORT_LOCATOR_SET_COUNT {
                    saw_max_locators = true;
                }
                if env.candidate_peers().len() == MAX_TRANSPORT_CANDIDATE_PEERS {
                    saw_max_peers = true;
                }
            }
        }
    }

    for out_sample in out_translate_samples
        .iter()
        .chain(out_acquire_samples.iter())
        .chain(out_seed_samples.iter())
    {
        assert!(
            out_sample
                .validate_receipt(build_validate_transport_family_output_params(
                    ValidateTransportFamilyOutputParamsOverrides {
                        accepted_form: Some(out_sample.form()),
                    },
                ))
                .is_ok()
        );
    }

    assert!(saw_empty_root_leaf);
    assert!(saw_max_locators);
    assert!(saw_max_peers);
    assert!(saw_max_piece_batch);
    assert!(saw_max_slices_per_piece);
    assert!(saw_max_piece_payload);
    assert_eq!(per_target_res, Ok(()));
    assert_eq!(all_target_res, Ok(()));
    assert_eq!(per_env_res, Ok(()));
    assert_eq!(all_env_res, Ok(()));
    assert_eq!(per_out_res, Ok(()));
    assert_eq!(all_out_res, Ok(()));
    assert_eq!(rel_trans_res, Ok(()));
    assert_eq!(rel_acq_res, Ok(()));
    assert_eq!(rel_seed_res, Ok(()));
} // multi_sample_seeded_form_builders_and_relational_outputs_pass_receipt_and_request_conformance

fn expected_output_form_for_envelope(
    envelope: &TransportTransferEnvelope,
) -> TransportVerifiedOutputForm {
    match envelope.form() {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form,
            emitted_locator_kind,
            emitted_swarm_codec_kind,
        } => TransportVerifiedOutputForm::LocatorTranslation(
            build_transport_locator_translation_form(TransportLocatorTranslationFormOverrides {
                target_form: Some(target_form),
                locator_kind: Some(emitted_locator_kind),
                swarm_codec_kind: Some(emitted_swarm_codec_kind),
            }),
        ),
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            ..
        } => TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form,
            locator_kind: accepted_locator_kind,
            swarm_codec_kind,
        },
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            ..
        } => TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form,
            locator_kind,
            swarm_codec_kind,
        },
    }
}

fn validate_output_against_envelope(
    envelope: &TransportTransferEnvelope,
    out: &TransportFamilyOutput,
) -> InternalUnitReturn {
    let expected_form = expected_output_form_for_envelope(envelope);
    match (envelope, out) {
        (
            TransportTransferEnvelope::AcquireVerifiedPieces(req),
            TransportFamilyOutput::VerifiedPiecesAcquired(acq_out),
        ) => acq_out
            .validate_against_request(build_validate_acquisition_output_against_request_params(
                req,
                ValidateAcquisitionOutputAgainstRequestParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .map(|_| ()),
        (
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(req),
            TransportFamilyOutput::ObjectStagedForSeeding(seed_out),
        ) => seed_out
            .validate_against_request(build_validate_seed_staging_output_against_request_params(
                req,
                ValidateSeedStagingOutputAgainstRequestParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .map(|_| ()),
        (
            TransportTransferEnvelope::TranslateRootToLocator(_),
            TransportFamilyOutput::LocatorTranslated(_)
            | TransportFamilyOutput::VerifiedPiecesAcquired(_)
            | TransportFamilyOutput::ObjectStagedForSeeding(_),
        )
        | (
            TransportTransferEnvelope::AcquireVerifiedPieces(_),
            TransportFamilyOutput::LocatorTranslated(_)
            | TransportFamilyOutput::ObjectStagedForSeeding(_),
        )
        | (
            TransportTransferEnvelope::StageVerifiedObjectForSeeding(_),
            TransportFamilyOutput::LocatorTranslated(_)
            | TransportFamilyOutput::VerifiedPiecesAcquired(_),
        ) => out
            .validate_receipt(build_validate_transport_family_output_params(
                ValidateTransportFamilyOutputParamsOverrides {
                    accepted_form: Some(expected_form),
                },
            ))
            .map(|_| ()),
    }
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARATION-MALFORMED-SAMPLES-FAIL-RECEIPT
/// Contract: persisted minimal regression fixtures replayed ahead of seeded generation and shrinking malformed, out-of-bound, and request-mismatched generators all return Err(TransportDeclarationError) from validate_receipt or validate_against_request.
/// Arrange: persisted envelope and family-output regression fixture corpora, representative target/envelope/output form descriptors (including ExtentWireWidth::TwoFiftySix and CandidatePeerPolicy::ObservedUnfiltered), valid translation/acquisition/seeding requests, and FileFailurePersistence TestRunners.
/// Act: replay every persisted regression fixture before seeded runs, then execute arb_malformed_swarm_object_target_for_form, arb_malformed_transport_transfer_envelope_for_form, arb_malformed_transport_transfer_envelope, arb_malformed_transport_family_output_for_form, arb_malformed_transport_family_output, and arb_mismatched_transport_output_for_envelope.
/// Assert: both regression fixture corpora are non-empty and every fixture returns Err(TransportDeclarationError), and every seeded malformed or mismatched strategy run completes Ok(()) with 100% Err(TransportDeclarationError) refusals.
#[test]
fn persisted_regression_fixtures_and_shrinking_malformed_generators_fail_receipt_and_request_checks()
 {
    // Arrange
    let env_regressions = malformed_transport_transfer_envelope_regression_fixtures();
    let out_regressions = malformed_transport_family_output_regression_fixtures();
    let wide_sidecar_target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides {
            object_kind: Some(TransportObjectKind::HeaderSidecar),
            commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            merkle_codec_kind: Some(MerkleCodecKind::FieldFrame),
            geometry_form: Some(PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            }),
        });
    let unfiltered_acquire_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: wide_sidecar_target_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::ObservedUnfiltered,
    };
    let admitted_acquire_form = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form: wide_sidecar_target_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let seed_out_form = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form: wide_sidecar_target_form,
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        swarm_codec_kind: SwarmCodecKind::EvmAbi,
    };
    let valid_translate_req = TransportTransferEnvelope::TranslateRootToLocator(
        super::build_root_to_locator_translation_envelope(Default::default()),
    );
    let valid_acquire_req = TransportTransferEnvelope::AcquireVerifiedPieces(
        super::build_piece_acquisition_transfer_envelope(Default::default()),
    );
    let valid_seed_req = TransportTransferEnvelope::StageVerifiedObjectForSeeding(
        super::build_object_seeding_transfer_envelope(Default::default()),
    );

    // Act — replay persisted regression fixtures BEFORE seeded proptest generation
    let env_regression_results: Vec<_> = env_regressions
        .iter()
        .map(|fixture| check_envelope_receipt(fixture, fixture.form()))
        .collect();
    let out_regression_results: Vec<_> = out_regressions
        .iter()
        .map(|fixture| check_output_receipt(fixture, fixture.form()))
        .collect();

    let mut runner = seeded_persistent_runner(32, 0x61);
    let mal_target_res = run_expecting_err(
        &mut runner,
        arb_malformed_swarm_object_target_for_form(wide_sidecar_target_form),
        |bad_target| check_target_receipt(bad_target, wide_sidecar_target_form),
    );
    let mal_unfiltered_env_res = run_expecting_err(
        &mut runner,
        arb_malformed_transport_transfer_envelope_for_form(unfiltered_acquire_form),
        |bad_env| check_envelope_receipt(bad_env, unfiltered_acquire_form),
    );
    let mal_per_env_res = run_expecting_err(
        &mut runner,
        arb_malformed_transport_transfer_envelope_for_form(admitted_acquire_form),
        |bad_env| check_envelope_receipt(bad_env, admitted_acquire_form),
    );
    let mal_all_env_res = run_expecting_err(
        &mut runner,
        arb_malformed_transport_transfer_envelope(),
        |bad_env| check_envelope_receipt(bad_env, bad_env.form()),
    );
    let mal_per_out_res = run_expecting_err(
        &mut runner,
        arb_malformed_transport_family_output_for_form(seed_out_form),
        |bad_out| check_output_receipt(bad_out, seed_out_form),
    );
    let mal_all_out_res = run_expecting_err(
        &mut runner,
        arb_malformed_transport_family_output(),
        |bad_out| check_output_receipt(bad_out, bad_out.form()),
    );

    let mis_trans_res = run_expecting_err(
        &mut runner,
        arb_mismatched_transport_output_for_envelope(&valid_translate_req),
        |bad_out| validate_output_against_envelope(&valid_translate_req, bad_out),
    );
    let mis_acq_res = run_expecting_err(
        &mut runner,
        arb_mismatched_transport_output_for_envelope(&valid_acquire_req),
        |bad_out| validate_output_against_envelope(&valid_acquire_req, bad_out),
    );
    let mis_seed_res = run_expecting_err(
        &mut runner,
        arb_mismatched_transport_output_for_envelope(&valid_seed_req),
        |bad_out| validate_output_against_envelope(&valid_seed_req, bad_out),
    );

    // Assert
    assert!(!env_regression_results.is_empty());
    for res in env_regression_results {
        assert!(res.is_err());
    }
    assert!(!out_regression_results.is_empty());
    for res in out_regression_results {
        assert!(res.is_err());
    }
    assert_eq!(mal_target_res, Ok(()));
    assert_eq!(mal_unfiltered_env_res, Ok(()));
    assert_eq!(mal_per_env_res, Ok(()));
    assert_eq!(mal_all_env_res, Ok(()));
    assert_eq!(mal_per_out_res, Ok(()));
    assert_eq!(mal_all_out_res, Ok(()));
    assert_eq!(mis_trans_res, Ok(()));
    assert_eq!(mis_acq_res, Ok(()));
    assert_eq!(mis_seed_res, Ok(()));
} // persisted_regression_fixtures_and_shrinking_malformed_generators_fail_receipt_and_request_checks
