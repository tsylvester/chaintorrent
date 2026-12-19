//! Unit tests for `TransportTransferEnvelope` validation/fingerprinting and verified output products (`VerifiedPieceAcquisitionOutput`, `VerifiedSeedStagingOutput`, `TransportFamilyOutput`).

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use super::mock::build_locator_for_target;
use super::{
    ObjectSeedingTransferEnvelopeOverrides, SwarmObjectIdentity, SwarmObjectTargetOverrides,
    TransportDeclarationError, TransportFamilyOutput, TransportFamilyOutputView,
    TransportFingerprintParamsOverrides, TransportObjectKind, TransportObjectTargetFormOverrides,
    TransportOperationKind, TransportTransferEnvelope, TransportTransferEnvelopeView,
    TransportVerifiedOutputForm, ValidateAcquisitionOutputAgainstRequestParamsOverrides,
    ValidateSeedStagingOutputAgainstRequestParamsOverrides,
    ValidateTransportFamilyOutputParamsOverrides, ValidateTransportTransferEnvelopeParamsOverrides,
    ValidateVerifiedPieceAcquisitionOutputParamsOverrides,
    ValidateVerifiedSeedStagingOutputParamsOverrides, VerifiedPieceAcquisitionOutput,
    VerifiedPieceAcquisitionOutputConstructorParamsOverrides,
    VerifiedPieceAcquisitionOutputOverrides, VerifiedPieceBatchPayload, VerifiedSeedStagingOutput,
    VerifiedSeedStagingOutputConstructorParamsOverrides, VerifiedSeedStagingOutputOverrides,
    VerifiedTransportPieceOverrides, build_object_seeding_transfer_envelope,
    build_piece_acquisition_transfer_envelope, build_root_to_locator_translation_envelope,
    build_swarm_object_target, build_transport_fingerprint_params,
    build_transport_locator_translation_product, build_transport_object_target_form,
    build_validate_acquisition_output_against_request_params,
    build_validate_seed_staging_output_against_request_params,
    build_validate_transport_family_output_params,
    build_validate_transport_transfer_envelope_params,
    build_validate_verified_piece_acquisition_output_params,
    build_validate_verified_seed_staging_output_params, build_verified_piece_acquisition_output,
    build_verified_piece_acquisition_output_constructor_params, build_verified_seed_staging_output,
    build_verified_seed_staging_output_constructor_params, build_verified_transport_piece,
};

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-UNIFIED-ENVELOPE-VALIDATE-MISMATCH, BRANCH-UNIFIED-ENVELOPE-VALIDATE-DELEGATE, BRANCH-ENVELOPE-FINGERPRINT-SECRET-ERROR, BRANCH-ENVELOPE-FINGERPRINT-PRIMITIVE-OR-SUCCESS@v2
/// Contract: TransportTransferEnvelope checks accepted_form, delegates receipt validation across all three arms, and computes deterministic domain-separated KMAC256 InputFingerprints propagating SecretWrapperError and IdempotencyPrimitiveError intact.
/// Arrange: TranslateRootToLocator, AcquireVerifiedPieces, and StageVerifiedObjectForSeeding unified envelopes, a 32-byte SecretWrapper, an empty digest key, and a valid 32-byte digest key.
/// Act: invoke form, operation_kind, target, validate_receipt, and compute_envelope_fingerprint across valid and invalid keys with and without secret_context.
/// Assert: mismatched accepted_form returns Err(TransferEnvelopeFormMismatch), all three arms validate cleanly, empty key with secret downcasts to SecretWrapperError, empty key without secret downcasts to IdempotencyPrimitiveError, and valid fingerprints are deterministic and domain-sensitive to envelope and secret variations.
#[test]
fn unified_transfer_envelope_validates_form_delegates_receipts_and_computes_secret_safe_fingerprints()
 {
    // Arrange
    let env_translate = TransportTransferEnvelope::TranslateRootToLocator(
        build_root_to_locator_translation_envelope(Default::default()),
    );
    let env_acquire = TransportTransferEnvelope::AcquireVerifiedPieces(
        build_piece_acquisition_transfer_envelope(Default::default()),
    );
    let env_seed = TransportTransferEnvelope::StageVerifiedObjectForSeeding(
        build_object_seeding_transfer_envelope(Default::default()),
    );
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x11_u8; 32]),
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x22_u8; 32]),
    });
    let valid_key = b"transport-envelope-kmac256-prf-key";

    // Act
    let mismatch_res =
        env_translate.validate_receipt(build_validate_transport_transfer_envelope_params(
            ValidateTransportTransferEnvelopeParamsOverrides {
                accepted_form: Some(env_acquire.form()),
            },
        ));
    let view_translate = env_translate
        .validate_receipt(build_validate_transport_transfer_envelope_params(
            ValidateTransportTransferEnvelopeParamsOverrides {
                accepted_form: Some(env_translate.form()),
            },
        ))
        .expect("translation transfer envelope validates cleanly");
    let view_acquire = env_acquire
        .validate_receipt(build_validate_transport_transfer_envelope_params(
            ValidateTransportTransferEnvelopeParamsOverrides {
                accepted_form: Some(env_acquire.form()),
            },
        ))
        .expect("acquisition transfer envelope validates cleanly");
    let view_seed = env_seed
        .validate_receipt(build_validate_transport_transfer_envelope_params(
            ValidateTransportTransferEnvelopeParamsOverrides {
                accepted_form: Some(env_seed.form()),
            },
        ))
        .expect("seeding transfer envelope validates cleanly");

    let secret_err = env_translate
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            b"",
            Some(&secret_a),
            TransportFingerprintParamsOverrides,
        ))
        .expect_err("empty digest key with secret context refuses fingerprinting");
    let primitive_err = env_translate
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            b"",
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect_err("empty digest key without secret context refuses fingerprinting");
    let fp_public_1 = env_translate
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("valid public envelope fingerprint succeeds");
    let fp_public_2 = env_translate
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("repeated valid public envelope fingerprint succeeds");
    let fp_acquire = env_acquire
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("acquisition envelope fingerprint succeeds");
    let fp_seed_secret_a = env_seed
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            Some(&secret_a),
            TransportFingerprintParamsOverrides,
        ))
        .expect("secret-bound seeding fingerprint A succeeds");
    let fp_seed_secret_b = env_seed
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            Some(&secret_b),
            TransportFingerprintParamsOverrides,
        ))
        .expect("secret-bound seeding fingerprint B succeeds");

    // Assert
    assert_eq!(
        mismatch_res,
        Err(TransportDeclarationError::TransferEnvelopeFormMismatch {
            expected_form: env_acquire.form(),
            actual_form: env_translate.form(),
        })
    );
    assert_eq!(
        env_translate.operation_kind(),
        TransportOperationKind::TranslateRootToLocator
    );
    assert_eq!(
        env_acquire.operation_kind(),
        TransportOperationKind::AcquireVerifiedPieces
    );
    assert_eq!(
        env_seed.operation_kind(),
        TransportOperationKind::StageVerifiedObjectForSeeding
    );
    assert_eq!(env_translate.target().piece_count(), 2);
    assert!(matches!(
        view_translate,
        TransportTransferEnvelopeView::TranslateRootToLocator(_)
    ));
    assert!(matches!(
        view_acquire,
        TransportTransferEnvelopeView::AcquireVerifiedPieces(_)
    ));
    assert!(matches!(
        view_seed,
        TransportTransferEnvelopeView::StageVerifiedObjectForSeeding(_)
    ));
    assert_eq!(
        secret_err,
        TransportDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        secret_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        primitive_err,
        TransportDeclarationError::IdempotencyPrimitives(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        )
    );
    assert_eq!(
        primitive_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::EmptyFingerprintDigestKey)
    );
    assert_eq!(fp_public_1, fp_public_2);
    assert_ne!(fp_public_1, fp_acquire);
    assert_ne!(fp_seed_secret_a, fp_seed_secret_b);
} // unified_transfer_envelope_validates_form_delegates_receipts_and_computes_secret_safe_fingerprints

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-ACQUISITION-OUTPUT-REFUSAL, BRANCH-ACQUISITION-OUTPUT-VALID
/// Contract: VerifiedPieceAcquisitionOutput enforces VerifiedPieceBatch form, locator binding, remaining_unfetched_piece_count bounds, and exact request target, active_locator membership, and delivered PieceAcquisitionSelection matching.
/// Arrange: valid request and acquisition output alongside wrong-form, wrong-target-bound active_locator, excessive remaining_unfetched_piece_count, wrong-target output, unrequested active_locator, and wrong-piece-index output.
/// Act: invoke VerifiedPieceAcquisitionOutput::try_new, validate_receipt, and validate_against_request.
/// Assert: each refusal returns its exact TransportDeclarationError and valid output passes both validate_receipt and validate_against_request.
#[test]
fn verified_piece_acquisition_output_enforces_receipt_bounds_and_request_selection_matching() {
    // Arrange
    let request = build_piece_acquisition_transfer_envelope(Default::default());
    let valid_out = build_verified_piece_acquisition_output(Default::default());
    let wrong_out_form = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form: valid_out.target().form(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let wrong_binding_loc = build_locator_for_target(
        &build_swarm_object_target(SwarmObjectTargetOverrides {
            identity: Some(SwarmObjectIdentity::DeploymentCiphertext {
                deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x99_u8; 64]),
                    })),
                    ..Default::default()
                }),
            }),
            ..Default::default()
        }),
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x76,
    );
    let other_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::RootScopedCiphertext),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let other_target_output =
        build_verified_piece_acquisition_output(VerifiedPieceAcquisitionOutputOverrides {
            target: Some(other_target),
            ..Default::default()
        });
    let unrequested_locator = build_locator_for_target(
        request.target(),
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x77,
    );
    let unrequested_loc_output =
        build_verified_piece_acquisition_output(VerifiedPieceAcquisitionOutputOverrides {
            target: Some(request.target().clone()),
            active_locator: Some(unrequested_locator),
            ..Default::default()
        });
    let piece_one = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(request.target().form()),
        target: Some(request.target().clone()),
        piece_index: Some(build_piece_index(PieceIndexConstructorParamsOverrides {
            index: Some(1),
        })),
        verified_slices: None,
    });
    let wrong_selection_output =
        build_verified_piece_acquisition_output(VerifiedPieceAcquisitionOutputOverrides {
            target: Some(request.target().clone()),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece_one],
            }),
            ..Default::default()
        });

    // Act
    let wrong_form_try = VerifiedPieceAcquisitionOutput::try_new(
        build_verified_piece_acquisition_output_constructor_params(
            VerifiedPieceAcquisitionOutputConstructorParamsOverrides {
                form: Some(wrong_out_form),
                target: Some(valid_out.target().clone()),
                ..Default::default()
            },
        ),
    );
    let wrong_form_val =
        valid_out.validate_receipt(build_validate_verified_piece_acquisition_output_params(
            ValidateVerifiedPieceAcquisitionOutputParamsOverrides {
                accepted_form: Some(wrong_out_form),
            },
        ));
    let binding_err = VerifiedPieceAcquisitionOutput::try_new(
        build_verified_piece_acquisition_output_constructor_params(
            VerifiedPieceAcquisitionOutputConstructorParamsOverrides {
                active_locator: Some(wrong_binding_loc),
                ..Default::default()
            },
        ),
    );
    let bad_remaining = VerifiedPieceAcquisitionOutput::try_new(
        build_verified_piece_acquisition_output_constructor_params(
            VerifiedPieceAcquisitionOutputConstructorParamsOverrides {
                remaining_unfetched_piece_count: Some(5),
                ..Default::default()
            },
        ),
    );
    let target_mismatch = other_target_output.validate_against_request(
        build_validate_acquisition_output_against_request_params(
            &request,
            ValidateAcquisitionOutputAgainstRequestParamsOverrides {
                accepted_form: Some(other_target_output.form()),
            },
        ),
    );
    let absent_loc_res = unrequested_loc_output.validate_against_request(
        build_validate_acquisition_output_against_request_params(&request, Default::default()),
    );
    let wrong_sel_res = wrong_selection_output.validate_against_request(
        build_validate_acquisition_output_against_request_params(&request, Default::default()),
    );
    let valid_against_req = valid_out
        .validate_against_request(build_validate_acquisition_output_against_request_params(
            &request,
            Default::default(),
        ))
        .expect("matching acquisition output validates against request");

    // Assert
    assert_eq!(
        wrong_form_try,
        Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: valid_out.form(),
            actual_form: wrong_out_form,
        })
    );
    assert_eq!(
        wrong_form_val,
        Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: wrong_out_form,
            actual_form: valid_out.form(),
        })
    );
    assert_eq!(
        binding_err,
        Err(TransportDeclarationError::LocatorTargetBindingDisagreement)
    );
    assert_eq!(
        bad_remaining,
        Err(
            TransportDeclarationError::RemainingUnfetchedPieceCountInvalid {
                piece_count: 2,
                delivered_count: 1,
                reported_remaining: 5,
            }
        )
    );
    assert_eq!(
        target_mismatch,
        Err(TransportDeclarationError::OutputTargetMismatch)
    );
    assert_eq!(
        absent_loc_res,
        Err(TransportDeclarationError::ActiveLocatorAbsentFromRequest)
    );
    assert_eq!(
        wrong_sel_res,
        Err(TransportDeclarationError::DeliveredPiecesDoNotMatchRequestedSelection)
    );
    assert_eq!(valid_against_req.remaining_unfetched_piece_count, 1);
} // verified_piece_acquisition_output_enforces_receipt_bounds_and_request_selection_matching

/// Covers: SW-01@v3, SW-06@v2, BRANCH-SEED-STAGING-OUTPUT-REFUSAL, BRANCH-SEED-STAGING-OUTPUT-VALID, BRANCH-FAMILY-OUTPUT-VALIDATE
/// Contract: VerifiedSeedStagingOutput enforces StagedSeedReceipt form, locator bounds, staged_piece_count <= piece_count, complete_object_staged consistency, and request relation checks, and TransportFamilyOutput validates and delegates all three output arms.
/// Arrange: valid seeding request (2 pieces) and valid outputs alongside wrong-form, empty registered_locators, staged_piece_count > piece_count, inconsistent complete_object_staged flag, mismatched registered_locators, staged_piece_count < delivered, and all three TransportFamilyOutput arms.
/// Act: invoke VerifiedSeedStagingOutput::try_new, validate_receipt, validate_against_request, and TransportFamilyOutput::validate_receipt.
/// Assert: each invalid seed-staging or family-output case returns its exact TransportDeclarationError and all three TransportFamilyOutput variants project matching TransportFamilyOutputView arms.
#[test]
fn verified_seed_staging_output_and_family_output_enforce_progress_invariants_and_receipt_delegation()
 {
    // Arrange
    let request =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides::default());
    let valid_seed_out = build_verified_seed_staging_output(Default::default());
    let wrong_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form: valid_seed_out.target().form(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let other_loc = build_locator_for_target(
        request.target(),
        SwarmLocatorKind::BitTorrentV1,
        SwarmCodecKind::FieldFrame,
        0x81,
    );
    let mismatched_loc_out =
        build_verified_seed_staging_output(VerifiedSeedStagingOutputOverrides {
            target: Some(request.target().clone()),
            registered_locators: Some(vec![other_loc]),
            ..Default::default()
        });
    let below_delivered_out =
        build_verified_seed_staging_output(VerifiedSeedStagingOutputOverrides {
            target: Some(request.target().clone()),
            registered_locators: Some(request.locators().to_vec()),
            staged_piece_count: Some(1),
            complete_object_staged: Some(false),
            ..Default::default()
        });

    let fam_translate = TransportFamilyOutput::LocatorTranslated(
        build_transport_locator_translation_product(Default::default()),
    );
    let fam_acquire = TransportFamilyOutput::VerifiedPiecesAcquired(
        build_verified_piece_acquisition_output(Default::default()),
    );
    let fam_seed = TransportFamilyOutput::ObjectStagedForSeeding(valid_seed_out.clone());

    // Act
    let wrong_form_res =
        VerifiedSeedStagingOutput::try_new(build_verified_seed_staging_output_constructor_params(
            VerifiedSeedStagingOutputConstructorParamsOverrides {
                form: Some(wrong_form),
                target: Some(valid_seed_out.target().clone()),
                ..Default::default()
            },
        ));
    let empty_loc_res =
        VerifiedSeedStagingOutput::try_new(build_verified_seed_staging_output_constructor_params(
            VerifiedSeedStagingOutputConstructorParamsOverrides {
                registered_locators: Some(Vec::new()),
                ..Default::default()
            },
        ));
    let over_staged_res =
        VerifiedSeedStagingOutput::try_new(build_verified_seed_staging_output_constructor_params(
            VerifiedSeedStagingOutputConstructorParamsOverrides {
                staged_piece_count: Some(3),
                complete_object_staged: Some(false),
                ..Default::default()
            },
        ));
    let bad_flag_res =
        VerifiedSeedStagingOutput::try_new(build_verified_seed_staging_output_constructor_params(
            VerifiedSeedStagingOutputConstructorParamsOverrides {
                staged_piece_count: Some(1),
                complete_object_staged: Some(true),
                ..Default::default()
            },
        ));
    let val_mismatch_res =
        valid_seed_out.validate_receipt(build_validate_verified_seed_staging_output_params(
            ValidateVerifiedSeedStagingOutputParamsOverrides {
                accepted_form: Some(wrong_form),
            },
        ));
    let reg_loc_mismatch = mismatched_loc_out.validate_against_request(
        build_validate_seed_staging_output_against_request_params(&request, Default::default()),
    );
    let below_delivered_res = below_delivered_out.validate_against_request(
        build_validate_seed_staging_output_against_request_params(
            &request,
            ValidateSeedStagingOutputAgainstRequestParamsOverrides::default(),
        ),
    );
    let valid_seed_req_view = valid_seed_out
        .validate_against_request(build_validate_seed_staging_output_against_request_params(
            &request,
            Default::default(),
        ))
        .expect("matching seed staging output validates against request");

    let fam_mismatch =
        fam_translate.validate_receipt(build_validate_transport_family_output_params(
            ValidateTransportFamilyOutputParamsOverrides {
                accepted_form: Some(fam_acquire.form()),
            },
        ));
    let fam_trans_view = fam_translate
        .validate_receipt(build_validate_transport_family_output_params(
            ValidateTransportFamilyOutputParamsOverrides {
                accepted_form: Some(fam_translate.form()),
            },
        ))
        .expect("translated locator family output validates cleanly");
    let fam_acq_view = fam_acquire
        .validate_receipt(build_validate_transport_family_output_params(
            ValidateTransportFamilyOutputParamsOverrides {
                accepted_form: Some(fam_acquire.form()),
            },
        ))
        .expect("verified piece batch family output validates cleanly");
    let fam_seed_view = fam_seed
        .validate_receipt(build_validate_transport_family_output_params(
            ValidateTransportFamilyOutputParamsOverrides {
                accepted_form: Some(fam_seed.form()),
            },
        ))
        .expect("seed staging family output validates cleanly");

    // Assert
    assert_eq!(
        wrong_form_res,
        Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: valid_seed_out.form(),
            actual_form: wrong_form,
        })
    );
    assert_eq!(
        empty_loc_res,
        Err(TransportDeclarationError::EmptyLocatorSet)
    );
    assert_eq!(
        over_staged_res,
        Err(
            TransportDeclarationError::StagedPieceCountExceedsObjectPieceCount {
                piece_count: 2,
                staged_piece_count: 3,
            }
        )
    );
    assert_eq!(
        bad_flag_res,
        Err(
            TransportDeclarationError::CompleteObjectStagedFlagInconsistent {
                piece_count: 2,
                staged_piece_count: 1,
                complete_object_staged: true,
            }
        )
    );
    assert_eq!(
        val_mismatch_res,
        Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: wrong_form,
            actual_form: valid_seed_out.form(),
        })
    );
    assert_eq!(
        reg_loc_mismatch,
        Err(TransportDeclarationError::RegisteredLocatorsMismatch)
    );
    assert_eq!(
        below_delivered_res,
        Err(TransportDeclarationError::StagedPieceCountBelowDelivered {
            staged_piece_count: 1,
            delivered_piece_count: 2,
        })
    );
    assert!(valid_seed_req_view.complete_object_staged);
    assert_eq!(valid_seed_out.staged_piece_count(), 2);
    assert!(valid_seed_out.complete_object_staged());
    assert_eq!(
        fam_mismatch,
        Err(TransportDeclarationError::VerifiedOutputFormMismatch {
            expected_form: fam_acquire.form(),
            actual_form: fam_translate.form(),
        })
    );
    assert_eq!(
        fam_translate.operation_kind(),
        TransportOperationKind::TranslateRootToLocator
    );
    assert_eq!(
        fam_acquire.operation_kind(),
        TransportOperationKind::AcquireVerifiedPieces
    );
    assert_eq!(
        fam_seed.operation_kind(),
        TransportOperationKind::StageVerifiedObjectForSeeding
    );
    assert!(matches!(
        fam_trans_view,
        TransportFamilyOutputView::LocatorTranslated(_)
    ));
    assert!(matches!(
        fam_acq_view,
        TransportFamilyOutputView::VerifiedPiecesAcquired(_)
    ));
    assert!(matches!(
        fam_seed_view,
        TransportFamilyOutputView::ObjectStagedForSeeding(_)
    ));
} // verified_seed_staging_output_and_family_output_enforce_progress_invariants_and_receipt_delegation
