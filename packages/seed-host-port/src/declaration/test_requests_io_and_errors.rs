//! Unit tests for operation requests, `SeedHostInput`, `SeedHostInvocationEnvelope`, fingerprinting, deduplication identity derivation, `SeedHostOutput`, error formatting/sources, and malformed-encoding regression replay.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParamsOverrides, IdempotencyPrimitiveError, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_child_idempotency_key_params,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParamsOverrides, DeploymentIdentityError, arb_malformed_deployment_id,
    build_deployment_id, build_deployment_id_receipt_params,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParamsOverrides, MerkleCodecKind,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleObjectRole, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProductConstructorParamsOverrides,
    arb_malformed_merkle_root_product, build_decode_merkle_root_params,
    build_merkle_custody_challenge_product, build_merkle_root_product,
    build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, DecodePieceGeometryReceiptParamsOverrides, ExtentWireWidth, PieceGeometryForm,
    build_decode_piece_geometry_receipt_params, malformed_piece_geometry_regression_fixtures,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product,
};

use super::{
    MAX_PIN_VERIFIED_SLICES, SEED_HOST_DEDUP_CUSTOMIZATION, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParamsOverrides, SeedHostDeclarationError,
    SeedHostDeduplicationParamsOverrides, SeedHostEvictVoluntaryRequest,
    SeedHostEvictVoluntaryRequestConstructorParamsOverrides,
    SeedHostEvictVoluntaryRequestOverrides, SeedHostFingerprintParamsOverrides, SeedHostInput,
    SeedHostInputConstructorParamsOverrides, SeedHostInputOverrides, SeedHostInputSlot,
    SeedHostInspectArchiveRequest, SeedHostInspectArchiveRequestConstructorParamsOverrides,
    SeedHostInvocationEnvelope, SeedHostInvocationEnvelopeOverrides,
    SeedHostMoveRecoveryErrorOverrides, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParamsOverrides, SeedHostPinCustodyRequestOverrides,
    SeedHostSettlementRequest, SeedHostSettlementRequestConstructorParamsOverrides,
    SeedHostSingleUseTicketOverrides, SeedHostUpdatePolicyRequest,
    SeedHostUpdatePolicyRequestConstructorParamsOverrides, SeedHostUpdatePolicyRequestOverrides,
    build_seed_host_challenge_custody_request,
    build_seed_host_challenge_custody_request_constructor_params,
    build_seed_host_deduplication_params, build_seed_host_evict_voluntary_request,
    build_seed_host_evict_voluntary_request_constructor_params, build_seed_host_fingerprint_params,
    build_seed_host_input, build_seed_host_input_constructor_params,
    build_seed_host_inspect_archive_request_constructor_params,
    build_seed_host_invocation_envelope, build_seed_host_move_recovery_error,
    build_seed_host_pin_custody_request, build_seed_host_pin_custody_request_constructor_params,
    build_seed_host_settlement_request, build_seed_host_settlement_request_constructor_params,
    build_seed_host_single_use_ticket, build_seed_host_update_policy_request,
    build_seed_host_update_policy_request_constructor_params,
};

/// Covers: SW-03@v2, SW-05, SW-07, BRANCH-PIN-OR-UPDATE-REQUEST-REFUSED-WITH-TICKET-RECOVERY@v2, BRANCH-EVICT-REQUEST-REFUSED-OR-ADMITTED, BRANCH-SETTLEMENT-CHALLENGE-AND-ARCHIVE-REQUESTS, BRANCH-PIN-AND-UPDATE-REQUESTS-VALID@v2
/// Contract: all six operation request constructors enforce role, proof/slice/locator bounds, deployment exclusivity, challenge Request-only form, and settlement operation invariants while recovering single-use tickets intact on pre-effect refusal.
/// Arrange: invalid PinCustody (missing outboard+slices, >256 slices, duplicate deployment+ticket, each with a handed ticket), invalid UpdateHoldingPolicy (piece_geometry on Sidecar with ticket), invalid EvictVoluntary (ClaimSet root with ticket), invalid Settlement/Challenge/InspectArchive requests, and valid PinCustody/UpdatePolicy/EvictVoluntary/Settlement/Challenge/InspectArchive requests.
/// Act: invoke try_new on all request configurations and extract unconsumed tickets from refused move-recovery errors.
/// Assert: every move-recoverable refusal equals its expected SeedHostMoveRecoveryError, exposes Some(&reason) via Error::source, and recovers the handed SeedHostSingleUseTicket, while non-ticket refusals return their exact SeedHostDeclarationError and valid requests expose their fields.
#[test]
fn operation_requests_enforce_invariants_and_recover_single_use_tickets() {
    // Arrange
    let no_proof_pin = build_seed_host_pin_custody_request_constructor_params(
        SeedHostPinCustodyRequestConstructorParamsOverrides {
            outboard: Some(None),
            verified_slices: Some(Vec::new()),
            single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )]),
            ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
        },
    );
    let slice_sample =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: None,
        });
    let too_many_slices = build_seed_host_pin_custody_request_constructor_params(
        SeedHostPinCustodyRequestConstructorParamsOverrides {
            verified_slices: Some(vec![slice_sample; MAX_PIN_VERIFIED_SLICES + 1]),
            single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
        },
    );
    let dup_dep_pin = build_seed_host_pin_custody_request_constructor_params(
        SeedHostPinCustodyRequestConstructorParamsOverrides {
            deployment_id: Some(Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))),
            single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
        },
    );
    let bad_update = build_seed_host_update_policy_request_constructor_params(
        SeedHostUpdatePolicyRequestConstructorParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            piece_geometry: Some(Some(
                protocol_products::piece_geometry::build_piece_geometry_product(
                    protocol_products::piece_geometry::PieceGeometryProductOverrides::default(),
                ),
            )),
            single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..SeedHostUpdatePolicyRequestConstructorParamsOverrides::default()
        },
    );
    let bad_evict = build_seed_host_evict_voluntary_request_constructor_params(
        SeedHostEvictVoluntaryRequestConstructorParamsOverrides {
            target_root: Some(Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::ClaimSet {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            ))),
            single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        },
    );
    let bad_settlement = build_seed_host_settlement_request_constructor_params(
        SeedHostSettlementRequestConstructorParamsOverrides {
            operation: Some(SeedHostOperationKind::PinCustody),
            ..SeedHostSettlementRequestConstructorParamsOverrides::default()
        },
    );
    let bad_challenge = build_seed_host_challenge_custody_request_constructor_params(
        SeedHostChallengeCustodyRequestConstructorParamsOverrides {
            challenge_request: Some(build_merkle_custody_challenge_product(
                MerkleCustodyChallengeProductConstructorParamsOverrides {
                    form: Some(MerkleCustodyChallengeForm::AuditPacket {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )),
            ..SeedHostChallengeCustodyRequestConstructorParamsOverrides::default()
        },
    );
    let bad_archive = build_seed_host_inspect_archive_request_constructor_params(
        SeedHostInspectArchiveRequestConstructorParamsOverrides {
            object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
            target_root: Some(Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            ))),
            ..SeedHostInspectArchiveRequestConstructorParamsOverrides::default()
        },
    );

    // Act
    let pin_err = SeedHostPinCustodyRequest::try_new(no_proof_pin)
        .expect_err("PinCustody without outboard or slices must refuse");
    let slices_err = SeedHostPinCustodyRequest::try_new(too_many_slices)
        .expect_err("PinCustody exceeding MAX_PIN_VERIFIED_SLICES must refuse");
    let dup_err = SeedHostPinCustodyRequest::try_new(dup_dep_pin)
        .expect_err("PinCustody with duplicate deployment slots must refuse");
    let update_err = SeedHostUpdatePolicyRequest::try_new(bad_update)
        .expect_err("Sidecar UpdateHoldingPolicy carrying PieceGeometry must refuse");
    let evict_err = SeedHostEvictVoluntaryRequest::try_new(bad_evict)
        .expect_err("ClaimSet EvictVoluntary target_root must refuse");
    let valid_evict = SeedHostEvictVoluntaryRequest::try_new(
        build_seed_host_evict_voluntary_request_constructor_params(
            SeedHostEvictVoluntaryRequestConstructorParamsOverrides {
                target_root: Some(None),
                single_use_ticket: Some(None),
            },
        ),
    )
    .expect("LRU EvictVoluntary with None target_root succeeds");
    let valid_pin =
        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides::default());
    let valid_update =
        build_seed_host_update_policy_request(SeedHostUpdatePolicyRequestOverrides::default());
    let valid_settlement = build_seed_host_settlement_request(Default::default());
    let valid_challenge = build_seed_host_challenge_custody_request(Default::default());
    let valid_archive = SeedHostInspectArchiveRequest::try_new(
        build_seed_host_inspect_archive_request_constructor_params(Default::default()),
    )
    .expect("default InspectArchive succeeds");

    // Assert
    let move_refusal_reasons = [
        (
            "no_proof_pin",
            pin_err,
            SeedHostDeclarationError::MissingOutboardAndVerifiedSlices,
        ),
        (
            "too_many_slices",
            slices_err,
            SeedHostDeclarationError::VerifiedSliceCountExceedsMaximum {
                actual_count: MAX_PIN_VERIFIED_SLICES + 1,
                max_count: MAX_PIN_VERIFIED_SLICES,
            },
        ),
        (
            "dup_dep_pin",
            dup_err,
            SeedHostDeclarationError::ConflictingDeploymentIdAndSingleUseAllocationSlots,
        ),
        (
            "bad_update",
            update_err,
            SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                operation: SeedHostOperationKind::UpdateHoldingPolicy,
                slot: SeedHostInputSlot::PieceGeometry,
            },
        ),
        (
            "bad_evict",
            evict_err,
            SeedHostDeclarationError::ForbiddenMerkleObjectRole {
                role: MerkleObjectRole::ClaimSet,
            },
        ),
    ];
    for (case_name, actual_err, expected_reason) in move_refusal_reasons {
        let expected_err =
            build_seed_host_move_recovery_error(SeedHostMoveRecoveryErrorOverrides {
                reason: Some(expected_reason.clone()),
                unconsumed_ticket: None,
            });
        let expected_ticket =
            build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
        assert_eq!(actual_err, expected_err, "{case_name}");
        assert_eq!(
            actual_err
                .source()
                .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
            Some(&expected_reason),
            "{case_name}"
        );
        assert_eq!(
            actual_err.into_unconsumed_ticket(),
            Some(expected_ticket),
            "{case_name}"
        );
    }
    assert_eq!(
        SeedHostSettlementRequest::try_new(bad_settlement),
        Err(SeedHostDeclarationError::InvalidSettlementOperation {
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert_eq!(
        SeedHostChallengeCustodyRequest::try_new(bad_challenge),
        Err(SeedHostDeclarationError::ChallengeRequestSlotCarriesAuditPacketForm)
    );
    assert_eq!(
        SeedHostInspectArchiveRequest::try_new(bad_archive),
        Err(SeedHostDeclarationError::ObjectRoleMismatch {
            expected_role: SeedHostObjectRole::Ciphertext,
            actual_role: SeedHostObjectRole::Sidecar,
        })
    );
    assert!(valid_evict.target_root().is_none());
    assert_eq!(valid_pin.object_role(), SeedHostObjectRole::Ciphertext);
    assert_eq!(valid_update.object_role(), SeedHostObjectRole::Ciphertext);
    assert_eq!(
        valid_settlement.operation(),
        SeedHostOperationKind::FinalizeCustody
    );
    assert_eq!(valid_challenge.locators().len(), 1);
    assert!(valid_archive.target_root().is_none());
} // operation_requests_enforce_invariants_and_recover_single_use_tickets

/// Covers: SW-03@v2, SW-07, BRANCH-INPUT-CONSTRUCTION-PROJECTION-AND-RECOVERY, BRANCH-INPUT-FINGERPRINT-REFUSAL, BRANCH-INPUT-FINGERPRINT-SUCCESS@v2, BRANCH-INPUT-DEDUPLICATION-IDENTITY
/// Contract: SeedHostInput and SeedHostInvocationEnvelope project descriptor-only forms, extract single-use tickets on Fresh, compute deterministic chunk-reduced KMAC256 fingerprints, refuse invalid keys or malformed product wrappers, and derive non-zero 64-byte child deduplication identities.
/// Arrange: Fresh PinCustody SeedHostInput carrying a single-use ticket, ResumeByKey envelope, valid and empty-key fingerprint params, SagaRun vs StageExecution stage keys, and malformed protocol-products wrappers from regression fixtures and proptest generators.
/// Act: inspect operation_kind/input_form/is_resume_by_key, compute_input_fingerprint, derive_deduplication_identity, and extract tickets.
/// Assert: Fresh reports false on is_resume_by_key and recovers the ticket, ResumeByKey reports true and None ticket, identical inputs produce equal fingerprints while distinct keys diverge, empty digest_key or malformed wrappers return typed refusals, and derive_deduplication_identity matches StageIdempotencyKey::derive_child.
#[test]
fn input_envelope_fingerprinting_deduplication_and_malformed_product_refusals_hold() {
    // Arrange
    let exec_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let saga_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let alt_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_999_000),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let expected_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let pin_with_ticket = build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
        single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
        locators: Some(vec![build_swarm_locator_product(
            SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                }),
                view: None,
            },
        )]),
        ..SeedHostPinCustodyRequestOverrides::default()
    });
    let fresh_input = SeedHostInput::try_new(build_seed_host_input_constructor_params(
        SeedHostInputConstructorParamsOverrides {
            payload: Some(SeedHostOperationPayload::PinCustody(pin_with_ticket)),
        },
    ))
    .expect("PinCustody input construction succeeds");
    let ticket_only_input = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::EvictVoluntary(
            build_seed_host_evict_voluntary_request(SeedHostEvictVoluntaryRequestOverrides {
                single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                    SeedHostSingleUseTicketOverrides::default(),
                ))),
                ..SeedHostEvictVoluntaryRequestOverrides::default()
            }),
        )),
    });
    let resume_env = build_seed_host_invocation_envelope(SeedHostInvocationEnvelopeOverrides {
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
    });
    let valid_fp_params = build_seed_host_fingerprint_params(
        &exec_stage_key,
        &secret,
        SeedHostFingerprintParamsOverrides::default(),
    );
    let alt_fp_params = build_seed_host_fingerprint_params(
        &alt_stage_key,
        &secret,
        SeedHostFingerprintParamsOverrides::default(),
    );
    let empty_key_fp_params = build_seed_host_fingerprint_params(
        &exec_stage_key,
        &secret,
        SeedHostFingerprintParamsOverrides {
            digest_key: Some(b""),
        },
    );

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x91_u8; 32]),
    );
    let malformed_root = arb_malformed_merkle_root_product(MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    })
    .new_tree(&mut runner)
    .expect("malformed MerkleRootProduct value tree")
    .current();
    let root_decode_receipt_params =
        build_decode_merkle_root_params(DecodeMerkleRootParamsOverrides {
            accepted_form: Some(malformed_root.form()),
        });
    let expected_bad_root_err = SeedHostDeclarationError::MerkleCommitment(
        malformed_root
            .decode_receipt(root_decode_receipt_params)
            .expect_err("malformed MerkleRootProduct refuses receipt decode"),
    );
    let malformed_root_input = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::Settlement(
            build_seed_host_settlement_request(super::SeedHostSettlementRequestOverrides {
                target_root: Some(malformed_root),
                ..Default::default()
            }),
        )),
    });
    let malformed_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
        .expect("malformed DeploymentId value tree")
        .current();
    let dep_decode_receipt_params =
        build_deployment_id_receipt_params(DeploymentIdReceiptParamsOverrides {
            accepted_form: Some(malformed_dep.form_descriptor()),
        });
    let expected_bad_dep_err = SeedHostDeclarationError::DeploymentIdentity(
        malformed_dep
            .decode_receipt(dep_decode_receipt_params)
            .expect_err("malformed DeploymentId refuses receipt decode"),
    );
    let malformed_dep_input = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::InspectArchive(
            super::build_seed_host_inspect_archive_request(
                super::SeedHostInspectArchiveRequestOverrides {
                    deployment_id: Some(Some(malformed_dep)),
                    ..Default::default()
                },
            ),
        )),
    });
    let geom_regressions =
        malformed_piece_geometry_regression_fixtures(PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        });

    // Act
    let fp1 = fresh_input
        .compute_input_fingerprint(valid_fp_params)
        .expect("valid fingerprint computation succeeds");
    let fp2 = fresh_input
        .compute_input_fingerprint(valid_fp_params)
        .expect("repeated fingerprint matches");
    let fp_alt = fresh_input
        .compute_input_fingerprint(alt_fp_params)
        .expect("alternate stage key fingerprint succeeds");
    let empty_key_err = fresh_input
        .compute_input_fingerprint(empty_key_fp_params)
        .expect_err("empty digest key refuses chunk fingerprint");
    let empty_key_ticket_err = ticket_only_input
        .compute_input_fingerprint(empty_key_fp_params)
        .expect_err("empty digest key refuses ticket keyed digest");
    let bad_root_fp_err = malformed_root_input
        .compute_input_fingerprint(valid_fp_params)
        .expect_err("malformed MerkleRootProduct refuses fingerprint");
    let bad_dep_fp_err = malformed_dep_input
        .compute_input_fingerprint(valid_fp_params)
        .expect_err("malformed DeploymentId refuses fingerprint");
    let dedup = fresh_input
        .derive_deduplication_identity(build_seed_host_deduplication_params(
            &exec_stage_key,
            SeedHostDeduplicationParamsOverrides,
        ))
        .expect("deduplication identity derivation succeeds");
    let saga_dedup = fresh_input
        .derive_deduplication_identity(build_seed_host_deduplication_params(
            &saga_stage_key,
            SeedHostDeduplicationParamsOverrides,
        ))
        .expect("SagaRun deduplication identity derivation succeeds");
    let expected_child_key_params =
        build_child_idempotency_key_params(ChildIdempotencyKeyParamsOverrides {
            child_scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
            child_identity_label: Some(SEED_HOST_DEDUP_CUSTOMIZATION),
            issued_at_unix_millis: Some(exec_stage_key.issued_at_unix_millis()),
        });
    let expected_child = exec_stage_key
        .derive_child(expected_child_key_params)
        .expect("direct child derivation succeeds");

    let mut regression_refusals = Vec::new();
    for regression_geom in geom_regressions.into_iter().take(4) {
        let geom_receipt_decode_params =
            build_decode_piece_geometry_receipt_params(DecodePieceGeometryReceiptParamsOverrides {
                accepted_form: Some(regression_geom.form()),
            });
        let expected_geom_err = regression_geom
            .decode_receipt(geom_receipt_decode_params)
            .expect_err("persisted malformed PieceGeometryProduct refuses receipt decode");
        let expected_refusal =
            build_seed_host_move_recovery_error(SeedHostMoveRecoveryErrorOverrides {
                reason: Some(SeedHostDeclarationError::PieceGeometry(expected_geom_err)),
                unconsumed_ticket: Some(Some(build_seed_host_single_use_ticket(
                    SeedHostSingleUseTicketOverrides::default(),
                ))),
            });
        let refusal = SeedHostPinCustodyRequest::try_new(
            build_seed_host_pin_custody_request_constructor_params(
                SeedHostPinCustodyRequestConstructorParamsOverrides {
                    piece_geometry: Some(Some(regression_geom)),
                    single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                        SeedHostSingleUseTicketOverrides::default(),
                    ))),
                    locators: Some(vec![build_swarm_locator_product(
                        SwarmLocatorProductConstructorParamsOverrides {
                            form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::FieldFrame,
                            }),
                            view: None,
                        },
                    )]),
                    ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
                },
            ),
        )
        .expect_err("persisted malformed PieceGeometryProduct regression fixture must refuse");
        regression_refusals.push((refusal, expected_refusal));
    }

    let fresh_env = build_seed_host_invocation_envelope(SeedHostInvocationEnvelopeOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(fresh_input)),
    });

    // Assert
    assert_eq!(fp1, fp2);
    assert_ne!(fp1, fp_alt);
    assert_eq!(
        empty_key_err,
        SeedHostDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        )
    );
    let inner_key_err = DeploymentIdentityError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    assert_eq!(
        empty_key_ticket_err,
        SeedHostDeclarationError::DeploymentIdentity(inner_key_err)
    );
    assert_eq!(bad_root_fp_err, expected_bad_root_err);
    assert_eq!(bad_dep_fp_err, expected_bad_dep_err);
    assert_eq!(regression_refusals.len(), 4);
    for (refusal, expected_refusal) in regression_refusals {
        assert_eq!(refusal, expected_refusal);
        let reg_ticket =
            build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
        assert_eq!(refusal.into_unconsumed_ticket(), Some(reg_ticket));
    }
    assert_eq!(dedup.as_bytes(), expected_child.stage_identity_digest());
    assert_ne!(dedup, saga_dedup);
    assert!(!fresh_env.is_resume_by_key());
    assert_eq!(
        fresh_env.operation_kind(),
        Some(SeedHostOperationKind::PinCustody)
    );
    assert!(fresh_env.input_form().is_some());
    assert_eq!(fresh_env.into_single_use_ticket(), Some(expected_ticket));
    assert!(resume_env.is_resume_by_key());
    assert_eq!(resume_env.operation_kind(), None);
    assert_eq!(resume_env.input_form(), None);
    assert_eq!(resume_env.into_single_use_ticket(), None);
} // input_envelope_fingerprinting_deduplication_and_malformed_product_refusals_hold
