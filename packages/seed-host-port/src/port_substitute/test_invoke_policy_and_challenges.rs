//! Unit tests for `UpdateHoldingPolicy`, `EvictVoluntary`, and Option C1 `ChallengeCustody` verification and fault injection.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
};

use crate::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload,
    build_structural_seed_host_merkle_fixture,
};
use crate::declaration::{
    ObjectSeedingDirective, SeedHostChallengeCustodyRequestOverrides, SeedHostCustodyAuditStatus,
    SeedHostCustodyState, SeedHostDeclarationOverrides, SeedHostEvictVoluntaryRequestOverrides,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputOverrides,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostOutputPayload, SeedHostPinCustodyRequestOverrides,
    SeedHostPlanParamsOverrides, SeedHostSingleUseTicketOverrides, SeedHostSingleUseTicketPayload,
    SeedHostUpdatePolicyRequestOverrides, build_seed_host_challenge_custody_request,
    build_seed_host_declaration, build_seed_host_evict_voluntary_request, build_seed_host_input,
    build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket, build_seed_host_update_policy_request,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostHoldingConflictDetail, SeedHostHoldingConflictDetailParams,
    SeedHostHoldingConflictState, SeedHostHoldingRoleMetadata, SeedHostInfallibleCause,
    SeedHostPreEffectDisposition,
};
use crate::port::{ISeedHostPort, SeedHostPortParams, SeedHostPortPayload};

use super::interface::{ChallengeSimulationTarget, SeedHostChallengeSimulationMode};
use super::mock::{
    ConfigureChallengeSimulationParamsOverrides, ConfigureChallengeSimulationPayloadOverrides,
    SeedHostPortSubstituteConstructorParamsOverrides, build_configure_challenge_simulation_params,
    build_configure_challenge_simulation_payload, build_seed_host_port_substitute,
};
use super::test::block_on_ready;

/// Covers: SW-04@v3, SW-05@v3, BRANCH-INVOKE-UPDATE-POLICY-AND-EVICT-VOLUNTARY@v3, BRANCH-INVOKE-CHALLENGE-CUSTODY-FAILED-OR-VERIFIED@v3
/// Contract: UpdateHoldingPolicy forbids Obligated->Voluntary downgrades, EvictVoluntary forbids evicting Obligated holdings and reclaims Voluntary holdings, and ChallengeCustody verifies authentic Option C1 audit packets and fails closed on all four simulated fault modes.
/// Arrange: a delegated Rqbit SeedHostPortSubstitute, pinned 4_096-byte Obligated and Voluntary ciphertext holdings, a PresenceConfirmationNonce ticket, and all four SeedHostChallengeSimulationMode fault overrides.
/// Act: attempt an Obligated->Voluntary downgrade, attempt targeted EvictVoluntary on Obligated and Voluntary holdings, execute an authentic ChallengeCustody call, and execute ChallengeCustody across all four staged fault modes.
/// Assert: downgrade and obligated-eviction refusals equal their exact HoldingStateConflict SeedHostError values (recovering the ticket on downgrade), Voluntary eviction reclaims 4_096 bytes, authentic ChallengeCustody records DelegatedChallenge, and every fault mode equals its exact CustodyChallengeFailed SeedHostError.
#[test]
fn update_policy_evict_voluntary_and_option_c1_challenges_enforce_rules() {
    // Arrange
    let rqbit_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        requires_delegated_custody_challenge: Some(true),
        ..Default::default()
    });
    let sub = build_seed_host_port_substitute(SeedHostPortSubstituteConstructorParamsOverrides {
        declaration: Some(rqbit_decl),
        ..Default::default()
    });
    let f_ob = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x31_u8; 4_096],
            challenge_nonce: [0x31_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid obligated fixture");
    let f_vol = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x32_u8; 4_096],
            challenge_nonce: [0x32_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid voluntary fixture");
    let geom_4k = build_piece_geometry_product(PieceGeometryProductOverrides {
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            total_bytes: Some(4_096),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
        })),
        ..Default::default()
    });
    let geom_form = geom_4k.form();
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let submitted_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x33_u8; 32])),
            }),
        )),
    });
    let expected_err_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x33_u8; 32])),
            }),
        )),
    });
    let exp_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x33_u8; 32])),
            }),
        )),
    });
    let ob_pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
    let vol_pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
    let downgrade_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
        holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
    let evict_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::EvictVoluntary),
        object_role: Some(Some(SeedHostObjectRole::Ciphertext)),
        holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
    let chal_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        ..Default::default()
    });
    let expected_downgrade_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Rqbit),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(
                SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                    role_metadata: SeedHostHoldingRoleMetadata::Ciphertext {
                        expected_geometry_form: Some(geom_form),
                    },
                    target_root: f_ob.root,
                    deployment_id: None,
                    expected_locator_shape: None,
                    conflict_state:
                        SeedHostHoldingConflictState::ObligatedHoldingDowngradeForbidden {
                            current_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
                        },
                }),
            )),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(expected_err_ticket),
            },
        },
    });
    let expected_evict_ob_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::EvictVoluntary),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Rqbit),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(
                SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                    role_metadata: SeedHostHoldingRoleMetadata::Ciphertext {
                        expected_geometry_form: Some(geom_form),
                    },
                    target_root: f_ob.root,
                    deployment_id: None,
                    expected_locator_shape: None,
                    conflict_state: SeedHostHoldingConflictState::ObligatedHoldingNonEvictable {
                        current_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
                    },
                }),
            )),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    });

    // Act
    let _ = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: ob_pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([30_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([30_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f_ob.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(f_ob.outboard)),
                            verified_slices: Some(f_ob.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("pin obligated");
    let _ = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: vol_pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([31_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([31_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f_vol.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k)),
                            outboard: Some(Some(f_vol.outboard)),
                            verified_slices: Some(f_vol.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Voluntary),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("pin voluntary");
    let downgrade_err = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: downgrade_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([32_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([32_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::UpdateHoldingPolicy(
                        build_seed_host_update_policy_request(
                            SeedHostUpdatePolicyRequestOverrides {
                                target_root: Some(f_ob.target_root.clone()),
                                holding_kind: Some(SeedHostHoldingKind::Voluntary),
                                seeding_directive: Some(ObjectSeedingDirective::DoNotSeed),
                                locators: Some(Vec::new()),
                                single_use_ticket: Some(Some(submitted_ticket)),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )),
        },
    ))
    .expect_err("downgrade refused");
    let evict_ob_err = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: evict_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([33_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::EvictVoluntary(
                        build_seed_host_evict_voluntary_request(
                            SeedHostEvictVoluntaryRequestOverrides {
                                target_root: Some(Some(f_ob.target_root.clone())),
                                single_use_ticket: Some(None),
                            },
                        ),
                    )),
                },
            )),
        },
    ))
    .expect_err("evict obligated refused");
    let evict_vol_out = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: evict_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([34_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::EvictVoluntary(
                        build_seed_host_evict_voluntary_request(
                            SeedHostEvictVoluntaryRequestOverrides {
                                target_root: Some(Some(f_vol.target_root.clone())),
                                single_use_ticket: Some(None),
                            },
                        ),
                    )),
                },
            )),
        },
    ))
    .expect("evict voluntary succeeds");
    let chal_ok = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: chal_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([35_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([35_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::ChallengeCustody(
                        build_seed_host_challenge_custody_request(
                            SeedHostChallengeCustodyRequestOverrides {
                                target_root: Some(f_ob.target_root.clone()),
                                challenge_request: Some(f_ob.challenge_request.clone()),
                                locators: Some(Vec::new()),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )),
        },
    ))
    .expect("authentic delegated custody challenge passes");

    let req_shape = SeedHostChallengePacketShape::Request {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let aud_shape = SeedHostChallengePacketShape::AuditPacket {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let fault_cases = [
        (
            40_u8,
            SeedHostChallengeSimulationMode::FalsePossessionMissingBytes,
            req_shape,
            SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
                observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
            },
        ),
        (
            41_u8,
            SeedHostChallengeSimulationMode::UnmappedExternalLocator,
            req_shape,
            SeedHostCustodyChallengeFailureState::ExternalLocatorUnmapped {
                observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
            },
        ),
        (
            42_u8,
            SeedHostChallengeSimulationMode::MismatchedAuditRelation,
            aud_shape,
            SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
            },
        ),
        (
            43_u8,
            SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf,
            aud_shape,
            SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                observed_custody_state: Some(SeedHostCustodyState::VerifiedSeeding),
            },
        ),
    ];
    let mut fault_outcomes = Vec::with_capacity(4);
    for (key_tag, mode, shape, expected_state) in fault_cases {
        let _ = sub
            .configure_challenge_simulation(
                build_configure_challenge_simulation_params(
                    ConfigureChallengeSimulationParamsOverrides { mode: Some(mode) },
                ),
                build_configure_challenge_simulation_payload(
                    ConfigureChallengeSimulationPayloadOverrides {
                        target: Some(ChallengeSimulationTarget::Holding {
                            object_role: SeedHostObjectRole::Ciphertext,
                            target_root: f_ob.root,
                        }),
                    },
                ),
            )
            .expect("stage challenge fault");
        let actual_err = block_on_ready(sub.invoke(
            SeedHostPortParams {
                plan_params: chal_plan,
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        correlation_id: Some([key_tag; CORRELATION_ID_BYTE_LENGTH]),
                        stage_identity_digest: Some([key_tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                        ..Default::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                    SeedHostInputOverrides {
                        payload: Some(SeedHostOperationPayload::ChallengeCustody(
                            build_seed_host_challenge_custody_request(
                                SeedHostChallengeCustodyRequestOverrides {
                                    target_root: Some(f_ob.target_root.clone()),
                                    challenge_request: Some(f_ob.challenge_request.clone()),
                                    locators: Some(Vec::new()),
                                    ..Default::default()
                                },
                            ),
                        )),
                    },
                )),
            },
        ))
        .expect_err("faulted challenge must fail closed");
        let expected_err = SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::ChallengeCustody),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(SeedHostIdentifier::Rqbit),
                refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                    SeedHostCustodyChallengeFailureDetail::new(
                        SeedHostCustodyChallengeFailureDetailParams {
                            object_role: SeedHostObjectRole::Ciphertext,
                            target_root: f_ob.root,
                            challenge_shape: Some(shape),
                            challenged_leaf_index: Some(0),
                            failure_state: expected_state,
                        },
                    ),
                )),
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
        });
        fault_outcomes.push((actual_err, expected_err));
    }

    // Assert
    assert_eq!(&downgrade_err, &expected_downgrade_err);
    assert_eq!(
        downgrade_err.into_unconsumed_single_use_ticket(),
        Some(exp_ticket)
    );
    assert_eq!(evict_ob_err, expected_evict_ob_err);
    assert_eq!(
        evict_vol_out.payload(),
        &SeedHostOutputPayload::VoluntaryEvicted {
            evicted_voluntary_roots: vec![f_vol.target_root],
            reclaimed_bytes: 4_096,
            commit_receipt: None,
        }
    );
    if let SeedHostOutputPayload::CustodyChallengeVerified { holding, .. } = chal_ok.payload() {
        assert_eq!(
            holding.audit_status(),
            Some(SeedHostCustodyAuditStatus::DelegatedChallenge)
        );
    } else {
        panic!("expected CustodyChallengeVerified");
    }
    for (actual_err, expected_err) in fault_outcomes {
        assert_eq!(actual_err, expected_err);
    }
} // update_policy_evict_voluntary_and_option_c1_challenges_enforce_rules
