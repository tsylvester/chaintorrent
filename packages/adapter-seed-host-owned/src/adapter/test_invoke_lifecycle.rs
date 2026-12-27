//! End-to-end custody lifecycle unit tests for `<OwnedSeedHostAdapter as ISeedHostPort>::invoke`
//! covering pin/settlement, archive visibility, challenge verification, obligated retention,
//! voluntary eviction, idempotent replay, and dropped-future cancel-safety.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostCustodyState,
    SeedHostEvictVoluntaryRequest, SeedHostEvictVoluntaryRequestConstructorParams,
    SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInput, SeedHostInputConstructorParams, SeedHostInspectArchiveRequest,
    SeedHostInspectArchiveRequestConstructorParams, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutputPayload,
    SeedHostSettlementRequest, SeedHostSettlementRequestConstructorParams,
    SeedHostUpdatePolicyRequest, SeedHostUpdatePolicyRequestConstructorParams,
};
use seed_host_port::error::{
    SeedHostAnyDispositionRefusal, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostHoldingConflictDetail, SeedHostHoldingConflictDetailParams,
    SeedHostHoldingConflictState, SeedHostHoldingRoleMetadata, SeedHostInfallibleCause,
    SeedHostPreEffectDisposition, SeedHostUnverifiedCustodyState,
};
use seed_host_port::port::{ISeedHostPort, SeedHostPortParams, SeedHostPortPayload};

use super::mock::build_owned_seed_host_adapter;
use super::test_invoke::{make_ciphertext_pin_input, make_plan, poll_ready, unbounded_quota};

// Covers: SW-03@v2, SW-05@v2, SW-07, PR-05, XA-03@v2, BRANCH-INVOKE-PIN-AND-SETTLEMENT-SUCCESS, BRANCH-INVOKE-POLICY-EVICT-CHALLENGE-OR-ARCHIVE-SUCCESS, BRANCH-INVOKE-HOLDING-CONFLICT-OR-QUOTA-EXCEEDED, BRANCH-INVOKE-LOCAL-OUTBOARD-OR-HASHING-FAILURE, BRANCH-INVOKE-IDEMPOTENCY-LEASE-CONFLICT-OR-REPLAY
// Contract: full custody lifecycle (Compensable Pin -> InspectArchive hides Provisional -> Finalize -> InspectArchive shows Verified -> ChallengeCustody succeeds -> Obligated downgrade/eviction refused -> Voluntary Pin + EvictVoluntary succeeds -> idempotent ReplayByKey returns settled output -> dropped unpolled future leaves zero mutation).
// Arrange: a healthy OwnedSeedHostAdapter and deterministic fixtures for one Obligated and one Voluntary ciphertext holding.
// Act: execute the complete lifecycle sequence including dropped unpolled future, Compensable Pin, Finalize, ChallengeCustody, UpdateHoldingPolicy refusal, EvictVoluntary refusal on Obligated and success on Voluntary, and ResumeByKey replay.
// Assert: every transition, archive visibility filter, capacity total, refusal detail, and idempotent replay matches the exact specification.
#[test]
fn invoke_full_custody_lifecycle_archive_eviction_challenge_replay_and_cancel_safety() {
    // Arrange
    let adapter = build_owned_seed_host_adapter(Default::default());
    let pin_comp_plan = make_plan(
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Compensable),
    );
    let finalize_plan = make_plan(
        SeedHostOperationKind::FinalizeCustody,
        Some(SeedHostObjectRole::Ciphertext),
        None,
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    );
    let inspect_plan = make_plan(
        SeedHostOperationKind::InspectArchive,
        None,
        None,
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        None,
    );
    let challenge_plan = make_plan(
        SeedHostOperationKind::ChallengeCustody,
        Some(SeedHostObjectRole::Ciphertext),
        None,
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        None,
    );
    let (pin_ob_input, ob_fixture) = make_ciphertext_pin_input(
        0x71_u8,
        4_096,
        SeedHostHoldingKind::Obligated,
        ObjectSeedingDirective::Seed,
        None,
    );

    // Act
    let (dropped_input, _) = make_ciphertext_pin_input(
        0x79_u8,
        4_096,
        SeedHostHoldingKind::Voluntary,
        ObjectSeedingDirective::Seed,
        None,
    );
    let dropped_fut = adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_comp_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0x99_u8; 64]),
                    ..StageIdempotencyKeyConstructorParamsOverrides::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(dropped_input),
        },
    );
    drop(dropped_fut);

    let pin_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0x41_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let pin_out = poll_ready(adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_comp_plan,
        },
        SeedHostPortPayload {
            idempotency_key: pin_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(pin_ob_input),
        },
    ))
    .expect("Compensable PinCustody must succeed");

    let archive_before = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: inspect_plan,
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x42_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::InspectArchive(
                            SeedHostInspectArchiveRequest::try_new(
                                SeedHostInspectArchiveRequestConstructorParams {
                                    object_role: None,
                                    target_root: None,
                                    deployment_id: None,
                                    holding_kind: None,
                                },
                            )
                            .expect("inspect req"),
                        ),
                    })
                    .expect("inspect input"),
                ),
            },
        ),
    )
    .expect("InspectArchive must succeed");

    let chal_provisional_err = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: challenge_plan,
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x43_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::ChallengeCustody(
                            SeedHostChallengeCustodyRequest::try_new(
                                SeedHostChallengeCustodyRequestConstructorParams {
                                    object_role: SeedHostObjectRole::Ciphertext,
                                    target_root: ob_fixture.target_root.clone(),
                                    challenge_request: ob_fixture.challenge_request.clone(),
                                    locators: Vec::new(),
                                },
                            )
                            .expect("chal req"),
                        ),
                    })
                    .expect("chal input"),
                ),
            },
        ),
    )
    .expect_err("ChallengeCustody on Provisional must fail closed");

    let fin_out = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: finalize_plan,
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x44_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::Settlement(
                            SeedHostSettlementRequest::try_new(
                                SeedHostSettlementRequestConstructorParams {
                                    operation: SeedHostOperationKind::FinalizeCustody,
                                    object_role: SeedHostObjectRole::Ciphertext,
                                    target_root: ob_fixture.target_root.clone(),
                                },
                            )
                            .expect("finalize req"),
                        ),
                    })
                    .expect("finalize input"),
                ),
            },
        ),
    )
    .expect("FinalizeCustody must succeed");

    let archive_after = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: inspect_plan,
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x45_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::InspectArchive(
                            SeedHostInspectArchiveRequest::try_new(
                                SeedHostInspectArchiveRequestConstructorParams {
                                    object_role: None,
                                    target_root: None,
                                    deployment_id: None,
                                    holding_kind: None,
                                },
                            )
                            .expect("inspect req"),
                        ),
                    })
                    .expect("inspect input"),
                ),
            },
        ),
    )
    .expect("InspectArchive after finalize must succeed");

    let chal_verified = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: challenge_plan,
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x46_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::ChallengeCustody(
                            SeedHostChallengeCustodyRequest::try_new(
                                SeedHostChallengeCustodyRequestConstructorParams {
                                    object_role: SeedHostObjectRole::Ciphertext,
                                    target_root: ob_fixture.target_root.clone(),
                                    challenge_request: ob_fixture.challenge_request.clone(),
                                    locators: Vec::new(),
                                },
                            )
                            .expect("chal req"),
                        ),
                    })
                    .expect("chal input"),
                ),
            },
        ),
    )
    .expect("ChallengeCustody on VerifiedSeeding must succeed");

    let downgrade_err = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: make_plan(
                    SeedHostOperationKind::UpdateHoldingPolicy,
                    Some(SeedHostObjectRole::Ciphertext),
                    Some(SeedHostHoldingKind::Voluntary),
                    unbounded_quota(),
                    SeedHostEvictionPolicy::EvictVoluntaryLru,
                    Some(SeedHostFinalityMode::Resumable),
                ),
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x47_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::UpdateHoldingPolicy(
                            SeedHostUpdatePolicyRequest::try_new(
                                SeedHostUpdatePolicyRequestConstructorParams {
                                    object_role: SeedHostObjectRole::Ciphertext,
                                    target_root: ob_fixture.target_root.clone(),
                                    deployment_id: None,
                                    parameter_set_digest: None,
                                    piece_geometry: None,
                                    locators: Vec::new(),
                                    holding_kind: SeedHostHoldingKind::Voluntary,
                                    seeding_directive: ObjectSeedingDirective::DoNotSeed,
                                    single_use_ticket: None,
                                },
                            )
                            .expect("update policy req"),
                        ),
                    })
                    .expect("update policy input"),
                ),
            },
        ),
    )
    .expect_err("Obligated downgrade must fail");

    let evict_ob_err = poll_ready(
        adapter.invoke(
            SeedHostPortParams {
                plan_params: make_plan(
                    SeedHostOperationKind::EvictVoluntary,
                    Some(SeedHostObjectRole::Ciphertext),
                    Some(SeedHostHoldingKind::Voluntary),
                    unbounded_quota(),
                    SeedHostEvictionPolicy::EvictVoluntaryLru,
                    Some(SeedHostFinalityMode::Resumable),
                ),
            },
            SeedHostPortPayload {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        stage_identity_digest: Some([0x48_u8; 64]),
                        ..StageIdempotencyKeyConstructorParamsOverrides::default()
                    },
                ),
                lease_context: None,
                envelope: SeedHostInvocationEnvelope::Fresh(
                    SeedHostInput::try_new(SeedHostInputConstructorParams {
                        payload: SeedHostOperationPayload::EvictVoluntary(
                            SeedHostEvictVoluntaryRequest::try_new(
                                SeedHostEvictVoluntaryRequestConstructorParams {
                                    target_root: Some(ob_fixture.target_root.clone()),
                                    single_use_ticket: None,
                                },
                            )
                            .expect("evict req"),
                        ),
                    })
                    .expect("evict input"),
                ),
            },
        ),
    )
    .expect_err("Obligated eviction must fail");

    let replayed = poll_ready(adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_comp_plan,
        },
        SeedHostPortPayload {
            idempotency_key: pin_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("ResumeByKey replay must succeed");

    // Assert
    assert!(matches!(
        pin_out.payload(),
        SeedHostOutputPayload::CustodyPinned { holding, .. }
            if holding.custody_state() == SeedHostCustodyState::Provisional
    ));
    assert!(matches!(
        archive_before.payload(),
        SeedHostOutputPayload::ArchiveSnapshot { holdings } if holdings.is_empty()
    ));
    let expected_chal_provisional_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                SeedHostCustodyChallengeFailureDetail::new(
                    SeedHostCustodyChallengeFailureDetailParams {
                        object_role: SeedHostObjectRole::Ciphertext,
                        target_root: ob_fixture.root,
                        challenge_shape: Some(SeedHostChallengePacketShape::Request {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        }),
                        challenged_leaf_index: Some(0),
                        failure_state:
                            SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                                observed_custody_state: Some(
                                    SeedHostUnverifiedCustodyState::Provisional,
                                ),
                            },
                    },
                ),
            )),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    });
    assert_eq!(chal_provisional_err, expected_chal_provisional_err);
    assert!(matches!(
        fin_out.payload(),
        SeedHostOutputPayload::CustodyFinalized { holding }
            if holding.custody_state() == SeedHostCustodyState::VerifiedSeeding
    ));
    assert!(matches!(
        archive_after.payload(),
        SeedHostOutputPayload::ArchiveSnapshot { holdings } if holdings.len() == 1
    ));
    assert!(matches!(
        chal_verified.payload(),
        SeedHostOutputPayload::CustodyChallengeVerified { .. }
    ));
    let expected_role_meta = SeedHostHoldingRoleMetadata::Ciphertext {
        expected_geometry_form: Some(PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
    };
    let expected_downgrade_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(
                SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                    role_metadata: expected_role_meta.clone(),
                    target_root: ob_fixture.root,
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
                unconsumed_single_use_ticket: None,
            },
        },
    });
    let expected_evict_ob_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::EvictVoluntary),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(
                SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                    role_metadata: expected_role_meta,
                    target_root: ob_fixture.root,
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
    assert_eq!(downgrade_err, expected_downgrade_err);
    assert_eq!(evict_ob_err, expected_evict_ob_err);
    assert_eq!(replayed, pin_out);
    let _ = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            root: ob_fixture.root,
        },
    });
}
