//! Unit tests for durable lease conflicts, observed no-effect failure replay, ambiguous in-flight crash reconciliation, and post-settlement dropped responses in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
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
    SeedHostDeduplicationIdentityOverrides, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInputOverrides, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOperationPayload, SeedHostPinCustodyRequestOverrides,
    SeedHostPlanParamsOverrides, SeedHostSingleUseTicketOverrides, SeedHostSingleUseTicketPayload,
    build_seed_host_deduplication_identity, build_seed_host_input,
    build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostPreEffectRefusal,
    SeedHostReplayDisposition,
};
use crate::port::{ISeedHostPort, SeedHostLeaseContext, SeedHostPortParams, SeedHostPortPayload};
use crate::reconcile::{
    SeedHostReconcilePayload, SeedHostReconcileSuccessReturn, reconcile_seed_host,
};

use super::interface::{SeedHostSubstituteMemberError, SeedHostSubstituteState};
use super::mock::{
    AdvanceSeedHostClockParamsOverrides, BuildSubstituteReconcileParamsOverrides,
    TransitionSeedHostStateParamsOverrides, build_advance_seed_host_clock_params,
    build_advance_seed_host_clock_payload, build_seed_host_port_substitute,
    build_substitute_reconcile_deps_params, build_substitute_reconcile_deps_payload,
    build_substitute_reconcile_params, build_substitute_reconcile_payload,
    build_transition_seed_host_state_params, build_transition_seed_host_state_payload,
};
use super::test::block_on_ready;

/// Covers: SW-04@v3, SW-05@v3, BRANCH-INVOKE-LEASE-CONFLICT-MISMATCH-SUPERSEDED-OR-REPLAY@v3, BRANCH-INVOKE-OBSERVED-NO-EFFECT-REFUSAL-SETTLED@v3, BRANCH-INVOKE-AMBIGUOUS-IN-FLIGHT-AFTER-LEASE@v3, BRANCH-INVOKE-POST-SETTLEMENT-RESPONSE-DROPPED@v3
/// Contract: ObservedNoEffectRefusal settles data-only failure replaying ReplayedFailure; AmbiguousInFlightAfterLeaseGrant preserves unsettled lease for reconcile_seed_host and rejects live-lease/dedup-mismatch retries; PostSettlementResponseDropped settles for idempotent replay.
/// Arrange: an Owned SeedHostPortSubstitute at initial_unix_millis 1_700_000_000_000, three 4_096-byte ciphertext fixtures, a PresenceConfirmationNonce ticket, and a DeploymentAllocation ticket.
/// Act: execute ObservedNoEffectRefusal plus ResumeByKey replay, execute AmbiguousInFlightAfterLeaseGrant plus concurrent live-lease retry, mismatched deduplication-identity fenced retry, clock advance, and reconcile_seed_host, then execute PostSettlementResponseDropped plus ResumeByKey replay.
/// Assert: every outer SeedHostError equals its exact expected error, every MemberSource downcasts by reference to its exact expected SeedHostSubstituteMemberError, single-use tickets recover intact by move on pre-effect/no-effect refusals, and reconcile_seed_host and settled replays return ReconciledInFlight and PinCustody outputs.
#[test]
fn observed_no_effect_ambiguous_in_flight_dropped_response_and_reconciliation_work() {
    // Arrange
    let sub = build_seed_host_port_substitute(Default::default());
    let plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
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
    let obs_fix = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x51_u8; 4_096],
            challenge_nonce: [0x51_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid obs fixture");
    let amb_fix = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x61_u8; 4_096],
            challenge_nonce: [0x61_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid amb fixture");
    let drop_fix = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x79_u8; 4_096],
            challenge_nonce: [0x79_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid drop fixture");
    let obs_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([10_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([10_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
        ..Default::default()
    });
    let amb_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([11_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([11_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
        ..Default::default()
    });
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let submitted_obs_nonce = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x52_u8; 32])),
            }),
        )),
    });
    let expected_obs_err_nonce =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x52_u8; 32])),
                }),
            )),
        });
    let expected_obs_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x52_u8; 32])),
            }),
        )),
    });
    let expected_obs_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            SeedHostSubstituteMemberError::ServicePolicyRejected {
                operation: SeedHostOperationKind::PinCustody,
            },
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(expected_obs_err_nonce),
            },
        ),
    });
    let expected_replay_envelope =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: 1_700_000_000_000,
            payload: SettlementOutcomePayload::ObservedSettlement(
                ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: 1_700_000_000_000,
                    observed_fact_bytes: Vec::new(),
                })
                .expect("valid observed settlement"),
            ),
        })
        .expect("valid replay envelope");
    let expected_replay_obs_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::ReplayedFailure {
            disposition: SeedHostReplayDisposition::ValueRefusal,
            member_id: Some(SeedHostIdentifier::Owned),
            stage_key: obs_key,
            outcome: Box::new(expected_replay_envelope),
        },
    });
    let submitted_amb_dep = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
            build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0x62_u8; BYTES64_IDENTIFIER_BYTES]),
                })),
                ..Default::default()
            }),
        )),
    });
    let amb_input = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::PinCustody(
            build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                target_root: Some(amb_fix.target_root.clone()),
                deployment_id: Some(None),
                piece_geometry: Some(Some(geom_4k.clone())),
                outboard: Some(Some(amb_fix.outboard.clone())),
                verified_slices: Some(amb_fix.verified_slices.clone()),
                holding_kind: Some(SeedHostHoldingKind::Obligated),
                locators: Some(Vec::new()),
                single_use_ticket: Some(Some(submitted_amb_dep)),
                ..Default::default()
            }),
        )),
    });
    let amb_input_form = amb_input.input_form();
    let expected_amb_dedup = amb_input
        .derive_deduplication_identity(crate::declaration::SeedHostDeduplicationParams {
            stage_key: &amb_key,
        })
        .expect("valid amb dedup");
    let expected_amb_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            SeedHostSubstituteMemberError::InFlightMutationInterrupted {
                operation: SeedHostOperationKind::PinCustody,
                stage_key: amb_key,
                fencing_token: FencingToken::initial(),
            },
            SeedHostDispositionCustody::PostOrInFlight {
                disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
            },
        ),
    });
    let submitted_live_dep = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
            build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0x62_u8; BYTES64_IDENTIFIER_BYTES]),
                })),
                ..Default::default()
            }),
        )),
    });
    let expected_live_err_dep =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x62_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..Default::default()
                }),
            )),
        });
    let expected_live_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x62_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..Default::default()
                }),
            )),
        });
    let expected_live_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::PreEffectRefusal {
            disposition: SeedHostPreEffectDisposition::PreEffectFailure,
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostPreEffectRefusal::LiveLeaseConflict {
                stage_key: amb_key,
                active_fencing_token: FencingToken::initial(),
            },
            unconsumed_single_use_ticket: Some(expected_live_err_dep),
        },
    });
    let bad_dedup =
        build_seed_host_deduplication_identity(SeedHostDeduplicationIdentityOverrides {
            bytes: Some([0xFE_u8; 64]),
        });
    let expected_bad_dedup_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            SeedHostSubstituteMemberError::LeaseDeduplicationIdentityMismatch {
                stage_key: amb_key,
                expected_identity: expected_amb_dedup,
                presented_identity: bad_dedup,
            },
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        ),
    });

    // Act
    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::ObservedNoEffectRefusal),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let obs_err = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: obs_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(obs_fix.target_root),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(obs_fix.outboard)),
                            verified_slices: Some(obs_fix.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(Some(submitted_obs_nonce)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect_err("ObservedNoEffectRefusal fails");
    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::Healthy),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let replay_obs = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: obs_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("settled observed no-effect replays failure");

    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::AmbiguousInFlightAfterLeaseGrant),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let amb_err = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: amb_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(amb_input),
        },
    ))
    .expect_err("AmbiguousInFlightAfterLeaseGrant fails");
    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::Healthy),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let live_err = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: amb_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(amb_fix.target_root),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(amb_fix.outboard)),
                            verified_slices: Some(amb_fix.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(Some(submitted_live_dep)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect_err("live lease conflict");
    let bad_dedup_err = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: amb_key,
            lease_context: Some(SeedHostLeaseContext {
                fencing_token: FencingToken::initial(),
                deduplication_identity: bad_dedup,
            }),
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("mismatched deduplication identity refused");
    let adv = sub
        .advance_virtual_clock(
            build_advance_seed_host_clock_params(AdvanceSeedHostClockParamsOverrides {
                delta_millis: Some(60_000),
            }),
            build_advance_seed_host_clock_payload(Default::default()),
        )
        .expect("advance clock past lease");
    let r_deps = sub.reconcile_dependencies(
        build_substitute_reconcile_deps_params(Default::default()),
        build_substitute_reconcile_deps_payload(Default::default()),
    );
    let r_params = sub.reconcile_parameters(
        build_substitute_reconcile_params(BuildSubstituteReconcileParamsOverrides {
            seed_host_plan_params: Some(plan),
        }),
        build_substitute_reconcile_payload(Default::default()),
    );
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x77_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x88_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(adv.current_unix_millis),
    });
    let reconciled = block_on_ready(reconcile_seed_host(
        &r_deps,
        r_params,
        SeedHostReconcilePayload {
            execution_context: idempotency_store_port::call::IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: adv.current_unix_millis,
            },
            stage_key: amb_key,
            seed_host_input_form: amb_input_form,
            expected_fingerprint: None,
        },
    ))
    .expect("reconcile_seed_host succeeds");

    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::PostSettlementResponseDropped),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let drop_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([12_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([12_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(adv.current_unix_millis),
        ..Default::default()
    });
    let expected_drop_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            SeedHostSubstituteMemberError::PostSettlementNotificationDropped {
                operation: SeedHostOperationKind::PinCustody,
                stage_key: drop_key,
                fencing_token: FencingToken::initial(),
            },
            SeedHostDispositionCustody::PostOrInFlight {
                disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
            },
        ),
    });
    let drop_err = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: drop_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(drop_fix.target_root),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k)),
                            outboard: Some(Some(drop_fix.outboard)),
                            verified_slices: Some(drop_fix.verified_slices),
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
    .expect_err("PostSettlementResponseDropped fails");
    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::Healthy),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let replayed = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: drop_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect("dropped-response settled stage replays cleanly");

    // Assert
    assert_eq!(&obs_err, &expected_obs_err);
    assert_eq!(
        obs_err.downcast_member_source::<SeedHostSubstituteMemberError>(),
        Some(&SeedHostSubstituteMemberError::ServicePolicyRejected {
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert_eq!(
        obs_err.into_unconsumed_single_use_ticket(),
        Some(expected_obs_ticket)
    );
    assert_eq!(replay_obs, expected_replay_obs_err);
    assert_eq!(&amb_err, &expected_amb_err);
    assert_eq!(
        amb_err.downcast_member_source::<SeedHostSubstituteMemberError>(),
        Some(
            &SeedHostSubstituteMemberError::InFlightMutationInterrupted {
                operation: SeedHostOperationKind::PinCustody,
                stage_key: amb_key,
                fencing_token: FencingToken::initial(),
            }
        )
    );
    assert_eq!(&live_err, &expected_live_err);
    assert_eq!(
        live_err.into_unconsumed_single_use_ticket(),
        Some(expected_live_ticket)
    );
    assert_eq!(&bad_dedup_err, &expected_bad_dedup_err);
    assert_eq!(
        bad_dedup_err.downcast_member_source::<SeedHostSubstituteMemberError>(),
        Some(
            &SeedHostSubstituteMemberError::LeaseDeduplicationIdentityMismatch {
                stage_key: amb_key,
                expected_identity: expected_amb_dedup,
                presented_identity: bad_dedup,
            }
        )
    );
    assert!(matches!(
        reconciled,
        SeedHostReconcileSuccessReturn::ReconciledInFlight(_)
    ));
    assert_eq!(&drop_err, &expected_drop_err);
    assert_eq!(
        drop_err.downcast_member_source::<SeedHostSubstituteMemberError>(),
        Some(
            &SeedHostSubstituteMemberError::PostSettlementNotificationDropped {
                operation: SeedHostOperationKind::PinCustody,
                stage_key: drop_key,
                fencing_token: FencingToken::initial(),
            }
        )
    );
    assert_eq!(replayed.operation_kind(), SeedHostOperationKind::PinCustody);
} // observed_no_effect_ambiguous_in_flight_dropped_response_and_reconciliation_work
