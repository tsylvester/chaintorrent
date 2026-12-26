//! Unit tests for `ISeedHostPort::invoke` outer-edge states and pre-decode acceptance/receipt gating in [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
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
    SeedHostChallengeCustodyRequestOverrides, SeedHostDeclarationError, SeedHostFinalityMode,
    SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputOverrides, SeedHostInvocationEnvelope,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOperationPayload,
    SeedHostPinCustodyRequestOverrides, SeedHostPlanParamsOverrides,
    SeedHostSingleUseTicketOverrides, SeedHostSingleUseTicketPayload,
    build_seed_host_challenge_custody_request, build_seed_host_input,
    build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostPreEffectRefusal,
};
use crate::port::{ISeedHostPort, SeedHostPortParams, SeedHostPortPayload};

use super::interface::{SeedHostSubstituteMemberError, SeedHostSubstituteState};
use super::mock::{
    TransitionSeedHostStateParamsOverrides, build_seed_host_port_substitute,
    build_transition_seed_host_state_params, build_transition_seed_host_state_payload,
};
use super::test::block_on_ready;

/// Covers: SW-04@v3, SW-05@v3, BRANCH-INVOKE-OUTER-PRE-EFFECT-UNAVAILABLE@v3, BRANCH-INVOKE-OUTER-PRE-EFFECT-VALUE-REJECTED@v3
/// Contract: PreEffectUnavailable and PreEffectValueRejected return typed MemberSource errors and recover unconsumed single-use tickets intact by move without mutating state.
/// Arrange: an Owned SeedHostPortSubstitute, a 4_096-byte ciphertext fixture, a DeploymentAllocation ticket, and a PresenceConfirmationNonce ticket.
/// Act: transition to PreEffectUnavailable and invoke PinCustody with DeploymentAllocation, then transition to PreEffectValueRejected and invoke PinCustody with PresenceConfirmationNonce.
/// Assert: each outer SeedHostError equals its exact expected error, reference-downcasts to ServiceBackendOffline and ServicePolicyRejected respectively, and extracts the unconsumed ticket intact by value.
#[test]
fn outer_edge_unavailable_and_value_rejected_recover_single_use_tickets() {
    // Arrange
    let sub = build_seed_host_port_substitute(Default::default());
    let fixture = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x19_u8; 4_096],
            challenge_nonce: [0x19_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid structural fixture");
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
    let plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let submitted_dep_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..Default::default()
                }),
            )),
        });
    let expected_unavail_err_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..Default::default()
                }),
            )),
        });
    let expected_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
            build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
                })),
                ..Default::default()
            }),
        )),
    });
    let expected_unavail_outer = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            SeedHostSubstituteMemberError::ServiceBackendOffline {
                operation: SeedHostOperationKind::PinCustody,
            },
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                unconsumed_single_use_ticket: Some(expected_unavail_err_ticket),
            },
        ),
    });
    let submitted_nonce = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x72_u8; 32])),
            }),
        )),
    });
    let expected_rej_err_nonce =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x72_u8; 32])),
                }),
            )),
        });
    let expected_nonce = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x72_u8; 32])),
            }),
        )),
    });
    let expected_rej_outer = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            SeedHostSubstituteMemberError::ServicePolicyRejected {
                operation: SeedHostOperationKind::PinCustody,
            },
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(expected_rej_err_nonce),
            },
        ),
    });

    // Act
    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::PreEffectUnavailable),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let err_unavail = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([1_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([1_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(fixture.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(fixture.outboard.clone())),
                            verified_slices: Some(fixture.verified_slices.clone()),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(Some(submitted_dep_ticket)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect_err("PreEffectUnavailable must fail");
    let _ = sub.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::PreEffectValueRejected),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let err_rej = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([2_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([2_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(fixture.target_root),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k)),
                            outboard: Some(Some(fixture.outboard)),
                            verified_slices: Some(fixture.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(Some(submitted_nonce)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect_err("PreEffectValueRejected must fail");

    // Assert
    assert_eq!(&err_unavail, &expected_unavail_outer);
    assert_eq!(
        err_unavail.downcast_member_source::<SeedHostSubstituteMemberError>(),
        Some(&SeedHostSubstituteMemberError::ServiceBackendOffline {
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert_eq!(
        err_unavail.into_unconsumed_single_use_ticket(),
        Some(expected_ticket)
    );
    assert_eq!(&err_rej, &expected_rej_outer);
    assert_eq!(
        err_rej.downcast_member_source::<SeedHostSubstituteMemberError>(),
        Some(&SeedHostSubstituteMemberError::ServicePolicyRejected {
            operation: SeedHostOperationKind::PinCustody,
        })
    );
    assert_eq!(
        err_rej.into_unconsumed_single_use_ticket(),
        Some(expected_nonce)
    );
} // outer_edge_unavailable_and_value_rejected_recover_single_use_tickets

/// Covers: SW-04@v3, SW-05@v3, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-OR-SCOPE-REFUSED@v3, BRANCH-INVOKE-RECEIPT-DECODE-OR-FINGERPRINT-REFUSED@v3
/// Contract: SagaRun keys on irreversible operations, read-only ResumeByKey, and mismatched ChallengeRequest.target_root vs TargetRoot fail closed with ValueRefusal and preserve single-use tickets by move.
/// Arrange: an Owned SeedHostPortSubstitute, two distinct 4_096-byte ciphertext fixtures, a SagaRun key, a PresenceConfirmationNonce ticket, and PinCustody, InspectArchive, and ChallengeCustody plan parameters.
/// Act: invoke Fresh PinCustody with a SagaRun key and nonce ticket, ResumeByKey PinCustody with a SagaRun key, ResumeByKey InspectArchive, and Fresh ChallengeCustody pairing fixture.target_root with other_fixture.challenge_request.
/// Assert: each invocation returns its exact expected whole SeedHostError under ValueRefusal and Fresh PinCustody recovers the unconsumed ticket intact by move.
#[test]
fn pre_decode_scope_acceptance_and_receipt_decode_refusals_preserve_tickets() {
    // Arrange
    let sub = build_seed_host_port_substitute(Default::default());
    let fixture = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x22_u8; 4_096],
            challenge_nonce: [0x22_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid structural fixture");
    let other_fixture = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x44_u8; 4_096],
            challenge_nonce: [0x44_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid other structural fixture");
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
    let plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });
    let inspect_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::InspectArchive),
        ..Default::default()
    });
    let chal_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        ..Default::default()
    });
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x15_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x25_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(1_700_000_000_000),
    });
    let ro_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([5_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([5_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..Default::default()
    });
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let submitted_saga_nonce =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x33_u8; 32])),
                }),
            )),
        });
    let expected_saga_err_nonce =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x33_u8; 32])),
                }),
            )),
        });
    let expected_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x33_u8; 32])),
            }),
        )),
    });
    let expected_saga_fresh_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: None,
                source: Box::new(SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::ZeroDeduplicationIdentity,
                )),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(expected_saga_err_nonce),
            },
        },
    });
    let expected_saga_resume_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: None,
                source: Box::new(SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::ZeroDeduplicationIdentity,
                )),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    });
    let expected_ro_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::InspectArchive),
        cause: SeedHostInfallibleCause::PreEffectRefusal {
            disposition: SeedHostPreEffectDisposition::ValueRefusal,
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostPreEffectRefusal::ResumeCustodyNotFound { stage_key: ro_key },
            unconsumed_single_use_ticket: None,
        },
    });
    let expected_chal_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                SeedHostCustodyChallengeFailureDetail::new(
                    SeedHostCustodyChallengeFailureDetailParams {
                        object_role: SeedHostObjectRole::Ciphertext,
                        target_root: fixture.root,
                        challenge_shape: Some(SeedHostChallengePacketShape::Request {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        }),
                        challenged_leaf_index: Some(0),
                        failure_state:
                            SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                                observed_custody_state: None,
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

    // Act
    let err_saga = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: saga_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(fixture.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k)),
                            outboard: Some(Some(fixture.outboard)),
                            verified_slices: Some(fixture.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(Some(submitted_saga_nonce)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect_err("SagaRun key on irreversible Fresh op refused");
    let err_saga_resume = block_on_ready(sub.invoke(
        SeedHostPortParams { plan_params: plan },
        SeedHostPortPayload {
            idempotency_key: saga_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("SagaRun key on irreversible ResumeByKey refused");
    let err_ro = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: inspect_plan,
        },
        SeedHostPortPayload {
            idempotency_key: ro_key,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("read-only ResumeByKey refused");
    let mismatched_chal_input = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::ChallengeCustody(
            build_seed_host_challenge_custody_request(SeedHostChallengeCustodyRequestOverrides {
                target_root: Some(fixture.target_root),
                challenge_request: Some(other_fixture.challenge_request),
                locators: Some(Vec::new()),
                ..Default::default()
            }),
        )),
    });
    let err_chal = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: chal_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([6_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([6_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(mismatched_chal_input),
        },
    ))
    .expect_err("mismatched ChallengeRequest.target_root refused");

    // Assert
    assert_eq!(&err_saga, &expected_saga_fresh_err);
    assert_eq!(
        err_saga.into_unconsumed_single_use_ticket(),
        Some(expected_ticket)
    );
    assert_eq!(err_saga_resume, expected_saga_resume_err);
    assert_eq!(err_ro, expected_ro_err);
    assert_eq!(err_chal, expected_chal_err);
} // pre_decode_scope_acceptance_and_receipt_decode_refusals_preserve_tickets
