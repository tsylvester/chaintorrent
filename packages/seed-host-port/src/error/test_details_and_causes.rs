//! Unit tests for [`super::SeedHostCustodyChallengeFailureDetail`] and [`super::SeedHostHoldingConflictDetail`].

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::declaration::{SeedHostCustodyState, SeedHostHoldingKind, SeedHostObjectRole};

use super::{
    SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureDetail,
    SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides,
    SeedHostCustodyChallengeFailureDetailParamsOverrides, SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureState, SeedHostExpectedLocatorShapeOverrides,
    SeedHostHoldingConflictDetail, SeedHostHoldingConflictDetailConstructorParamsOverrides,
    SeedHostHoldingConflictDetailParamsOverrides, SeedHostHoldingConflictKind,
    SeedHostHoldingConflictState, SeedHostHoldingRoleMetadata, SeedHostUnverifiedCustodyState,
    SeedHostValidationError, build_seed_host_custody_challenge_failure_detail_constructor_params,
    build_seed_host_custody_challenge_failure_detail_params,
    build_seed_host_expected_locator_shape,
    build_seed_host_holding_conflict_detail_constructor_params,
    build_seed_host_holding_conflict_detail_params,
};

/// Covers: SW-04, BRANCH-CHALLENGE-FAILURE-DETAIL-SCHEME-MISMATCH-REFUSED
/// Contract: SeedHostCustodyChallengeFailureDetail::try_new refuses challenge_form descriptors whose CommitmentSchemeId disagrees with target_root.scheme_id().
/// Arrange: a CtMerkle512_4kV1 target_root paired with a Blake3Bao1k AuditPacket challenge_form.
/// Act: invoke SeedHostCustodyChallengeFailureDetail::try_new.
/// Assert: returns Err(SeedHostValidationError::ChallengeDetailSchemeMismatch { root_scheme_id: CtMerkle512_4kV1, challenge_form_scheme_id: Blake3Bao1k }).
#[test]
fn challenge_failure_detail_refuses_scheme_mismatch_between_root_and_form() {
    // Arrange
    let ct_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: None,
    });
    let params = build_seed_host_custody_challenge_failure_detail_constructor_params(
        SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides {
            target_root: Some(ct_root),
            challenge_form: Some(Some(MerkleCustodyChallengeForm::AuditPacket {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            })),
            ..Default::default()
        },
    );

    // Act
    let outcome = SeedHostCustodyChallengeFailureDetail::try_new(params);

    // Assert
    assert_eq!(
        outcome,
        Err(SeedHostValidationError::ChallengeDetailSchemeMismatch {
            root_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            challenge_form_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
} // challenge_failure_detail_refuses_scheme_mismatch_between_root_and_form

/// Covers: SW-04, BRANCH-CHALLENGE-FAILURE-DETAIL-VERIFIED-STATE-REFUSED
/// Contract: SeedHostCustodyChallengeFailureDetail::try_new refuses archive-visible VerifiedSeeding and VerifiedPaused custody states when failure_kind is UnverifiedCustodyState.
/// Arrange: UnverifiedCustodyState parameters carrying Some(VerifiedSeeding) and Some(VerifiedPaused).
/// Act: invoke SeedHostCustodyChallengeFailureDetail::try_new on both parameter records.
/// Assert: both return Err(SeedHostValidationError::UnverifiedChallengeCarriesVerifiedCustodyState) carrying the offending verified custody state.
#[test]
fn challenge_failure_detail_refuses_verified_custody_states_on_unverified_failure_kind() {
    // Arrange
    let seeding_params = build_seed_host_custody_challenge_failure_detail_constructor_params(
        SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides {
            failure_kind: Some(SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState),
            observed_custody_state: Some(Some(SeedHostCustodyState::VerifiedSeeding)),
            ..Default::default()
        },
    );
    let paused_params = build_seed_host_custody_challenge_failure_detail_constructor_params(
        SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides {
            failure_kind: Some(SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState),
            observed_custody_state: Some(Some(SeedHostCustodyState::VerifiedPaused)),
            ..Default::default()
        },
    );

    // Act
    let seeding_outcome = SeedHostCustodyChallengeFailureDetail::try_new(seeding_params);
    let paused_outcome = SeedHostCustodyChallengeFailureDetail::try_new(paused_params);

    // Assert
    assert_eq!(
        seeding_outcome,
        Err(
            SeedHostValidationError::UnverifiedChallengeCarriesVerifiedCustodyState {
                custody_state: SeedHostCustodyState::VerifiedSeeding,
            }
        )
    );
    assert_eq!(
        paused_outcome,
        Err(
            SeedHostValidationError::UnverifiedChallengeCarriesVerifiedCustodyState {
                custody_state: SeedHostCustodyState::VerifiedPaused,
            }
        )
    );
} // challenge_failure_detail_refuses_verified_custody_states_on_unverified_failure_kind

/// Covers: SW-04, BRANCH-CHALLENGE-FAILURE-DETAIL-TRY-NEW-VALID
/// Contract: SeedHostCustodyChallengeFailureDetail::try_new admits scheme-aligned challenge forms and hidden unverified custody states while exposing every field and scheme_id via getters.
/// Arrange: a Sidecar Blake3Bao1k root paired with an AuditPacket Blake3Bao1k form, leaf index 9, ResumingTransfer custody state, and UnverifiedCustodyState failure kind.
/// Act: invoke SeedHostCustodyChallengeFailureDetail::try_new and inspect all getters.
/// Assert: construction returns Ok and object_role, target_root, scheme_id, challenge_form, challenged_leaf_index, observed_custody_state, and failure_kind match the supplied values.
#[test]
fn challenge_failure_detail_admits_valid_metadata_and_exposes_getters() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let params = build_seed_host_custody_challenge_failure_detail_constructor_params(
        SeedHostCustodyChallengeFailureDetailConstructorParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            target_root: Some(bao_root),
            challenge_form: Some(Some(form)),
            challenged_leaf_index: Some(Some(9_u64)),
            observed_custody_state: Some(Some(SeedHostCustodyState::ResumingTransfer)),
            failure_kind: Some(SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState),
        },
    );

    // Act
    let outcome = SeedHostCustodyChallengeFailureDetail::try_new(params);

    // Assert
    assert_eq!(outcome.as_ref().err(), None);
    let Ok(detail) = outcome else {
        return;
    };
    assert_eq!(detail.object_role(), SeedHostObjectRole::Sidecar);
    assert_eq!(detail.target_root(), &bao_root);
    assert_eq!(detail.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(detail.challenge_form(), Some(form));
    assert_eq!(detail.challenged_leaf_index(), Some(9_u64));
    assert_eq!(
        detail.observed_custody_state(),
        Some(SeedHostCustodyState::ResumingTransfer)
    );
    assert_eq!(
        detail.failure_kind(),
        SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState
    );
} // challenge_failure_detail_admits_valid_metadata_and_exposes_getters

/// Covers: SW-03, BRANCH-HOLDING-CONFLICT-DETAIL-STATE-OR-OBLIGATED-REFUSED
/// Contract: SeedHostHoldingConflictDetail::try_new refuses HoldingNotFound carrying holding or custody state, and refuses ObligatedHoldingNonEvictable or ObligatedHoldingDowngradeForbidden lacking Some(SeedHostHoldingKind::Obligated).
/// Arrange: four parameter records covering HoldingNotFound with current_holding_kind, HoldingNotFound with current_custody_state, ObligatedHoldingNonEvictable with Some(Voluntary), and ObligatedHoldingDowngradeForbidden with None.
/// Act: invoke SeedHostHoldingConflictDetail::try_new on all four records.
/// Assert: absent-holding cases fail with AbsentHoldingCarriesCurrentState and obligated-conflict cases fail with ObligatedConflictRequiresObligatedHoldingKind.
#[test]
fn holding_conflict_detail_refuses_state_on_absent_holding_and_non_obligated_retention() {
    // Arrange
    let absent_with_holding = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            conflict_kind: Some(SeedHostHoldingConflictKind::HoldingNotFound),
            current_holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            current_custody_state: Some(None),
            ..Default::default()
        },
    );
    let absent_with_state = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            conflict_kind: Some(SeedHostHoldingConflictKind::HoldingNotFound),
            current_holding_kind: Some(None),
            current_custody_state: Some(Some(SeedHostCustodyState::Provisional)),
            ..Default::default()
        },
    );
    let non_evictable_voluntary = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            conflict_kind: Some(SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable),
            current_holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
            ..Default::default()
        },
    );
    let downgrade_missing_kind = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            conflict_kind: Some(SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden),
            current_holding_kind: Some(None),
            ..Default::default()
        },
    );

    // Act
    let r1 = SeedHostHoldingConflictDetail::try_new(absent_with_holding);
    let r2 = SeedHostHoldingConflictDetail::try_new(absent_with_state);
    let r3 = SeedHostHoldingConflictDetail::try_new(non_evictable_voluntary);
    let r4 = SeedHostHoldingConflictDetail::try_new(downgrade_missing_kind);

    // Assert
    assert_eq!(
        r1,
        Err(SeedHostValidationError::AbsentHoldingCarriesCurrentState)
    );
    assert_eq!(
        r2,
        Err(SeedHostValidationError::AbsentHoldingCarriesCurrentState)
    );
    assert_eq!(
        r3,
        Err(
            SeedHostValidationError::ObligatedConflictRequiresObligatedHoldingKind {
                actual_holding_kind: Some(SeedHostHoldingKind::Voluntary),
            }
        )
    );
    assert_eq!(
        r4,
        Err(
            SeedHostValidationError::ObligatedConflictRequiresObligatedHoldingKind {
                actual_holding_kind: None,
            }
        )
    );
} // holding_conflict_detail_refuses_state_on_absent_holding_and_non_obligated_retention

/// Covers: SW-03, BRANCH-HOLDING-CONFLICT-DETAIL-ROLE-OR-SCHEME-REFUSED
/// Contract: SeedHostHoldingConflictDetail::try_new refuses parameter_set_digest on Ciphertext, expected_geometry_form on Sidecar, and expected_locator_form scheme mismatches against target_root.
/// Arrange: Ciphertext with Some(parameter_set_digest), Sidecar with Some(expected_geometry_form), and CtMerkle512_4kV1 root with Blake3Bao1k expected_locator_form.
/// Act: invoke SeedHostHoldingConflictDetail::try_new on all three records.
/// Assert: role mismatches return ConflictMetadataIncompatibleWithObjectRole and scheme mismatch returns ConflictLocatorSchemeMismatch.
#[test]
fn holding_conflict_detail_refuses_role_incompatible_metadata_and_locator_scheme_mismatch() {
    // Arrange
    let ciphertext_with_digest = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            object_role: Some(SeedHostObjectRole::Ciphertext),
            parameter_set_digest: Some(Some(build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ))),
            ..Default::default()
        },
    );
    let sidecar_with_geometry = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            expected_geometry_form: Some(Some(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            })),
            ..Default::default()
        },
    );
    let locator_scheme_mismatch = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            target_root: Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: None,
            })),
            expected_locator_form: Some(Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            })),
            ..Default::default()
        },
    );

    // Act
    let r_cipher = SeedHostHoldingConflictDetail::try_new(ciphertext_with_digest);
    let r_sidecar = SeedHostHoldingConflictDetail::try_new(sidecar_with_geometry);
    let r_locator = SeedHostHoldingConflictDetail::try_new(locator_scheme_mismatch);

    // Assert
    assert_eq!(
        r_cipher,
        Err(
            SeedHostValidationError::ConflictMetadataIncompatibleWithObjectRole {
                object_role: SeedHostObjectRole::Ciphertext,
            }
        )
    );
    assert_eq!(
        r_sidecar,
        Err(
            SeedHostValidationError::ConflictMetadataIncompatibleWithObjectRole {
                object_role: SeedHostObjectRole::Sidecar,
            }
        )
    );
    assert_eq!(
        r_locator,
        Err(SeedHostValidationError::ConflictLocatorSchemeMismatch {
            root_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
} // holding_conflict_detail_refuses_role_incompatible_metadata_and_locator_scheme_mismatch

/// Covers: SW-03, BRANCH-HOLDING-CONFLICT-DETAIL-TRY-NEW-VALID
/// Contract: SeedHostHoldingConflictDetail::try_new admits valid Sidecar and HoldingNotFound records and exposes every field and scheme_id via borrow and copy getters.
/// Arrange: a Sidecar ImmutableMetadataMismatch record carrying DeploymentId, ParameterSetDigest, Blake3Bao1k root and locator form, Obligated retention, and VerifiedPaused state, plus a HoldingNotFound Ciphertext record with None holding/custody state.
/// Act: construct both SeedHostHoldingConflictDetail records and query every getter.
/// Assert: both return Ok and all getters match the exact inputs.
#[test]
fn holding_conflict_detail_admits_valid_records_and_exposes_getters() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let dep_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let loc_form = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let sidecar_params = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            target_root: Some(bao_root),
            deployment_id: Some(Some(dep_id.clone())),
            parameter_set_digest: Some(Some(digest.clone())),
            expected_geometry_form: Some(None),
            expected_locator_form: Some(Some(loc_form)),
            current_holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
            current_custody_state: Some(Some(SeedHostCustodyState::VerifiedPaused)),
            conflict_kind: Some(SeedHostHoldingConflictKind::ImmutableMetadataMismatch),
        },
    );
    let not_found_params = build_seed_host_holding_conflict_detail_constructor_params(
        SeedHostHoldingConflictDetailConstructorParamsOverrides {
            conflict_kind: Some(SeedHostHoldingConflictKind::HoldingNotFound),
            ..Default::default()
        },
    );

    // Act
    let sidecar_res = SeedHostHoldingConflictDetail::try_new(sidecar_params);
    let not_found_res = SeedHostHoldingConflictDetail::try_new(not_found_params);

    // Assert
    assert_eq!(sidecar_res.as_ref().err(), None);
    assert_eq!(not_found_res.as_ref().err(), None);
    let (Ok(sidecar), Ok(not_found)) = (sidecar_res, not_found_res) else {
        return;
    };
    assert_eq!(sidecar.object_role(), SeedHostObjectRole::Sidecar);
    assert_eq!(sidecar.target_root(), &bao_root);
    assert_eq!(sidecar.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(sidecar.deployment_id(), Some(&dep_id));
    assert_eq!(sidecar.parameter_set_digest(), Some(&digest));
    assert_eq!(sidecar.expected_geometry_form(), None);
    assert_eq!(sidecar.expected_locator_form(), Some(loc_form));
    assert_eq!(
        sidecar.current_holding_kind(),
        Some(SeedHostHoldingKind::Obligated)
    );
    assert_eq!(
        sidecar.current_custody_state(),
        Some(SeedHostCustodyState::VerifiedPaused)
    );
    assert_eq!(
        sidecar.conflict_kind(),
        SeedHostHoldingConflictKind::ImmutableMetadataMismatch
    );
    assert_eq!(not_found.current_holding_kind(), None);
    assert_eq!(not_found.current_custody_state(), None);
    assert_eq!(
        not_found.conflict_kind(),
        SeedHostHoldingConflictKind::HoldingNotFound
    );
} // holding_conflict_detail_admits_valid_records_and_exposes_getters

/// Covers: SW-04, BRANCH-CHALLENGE-FAILURE-DETAIL-NEW-INFALLIBLE
/// Contract: SeedHostCustodyChallengeFailureDetail::new infallibly constructs scheme-aligned challenge failure details across AuditPacket/Request shapes and UnverifiedCustodyState/verified failure states.
/// Arrange: Blake3Bao1k Sidecar AuditPacket UnverifiedCustodyState(ResumingTransfer) parameters and default CtMerkle512_4kV1 Ciphertext Request MerkleAuthenticationInvalid parameters.
/// Act: invoke SeedHostCustodyChallengeFailureDetail::new on both typed parameter records.
/// Assert: both details expose scheme-aligned challenge_form descriptors and exact role, leaf index, custody state, and failure_kind projections.
#[test]
fn challenge_failure_detail_new_constructs_every_valid_shape_and_state_infallibly() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let unverified_params = build_seed_host_custody_challenge_failure_detail_params(
        SeedHostCustodyChallengeFailureDetailParamsOverrides {
            object_role: Some(SeedHostObjectRole::Sidecar),
            target_root: Some(bao_root),
            challenge_shape: Some(Some(SeedHostChallengePacketShape::AuditPacket {
                codec_kind: MerkleCodecKind::EvmAbi,
            })),
            challenged_leaf_index: Some(Some(11_u64)),
            failure_state: Some(
                SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                    observed_custody_state: Some(SeedHostUnverifiedCustodyState::ResumingTransfer),
                },
            ),
        },
    );
    let default_params = build_seed_host_custody_challenge_failure_detail_params(
        SeedHostCustodyChallengeFailureDetailParamsOverrides::default(),
    );

    // Act
    let unverified_detail = SeedHostCustodyChallengeFailureDetail::new(unverified_params);
    let default_detail = SeedHostCustodyChallengeFailureDetail::new(default_params);

    // Assert
    assert_eq!(unverified_detail.object_role(), SeedHostObjectRole::Sidecar);
    assert_eq!(
        unverified_detail.scheme_id(),
        CommitmentSchemeId::Blake3Bao1k
    );
    assert_eq!(
        unverified_detail.challenge_form(),
        Some(MerkleCustodyChallengeForm::AuditPacket {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
    assert_eq!(unverified_detail.challenged_leaf_index(), Some(11_u64));
    assert_eq!(
        unverified_detail.observed_custody_state(),
        Some(SeedHostCustodyState::ResumingTransfer)
    );
    assert_eq!(
        unverified_detail.failure_kind(),
        SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState
    );
    assert_eq!(default_detail.object_role(), SeedHostObjectRole::Ciphertext);
    assert_eq!(
        default_detail.scheme_id(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        default_detail.challenge_form(),
        Some(MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })
    );
    assert_eq!(default_detail.challenged_leaf_index(), Some(0_u64));
    assert_eq!(
        default_detail.failure_kind(),
        SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid
    );
    assert_eq!(
        default_detail.observed_custody_state(),
        Some(SeedHostCustodyState::VerifiedSeeding)
    );
} // challenge_failure_detail_new_constructs_every_valid_shape_and_state_infallibly

/// Covers: SW-03, BRANCH-HOLDING-CONFLICT-DETAIL-NEW-INFALLIBLE
/// Contract: SeedHostHoldingConflictDetail::new infallibly constructs valid holding-conflict details across Ciphertext/Sidecar role metadata, target_root-derived SwarmLocatorForm descriptors, and HoldingNotFound/obligated/transition conflict states.
/// Arrange: a Sidecar Blake3Bao1k ObligatedHoldingDowngradeForbidden parameter record and a Ciphertext CtMerkle512_4kV1 HoldingNotFound parameter record.
/// Act: invoke SeedHostHoldingConflictDetail::new on both typed parameter records.
/// Assert: Sidecar detail carries Sidecar role, Some(&digest), None expected_geometry_form, Blake3Bao1k MerkleStreamDeploymentSidecar locator form, Some(Obligated), Some(VerifiedPaused), and ObligatedHoldingDowngradeForbidden; HoldingNotFound detail carries Ciphertext role, None parameter_set_digest, Ciphertext FieldFrame expected_geometry_form, None expected_locator_form, None holding/custody state, and HoldingNotFound.
#[test]
fn holding_conflict_detail_new_constructs_every_valid_role_locator_and_conflict_state_infallibly() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let sidecar_params = build_seed_host_holding_conflict_detail_params(
        SeedHostHoldingConflictDetailParamsOverrides {
            role_metadata: Some(SeedHostHoldingRoleMetadata::Sidecar {
                parameter_set_digest: Some(digest.clone()),
            }),
            target_root: Some(bao_root),
            expected_locator_shape: Some(Some(build_seed_host_expected_locator_shape(
                SeedHostExpectedLocatorShapeOverrides {
                    locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
                    scope: Some(SwarmLocatorScope::DeploymentSidecar),
                    codec_kind: Some(SwarmCodecKind::EvmAbi),
                },
            ))),
            conflict_state: Some(
                SeedHostHoldingConflictState::ObligatedHoldingDowngradeForbidden {
                    current_custody_state: Some(SeedHostCustodyState::VerifiedPaused),
                },
            ),
            ..Default::default()
        },
    );
    let not_found_params = build_seed_host_holding_conflict_detail_params(
        SeedHostHoldingConflictDetailParamsOverrides {
            expected_locator_shape: Some(None),
            conflict_state: Some(SeedHostHoldingConflictState::HoldingNotFound),
            ..Default::default()
        },
    );

    // Act
    let sidecar_detail = SeedHostHoldingConflictDetail::new(sidecar_params);
    let not_found_detail = SeedHostHoldingConflictDetail::new(not_found_params);

    // Assert
    assert_eq!(sidecar_detail.object_role(), SeedHostObjectRole::Sidecar);
    assert_eq!(sidecar_detail.parameter_set_digest(), Some(&digest));
    assert_eq!(sidecar_detail.expected_geometry_form(), None);
    assert_eq!(
        sidecar_detail.expected_locator_form(),
        Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        })
    );
    assert_eq!(
        sidecar_detail.current_holding_kind(),
        Some(SeedHostHoldingKind::Obligated)
    );
    assert_eq!(
        sidecar_detail.current_custody_state(),
        Some(SeedHostCustodyState::VerifiedPaused)
    );
    assert_eq!(
        sidecar_detail.conflict_kind(),
        SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden
    );
    assert_eq!(
        not_found_detail.object_role(),
        SeedHostObjectRole::Ciphertext
    );
    assert_eq!(not_found_detail.parameter_set_digest(), None);
    assert_eq!(
        not_found_detail.expected_geometry_form(),
        Some(PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        })
    );
    assert_eq!(not_found_detail.expected_locator_form(), None);
    assert_eq!(not_found_detail.current_holding_kind(), None);
    assert_eq!(not_found_detail.current_custody_state(), None);
    assert_eq!(
        not_found_detail.conflict_kind(),
        SeedHostHoldingConflictKind::HoldingNotFound
    );
} // holding_conflict_detail_new_constructs_every_valid_role_locator_and_conflict_state_infallibly
