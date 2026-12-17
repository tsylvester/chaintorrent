//! Unit tests for narrowed closed-set ordering and projections in [`super`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use crate::declaration::{SeedHostCustodyState, SeedHostHoldingKind};

use super::{
    SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureState, SeedHostDisposition, SeedHostDispositionPhase,
    SeedHostExpectedLocatorShapeOverrides, SeedHostHoldingConflictKind,
    SeedHostHoldingConflictState, SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition,
    SeedHostReplayDisposition, SeedHostReplayDispositionNarrowing, SeedHostUnverifiedCustodyState,
    build_seed_host_expected_locator_shape,
};

/// Covers: SW-03, SW-04, BRANCH-NARROWED-CLOSED-SET-PROJECTIONS-AND-NARROWING
/// Contract: narrowed closed-set types maintain strict ascending total Ord over ALL, variants, and fields, partition SeedHostDisposition via classify_phase and narrow_for_replay, and project onto valid wider CustodyState, MerkleCustodyChallengeForm, SwarmLocatorForm, and SeedHostDisposition values.
/// Arrange: ALL slices and ordered variant/field instances for SeedHostUnverifiedCustodyState, SeedHostPreEffectDisposition, SeedHostPostOrInFlightDisposition, SeedHostReplayDisposition, SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureState, SeedHostExpectedLocatorShape, and SeedHostHoldingConflictState.
/// Act: evaluate Ord comparisons, into_custody_state, into_disposition, classify_phase, narrow_for_replay, into_challenge_form, into_locator_form, and failure/conflict state projections.
/// Assert: every parameterless ALL slice and parameterized variant/field sequence is strictly ascending under Ord, every disposition partitions and narrows losslessly, and every shape/state projects onto its exact wider value.
#[test]
fn narrowed_closed_sets_maintain_total_order_projections_and_disposition_narrowings() {
    // Arrange
    let unverified_all = SeedHostUnverifiedCustodyState::ALL;
    let pre_all = SeedHostPreEffectDisposition::ALL;
    let post_all = SeedHostPostOrInFlightDisposition::ALL;
    let replay_all = SeedHostReplayDisposition::ALL;
    let req_ff = SeedHostChallengePacketShape::Request {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let req_abi = SeedHostChallengePacketShape::Request {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let audit_ff = SeedHostChallengePacketShape::AuditPacket {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let scheme = CommitmentSchemeId::CtMerkle512_4kV1;
    let bt = SwarmLocatorKind::BitTorrentV1;
    let ms = SwarmLocatorKind::MerkleStreamNative;
    let ff = SwarmCodecKind::FieldFrame;
    let abi = SwarmCodecKind::EvmAbi;
    let loc_bt_root =
        build_seed_host_expected_locator_shape(SeedHostExpectedLocatorShapeOverrides {
            locator_kind: Some(bt),
            scope: Some(SwarmLocatorScope::RootOnly),
            codec_kind: Some(ff),
        });
    let loc_bt_ct = build_seed_host_expected_locator_shape(SeedHostExpectedLocatorShapeOverrides {
        locator_kind: Some(bt),
        scope: Some(SwarmLocatorScope::DeploymentCiphertext),
        codec_kind: Some(ff),
    });
    let loc_bt_sc = build_seed_host_expected_locator_shape(SeedHostExpectedLocatorShapeOverrides {
        locator_kind: Some(bt),
        scope: Some(SwarmLocatorScope::DeploymentSidecar),
        codec_kind: Some(abi),
    });
    let loc_ms_root =
        build_seed_host_expected_locator_shape(SeedHostExpectedLocatorShapeOverrides {
            locator_kind: Some(ms),
            scope: Some(SwarmLocatorScope::RootOnly),
            codec_kind: Some(ff),
        });
    let loc_ms_ct = build_seed_host_expected_locator_shape(SeedHostExpectedLocatorShapeOverrides {
        locator_kind: Some(ms),
        scope: Some(SwarmLocatorScope::DeploymentCiphertext),
        codec_kind: Some(ff),
    });
    let loc_ms_sc = build_seed_host_expected_locator_shape(SeedHostExpectedLocatorShapeOverrides {
        locator_kind: Some(ms),
        scope: Some(SwarmLocatorScope::DeploymentSidecar),
        codec_kind: Some(abi),
    });
    let locator_cases = [
        (
            loc_bt_root,
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id: scheme,
                codec_kind: ff,
            },
        ),
        (
            loc_bt_ct,
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: scheme,
                codec_kind: ff,
            },
        ),
        (
            loc_bt_sc,
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: scheme,
                codec_kind: abi,
            },
        ),
        (
            loc_ms_root,
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: scheme,
                codec_kind: ff,
            },
        ),
        (
            loc_ms_ct,
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id: scheme,
                codec_kind: ff,
            },
        ),
        (
            loc_ms_sc,
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id: scheme,
                codec_kind: abi,
            },
        ),
    ];
    let seeding = Some(SeedHostCustodyState::VerifiedSeeding);
    let paused = Some(SeedHostCustodyState::VerifiedPaused);
    let provisional = Some(SeedHostCustodyState::Provisional);
    let resuming = Some(SeedHostCustodyState::ResumingTransfer);
    let obligated = Some(SeedHostHoldingKind::Obligated);
    let voluntary = Some(SeedHostHoldingKind::Voluntary);
    let challenge_cases = [
        (
            SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
                observed_custody_state: seeding,
            },
            SeedHostCustodyChallengeFailureKind::FalsePossessionMissingObject,
            seeding,
        ),
        (
            SeedHostCustodyChallengeFailureState::ExternalLocatorUnmapped {
                observed_custody_state: paused,
            },
            SeedHostCustodyChallengeFailureKind::ExternalLocatorUnmapped,
            paused,
        ),
        (
            SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                observed_custody_state: None,
            },
            SeedHostCustodyChallengeFailureKind::ChallengeResponseRelationMismatch,
            None,
        ),
        (
            SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                observed_custody_state: provisional,
            },
            SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid,
            provisional,
        ),
        (
            SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                observed_custody_state: None,
            },
            SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState,
            None,
        ),
        (
            SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                observed_custody_state: Some(SeedHostUnverifiedCustodyState::Provisional),
            },
            SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState,
            provisional,
        ),
        (
            SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                observed_custody_state: Some(SeedHostUnverifiedCustodyState::ResumingTransfer),
            },
            SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState,
            resuming,
        ),
    ];
    let conflict_cases = [
        (
            SeedHostHoldingConflictState::HoldingNotFound,
            SeedHostHoldingConflictKind::HoldingNotFound,
            None,
            None,
        ),
        (
            SeedHostHoldingConflictState::ObligatedHoldingNonEvictable {
                current_custody_state: seeding,
            },
            SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable,
            obligated,
            seeding,
        ),
        (
            SeedHostHoldingConflictState::ObligatedHoldingDowngradeForbidden {
                current_custody_state: None,
            },
            SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden,
            obligated,
            None,
        ),
        (
            SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                current_holding_kind: obligated,
                current_custody_state: provisional,
            },
            SeedHostHoldingConflictKind::InvalidCustodyStateTransition,
            obligated,
            provisional,
        ),
        (
            SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                current_holding_kind: voluntary,
                current_custody_state: provisional,
            },
            SeedHostHoldingConflictKind::InvalidCustodyStateTransition,
            voluntary,
            provisional,
        ),
        (
            SeedHostHoldingConflictState::ImmutableMetadataMismatch {
                current_holding_kind: None,
                current_custody_state: paused,
            },
            SeedHostHoldingConflictKind::ImmutableMetadataMismatch,
            None,
            paused,
        ),
    ];

    // Act
    let phases = SeedHostDisposition::ALL.map(SeedHostDisposition::classify_phase);
    let replay_narrowings = SeedHostDisposition::ALL.map(SeedHostDisposition::narrow_for_replay);

    // Assert
    assert!(unverified_all[0] < unverified_all[1]);
    assert!(pre_all[0] < pre_all[1]);
    assert!(post_all[0] < post_all[1]);
    assert!(replay_all[0] < replay_all[1]);
    assert!(req_ff < req_abi && req_abi < audit_ff);
    for pair in locator_cases.windows(2) {
        assert!(pair[0].0 < pair[1].0);
    }
    for pair in challenge_cases.windows(2) {
        assert!(pair[0].0 < pair[1].0);
    }
    for pair in conflict_cases.windows(2) {
        assert!(pair[0].0 < pair[1].0);
    }
    assert_eq!(
        unverified_all.map(SeedHostUnverifiedCustodyState::into_custody_state),
        [
            SeedHostCustodyState::Provisional,
            SeedHostCustodyState::ResumingTransfer,
        ]
    );
    assert_eq!(
        pre_all.map(SeedHostPreEffectDisposition::into_disposition),
        [
            SeedHostDisposition::ValueRefusal,
            SeedHostDisposition::PreEffectFailure,
        ]
    );
    assert_eq!(
        post_all.map(SeedHostPostOrInFlightDisposition::into_disposition),
        [
            SeedHostDisposition::SettledPostEffectFailure,
            SeedHostDisposition::AmbiguousInFlightFailure,
        ]
    );
    assert_eq!(
        replay_all.map(SeedHostReplayDisposition::into_disposition),
        [
            SeedHostDisposition::ValueRefusal,
            SeedHostDisposition::SettledPostEffectFailure,
        ]
    );
    assert_eq!(
        phases,
        [
            SeedHostDispositionPhase::PreEffect(SeedHostPreEffectDisposition::ValueRefusal),
            SeedHostDispositionPhase::PreEffect(SeedHostPreEffectDisposition::PreEffectFailure),
            SeedHostDispositionPhase::PostOrInFlight(
                SeedHostPostOrInFlightDisposition::SettledPostEffect
            ),
            SeedHostDispositionPhase::PostOrInFlight(
                SeedHostPostOrInFlightDisposition::AmbiguousInFlight
            ),
        ]
    );
    assert_eq!(
        replay_narrowings,
        [
            SeedHostReplayDispositionNarrowing::Admitted(SeedHostReplayDisposition::ValueRefusal),
            SeedHostReplayDispositionNarrowing::Unchanged(SeedHostDisposition::PreEffectFailure),
            SeedHostReplayDispositionNarrowing::Admitted(
                SeedHostReplayDisposition::SettledPostEffect
            ),
            SeedHostReplayDispositionNarrowing::Unchanged(
                SeedHostDisposition::AmbiguousInFlightFailure
            ),
        ]
    );
    assert_eq!(
        req_ff.into_challenge_form(scheme),
        MerkleCustodyChallengeForm::Request {
            scheme_id: scheme,
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    );
    assert_eq!(
        audit_ff.into_challenge_form(CommitmentSchemeId::Blake3Bao1k),
        MerkleCustodyChallengeForm::AuditPacket {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        }
    );
    for (shape, expected_form) in locator_cases {
        assert_eq!(shape.into_locator_form(scheme), expected_form);
    }
    for (state, expected_kind, expected_custody) in challenge_cases {
        assert_eq!(
            (state.failure_kind(), state.observed_custody_state()),
            (expected_kind, expected_custody)
        );
    }
    for (state, expected_kind, expected_holding, expected_custody) in conflict_cases {
        assert_eq!(
            (
                state.conflict_kind(),
                state.current_holding_kind(),
                state.current_custody_state()
            ),
            (expected_kind, expected_holding, expected_custody)
        );
    }
} // narrowed_closed_sets_maintain_total_order_projections_and_disposition_narrowings
