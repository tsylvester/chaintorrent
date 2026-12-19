//! Reusable `test-support` builders for fault-configuration records and simulated-swarm types in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_fencing_token,
    build_observed_settlement_outcome,
};
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRoot};
use protocol_products::piece_geometry::PieceIndex;

use crate::declaration::{SwarmObjectTargetOverrides, build_swarm_object_target};
use crate::error::{
    CompareInputFingerprintsParamsOverrides, DistinctInputFingerprints,
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides,
    TransportAlreadyClaimedDisposition, TransportDisposition, TransportInterruptionReason,
    TransportLiveLeaseDisposition, TransportPieceVerificationFailureReason,
    TransportReplayedFailureDisposition, build_distinct_input_fingerprints,
    build_synthetic_transport_member_error,
};

use super::TransportSimulatedSwarm;
use super::interface::{
    InspectSimulatedSwarmParams, InspectSimulatedSwarmPayload, SimulatedSwarmCatalogSnapshot,
    SimulatedSwarmObjectKey, TransportAlreadyClaimedFaultConfig, TransportDisconnectRule,
    TransportKeyPayloadMismatchFaultConfig, TransportLiveLeaseFaultConfig,
    TransportMemberSourceFaultConfig, TransportPieceCorruptionRule,
    TransportReplayedFailureFaultConfig, TransportSimulatedSwarmConstructorParams,
    TransportSimulatedWireFraming, TransportSubstituteFaultPersistence,
};

const DEFAULT_VERIFIED_PIECES_BEFORE_INTERRUPTION: u32 = 1;

/// Optional field overrides for [`build_transport_piece_corruption_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportPieceCorruptionRuleOverrides {
    /// Optional replacement [`TransportSimulatedWireFraming`].
    pub wire_framing: Option<TransportSimulatedWireFraming>,
    /// Optional replacement [`TransportPieceVerificationFailureReason`].
    pub failure_reason: Option<TransportPieceVerificationFailureReason>,
    /// Optional replacement `Option<PieceIndex>` target piece selector.
    pub target_piece_index: Option<Option<PieceIndex>>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportPieceCorruptionRule`] defaulting to post-SHA-1 leading-piece streaming Merkle path mismatch (`OneShot`).
#[must_use]
pub fn build_transport_piece_corruption_rule(
    overrides: TransportPieceCorruptionRuleOverrides,
) -> TransportPieceCorruptionRule {
    TransportPieceCorruptionRule {
        wire_framing: overrides
            .wire_framing
            .unwrap_or(TransportSimulatedWireFraming::LegacySha1PieceHashPassed),
        failure_reason: overrides
            .failure_reason
            .unwrap_or(TransportPieceVerificationFailureReason::StreamingMerklePathMismatch),
        target_piece_index: overrides.target_piece_index.unwrap_or(None),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_transport_disconnect_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportDisconnectRuleOverrides {
    /// Optional replacement [`TransportInterruptionReason`].
    pub reason: Option<TransportInterruptionReason>,
    /// Optional replacement maximum verified piece count before interruption.
    pub verified_pieces_before_interruption: Option<u32>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportDisconnectRule`] defaulting to `PeerDisconnected` after `1` verified piece (`OneShot`).
#[must_use]
pub fn build_transport_disconnect_rule(
    overrides: TransportDisconnectRuleOverrides,
) -> TransportDisconnectRule {
    TransportDisconnectRule {
        reason: overrides
            .reason
            .unwrap_or(TransportInterruptionReason::PeerDisconnected),
        verified_pieces_before_interruption: overrides
            .verified_pieces_before_interruption
            .unwrap_or(DEFAULT_VERIFIED_PIECES_BEFORE_INTERRUPTION),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_transport_member_source_fault_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportMemberSourceFaultConfigOverrides {
    /// Optional replacement [`TransportDisposition`].
    pub disposition: Option<TransportDisposition>,
    /// Optional replacement [`SyntheticTransportMemberError`].
    pub member_error: Option<SyntheticTransportMemberError>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportMemberSourceFaultConfig`] defaulting to `PreEffectFailure` with a synthetic opaque member error (`OneShot`).
#[must_use]
pub fn build_transport_member_source_fault_config(
    overrides: TransportMemberSourceFaultConfigOverrides,
) -> TransportMemberSourceFaultConfig {
    TransportMemberSourceFaultConfig {
        disposition: overrides
            .disposition
            .unwrap_or(TransportDisposition::PreEffectFailure),
        member_error:
            overrides.member_error.unwrap_or_else(|| {
                build_synthetic_transport_member_error(
                    SyntheticTransportMemberErrorOverrides::default(),
                )
            }),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_transport_live_lease_fault_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLiveLeaseFaultConfigOverrides {
    /// Optional replacement [`TransportLiveLeaseDisposition`].
    pub disposition: Option<TransportLiveLeaseDisposition>,
    /// Optional replacement [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportLiveLeaseFaultConfig`] defaulting to `PreEffectFailure` (`OneShot`).
#[must_use]
pub fn build_transport_live_lease_fault_config(
    overrides: TransportLiveLeaseFaultConfigOverrides,
) -> TransportLiveLeaseFaultConfig {
    TransportLiveLeaseFaultConfig {
        disposition: overrides
            .disposition
            .unwrap_or(TransportLiveLeaseDisposition::PreEffectFailure),
        active_fencing_token: overrides.active_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_transport_key_payload_mismatch_fault_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportKeyPayloadMismatchFaultConfigOverrides {
    /// Optional replacement [`DistinctInputFingerprints`].
    pub fingerprints: Option<DistinctInputFingerprints>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportKeyPayloadMismatchFaultConfig`] over two distinct input fingerprints (`OneShot`).
#[must_use]
pub fn build_transport_key_payload_mismatch_fault_config(
    overrides: TransportKeyPayloadMismatchFaultConfigOverrides,
) -> TransportKeyPayloadMismatchFaultConfig {
    TransportKeyPayloadMismatchFaultConfig {
        fingerprints: overrides.fingerprints.unwrap_or_else(|| {
            build_distinct_input_fingerprints(CompareInputFingerprintsParamsOverrides::default())
        }),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_transport_already_claimed_fault_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportAlreadyClaimedFaultConfigOverrides {
    /// Optional replacement [`TransportAlreadyClaimedDisposition`].
    pub disposition: Option<TransportAlreadyClaimedDisposition>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportAlreadyClaimedFaultConfig`] defaulting to `ValueRefusal` (`OneShot`).
#[must_use]
pub fn build_transport_already_claimed_fault_config(
    overrides: TransportAlreadyClaimedFaultConfigOverrides,
) -> TransportAlreadyClaimedFaultConfig {
    TransportAlreadyClaimedFaultConfig {
        disposition: overrides
            .disposition
            .unwrap_or(TransportAlreadyClaimedDisposition::ValueRefusal),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_transport_replayed_failure_fault_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportReplayedFailureFaultConfigOverrides {
    /// Optional replacement [`TransportReplayedFailureDisposition`].
    pub disposition: Option<TransportReplayedFailureDisposition>,
    /// Optional replacement [`ObservedSettlementOutcome`].
    pub outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement [`TransportSubstituteFaultPersistence`].
    pub persistence: Option<TransportSubstituteFaultPersistence>,
}

/// Builds a valid [`TransportReplayedFailureFaultConfig`] defaulting to `SettledPostEffectFailure` (`OneShot`).
#[must_use]
pub fn build_transport_replayed_failure_fault_config(
    overrides: TransportReplayedFailureFaultConfigOverrides,
) -> TransportReplayedFailureFaultConfig {
    TransportReplayedFailureFaultConfig {
        disposition: overrides
            .disposition
            .unwrap_or(TransportReplayedFailureDisposition::SettledPostEffectFailure),
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
        persistence: overrides
            .persistence
            .unwrap_or(TransportSubstituteFaultPersistence::OneShot),
    }
}

/// Optional field overrides for [`build_simulated_swarm_object_key`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimulatedSwarmObjectKeyOverrides {
    /// Optional replacement [`MerkleObjectRole`].
    pub object_role: Option<MerkleObjectRole>,
    /// Optional replacement [`MerkleRoot`].
    pub object_root: Option<MerkleRoot>,
    /// Optional replacement total byte length.
    pub total_byte_length: Option<u64>,
    /// Optional replacement piece byte width.
    pub piece_size_bytes: Option<u32>,
    /// Optional replacement total piece count.
    pub piece_count: Option<u64>,
}

/// Builds a valid [`SimulatedSwarmObjectKey`] projected by default from [`build_swarm_object_target`].
#[must_use]
pub fn build_simulated_swarm_object_key(
    overrides: SimulatedSwarmObjectKeyOverrides,
) -> SimulatedSwarmObjectKey {
    let base = SimulatedSwarmObjectKey::from_target(&build_swarm_object_target(
        SwarmObjectTargetOverrides::default(),
    ));
    SimulatedSwarmObjectKey {
        object_role: overrides.object_role.unwrap_or(base.object_role),
        object_root: overrides.object_root.unwrap_or(base.object_root),
        total_byte_length: overrides
            .total_byte_length
            .unwrap_or(base.total_byte_length),
        piece_size_bytes: overrides.piece_size_bytes.unwrap_or(base.piece_size_bytes),
        piece_count: overrides.piece_count.unwrap_or(base.piece_count),
    }
}

/// Optional field overrides for [`build_transport_simulated_swarm_constructor_params`] and [`build_transport_simulated_swarm`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportSimulatedSwarmConstructorParamsOverrides;

/// Builds [`TransportSimulatedSwarmConstructorParams`].
#[must_use]
pub fn build_transport_simulated_swarm_constructor_params(
    overrides: TransportSimulatedSwarmConstructorParamsOverrides,
) -> TransportSimulatedSwarmConstructorParams {
    let _ = overrides;
    TransportSimulatedSwarmConstructorParams
}

/// Builds an empty shared [`TransportSimulatedSwarm`] via [`TransportSimulatedSwarm::new`].
#[must_use]
pub fn build_transport_simulated_swarm(
    overrides: TransportSimulatedSwarmConstructorParamsOverrides,
) -> TransportSimulatedSwarm {
    TransportSimulatedSwarm::new(build_transport_simulated_swarm_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_inspect_simulated_swarm_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSimulatedSwarmParamsOverrides;

/// Builds [`InspectSimulatedSwarmParams`].
#[must_use]
pub fn build_inspect_simulated_swarm_params(
    overrides: InspectSimulatedSwarmParamsOverrides,
) -> InspectSimulatedSwarmParams {
    let _ = overrides;
    InspectSimulatedSwarmParams
}

/// Optional field overrides for [`build_inspect_simulated_swarm_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSimulatedSwarmPayloadOverrides;

/// Builds [`InspectSimulatedSwarmPayload`].
#[must_use]
pub fn build_inspect_simulated_swarm_payload(
    overrides: InspectSimulatedSwarmPayloadOverrides,
) -> InspectSimulatedSwarmPayload {
    let _ = overrides;
    InspectSimulatedSwarmPayload
}

/// Optional field overrides for [`build_simulated_swarm_catalog_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimulatedSwarmCatalogSnapshotOverrides {
    /// Optional replacement `BTreeSet<SimulatedSwarmObjectKey>`.
    pub staged_object_keys: Option<BTreeSet<SimulatedSwarmObjectKey>>,
    /// Optional replacement cumulative registered locator count.
    pub total_registered_locator_count: Option<usize>,
}

/// Builds a [`SimulatedSwarmCatalogSnapshot`] defaulting to an empty catalog.
#[must_use]
pub fn build_simulated_swarm_catalog_snapshot(
    overrides: SimulatedSwarmCatalogSnapshotOverrides,
) -> SimulatedSwarmCatalogSnapshot {
    SimulatedSwarmCatalogSnapshot {
        staged_object_keys: overrides.staged_object_keys.unwrap_or_default(),
        total_registered_locator_count: overrides.total_registered_locator_count.unwrap_or(0),
    }
}
