//! Reusable `test-support` builders for challenge-simulation, resuming-transfer, virtual-clock, reconciliation-wiring, and snapshot structs in [`super`].

use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteSnapshot,
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    build_idempotency_store_port_substitute, build_inspect_substitute_snapshot_params,
    build_inspect_substitute_snapshot_payload,
};
use protocol_products::deployment_identity::{
    DeploymentId, ParameterSetDigest, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    MerkleRootProduct, MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    PieceGeometryProduct, PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::declaration::{
    ObjectSeedingDirective, SeedHostCapacitySnapshot, SeedHostCapacitySnapshotOverrides,
    SeedHostDeclaration, SeedHostDeclarationOverrides, SeedHostHoldingKind, SeedHostObjectRole,
    SeedHostPlanParams, SeedHostPlanParamsOverrides, build_seed_host_capacity_snapshot,
    build_seed_host_declaration, build_seed_host_plan_params,
};

use super::interface::{
    AdvanceSeedHostClockParams, AdvanceSeedHostClockPayload, BuildSubstituteReconcileDepsParams,
    BuildSubstituteReconcileDepsPayload, BuildSubstituteReconcileParams,
    BuildSubstituteReconcilePayload, ChallengeSimulationConfigured, ChallengeSimulationTarget,
    ConfigureChallengeSimulationParams, ConfigureChallengeSimulationPayload,
    InspectSeedHostSnapshotParams, InspectSeedHostSnapshotPayload, SeedHostChallengeSimulationMode,
    SeedHostSubstituteSnapshot, SeedHostSubstituteState, StageResumingTransferParams,
    StageResumingTransferPayload,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_RESUMING_TRANSFER_BYTES: u64 = 4_096_u64;

/// Optional field overrides for [`build_configure_challenge_simulation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigureChallengeSimulationParamsOverrides {
    /// Optional replacement `mode`.
    pub mode: Option<SeedHostChallengeSimulationMode>,
}

/// Builds valid [`ConfigureChallengeSimulationParams`].
#[must_use]
pub const fn build_configure_challenge_simulation_params(
    overrides: ConfigureChallengeSimulationParamsOverrides,
) -> ConfigureChallengeSimulationParams {
    ConfigureChallengeSimulationParams {
        mode: match overrides.mode {
            Some(mode) => mode,
            None => SeedHostChallengeSimulationMode::AuthenticCustody,
        },
    }
}

/// Optional field overrides for [`build_configure_challenge_simulation_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigureChallengeSimulationPayloadOverrides {
    /// Optional replacement `target`.
    pub target: Option<ChallengeSimulationTarget>,
}

/// Builds valid [`ConfigureChallengeSimulationPayload`].
#[must_use]
pub const fn build_configure_challenge_simulation_payload(
    overrides: ConfigureChallengeSimulationPayloadOverrides,
) -> ConfigureChallengeSimulationPayload {
    ConfigureChallengeSimulationPayload {
        target: match overrides.target {
            Some(target) => target,
            None => ChallengeSimulationTarget::SubstituteDefault,
        },
    }
}

/// Optional field overrides for [`build_challenge_simulation_configured`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChallengeSimulationConfiguredOverrides {
    /// Optional replacement `previous_mode`.
    pub previous_mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `active_mode`.
    pub active_mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `target`.
    pub target: Option<ChallengeSimulationTarget>,
}

/// Builds valid [`ChallengeSimulationConfigured`].
#[must_use]
pub const fn build_challenge_simulation_configured(
    overrides: ChallengeSimulationConfiguredOverrides,
) -> ChallengeSimulationConfigured {
    ChallengeSimulationConfigured {
        previous_mode: match overrides.previous_mode {
            Some(mode) => mode,
            None => SeedHostChallengeSimulationMode::AuthenticCustody,
        },
        active_mode: match overrides.active_mode {
            Some(mode) => mode,
            None => SeedHostChallengeSimulationMode::AuthenticCustody,
        },
        target: match overrides.target {
            Some(target) => target,
            None => ChallengeSimulationTarget::SubstituteDefault,
        },
    }
}

/// Optional field overrides for [`build_stage_resuming_transfer_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageResumingTransferParamsOverrides {
    /// Optional replacement `object_role`.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement `holding_kind`.
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Optional replacement `seeding_directive`.
    pub seeding_directive: Option<ObjectSeedingDirective>,
    /// Optional replacement `total_byte_length`.
    pub total_byte_length: Option<u64>,
}

/// Builds valid [`StageResumingTransferParams`].
#[must_use]
pub const fn build_stage_resuming_transfer_params(
    overrides: StageResumingTransferParamsOverrides,
) -> StageResumingTransferParams {
    StageResumingTransferParams {
        object_role: match overrides.object_role {
            Some(role) => role,
            None => SeedHostObjectRole::Ciphertext,
        },
        holding_kind: match overrides.holding_kind {
            Some(kind) => kind,
            None => SeedHostHoldingKind::Voluntary,
        },
        seeding_directive: match overrides.seeding_directive {
            Some(dir) => dir,
            None => ObjectSeedingDirective::DoNotSeed,
        },
        total_byte_length: match overrides.total_byte_length {
            Some(len) => len,
            None => DEFAULT_RESUMING_TRANSFER_BYTES,
        },
    }
}

/// Optional field overrides for [`build_stage_resuming_transfer_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageResumingTransferPayloadOverrides {
    /// Optional replacement `object_root`.
    pub object_root: Option<MerkleRootProduct>,
    /// Optional explicit `Option<DeploymentId>`.
    pub deployment_id: Option<Option<DeploymentId>>,
    /// Optional explicit `Option<ParameterSetDigest>`.
    pub parameter_set_digest: Option<Option<ParameterSetDigest>>,
    /// Optional explicit `Option<PieceGeometryProduct>`.
    pub piece_geometry: Option<Option<PieceGeometryProduct>>,
    /// Optional replacement `locators`.
    pub locators: Option<Vec<SwarmLocatorProduct>>,
}

/// Builds valid [`StageResumingTransferPayload`].
#[must_use]
pub fn build_stage_resuming_transfer_payload(
    overrides: StageResumingTransferPayloadOverrides,
) -> StageResumingTransferPayload {
    let object_root = overrides.object_root.unwrap_or_else(|| {
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides::default())
    });
    let is_sidecar = matches!(
        SeedHostObjectRole::try_from_merkle_object_role(object_root.form().role()),
        Ok(SeedHostObjectRole::Sidecar)
    );
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        if is_sidecar {
            Some(build_parameter_set_digest(Default::default()))
        } else {
            None
        }
    });
    let piece_geometry = overrides.piece_geometry.unwrap_or_else(|| {
        if is_sidecar {
            None
        } else {
            Some(build_piece_geometry_product(
                PieceGeometryProductOverrides::default(),
            ))
        }
    });
    StageResumingTransferPayload {
        object_root,
        deployment_id: overrides.deployment_id.unwrap_or(None),
        parameter_set_digest,
        piece_geometry,
        locators: overrides.locators.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_advance_seed_host_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceSeedHostClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceSeedHostClockParams`].
#[must_use]
pub const fn build_advance_seed_host_clock_params(
    overrides: AdvanceSeedHostClockParamsOverrides,
) -> AdvanceSeedHostClockParams {
    AdvanceSeedHostClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_seed_host_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceSeedHostClockPayloadOverrides;

/// Builds valid [`AdvanceSeedHostClockPayload`].
#[must_use]
pub const fn build_advance_seed_host_clock_payload(
    _overrides: AdvanceSeedHostClockPayloadOverrides,
) -> AdvanceSeedHostClockPayload {
    AdvanceSeedHostClockPayload
}

/// Optional field overrides for [`build_substitute_reconcile_deps_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildSubstituteReconcileDepsParamsOverrides;

/// Builds valid [`BuildSubstituteReconcileDepsParams`].
#[must_use]
pub const fn build_substitute_reconcile_deps_params(
    _overrides: BuildSubstituteReconcileDepsParamsOverrides,
) -> BuildSubstituteReconcileDepsParams {
    BuildSubstituteReconcileDepsParams
}

/// Optional field overrides for [`build_substitute_reconcile_deps_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildSubstituteReconcileDepsPayloadOverrides;

/// Builds valid [`BuildSubstituteReconcileDepsPayload`].
#[must_use]
pub const fn build_substitute_reconcile_deps_payload(
    _overrides: BuildSubstituteReconcileDepsPayloadOverrides,
) -> BuildSubstituteReconcileDepsPayload {
    BuildSubstituteReconcileDepsPayload
}

/// Optional field overrides for [`build_substitute_reconcile_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildSubstituteReconcileParamsOverrides {
    /// Optional replacement `seed_host_plan_params`.
    pub seed_host_plan_params: Option<SeedHostPlanParams>,
}

/// Builds valid [`BuildSubstituteReconcileParams`].
#[must_use]
pub fn build_substitute_reconcile_params(
    overrides: BuildSubstituteReconcileParamsOverrides,
) -> BuildSubstituteReconcileParams {
    BuildSubstituteReconcileParams {
        seed_host_plan_params: overrides
            .seed_host_plan_params
            .unwrap_or_else(|| build_seed_host_plan_params(SeedHostPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_substitute_reconcile_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildSubstituteReconcilePayloadOverrides;

/// Builds valid [`BuildSubstituteReconcilePayload`].
#[must_use]
pub const fn build_substitute_reconcile_payload(
    _overrides: BuildSubstituteReconcilePayloadOverrides,
) -> BuildSubstituteReconcilePayload {
    BuildSubstituteReconcilePayload
}

/// Optional field overrides for [`build_inspect_seed_host_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectSeedHostSnapshotParamsOverrides {
    /// Optional explicit `Option<SeedHostObjectRole>` filter.
    pub role_filter: Option<Option<SeedHostObjectRole>>,
}

/// Builds valid [`InspectSeedHostSnapshotParams`].
#[must_use]
pub const fn build_inspect_seed_host_snapshot_params(
    overrides: InspectSeedHostSnapshotParamsOverrides,
) -> InspectSeedHostSnapshotParams {
    InspectSeedHostSnapshotParams {
        role_filter: match overrides.role_filter {
            Some(filter) => filter,
            None => None,
        },
    }
}

/// Optional field overrides for [`build_inspect_seed_host_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectSeedHostSnapshotPayloadOverrides;

/// Builds valid [`InspectSeedHostSnapshotPayload`].
#[must_use]
pub const fn build_inspect_seed_host_snapshot_payload(
    _overrides: InspectSeedHostSnapshotPayloadOverrides,
) -> InspectSeedHostSnapshotPayload {
    InspectSeedHostSnapshotPayload
}

/// Optional field overrides for [`build_seed_host_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostSubstituteSnapshotOverrides {
    /// Optional replacement `declaration`.
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement `active_state`.
    pub active_state: Option<SeedHostSubstituteState>,
    /// Optional replacement `default_challenge_mode`.
    pub default_challenge_mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `lru_sequence`.
    pub lru_sequence: Option<u64>,
    /// Optional replacement `capacity_snapshot`.
    pub capacity_snapshot: Option<SeedHostCapacitySnapshot>,
    /// Optional replacement `total_holding_count`.
    pub total_holding_count: Option<usize>,
    /// Optional replacement `archive_visible_holding_count`.
    pub archive_visible_holding_count: Option<usize>,
    /// Optional replacement `provisional_holding_count`.
    pub provisional_holding_count: Option<usize>,
    /// Optional replacement `resuming_transfer_count`.
    pub resuming_transfer_count: Option<usize>,
    /// Optional replacement `pending_in_flight_stage_count`.
    pub pending_in_flight_stage_count: Option<usize>,
    /// Optional replacement `idempotency_store_snapshot`.
    pub idempotency_store_snapshot: Option<IdempotencyStoreSubstituteSnapshot>,
}

/// Builds valid [`SeedHostSubstituteSnapshot`].
#[must_use]
pub fn build_seed_host_substitute_snapshot(
    overrides: SeedHostSubstituteSnapshotOverrides,
) -> SeedHostSubstituteSnapshot {
    let store_snapshot = overrides.idempotency_store_snapshot.unwrap_or_else(|| {
        let store = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
        );
        store.inspect_snapshot(
            build_inspect_substitute_snapshot_params(
                InspectSubstituteSnapshotParamsOverrides::default(),
            ),
            build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
        )
    });
    SeedHostSubstituteSnapshot {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        active_state: overrides
            .active_state
            .unwrap_or(SeedHostSubstituteState::Healthy),
        default_challenge_mode: overrides
            .default_challenge_mode
            .unwrap_or(SeedHostChallengeSimulationMode::AuthenticCustody),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        lru_sequence: overrides.lru_sequence.unwrap_or(0_u64),
        capacity_snapshot: overrides.capacity_snapshot.unwrap_or_else(|| {
            build_seed_host_capacity_snapshot(SeedHostCapacitySnapshotOverrides::default())
        }),
        total_holding_count: overrides.total_holding_count.unwrap_or(0_usize),
        archive_visible_holding_count: overrides.archive_visible_holding_count.unwrap_or(0_usize),
        provisional_holding_count: overrides.provisional_holding_count.unwrap_or(0_usize),
        resuming_transfer_count: overrides.resuming_transfer_count.unwrap_or(0_usize),
        pending_in_flight_stage_count: overrides.pending_in_flight_stage_count.unwrap_or(0_usize),
        idempotency_store_snapshot: store_snapshot,
    }
}
