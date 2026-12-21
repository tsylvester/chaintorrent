//! Reusable `test-support` builders for peer-spawning, state-transition, virtual-clock, host-seeding, and snapshot-inspection structs in [`super`].

use super::interface::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, InspectLifecycleSubstituteSnapshotParams,
    InspectLifecycleSubstituteSnapshotPayload, LifecycleHostUnitKey, LifecycleLockStateSeeded,
    LifecycleServiceStateSeeded, LifecycleSimulatedLockEntry, LifecycleSimulatedServiceEntry,
    LifecycleSubstituteClockAdvanced, LifecycleSubstituteState,
    LifecycleSubstituteStateTransitioned, SeedLifecycleLockStateParams,
    SeedLifecycleLockStatePayload, SeedLifecycleServiceStateParams,
    SeedLifecycleServiceStatePayload, SpawnLifecyclePeerInstanceParams,
    SpawnLifecyclePeerInstancePayload, TransitionLifecycleSubstituteStateParams,
    TransitionLifecycleSubstituteStatePayload,
};
use super::mock::{
    DEFAULT_CLOCK_STEP_MILLIS, LifecycleHostUnitKeyOverrides, LifecycleSimulatedLockEntryOverrides,
    LifecycleSimulatedServiceEntryOverrides, build_lifecycle_host_unit_key,
    build_lifecycle_simulated_lock_entry, build_lifecycle_simulated_service_entry,
};

/// Optional field overrides for [`build_spawn_lifecycle_peer_instance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnLifecyclePeerInstanceParamsOverrides;

/// Builds valid [`SpawnLifecyclePeerInstanceParams`].
#[must_use]
pub const fn build_spawn_lifecycle_peer_instance_params(
    _overrides: SpawnLifecyclePeerInstanceParamsOverrides,
) -> SpawnLifecyclePeerInstanceParams {
    SpawnLifecyclePeerInstanceParams
}

/// Optional field overrides for [`build_spawn_lifecycle_peer_instance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnLifecyclePeerInstancePayloadOverrides;

/// Builds valid [`SpawnLifecyclePeerInstancePayload`].
#[must_use]
pub const fn build_spawn_lifecycle_peer_instance_payload(
    _overrides: SpawnLifecyclePeerInstancePayloadOverrides,
) -> SpawnLifecyclePeerInstancePayload {
    SpawnLifecyclePeerInstancePayload
}

/// Optional field overrides for [`build_transition_lifecycle_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionLifecycleSubstituteStateParamsOverrides {
    /// Optional replacement target [`LifecycleSubstituteState`].
    pub target_state: Option<LifecycleSubstituteState>,
}

/// Builds valid [`TransitionLifecycleSubstituteStateParams`].
#[must_use]
pub const fn build_transition_lifecycle_substitute_state_params(
    overrides: TransitionLifecycleSubstituteStateParamsOverrides,
) -> TransitionLifecycleSubstituteStateParams {
    TransitionLifecycleSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => LifecycleSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_lifecycle_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionLifecycleSubstituteStatePayloadOverrides;

/// Builds valid [`TransitionLifecycleSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_lifecycle_substitute_state_payload(
    _overrides: TransitionLifecycleSubstituteStatePayloadOverrides,
) -> TransitionLifecycleSubstituteStatePayload {
    TransitionLifecycleSubstituteStatePayload
}

/// Optional field overrides for [`build_lifecycle_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<LifecycleSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<LifecycleSubstituteState>,
}

/// Builds valid [`LifecycleSubstituteStateTransitioned`].
#[must_use]
pub const fn build_lifecycle_substitute_state_transitioned(
    overrides: LifecycleSubstituteStateTransitionedOverrides,
) -> LifecycleSubstituteStateTransitioned {
    LifecycleSubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => LifecycleSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => LifecycleSubstituteState::PreCustodySupervisorUnavailable,
        },
    }
}

/// Optional field overrides for [`build_advance_lifecycle_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceLifecycleSubstituteClockParams`].
#[must_use]
pub const fn build_advance_lifecycle_substitute_clock_params(
    overrides: AdvanceLifecycleSubstituteClockParamsOverrides,
) -> AdvanceLifecycleSubstituteClockParams {
    AdvanceLifecycleSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_STEP_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_lifecycle_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleSubstituteClockPayloadOverrides;

/// Builds valid [`AdvanceLifecycleSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_lifecycle_substitute_clock_payload(
    _overrides: AdvanceLifecycleSubstituteClockPayloadOverrides,
) -> AdvanceLifecycleSubstituteClockPayload {
    AdvanceLifecycleSubstituteClockPayload
}

/// Optional field overrides for [`build_lifecycle_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`LifecycleSubstituteClockAdvanced`].
#[must_use]
pub const fn build_lifecycle_substitute_clock_advanced(
    overrides: LifecycleSubstituteClockAdvancedOverrides,
) -> LifecycleSubstituteClockAdvanced {
    let previous_unix_millis = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
    };
    let current_unix_millis = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous_unix_millis.saturating_add(DEFAULT_CLOCK_STEP_MILLIS),
    };
    LifecycleSubstituteClockAdvanced {
        previous_unix_millis,
        current_unix_millis,
    }
}

/// Optional field overrides for [`build_seed_lifecycle_lock_state_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedLifecycleLockStateParamsOverrides {
    /// Optional replacement host-unit key.
    pub unit_key: Option<LifecycleHostUnitKey>,
}

/// Builds valid [`SeedLifecycleLockStateParams`].
#[must_use]
pub fn build_seed_lifecycle_lock_state_params(
    overrides: SeedLifecycleLockStateParamsOverrides,
) -> SeedLifecycleLockStateParams {
    SeedLifecycleLockStateParams {
        unit_key: overrides.unit_key.unwrap_or_else(|| {
            build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_seed_lifecycle_lock_state_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedLifecycleLockStatePayloadOverrides {
    /// Optional explicit `Option<LifecycleSimulatedLockEntry>`.
    pub entry: Option<Option<LifecycleSimulatedLockEntry>>,
}

/// Builds valid [`SeedLifecycleLockStatePayload`].
#[must_use]
pub fn build_seed_lifecycle_lock_state_payload(
    overrides: SeedLifecycleLockStatePayloadOverrides,
) -> SeedLifecycleLockStatePayload {
    SeedLifecycleLockStatePayload {
        entry: overrides.entry.unwrap_or_else(|| {
            Some(build_lifecycle_simulated_lock_entry(
                LifecycleSimulatedLockEntryOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_lock_state_seeded`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleLockStateSeededOverrides {
    /// Optional replacement host-unit key.
    pub unit_key: Option<LifecycleHostUnitKey>,
    /// Optional explicit `Option<LifecycleSimulatedLockEntry>` previous entry.
    pub previous_entry: Option<Option<LifecycleSimulatedLockEntry>>,
}

/// Builds valid [`LifecycleLockStateSeeded`].
#[must_use]
pub fn build_lifecycle_lock_state_seeded(
    overrides: LifecycleLockStateSeededOverrides,
) -> LifecycleLockStateSeeded {
    LifecycleLockStateSeeded {
        unit_key: overrides.unit_key.unwrap_or_else(|| {
            build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default())
        }),
        previous_entry: overrides.previous_entry.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_lifecycle_service_state_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedLifecycleServiceStateParamsOverrides {
    /// Optional replacement host-unit key.
    pub unit_key: Option<LifecycleHostUnitKey>,
}

/// Builds valid [`SeedLifecycleServiceStateParams`].
#[must_use]
pub fn build_seed_lifecycle_service_state_params(
    overrides: SeedLifecycleServiceStateParamsOverrides,
) -> SeedLifecycleServiceStateParams {
    SeedLifecycleServiceStateParams {
        unit_key: overrides.unit_key.unwrap_or_else(|| {
            build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_seed_lifecycle_service_state_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedLifecycleServiceStatePayloadOverrides {
    /// Optional explicit `Option<LifecycleSimulatedServiceEntry>`.
    pub entry: Option<Option<LifecycleSimulatedServiceEntry>>,
}

/// Builds valid [`SeedLifecycleServiceStatePayload`].
#[must_use]
pub fn build_seed_lifecycle_service_state_payload(
    overrides: SeedLifecycleServiceStatePayloadOverrides,
) -> SeedLifecycleServiceStatePayload {
    SeedLifecycleServiceStatePayload {
        entry: overrides.entry.unwrap_or_else(|| {
            Some(build_lifecycle_simulated_service_entry(
                LifecycleSimulatedServiceEntryOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_service_state_seeded`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleServiceStateSeededOverrides {
    /// Optional replacement host-unit key.
    pub unit_key: Option<LifecycleHostUnitKey>,
    /// Optional explicit `Option<LifecycleSimulatedServiceEntry>` previous entry.
    pub previous_entry: Option<Option<LifecycleSimulatedServiceEntry>>,
}

/// Builds valid [`LifecycleServiceStateSeeded`].
#[must_use]
pub fn build_lifecycle_service_state_seeded(
    overrides: LifecycleServiceStateSeededOverrides,
) -> LifecycleServiceStateSeeded {
    LifecycleServiceStateSeeded {
        unit_key: overrides.unit_key.unwrap_or_else(|| {
            build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default())
        }),
        previous_entry: overrides.previous_entry.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_inspect_lifecycle_substitute_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectLifecycleSubstituteSnapshotParamsOverrides {
    /// Optional replacement `include_expired_locks` flag.
    pub include_expired_locks: Option<bool>,
}

/// Builds valid [`InspectLifecycleSubstituteSnapshotParams`].
#[must_use]
pub const fn build_inspect_lifecycle_substitute_snapshot_params(
    overrides: InspectLifecycleSubstituteSnapshotParamsOverrides,
) -> InspectLifecycleSubstituteSnapshotParams {
    InspectLifecycleSubstituteSnapshotParams {
        include_expired_locks: match overrides.include_expired_locks {
            Some(flag) => flag,
            None => false,
        },
    }
}

/// Optional field overrides for [`build_inspect_lifecycle_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectLifecycleSubstituteSnapshotPayloadOverrides;

/// Builds valid [`InspectLifecycleSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_lifecycle_substitute_snapshot_payload(
    _overrides: InspectLifecycleSubstituteSnapshotPayloadOverrides,
) -> InspectLifecycleSubstituteSnapshotPayload {
    InspectLifecycleSubstituteSnapshotPayload
}
