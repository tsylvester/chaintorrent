//! Reusable `test-support` control, host-baseline seeding, drift simulation, and snapshot builders for [`super`].

use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootProduct, MerkleRootProductConstructorParamsOverrides,
    build_merkle_root_product,
};

use crate::declaration::{
    RedirectLoopbackPort, RedirectMemberDeclaration, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopedBinding, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState, build_redirect_member_declaration,
    build_redirect_passthrough_count,
};
use crate::reconcile::ValidatedRedirectBindingParts;

use super::interface::{
    AdvanceRedirectSubstituteClockParams, AdvanceRedirectSubstituteClockPayload,
    InspectRedirectSubstituteSnapshotParams, InspectRedirectSubstituteSnapshotPayload,
    RedirectSubstituteClockAdvanced, RedirectSubstituteDriftInjected,
    RedirectSubstituteHostConfigSummary, RedirectSubstituteSnapshot, RedirectSubstituteState,
    RedirectSubstituteStateTransitioned, SeedRedirectHostConfigParams,
    SeedRedirectHostConfigPayload, SimulateRedirectConfigDriftParams,
    SimulateRedirectConfigDriftPayload, TransitionRedirectSubstituteStateParams,
    TransitionRedirectSubstituteStatePayload,
};
use super::mock::{
    DEFAULT_INITIAL_UNIX_MILLIS, DEFAULT_PRESENT_ROOT_FORM, build_default_prior_absent_baseline,
};

const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000_u64;
const DEFAULT_DRIFT_SEED: [u8; 32] = [0xD1_u8; 32];

/// Optional field overrides for [`build_transition_redirect_substitute_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionRedirectSubstituteStateParamsOverrides {
    /// Optional replacement target [`RedirectSubstituteState`].
    pub target_state: Option<RedirectSubstituteState>,
}

/// Builds valid [`TransitionRedirectSubstituteStateParams`].
#[must_use]
pub const fn build_transition_redirect_substitute_state_params(
    overrides: TransitionRedirectSubstituteStateParamsOverrides,
) -> TransitionRedirectSubstituteStateParams {
    TransitionRedirectSubstituteStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => RedirectSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_redirect_substitute_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionRedirectSubstituteStatePayloadOverrides;

/// Builds valid [`TransitionRedirectSubstituteStatePayload`].
#[must_use]
pub const fn build_transition_redirect_substitute_state_payload(
    _overrides: TransitionRedirectSubstituteStatePayloadOverrides,
) -> TransitionRedirectSubstituteStatePayload {
    TransitionRedirectSubstituteStatePayload
}

/// Optional field overrides for [`build_redirect_substitute_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectSubstituteStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<RedirectSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<RedirectSubstituteState>,
}

/// Builds valid [`RedirectSubstituteStateTransitioned`].
#[must_use]
pub const fn build_redirect_substitute_state_transitioned(
    overrides: RedirectSubstituteStateTransitionedOverrides,
) -> RedirectSubstituteStateTransitioned {
    RedirectSubstituteStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => RedirectSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => RedirectSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_advance_redirect_substitute_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceRedirectSubstituteClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceRedirectSubstituteClockParams`].
#[must_use]
pub const fn build_advance_redirect_substitute_clock_params(
    overrides: AdvanceRedirectSubstituteClockParamsOverrides,
) -> AdvanceRedirectSubstituteClockParams {
    AdvanceRedirectSubstituteClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_advance_redirect_substitute_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvanceRedirectSubstituteClockPayloadOverrides;

/// Builds valid [`AdvanceRedirectSubstituteClockPayload`].
#[must_use]
pub const fn build_advance_redirect_substitute_clock_payload(
    _overrides: AdvanceRedirectSubstituteClockPayloadOverrides,
) -> AdvanceRedirectSubstituteClockPayload {
    AdvanceRedirectSubstituteClockPayload
}

/// Optional field overrides for [`build_redirect_substitute_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectSubstituteClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`RedirectSubstituteClockAdvanced`].
#[must_use]
pub const fn build_redirect_substitute_clock_advanced(
    overrides: RedirectSubstituteClockAdvancedOverrides,
) -> RedirectSubstituteClockAdvanced {
    let previous = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    let current = match overrides.current_unix_millis {
        Some(ts) => ts,
        None => previous.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
    };
    RedirectSubstituteClockAdvanced {
        previous_unix_millis: previous,
        current_unix_millis: current,
    }
}

/// Optional field overrides for [`build_seed_redirect_host_config_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedRedirectHostConfigParamsOverrides {
    /// Optional replacement target [`RedirectScope`].
    pub scope: Option<RedirectScope>,
    /// Optional replacement [`RedirectScopedBindingForm`].
    pub scoped_binding_form: Option<RedirectScopedBindingForm>,
    /// Optional replacement [`RedirectPresentRootForm`].
    pub prior_config_root_form: Option<RedirectPresentRootForm>,
}

/// Builds valid [`SeedRedirectHostConfigParams`].
#[must_use]
pub const fn build_seed_redirect_host_config_params(
    overrides: SeedRedirectHostConfigParamsOverrides,
) -> SeedRedirectHostConfigParams {
    SeedRedirectHostConfigParams {
        scope: match overrides.scope {
            Some(scope) => scope,
            None => RedirectScope::User,
        },
        scoped_binding_form: match overrides.scoped_binding_form {
            Some(form) => form,
            None => RedirectScopedBindingForm::User,
        },
        prior_config_root_form: match overrides.prior_config_root_form {
            Some(form) => form,
            None => DEFAULT_PRESENT_ROOT_FORM,
        },
    }
}

/// Optional field overrides for [`build_seed_redirect_host_config_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedRedirectHostConfigPayloadOverrides {
    /// Optional replacement [`RedirectScopedBinding`].
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional replacement [`RedirectPriorConfigBaseline`].
    pub prior_baseline: Option<RedirectPriorConfigBaseline>,
}

/// Builds valid [`SeedRedirectHostConfigPayload`].
#[must_use]
pub fn build_seed_redirect_host_config_payload(
    overrides: SeedRedirectHostConfigPayloadOverrides,
) -> SeedRedirectHostConfigPayload {
    SeedRedirectHostConfigPayload {
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(RedirectScopedBinding::User),
        prior_baseline: overrides
            .prior_baseline
            .unwrap_or_else(build_default_prior_absent_baseline),
    }
}

/// Optional field overrides for [`build_simulate_redirect_config_drift_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimulateRedirectConfigDriftParamsOverrides {
    /// Optional replacement target [`RedirectScope`].
    pub scope: Option<RedirectScope>,
    /// Optional replacement [`RedirectScopedBindingForm`].
    pub scoped_binding_form: Option<RedirectScopedBindingForm>,
    /// Optional replacement [`RedirectPresentRootForm`].
    pub drifted_root_form: Option<RedirectPresentRootForm>,
    /// Optional replacement `32`-byte `drift_seed`.
    pub drift_seed: Option<[u8; 32]>,
}

/// Builds valid [`SimulateRedirectConfigDriftParams`].
#[must_use]
pub const fn build_simulate_redirect_config_drift_params(
    overrides: SimulateRedirectConfigDriftParamsOverrides,
) -> SimulateRedirectConfigDriftParams {
    SimulateRedirectConfigDriftParams {
        scope: match overrides.scope {
            Some(scope) => scope,
            None => RedirectScope::User,
        },
        scoped_binding_form: match overrides.scoped_binding_form {
            Some(form) => form,
            None => RedirectScopedBindingForm::User,
        },
        drifted_root_form: match overrides.drifted_root_form {
            Some(form) => form,
            None => DEFAULT_PRESENT_ROOT_FORM,
        },
        drift_seed: match overrides.drift_seed {
            Some(seed) => seed,
            None => DEFAULT_DRIFT_SEED,
        },
    }
}

/// Optional field overrides for [`build_simulate_redirect_config_drift_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimulateRedirectConfigDriftPayloadOverrides {
    /// Optional replacement [`RedirectScopedBinding`].
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional explicit replacement passthrough count (`Some(None)` clears explicitly).
    pub replacement_passthrough_count: Option<Option<RedirectPassthroughCount>>,
}

/// Builds valid [`SimulateRedirectConfigDriftPayload`].
#[must_use]
pub fn build_simulate_redirect_config_drift_payload(
    overrides: SimulateRedirectConfigDriftPayloadOverrides,
) -> SimulateRedirectConfigDriftPayload {
    SimulateRedirectConfigDriftPayload {
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(RedirectScopedBinding::User),
        replacement_passthrough_count: overrides.replacement_passthrough_count.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_substitute_host_config_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectSubstituteHostConfigSummaryOverrides {
    /// Optional replacement [`ValidatedRedirectBindingParts`].
    pub target_binding: Option<ValidatedRedirectBindingParts>,
    /// Optional replacement `present`.
    pub present: Option<bool>,
    /// Optional explicit `current_config_root` (`Some(None)` clears explicitly).
    pub current_config_root: Option<Option<MerkleRoot>>,
    /// Optional replacement `preserved_passthrough_count`.
    pub preserved_passthrough_count: Option<RedirectPassthroughCount>,
    /// Optional explicit `active_lifecycle_state`.
    pub active_lifecycle_state: Option<Option<RedirectSnapshotLifecycleState>>,
    /// Optional explicit `active_loopback_port`.
    pub active_loopback_port: Option<Option<RedirectLoopbackPort>>,
    /// Optional replacement `drifted_externally`.
    pub drifted_externally: Option<bool>,
}

/// Builds valid [`RedirectSubstituteHostConfigSummary`].
#[must_use]
pub fn build_redirect_substitute_host_config_summary(
    overrides: RedirectSubstituteHostConfigSummaryOverrides,
) -> RedirectSubstituteHostConfigSummary {
    RedirectSubstituteHostConfigSummary {
        target_binding: overrides
            .target_binding
            .unwrap_or(ValidatedRedirectBindingParts::User),
        present: overrides.present.unwrap_or(false),
        current_config_root: overrides.current_config_root.unwrap_or(None),
        preserved_passthrough_count: overrides.preserved_passthrough_count.unwrap_or_else(|| {
            build_redirect_passthrough_count(RedirectPassthroughCountConstructorParamsOverrides {
                count: Some(0),
            })
        }),
        active_lifecycle_state: overrides.active_lifecycle_state.unwrap_or(None),
        active_loopback_port: overrides.active_loopback_port.unwrap_or(None),
        drifted_externally: overrides.drifted_externally.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_redirect_substitute_drift_injected`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectSubstituteDriftInjectedOverrides {
    /// Optional replacement [`ValidatedRedirectBindingParts`].
    pub target_binding: Option<ValidatedRedirectBindingParts>,
    /// Optional replacement drifted [`MerkleRootProduct`].
    pub drifted_config_root: Option<MerkleRootProduct>,
    /// Optional replacement [`RedirectSubstituteHostConfigSummary`].
    pub summary: Option<RedirectSubstituteHostConfigSummary>,
}

/// Builds valid [`RedirectSubstituteDriftInjected`].
#[must_use]
pub fn build_redirect_substitute_drift_injected(
    overrides: RedirectSubstituteDriftInjectedOverrides,
) -> RedirectSubstituteDriftInjected {
    let target_binding = overrides
        .target_binding
        .unwrap_or(ValidatedRedirectBindingParts::User);
    let drifted_config_root = overrides.drifted_config_root.unwrap_or_else(|| {
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(DEFAULT_PRESENT_ROOT_FORM.into_merkle_root_form()),
            ..Default::default()
        })
    });
    let summary = overrides.summary.unwrap_or_else(|| {
        build_redirect_substitute_host_config_summary(
            RedirectSubstituteHostConfigSummaryOverrides {
                target_binding: Some(target_binding),
                present: Some(true),
                drifted_externally: Some(true),
                ..Default::default()
            },
        )
    });
    RedirectSubstituteDriftInjected {
        target_binding,
        drifted_config_root,
        summary,
    }
}

/// Optional field overrides for [`build_inspect_redirect_substitute_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectRedirectSubstituteSnapshotParamsOverrides {
    /// Optional explicit `scope_filter` (`Some(None)` clears explicitly).
    pub scope_filter: Option<Option<RedirectScope>>,
}

/// Builds valid [`InspectRedirectSubstituteSnapshotParams`].
#[must_use]
pub const fn build_inspect_redirect_substitute_snapshot_params(
    overrides: InspectRedirectSubstituteSnapshotParamsOverrides,
) -> InspectRedirectSubstituteSnapshotParams {
    InspectRedirectSubstituteSnapshotParams {
        scope_filter: match overrides.scope_filter {
            Some(filter) => filter,
            None => None,
        },
    }
}

/// Optional field overrides for [`build_inspect_redirect_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectRedirectSubstituteSnapshotPayloadOverrides;

/// Builds valid [`InspectRedirectSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_redirect_substitute_snapshot_payload(
    _overrides: InspectRedirectSubstituteSnapshotPayloadOverrides,
) -> InspectRedirectSubstituteSnapshotPayload {
    InspectRedirectSubstituteSnapshotPayload
}

/// Optional field overrides for [`build_redirect_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectSubstituteSnapshotOverrides {
    /// Optional replacement [`RedirectMemberDeclaration`].
    pub declaration: Option<RedirectMemberDeclaration>,
    /// Optional replacement [`RedirectSubstituteState`].
    pub active_state: Option<RedirectSubstituteState>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `host_configs`.
    pub host_configs: Option<Vec<RedirectSubstituteHostConfigSummary>>,
    /// Optional replacement `recorded_execution_count`.
    pub recorded_execution_count: Option<usize>,
    /// Optional replacement `reclaimed_context_count`.
    pub reclaimed_context_count: Option<usize>,
}

/// Builds valid [`RedirectSubstituteSnapshot`].
#[must_use]
pub fn build_redirect_substitute_snapshot(
    overrides: RedirectSubstituteSnapshotOverrides,
) -> RedirectSubstituteSnapshot {
    RedirectSubstituteSnapshot {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_redirect_member_declaration(Default::default())),
        active_state: overrides
            .active_state
            .unwrap_or(RedirectSubstituteState::Healthy),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        host_configs: overrides.host_configs.unwrap_or_default(),
        recorded_execution_count: overrides.recorded_execution_count.unwrap_or(0_usize),
        reclaimed_context_count: overrides.reclaimed_context_count.unwrap_or(0_usize),
    }
}
