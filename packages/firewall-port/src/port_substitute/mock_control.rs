//! Reusable `test-support` builders for seeding, staging, and diagnostic snapshot structs in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallInterfaceTarget,
    FirewallInterfaceTargetConstructorParamsOverrides, FirewallMemberDeclaration,
    FirewallMemberDeclarationConstructorParamsOverrides, FirewallPortRange,
    FirewallPortRangeConstructorParamsOverrides, FirewallRuleAppliedStatus,
    FirewallRuleBaseFormOverrides, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpec,
    FirewallRuleSpecConstructorParamsOverrides, build_firewall_interface_target,
    build_firewall_member_declaration, build_firewall_port_range, build_firewall_rule_base_form,
    build_firewall_rule_label, build_firewall_rule_spec,
};
use crate::port::FirewallPortMappingStatus;

use super::interface::{
    FirewallSubstituteRuleSnapshot, FirewallSubstituteSnapshot, FirewallSubstituteState,
    InspectFirewallSubstituteSnapshotParams, InspectFirewallSubstituteSnapshotPayload,
    SeedFirewallHostRuleParams, SeedFirewallHostRulePayload, StageFirewallInFlightSpecParams,
    StageFirewallInFlightSpecPayload,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

/// Optional field overrides for [`build_seed_firewall_host_rule_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedFirewallHostRuleParamsOverrides {
    /// Optional replacement `applied_status`.
    pub applied_status: Option<FirewallRuleAppliedStatus>,
    /// Optional replacement `port_mapping_status`.
    pub port_mapping_status: Option<FirewallPortMappingStatus>,
    /// Optional explicit `Option<FencingToken>`.
    pub settled_fencing_token: Option<Option<FencingToken>>,
}

/// Builds valid [`SeedFirewallHostRuleParams`].
#[must_use]
pub const fn build_seed_firewall_host_rule_params(
    overrides: SeedFirewallHostRuleParamsOverrides,
) -> SeedFirewallHostRuleParams {
    SeedFirewallHostRuleParams {
        applied_status: match overrides.applied_status {
            Some(status) => status,
            None => FirewallRuleAppliedStatus::Provisional,
        },
        port_mapping_status: match overrides.port_mapping_status {
            Some(status) => status,
            None => FirewallPortMappingStatus::MappedActive,
        },
        settled_fencing_token: match overrides.settled_fencing_token {
            Some(token) => token,
            None => Some(FencingToken::initial()),
        },
    }
}

/// Optional field overrides for [`build_seed_firewall_host_rule_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedFirewallHostRulePayloadOverrides {
    /// Optional replacement [`FirewallRuleSpec`].
    pub rule_spec: Option<FirewallRuleSpec>,
    /// Optional replacement effective [`FirewallPortRange`].
    pub effective_port_range: Option<FirewallPortRange>,
    /// Optional replacement effective [`FirewallInterfaceTarget`].
    pub effective_interface_target: Option<FirewallInterfaceTarget>,
}

/// Builds valid [`SeedFirewallHostRulePayload`].
#[must_use]
pub fn build_seed_firewall_host_rule_payload(
    overrides: SeedFirewallHostRulePayloadOverrides,
) -> SeedFirewallHostRulePayload {
    let rule_spec = overrides.rule_spec.unwrap_or_else(|| {
        build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default())
    });
    let effective_port_range = overrides
        .effective_port_range
        .unwrap_or_else(|| rule_spec.port_range());
    let effective_interface_target = overrides
        .effective_interface_target
        .unwrap_or_else(|| rule_spec.interface_target());
    SeedFirewallHostRulePayload {
        rule_spec,
        effective_port_range,
        effective_interface_target,
    }
}

/// Optional field overrides for [`build_stage_firewall_in_flight_spec_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageFirewallInFlightSpecParamsOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Builds valid [`StageFirewallInFlightSpecParams`].
#[must_use]
pub fn build_stage_firewall_in_flight_spec_params(
    overrides: StageFirewallInFlightSpecParamsOverrides,
) -> StageFirewallInFlightSpecParams {
    StageFirewallInFlightSpecParams {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_stage_firewall_in_flight_spec_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageFirewallInFlightSpecPayloadOverrides {
    /// Optional replacement [`FirewallRuleSpec`].
    pub rule_spec: Option<FirewallRuleSpec>,
}

/// Builds valid [`StageFirewallInFlightSpecPayload`].
#[must_use]
pub fn build_stage_firewall_in_flight_spec_payload(
    overrides: StageFirewallInFlightSpecPayloadOverrides,
) -> StageFirewallInFlightSpecPayload {
    StageFirewallInFlightSpecPayload {
        rule_spec: overrides.rule_spec.unwrap_or_else(|| {
            build_firewall_rule_spec(FirewallRuleSpecConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_inspect_firewall_substitute_snapshot_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectFirewallSubstituteSnapshotParamsOverrides {
    /// Optional explicit `Option<FirewallRuleLabel>` filter.
    pub rule_label_filter: Option<Option<FirewallRuleLabel>>,
}

/// Builds valid [`InspectFirewallSubstituteSnapshotParams`].
#[must_use]
pub fn build_inspect_firewall_substitute_snapshot_params(
    overrides: InspectFirewallSubstituteSnapshotParamsOverrides,
) -> InspectFirewallSubstituteSnapshotParams {
    InspectFirewallSubstituteSnapshotParams {
        rule_label_filter: overrides.rule_label_filter.unwrap_or(None),
    }
}

/// Fieldless overrides struct for [`build_inspect_firewall_substitute_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InspectFirewallSubstituteSnapshotPayloadOverrides;

/// Builds valid [`InspectFirewallSubstituteSnapshotPayload`].
#[must_use]
pub const fn build_inspect_firewall_substitute_snapshot_payload(
    _overrides: InspectFirewallSubstituteSnapshotPayloadOverrides,
) -> InspectFirewallSubstituteSnapshotPayload {
    InspectFirewallSubstituteSnapshotPayload
}

/// Optional field overrides for [`build_firewall_substitute_rule_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallSubstituteRuleSnapshotOverrides {
    /// Optional replacement [`FirewallRuleLabel`].
    pub rule_label: Option<FirewallRuleLabel>,
    /// Optional replacement [`FirewallRuleFormDescriptor`].
    pub rule_form: Option<FirewallRuleFormDescriptor>,
    /// Optional replacement [`FirewallRuleAppliedStatus`].
    pub applied_status: Option<FirewallRuleAppliedStatus>,
    /// Optional replacement effective [`FirewallPortRange`].
    pub effective_port_range: Option<FirewallPortRange>,
    /// Optional replacement effective [`FirewallInterfaceTarget`].
    pub effective_interface_target: Option<FirewallInterfaceTarget>,
    /// Optional replacement [`FirewallPortMappingStatus`].
    pub port_mapping_status: Option<FirewallPortMappingStatus>,
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional explicit `Option<FencingToken>`.
    pub settled_fencing_token: Option<Option<FencingToken>>,
}

/// Builds valid secret-free [`FirewallSubstituteRuleSnapshot`].
#[must_use]
pub fn build_firewall_substitute_rule_snapshot(
    overrides: FirewallSubstituteRuleSnapshotOverrides,
) -> FirewallSubstituteRuleSnapshot {
    let rule_form =
        overrides
            .rule_form
            .unwrap_or_else(|| FirewallRuleFormDescriptor::ApplyConsentedRule {
                base: build_firewall_rule_base_form(FirewallRuleBaseFormOverrides::default()),
                consent_policy: FirewallActiveConsentPolicy::Prompt,
            });
    FirewallSubstituteRuleSnapshot {
        rule_label: overrides.rule_label.unwrap_or_else(|| {
            build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides::default())
        }),
        principal_form: overrides
            .principal_form
            .unwrap_or_else(|| rule_form.base().principal_form),
        rule_form,
        applied_status: overrides
            .applied_status
            .unwrap_or(FirewallRuleAppliedStatus::Provisional),
        effective_port_range: overrides.effective_port_range.unwrap_or_else(|| {
            build_firewall_port_range(FirewallPortRangeConstructorParamsOverrides::default())
        }),
        effective_interface_target: overrides.effective_interface_target.unwrap_or_else(|| {
            build_firewall_interface_target(
                FirewallInterfaceTargetConstructorParamsOverrides::default(),
            )
        }),
        port_mapping_status: overrides
            .port_mapping_status
            .unwrap_or(FirewallPortMappingStatus::MappedActive),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or(Some(FencingToken::initial())),
    }
}

/// Optional field overrides for [`build_firewall_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallSubstituteSnapshotOverrides {
    /// Optional replacement [`FirewallMemberDeclaration`].
    pub declaration: Option<FirewallMemberDeclaration>,
    /// Optional replacement `shared_active_state`.
    pub shared_active_state: Option<FirewallSubstituteState>,
    /// Optional explicit `Option<FirewallSubstituteState>` handle override.
    pub handle_state_override: Option<Option<FirewallSubstituteState>>,
    /// Optional replacement `effective_state`.
    pub effective_state: Option<FirewallSubstituteState>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `staged_spec_count`.
    pub staged_spec_count: Option<usize>,
    /// Optional replacement rule snapshot list.
    pub rules: Option<Vec<FirewallSubstituteRuleSnapshot>>,
}

/// Builds valid secret-free [`FirewallSubstituteSnapshot`].
#[must_use]
pub fn build_firewall_substitute_snapshot(
    overrides: FirewallSubstituteSnapshotOverrides,
) -> FirewallSubstituteSnapshot {
    let shared_active_state = overrides
        .shared_active_state
        .unwrap_or(FirewallSubstituteState::Healthy);
    let handle_state_override = overrides.handle_state_override.unwrap_or(None);
    let effective_state = overrides
        .effective_state
        .unwrap_or_else(|| handle_state_override.unwrap_or(shared_active_state));
    FirewallSubstituteSnapshot {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_firewall_member_declaration(
                FirewallMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        shared_active_state,
        handle_state_override,
        effective_state,
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        staged_spec_count: overrides.staged_spec_count.unwrap_or(0_usize),
        rules: overrides.rules.unwrap_or_default(),
    }
}
