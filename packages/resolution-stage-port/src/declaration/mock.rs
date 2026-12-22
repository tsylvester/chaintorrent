//! Reusable `test-support` builders for policy, plan-parameter, and static member-declaration structs.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    HealthProbeComponent, ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation,
    ResolutionInnerFamilySlot, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
};
use super::interface_forms_and_policies::{
    ResolutionConsentState, ResolutionConsentStateConstructorParams,
    ResolutionGrantRequestBatchPolicy, ResolutionGrantRequestBatchPolicyConstructorParams,
    ResolutionHealthProbePolicy, ResolutionHealthProbePolicyConstructorParams,
    ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
    ResolutionPrefetchPolicy, ResolutionPrefetchPolicyConstructorParams, ResolutionStageInputForm,
    ResolutionStageMemberDeclaration, ResolutionStageMemberDeclarationConstructorParams,
    ResolutionStageOutputForm, ResolutionStagePlanParameters,
    ResolutionStagePlanParametersConstructorParams,
};

const DEFAULT_HEDGE_DELAY_MILLIS: u64 = 150_u64;
const DEFAULT_GRANT_WAIT_BUDGET_MILLIS: u64 = 5_000_u64;
const DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS: u64 = 2_000_u64;
const DEFAULT_GRANT_REQUEST_BATCH_SIZE: u16 = 32_u16;
const DEFAULT_PREFETCH_CONCURRENCY: u16 = 4_u16;
const DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS: u16 = 64_u16;

/// Optional field overrides for [`build_resolution_consent_state_constructor_params`] and [`build_resolution_consent_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionConsentStateConstructorParamsOverrides {
    /// Optional replacement operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement automatic grant-request consent flag.
    pub automatic_grant_requests_consented: Option<bool>,
    /// Optional replacement ciphertext prefetch consent flag.
    pub ciphertext_prefetch_consented: Option<bool>,
    /// Optional replacement first-run doubling disclosure flag.
    pub first_run_doubling_disclosed: Option<bool>,
}

/// Builds valid [`ResolutionConsentStateConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_consent_state_constructor_params(
    overrides: ResolutionConsentStateConstructorParamsOverrides,
) -> ResolutionConsentStateConstructorParams {
    ResolutionConsentStateConstructorParams {
        operating_mode: overrides
            .operating_mode
            .unwrap_or(ResolutionOperatingMode::DefaultHedged),
        automatic_grant_requests_consented: overrides
            .automatic_grant_requests_consented
            .unwrap_or(true),
        ciphertext_prefetch_consented: overrides.ciphertext_prefetch_consented.unwrap_or(true),
        first_run_doubling_disclosed: overrides.first_run_doubling_disclosed.unwrap_or(true),
    }
}

/// Builds a validated [`ResolutionConsentState`] via [`ResolutionConsentState::try_new`].
#[must_use]
pub fn build_resolution_consent_state(
    overrides: ResolutionConsentStateConstructorParamsOverrides,
) -> ResolutionConsentState {
    ResolutionConsentState::try_new(build_resolution_consent_state_constructor_params(overrides))
        .expect("built ResolutionConsentStateConstructorParams satisfy SI-20 consent invariants")
}

/// Optional field overrides for [`build_resolution_hedge_deadline_policy_constructor_params`] and [`build_resolution_hedge_deadline_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
    /// Optional replacement operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement per-source hedge delay in milliseconds.
    pub hedge_delay_millis: Option<u64>,
    /// Optional replacement bounded wait budget in milliseconds.
    pub bounded_grant_wait_millis: Option<u64>,
    /// Optional replacement ordered source sequence.
    pub source_sequence: Option<Vec<ResolutionSourceStage>>,
    /// Optional replacement non-blocking upstream serve flag.
    pub non_blocking_upstream_serve: Option<bool>,
}

/// Builds valid [`ResolutionHedgeDeadlinePolicyConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_hedge_deadline_policy_constructor_params(
    overrides: ResolutionHedgeDeadlinePolicyConstructorParamsOverrides,
) -> ResolutionHedgeDeadlinePolicyConstructorParams {
    let operating_mode = overrides
        .operating_mode
        .unwrap_or(ResolutionOperatingMode::DefaultHedged);
    ResolutionHedgeDeadlinePolicyConstructorParams {
        operating_mode,
        hedge_delay_millis: overrides
            .hedge_delay_millis
            .unwrap_or(DEFAULT_HEDGE_DELAY_MILLIS),
        bounded_grant_wait_millis: overrides
            .bounded_grant_wait_millis
            .unwrap_or(DEFAULT_GRANT_WAIT_BUDGET_MILLIS),
        source_sequence: overrides
            .source_sequence
            .unwrap_or_else(|| operating_mode.canonical_source_sequence().to_vec()),
        non_blocking_upstream_serve: overrides.non_blocking_upstream_serve.unwrap_or(true),
    }
}

/// Builds a validated [`ResolutionHedgeDeadlinePolicy`] via [`ResolutionHedgeDeadlinePolicy::try_new`].
#[must_use]
pub fn build_resolution_hedge_deadline_policy(
    overrides: ResolutionHedgeDeadlinePolicyConstructorParamsOverrides,
) -> ResolutionHedgeDeadlinePolicy {
    ResolutionHedgeDeadlinePolicy::try_new(
        build_resolution_hedge_deadline_policy_constructor_params(overrides),
    )
    .expect("built ResolutionHedgeDeadlinePolicyConstructorParams satisfy PR-03/PR-08 invariants")
}

/// Optional field overrides for [`build_resolution_grant_request_batch_policy_constructor_params`] and [`build_resolution_grant_request_batch_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionGrantRequestBatchPolicyConstructorParamsOverrides {
    /// Optional replacement maximum grant-request batch size.
    pub max_batch_size: Option<u16>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement `Base` zero-price guard flag.
    pub require_zero_price_on_base: Option<bool>,
    /// Optional replacement mandatory held/absent/dead exclusion flag.
    pub skip_held_absent_and_dead_roots: Option<bool>,
    /// Optional replacement mandatory priced notice-only flag.
    pub priced_assets_notice_only: Option<bool>,
    /// Optional replacement mandatory key/PoP registration prerequisite flag.
    pub require_key_and_pop_registration_ahead: Option<bool>,
}

/// Builds valid [`ResolutionGrantRequestBatchPolicyConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_grant_request_batch_policy_constructor_params(
    overrides: ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
) -> ResolutionGrantRequestBatchPolicyConstructorParams {
    ResolutionGrantRequestBatchPolicyConstructorParams {
        max_batch_size: overrides
            .max_batch_size
            .unwrap_or(DEFAULT_GRANT_REQUEST_BATCH_SIZE),
        caip2_namespace: overrides
            .caip2_namespace
            .unwrap_or(Caip2ChainNamespace::Eip155),
        require_zero_price_on_base: overrides.require_zero_price_on_base.unwrap_or(true),
        skip_held_absent_and_dead_roots: overrides.skip_held_absent_and_dead_roots.unwrap_or(true),
        priced_assets_notice_only: overrides.priced_assets_notice_only.unwrap_or(true),
        require_key_and_pop_registration_ahead: overrides
            .require_key_and_pop_registration_ahead
            .unwrap_or(true),
    }
}

/// Builds a validated [`ResolutionGrantRequestBatchPolicy`] via [`ResolutionGrantRequestBatchPolicy::try_new`].
#[must_use]
pub fn build_resolution_grant_request_batch_policy(
    overrides: ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
) -> ResolutionGrantRequestBatchPolicy {
    ResolutionGrantRequestBatchPolicy::try_new(
        build_resolution_grant_request_batch_policy_constructor_params(overrides),
    )
    .expect(
        "built ResolutionGrantRequestBatchPolicyConstructorParams satisfy PR-10/LC-12 invariants",
    )
}

/// Optional field overrides for [`build_resolution_prefetch_policy_constructor_params`] and [`build_resolution_prefetch_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionPrefetchPolicyConstructorParamsOverrides {
    /// Optional replacement maximum prefetch concurrency.
    pub max_concurrency: Option<u16>,
    /// Optional replacement bandwidth-limit respect flag.
    pub respect_bandwidth_limit: Option<bool>,
    /// Optional replacement metered-network deferral flag.
    pub defer_on_metered_network: Option<bool>,
    /// Optional replacement battery-power deferral flag.
    pub defer_on_battery_power: Option<bool>,
    /// Optional replacement ciphertext store quota flag.
    pub enforce_ciphertext_store_quota: Option<bool>,
    /// Optional replacement pin-and-seed flag.
    pub pin_and_seed_until_grant_lands: Option<bool>,
    /// Optional replacement `SET_MATCH` mismatch refetch flag.
    pub refetch_on_set_mismatch: Option<bool>,
}

/// Builds valid [`ResolutionPrefetchPolicyConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_prefetch_policy_constructor_params(
    overrides: ResolutionPrefetchPolicyConstructorParamsOverrides,
) -> ResolutionPrefetchPolicyConstructorParams {
    ResolutionPrefetchPolicyConstructorParams {
        max_concurrency: overrides
            .max_concurrency
            .unwrap_or(DEFAULT_PREFETCH_CONCURRENCY),
        respect_bandwidth_limit: overrides.respect_bandwidth_limit.unwrap_or(true),
        defer_on_metered_network: overrides.defer_on_metered_network.unwrap_or(true),
        defer_on_battery_power: overrides.defer_on_battery_power.unwrap_or(true),
        enforce_ciphertext_store_quota: overrides.enforce_ciphertext_store_quota.unwrap_or(true),
        pin_and_seed_until_grant_lands: overrides.pin_and_seed_until_grant_lands.unwrap_or(true),
        refetch_on_set_mismatch: overrides.refetch_on_set_mismatch.unwrap_or(true),
    }
}

/// Builds a validated [`ResolutionPrefetchPolicy`] via [`ResolutionPrefetchPolicy::try_new`].
#[must_use]
pub fn build_resolution_prefetch_policy(
    overrides: ResolutionPrefetchPolicyConstructorParamsOverrides,
) -> ResolutionPrefetchPolicy {
    ResolutionPrefetchPolicy::try_new(build_resolution_prefetch_policy_constructor_params(
        overrides,
    ))
    .expect("built ResolutionPrefetchPolicyConstructorParams satisfy PR-11 invariants")
}

/// Optional field overrides for [`build_resolution_health_probe_policy_constructor_params`] and [`build_resolution_health_probe_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionHealthProbePolicyConstructorParamsOverrides {
    /// Optional replacement operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement active health-probe deadline in milliseconds.
    pub probe_deadline_millis: Option<u64>,
    /// Optional replacement required health probe components.
    pub required_components: Option<BTreeSet<HealthProbeComponent>>,
}

/// Builds valid [`ResolutionHealthProbePolicyConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_health_probe_policy_constructor_params(
    overrides: ResolutionHealthProbePolicyConstructorParamsOverrides,
) -> ResolutionHealthProbePolicyConstructorParams {
    let operating_mode = overrides
        .operating_mode
        .unwrap_or(ResolutionOperatingMode::DefaultHedged);
    let required_components = overrides.required_components.unwrap_or_else(|| {
        HealthProbeComponent::ALL
            .into_iter()
            .filter(|component| component.is_admitted_in_mode(operating_mode))
            .collect()
    });
    ResolutionHealthProbePolicyConstructorParams {
        operating_mode,
        probe_deadline_millis: overrides
            .probe_deadline_millis
            .unwrap_or(DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS),
        required_components,
    }
}

/// Builds a validated [`ResolutionHealthProbePolicy`] via [`ResolutionHealthProbePolicy::try_new`].
#[must_use]
pub fn build_resolution_health_probe_policy(
    overrides: ResolutionHealthProbePolicyConstructorParamsOverrides,
) -> ResolutionHealthProbePolicy {
    ResolutionHealthProbePolicy::try_new(build_resolution_health_probe_policy_constructor_params(
        overrides,
    ))
    .expect("built ResolutionHealthProbePolicyConstructorParams satisfy SI-13/SI-20 invariants")
}

/// Optional field overrides for [`build_resolution_stage_plan_parameters_constructor_params`] and [`build_resolution_stage_plan_parameters`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStagePlanParametersConstructorParamsOverrides {
    /// Optional replacement operating mode.
    pub operating_mode: Option<ResolutionOperatingMode>,
    /// Optional replacement stage operation kind.
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Optional replacement validated consent state.
    pub consent_state: Option<ResolutionConsentState>,
    /// Optional replacement validated hedge deadline policy.
    pub hedge_policy: Option<ResolutionHedgeDeadlinePolicy>,
    /// Optional replacement optional grant-request batch policy.
    pub grant_batch_policy: Option<Option<ResolutionGrantRequestBatchPolicy>>,
    /// Optional replacement optional prefetch policy.
    pub prefetch_policy: Option<Option<ResolutionPrefetchPolicy>>,
    /// Optional replacement validated health probe policy.
    pub health_probe_policy: Option<ResolutionHealthProbePolicy>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<ResolutionStageFinalityMode>,
    /// Optional replacement outage packument version ceiling.
    pub outage_packument_max_versions: Option<u16>,
    /// Optional replacement optional admitted release compatibility set form.
    pub admitted_release_set_form: Option<Option<ReleaseCompatibilitySetFormDescriptor>>,
}

/// Builds valid [`ResolutionStagePlanParametersConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_resolution_stage_plan_parameters_constructor_params(
    overrides: ResolutionStagePlanParametersConstructorParamsOverrides,
) -> ResolutionStagePlanParametersConstructorParams {
    let operating_mode = overrides
        .operating_mode
        .unwrap_or(ResolutionOperatingMode::DefaultHedged);
    let is_default_hedged = match operating_mode {
        ResolutionOperatingMode::DefaultHedged => true,
        ResolutionOperatingMode::CacheOnly => false,
    };
    ResolutionStagePlanParametersConstructorParams {
        operating_mode,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        consent_state: overrides.consent_state.unwrap_or_else(|| {
            build_resolution_consent_state(ResolutionConsentStateConstructorParamsOverrides {
                operating_mode: Some(operating_mode),
                automatic_grant_requests_consented: Some(is_default_hedged),
                ciphertext_prefetch_consented: Some(is_default_hedged),
                first_run_doubling_disclosed: Some(is_default_hedged),
            })
        }),
        hedge_policy: overrides.hedge_policy.unwrap_or_else(|| {
            build_resolution_hedge_deadline_policy(
                ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                    operating_mode: Some(operating_mode),
                    ..Default::default()
                },
            )
        }),
        grant_batch_policy: overrides.grant_batch_policy.unwrap_or_else(|| {
            if is_default_hedged {
                Some(build_resolution_grant_request_batch_policy(
                    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides::default(),
                ))
            } else {
                None
            }
        }),
        prefetch_policy: overrides.prefetch_policy.unwrap_or_else(|| {
            if is_default_hedged {
                Some(build_resolution_prefetch_policy(
                    ResolutionPrefetchPolicyConstructorParamsOverrides::default(),
                ))
            } else {
                None
            }
        }),
        health_probe_policy: overrides.health_probe_policy.unwrap_or_else(|| {
            build_resolution_health_probe_policy(
                ResolutionHealthProbePolicyConstructorParamsOverrides {
                    operating_mode: Some(operating_mode),
                    ..Default::default()
                },
            )
        }),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(ResolutionStageFinalityMode::Compensable),
        outage_packument_max_versions: overrides
            .outage_packument_max_versions
            .unwrap_or(DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS),
        admitted_release_set_form: overrides.admitted_release_set_form.unwrap_or(
            if is_default_hedged {
                Some(ReleaseCompatibilitySetFormDescriptor::DualStage)
            } else {
                None
            },
        ),
    }
}

/// Builds a validated [`ResolutionStagePlanParameters`] via [`ResolutionStagePlanParameters::try_new`].
#[must_use]
pub fn build_resolution_stage_plan_parameters(
    overrides: ResolutionStagePlanParametersConstructorParamsOverrides,
) -> ResolutionStagePlanParameters {
    ResolutionStagePlanParameters::try_new(
        build_resolution_stage_plan_parameters_constructor_params(overrides),
    )
    .expect(
        "built ResolutionStagePlanParametersConstructorParams satisfy plan-parameter invariants",
    )
}

/// Optional field overrides for [`build_resolution_stage_member_declaration_constructor_params`] and [`build_resolution_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolutionStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement family member identifier.
    pub member_id: Option<ResolutionStageIdentifier>,
    /// Optional replacement supported operating modes set.
    pub supported_operating_modes: Option<BTreeSet<ResolutionOperatingMode>>,
    /// Optional replacement supported operations set.
    pub supported_operations: Option<BTreeSet<ResolutionStageOperationKind>>,
    /// Optional replacement accepted input forms set.
    pub accepted_input_forms: Option<BTreeSet<ResolutionStageInputForm>>,
    /// Optional replacement emitted output forms set.
    pub emitted_output_forms: Option<BTreeSet<ResolutionStageOutputForm>>,
    /// Optional replacement required cross-slot relations set.
    pub required_cross_slot_relations: Option<BTreeSet<ResolutionCrossSlotRelation>>,
    /// Optional replacement inner family slots set.
    pub inner_family_slots: Option<BTreeSet<ResolutionInnerFamilySlot>>,
    /// Optional replacement supported finality modes set.
    pub supported_finality_modes: Option<BTreeSet<ResolutionStageFinalityMode>>,
    /// Optional replacement irreversible side-effect flag.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement crash-repetition policy.
    pub crash_repetition_policy: Option<ResolutionCrashRepetitionPolicy>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Builds valid [`ResolutionStageMemberDeclarationConstructorParams`] from the canonical static member declaration.
#[must_use]
pub fn build_resolution_stage_member_declaration_constructor_params(
    overrides: ResolutionStageMemberDeclarationConstructorParamsOverrides,
) -> ResolutionStageMemberDeclarationConstructorParams {
    let member_id = overrides
        .member_id
        .unwrap_or(ResolutionStageIdentifier::HedgedResolution);
    let canonical = ResolutionStageMemberDeclaration::for_member(member_id);
    ResolutionStageMemberDeclarationConstructorParams {
        member_id,
        supported_operating_modes: overrides
            .supported_operating_modes
            .unwrap_or_else(|| canonical.supported_operating_modes().clone()),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| canonical.supported_operations().clone()),
        accepted_input_forms: overrides
            .accepted_input_forms
            .unwrap_or_else(|| canonical.accepted_input_forms().clone()),
        emitted_output_forms: overrides
            .emitted_output_forms
            .unwrap_or_else(|| canonical.emitted_output_forms().clone()),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| canonical.required_cross_slot_relations().clone()),
        inner_family_slots: overrides
            .inner_family_slots
            .unwrap_or_else(|| canonical.inner_family_slots().clone()),
        supported_finality_modes: overrides
            .supported_finality_modes
            .unwrap_or_else(|| canonical.supported_finality_modes().clone()),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or_else(|| canonical.performs_irreversible_side_effect()),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or_else(|| canonical.crash_repetition_policy()),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or_else(|| canonical.can_raise_post_admission_refusal()),
        refusal_can_follow_own_effect: overrides
            .refusal_can_follow_own_effect
            .unwrap_or_else(|| canonical.refusal_can_follow_own_effect()),
    }
}

/// Builds a validated [`ResolutionStageMemberDeclaration`] via [`ResolutionStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_resolution_stage_member_declaration(
    overrides: ResolutionStageMemberDeclarationConstructorParamsOverrides,
) -> ResolutionStageMemberDeclaration {
    ResolutionStageMemberDeclaration::try_new(
        build_resolution_stage_member_declaration_constructor_params(overrides),
    )
    .expect(
        "built ResolutionStageMemberDeclarationConstructorParams satisfy declaration invariants",
    )
}
