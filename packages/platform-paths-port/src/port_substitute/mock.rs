//! Reusable `test-support` builders (`*Overrides` and `build_*`) and production-typed function mock for [`super`].

use std::collections::BTreeMap;
use std::fmt;
use std::future::ready;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, build_execution_stage_idempotency_key,
};

use crate::call::{
    PlatformPathsConsumerContractReport, PlatformPathsContractRunnerParams,
    PlatformPathsContractRunnerPayload, PlatformPathsProducerContractReport,
    PlatformPathsRegisteredMember, build_platform_paths_consumer_contract_report,
    build_platform_paths_contract_runner_params, build_platform_paths_contract_runner_payload,
    build_platform_paths_producer_contract_report,
};
use crate::declaration::{
    PlatformPathsCallBounds, PlatformPathsIdentifier, PlatformPathsInputForms,
    PlatformPathsMemberDeclaration, PlatformPathsMemberDeclarationConstructorParamsOverrides,
    PlatformPathsPlanParameters, build_platform_paths_call_bounds,
    build_platform_paths_input_forms, build_platform_paths_member_declaration,
    build_platform_paths_plan_parameters,
};
use crate::port::{DiscoveredPlatformPaths, IPlatformPathsPort, build_discovered_platform_paths};

use super::interface::{
    PlatformPathsOuterRefusalFixtureMap, PlatformPathsOuterRefusalScenario,
    PlatformPathsPortContractDeps, PlatformPathsPortContractFuture,
    PlatformPathsPortContractParams, PlatformPathsPortContractPayload,
    PlatformPathsPortContractReport, PlatformPathsPortSubstitute,
    PlatformPathsPortSubstituteConstructorParams, PlatformPathsPortVerificationMode,
    PlatformPathsRepointedRootOverrideMap, PlatformPathsSubstituteCallRecord,
    PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteLayoutSelection,
    PlatformPathsSubstituteServiceState, PlatformPathsSubstituteStateSnapshot,
    PosixSubstituteLayoutKind, SetRepointedStoreRootsParams, SubstituteContractDepsParams,
    ValidatedPlatformPathsPortSubstituteParams, WindowsSubstituteLayoutKind,
};

/// Optional field overrides for [`build_platform_paths_substitute_layout_selection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsSubstituteLayoutSelectionOverrides {
    /// Optional replacement POSIX layout selector.
    pub posix_layout: Option<PosixSubstituteLayoutKind>,
    /// Optional replacement Windows layout selector.
    pub windows_layout: Option<WindowsSubstituteLayoutKind>,
}

/// Builds a valid [`PlatformPathsSubstituteLayoutSelection`] defaulting to `LinuxXdgFhs` and `WindowsDriveKnownFolders`.
#[must_use]
pub fn build_platform_paths_substitute_layout_selection(
    overrides: PlatformPathsSubstituteLayoutSelectionOverrides,
) -> PlatformPathsSubstituteLayoutSelection {
    PlatformPathsSubstituteLayoutSelection {
        posix_layout: overrides
            .posix_layout
            .unwrap_or(PosixSubstituteLayoutKind::LinuxXdgFhs),
        windows_layout: overrides
            .windows_layout
            .unwrap_or(WindowsSubstituteLayoutKind::WindowsDriveKnownFolders),
    }
}

/// Optional field overrides for [`build_platform_paths_substitute_call_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsSubstituteCallRecordOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`PlatformPathsInputForms`].
    pub input_forms: Option<PlatformPathsInputForms>,
    /// Optional replacement [`PlatformPathsPlanParameters`].
    pub plan_parameters: Option<PlatformPathsPlanParameters>,
    /// Optional replacement simulated host-lookup attempt count.
    pub host_lookup_attempts: Option<u8>,
    /// Optional replacement emitted-paths option (`Some(None)` clears to refusal; `Some(Some(paths))` sets emitted paths).
    pub emitted_paths: Option<Option<DiscoveredPlatformPaths>>,
}

/// Builds a valid [`PlatformPathsSubstituteCallRecord`] defaulting to a single healthy lookup emitting default six-root paths.
#[must_use]
pub fn build_platform_paths_substitute_call_record(
    overrides: PlatformPathsSubstituteCallRecordOverrides,
) -> PlatformPathsSubstituteCallRecord {
    PlatformPathsSubstituteCallRecord {
        execution_key: overrides
            .execution_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_platform_paths_input_forms(Default::default())),
        plan_parameters: overrides
            .plan_parameters
            .unwrap_or_else(|| build_platform_paths_plan_parameters(Default::default())),
        host_lookup_attempts: overrides.host_lookup_attempts.unwrap_or(1_u8),
        emitted_paths: overrides
            .emitted_paths
            .unwrap_or_else(|| Some(build_discovered_platform_paths(Default::default()))),
    }
}

/// Optional field overrides for [`build_platform_paths_substitute_state_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsSubstituteStateSnapshotOverrides {
    /// Optional replacement [`PlatformPathsSubstituteServiceState`].
    pub service_state: Option<PlatformPathsSubstituteServiceState>,
    /// Optional replacement repointed store-root overrides map.
    pub repointed_store_roots: Option<PlatformPathsRepointedRootOverrideMap>,
    /// Optional replacement total discover invocation counter.
    pub total_discover_invocations: Option<u64>,
    /// Optional replacement total host-lookup attempt counter.
    pub total_host_lookup_attempts: Option<u64>,
    /// Optional replacement bounded call-record history.
    pub recorded_calls: Option<Vec<PlatformPathsSubstituteCallRecord>>,
}

/// Builds a valid [`PlatformPathsSubstituteStateSnapshot`] defaulting to an empty `Healthy` initial state.
#[must_use]
pub fn build_platform_paths_substitute_state_snapshot(
    overrides: PlatformPathsSubstituteStateSnapshotOverrides,
) -> PlatformPathsSubstituteStateSnapshot {
    PlatformPathsSubstituteStateSnapshot {
        service_state: overrides
            .service_state
            .unwrap_or(PlatformPathsSubstituteServiceState::Healthy),
        repointed_store_roots: overrides.repointed_store_roots.unwrap_or_default(),
        total_discover_invocations: overrides.total_discover_invocations.unwrap_or(0_u64),
        total_host_lookup_attempts: overrides.total_host_lookup_attempts.unwrap_or(0_u64),
        recorded_calls: overrides.recorded_calls.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_validated_platform_paths_port_substitute_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPlatformPathsPortSubstituteParamsOverrides {
    /// Optional replacement [`PlatformPathsMemberDeclaration`].
    pub declaration: Option<PlatformPathsMemberDeclaration>,
    /// Optional replacement [`PlatformPathsCallBounds`].
    pub call_bounds: Option<PlatformPathsCallBounds>,
    /// Optional replacement [`PlatformPathsSubstituteLayoutSelection`].
    pub layout_selection: Option<PlatformPathsSubstituteLayoutSelection>,
    /// Optional replacement initial [`PlatformPathsSubstituteServiceState`].
    pub initial_service_state: Option<PlatformPathsSubstituteServiceState>,
}

/// Builds valid [`ValidatedPlatformPathsPortSubstituteParams`] defaulting to Linux POSIX `Healthy` state with retry-enabled bounds.
#[must_use]
pub fn build_validated_platform_paths_port_substitute_params(
    overrides: ValidatedPlatformPathsPortSubstituteParamsOverrides,
) -> ValidatedPlatformPathsPortSubstituteParams {
    ValidatedPlatformPathsPortSubstituteParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_platform_paths_member_declaration(Default::default())),
        call_bounds: overrides
            .call_bounds
            .unwrap_or_else(|| build_platform_paths_call_bounds(Default::default())),
        layout_selection: overrides.layout_selection.unwrap_or_else(|| {
            build_platform_paths_substitute_layout_selection(Default::default())
        }),
        initial_service_state: overrides
            .initial_service_state
            .unwrap_or(PlatformPathsSubstituteServiceState::Healthy),
    }
}

/// Optional field overrides for [`build_platform_paths_port_substitute_constructor_params`] and [`build_platform_paths_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`PlatformPathsMemberDeclaration`].
    pub declaration: Option<PlatformPathsMemberDeclaration>,
    /// Optional replacement [`PlatformPathsCallBounds`].
    pub call_bounds: Option<PlatformPathsCallBounds>,
    /// Optional replacement [`PlatformPathsSubstituteLayoutProfile`].
    pub layout_profile: Option<PlatformPathsSubstituteLayoutProfile>,
    /// Optional replacement initial [`PlatformPathsSubstituteServiceState`].
    pub initial_service_state: Option<PlatformPathsSubstituteServiceState>,
    /// Optional replacement initial repointed store-root path override map.
    pub initial_repointed_store_roots: Option<PlatformPathsRepointedRootOverrideMap>,
}

/// Builds valid [`PlatformPathsPortSubstituteConstructorParams`], aligning unspecified `declaration` or `layout_profile` path syntax when only one is overridden.
#[must_use]
pub fn build_platform_paths_port_substitute_constructor_params(
    overrides: PlatformPathsPortSubstituteConstructorParamsOverrides,
) -> PlatformPathsPortSubstituteConstructorParams {
    let default_selection = build_platform_paths_substitute_layout_selection(Default::default());
    let (declaration, layout_profile) = match (overrides.declaration, overrides.layout_profile) {
        (Some(decl), Some(profile)) => (decl, profile),
        (Some(decl), None) => {
            let profile = default_selection.resolve_for_syntax(decl.path_syntax());
            (decl, profile)
        }
        (None, Some(profile)) => {
            let decl = build_platform_paths_member_declaration(
                PlatformPathsMemberDeclarationConstructorParamsOverrides {
                    path_syntax: Some(profile.path_syntax()),
                    ..Default::default()
                },
            );
            (decl, profile)
        }
        (None, None) => {
            let decl = build_platform_paths_member_declaration(Default::default());
            let profile = default_selection.resolve_for_syntax(decl.path_syntax());
            (decl, profile)
        }
    };
    PlatformPathsPortSubstituteConstructorParams {
        declaration,
        call_bounds: overrides
            .call_bounds
            .unwrap_or_else(|| build_platform_paths_call_bounds(Default::default())),
        layout_profile,
        initial_service_state: overrides
            .initial_service_state
            .unwrap_or(PlatformPathsSubstituteServiceState::Healthy),
        initial_repointed_store_roots: overrides.initial_repointed_store_roots.unwrap_or_default(),
    }
}

/// Builds a stateful [`PlatformPathsPortSubstitute`] from constructor-parameter overrides.
#[must_use]
pub fn build_platform_paths_port_substitute(
    overrides: PlatformPathsPortSubstituteConstructorParamsOverrides,
) -> PlatformPathsPortSubstitute {
    let params = build_platform_paths_port_substitute_constructor_params(overrides);
    let fallback_decl = params.declaration.clone();
    let fallback_bounds = params.call_bounds.clone();
    let fallback_state = params.initial_service_state;
    match PlatformPathsPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => PlatformPathsPortSubstitute::from_validated(
            ValidatedPlatformPathsPortSubstituteParams {
                declaration: fallback_decl,
                call_bounds: fallback_bounds,
                layout_selection: build_platform_paths_substitute_layout_selection(
                    Default::default(),
                ),
                initial_service_state: fallback_state,
            },
        ),
    }
}

/// Optional field overrides for [`build_set_repointed_store_roots_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetRepointedStoreRootsParamsOverrides {
    /// Optional replacement raw per-root path override map.
    pub repointed_store_roots: Option<PlatformPathsRepointedRootOverrideMap>,
}

/// Builds valid [`SetRepointedStoreRootsParams`] defaulting to an empty override map.
#[must_use]
pub fn build_set_repointed_store_roots_params(
    overrides: SetRepointedStoreRootsParamsOverrides,
) -> SetRepointedStoreRootsParams {
    SetRepointedStoreRootsParams {
        repointed_store_roots: overrides.repointed_store_roots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_substitute_contract_deps_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteContractDepsParamsOverrides {
    /// Optional replacement target [`PlatformPathsIdentifier`].
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional replacement [`PlatformPathsSubstituteLayoutProfile`].
    pub layout_profile: Option<PlatformPathsSubstituteLayoutProfile>,
    /// Optional replacement retry-enabled [`PlatformPathsCallBounds`].
    pub call_bounds: Option<PlatformPathsCallBounds>,
}

/// Builds valid [`SubstituteContractDepsParams`] defaulting to `Linux`, `LinuxXdgFhs`, and retry-enabled [`PlatformPathsCallBounds`].
#[must_use]
pub fn build_substitute_contract_deps_params(
    overrides: SubstituteContractDepsParamsOverrides,
) -> SubstituteContractDepsParams {
    SubstituteContractDepsParams {
        member: overrides.member.unwrap_or(PlatformPathsIdentifier::Linux),
        layout_profile: overrides
            .layout_profile
            .unwrap_or(PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs),
        call_bounds: overrides
            .call_bounds
            .unwrap_or_else(|| build_platform_paths_call_bounds(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_port_contract_deps`].
#[derive(Clone, Default)]
pub struct PlatformPathsPortContractDepsOverrides {
    /// Optional replacement healthy [`PlatformPathsRegisteredMember`].
    pub healthy_member: Option<PlatformPathsRegisteredMember>,
    /// Optional replacement outer-refusal fixture map.
    pub refusal_fixtures: Option<PlatformPathsOuterRefusalFixtureMap>,
    /// Optional replacement transient-recovery port option (`Some(None)` clears default; `Some(Some(port))` replaces it).
    pub transient_recovery_port: Option<Option<Arc<dyn IPlatformPathsPort>>>,
}

impl fmt::Debug for PlatformPathsPortContractDepsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let refusal_scenarios: Option<Vec<PlatformPathsOuterRefusalScenario>> = self
            .refusal_fixtures
            .as_ref()
            .map(|fixtures| fixtures.keys().copied().collect());
        let transient_port_override = self.transient_recovery_port.as_ref().map(Option::is_some);
        f.debug_struct("PlatformPathsPortContractDepsOverrides")
            .field("healthy_member", &self.healthy_member)
            .field("refusal_scenarios", &refusal_scenarios)
            .field("transient_recovery_port_present", &transient_port_override)
            .finish()
    }
}

/// Builds valid [`PlatformPathsPortContractDeps`] defaulting via [`PlatformPathsPortSubstitute::try_contract_deps_for_profile`].
#[must_use]
pub fn build_platform_paths_port_contract_deps(
    overrides: PlatformPathsPortContractDepsOverrides,
) -> PlatformPathsPortContractDeps {
    let base = match PlatformPathsPortSubstitute::try_contract_deps_for_profile(
        build_substitute_contract_deps_params(Default::default()),
    ) {
        Ok(deps) => deps,
        Err(_) => PlatformPathsPortContractDeps {
            healthy_member: PlatformPathsPortSubstitute::from_validated(
                build_validated_platform_paths_port_substitute_params(Default::default()),
            )
            .into_registered_member(),
            refusal_fixtures: BTreeMap::new(),
            transient_recovery_port: None,
        },
    };
    PlatformPathsPortContractDeps {
        healthy_member: overrides.healthy_member.unwrap_or(base.healthy_member),
        refusal_fixtures: overrides.refusal_fixtures.unwrap_or(base.refusal_fixtures),
        transient_recovery_port: overrides
            .transient_recovery_port
            .unwrap_or(base.transient_recovery_port),
    }
}

/// Optional field overrides for [`build_platform_paths_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortContractParamsOverrides {
    /// Optional replacement [`PlatformPathsPortVerificationMode`].
    pub verification_mode: Option<PlatformPathsPortVerificationMode>,
    /// Optional replacement [`PlatformPathsContractRunnerParams`].
    pub runner_params: Option<PlatformPathsContractRunnerParams>,
}

/// Builds valid [`PlatformPathsPortContractParams`] defaulting to `CompleteDeterministic` and default runner params.
#[must_use]
pub fn build_platform_paths_port_contract_params(
    overrides: PlatformPathsPortContractParamsOverrides,
) -> PlatformPathsPortContractParams {
    PlatformPathsPortContractParams {
        verification_mode: overrides
            .verification_mode
            .unwrap_or(PlatformPathsPortVerificationMode::CompleteDeterministic),
        runner_params: overrides
            .runner_params
            .unwrap_or_else(|| build_platform_paths_contract_runner_params(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlatformPathsPortContractPayloadOverrides {
    /// Optional replacement [`PlatformPathsContractRunnerPayload`].
    pub runner_payload: Option<PlatformPathsContractRunnerPayload>,
}

/// Builds valid [`PlatformPathsPortContractPayload`] defaulting via [`build_platform_paths_contract_runner_payload`].
#[must_use]
pub fn build_platform_paths_port_contract_payload(
    overrides: PlatformPathsPortContractPayloadOverrides,
) -> PlatformPathsPortContractPayload {
    PlatformPathsPortContractPayload {
        runner_payload: overrides
            .runner_payload
            .unwrap_or_else(|| build_platform_paths_contract_runner_payload(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_paths_port_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortContractReportOverrides {
    /// Optional replacement [`PlatformPathsIdentifier`].
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional replacement [`PlatformPathsPortVerificationMode`].
    pub verification_mode: Option<PlatformPathsPortVerificationMode>,
    /// Optional replacement [`PlatformPathsProducerContractReport`].
    pub producer_report: Option<PlatformPathsProducerContractReport>,
    /// Optional replacement [`PlatformPathsConsumerContractReport`].
    pub consumer_report: Option<PlatformPathsConsumerContractReport>,
    /// Optional replacement verified repeatability probes count.
    pub verified_repeatability_probes: Option<usize>,
    /// Optional replacement verified principal isolation pairs count.
    pub verified_principal_isolation_pairs: Option<usize>,
    /// Optional replacement verified permission-scope isolation pairs count.
    pub verified_permission_scope_pairs: Option<usize>,
    /// Optional replacement verified outer-refusal scenarios count.
    pub verified_outer_refusal_scenarios: Option<usize>,
    /// Optional replacement verified transient recoveries count.
    pub verified_transient_recoveries: Option<usize>,
}

/// Builds a valid [`PlatformPathsPortContractReport`] with non-zero default counts matching `CompleteDeterministic`.
#[must_use]
pub fn build_platform_paths_port_contract_report(
    overrides: PlatformPathsPortContractReportOverrides,
) -> PlatformPathsPortContractReport {
    PlatformPathsPortContractReport {
        member: overrides.member.unwrap_or(PlatformPathsIdentifier::Linux),
        verification_mode: overrides
            .verification_mode
            .unwrap_or(PlatformPathsPortVerificationMode::CompleteDeterministic),
        producer_report: overrides
            .producer_report
            .unwrap_or_else(|| build_platform_paths_producer_contract_report(Default::default())),
        consumer_report: overrides
            .consumer_report
            .unwrap_or_else(|| build_platform_paths_consumer_contract_report(Default::default())),
        verified_repeatability_probes: overrides.verified_repeatability_probes.unwrap_or(2_usize),
        verified_principal_isolation_pairs: overrides
            .verified_principal_isolation_pairs
            .unwrap_or(2_usize),
        verified_permission_scope_pairs: overrides
            .verified_permission_scope_pairs
            .unwrap_or(2_usize),
        verified_outer_refusal_scenarios: overrides
            .verified_outer_refusal_scenarios
            .unwrap_or(PlatformPathsOuterRefusalScenario::ALL.len()),
        verified_transient_recoveries: overrides.verified_transient_recoveries.unwrap_or(1_usize),
    }
}

/// Production-typed standalone function mock satisfying [`super::PlatformPathsPortContractFn`] with identical signature and zero extra parameters or call-recording state.
pub fn mock_run_platform_paths_port_contract<'a>(
    _deps: &'a PlatformPathsPortContractDeps,
    _params: PlatformPathsPortContractParams,
    _payload: PlatformPathsPortContractPayload,
) -> PlatformPathsPortContractFuture<'a> {
    Box::pin(ready(Ok(build_platform_paths_port_contract_report(
        Default::default(),
    ))))
}
