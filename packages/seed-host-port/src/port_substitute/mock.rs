//! Reusable `test-support` `*Overrides` structs, `build_*` builders for [`super::SeedHostPortSubstitute`], [`super::SeedHostSubstituteHarness`], and control structs, and re-exports from [`super::mock_contract`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceOverrides, RetentionAndLeasePolicy,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, build_idempotency_store_substitute_subject_factory,
};

use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationOverrides, build_seed_host_declaration,
};

use super::interface::{
    ReadSubstituteDeclarationParams, ReadSubstituteDeclarationPayload,
    SUBSTITUTE_DEFAULT_STORE_NAMESPACE, SUBSTITUTE_DIGEST_SECRET_BYTES,
    ScopeSubstituteAuthorityParams, ScopeSubstituteAuthorityPayload,
    SeedHostChallengeSimulationMode, SeedHostPortSubstitute,
    SeedHostPortSubstituteConstructorParams, SeedHostStateTransitioned,
    SeedHostSubstituteFromHarnessParams, SeedHostSubstituteHarness,
    SeedHostSubstituteHarnessConstructorParams, SeedHostSubstituteState,
    TransitionSeedHostStateParams, TransitionSeedHostStatePayload,
};

pub use super::mock_contract::{
    AdvanceSeedHostContractClockParamsOverrides, AdvanceSeedHostContractClockPayloadOverrides,
    ChallengeFaultStagedOverrides, InFlightInterruptionStagedOverrides,
    InterruptInFlightStageParamsOverrides, InterruptInFlightStagePayloadOverrides,
    PrepareSeedHostContractSubjectParamsOverrides, PrepareSeedHostContractSubjectPayloadOverrides,
    PreparedSeedHostContractSubjectOverrides, ReadPortSubjectDeclarationParamsOverrides,
    ReadPortSubjectDeclarationPayloadOverrides, SeedHostPortContractPayloadOverrides,
    SeedHostPortContractReportOverrides, SeedHostPortContractRunnerDepsOverrides,
    SeedHostPortContractRunnerParamsOverrides, StageContractChallengeFaultParamsOverrides,
    StageContractChallengeFaultPayloadOverrides, build_advance_seed_host_contract_clock_params,
    build_advance_seed_host_contract_clock_payload, build_challenge_fault_staged,
    build_in_flight_interruption_staged, build_interrupt_in_flight_stage_params,
    build_interrupt_in_flight_stage_payload, build_prepare_seed_host_contract_subject_params,
    build_prepare_seed_host_contract_subject_payload, build_prepared_seed_host_contract_subject,
    build_read_port_subject_declaration_params, build_read_port_subject_declaration_payload,
    build_seed_host_port_contract_payload, build_seed_host_port_contract_report,
    build_seed_host_port_contract_runner_deps, build_seed_host_port_contract_runner_params,
    build_stage_contract_challenge_fault_params, build_stage_contract_challenge_fault_payload,
    mock_run_seed_host_port_contract,
};
pub use super::mock_controls::{
    AdvanceSeedHostClockParamsOverrides, AdvanceSeedHostClockPayloadOverrides,
    BuildSubstituteReconcileDepsParamsOverrides, BuildSubstituteReconcileDepsPayloadOverrides,
    BuildSubstituteReconcileParamsOverrides, BuildSubstituteReconcilePayloadOverrides,
    ChallengeSimulationConfiguredOverrides, ConfigureChallengeSimulationParamsOverrides,
    ConfigureChallengeSimulationPayloadOverrides, InspectSeedHostSnapshotParamsOverrides,
    InspectSeedHostSnapshotPayloadOverrides, SeedHostSubstituteSnapshotOverrides,
    StageResumingTransferParamsOverrides, StageResumingTransferPayloadOverrides,
    build_advance_seed_host_clock_params, build_advance_seed_host_clock_payload,
    build_challenge_simulation_configured, build_configure_challenge_simulation_params,
    build_configure_challenge_simulation_payload, build_inspect_seed_host_snapshot_params,
    build_inspect_seed_host_snapshot_payload, build_seed_host_substitute_snapshot,
    build_stage_resuming_transfer_params, build_stage_resuming_transfer_payload,
    build_substitute_reconcile_deps_params, build_substitute_reconcile_deps_payload,
    build_substitute_reconcile_params, build_substitute_reconcile_payload,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_DIGEST_SECRET_FILL_BYTE: u8 = 0x5B_u8;

pub(super) fn build_default_digest_secret() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_DIGEST_SECRET_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_DIGEST_SECRET_FILL_BYTE;
            SUBSTITUTE_DIGEST_SECRET_BYTES
        ]),
    })
}

pub(super) fn build_default_store_namespace() -> IdempotencyNamespace {
    build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some(String::from(SUBSTITUTE_DEFAULT_STORE_NAMESPACE)),
    })
}

/// Optional field overrides for [`build_seed_host_port_substitute_constructor_params`] and [`build_seed_host_port_substitute`].
#[derive(Clone, Default)]
pub struct SeedHostPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`SeedHostDeclaration`] (`Owned` or `Rqbit`).
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement initial [`SeedHostSubstituteState`].
    pub initial_state: Option<SeedHostSubstituteState>,
    /// Optional replacement default [`SeedHostChallengeSimulationMode`].
    pub default_challenge_mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub digest_secret: Option<SecretWrapper>,
    /// Optional replacement holder [`IdempotencyNamespace`].
    pub store_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub store_timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional explicit backing [`IdempotencyStorePortSubstitute`].
    pub backing_idempotency_store: Option<Option<IdempotencyStorePortSubstitute>>,
}

/// Builds valid [`SeedHostPortSubstituteConstructorParams`].
#[must_use]
pub fn build_seed_host_port_substitute_constructor_params(
    overrides: SeedHostPortSubstituteConstructorParamsOverrides,
) -> SeedHostPortSubstituteConstructorParams {
    SeedHostPortSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        initial_state: overrides
            .initial_state
            .unwrap_or(SeedHostSubstituteState::Healthy),
        default_challenge_mode: overrides
            .default_challenge_mode
            .unwrap_or(SeedHostChallengeSimulationMode::AuthenticCustody),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        digest_secret: overrides
            .digest_secret
            .unwrap_or_else(build_default_digest_secret),
        store_namespace: overrides
            .store_namespace
            .unwrap_or_else(build_default_store_namespace),
        store_timing_policy: overrides
            .store_timing_policy
            .unwrap_or_else(|| build_retention_and_lease_policy(Default::default())),
        backing_idempotency_store: overrides.backing_idempotency_store.unwrap_or(None),
    }
}

/// Builds a real stateful [`SeedHostPortSubstitute`] supporting both `Owned` and `Rqbit` declarations.
#[must_use]
pub fn build_seed_host_port_substitute(
    overrides: SeedHostPortSubstituteConstructorParamsOverrides,
) -> SeedHostPortSubstitute {
    let params = build_seed_host_port_substitute_constructor_params(overrides);
    let fallback_declaration = params.declaration.clone();
    match SeedHostPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let harness = build_seed_host_substitute_harness(
                SeedHostSubstituteHarnessConstructorParamsOverrides {
                    declaration: Some(fallback_declaration.clone()),
                    ..Default::default()
                },
            );
            SeedHostPortSubstitute::from_harness(SeedHostSubstituteFromHarnessParams {
                initial_unix_millis: harness.default_initial_nonzero_unix_millis(),
                harness,
                declaration: fallback_declaration,
                initial_state: SeedHostSubstituteState::Healthy,
                default_challenge_mode: SeedHostChallengeSimulationMode::AuthenticCustody,
            })
        }
    }
}

/// Optional field overrides for [`build_seed_host_substitute_harness_constructor_params`] and [`build_seed_host_substitute_harness`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SeedHostSubstituteHarnessConstructorParamsOverrides {
    /// Optional replacement [`SeedHostDeclaration`] (`Owned` or `Rqbit`).
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub digest_secret: Option<SecretWrapper>,
    /// Optional replacement holder [`IdempotencyNamespace`].
    pub store_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`RetentionAndLeasePolicy`].
    pub store_timing_policy: Option<RetentionAndLeasePolicy>,
}

/// Builds valid [`SeedHostSubstituteHarnessConstructorParams`].
#[must_use]
pub fn build_seed_host_substitute_harness_constructor_params(
    overrides: SeedHostSubstituteHarnessConstructorParamsOverrides,
) -> SeedHostSubstituteHarnessConstructorParams {
    SeedHostSubstituteHarnessConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        digest_secret: overrides
            .digest_secret
            .unwrap_or_else(build_default_digest_secret),
        store_namespace: overrides
            .store_namespace
            .unwrap_or_else(build_default_store_namespace),
        store_timing_policy: overrides
            .store_timing_policy
            .unwrap_or_else(|| build_retention_and_lease_policy(Default::default())),
    }
}

/// Builds a real validated [`SeedHostSubstituteHarness`] supporting both `Owned` and `Rqbit` declarations.
#[must_use]
pub fn build_seed_host_substitute_harness(
    overrides: SeedHostSubstituteHarnessConstructorParamsOverrides,
) -> SeedHostSubstituteHarness {
    let params = build_seed_host_substitute_harness_constructor_params(overrides);
    let fallback_declaration = params.declaration.clone();
    match SeedHostSubstituteHarness::try_new(params) {
        Ok(harness) => harness,
        Err(_) => SeedHostSubstituteHarness {
            declaration: fallback_declaration,
            default_initial_unix_millis: NonZeroU64::MIN,
            digest_secret: build_default_digest_secret(),
            store_namespace: build_default_store_namespace(),
            store_timing_policy: build_retention_and_lease_policy(Default::default()),
            store_subject_factory: build_idempotency_store_substitute_subject_factory(
                Default::default(),
            ),
        },
    }
}

/// Optional field overrides for [`build_seed_host_substitute_from_harness_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SeedHostSubstituteFromHarnessParamsOverrides {
    /// Optional replacement [`SeedHostSubstituteHarness`].
    pub harness: Option<SeedHostSubstituteHarness>,
    /// Optional replacement [`SeedHostDeclaration`].
    pub declaration: Option<SeedHostDeclaration>,
    /// Optional replacement initial [`SeedHostSubstituteState`].
    pub initial_state: Option<SeedHostSubstituteState>,
    /// Optional replacement default [`SeedHostChallengeSimulationMode`].
    pub default_challenge_mode: Option<SeedHostChallengeSimulationMode>,
    /// Optional replacement `NonZeroU64` `initial_unix_millis`.
    pub initial_unix_millis: Option<NonZeroU64>,
}

/// Builds valid [`SeedHostSubstituteFromHarnessParams`].
#[must_use]
pub fn build_seed_host_substitute_from_harness_params(
    overrides: SeedHostSubstituteFromHarnessParamsOverrides,
) -> SeedHostSubstituteFromHarnessParams {
    let harness = overrides
        .harness
        .unwrap_or_else(|| build_seed_host_substitute_harness(Default::default()));
    let declaration = overrides
        .declaration
        .unwrap_or_else(|| harness.declaration().clone());
    let initial_unix_millis = overrides
        .initial_unix_millis
        .unwrap_or_else(|| harness.default_initial_nonzero_unix_millis());
    SeedHostSubstituteFromHarnessParams {
        harness,
        declaration,
        initial_state: overrides
            .initial_state
            .unwrap_or(SeedHostSubstituteState::Healthy),
        default_challenge_mode: overrides
            .default_challenge_mode
            .unwrap_or(SeedHostChallengeSimulationMode::AuthenticCustody),
        initial_unix_millis,
    }
}

/// Optional field overrides for [`build_read_substitute_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadSubstituteDeclarationParamsOverrides;

/// Builds valid [`ReadSubstituteDeclarationParams`].
#[must_use]
pub const fn build_read_substitute_declaration_params(
    _overrides: ReadSubstituteDeclarationParamsOverrides,
) -> ReadSubstituteDeclarationParams {
    ReadSubstituteDeclarationParams
}

/// Optional field overrides for [`build_read_substitute_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadSubstituteDeclarationPayloadOverrides;

/// Builds valid [`ReadSubstituteDeclarationPayload`].
#[must_use]
pub const fn build_read_substitute_declaration_payload(
    _overrides: ReadSubstituteDeclarationPayloadOverrides,
) -> ReadSubstituteDeclarationPayload {
    ReadSubstituteDeclarationPayload
}

/// Optional field overrides for [`build_scope_substitute_authority_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeSubstituteAuthorityParamsOverrides {
    /// Optional replacement `scoped_declaration`.
    pub scoped_declaration: Option<SeedHostDeclaration>,
}

/// Builds valid [`ScopeSubstituteAuthorityParams`].
#[must_use]
pub fn build_scope_substitute_authority_params(
    overrides: ScopeSubstituteAuthorityParamsOverrides,
) -> ScopeSubstituteAuthorityParams {
    ScopeSubstituteAuthorityParams {
        scoped_declaration: overrides.scoped_declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_scope_substitute_authority_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeSubstituteAuthorityPayloadOverrides;

/// Builds valid [`ScopeSubstituteAuthorityPayload`].
#[must_use]
pub const fn build_scope_substitute_authority_payload(
    _overrides: ScopeSubstituteAuthorityPayloadOverrides,
) -> ScopeSubstituteAuthorityPayload {
    ScopeSubstituteAuthorityPayload
}

/// Optional field overrides for [`build_transition_seed_host_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionSeedHostStateParamsOverrides {
    /// Optional replacement `target_state`.
    pub target_state: Option<SeedHostSubstituteState>,
}

/// Builds valid [`TransitionSeedHostStateParams`].
#[must_use]
pub const fn build_transition_seed_host_state_params(
    overrides: TransitionSeedHostStateParamsOverrides,
) -> TransitionSeedHostStateParams {
    TransitionSeedHostStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => SeedHostSubstituteState::Healthy,
        },
    }
}

/// Optional field overrides for [`build_transition_seed_host_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitionSeedHostStatePayloadOverrides;

/// Builds valid [`TransitionSeedHostStatePayload`].
#[must_use]
pub const fn build_transition_seed_host_state_payload(
    _overrides: TransitionSeedHostStatePayloadOverrides,
) -> TransitionSeedHostStatePayload {
    TransitionSeedHostStatePayload
}

/// Optional field overrides for [`build_seed_host_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedHostStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<SeedHostSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<SeedHostSubstituteState>,
}

/// Builds valid [`SeedHostStateTransitioned`].
#[must_use]
pub const fn build_seed_host_state_transitioned(
    overrides: SeedHostStateTransitionedOverrides,
) -> SeedHostStateTransitioned {
    SeedHostStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => SeedHostSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => SeedHostSubstituteState::Healthy,
        },
    }
}
