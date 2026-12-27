//! Reusable `test-support` `*Overrides` structs, `build_*` builders, production-signature function mocks,
//! and [`OwnedSeedHostContractSubjectFactory`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use clock_port::declaration::ClockIdentifier;
use filesystem_port::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use hashing_port::call::HashingCallDeps;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyNamespace, RetentionAndLeasePolicy};
use storage_port::call::StorageCallDeps;
use transport_port::call::TransportCallDeps;

use crate::settings::{
    OwnedSeedHostSettings, OwnedSeedHostSettingsOverrides, ScheduleDayOfWeek,
    SeedingScheduleWindow, build_owned_seed_host_settings,
};

use super::interface::{
    ConstructOwnedSeedHostAdapterDeps, ConstructOwnedSeedHostAdapterParams,
    ConstructOwnedSeedHostAdapterPayload, ConstructOwnedSeedHostAdapterReturn,
    ConstructOwnedSeedHostAdapterSuccessReturn, EvaluateScheduleAndPowerGateDeps,
    EvaluateScheduleAndPowerGateParams, EvaluateScheduleAndPowerGatePayload,
    EvaluateScheduleAndPowerGateReturn, OwnedFilesystemCollaborator, OwnedHostEnvironmentState,
    OwnedSeedHostAdapter, OwnedSeedHostAdapterConstructorParams, OwnedSeedHostInnerDeps,
    ReadEnvironmentStateParams, ReadEnvironmentStatePayload, SharedClockCallDeps,
    SharedFilesystemPort, UpdateEnvironmentStateParams, UpdateEnvironmentStatePayload,
};
pub(super) use super::mock_defaults::{
    build_default_ciphertext_fs_declaration, build_default_clock_declaration,
    build_default_digest_secret, build_default_hashing_deps, build_default_inner_deps,
    build_default_storage_declaration, build_default_store_namespace,
    build_default_store_timing_policy,
};

pub use super::mock_contract::{
    OwnedSeedHostContractSubjectFactory, OwnedSeedHostContractSubjectFactoryConstructorParams,
};

/// Optional field overrides for [`build_owned_host_environment_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedHostEnvironmentStateOverrides {
    /// Optional replacement `on_battery` flag.
    pub on_battery: Option<bool>,
    /// Optional replacement `metered_network` flag.
    pub metered_network: Option<bool>,
}

/// Builds a valid [`OwnedHostEnvironmentState`] defaulting to AC power and unmetered network.
#[must_use]
pub fn build_owned_host_environment_state(
    overrides: OwnedHostEnvironmentStateOverrides,
) -> OwnedHostEnvironmentState {
    OwnedHostEnvironmentState {
        on_battery: overrides.on_battery.unwrap_or(false),
        metered_network: overrides.metered_network.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_evaluate_schedule_and_power_gate_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateScheduleAndPowerGateDepsOverrides {}

/// Builds a valid [`EvaluateScheduleAndPowerGateDeps`].
#[must_use]
pub const fn build_evaluate_schedule_and_power_gate_deps(
    _overrides: EvaluateScheduleAndPowerGateDepsOverrides,
) -> EvaluateScheduleAndPowerGateDeps {
    EvaluateScheduleAndPowerGateDeps {}
}

/// Optional field overrides for [`build_evaluate_schedule_and_power_gate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvaluateScheduleAndPowerGateParamsOverrides<'a> {
    /// Optional replacement schedule windows slice.
    pub schedule_windows: Option<&'a [SeedingScheduleWindow]>,
    /// Optional replacement `pause_on_battery` flag.
    pub pause_on_battery: Option<bool>,
    /// Optional replacement `pause_on_metered_connection` flag.
    pub pause_on_metered_connection: Option<bool>,
}

/// Builds a valid [`EvaluateScheduleAndPowerGateParams`] defaulting to empty schedule windows and pause flags enabled.
#[must_use]
pub fn build_evaluate_schedule_and_power_gate_params<'a>(
    overrides: EvaluateScheduleAndPowerGateParamsOverrides<'a>,
) -> EvaluateScheduleAndPowerGateParams<'a> {
    EvaluateScheduleAndPowerGateParams {
        schedule_windows: overrides.schedule_windows.unwrap_or(&[]),
        pause_on_battery: overrides.pause_on_battery.unwrap_or(true),
        pause_on_metered_connection: overrides.pause_on_metered_connection.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_evaluate_schedule_and_power_gate_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateScheduleAndPowerGatePayloadOverrides {
    /// Optional replacement UTC weekday.
    pub utc_day: Option<ScheduleDayOfWeek>,
    /// Optional replacement UTC minute of day.
    pub utc_minute_of_day: Option<u16>,
    /// Optional replacement host environment state.
    pub environment: Option<OwnedHostEnvironmentState>,
}

/// Builds a valid [`EvaluateScheduleAndPowerGatePayload`] defaulting to Monday 00:00 UTC on AC/unmetered.
#[must_use]
pub fn build_evaluate_schedule_and_power_gate_payload(
    overrides: EvaluateScheduleAndPowerGatePayloadOverrides,
) -> EvaluateScheduleAndPowerGatePayload {
    EvaluateScheduleAndPowerGatePayload {
        utc_day: overrides.utc_day.unwrap_or(ScheduleDayOfWeek::Monday),
        utc_minute_of_day: overrides.utc_minute_of_day.unwrap_or(0_u16),
        environment: overrides
            .environment
            .unwrap_or_else(|| build_owned_host_environment_state(Default::default())),
    }
}

/// Optional field overrides for [`build_read_environment_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEnvironmentStateParamsOverrides {}

/// Builds a valid [`ReadEnvironmentStateParams`].
#[must_use]
pub const fn build_read_environment_state_params(
    _overrides: ReadEnvironmentStateParamsOverrides,
) -> ReadEnvironmentStateParams {
    ReadEnvironmentStateParams {}
}

/// Optional field overrides for [`build_read_environment_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadEnvironmentStatePayloadOverrides {}

/// Builds a valid [`ReadEnvironmentStatePayload`].
#[must_use]
pub const fn build_read_environment_state_payload(
    _overrides: ReadEnvironmentStatePayloadOverrides,
) -> ReadEnvironmentStatePayload {
    ReadEnvironmentStatePayload {}
}

/// Optional field overrides for [`build_update_environment_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateEnvironmentStateParamsOverrides {
    /// Optional replacement host environment state.
    pub environment: Option<OwnedHostEnvironmentState>,
}

/// Builds a valid [`UpdateEnvironmentStateParams`].
#[must_use]
pub fn build_update_environment_state_params(
    overrides: UpdateEnvironmentStateParamsOverrides,
) -> UpdateEnvironmentStateParams {
    UpdateEnvironmentStateParams {
        environment: overrides
            .environment
            .unwrap_or_else(|| build_owned_host_environment_state(Default::default())),
    }
}

/// Optional field overrides for [`build_update_environment_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateEnvironmentStatePayloadOverrides {}

/// Builds a valid [`UpdateEnvironmentStatePayload`].
#[must_use]
pub const fn build_update_environment_state_payload(
    _overrides: UpdateEnvironmentStatePayloadOverrides,
) -> UpdateEnvironmentStatePayload {
    UpdateEnvironmentStatePayload {}
}

/// Optional field overrides for [`build_owned_filesystem_collaborator`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedFilesystemCollaboratorOverrides {
    /// Optional replacement `filesystem-port` identifier.
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `filesystem-port` declaration.
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`OwnedFilesystemCollaborator`] pairing handed `port` with `CiphertextStore` defaults.
#[must_use]
pub fn build_owned_filesystem_collaborator(
    port: SharedFilesystemPort,
    overrides: OwnedFilesystemCollaboratorOverrides,
) -> OwnedFilesystemCollaborator {
    OwnedFilesystemCollaborator {
        identifier: overrides.identifier.unwrap_or(FilesystemIdentifier::Os),
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_ciphertext_fs_declaration),
        port,
    }
}

/// Optional field overrides for [`build_owned_seed_host_inner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedSeedHostInnerDepsOverrides {
    /// Optional replacement `clock-port` member identifier.
    pub clock_identifier: Option<ClockIdentifier>,
}

/// Builds a valid [`OwnedSeedHostInnerDeps`] from handed inner port collaborator bundles.
#[must_use]
pub fn build_owned_seed_host_inner_deps(
    clock_deps: SharedClockCallDeps,
    filesystem: OwnedFilesystemCollaborator,
    storage_deps: StorageCallDeps,
    transport_deps: TransportCallDeps,
    hashing_deps: HashingCallDeps,
    idempotency_store_deps: IdempotencyStoreCallDeps,
    overrides: OwnedSeedHostInnerDepsOverrides,
) -> OwnedSeedHostInnerDeps {
    OwnedSeedHostInnerDeps {
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        clock_deps,
        filesystem,
        storage_deps,
        transport_deps,
        hashing_deps,
        idempotency_store_deps,
    }
}

/// Optional field overrides for [`build_owned_seed_host_adapter_constructor_params`] and [`build_owned_seed_host_adapter`].
#[derive(Default)]
pub struct OwnedSeedHostAdapterConstructorParamsOverrides {
    /// Optional replacement validated settings.
    pub settings: Option<OwnedSeedHostSettings>,
    /// Optional replacement inner port dependencies.
    pub inner_deps: Option<OwnedSeedHostInnerDeps>,
    /// Optional replacement `WrappingKey` digest secret.
    pub digest_secret: Option<SecretWrapper>,
    /// Optional replacement idempotency-store namespace.
    pub store_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement idempotency-store timing policy.
    pub store_timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement initial environment state.
    pub initial_environment: Option<OwnedHostEnvironmentState>,
}

/// Builds a valid [`OwnedSeedHostAdapterConstructorParams`].
#[must_use]
pub fn build_owned_seed_host_adapter_constructor_params(
    overrides: OwnedSeedHostAdapterConstructorParamsOverrides,
) -> OwnedSeedHostAdapterConstructorParams {
    OwnedSeedHostAdapterConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides::default())
        }),
        inner_deps: overrides
            .inner_deps
            .unwrap_or_else(build_default_inner_deps),
        digest_secret: overrides
            .digest_secret
            .unwrap_or_else(build_default_digest_secret),
        store_namespace: overrides
            .store_namespace
            .unwrap_or_else(build_default_store_namespace),
        store_timing_policy: overrides
            .store_timing_policy
            .unwrap_or_else(build_default_store_timing_policy),
        initial_environment: overrides
            .initial_environment
            .unwrap_or_else(|| build_owned_host_environment_state(Default::default())),
    }
}

/// Optional field overrides for [`build_owned_seed_host_adapter`].
pub type OwnedSeedHostAdapterOverrides = OwnedSeedHostAdapterConstructorParamsOverrides;

/// Builds a valid [`OwnedSeedHostAdapter`] through [`OwnedSeedHostAdapter::try_new`].
#[must_use]
pub fn build_owned_seed_host_adapter(
    overrides: OwnedSeedHostAdapterOverrides,
) -> OwnedSeedHostAdapter {
    OwnedSeedHostAdapter::try_new(build_owned_seed_host_adapter_constructor_params(overrides))
        .expect("default owned seed-host adapter builder must construct cleanly")
}

/// Optional field overrides for [`build_construct_owned_seed_host_adapter_deps`].
#[derive(Clone, Debug, Default)]
pub struct ConstructOwnedSeedHostAdapterDepsOverrides {
    /// Optional replacement inner port dependencies.
    pub inner_deps: Option<OwnedSeedHostInnerDeps>,
}

/// Builds a valid [`ConstructOwnedSeedHostAdapterDeps`].
#[must_use]
pub fn build_construct_owned_seed_host_adapter_deps(
    overrides: ConstructOwnedSeedHostAdapterDepsOverrides,
) -> ConstructOwnedSeedHostAdapterDeps {
    ConstructOwnedSeedHostAdapterDeps {
        inner_deps: overrides
            .inner_deps
            .unwrap_or_else(build_default_inner_deps),
    }
}

/// Optional field overrides for [`build_construct_owned_seed_host_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConstructOwnedSeedHostAdapterParamsOverrides {
    /// Optional replacement idempotency-store namespace.
    pub store_namespace: Option<IdempotencyNamespace>,
    /// Optional replacement idempotency-store timing policy.
    pub store_timing_policy: Option<RetentionAndLeasePolicy>,
    /// Optional replacement initial environment state.
    pub initial_environment: Option<OwnedHostEnvironmentState>,
}

/// Builds a valid [`ConstructOwnedSeedHostAdapterParams`].
#[must_use]
pub fn build_construct_owned_seed_host_adapter_params(
    overrides: ConstructOwnedSeedHostAdapterParamsOverrides,
) -> ConstructOwnedSeedHostAdapterParams {
    ConstructOwnedSeedHostAdapterParams {
        store_namespace: overrides
            .store_namespace
            .unwrap_or_else(build_default_store_namespace),
        store_timing_policy: overrides
            .store_timing_policy
            .unwrap_or_else(build_default_store_timing_policy),
        initial_environment: overrides
            .initial_environment
            .unwrap_or_else(|| build_owned_host_environment_state(Default::default())),
    }
}

/// Optional field overrides for [`build_construct_owned_seed_host_adapter_payload`].
#[derive(Default)]
pub struct ConstructOwnedSeedHostAdapterPayloadOverrides {
    /// Optional replacement validated settings.
    pub settings: Option<OwnedSeedHostSettings>,
    /// Optional replacement `WrappingKey` digest secret.
    pub digest_secret: Option<SecretWrapper>,
}

/// Builds a valid [`ConstructOwnedSeedHostAdapterPayload`].
#[must_use]
pub fn build_construct_owned_seed_host_adapter_payload(
    overrides: ConstructOwnedSeedHostAdapterPayloadOverrides,
) -> ConstructOwnedSeedHostAdapterPayload {
    ConstructOwnedSeedHostAdapterPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides::default())
        }),
        digest_secret: overrides
            .digest_secret
            .unwrap_or_else(build_default_digest_secret),
    }
}

/// Optional field overrides for [`build_construct_owned_seed_host_adapter_success_return`].
#[derive(Default)]
pub struct ConstructOwnedSeedHostAdapterSuccessReturnOverrides {
    /// Optional replacement constructed adapter.
    pub adapter: Option<OwnedSeedHostAdapter>,
}

/// Builds a valid [`ConstructOwnedSeedHostAdapterSuccessReturn`].
#[must_use]
pub fn build_construct_owned_seed_host_adapter_success_return(
    overrides: ConstructOwnedSeedHostAdapterSuccessReturnOverrides,
) -> ConstructOwnedSeedHostAdapterSuccessReturn {
    ConstructOwnedSeedHostAdapterSuccessReturn {
        adapter: overrides
            .adapter
            .unwrap_or_else(|| build_owned_seed_host_adapter(Default::default())),
    }
}

/// Production-signature standalone function mock implementing [`super::EvaluateScheduleAndPowerGateFn`].
pub fn mock_evaluate_schedule_and_power_gate(
    _deps: &EvaluateScheduleAndPowerGateDeps,
    _params: EvaluateScheduleAndPowerGateParams<'_>,
    _payload: EvaluateScheduleAndPowerGatePayload,
) -> EvaluateScheduleAndPowerGateReturn {
    Ok(())
}

/// Production-signature standalone function mock implementing [`super::ConstructOwnedSeedHostAdapterFn`].
pub fn mock_construct_owned_seed_host_adapter(
    deps: &ConstructOwnedSeedHostAdapterDeps,
    params: ConstructOwnedSeedHostAdapterParams,
    payload: ConstructOwnedSeedHostAdapterPayload,
) -> ConstructOwnedSeedHostAdapterReturn {
    Ok(ConstructOwnedSeedHostAdapterSuccessReturn {
        adapter: OwnedSeedHostAdapter::try_new(OwnedSeedHostAdapterConstructorParams {
            settings: payload.settings,
            inner_deps: deps.inner_deps.clone(),
            digest_secret: payload.digest_secret,
            store_namespace: params.store_namespace,
            store_timing_policy: params.store_timing_policy,
            initial_environment: params.initial_environment,
        })?,
    })
}
