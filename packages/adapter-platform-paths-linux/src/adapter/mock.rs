//! Reusable `test-support` builders (`*Overrides` and `build_*`) and deterministic Linux environment fixture builders for [`super`].

use std::collections::BTreeMap;

use crate::error::LinuxEnvironmentVariable;
use crate::settings::{LinuxPlatformPathsSettings, build_linux_platform_paths_settings};

use super::interface::{
    LinuxPlatformPathsAdapter, LinuxPlatformPathsAdapterParams, LinuxTestEnvironmentSnapshot,
    LinuxTestHostFault,
};

const DEFAULT_LINUX_TEST_HOME: &[u8] = b"/home/ct";

/// Optional field overrides for [`build_linux_platform_paths_adapter_params`] and [`build_linux_platform_paths_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxPlatformPathsAdapterParamsOverrides {
    /// Optional replacement validated [`LinuxPlatformPathsSettings`].
    pub settings: Option<LinuxPlatformPathsSettings>,
}

/// Builds a valid [`LinuxPlatformPathsAdapterParams`] defaulting to declared Linux settings with zero overrides.
#[must_use]
pub fn build_linux_platform_paths_adapter_params(
    overrides: LinuxPlatformPathsAdapterParamsOverrides,
) -> LinuxPlatformPathsAdapterParams {
    LinuxPlatformPathsAdapterParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_linux_platform_paths_settings(Default::default())),
    }
}

/// Builds a production-backend [`LinuxPlatformPathsAdapter`] via [`LinuxPlatformPathsAdapter::from_validated`].
#[must_use]
pub fn build_linux_platform_paths_adapter(
    overrides: LinuxPlatformPathsAdapterParamsOverrides,
) -> LinuxPlatformPathsAdapter {
    LinuxPlatformPathsAdapter::from_validated(build_linux_platform_paths_adapter_params(overrides))
}

/// Optional field overrides for [`build_linux_test_environment_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxTestEnvironmentSnapshotOverrides {
    /// Optional replacement Linux environment-variable byte map (defaults to `HOME = "/home/ct"`).
    pub variables: Option<BTreeMap<LinuxEnvironmentVariable, Vec<u8>>>,
    /// Optional replacement host-boundary fault (`None` keeps default `None`; `Some(inner)` sets `inner`).
    pub fault: Option<Option<LinuxTestHostFault>>,
}

/// Builds a deterministic hermetic [`LinuxTestEnvironmentSnapshot`] defaulting to `HOME = "/home/ct"` and zero injected faults.
#[must_use]
pub fn build_linux_test_environment_snapshot(
    overrides: LinuxTestEnvironmentSnapshotOverrides,
) -> LinuxTestEnvironmentSnapshot {
    let variables = overrides.variables.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        let _ = map.insert(
            LinuxEnvironmentVariable::Home,
            DEFAULT_LINUX_TEST_HOME.to_vec(),
        );
        map
    });
    let fault = overrides.fault.unwrap_or(None);
    LinuxTestEnvironmentSnapshot { variables, fault }
}

/// Builds a hermetic [`LinuxPlatformPathsAdapter`] backed by an in-memory [`LinuxTestEnvironmentSnapshot`] without touching process-global environment variables.
#[must_use]
pub fn build_linux_platform_paths_adapter_with_test_env(
    params_overrides: LinuxPlatformPathsAdapterParamsOverrides,
    env_overrides: LinuxTestEnvironmentSnapshotOverrides,
) -> LinuxPlatformPathsAdapter {
    LinuxPlatformPathsAdapter::from_validated_with_test_env(
        build_linux_platform_paths_adapter_params(params_overrides),
        build_linux_test_environment_snapshot(env_overrides),
    )
}
