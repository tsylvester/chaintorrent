//! Test-support builders and deterministic Windows KnownFolders fixture constructors for [`super`].

use crate::settings::{WindowsPlatformPathsSettings, build_windows_platform_paths_settings};

use super::interface::{
    DeterministicWindowsAdapterParams, WindowsKnownFolderLookupOutcome,
    WindowsPlatformPathsAdapter, WindowsPlatformPathsAdapterConstructorParams,
};

/// Default canonical Windows `LocalAppData` base path used by deterministic test-support fixtures.
pub const DEFAULT_DETERMINISTIC_LOCAL_APP_DATA_PATH: &str = r"C:\Users\Holder\AppData\Local";

/// Default canonical Windows `ProgramData` base path used by deterministic test-support fixtures.
pub const DEFAULT_DETERMINISTIC_PROGRAM_DATA_PATH: &str = r"C:\ProgramData";

/// Field overrides for [`build_windows_platform_paths_adapter_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsPlatformPathsAdapterConstructorParamsOverrides {
    /// Optional override for `settings`.
    pub settings: Option<WindowsPlatformPathsSettings>,
}

/// Builds a valid [`WindowsPlatformPathsAdapterConstructorParams`] with optional field overrides.
#[must_use]
pub fn build_windows_platform_paths_adapter_constructor_params(
    overrides: WindowsPlatformPathsAdapterConstructorParamsOverrides,
) -> WindowsPlatformPathsAdapterConstructorParams {
    WindowsPlatformPathsAdapterConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_windows_platform_paths_settings(Default::default())),
    }
}

/// Builds a valid [`WindowsPlatformPathsAdapter`] via [`WindowsPlatformPathsAdapter::from_validated`] with optional constructor overrides.
#[must_use]
pub fn build_windows_platform_paths_adapter(
    overrides: WindowsPlatformPathsAdapterConstructorParamsOverrides,
) -> WindowsPlatformPathsAdapter {
    WindowsPlatformPathsAdapter::from_validated(
        build_windows_platform_paths_adapter_constructor_params(overrides),
    )
}

/// Field overrides for [`build_deterministic_windows_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeterministicWindowsAdapterParamsOverrides {
    /// Optional override for `settings`.
    pub settings: Option<WindowsPlatformPathsSettings>,
    /// Optional override for `scripted_outcomes`.
    pub scripted_outcomes: Option<Vec<WindowsKnownFolderLookupOutcome>>,
    /// Optional override for `local_app_data_outcome`.
    pub local_app_data_outcome: Option<WindowsKnownFolderLookupOutcome>,
    /// Optional override for `program_data_outcome`.
    pub program_data_outcome: Option<WindowsKnownFolderLookupOutcome>,
}

/// Builds a valid [`DeterministicWindowsAdapterParams`] defaulting to healthy canonical Windows `LocalAppData` and `ProgramData` roots.
#[must_use]
pub fn build_deterministic_windows_adapter_params(
    overrides: DeterministicWindowsAdapterParamsOverrides,
) -> DeterministicWindowsAdapterParams {
    DeterministicWindowsAdapterParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_windows_platform_paths_settings(Default::default())),
        scripted_outcomes: overrides.scripted_outcomes.unwrap_or_default(),
        local_app_data_outcome: overrides.local_app_data_outcome.unwrap_or_else(|| {
            WindowsKnownFolderLookupOutcome::ResolvedPath(String::from(
                DEFAULT_DETERMINISTIC_LOCAL_APP_DATA_PATH,
            ))
        }),
        program_data_outcome: overrides.program_data_outcome.unwrap_or_else(|| {
            WindowsKnownFolderLookupOutcome::ResolvedPath(String::from(
                DEFAULT_DETERMINISTIC_PROGRAM_DATA_PATH,
            ))
        }),
    }
}
