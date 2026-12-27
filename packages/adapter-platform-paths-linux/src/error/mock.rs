//! Reusable `test-support` builder (`*Overrides` and `build_*`) for [`super::LinuxPlatformPathsErrorMappingParams`].

use platform_paths_port::error::{
    PlatformPathsFailureContext, PlatformPathsFailureContextOverrides,
    build_platform_paths_failure_context,
};

use super::interface::LinuxPlatformPathsErrorMappingParams;

/// Optional field overrides for [`build_linux_platform_paths_error_mapping_params`].
///
/// `base_context` is wrapped in `Option<Option<PlatformPathsFailureContext>>` so callers can leave
/// the default `Some(...)` unchanged (`None`), clear it to `None` (`Some(None)`), or supply a
/// specific context (`Some(Some(context))`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsErrorMappingParamsOverrides {
    /// Optional replacement for `base_context`.
    pub base_context: Option<Option<PlatformPathsFailureContext>>,
}

/// Builds a valid [`LinuxPlatformPathsErrorMappingParams`] with a documented default `Some(PlatformPathsFailureContext)` and field overrides.
#[must_use]
pub fn build_linux_platform_paths_error_mapping_params(
    overrides: LinuxPlatformPathsErrorMappingParamsOverrides,
) -> LinuxPlatformPathsErrorMappingParams {
    LinuxPlatformPathsErrorMappingParams {
        base_context: overrides.base_context.unwrap_or_else(|| {
            Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides::default(),
            ))
        }),
    }
}
