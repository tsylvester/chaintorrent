//! Reusable `test-support` builders for [`super`] owned operating-system CSPRNG failure records and crate-internal `getrandom` failure parameters.

use super::interface::{OsCsprngFailure, OsCsprngFailureParams};

/// Default interior entropy draw byte width (`32`) used by [`build_os_csprng_failure`].
pub const DEFAULT_ERROR_DRAW_BYTE_LENGTH: usize = 32;

/// Default custom `getrandom::Error::new_custom` code (`1`) used by [`build_os_csprng_failure`].
pub const DEFAULT_CSPRNG_CUSTOM_ERROR_CODE: u16 = 1;

/// Optional folder-internal field overrides for [`build_os_csprng_failure_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct OsCsprngFailureParamsOverrides {
    /// Optional replacement requested entropy draw byte width.
    pub(super) requested_byte_length: Option<usize>,
    /// Optional replacement confined `getrandom::Error` value.
    pub(super) vendor_error: Option<getrandom::Error>,
}

/// Builds a valid folder-internal [`OsCsprngFailureParams`] defaulting to [`DEFAULT_ERROR_DRAW_BYTE_LENGTH`] (`32`) and `getrandom::Error::new_custom(DEFAULT_CSPRNG_CUSTOM_ERROR_CODE)`.
#[must_use]
pub(super) fn build_os_csprng_failure_params(
    overrides: OsCsprngFailureParamsOverrides,
) -> OsCsprngFailureParams {
    OsCsprngFailureParams {
        requested_byte_length: overrides
            .requested_byte_length
            .unwrap_or(DEFAULT_ERROR_DRAW_BYTE_LENGTH),
        vendor_error: overrides
            .vendor_error
            .unwrap_or_else(|| getrandom::Error::new_custom(DEFAULT_CSPRNG_CUSTOM_ERROR_CODE)),
    }
}

/// Optional field overrides for [`build_os_csprng_failure`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsCsprngFailureOverrides {
    /// Optional replacement requested entropy draw byte width.
    pub requested_byte_length: Option<usize>,
    /// Optional replacement custom error code mapped internally via `getrandom::Error::new_custom`.
    pub custom_error_code: Option<u16>,
}

/// Builds a valid [`OsCsprngFailure`] defaulting `requested_byte_length` to [`DEFAULT_ERROR_DRAW_BYTE_LENGTH`] (`32`) and `custom_error_code` to [`DEFAULT_CSPRNG_CUSTOM_ERROR_CODE`] (`1`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-CSPRNG-FAILURE-INSPECT-WIDTH, BRANCH-CSPRNG-FAILURE-DEBUG-SECRET-FREE, BRANCH-CSPRNG-FAILURE-DISPLAY-SECRET-FREE, BRANCH-OS-ERROR-KIND-SPELLING, BRANCH-OS-ERROR-DISPOSITION-PRE-EFFECT, BRANCH-PACKAGE-KERNEL-CSPRNG-FAILURE, BRANCH-OS-ERROR-SOURCE-CONFINED-CSPRNG, BRANCH-RECOVER-OS-ERROR-MATCH
/// // Contract: build_os_csprng_failure constructs real confined getrandom-backed OsCsprngFailure records whose width accessor, secret-free Debug/Display diagnostics, PreEffectFailure packaging, and None Error::source withhold vendor types across the adapter boundary.
/// // Arrange: default 32-byte OsCsprngFailure and overridden 48-byte OsCsprngFailure with custom error code 7.
/// // Act: inspect requested_byte_length(), format Debug and Display, check Error::source on KernelCsprng, and package and recover via package_kernel_csprng_failure and recover_from_entropy_error.
/// // Assert: default width is 32, overridden width is 48, failures compare unequal, Debug emits requested_byte_length and diagnostic without vendor_error, Display mentions 48, Error::source is None, and packaged EntropyError carries PreEffectFailure and recovers Some(&KernelCsprng(overridden)).
/// use std::error::Error;
/// use adapter_entropy_os::error::{
///     DEFAULT_ERROR_DRAW_BYTE_LENGTH, OsCsprngFailureOverrides, OsEntropyError,
///     build_os_csprng_failure,
/// };
/// use entropy_port::error::EntropyDisposition;
///
/// // Arrange
/// let default_failure = build_os_csprng_failure(OsCsprngFailureOverrides::default());
/// let overridden_failure = build_os_csprng_failure(OsCsprngFailureOverrides {
///     requested_byte_length: Some(48),
///     custom_error_code: Some(7),
/// });
/// let kernel_error = OsEntropyError::KernelCsprng(overridden_failure);
///
/// // Act
/// let debug_text = format!("{overridden_failure:?}");
/// let display_text = format!("{overridden_failure}");
/// let source_is_none = kernel_error.source().is_none();
/// let packaged = OsEntropyError::package_kernel_csprng_failure(overridden_failure);
/// let recovered = OsEntropyError::recover_from_entropy_error(&packaged);
///
/// // Assert
/// assert_eq!(default_failure.requested_byte_length(), DEFAULT_ERROR_DRAW_BYTE_LENGTH);
/// assert_eq!(overridden_failure.requested_byte_length(), 48);
/// assert_ne!(default_failure, overridden_failure);
/// assert!(debug_text.contains("OsCsprngFailure"));
/// assert!(debug_text.contains("requested_byte_length: 48"));
/// assert!(debug_text.contains("diagnostic:"));
/// assert!(!debug_text.contains("vendor_error"));
/// assert!(display_text.contains("48"));
/// assert_eq!(kernel_error.kind_name(), "kernel_csprng");
/// assert_eq!(kernel_error.disposition(), EntropyDisposition::PreEffectFailure);
/// assert!(source_is_none);
/// assert_eq!(packaged.disposition(), EntropyDisposition::PreEffectFailure);
/// assert_eq!(recovered, Some(&kernel_error));
/// ```
#[must_use]
pub fn build_os_csprng_failure(overrides: OsCsprngFailureOverrides) -> OsCsprngFailure {
    let custom_code = overrides
        .custom_error_code
        .unwrap_or(DEFAULT_CSPRNG_CUSTOM_ERROR_CODE);
    OsCsprngFailure::from_getrandom_error(build_os_csprng_failure_params(
        OsCsprngFailureParamsOverrides {
            requested_byte_length: overrides.requested_byte_length,
            vendor_error: Some(getrandom::Error::new_custom(custom_code)),
        },
    ))
}
