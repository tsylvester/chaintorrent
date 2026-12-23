//! `test-support` builders and `*Overrides` structs for [`SettingsCatalogueError`], its constructor parameter bundles,
//! [`SettingsCatalogueErrorParts`], and [`SettingsErrorConstructionError`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseWrapperConstructorParamsOverrides;
use storage_port::error::{
    PreCustodyMemberStorageErrorParamsOverrides, StorageDisposition, StorageError,
    StorageErrorOverrides, build_pre_custody_member_storage_error_params, build_storage_error,
};

use crate::declaration::{SettingIdentifier, SettingValueDomainKind};

use super::interface::{
    LocalRefusalSettingsErrorParams, PreCustodyRecoverableStorageSource,
    PreCustodyStorageSettingsErrorParams, SettingsCatalogueError, SettingsCatalogueErrorCause,
    SettingsCatalogueErrorConstructorParams, SettingsCatalogueErrorParts,
    SettingsCatalogueFailureContext, SettingsConstraintViolationKind,
    SettingsErrorConstructionError, SettingsErrorConstructionReason, SettingsLocalRefusalCause,
    SettingsSingleUseRecoveryInput, StorageSettingsErrorParams,
};
use super::mock::{
    SettingsCatalogueFailureContextConstructorParamsOverrides, build_presence_nonce_recovery_input,
    build_settings_catalogue_failure_context,
};

/// Optional field overrides for [`build_settings_catalogue_error_constructor_params`] and [`build_settings_catalogue_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SettingsCatalogueErrorConstructorParamsOverrides {
    /// Optional replacement [`SettingsCatalogueErrorCause`].
    pub cause: Option<SettingsCatalogueErrorCause>,
    /// Optional replacement [`SettingsCatalogueFailureContext`].
    pub context: Option<Option<SettingsCatalogueFailureContext>>,
    /// Optional replacement [`SettingsSingleUseRecoveryInput`].
    pub unconsumed_single_use_input: Option<Option<SettingsSingleUseRecoveryInput>>,
}

/// Builds a valid [`SettingsCatalogueErrorConstructorParams`] with documented pre-effect defaults.
#[must_use]
pub fn build_settings_catalogue_error_constructor_params(
    overrides: SettingsCatalogueErrorConstructorParamsOverrides,
) -> SettingsCatalogueErrorConstructorParams {
    SettingsCatalogueErrorConstructorParams {
        cause: overrides
            .cause
            .unwrap_or(SettingsCatalogueErrorCause::ConstraintViolation {
                setting: SettingIdentifier::PlaintextCasRoot,
                violation: SettingsConstraintViolationKind::InvalidStoreRootPath,
                expected_domain: Some(SettingValueDomainKind::StoreRootPath),
                bound_field: None,
            }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_single_use_input: overrides.unconsumed_single_use_input.unwrap_or(None),
    }
}

/// Builds a validated [`SettingsCatalogueError`] via [`SettingsCatalogueError::try_new`].
#[must_use]
pub fn build_settings_catalogue_error(
    overrides: SettingsCatalogueErrorConstructorParamsOverrides,
) -> SettingsCatalogueError {
    SettingsCatalogueError::try_new(build_settings_catalogue_error_constructor_params(overrides))
        .expect(
            "built SettingsCatalogueErrorConstructorParams satisfy error construction invariants",
        )
}

/// Optional field overrides for [`build_local_refusal_settings_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LocalRefusalSettingsErrorParamsOverrides {
    /// Optional replacement [`SettingsLocalRefusalCause`].
    pub cause: Option<SettingsLocalRefusalCause>,
    /// Optional replacement [`SettingsCatalogueFailureContext`].
    pub context: Option<Option<SettingsCatalogueFailureContext>>,
    /// Optional replacement [`SettingsSingleUseRecoveryInput`].
    pub unconsumed_single_use_input: Option<Option<SettingsSingleUseRecoveryInput>>,
}

/// Builds a valid [`LocalRefusalSettingsErrorParams`] for [`SettingsCatalogueError::from_local_refusal`].
#[must_use]
pub fn build_local_refusal_settings_error_params(
    overrides: LocalRefusalSettingsErrorParamsOverrides,
) -> LocalRefusalSettingsErrorParams {
    LocalRefusalSettingsErrorParams {
        cause: overrides
            .cause
            .unwrap_or(SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PlaintextCasRoot,
                violation: SettingsConstraintViolationKind::InvalidStoreRootPath,
                expected_domain: Some(SettingValueDomainKind::StoreRootPath),
                bound_field: None,
            }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_single_use_input: overrides.unconsumed_single_use_input.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_storage_settings_error_params`] and [`build_storage_settings_catalogue_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageSettingsErrorParamsOverrides {
    /// Optional replacement [`StorageError`].
    pub source: Option<StorageError>,
    /// Optional replacement [`SettingsCatalogueFailureContext`].
    pub context: Option<Option<SettingsCatalogueFailureContext>>,
}

/// Builds a valid [`StorageSettingsErrorParams`] for [`SettingsCatalogueError::from_storage`].
#[must_use]
pub fn build_storage_settings_error_params(
    overrides: StorageSettingsErrorParamsOverrides,
) -> StorageSettingsErrorParams {
    StorageSettingsErrorParams {
        source: overrides
            .source
            .unwrap_or_else(|| build_storage_error(StorageErrorOverrides::default())),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a storage-backed [`SettingsCatalogueError`] via [`SettingsCatalogueError::from_storage`].
#[must_use]
pub fn build_storage_settings_catalogue_error(
    overrides: StorageSettingsErrorParamsOverrides,
) -> SettingsCatalogueError {
    SettingsCatalogueError::from_storage(build_storage_settings_error_params(overrides))
}

/// Optional field overrides for [`build_pre_custody_storage_settings_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreCustodyStorageSettingsErrorParamsOverrides {
    /// Optional replacement [`PreCustodyRecoverableStorageSource`].
    pub pre_custody_storage: Option<PreCustodyRecoverableStorageSource>,
    /// Optional replacement [`SettingsCatalogueFailureContext`].
    pub context: Option<Option<SettingsCatalogueFailureContext>>,
    /// Optional replacement [`SettingsSingleUseRecoveryInput`].
    pub unconsumed_single_use_input: Option<Option<SettingsSingleUseRecoveryInput>>,
}

/// Builds a valid [`PreCustodyStorageSettingsErrorParams`] for [`SettingsCatalogueError::from_pre_custody_storage`].
#[must_use]
pub fn build_pre_custody_storage_settings_error_params(
    overrides: PreCustodyStorageSettingsErrorParamsOverrides,
) -> PreCustodyStorageSettingsErrorParams {
    PreCustodyStorageSettingsErrorParams {
        pre_custody_storage: overrides.pre_custody_storage.unwrap_or_else(|| {
            PreCustodyRecoverableStorageSource::Member(
                build_pre_custody_member_storage_error_params(
                    PreCustodyMemberStorageErrorParamsOverrides::default(),
                ),
            )
        }),
        context: overrides.context.unwrap_or_else(|| {
            Some(build_settings_catalogue_failure_context(
                SettingsCatalogueFailureContextConstructorParamsOverrides::default(),
            ))
        }),
        unconsumed_single_use_input: overrides.unconsumed_single_use_input.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_settings_catalogue_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SettingsCatalogueErrorPartsOverrides {
    /// Optional replacement [`SettingsCatalogueErrorCause`].
    pub cause: Option<SettingsCatalogueErrorCause>,
    /// Optional replacement [`SettingsCatalogueFailureContext`].
    pub context: Option<Option<SettingsCatalogueFailureContext>>,
    /// Optional replacement [`SettingsSingleUseRecoveryInput`].
    pub unconsumed_single_use_input: Option<Option<SettingsSingleUseRecoveryInput>>,
}

/// Builds a valid [`SettingsCatalogueErrorParts`] matching [`build_settings_catalogue_error`] defaults.
#[must_use]
pub fn build_settings_catalogue_error_parts(
    overrides: SettingsCatalogueErrorPartsOverrides,
) -> SettingsCatalogueErrorParts {
    build_settings_catalogue_error(SettingsCatalogueErrorConstructorParamsOverrides {
        cause: overrides.cause,
        context: overrides.context,
        unconsumed_single_use_input: overrides.unconsumed_single_use_input,
    })
    .into_parts()
}

/// Optional field overrides for [`build_settings_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SettingsErrorConstructionErrorOverrides {
    /// Optional replacement [`SettingsErrorConstructionReason`].
    pub reason: Option<SettingsErrorConstructionReason>,
    /// Optional replacement preserved [`SettingsSingleUseRecoveryInput`].
    pub unconsumed_single_use_input: Option<Option<SettingsSingleUseRecoveryInput>>,
}

/// Builds a move-only [`SettingsErrorConstructionError`] preserving single-use inputs for whole-error assertions.
#[must_use]
pub fn build_settings_error_construction_error(
    overrides: SettingsErrorConstructionErrorOverrides,
) -> SettingsErrorConstructionError {
    SettingsErrorConstructionError {
        reason: overrides.reason.unwrap_or(
            SettingsErrorConstructionReason::UnconsumedInputDisallowedForStorageDisposition {
                disposition: StorageDisposition::SettledPostEffectFailure,
            },
        ),
        unconsumed_single_use_input: overrides.unconsumed_single_use_input.unwrap_or_else(|| {
            Some(build_presence_nonce_recovery_input(
                SingleUseWrapperConstructorParamsOverrides::default(),
            ))
        }),
    }
}
