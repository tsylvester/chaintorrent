//! Public interface surface for [`super`] assembling named signature borrow/return aliases, closed `XA-04`
//! diagnostic identifiers, validated `ST-02` coinciding store-root pairs, move-only single-use recovery types,
//! optional transactional failure context, refusal causes, construction errors, and [`SettingsCatalogueError`].

use std::error::Error;

pub use super::interface_error::{
    LocalRefusalSettingsErrorParams, PreCustodyRecoverableStorageSource,
    PreCustodyStorageSettingsErrorParams, SettingsCatalogueError, SettingsCatalogueErrorCause,
    SettingsCatalogueErrorConstructorParams, SettingsCatalogueErrorParts,
    SettingsClassifiedErrorCause, SettingsErrorConstructionError, SettingsErrorConstructionReason,
    SettingsLocalRefusalCause, StorageSettingsErrorParams,
};
pub use super::interface_identifiers::{
    CacheOnlyConflictKind, DistinctStoreRootPair, SettingsBackupRefusalKind,
    SettingsCapabilityKind, SettingsCatalogueRefusalKind, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsMigrationRefusalKind, SettingsRecoveryAction,
    SettingsSingleUseInputKind,
};
pub use super::interface_types::{
    CoincidingStoreRootsPair, CoincidingStoreRootsPairConstructorParams,
    DistinctStoreRootPairParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueFailureContext, SettingsCatalogueFailureContextConstructorParams,
    SettingsCatalogueFailureScope, SettingsSingleUseRecoveryDescriptor,
    SettingsSingleUseRecoveryInput,
};

/// Optional borrowed standard error cause returned by [`std::error::Error::source`].
pub type OptionalStdErrorSource<'a> = Option<&'a (dyn Error + 'static)>;

/// Two-arm validation outcome returned by [`CoincidingStoreRootsPair::try_new`].
pub type CoincidingStoreRootsPairTryNewReturn =
    Result<CoincidingStoreRootsPair, SettingsErrorConstructionReason>;

/// Two-arm validation outcome returned by [`SettingsCatalogueFailureContext::try_new`].
pub type SettingsCatalogueFailureContextTryNewReturn =
    Result<SettingsCatalogueFailureContext, SettingsErrorConstructionReason>;

/// Two-arm validation outcome returned by [`SettingsCatalogueError::try_new`].
pub type SettingsCatalogueErrorTryNewReturn =
    Result<SettingsCatalogueError, SettingsErrorConstructionError>;
