//! Implementations for [`SettingsCatalogueErrorCause`] projections, narrowing, and secret-free `Display` in [`super`].

use std::fmt::{Display, Formatter};

use storage_port::error::StorageError;

use crate::declaration::SettingsDeclarationError;

use super::interface::{
    SettingsCapabilityKind, SettingsCatalogueErrorCause, SettingsCatalogueRefusalKind,
    SettingsClassifiedErrorCause, SettingsLocalRefusalCause, SettingsRecoveryAction,
};

impl SettingsCatalogueErrorCause {
    /// Projects this cause onto its closed top-level [`SettingsCatalogueRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> SettingsCatalogueRefusalKind {
        match self {
            Self::ProtocolFixedOverride { .. } => {
                SettingsCatalogueRefusalKind::ProtocolFixedOverride
            }
            Self::DeclarationValidation { .. } => {
                SettingsCatalogueRefusalKind::DeclarationValidation
            }
            Self::ConstraintViolation { .. } => SettingsCatalogueRefusalKind::ConstraintViolation,
            Self::CoincidingStoreRoots { .. } => SettingsCatalogueRefusalKind::CoincidingStoreRoots,
            Self::ForbiddenSetting { .. } => SettingsCatalogueRefusalKind::ForbiddenSetting,
            Self::ControlPrincipalRequired { .. } => {
                SettingsCatalogueRefusalKind::ControlPrincipalRequired
            }
            Self::LocalPresenceRequired { .. } => {
                SettingsCatalogueRefusalKind::LocalPresenceRequired
            }
            Self::CacheOnlyModeConflict { .. } => {
                SettingsCatalogueRefusalKind::CacheOnlyModeConflict
            }
            Self::ReservedUnavailableConsentItem { .. } => {
                SettingsCatalogueRefusalKind::ReservedUnavailableConsentItem
            }
            Self::SecretMaterialRefused { .. } => {
                SettingsCatalogueRefusalKind::SecretMaterialRefused
            }
            Self::DocumentCeilingExceeded { .. } => {
                SettingsCatalogueRefusalKind::DocumentCeilingExceeded
            }
            Self::UnsupportedDocumentVersion { .. } => {
                SettingsCatalogueRefusalKind::UnsupportedDocumentVersion
            }
            Self::DocumentParseFailure { .. } => SettingsCatalogueRefusalKind::DocumentParseFailure,
            Self::BackupRestoreRefused { .. } => SettingsCatalogueRefusalKind::BackupRestoreRefused,
            Self::MigrationPlanRefused { .. } => SettingsCatalogueRefusalKind::MigrationPlanRefused,
            Self::Storage { .. } => SettingsCatalogueRefusalKind::StorageFailure,
        }
    }

    /// Projects the failed `XA-04` [`SettingsCapabilityKind`].
    #[must_use]
    pub const fn capability(&self) -> SettingsCapabilityKind {
        self.kind().capability()
    }

    /// Projects the safe non-bypass `XA-04` [`SettingsRecoveryAction`].
    #[must_use]
    pub const fn recovery_action(&self) -> SettingsRecoveryAction {
        self.kind().recovery_action()
    }

    /// Borrows the leaf [`SettingsDeclarationError`] on `DeclarationValidation`, or `None` on all other causes.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&SettingsDeclarationError> {
        match self {
            Self::DeclarationValidation { source } => Some(source),
            Self::ProtocolFixedOverride { .. }
            | Self::ConstraintViolation { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::ForbiddenSetting { .. }
            | Self::ControlPrincipalRequired { .. }
            | Self::LocalPresenceRequired { .. }
            | Self::CacheOnlyModeConflict { .. }
            | Self::ReservedUnavailableConsentItem { .. }
            | Self::SecretMaterialRefused { .. }
            | Self::DocumentCeilingExceeded { .. }
            | Self::UnsupportedDocumentVersion { .. }
            | Self::DocumentParseFailure { .. }
            | Self::BackupRestoreRefused { .. }
            | Self::MigrationPlanRefused { .. }
            | Self::Storage { .. } => None,
        }
    }

    /// Borrows the preserved [`StorageError`] on `Storage`, or `None` on all local refusal causes.
    #[must_use]
    pub fn storage_error(&self) -> Option<&StorageError> {
        match self {
            Self::Storage { source, .. } => Some(source.as_ref()),
            Self::ProtocolFixedOverride { .. }
            | Self::DeclarationValidation { .. }
            | Self::ConstraintViolation { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::ForbiddenSetting { .. }
            | Self::ControlPrincipalRequired { .. }
            | Self::LocalPresenceRequired { .. }
            | Self::CacheOnlyModeConflict { .. }
            | Self::ReservedUnavailableConsentItem { .. }
            | Self::SecretMaterialRefused { .. }
            | Self::DocumentCeilingExceeded { .. }
            | Self::UnsupportedDocumentVersion { .. }
            | Self::DocumentParseFailure { .. }
            | Self::BackupRestoreRefused { .. }
            | Self::MigrationPlanRefused { .. } => None,
        }
    }

    /// Consuming partition narrowing this cause into [`SettingsClassifiedErrorCause::Local`] or [`SettingsClassifiedErrorCause::Storage`].
    #[must_use]
    pub fn classify_cause(self) -> SettingsClassifiedErrorCause {
        match self {
            Self::ProtocolFixedOverride { field } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::ProtocolFixedOverride { field },
            ),
            Self::DeclarationValidation { source } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::DeclarationValidation { source },
            ),
            Self::ConstraintViolation {
                setting,
                violation,
                expected_domain,
                bound_field,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting,
                    violation,
                    expected_domain,
                    bound_field,
                },
            ),
            Self::CoincidingStoreRoots { pair } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::CoincidingStoreRoots { pair },
            ),
            Self::ForbiddenSetting { kind } => {
                SettingsClassifiedErrorCause::Local(SettingsLocalRefusalCause::ForbiddenSetting {
                    kind,
                })
            }
            Self::ControlPrincipalRequired { surface, setting } => {
                SettingsClassifiedErrorCause::Local(
                    SettingsLocalRefusalCause::ControlPrincipalRequired { surface, setting },
                )
            }
            Self::LocalPresenceRequired {
                surface,
                setting,
                scope,
                required_material,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface,
                    setting,
                    scope,
                    required_material,
                },
            ),
            Self::CacheOnlyModeConflict {
                conflicting_setting,
                conflict,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::CacheOnlyModeConflict {
                    conflicting_setting,
                    conflict,
                },
            ),
            Self::ReservedUnavailableConsentItem {
                setting,
                consent_item,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                    setting,
                    consent_item,
                },
            ),
            Self::SecretMaterialRefused {
                material_kind,
                custody_class,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::SecretMaterialRefused {
                    material_kind,
                    custody_class,
                },
            ),
            Self::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::DocumentCeilingExceeded {
                    actual_bytes,
                    max_bytes,
                },
            ),
            Self::UnsupportedDocumentVersion { highest_supported } => {
                SettingsClassifiedErrorCause::Local(
                    SettingsLocalRefusalCause::UnsupportedDocumentVersion { highest_supported },
                )
            }
            Self::DocumentParseFailure { kind, setting } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::DocumentParseFailure { kind, setting },
            ),
            Self::BackupRestoreRefused {
                kind,
                schema_version,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::BackupRestoreRefused {
                    kind,
                    schema_version,
                },
            ),
            Self::MigrationPlanRefused {
                kind,
                setting,
                store_root,
            } => SettingsClassifiedErrorCause::Local(
                SettingsLocalRefusalCause::MigrationPlanRefused {
                    kind,
                    setting,
                    store_root,
                },
            ),
            Self::Storage { table_id, source } => {
                SettingsClassifiedErrorCause::Storage { table_id, source }
            }
        }
    }
}

impl Display for SettingsCatalogueErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProtocolFixedOverride { field } => Display::fmt(
                &SettingsLocalRefusalCause::ProtocolFixedOverride { field: *field },
                f,
            ),
            Self::DeclarationValidation { source } => Display::fmt(
                &SettingsLocalRefusalCause::DeclarationValidation { source: *source },
                f,
            ),
            Self::ConstraintViolation {
                setting,
                violation,
                expected_domain,
                bound_field,
            } => Display::fmt(
                &SettingsLocalRefusalCause::ConstraintViolation {
                    setting: *setting,
                    violation: *violation,
                    expected_domain: *expected_domain,
                    bound_field: *bound_field,
                },
                f,
            ),
            Self::CoincidingStoreRoots { pair } => Display::fmt(
                &SettingsLocalRefusalCause::CoincidingStoreRoots { pair: *pair },
                f,
            ),
            Self::ForbiddenSetting { kind } => Display::fmt(
                &SettingsLocalRefusalCause::ForbiddenSetting { kind: *kind },
                f,
            ),
            Self::ControlPrincipalRequired { surface, setting } => Display::fmt(
                &SettingsLocalRefusalCause::ControlPrincipalRequired {
                    surface: *surface,
                    setting: *setting,
                },
                f,
            ),
            Self::LocalPresenceRequired {
                surface,
                setting,
                scope,
                required_material,
            } => Display::fmt(
                &SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface: *surface,
                    setting: *setting,
                    scope: *scope,
                    required_material: *required_material,
                },
                f,
            ),
            Self::CacheOnlyModeConflict {
                conflicting_setting,
                conflict,
            } => Display::fmt(
                &SettingsLocalRefusalCause::CacheOnlyModeConflict {
                    conflicting_setting: *conflicting_setting,
                    conflict: *conflict,
                },
                f,
            ),
            Self::ReservedUnavailableConsentItem {
                setting,
                consent_item,
            } => Display::fmt(
                &SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                    setting: *setting,
                    consent_item: *consent_item,
                },
                f,
            ),
            Self::SecretMaterialRefused {
                material_kind,
                custody_class,
            } => Display::fmt(
                &SettingsLocalRefusalCause::SecretMaterialRefused {
                    material_kind: *material_kind,
                    custody_class: *custody_class,
                },
                f,
            ),
            Self::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => Display::fmt(
                &SettingsLocalRefusalCause::DocumentCeilingExceeded {
                    actual_bytes: *actual_bytes,
                    max_bytes: *max_bytes,
                },
                f,
            ),
            Self::UnsupportedDocumentVersion { highest_supported } => Display::fmt(
                &SettingsLocalRefusalCause::UnsupportedDocumentVersion {
                    highest_supported: *highest_supported,
                },
                f,
            ),
            Self::DocumentParseFailure { kind, setting } => Display::fmt(
                &SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: *kind,
                    setting: *setting,
                },
                f,
            ),
            Self::BackupRestoreRefused {
                kind,
                schema_version,
            } => Display::fmt(
                &SettingsLocalRefusalCause::BackupRestoreRefused {
                    kind: *kind,
                    schema_version: *schema_version,
                },
                f,
            ),
            Self::MigrationPlanRefused {
                kind,
                setting,
                store_root,
            } => Display::fmt(
                &SettingsLocalRefusalCause::MigrationPlanRefused {
                    kind: *kind,
                    setting: *setting,
                    store_root: *store_root,
                },
                f,
            ),
            Self::Storage { table_id, source } => {
                if let Some(table_id) = table_id {
                    write!(
                        f,
                        "catalogue storage failure on table {}: {source}",
                        table_id.name()
                    )
                } else {
                    write!(f, "catalogue storage failure: {source}")
                }
            }
        }
    }
}
