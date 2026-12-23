//! Implementations for [`SettingsSingleUseRecoveryInput`], [`SettingsLocalRefusalCause`],
//! [`SettingsErrorConstructionReason`], and [`SettingsErrorConstructionError`] in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    OptionalStdErrorSource, SettingsCapabilityKind, SettingsCatalogueErrorCause,
    SettingsCatalogueRefusalKind, SettingsErrorConstructionError, SettingsErrorConstructionReason,
    SettingsLocalRefusalCause, SettingsRecoveryAction, SettingsSingleUseInputKind,
    SettingsSingleUseRecoveryDescriptor, SettingsSingleUseRecoveryInput,
};

impl SettingsSingleUseRecoveryInput {
    /// Classifies this move-only single-use recovery input without consuming `self`.
    #[must_use]
    pub const fn kind(&self) -> SettingsSingleUseInputKind {
        match self {
            Self::PresenceConfirmationNonce(_) => {
                SettingsSingleUseInputKind::PresenceConfirmationNonce
            }
            Self::StoreRootMigrationTicket(_) => {
                SettingsSingleUseInputKind::StoreRootMigrationTicket
            }
        }
    }

    /// Projects a closed secret-free [`SettingsSingleUseRecoveryDescriptor`] without reading wrapped payload bytes.
    #[must_use]
    pub const fn descriptor(&self) -> SettingsSingleUseRecoveryDescriptor {
        match self {
            Self::PresenceConfirmationNonce(wrapper) => {
                SettingsSingleUseRecoveryDescriptor::PresenceConfirmationNonce {
                    single_use_form: wrapper.form_descriptor(),
                }
            }
            Self::StoreRootMigrationTicket(ticket) => {
                SettingsSingleUseRecoveryDescriptor::StoreRootMigrationTicket {
                    checkpoint_form: ticket.checkpoint_form(),
                    single_use_form: ticket.single_use_form_descriptor(),
                }
            }
        }
    }

    /// Projects the underlying [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        match self {
            Self::PresenceConfirmationNonce(wrapper) => wrapper.form_descriptor(),
            Self::StoreRootMigrationTicket(ticket) => ticket.single_use_form_descriptor(),
        }
    }

    /// Projects the optional [`SecretFormDescriptor`] (`None` for public nonces and checkpoint tickets).
    #[must_use]
    pub const fn secret_form(&self) -> Option<SecretFormDescriptor> {
        self.single_use_form_descriptor().secret_form()
    }

    /// Projects the optional [`SecretCustodyClass`] (`None` for public nonces and checkpoint tickets).
    #[must_use]
    pub const fn custody_class(&self) -> Option<SecretCustodyClass> {
        self.single_use_form_descriptor().custody_class()
    }
}

impl Debug for SettingsSingleUseRecoveryInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PresenceConfirmationNonce(wrapper) => f
                .debug_tuple("PresenceConfirmationNonce")
                .field(wrapper)
                .finish(),
            Self::StoreRootMigrationTicket(ticket) => f
                .debug_tuple("StoreRootMigrationTicket")
                .field(ticket)
                .finish(),
        }
    }
}

impl Display for SettingsSingleUseRecoveryInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PresenceConfirmationNonce(wrapper) => Display::fmt(wrapper, f),
            Self::StoreRootMigrationTicket(ticket) => Display::fmt(ticket, f),
        }
    }
}

impl PartialEq for SettingsSingleUseRecoveryInput {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        {
            match (self, other) {
                (Self::PresenceConfirmationNonce(lhs), Self::PresenceConfirmationNonce(rhs)) => {
                    lhs == rhs
                }
                (Self::StoreRootMigrationTicket(lhs), Self::StoreRootMigrationTicket(rhs)) => {
                    lhs == rhs
                }
                (Self::PresenceConfirmationNonce(_), Self::StoreRootMigrationTicket(_))
                | (Self::StoreRootMigrationTicket(_), Self::PresenceConfirmationNonce(_)) => false,
            }
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.descriptor() == other.descriptor()
        }
    }
}

impl Eq for SettingsSingleUseRecoveryInput {}

impl SettingsLocalRefusalCause {
    /// Projects this narrowed local refusal cause onto its top-level [`SettingsCatalogueRefusalKind`].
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

    /// Total zero-cost widening into [`SettingsCatalogueErrorCause`].
    #[must_use]
    pub const fn into_cause(self) -> SettingsCatalogueErrorCause {
        match self {
            Self::ProtocolFixedOverride { field } => {
                SettingsCatalogueErrorCause::ProtocolFixedOverride { field }
            }
            Self::DeclarationValidation { source } => {
                SettingsCatalogueErrorCause::DeclarationValidation { source }
            }
            Self::ConstraintViolation {
                setting,
                violation,
                expected_domain,
                bound_field,
            } => SettingsCatalogueErrorCause::ConstraintViolation {
                setting,
                violation,
                expected_domain,
                bound_field,
            },
            Self::CoincidingStoreRoots { pair } => {
                SettingsCatalogueErrorCause::CoincidingStoreRoots { pair }
            }
            Self::ForbiddenSetting { kind } => {
                SettingsCatalogueErrorCause::ForbiddenSetting { kind }
            }
            Self::ControlPrincipalRequired { surface, setting } => {
                SettingsCatalogueErrorCause::ControlPrincipalRequired { surface, setting }
            }
            Self::LocalPresenceRequired {
                surface,
                setting,
                scope,
                required_material,
            } => SettingsCatalogueErrorCause::LocalPresenceRequired {
                surface,
                setting,
                scope,
                required_material,
            },
            Self::CacheOnlyModeConflict {
                conflicting_setting,
                conflict,
            } => SettingsCatalogueErrorCause::CacheOnlyModeConflict {
                conflicting_setting,
                conflict,
            },
            Self::ReservedUnavailableConsentItem {
                setting,
                consent_item,
            } => SettingsCatalogueErrorCause::ReservedUnavailableConsentItem {
                setting,
                consent_item,
            },
            Self::SecretMaterialRefused {
                material_kind,
                custody_class,
            } => SettingsCatalogueErrorCause::SecretMaterialRefused {
                material_kind,
                custody_class,
            },
            Self::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => SettingsCatalogueErrorCause::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes,
            },
            Self::UnsupportedDocumentVersion { highest_supported } => {
                SettingsCatalogueErrorCause::UnsupportedDocumentVersion { highest_supported }
            }
            Self::DocumentParseFailure { kind, setting } => {
                SettingsCatalogueErrorCause::DocumentParseFailure { kind, setting }
            }
            Self::BackupRestoreRefused {
                kind,
                schema_version,
            } => SettingsCatalogueErrorCause::BackupRestoreRefused {
                kind,
                schema_version,
            },
            Self::MigrationPlanRefused {
                kind,
                setting,
                store_root,
            } => SettingsCatalogueErrorCause::MigrationPlanRefused {
                kind,
                setting,
                store_root,
            },
        }
    }
}

impl Display for SettingsLocalRefusalCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::ProtocolFixedOverride { field } => {
                write!(
                    f,
                    "protocol-fixed field {} cannot be overridden",
                    field.name()
                )
            }
            Self::DeclarationValidation { source } => {
                write!(f, "settings declaration validation failed: {source}")
            }
            Self::ConstraintViolation {
                setting,
                violation,
                expected_domain,
                bound_field,
            } => {
                write!(
                    f,
                    "setting {} violated constraint {}",
                    setting.name(),
                    violation.name()
                )?;
                if let Some(domain) = expected_domain {
                    write!(f, " (expected_domain={})", domain.name())?;
                }
                if let Some(field) = bound_field {
                    write!(f, " (bound_field={})", field.name())?;
                }
                Ok(())
            }
            Self::CoincidingStoreRoots { pair } => {
                write!(f, "coinciding store roots: {pair}")
            }
            Self::ForbiddenSetting { kind } => {
                write!(f, "specification-forbidden setting {} refused", kind.name())
            }
            Self::ControlPrincipalRequired { surface, setting } => {
                write!(
                    f,
                    "control principal authorization required on surface {}",
                    surface.name()
                )?;
                if let Some(setting) = setting {
                    write!(f, " for setting {}", setting.name())?;
                }
                Ok(())
            }
            Self::LocalPresenceRequired {
                surface,
                setting,
                scope,
                required_material,
            } => {
                write!(
                    f,
                    "interactive local presence required on surface {} (material={})",
                    surface.name(),
                    required_material.name()
                )?;
                if let Some(setting) = setting {
                    write!(f, " for setting {}", setting.name())?;
                }
                if let Some(scope) = scope {
                    write!(f, " in scope {}", scope.name())?;
                }
                Ok(())
            }
            Self::CacheOnlyModeConflict {
                conflicting_setting,
                conflict,
            } => write!(
                f,
                "setting {} conflicts with cache-only mode ({})",
                conflicting_setting.name(),
                conflict.name()
            ),
            Self::ReservedUnavailableConsentItem {
                setting,
                consent_item,
            } => write!(
                f,
                "setting {} references reserved unavailable consent item {}",
                setting.name(),
                consent_item.name()
            ),
            Self::SecretMaterialRefused {
                material_kind,
                custody_class,
            } => {
                f.write_str("secret material refused in settings")?;
                if let Some(kind) = material_kind {
                    write!(f, " (material_kind={})", kind.name())?;
                }
                if let Some(class) = custody_class {
                    write!(f, " (custody_class={})", class.name())?;
                }
                Ok(())
            }
            Self::DocumentCeilingExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "settings document byte length {actual_bytes} exceeds pre-parse ceiling {max_bytes}"
            ),
            Self::UnsupportedDocumentVersion { highest_supported } => write!(
                f,
                "unsupported settings document schema version (highest_supported={})",
                highest_supported.name()
            ),
            Self::DocumentParseFailure { kind, setting } => {
                write!(f, "settings document parse failure ({})", kind.name())?;
                if let Some(setting) = setting {
                    write!(f, " on setting {}", setting.name())?;
                }
                Ok(())
            }
            Self::BackupRestoreRefused {
                kind,
                schema_version,
            } => {
                write!(f, "settings backup restore refused ({})", kind.name())?;
                if let Some(version) = schema_version {
                    write!(f, " (schema_version={})", version.name())?;
                }
                Ok(())
            }
            Self::MigrationPlanRefused {
                kind,
                setting,
                store_root,
            } => {
                write!(f, "store-root migration plan refused ({})", kind.name())?;
                if let Some(setting) = setting {
                    write!(f, " for setting {}", setting.name())?;
                }
                if let Some(root) = store_root {
                    write!(f, " on store_root {}", root.name())?;
                }
                Ok(())
            }
        }
    }
}

impl Display for SettingsErrorConstructionReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::IdenticalStoreRootsInCollisionPair { root } => write!(
                f,
                "coinciding store-root collision pair cannot repeat identical store root {}",
                root.name()
            ),
            Self::SettingScopeMismatch {
                setting,
                expected_scope,
                provided_scope,
            } => write!(
                f,
                "setting {} requires scope {} but received {}",
                setting.name(),
                expected_scope.name(),
                provided_scope.name()
            ),
            Self::SettingConsentItemMismatch {
                setting,
                expected_consent_item,
                provided_consent_item,
            } => match expected_consent_item {
                Some(expected) => write!(
                    f,
                    "setting {} expects consent item {} but received {}",
                    setting.name(),
                    expected.name(),
                    provided_consent_item.name()
                ),
                None => write!(
                    f,
                    "setting {} has no linked consent item but received {}",
                    setting.name(),
                    provided_consent_item.name()
                ),
            },
            Self::SettingStoreRootMismatch {
                setting,
                expected_store_root,
                provided_store_root,
            } => match expected_store_root {
                Some(expected) => write!(
                    f,
                    "setting {} owns store root {} but received {}",
                    setting.name(),
                    expected.name(),
                    provided_store_root.name()
                ),
                None => write!(
                    f,
                    "setting {} owns no store root but received {}",
                    setting.name(),
                    provided_store_root.name()
                ),
            },
            Self::StorageTableIdMismatch {
                cause_table_id,
                context_table_id,
            } => write!(
                f,
                "storage cause table {} disagrees with failure context table {}",
                cause_table_id.name(),
                context_table_id.name()
            ),
            Self::UnconsumedInputDisallowedForStorageDisposition { disposition } => write!(
                f,
                "single-use recovery input is disallowed under storage disposition {}",
                disposition.name()
            ),
            Self::UnconsumedInputDisallowedForStorageRefusalKind { refusal_kind } => write!(
                f,
                "single-use recovery input is disallowed under storage refusal kind {}",
                refusal_kind.name()
            ),
        }
    }
}

impl Error for SettingsErrorConstructionReason {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        None
    }
}

impl SettingsErrorConstructionError {
    /// Borrows the secret-free [`SettingsErrorConstructionReason`].
    #[must_use]
    pub const fn reason(&self) -> &SettingsErrorConstructionReason {
        &self.reason
    }

    /// Borrows any preserved move-only [`SettingsSingleUseRecoveryInput`] in place.
    #[must_use]
    pub const fn unconsumed_single_use_input(&self) -> Option<&SettingsSingleUseRecoveryInput> {
        self.unconsumed_single_use_input.as_ref()
    }

    /// Consumes this construction error and recovers any preserved [`SettingsSingleUseRecoveryInput`] by move.
    #[must_use]
    pub fn into_unconsumed_single_use_input(self) -> Option<SettingsSingleUseRecoveryInput> {
        self.unconsumed_single_use_input
    }
}

impl Debug for SettingsErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SettingsErrorConstructionError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_input",
                &self.unconsumed_single_use_input,
            )
            .finish()
    }
}

impl Display for SettingsErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "settings error construction refused ({})", self.reason)?;
        if let Some(input) = &self.unconsumed_single_use_input {
            write!(f, "; preserved_single_use_input={input}")?;
        }
        Ok(())
    }
}

impl Error for SettingsErrorConstructionError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        Some(&self.reason)
    }
}

impl PartialEq for SettingsErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_input == other.unconsumed_single_use_input
    }
}

impl Eq for SettingsErrorConstructionError {}
