//! Descriptor-only `Debug`, secret-free `XA-04` `Display`, [`std::error::Error`] source chain, and `PartialEq`/`Eq`
//! implementations for [`SettingsCatalogueError`] in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    OptionalStdErrorSource, SettingsCatalogueError, SettingsCatalogueErrorCause,
};

impl Debug for SettingsCatalogueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let state = &*self.state;
        f.debug_struct("SettingsCatalogueError")
            .field("kind", &self.kind().name())
            .field("capability", &self.capability().name())
            .field("recovery_action", &self.recovery_action().name())
            .field("cause", &state.cause)
            .field("context", &state.context)
            .field(
                "unconsumed_single_use_input",
                &state.unconsumed_single_use_input,
            )
            .finish()
    }
}

impl Display for SettingsCatalogueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let state = &*self.state;
        write!(
            f,
            "settings catalogue error (kind={}, capability={}, recovery_action={}): {}",
            self.kind().name(),
            self.capability().name(),
            self.recovery_action().name(),
            state.cause
        )?;
        if let Some(context) = &state.context {
            write!(f, " [context={context}]")?;
        }
        if let Some(input) = &state.unconsumed_single_use_input {
            write!(f, " [unconsumed_single_use_input={input}]")?;
        }
        Ok(())
    }
}

impl Error for SettingsCatalogueError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match &self.state.cause {
            SettingsCatalogueErrorCause::Storage { source, .. } => Some(source.as_ref()),
            SettingsCatalogueErrorCause::DeclarationValidation { source } => Some(source),
            SettingsCatalogueErrorCause::ProtocolFixedOverride { .. }
            | SettingsCatalogueErrorCause::ConstraintViolation { .. }
            | SettingsCatalogueErrorCause::CoincidingStoreRoots { .. }
            | SettingsCatalogueErrorCause::ForbiddenSetting { .. }
            | SettingsCatalogueErrorCause::ControlPrincipalRequired { .. }
            | SettingsCatalogueErrorCause::LocalPresenceRequired { .. }
            | SettingsCatalogueErrorCause::CacheOnlyModeConflict { .. }
            | SettingsCatalogueErrorCause::ReservedUnavailableConsentItem { .. }
            | SettingsCatalogueErrorCause::SecretMaterialRefused { .. }
            | SettingsCatalogueErrorCause::DocumentCeilingExceeded { .. }
            | SettingsCatalogueErrorCause::UnsupportedDocumentVersion { .. }
            | SettingsCatalogueErrorCause::DocumentParseFailure { .. }
            | SettingsCatalogueErrorCause::BackupRestoreRefused { .. }
            | SettingsCatalogueErrorCause::MigrationPlanRefused { .. } => None,
        }
    }
}

impl PartialEq for SettingsCatalogueError {
    fn eq(&self, other: &Self) -> bool {
        let lhs = &*self.state;
        let rhs = &*other.state;
        lhs.cause == rhs.cause
            && lhs.context == rhs.context
            && lhs.unconsumed_single_use_input == rhs.unconsumed_single_use_input
    }
}

impl Eq for SettingsCatalogueError {}
