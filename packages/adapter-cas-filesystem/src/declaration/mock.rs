//! Test-support builders for [`super`].

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::settings::FilesystemCasSettings;

use super::interface::{
    FilesystemCasDeclarationForSettingsParams, FilesystemCasSingleUseTicketCheckParams,
};

const DEFAULT_PUBLIC_SINGLE_USE_TICKET_BYTES: usize = 32;

/// Overrides for [`build_filesystem_cas_declaration_for_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasDeclarationForSettingsParamsOverrides {}

/// Builds a [`FilesystemCasDeclarationForSettingsParams`] borrowing `settings`.
pub fn build_filesystem_cas_declaration_for_settings_params<'a>(
    settings: &'a FilesystemCasSettings,
    _overrides: FilesystemCasDeclarationForSettingsParamsOverrides,
) -> FilesystemCasDeclarationForSettingsParams<'a> {
    FilesystemCasDeclarationForSettingsParams { settings }
}

/// Overrides for [`build_filesystem_cas_single_use_ticket_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilesystemCasSingleUseTicketCheckParamsOverrides {
    /// Optional replacement candidate single-use form descriptor.
    pub ticket_form: Option<SingleUseFormDescriptor>,
}

/// Builds a valid [`FilesystemCasSingleUseTicketCheckParams`] carrying a bounded non-secret `PublicUnscoped` descriptor.
pub fn build_filesystem_cas_single_use_ticket_check_params(
    overrides: FilesystemCasSingleUseTicketCheckParamsOverrides,
) -> FilesystemCasSingleUseTicketCheckParams {
    FilesystemCasSingleUseTicketCheckParams {
        ticket_form: overrides
            .ticket_form
            .unwrap_or(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::DeploymentId,
                declared_byte_length: DEFAULT_PUBLIC_SINGLE_USE_TICKET_BYTES,
            }),
    }
}
