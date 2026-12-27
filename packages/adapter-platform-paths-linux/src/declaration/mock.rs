//! Reusable `test-support` builders (`*Overrides` and `build_*`) and standalone function mock for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PlatformPathsMemberDeclaration, PrincipalPermissionScope,
    ValidatedPlatformPathsMemberDeclarationParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::{
    LinuxPlatformPathsSettings, LinuxPlatformPathsSettingsConstructorParamsOverrides,
    build_linux_platform_paths_settings,
};

use super::interface::{
    LINUX_PATH_SYNTAX, LINUX_PLATFORM_PATHS_IDENTIFIER, LinuxPlatformPathsDeclarationDeps,
    LinuxPlatformPathsDeclarationParams, LinuxPlatformPathsDeclarationPayload,
    LinuxPlatformPathsDeclarationReturn,
};

/// Optional field overrides for [`build_linux_platform_paths_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsDeclarationDepsOverrides {}

/// Builds [`LinuxPlatformPathsDeclarationDeps`].
#[must_use]
pub const fn build_linux_platform_paths_declaration_deps(
    _overrides: LinuxPlatformPathsDeclarationDepsOverrides,
) -> LinuxPlatformPathsDeclarationDeps {
    LinuxPlatformPathsDeclarationDeps {}
}

/// Optional field overrides for [`build_linux_platform_paths_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsDeclarationParamsOverrides {}

/// Builds [`LinuxPlatformPathsDeclarationParams`].
#[must_use]
pub const fn build_linux_platform_paths_declaration_params(
    _overrides: LinuxPlatformPathsDeclarationParamsOverrides,
) -> LinuxPlatformPathsDeclarationParams {
    LinuxPlatformPathsDeclarationParams {}
}

/// Optional field overrides for [`build_linux_platform_paths_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsDeclarationPayloadOverrides {}

/// Builds [`LinuxPlatformPathsDeclarationPayload`] borrowing the handed validated `settings`.
#[must_use]
pub const fn build_linux_platform_paths_declaration_payload<'a>(
    settings: &'a LinuxPlatformPathsSettings,
    _overrides: LinuxPlatformPathsDeclarationPayloadOverrides,
) -> LinuxPlatformPathsDeclarationPayload<'a> {
    LinuxPlatformPathsDeclarationPayload { settings }
}

/// Builds a valid Linux [`PlatformPathsMemberDeclaration`] from [`build_linux_platform_paths_settings`] in [`crate::settings`].
#[must_use]
pub fn build_linux_platform_paths_member_declaration(
    overrides: LinuxPlatformPathsSettingsConstructorParamsOverrides,
) -> PlatformPathsMemberDeclaration {
    let settings = build_linux_platform_paths_settings(overrides);
    PlatformPathsMemberDeclaration::from_validated(ValidatedPlatformPathsMemberDeclarationParams {
        member: LINUX_PLATFORM_PATHS_IDENTIFIER,
        path_syntax: LINUX_PATH_SYNTAX,
        primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        additional_principal_forms: [PrincipalIdFormDescriptor::ProtocolBytes64]
            .into_iter()
            .collect(),
        primary_architecture: HostArchitectureIdentifier::X86_64,
        additional_architectures: [HostArchitectureIdentifier::Aarch64].into_iter().collect(),
        primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        additional_permission_scopes: [PrincipalPermissionScope::ServicePrincipalExclusive]
            .into_iter()
            .collect(),
        max_supported_path_bytes: settings.path_byte_limit(),
        primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        additional_execution_scopes: [
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ]
        .into_iter()
        .collect(),
        retryable_transient_failures: settings
            .call_bounds()
            .retryable_transient_failures()
            .clone(),
    })
}

/// Standalone function mock conforming to [`super::DeclareLinuxPlatformPathsMemberFn`] without configuration wrappers or call recording.
#[must_use]
pub fn mock_declare_linux_platform_paths_member(
    _deps: &LinuxPlatformPathsDeclarationDeps,
    _params: LinuxPlatformPathsDeclarationParams,
    _payload: LinuxPlatformPathsDeclarationPayload<'_>,
) -> LinuxPlatformPathsDeclarationReturn {
    build_linux_platform_paths_member_declaration(
        LinuxPlatformPathsSettingsConstructorParamsOverrides::default(),
    )
}
