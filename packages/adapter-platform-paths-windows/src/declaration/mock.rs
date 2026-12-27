//! Reusable `test-support` slot builders, payload overrides, default Windows member-declaration builder, and function mock for [`super`].

use platform_paths_port::declaration::{
    PlatformPathsMemberDeclaration, ValidatedPlatformPathsMemberDeclarationParams,
};

use crate::settings::{
    WindowsPlatformPathsSettings, WindowsPlatformPathsSettingsConstructorParamsOverrides,
    build_windows_platform_paths_settings,
};

use super::interface::{
    WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS,
    WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES, WINDOWS_PLATFORM_PATHS_MEMBER,
    WINDOWS_PLATFORM_PATHS_PATH_SYNTAX, WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES,
    WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES, WindowsPlatformPathsDeclarationDeps,
    WindowsPlatformPathsDeclarationParams, WindowsPlatformPathsDeclarationPayload,
    WindowsPlatformPathsDeclarationReturn,
};

/// Builds the fieldless [`WindowsPlatformPathsDeclarationDeps`] collaborator slot.
#[must_use]
pub const fn build_windows_platform_paths_declaration_deps() -> WindowsPlatformPathsDeclarationDeps
{
    WindowsPlatformPathsDeclarationDeps {}
}

/// Builds the fieldless [`WindowsPlatformPathsDeclarationParams`] parameter slot.
#[must_use]
pub const fn build_windows_platform_paths_declaration_params()
-> WindowsPlatformPathsDeclarationParams {
    WindowsPlatformPathsDeclarationParams {}
}

/// Optional field overrides for [`build_windows_platform_paths_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsDeclarationPayloadOverrides {
    /// Optional replacement admitted [`WindowsPlatformPathsSettings`].
    pub settings: Option<WindowsPlatformPathsSettings>,
}

/// Builds a [`WindowsPlatformPathsDeclarationPayload`] defaulting to default admitted [`WindowsPlatformPathsSettings`].
#[must_use]
pub fn build_windows_platform_paths_declaration_payload(
    overrides: WindowsPlatformPathsDeclarationPayloadOverrides,
) -> WindowsPlatformPathsDeclarationPayload {
    WindowsPlatformPathsDeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_windows_platform_paths_settings(
                WindowsPlatformPathsSettingsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated default Windows [`PlatformPathsMemberDeclaration`] from default admitted [`WindowsPlatformPathsSettings`].
#[must_use]
pub fn build_windows_platform_paths_member_declaration() -> PlatformPathsMemberDeclaration {
    let settings = build_windows_platform_paths_settings(
        WindowsPlatformPathsSettingsConstructorParamsOverrides::default(),
    );
    let [primary_principal_form, rest_principal_forms @ ..] =
        WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS;
    let [primary_architecture, rest_architectures @ ..] =
        WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES;
    let [primary_permission_scope, rest_permission_scopes @ ..] =
        WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES;
    let [primary_execution_scope, rest_execution_scopes @ ..] =
        WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES;

    PlatformPathsMemberDeclaration::from_validated(ValidatedPlatformPathsMemberDeclarationParams {
        member: WINDOWS_PLATFORM_PATHS_MEMBER,
        path_syntax: WINDOWS_PLATFORM_PATHS_PATH_SYNTAX,
        primary_principal_form,
        additional_principal_forms: rest_principal_forms.into_iter().collect(),
        primary_architecture,
        additional_architectures: rest_architectures.into_iter().collect(),
        primary_permission_scope,
        additional_permission_scopes: rest_permission_scopes.into_iter().collect(),
        max_supported_path_bytes: settings.path_byte_limit(),
        primary_execution_scope,
        additional_execution_scopes: rest_execution_scopes.into_iter().collect(),
        retryable_transient_failures: settings
            .call_bounds()
            .retryable_transient_failures()
            .clone(),
    })
}

/// Production-typed function mock conforming to [`super::WindowsPlatformPathsDeclarationFn`] without configuration wrappers or call recording.
#[must_use]
pub fn mock_windows_platform_paths_member_declaration(
    _deps: &WindowsPlatformPathsDeclarationDeps,
    _params: WindowsPlatformPathsDeclarationParams,
    _payload: WindowsPlatformPathsDeclarationPayload,
) -> WindowsPlatformPathsDeclarationReturn {
    build_windows_platform_paths_member_declaration()
}
