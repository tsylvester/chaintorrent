//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, build_entropy_declaration,
};
use ipc_port::declaration::IpcCallerAuthorityTier;

use crate::settings::{
    UnixSocketIpcSettings, UnixSocketIpcSettingsOverrides, build_unix_socket_ipc_settings,
};

use super::build_unix_socket_ipc_declaration;
use super::interface::{
    UnixSocketIpcDeclarationBundle, UnixSocketIpcDeclarationDeps, UnixSocketIpcDeclarationParams,
    UnixSocketIpcDeclarationPayload, UnixSocketIpcDeclarationReturn,
};

/// Optional field overrides for [`build_unix_socket_ipc_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketIpcDeclarationDepsOverrides {}

/// Builds [`UnixSocketIpcDeclarationDeps`].
#[must_use]
pub const fn build_unix_socket_ipc_declaration_deps(
    overrides: UnixSocketIpcDeclarationDepsOverrides,
) -> UnixSocketIpcDeclarationDeps {
    let UnixSocketIpcDeclarationDepsOverrides {} = overrides;
    UnixSocketIpcDeclarationDeps {}
}

/// Optional field overrides for [`build_unix_socket_ipc_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketIpcDeclarationParamsOverrides {}

/// Builds [`UnixSocketIpcDeclarationParams`].
#[must_use]
pub const fn build_unix_socket_ipc_declaration_params(
    overrides: UnixSocketIpcDeclarationParamsOverrides,
) -> UnixSocketIpcDeclarationParams {
    let UnixSocketIpcDeclarationParamsOverrides {} = overrides;
    UnixSocketIpcDeclarationParams {}
}

/// Optional field overrides for [`build_unix_socket_ipc_declaration_payload`] and [`build_unix_socket_ipc_declaration_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketIpcDeclarationPayloadOverrides {
    /// Optional replacement validated [`UnixSocketIpcSettings`] (defaults to `ControlPrincipalWithLocalPresence` settings).
    pub settings: Option<UnixSocketIpcSettings>,
    /// Optional replacement inner [`EntropyDeclaration`] (`Some(Some(decl))` or `Some(None)`).
    pub inner_entropy_declaration: Option<Option<EntropyDeclaration>>,
}

/// Builds a [`UnixSocketIpcDeclarationPayload`] aligning default `inner_entropy_declaration` with `settings.max_caller_authority_tier()`.
#[must_use]
pub fn build_unix_socket_ipc_declaration_payload(
    overrides: UnixSocketIpcDeclarationPayloadOverrides,
) -> UnixSocketIpcDeclarationPayload {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_unix_socket_ipc_settings(UnixSocketIpcSettingsOverrides::default())
    });
    let inner_entropy_declaration = overrides.inner_entropy_declaration.unwrap_or_else(|| {
        if settings.max_caller_authority_tier()
            == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
        {
            Some(build_entropy_declaration(
                EntropyDeclarationConstructorParamsOverrides::default(),
            ))
        } else {
            None
        }
    });
    UnixSocketIpcDeclarationPayload {
        settings,
        inner_entropy_declaration,
    }
}

/// Builds a validated [`UnixSocketIpcDeclarationBundle`] from [`build_unix_socket_ipc_declaration_payload`].
#[must_use]
pub fn build_unix_socket_ipc_declaration_bundle(
    overrides: UnixSocketIpcDeclarationPayloadOverrides,
) -> UnixSocketIpcDeclarationBundle {
    let deps = build_unix_socket_ipc_declaration_deps(UnixSocketIpcDeclarationDepsOverrides {});
    let params =
        build_unix_socket_ipc_declaration_params(UnixSocketIpcDeclarationParamsOverrides {});
    let payload = build_unix_socket_ipc_declaration_payload(overrides);
    build_unix_socket_ipc_declaration(&deps, params, payload)
        .expect("built UnixSocketIpcDeclarationPayload satisfies declaration invariants")
}

/// Standalone function mock matching [`super::interface::UnixSocketIpcDeclarationFn`].
pub fn mock_build_unix_socket_ipc_declaration(
    _deps: &UnixSocketIpcDeclarationDeps,
    _params: UnixSocketIpcDeclarationParams,
    _payload: UnixSocketIpcDeclarationPayload,
) -> UnixSocketIpcDeclarationReturn {
    Ok(build_unix_socket_ipc_declaration_bundle(
        UnixSocketIpcDeclarationPayloadOverrides::default(),
    ))
}
