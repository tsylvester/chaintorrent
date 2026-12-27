//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use crate::settings::{
    DEFAULT_PRESENCE_NONCE_BYTES, NamedPipeIpcSettings, NamedPipeIpcSettingsOverrides,
    build_named_pipe_ipc_settings,
};

use super::build_named_pipe_ipc_declaration;
use super::interface::{
    BuildNamedPipeIpcDeclarationDeps, BuildNamedPipeIpcDeclarationParams,
    NamedPipeInnerEntropySelection, NamedPipeInnerEntropySelectionConstructorParams,
    NamedPipeIpcDeclaration, NamedPipeIpcDeclarationReturn,
};

/// Optional field overrides for [`build_build_named_pipe_ipc_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildNamedPipeIpcDeclarationDepsOverrides {}

/// Builds a valid fieldless [`BuildNamedPipeIpcDeclarationDeps`] instance.
#[must_use]
pub const fn build_build_named_pipe_ipc_declaration_deps(
    overrides: BuildNamedPipeIpcDeclarationDepsOverrides,
) -> BuildNamedPipeIpcDeclarationDeps {
    let BuildNamedPipeIpcDeclarationDepsOverrides {} = overrides;
    BuildNamedPipeIpcDeclarationDeps {}
}

/// Optional field overrides for [`build_build_named_pipe_ipc_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildNamedPipeIpcDeclarationParamsOverrides {}

/// Builds a valid fieldless [`BuildNamedPipeIpcDeclarationParams`] instance.
#[must_use]
pub const fn build_build_named_pipe_ipc_declaration_params(
    overrides: BuildNamedPipeIpcDeclarationParamsOverrides,
) -> BuildNamedPipeIpcDeclarationParams {
    let BuildNamedPipeIpcDeclarationParamsOverrides {} = overrides;
    BuildNamedPipeIpcDeclarationParams {}
}

/// Optional field overrides for [`build_named_pipe_inner_entropy_selection_constructor_params`] and [`build_named_pipe_inner_entropy_selection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamedPipeInnerEntropySelectionConstructorParamsOverrides {
    /// Optional replacement presence nonce byte length (defaults to [`DEFAULT_PRESENCE_NONCE_BYTES`]).
    pub nonce_byte_length: Option<usize>,
}

/// Builds a valid [`NamedPipeInnerEntropySelectionConstructorParams`] instance defaulting to `32` bytes.
#[must_use]
pub fn build_named_pipe_inner_entropy_selection_constructor_params(
    overrides: NamedPipeInnerEntropySelectionConstructorParamsOverrides,
) -> NamedPipeInnerEntropySelectionConstructorParams {
    NamedPipeInnerEntropySelectionConstructorParams {
        nonce_byte_length: overrides
            .nonce_byte_length
            .unwrap_or(DEFAULT_PRESENCE_NONCE_BYTES),
    }
}

/// Builds a validated [`NamedPipeInnerEntropySelection`] instance via [`NamedPipeInnerEntropySelection::try_new`].
#[must_use]
pub fn build_named_pipe_inner_entropy_selection(
    overrides: NamedPipeInnerEntropySelectionConstructorParamsOverrides,
) -> NamedPipeInnerEntropySelection {
    let params = build_named_pipe_inner_entropy_selection_constructor_params(overrides);
    NamedPipeInnerEntropySelection::try_new(params).expect(
        "built NamedPipeInnerEntropySelectionConstructorParams satisfy NamedPipeInnerEntropySelection::try_new",
    )
}

/// Builds a validated [`NamedPipeIpcDeclaration`] for a handed admitted [`NamedPipeIpcSettings`] instance.
#[must_use]
pub fn build_named_pipe_ipc_declaration_for_settings(
    settings: &NamedPipeIpcSettings,
) -> NamedPipeIpcDeclaration {
    build_named_pipe_ipc_declaration(
        &BuildNamedPipeIpcDeclarationDeps {},
        BuildNamedPipeIpcDeclarationParams {},
        settings,
    )
    .expect("admitted NamedPipeIpcSettings project cleanly into NamedPipeIpcDeclaration")
}

/// Builds a validated [`NamedPipeIpcDeclaration`] fixture over default admitted [`NamedPipeIpcSettings`].
#[must_use]
pub fn build_named_pipe_ipc_declaration_fixture() -> NamedPipeIpcDeclaration {
    let settings = build_named_pipe_ipc_settings(NamedPipeIpcSettingsOverrides::default());
    build_named_pipe_ipc_declaration_for_settings(&settings)
}

/// Production-typed function mock implementing [`super::BuildNamedPipeIpcDeclarationFn`] and returning the default fixture.
pub fn mock_build_named_pipe_ipc_declaration(
    _deps: &BuildNamedPipeIpcDeclarationDeps,
    _params: BuildNamedPipeIpcDeclarationParams,
    _payload: &NamedPipeIpcSettings,
) -> NamedPipeIpcDeclarationReturn {
    Ok(build_named_pipe_ipc_declaration_fixture())
}
