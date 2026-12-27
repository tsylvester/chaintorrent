//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use submission_port::declaration::{SubmissionFinalityMode, SubmissionMemberDeclaration};

use crate::settings::{
    RelayerSubmissionSettings, RelayerSubmissionSettingsConstructorParamsOverrides,
    build_relayer_submission_settings,
};

use super::declare_relayer_submission_member;
use super::interface::{
    RelayerDeclarationDeps, RelayerDeclarationParams, RelayerDeclarationPayload,
    RelayerDeclarationReturn,
};

/// Optional field overrides for [`build_relayer_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerDeclarationDepsOverrides {}

/// Builds [`RelayerDeclarationDeps`].
pub fn build_relayer_declaration_deps(
    _overrides: RelayerDeclarationDepsOverrides,
) -> RelayerDeclarationDeps {
    RelayerDeclarationDeps {}
}

/// Optional field overrides for [`build_relayer_declaration_params`] and [`build_relayer_submission_member_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerDeclarationParamsOverrides {
    /// Optional replacement finality mode (`Compensable` by default).
    pub finality_mode: Option<SubmissionFinalityMode>,
}

/// Builds valid [`RelayerDeclarationParams`].
pub fn build_relayer_declaration_params(
    overrides: RelayerDeclarationParamsOverrides,
) -> RelayerDeclarationParams {
    RelayerDeclarationParams {
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Compensable),
    }
}

/// Optional field overrides for [`build_relayer_declaration_payload`] (zero overridable fields because `settings` is handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayerDeclarationPayloadOverrides {}

/// Builds [`RelayerDeclarationPayload`] over a handed validated [`RelayerSubmissionSettings`] borrow.
pub fn build_relayer_declaration_payload<'a>(
    settings: &'a RelayerSubmissionSettings,
    _overrides: RelayerDeclarationPayloadOverrides,
) -> RelayerDeclarationPayload<'a> {
    RelayerDeclarationPayload { settings }
}

/// Builds a valid [`SubmissionMemberDeclaration`] from [`build_relayer_submission_settings`] and [`RelayerDeclarationParamsOverrides`].
pub fn build_relayer_submission_member_declaration(
    overrides: RelayerDeclarationParamsOverrides,
) -> SubmissionMemberDeclaration {
    let settings = build_relayer_submission_settings(
        RelayerSubmissionSettingsConstructorParamsOverrides::default(),
    );
    let deps = build_relayer_declaration_deps(RelayerDeclarationDepsOverrides {});
    let params = build_relayer_declaration_params(overrides);
    let payload =
        build_relayer_declaration_payload(&settings, RelayerDeclarationPayloadOverrides::default());
    declare_relayer_submission_member(&deps, params, payload)
        .expect("built relayer settings and params satisfy SubmissionMemberDeclaration invariants")
}

/// Standalone function mock matching [`super::interface::DeclareRelayerSubmissionMemberFn`].
pub fn mock_declare_relayer_submission_member(
    _deps: &RelayerDeclarationDeps,
    _params: RelayerDeclarationParams,
    _payload: RelayerDeclarationPayload<'_>,
) -> RelayerDeclarationReturn {
    Ok(build_relayer_submission_member_declaration(
        RelayerDeclarationParamsOverrides::default(),
    ))
}
