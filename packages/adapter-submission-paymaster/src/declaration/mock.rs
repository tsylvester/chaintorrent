//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use submission_port::declaration::{SubmissionFinalityMode, SubmissionMemberDeclaration};

use crate::settings::{
    PaymasterSubmissionSettings, PaymasterSubmissionSettingsOverrides,
    build_paymaster_submission_settings,
};

use super::declare_paymaster_submission_member;
use super::interface::{
    PaymasterDeclarationDeps, PaymasterDeclarationParams, PaymasterDeclarationPayload,
    PaymasterDeclarationReturn,
};

/// Optional field overrides for [`build_paymaster_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterDeclarationDepsOverrides {}

/// Builds [`PaymasterDeclarationDeps`].
pub fn build_paymaster_declaration_deps(
    _overrides: PaymasterDeclarationDepsOverrides,
) -> PaymasterDeclarationDeps {
    PaymasterDeclarationDeps {}
}

/// Optional field overrides for [`build_paymaster_declaration_params`] and [`build_paymaster_submission_member_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterDeclarationParamsOverrides {
    /// Optional replacement finality mode (`Compensable` by default).
    pub finality_mode: Option<SubmissionFinalityMode>,
}

/// Builds valid [`PaymasterDeclarationParams`].
pub fn build_paymaster_declaration_params(
    overrides: PaymasterDeclarationParamsOverrides,
) -> PaymasterDeclarationParams {
    PaymasterDeclarationParams {
        finality_mode: overrides
            .finality_mode
            .unwrap_or(SubmissionFinalityMode::Compensable),
    }
}

/// Optional field overrides for [`build_paymaster_declaration_payload`] (zero overridable fields because `settings` is handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymasterDeclarationPayloadOverrides {}

/// Builds [`PaymasterDeclarationPayload`] over a handed validated [`PaymasterSubmissionSettings`] borrow.
pub fn build_paymaster_declaration_payload<'a>(
    settings: &'a PaymasterSubmissionSettings,
    _overrides: PaymasterDeclarationPayloadOverrides,
) -> PaymasterDeclarationPayload<'a> {
    PaymasterDeclarationPayload { settings }
}

/// Builds a valid [`SubmissionMemberDeclaration`] from [`build_paymaster_submission_settings`] and [`PaymasterDeclarationParamsOverrides`].
pub fn build_paymaster_submission_member_declaration(
    overrides: PaymasterDeclarationParamsOverrides,
) -> SubmissionMemberDeclaration {
    let settings =
        build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default());
    let deps = build_paymaster_declaration_deps(PaymasterDeclarationDepsOverrides {});
    let params = build_paymaster_declaration_params(overrides);
    let payload = build_paymaster_declaration_payload(
        &settings,
        PaymasterDeclarationPayloadOverrides::default(),
    );
    declare_paymaster_submission_member(&deps, params, payload).expect(
        "built paymaster settings and params satisfy SubmissionMemberDeclaration invariants",
    )
}

/// Standalone function mock matching [`super::interface::DeclarePaymasterSubmissionMemberFn`].
pub fn mock_declare_paymaster_submission_member(
    _deps: &PaymasterDeclarationDeps,
    _params: PaymasterDeclarationParams,
    _payload: PaymasterDeclarationPayload<'_>,
) -> PaymasterDeclarationReturn {
    Ok(build_paymaster_submission_member_declaration(
        PaymasterDeclarationParamsOverrides::default(),
    ))
}
