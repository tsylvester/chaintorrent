//! Reusable `test-support` `Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

use custody_port::declaration::CustodyMemberDeclaration;

use crate::settings::{
    KeyringCustodySettings, KeyringCustodySettingsOverrides, build_keyring_custody_settings,
};

use super::declare_keyring_custody_member;
use super::interface::{
    KeyringDeclarationDeps, KeyringDeclarationParams, KeyringDeclarationPayload,
    KeyringDeclarationReturn,
};

/// Optional field overrides for [`build_keyring_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyringDeclarationDepsOverrides {}

/// Builds [`KeyringDeclarationDeps`].
#[must_use]
pub const fn build_keyring_declaration_deps(
    _overrides: KeyringDeclarationDepsOverrides,
) -> KeyringDeclarationDeps {
    KeyringDeclarationDeps {}
}

/// Optional field overrides for [`build_keyring_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyringDeclarationParamsOverrides {}

/// Builds [`KeyringDeclarationParams`].
#[must_use]
pub const fn build_keyring_declaration_params(
    _overrides: KeyringDeclarationParamsOverrides,
) -> KeyringDeclarationParams {
    KeyringDeclarationParams {}
}

/// Optional field overrides for [`build_keyring_declaration_payload`] (zero overridable fields because `settings` is handed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyringDeclarationPayloadOverrides {}

/// Builds [`KeyringDeclarationPayload`] over a handed validated [`KeyringCustodySettings`] borrow.
#[must_use]
pub const fn build_keyring_declaration_payload<'a>(
    settings: &'a KeyringCustodySettings,
    _overrides: KeyringDeclarationPayloadOverrides,
) -> KeyringDeclarationPayload<'a> {
    KeyringDeclarationPayload { settings }
}

/// Builds a valid [`CustodyMemberDeclaration`] from [`build_keyring_custody_settings`] and [`KeyringCustodySettingsOverrides`].
#[must_use]
pub fn build_keyring_custody_member_declaration(
    overrides: KeyringCustodySettingsOverrides,
) -> CustodyMemberDeclaration {
    let settings = build_keyring_custody_settings(overrides);
    let deps = build_keyring_declaration_deps(KeyringDeclarationDepsOverrides::default());
    let params = build_keyring_declaration_params(KeyringDeclarationParamsOverrides::default());
    let payload =
        build_keyring_declaration_payload(&settings, KeyringDeclarationPayloadOverrides::default());
    declare_keyring_custody_member(&deps, params, payload)
}

/// Standalone function mock matching [`super::interface::DeclareKeyringCustodyMemberFn`].
#[must_use]
pub fn mock_declare_keyring_custody_member(
    _deps: &KeyringDeclarationDeps,
    _params: KeyringDeclarationParams,
    _payload: KeyringDeclarationPayload<'_>,
) -> KeyringDeclarationReturn {
    build_keyring_custody_member_declaration(KeyringCustodySettingsOverrides::default())
}
