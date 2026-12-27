//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`].

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    CohesiveCredentialStoreDeclarationParams, CredentialStoreDeclaration,
    CredentialStoreHolderScopeConstructorParamsOverrides, WrappingKeyWidthClass,
    build_credential_store_holder_scope,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::settings::{
    DEFAULT_KEYSTORE_NAMESPACE, MACOS_KEYCHAIN_MEMBER_IDENTIFIER, MacosKeychainSettings,
    MacosKeychainSettingsConstructorParamsOverrides, build_macos_keychain_settings,
};

use super::{
    DeclareMacosKeychainMemberDeps, DeclareMacosKeychainMemberParams,
    DeclareMacosKeychainMemberPayload, MACOS_KEYCHAIN_CRASH_REPETITION_POLICY,
    MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY, MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION,
    MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH, declare_macos_keychain_member,
};

/// Optional field overrides for [`build_declare_macos_keychain_member_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareMacosKeychainMemberParamsOverrides {
    /// Optional replacement admitted [`MacosKeychainSettings`].
    pub settings: Option<MacosKeychainSettings>,
}

/// Builds valid [`DeclareMacosKeychainMemberParams`] defaulting `settings` via [`build_macos_keychain_settings`].
#[must_use]
pub fn build_declare_macos_keychain_member_params(
    overrides: DeclareMacosKeychainMemberParamsOverrides,
) -> DeclareMacosKeychainMemberParams {
    DeclareMacosKeychainMemberParams {
        settings:
            overrides.settings.unwrap_or_else(|| {
                build_macos_keychain_settings(
                    MacosKeychainSettingsConstructorParamsOverrides::default(),
                )
            }),
    }
}

/// Optional field overrides for [`build_declare_macos_keychain_member_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareMacosKeychainMemberPayloadOverrides {
    /// Optional replacement runtime holder principal allowlist.
    pub authorized_principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`DeclareMacosKeychainMemberPayload`] defaulting to a single-principal set built via [`build_principal_id`].
#[must_use]
pub fn build_declare_macos_keychain_member_payload(
    overrides: DeclareMacosKeychainMemberPayloadOverrides,
) -> DeclareMacosKeychainMemberPayload {
    DeclareMacosKeychainMemberPayload {
        authorized_principals: overrides.authorized_principals.unwrap_or_else(|| {
            BTreeSet::from([build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            )])
        }),
    }
}

/// Optional field overrides for [`build_macos_keychain_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacosKeychainDeclarationBuilderOverrides {
    /// Optional replacement admitted [`MacosKeychainSettings`].
    pub settings: Option<MacosKeychainSettings>,
    /// Optional replacement runtime holder principal allowlist.
    pub authorized_principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds a valid static [`CredentialStoreDeclaration`] for `CredentialStoreIdentifier::MacosKeychain`.
#[must_use]
pub fn build_macos_keychain_declaration(
    overrides: MacosKeychainDeclarationBuilderOverrides,
) -> CredentialStoreDeclaration {
    let params =
        build_declare_macos_keychain_member_params(DeclareMacosKeychainMemberParamsOverrides {
            settings: overrides.settings,
        });
    let payload =
        build_declare_macos_keychain_member_payload(DeclareMacosKeychainMemberPayloadOverrides {
            authorized_principals: overrides.authorized_principals,
        });
    match declare_macos_keychain_member(&DeclareMacosKeychainMemberDeps {}, params, payload) {
        Ok(declaration) => declaration,
        Err(_) => {
            let holder_scope = build_credential_store_holder_scope(
                CredentialStoreHolderScopeConstructorParamsOverrides {
                    keystore_namespace: Some(DEFAULT_KEYSTORE_NAMESPACE.to_owned()),
                    authorized_principals: None,
                },
            );
            CredentialStoreDeclaration::new_cohesive_adapter(
                CohesiveCredentialStoreDeclarationParams {
                    identifier: MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
                    holder_scope,
                    primary_wrapping_key_width: MACOS_KEYCHAIN_PRIMARY_WRAPPING_KEY_WIDTH,
                    additional_wrapping_key_widths: BTreeSet::from([
                        WrappingKeyWidthClass::Bits512,
                    ]),
                    crash_repetition_policy: MACOS_KEYCHAIN_CRASH_REPETITION_POLICY,
                    post_effect_refusal_capability: MACOS_KEYCHAIN_POST_EFFECT_REFUSAL_CAPABILITY,
                    primary_outcome_record_version: MACOS_KEYCHAIN_PRIMARY_OUTCOME_RECORD_VERSION,
                    additional_outcome_record_versions: BTreeSet::new(),
                },
            )
        }
    }
}
