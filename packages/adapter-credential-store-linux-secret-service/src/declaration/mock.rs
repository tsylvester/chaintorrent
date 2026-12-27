//! Reusable `test-support` builders for [`super`] declaration payload and declaration assembly.

use std::collections::BTreeSet;

use credential_store_port::declaration::CredentialStoreDeclaration;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::settings::{
    LinuxSecretServiceSettings, LinuxSecretServiceSettingsConstructorParamsOverrides,
    build_linux_secret_service_settings,
};

use super::declare_linux_secret_service;
use super::interface::{
    DeclareLinuxSecretServiceDeps, DeclareLinuxSecretServiceParams,
    DeclareLinuxSecretServicePayload,
};

/// Optional field overrides for [`build_declare_linux_secret_service_payload`] and [`build_linux_secret_service_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareLinuxSecretServicePayloadOverrides {
    /// Optional replacement admitted [`LinuxSecretServiceSettings`].
    pub settings: Option<LinuxSecretServiceSettings>,
    /// Optional replacement ordered set of authorized holder principals.
    pub authorized_principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds a valid [`DeclareLinuxSecretServicePayload`] using fail-closed defaults from [`crate::settings`] and [`protocol_products::deployment_identity`].
#[must_use]
pub fn build_declare_linux_secret_service_payload(
    overrides: DeclareLinuxSecretServicePayloadOverrides,
) -> DeclareLinuxSecretServicePayload {
    DeclareLinuxSecretServicePayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_linux_secret_service_settings(
                LinuxSecretServiceSettingsConstructorParamsOverrides::default(),
            )
        }),
        authorized_principals: overrides.authorized_principals.unwrap_or_else(|| {
            BTreeSet::from([build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            )])
        }),
    }
}

/// Builds a validated [`CredentialStoreDeclaration`] for `CredentialStoreIdentifier::LinuxSecretService` via [`declare_linux_secret_service`].
#[allow(clippy::panic)]
#[must_use]
pub fn build_linux_secret_service_declaration(
    overrides: DeclareLinuxSecretServicePayloadOverrides,
) -> CredentialStoreDeclaration {
    let payload = build_declare_linux_secret_service_payload(overrides);
    match declare_linux_secret_service(
        &DeclareLinuxSecretServiceDeps {},
        DeclareLinuxSecretServiceParams {},
        payload,
    ) {
        Ok(declaration) => declaration,
        Err(error) => panic!(
            "built DeclareLinuxSecretServicePayload satisfies LinuxSecretService declaration invariants: {error}"
        ),
    }
}
