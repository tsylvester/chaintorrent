//! Reusable `test-support` builders and production-typed function mock for [`super`].

use discovery_port::declaration::DiscoveryDeclaration;

use crate::settings::SeederMapDiscoverySettings;

use super::interface::{
    SeederMapDiscoveryDeclarationDeps, SeederMapDiscoveryDeclarationParams,
    SeederMapDiscoveryDeclarationPayload, SeederMapDiscoveryDeclarationReturn,
};

/// Optional field overrides for [`build_seeder_map_discovery_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoveryDeclarationDepsOverrides {}

/// Builds a valid fieldless [`SeederMapDiscoveryDeclarationDeps`] instance.
#[must_use]
pub const fn build_seeder_map_discovery_declaration_deps(
    overrides: SeederMapDiscoveryDeclarationDepsOverrides,
) -> SeederMapDiscoveryDeclarationDeps {
    let SeederMapDiscoveryDeclarationDepsOverrides {} = overrides;
    SeederMapDiscoveryDeclarationDeps {}
}

/// Optional field overrides for [`build_seeder_map_discovery_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoveryDeclarationParamsOverrides {}

/// Builds a valid fieldless [`SeederMapDiscoveryDeclarationParams`] instance.
#[must_use]
pub const fn build_seeder_map_discovery_declaration_params(
    overrides: SeederMapDiscoveryDeclarationParamsOverrides,
) -> SeederMapDiscoveryDeclarationParams {
    let SeederMapDiscoveryDeclarationParamsOverrides {} = overrides;
    SeederMapDiscoveryDeclarationParams {}
}

/// Optional field overrides for [`build_seeder_map_discovery_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeederMapDiscoveryDeclarationPayloadOverrides {
    /// Optional replacement admitted [`SeederMapDiscoverySettings`].
    pub settings: Option<SeederMapDiscoverySettings>,
}

/// Builds a valid [`SeederMapDiscoveryDeclarationPayload`] defaulting to
/// [`SeederMapDiscoverySettings::defaults`].
#[must_use]
pub fn build_seeder_map_discovery_declaration_payload(
    overrides: SeederMapDiscoveryDeclarationPayloadOverrides,
) -> SeederMapDiscoveryDeclarationPayload {
    SeederMapDiscoveryDeclarationPayload {
        settings: overrides
            .settings
            .unwrap_or_else(SeederMapDiscoverySettings::defaults),
    }
}

/// Builds the default Layer-2 `seeder_map` [`DiscoveryDeclaration`] over
/// [`SeederMapDiscoverySettings::defaults`].
#[must_use]
pub fn build_default_seeder_map_discovery_declaration() -> DiscoveryDeclaration {
    let deps = build_seeder_map_discovery_declaration_deps(Default::default());
    let params = build_seeder_map_discovery_declaration_params(Default::default());
    let payload = build_seeder_map_discovery_declaration_payload(Default::default());
    super::build_seeder_map_discovery_declaration(&deps, params, payload)
}

/// Production-typed function mock conforming to [`super::SeederMapDiscoveryDeclarationFn`] and
/// returning the default Layer-2 `seeder_map` [`DiscoveryDeclaration`].
#[must_use]
pub fn mock_build_seeder_map_discovery_declaration(
    _deps: &SeederMapDiscoveryDeclarationDeps,
    _params: SeederMapDiscoveryDeclarationParams,
    _payload: SeederMapDiscoveryDeclarationPayload,
) -> SeederMapDiscoveryDeclarationReturn {
    build_default_seeder_map_discovery_declaration()
}
