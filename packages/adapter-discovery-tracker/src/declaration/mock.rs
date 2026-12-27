//! Reusable `test-support` builders and production-typed function mock for [`super`].

use crate::settings::{
    TrackerDiscoverySettings, TrackerDiscoverySettingsOverrides, build_tracker_discovery_settings,
};

use super::interface::{
    TrackerDiscoveryDeclarationDeps, TrackerDiscoveryDeclarationParams,
    TrackerDiscoveryDeclarationPayload, TrackerDiscoveryDeclarationReturn,
};

/// Optional field overrides for [`build_tracker_discovery_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerDiscoveryDeclarationDepsOverrides {}

/// Builds a valid fieldless [`TrackerDiscoveryDeclarationDeps`] instance.
#[must_use]
pub const fn build_tracker_discovery_declaration_deps(
    overrides: TrackerDiscoveryDeclarationDepsOverrides,
) -> TrackerDiscoveryDeclarationDeps {
    let TrackerDiscoveryDeclarationDepsOverrides {} = overrides;
    TrackerDiscoveryDeclarationDeps {}
}

/// Optional field overrides for [`build_tracker_discovery_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerDiscoveryDeclarationParamsOverrides {}

/// Builds a valid fieldless [`TrackerDiscoveryDeclarationParams`] instance.
#[must_use]
pub const fn build_tracker_discovery_declaration_params(
    overrides: TrackerDiscoveryDeclarationParamsOverrides,
) -> TrackerDiscoveryDeclarationParams {
    let TrackerDiscoveryDeclarationParamsOverrides {} = overrides;
    TrackerDiscoveryDeclarationParams {}
}

/// Optional field overrides for [`build_tracker_discovery_declaration_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrackerDiscoveryDeclarationPayloadOverrides {
    /// Optional replacement admitted [`TrackerDiscoverySettings`].
    pub settings: Option<TrackerDiscoverySettings>,
}

/// Builds a valid [`TrackerDiscoveryDeclarationPayload`] defaulting to built [`TrackerDiscoverySettings`].
#[must_use]
pub fn build_tracker_discovery_declaration_payload(
    overrides: TrackerDiscoveryDeclarationPayloadOverrides,
) -> TrackerDiscoveryDeclarationPayload {
    TrackerDiscoveryDeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides::default())
        }),
    }
}

/// Builds the default HTTP/UDP tracker [`DiscoveryDeclaration`](discovery_port::declaration::DiscoveryDeclaration)
/// over [`TrackerDiscoverySettings::defaults`].
#[must_use]
pub fn build_default_tracker_discovery_declaration() -> TrackerDiscoveryDeclarationReturn {
    let deps = build_tracker_discovery_declaration_deps(
        TrackerDiscoveryDeclarationDepsOverrides::default(),
    );
    let params = build_tracker_discovery_declaration_params(
        TrackerDiscoveryDeclarationParamsOverrides::default(),
    );
    let payload =
        build_tracker_discovery_declaration_payload(TrackerDiscoveryDeclarationPayloadOverrides {
            settings: Some(TrackerDiscoverySettings::defaults()),
        });
    super::build_tracker_discovery_declaration(&deps, params, payload)
}

/// Production-typed function mock conforming to [`super::TrackerDiscoveryDeclarationFn`] and
/// returning the default HTTP/UDP tracker declaration.
#[must_use]
pub fn mock_build_tracker_discovery_declaration(
    _deps: &TrackerDiscoveryDeclarationDeps,
    _params: TrackerDiscoveryDeclarationParams,
    _payload: TrackerDiscoveryDeclarationPayload,
) -> TrackerDiscoveryDeclarationReturn {
    build_default_tracker_discovery_declaration()
}
