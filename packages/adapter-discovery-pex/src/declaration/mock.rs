//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders, default PEX declaration
//! builder, and production-typed function mock for [`super`].

use std::collections::BTreeSet;

use discovery_port::declaration::{
    DiscoveryDeclaration, DiscoveryDeclarationSpecParamsOverrides, DiscoveryDeclaredMember,
    build_discovery_declaration_spec_params,
};

use crate::settings::PexDiscoverySettings;

use super::interface::{
    PEX_ACCEPTED_QUERY_FORMS, PEX_CRASH_REPETITION, PEX_EFFECT_POSTURE, PEX_EMISSION_POLICY,
    PEX_PRIMARY_ACCEPTED_QUERY_FORM, PEX_PRIMARY_OUTPUT_CODEC, PEX_SUPPORTED_OUTPUT_CODECS,
    PexDiscoveryDeclarationDeps, PexDiscoveryDeclarationParams, PexDiscoveryDeclarationPayload,
    PexDiscoveryDeclarationReturn,
};

/// Optional field overrides for [`build_pex_discovery_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoveryDeclarationDepsOverrides {}

/// Builds a valid fieldless [`PexDiscoveryDeclarationDeps`] instance.
#[must_use]
pub const fn build_pex_discovery_declaration_deps(
    overrides: PexDiscoveryDeclarationDepsOverrides,
) -> PexDiscoveryDeclarationDeps {
    let PexDiscoveryDeclarationDepsOverrides {} = overrides;
    PexDiscoveryDeclarationDeps {}
}

/// Optional field overrides for [`build_pex_discovery_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoveryDeclarationParamsOverrides {}

/// Builds a valid fieldless [`PexDiscoveryDeclarationParams`] instance.
#[must_use]
pub const fn build_pex_discovery_declaration_params(
    overrides: PexDiscoveryDeclarationParamsOverrides,
) -> PexDiscoveryDeclarationParams {
    let PexDiscoveryDeclarationParamsOverrides {} = overrides;
    PexDiscoveryDeclarationParams {}
}

/// Optional field overrides for [`build_pex_discovery_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoveryDeclarationPayloadOverrides {
    /// Optional replacement admitted [`PexDiscoverySettings`] (defaults to [`PexDiscoverySettings::defaults`]).
    pub settings: Option<PexDiscoverySettings>,
}

/// Builds a valid [`PexDiscoveryDeclarationPayload`] defaulting to [`PexDiscoverySettings::defaults`].
#[must_use]
pub const fn build_pex_discovery_declaration_payload(
    overrides: PexDiscoveryDeclarationPayloadOverrides,
) -> PexDiscoveryDeclarationPayload {
    PexDiscoveryDeclarationPayload {
        settings: match overrides.settings {
            Some(settings) => settings,
            None => PexDiscoverySettings::defaults(),
        },
    }
}

/// Builds the default PEX [`DiscoveryDeclaration`] over [`PexDiscoverySettings::defaults`] using
/// upstream [`discovery_port::declaration`] builders.
#[must_use]
pub fn build_default_pex_discovery_declaration() -> DiscoveryDeclaration {
    let defaults = PexDiscoverySettings::defaults();
    DiscoveryDeclaration::from_spec(build_discovery_declaration_spec_params(
        DiscoveryDeclarationSpecParamsOverrides {
            member: Some(DiscoveryDeclaredMember::Pex),
            primary_accepted_query_form: Some(PEX_PRIMARY_ACCEPTED_QUERY_FORM),
            additional_accepted_query_forms: Some(BTreeSet::from(PEX_ACCEPTED_QUERY_FORMS)),
            emission_policy: Some(PEX_EMISSION_POLICY),
            primary_output_codec: Some(PEX_PRIMARY_OUTPUT_CODEC),
            additional_output_codecs: Some(BTreeSet::from(PEX_SUPPORTED_OUTPUT_CODECS)),
            max_candidates_per_query: Some(defaults.max_candidates_per_query()),
            effect_posture: Some(PEX_EFFECT_POSTURE),
            crash_repetition: Some(PEX_CRASH_REPETITION),
        },
    ))
}

/// Production-typed function mock conforming to [`super::PexDiscoveryDeclarationFn`] and returning
/// [`build_default_pex_discovery_declaration`].
#[must_use]
pub fn mock_build_pex_discovery_declaration(
    _deps: &PexDiscoveryDeclarationDeps,
    _params: PexDiscoveryDeclarationParams,
    _payload: PexDiscoveryDeclarationPayload,
) -> PexDiscoveryDeclarationReturn {
    build_default_pex_discovery_declaration()
}
