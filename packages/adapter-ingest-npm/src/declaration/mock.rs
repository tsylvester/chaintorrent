//! `test-support` builders and standalone function mock for [`super`].

use std::collections::BTreeSet;

use hashing_port::declaration::HashingIdentifier;
use ingest_port::declaration::{
    IngestMemberDeclaration, IngestMemberDeclarationConstructorParamsOverrides,
    build_ingest_member_declaration,
};
use signature_port::declaration::{SignatureIdentifier, SignatureLayerRole};

use crate::settings::{NpmIngestSettings, NpmIngestSettingsOverrides, build_npm_ingest_settings};

use super::interface::{
    NpmIngestDeclarationDeps, NpmIngestDeclarationParams, NpmIngestDeclarationPayload,
    NpmIngestDeclarationReturn, NpmIngestDeclarationSuccessReturn, NpmIngestInnerSelectionBindings,
};

/// Optional field overrides for [`build_npm_ingest_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestDeclarationDepsOverrides {}

/// Builds valid [`NpmIngestDeclarationDeps`].
#[must_use]
pub const fn build_npm_ingest_declaration_deps(
    _overrides: NpmIngestDeclarationDepsOverrides,
) -> NpmIngestDeclarationDeps {
    NpmIngestDeclarationDeps {}
}

/// Optional field overrides for [`build_npm_ingest_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestDeclarationParamsOverrides {
    /// Optional replacement validated operational settings.
    pub settings: Option<NpmIngestSettings>,
}

/// Builds valid [`NpmIngestDeclarationParams`].
#[must_use]
pub fn build_npm_ingest_declaration_params(
    overrides: NpmIngestDeclarationParamsOverrides,
) -> NpmIngestDeclarationParams {
    NpmIngestDeclarationParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_npm_ingest_settings(NpmIngestSettingsOverrides::default())),
    }
}

/// Optional field overrides for [`build_npm_ingest_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestDeclarationPayloadOverrides {}

/// Builds valid [`NpmIngestDeclarationPayload`].
#[must_use]
pub const fn build_npm_ingest_declaration_payload(
    _overrides: NpmIngestDeclarationPayloadOverrides,
) -> NpmIngestDeclarationPayload {
    NpmIngestDeclarationPayload {}
}

/// Optional field overrides for [`build_npm_ingest_inner_selection_bindings`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NpmIngestInnerSelectionBindingsOverrides {
    /// Optional replacement inner hashing concrete member identifier.
    pub hashing_member: Option<HashingIdentifier>,
    /// Optional replacement inner signature concrete member identifiers.
    pub signature_members: Option<BTreeSet<SignatureIdentifier>>,
    /// Optional replacement signature layer role.
    pub signature_layer_role: Option<SignatureLayerRole>,
}

/// Builds valid [`NpmIngestInnerSelectionBindings`].
#[must_use]
pub fn build_npm_ingest_inner_selection_bindings(
    overrides: NpmIngestInnerSelectionBindingsOverrides,
) -> NpmIngestInnerSelectionBindings {
    NpmIngestInnerSelectionBindings {
        hashing_member: overrides
            .hashing_member
            .unwrap_or(HashingIdentifier::CtMerkle),
        signature_members: overrides.signature_members.unwrap_or_else(|| {
            [SignatureIdentifier::P256, SignatureIdentifier::P384]
                .into_iter()
                .collect()
        }),
        signature_layer_role: overrides
            .signature_layer_role
            .unwrap_or(SignatureLayerRole::UpstreamIngestAttestation),
    }
}

/// Optional field overrides for [`build_npm_ingest_declaration_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmIngestDeclarationSuccessReturnOverrides {
    /// Optional replacement validated `ingest-port` member declaration.
    pub member_declaration: Option<IngestMemberDeclaration>,
    /// Optional replacement sealed inner-family member bindings.
    pub inner_selections: Option<NpmIngestInnerSelectionBindings>,
}

/// Builds valid [`NpmIngestDeclarationSuccessReturn`].
#[must_use]
pub fn build_npm_ingest_declaration_success_return(
    overrides: NpmIngestDeclarationSuccessReturnOverrides,
) -> NpmIngestDeclarationSuccessReturn {
    NpmIngestDeclarationSuccessReturn {
        member_declaration: overrides.member_declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        inner_selections: overrides.inner_selections.unwrap_or_else(|| {
            build_npm_ingest_inner_selection_bindings(
                NpmIngestInnerSelectionBindingsOverrides::default(),
            )
        }),
    }
}

/// Production-typed standalone function mock implementing [`super::NpmIngestDeclarationFn`].
pub fn mock_build_npm_ingest_member_declaration(
    _deps: &NpmIngestDeclarationDeps,
    _params: NpmIngestDeclarationParams,
    _payload: NpmIngestDeclarationPayload,
) -> NpmIngestDeclarationReturn {
    Ok(build_npm_ingest_declaration_success_return(
        NpmIngestDeclarationSuccessReturnOverrides::default(),
    ))
}
