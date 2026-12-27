//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, deterministic Sigstore `cosign`/Rekor fixture builders, and standalone function mock for [`super`].

use crate::declaration::{
    SigstoreVerifierDeclaration, ValidatedSigstoreDeclarationParamsOverrides,
    build_sigstore_verifier_declaration,
};

use super::interface::{
    SigstoreAdapterConstructionDeps, SigstoreAdapterConstructionParams,
    SigstoreAdapterConstructionPayload, SigstoreAdapterConstructionReturn,
    SigstoreArtifactVerifierAdapter, SigstoreArtifactVerifierAdapterParams,
};

pub use super::mock_fixtures::{
    SigstoreFixtureMutation, SigstoreFixtureParams, SigstoreFixtureParamsOverrides,
    SigstoreFixtureSignerKind, SigstoreVerificationFixture, build_sigstore_fixture_params,
    build_sigstore_rotation_anchor, build_sigstore_verification_fixture,
};

/// Optional field overrides for [`build_sigstore_artifact_verifier_adapter_params`] and [`build_sigstore_artifact_verifier_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigstoreArtifactVerifierAdapterParamsOverrides {
    /// Optional replacement validated [`SigstoreVerifierDeclaration`].
    pub declaration: Option<SigstoreVerifierDeclaration>,
}

/// Builds valid [`SigstoreArtifactVerifierAdapterParams`] seeded with built [`SigstoreVerifierDeclaration`] defaults.
#[must_use]
pub fn build_sigstore_artifact_verifier_adapter_params(
    overrides: SigstoreArtifactVerifierAdapterParamsOverrides,
) -> SigstoreArtifactVerifierAdapterParams {
    SigstoreArtifactVerifierAdapterParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_sigstore_verifier_declaration(
                ValidatedSigstoreDeclarationParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a real [`SigstoreArtifactVerifierAdapter`] via [`SigstoreArtifactVerifierAdapter::from_validated`].
#[must_use]
pub fn build_sigstore_artifact_verifier_adapter(
    overrides: SigstoreArtifactVerifierAdapterParamsOverrides,
) -> SigstoreArtifactVerifierAdapter {
    SigstoreArtifactVerifierAdapter::from_validated(
        build_sigstore_artifact_verifier_adapter_params(overrides),
    )
}

/// Fieldless overrides struct for [`build_sigstore_adapter_construction_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigstoreAdapterConstructionDepsOverrides {}

/// Builds [`SigstoreAdapterConstructionDeps`].
#[must_use]
pub const fn build_sigstore_adapter_construction_deps(
    _overrides: SigstoreAdapterConstructionDepsOverrides,
) -> SigstoreAdapterConstructionDeps {
    SigstoreAdapterConstructionDeps {}
}

/// Fieldless overrides struct for [`build_sigstore_adapter_construction_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigstoreAdapterConstructionParamsOverrides {}

/// Builds [`SigstoreAdapterConstructionParams`].
#[must_use]
pub const fn build_sigstore_adapter_construction_params(
    _overrides: SigstoreAdapterConstructionParamsOverrides,
) -> SigstoreAdapterConstructionParams {
    SigstoreAdapterConstructionParams {}
}

/// Optional field overrides for [`build_sigstore_adapter_construction_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigstoreAdapterConstructionPayloadOverrides {
    /// Optional replacement validated [`SigstoreVerifierDeclaration`].
    pub declaration: Option<SigstoreVerifierDeclaration>,
}

/// Builds valid [`SigstoreAdapterConstructionPayload`] seeded with built [`SigstoreVerifierDeclaration`] defaults.
#[must_use]
pub fn build_sigstore_adapter_construction_payload(
    overrides: SigstoreAdapterConstructionPayloadOverrides,
) -> SigstoreAdapterConstructionPayload {
    SigstoreAdapterConstructionPayload {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_sigstore_verifier_declaration(
                ValidatedSigstoreDeclarationParamsOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`super::ConstructSigstoreArtifactVerifierAdapterFn`], returning built defaults.
#[must_use]
pub fn mock_construct_sigstore_artifact_verifier_adapter(
    _deps: &SigstoreAdapterConstructionDeps,
    _params: SigstoreAdapterConstructionParams,
    _payload: SigstoreAdapterConstructionPayload,
) -> SigstoreAdapterConstructionReturn {
    build_sigstore_artifact_verifier_adapter(
        SigstoreArtifactVerifierAdapterParamsOverrides::default(),
    )
}
