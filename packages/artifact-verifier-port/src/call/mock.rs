//! Reusable `test-support` owned-object `*Overrides`, `build_*` builders, and standalone call function mock for [`super`] (with zero stateless stub `IArtifactVerifierPort`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::declaration::{
    ArtifactVerifierDeclaration, ArtifactVerifierDeclarationConstructorParamsOverrides,
    ArtifactVerifierExecutionContext, ArtifactVerifierExecutionContextConstructorParamsOverrides,
    ArtifactVerifierIdentifier, ArtifactVerifierInput, ArtifactVerifierInputOverrides,
    ArtifactVerifierOutputOverrides, ArtifactVerifierPlanParams,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, build_artifact_verifier_declaration,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_output, build_artifact_verifier_plan_params,
};
use crate::port::{ArtifactVerifierCallFuture, IArtifactVerifierPort};

use super::interface::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallDepsConstructorParams,
    ArtifactVerifierCallDepsError, ArtifactVerifierCallDepsErrorConstructorParams,
    ArtifactVerifierCallParams, ArtifactVerifierCallPayload, EmptyArtifactVerifierCallDepsParams,
    RegisteredArtifactVerifierMember, RegisteredArtifactVerifierMemberParams,
    SingleArtifactVerifierMemberDepsParams,
};

/// Optional field overrides for [`build_registered_artifact_verifier_member_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisteredArtifactVerifierMemberParamsOverrides {
    /// Optional replacement [`ArtifactVerifierDeclaration`].
    pub declaration: Option<ArtifactVerifierDeclaration>,
}

/// Builds valid [`RegisteredArtifactVerifierMemberParams`], taking handed `port` ahead of `overrides` and defaulting `declaration` via [`build_artifact_verifier_declaration`].
#[must_use]
pub fn build_registered_artifact_verifier_member_params(
    port: Arc<dyn IArtifactVerifierPort>,
    overrides: RegisteredArtifactVerifierMemberParamsOverrides,
) -> RegisteredArtifactVerifierMemberParams {
    RegisteredArtifactVerifierMemberParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Optional field overrides for [`build_registered_artifact_verifier_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisteredArtifactVerifierMemberOverrides {
    /// Optional replacement [`ArtifactVerifierDeclaration`].
    pub declaration: Option<ArtifactVerifierDeclaration>,
}

/// Builds a real [`RegisteredArtifactVerifierMember`] via [`RegisteredArtifactVerifierMember::new`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_registered_artifact_verifier_member(
    port: Arc<dyn IArtifactVerifierPort>,
    overrides: RegisteredArtifactVerifierMemberOverrides,
) -> RegisteredArtifactVerifierMember {
    RegisteredArtifactVerifierMember::new(build_registered_artifact_verifier_member_params(
        port,
        RegisteredArtifactVerifierMemberParamsOverrides {
            declaration: overrides.declaration,
        },
    ))
}

/// Optional field overrides for [`build_empty_artifact_verifier_call_deps_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyArtifactVerifierCallDepsParamsOverrides {}

/// Builds valid [`EmptyArtifactVerifierCallDepsParams`].
#[must_use]
pub fn build_empty_artifact_verifier_call_deps_params(
    _overrides: EmptyArtifactVerifierCallDepsParamsOverrides,
) -> EmptyArtifactVerifierCallDepsParams {
    EmptyArtifactVerifierCallDepsParams {}
}

/// Optional field overrides for [`build_single_artifact_verifier_member_deps_params`].
#[derive(Clone, Debug, Default)]
pub struct SingleArtifactVerifierMemberDepsParamsOverrides {
    /// Optional replacement [`RegisteredArtifactVerifierMember`].
    pub member: Option<RegisteredArtifactVerifierMember>,
}

/// Builds valid [`SingleArtifactVerifierMemberDepsParams`], taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_single_artifact_verifier_member_deps_params(
    port: Arc<dyn IArtifactVerifierPort>,
    overrides: SingleArtifactVerifierMemberDepsParamsOverrides,
) -> SingleArtifactVerifierMemberDepsParams {
    SingleArtifactVerifierMemberDepsParams {
        member: overrides.member.unwrap_or_else(|| {
            build_registered_artifact_verifier_member(
                port,
                RegisteredArtifactVerifierMemberOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_call_deps_constructor_params`] and [`build_artifact_verifier_call_deps`].
#[derive(Clone, Debug, Default)]
pub struct ArtifactVerifierCallDepsConstructorParamsOverrides {
    /// Optional replacement deterministic `BTreeMap` of registered verifier members.
    pub members: Option<BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>>,
}

/// Builds valid [`ArtifactVerifierCallDepsConstructorParams`] defaulting to an empty `BTreeMap`.
#[must_use]
pub fn build_artifact_verifier_call_deps_constructor_params(
    overrides: ArtifactVerifierCallDepsConstructorParamsOverrides,
) -> ArtifactVerifierCallDepsConstructorParams {
    ArtifactVerifierCallDepsConstructorParams {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Builds a real [`ArtifactVerifierCallDeps`] via [`ArtifactVerifierCallDeps::try_new`] defaulting to an empty table.
#[must_use]
pub fn build_artifact_verifier_call_deps(
    overrides: ArtifactVerifierCallDepsConstructorParamsOverrides,
) -> ArtifactVerifierCallDeps {
    ArtifactVerifierCallDeps::try_new(build_artifact_verifier_call_deps_constructor_params(
        overrides,
    ))
    .expect("built ArtifactVerifierCallDepsConstructorParams satisfy key-declaration coherence")
}

/// Optional field overrides for [`build_artifact_verifier_call_deps_error_constructor_params`] and [`build_artifact_verifier_call_deps_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
    /// Optional replacement mismatched map key.
    pub map_key: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement declared member identifier.
    pub declared_identifier: Option<ArtifactVerifierIdentifier>,
}

/// Builds valid [`ArtifactVerifierCallDepsErrorConstructorParams`] defaulting to a `Sigstore` vs `Authenticode` mismatch.
#[must_use]
pub fn build_artifact_verifier_call_deps_error_constructor_params(
    overrides: ArtifactVerifierCallDepsErrorConstructorParamsOverrides,
) -> ArtifactVerifierCallDepsErrorConstructorParams {
    ArtifactVerifierCallDepsErrorConstructorParams {
        map_key: overrides
            .map_key
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        declared_identifier: overrides
            .declared_identifier
            .unwrap_or(ArtifactVerifierIdentifier::Authenticode),
    }
}

/// Builds a real [`ArtifactVerifierCallDepsError`] via [`ArtifactVerifierCallDepsError::new`].
#[must_use]
pub fn build_artifact_verifier_call_deps_error(
    overrides: ArtifactVerifierCallDepsErrorConstructorParamsOverrides,
) -> ArtifactVerifierCallDepsError {
    ArtifactVerifierCallDepsError::new(build_artifact_verifier_call_deps_error_constructor_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_artifact_verifier_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierCallParamsOverrides {
    /// Optional replacement [`ArtifactVerifierIdentifier`].
    pub identifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement [`ArtifactVerifierPlanParams`].
    pub plan_params: Option<ArtifactVerifierPlanParams>,
}

/// Builds valid [`ArtifactVerifierCallParams`] defaulting to `Sigstore` and [`build_artifact_verifier_plan_params`].
#[must_use]
pub fn build_artifact_verifier_call_params(
    overrides: ArtifactVerifierCallParamsOverrides,
) -> ArtifactVerifierCallParams {
    ArtifactVerifierCallParams {
        identifier: overrides
            .identifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierCallPayloadOverrides {
    /// Optional replacement [`ArtifactVerifierExecutionContext`].
    pub execution_context: Option<ArtifactVerifierExecutionContext>,
    /// Optional replacement move-only [`ArtifactVerifierInput`].
    pub input: Option<ArtifactVerifierInput>,
}

pub(super) const DEFAULT_COHERENT_SIGNER_COMMITMENT_BYTE: u8 = 0x22;
pub(super) const DEFAULT_COHERENT_SUITE_DIGEST_BYTE: u8 = 0x44;

/// Builds a valid move-only [`ArtifactVerifierCallPayload`] defaulting `execution_context` and cross-slot coherent `input` via [`crate::declaration`] builders.
#[must_use]
pub fn build_artifact_verifier_call_payload(
    overrides: ArtifactVerifierCallPayloadOverrides,
) -> ArtifactVerifierCallPayload {
    ArtifactVerifierCallPayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_artifact_verifier_execution_context(
                ArtifactVerifierExecutionContextConstructorParamsOverrides::default(),
            )
        }),
        input: overrides.input.unwrap_or_else(|| {
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                compatibility_suite: Some(build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some(
                                    [DEFAULT_COHERENT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
                                ),
                            },
                        )),
                    },
                )),
                signer_key_commitment: Some(build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_handshake_key_commitment_view(
                            HandshakeKeyCommitmentViewOverrides {
                                scheme_id: None,
                                commitment: Some(
                                    [DEFAULT_COHERENT_SIGNER_COMMITMENT_BYTE;
                                        BYTES64_IDENTIFIER_BYTES],
                                ),
                            },
                        )),
                    },
                )),
                ..Default::default()
            })
        }),
    }
}

/// Standalone function mock implementing [`super::CallArtifactVerifierFn`] returning a ready `Send` verified output with zero stub port.
pub fn mock_call_artifact_verifier<'a>(
    _deps: &'a ArtifactVerifierCallDeps,
    _params: ArtifactVerifierCallParams,
    _payload: ArtifactVerifierCallPayload,
) -> ArtifactVerifierCallFuture<'a> {
    Box::pin(async {
        Ok(build_artifact_verifier_output(
            ArtifactVerifierOutputOverrides::default(),
        ))
    })
}
