//! Public production registration, dependency table, error, call envelope, return, and function-pointer definitions for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{
    ArtifactVerifierDeclaration, ArtifactVerifierExecutionContext, ArtifactVerifierIdentifier,
    ArtifactVerifierInput, ArtifactVerifierPlanParams,
};
use crate::port::{ArtifactVerifierCallFuture, ArtifactVerifierPortReturn, IArtifactVerifierPort};

/// Constructor parameters pairing a validated [`ArtifactVerifierDeclaration`] with a dynamically dispatchable [`IArtifactVerifierPort`] handle (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone)]
pub struct RegisteredArtifactVerifierMemberParams {
    /// Static member declaration admitted for pre-decode receipt acceptance.
    pub declaration: ArtifactVerifierDeclaration,
    /// Dynamically dispatchable verifier port handle with zero concrete or vendor leakage (`S30`).
    pub port: Arc<dyn IArtifactVerifierPort>,
}

/// Validated member registration pairing [`ArtifactVerifierDeclaration`] beside `Arc<dyn IArtifactVerifierPort>` (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone)]
pub struct RegisteredArtifactVerifierMember {
    pub(super) declaration: ArtifactVerifierDeclaration,
    pub(super) port: Arc<dyn IArtifactVerifierPort>,
}

/// Fieldless constructor parameters for [`ArtifactVerifierCallDeps::empty`] (`SI-04`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyArtifactVerifierCallDepsParams {}

/// Single-member constructor parameters for [`ArtifactVerifierCallDeps::from_single_member`] (`SI-04`, `S30`).
#[derive(Clone, Debug)]
pub struct SingleArtifactVerifierMemberDepsParams {
    /// Registered verifier member inserted under `member.identifier()`.
    pub member: RegisteredArtifactVerifierMember,
}

/// Constructor parameters for [`ArtifactVerifierCallDeps::try_new`] carrying a deterministic `BTreeMap` of registered verifier members (`SI-04`, `S30`).
#[derive(Clone)]
pub struct ArtifactVerifierCallDepsConstructorParams {
    /// Deterministic map from [`ArtifactVerifierIdentifier`] to its [`RegisteredArtifactVerifierMember`].
    pub members: BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>,
}

/// Constructor parameters for [`ArtifactVerifierCallDepsError::new`] recording a key-to-declaration identifier mismatch (`SI-04`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierCallDepsErrorConstructorParams {
    /// Map key under which the member was registered.
    pub map_key: ArtifactVerifierIdentifier,
    /// Identifier declared inside the registered member's [`ArtifactVerifierDeclaration`].
    pub declared_identifier: ArtifactVerifierIdentifier,
}

/// Composition-root wiring error refusing a `BTreeMap` entry whose key disagrees with `member.identifier()` (`SI-04`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactVerifierCallDepsError {
    pub(super) map_key: ArtifactVerifierIdentifier,
    pub(super) declared_identifier: ArtifactVerifierIdentifier,
}

/// Direct two-arm return alias for [`ArtifactVerifierCallDeps::try_new`].
pub type ArtifactVerifierCallDepsReturn =
    Result<ArtifactVerifierCallDeps, ArtifactVerifierCallDepsError>;

/// Deterministic `BTreeMap`-backed collaborator table injected into [`super::call_artifact_verifier`] with key-to-declaration coherence enforced at wiring time (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone)]
pub struct ArtifactVerifierCallDeps {
    pub(super) members: BTreeMap<ArtifactVerifierIdentifier, RegisteredArtifactVerifierMember>,
}

/// Fixed stage-configuration parameters routing [`super::call_artifact_verifier`] by [`ArtifactVerifierIdentifier`] and fold-admitted [`ArtifactVerifierPlanParams`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactVerifierCallParams {
    /// Selected verifier member identifier routed via `BTreeMap` lookup.
    pub identifier: ArtifactVerifierIdentifier,
    /// Fold-admitted concrete-independent stage verification policy.
    pub plan_params: ArtifactVerifierPlanParams,
}

/// Move-only per-invocation execution context and fresh verification input envelope for [`super::call_artifact_verifier`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ArtifactVerifierCallPayload {
    /// Narrowed execution-scoped idempotency context and caller-computed input fingerprint.
    pub execution_context: ArtifactVerifierExecutionContext,
    /// Move-only verification input bundle carrying signed artifact, provenance, compatibility suite, signer commitment, and optional rotation anchor and single-use ticket.
    pub input: ArtifactVerifierInput,
}

/// Direct two-arm return alias for [`super::call_artifact_verifier`] returning [`crate::declaration::ArtifactVerifierOutput`] or [`crate::error::ArtifactVerifierError`] with zero per-function return wrapper (`SI-04`, `IC-02`, `XA-08`, `S30`).
pub type ArtifactVerifierCallReturn = ArtifactVerifierPortReturn;

/// Function-pointer signature for [`super::call_artifact_verifier`] (`SI-04`, `IC-02`, `XA-08`, `S30`).
pub type CallArtifactVerifierFn = for<'a> fn(
    &'a ArtifactVerifierCallDeps,
    ArtifactVerifierCallParams,
    ArtifactVerifierCallPayload,
) -> ArtifactVerifierCallFuture<'a>;
