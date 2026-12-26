//! Public family-call collaborators, parameters, move-only invocation envelope and payload, and function-pointer/future aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{
    SidecarStageIdentifier, SidecarStageMemberDeclaration, SidecarStagePlanParams,
};
use crate::error::SidecarStageError;
use crate::port::{SharedSidecarStagePort, SidecarStageInput, SidecarStageOutput};

/// Registered `sidecar-stage-port` family member pairing its static [`SidecarStageMemberDeclaration`] with its dynamically dispatchable [`SharedSidecarStagePort`] handle (`Clone`, `Send + Sync + 'static`).
#[derive(Clone)]
pub struct SidecarStageRegisteredMember {
    /// Static non-irreversible member declaration checked ahead of dispatch.
    pub declaration: SidecarStageMemberDeclaration,
    /// Shared dynamically dispatchable port trait-object handle.
    pub port: SharedSidecarStagePort,
}

/// Deterministic `BTreeMap`-keyed collaborator set holding constructed [`SidecarStageRegisteredMember`] entries (`Clone`, `Debug`, `Send + Sync + 'static`, omitting production `Default`).
#[derive(Clone, Debug)]
pub struct SidecarStageCallDeps {
    /// Registered `sidecar-stage-port` members ordered deterministically by [`SidecarStageIdentifier`].
    pub members: BTreeMap<SidecarStageIdentifier, SidecarStageRegisteredMember>,
}

/// Family-call dispatch parameters pairing the target [`SidecarStageIdentifier`] with pre-run [`SidecarStagePlanParams`].
///
/// # Examples
///
/// ```
/// // Covers: CR-06@v3, CR-11@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-CALL-PARAMS-AND-ENVELOPE-PROJECTIONS
/// // Contract: SidecarStageCallParams delegates operation_kind() to plan_params and orders deterministically under BTreeSet.
/// // Arrange: a WrapPieceGroupKey SidecarStageCallParams and a ResumeByKey SidecarStageInvocationEnvelope.
/// // Act: inspect params.operation_kind(), envelope.operation_kind(), and envelope.received_input_form().
/// // Assert: params projects WrapPieceGroupKey and ResumeByKey projects None for both queries.
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
/// use protocol_products::piece_geometry::CounterLayout;
/// use sidecar_stage_port::call::{SidecarStageCallParams, SidecarStageInvocationEnvelope};
/// use sidecar_stage_port::declaration::{
///     KeyCustodyLifecycleMode, SidecarStageIdentifier, SidecarStageOperationKind,
///     SidecarStagePlanParams, SidecarWrapPlanParams,
/// };
///
/// // Arrange
/// let params = SidecarStageCallParams {
///     identifier: SidecarStageIdentifier::SidecarStage,
///     plan_params: SidecarStagePlanParams::WrapPieceGroupKey(SidecarWrapPlanParams {
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         credential_form: CredentialForm::C12MpCat5Asset,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///         encapsulated_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///         piece_group_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///     }),
/// };
/// let resume = SidecarStageInvocationEnvelope::ResumeByKey;
///
/// // Act
/// let op = params.operation_kind();
/// let resume_op = resume.operation_kind();
/// let resume_form = resume.received_input_form();
///
/// // Assert
/// assert_eq!(op, SidecarStageOperationKind::WrapPieceGroupKey);
/// assert_eq!(resume_op, None);
/// assert_eq!(resume_form, None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarStageCallParams {
    /// Selected closed `sidecar-stage-port` member identifier.
    pub identifier: SidecarStageIdentifier,
    /// Closed stage plan parameters across one of the four `sidecar-stage-port` operations.
    pub plan_params: SidecarStagePlanParams,
}

/// Move-only family-call invocation envelope (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarStageInvocationEnvelope {
    /// Fresh invocation carrying a boxed move-only [`SidecarStageInput`].
    Fresh(Box<SidecarStageInput>),
    /// Key-only resume envelope, always refused fail-closed on non-irreversible `sidecar-stage-port` members.
    ResumeByKey,
}

/// Move-only family-call payload pairing [`StageIdempotencyKey`] with [`SidecarStageInvocationEnvelope`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct SidecarStageCallPayload {
    /// Execution-scoped idempotency key (`SagaRun` keys are refused fail-closed).
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only fresh or key-only resume invocation envelope.
    pub envelope: SidecarStageInvocationEnvelope,
}

/// Direct two-arm return alias for [`super::call_sidecar_stage`] returning [`SidecarStageOutput`] or [`SidecarStageError`] with zero per-function return wrappers.
pub type SidecarStageCallReturn = Result<SidecarStageOutput, SidecarStageError>;

/// Heap-allocated `Send` future returned by [`super::call_sidecar_stage`].
pub type SidecarStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = SidecarStageCallReturn> + Send + 'a>>;

/// Named function-pointer alias matching [`super::call_sidecar_stage`] and the `test-support` mock `mock_call_sidecar_stage`.
pub type CallSidecarStageFn = for<'a> fn(
    &'a SidecarStageCallDeps,
    SidecarStageCallParams,
    SidecarStageCallPayload,
) -> SidecarStageCallFuture<'a>;
