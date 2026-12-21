//! Public constants, unit closed-set identifiers, call parameters, invocation envelope, execution-context payload, cohesive `ICasPort` trait, and re-exported input/output/error boundary types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, StageIdempotencyKey,
};

use crate::declaration::{CasOperationDeclaration, CasReadOnlyOperationKind, CasStagePlanParams};
use crate::error::{CasError, CasTicketEligibleRefusalDetail};

pub use super::interface_error::{CasPortUnitValidationReturn, CasPortValidationError};
pub use super::interface_inputs::{
    CasCommitArtifactInput, CasCommitProvenanceInput, CasCompensateCommitInput,
    CasEnforceQuotaEvictionInput, CasFinalizeCommitInput, CasInput, CasInputFingerprintParams,
    CasInputFingerprintReturn, CasInspectCachePolicyInput, CasOperationInput, CasPinProjectInput,
    CasPreDecodeReceiptCheckReturn, CasProjectPinSlot, CasServeHitInput, CasUnpinProjectInput,
    CasVerifyPreDecodeReceiptParams,
};
pub use super::interface_outputs::{
    CasCachePolicyReport, CasCommitArtifactOutput, CasCommittedArtifact, CasCompensateCommitOutput,
    CasEnforceQuotaEvictionOutput, CasEvictionWarningRecord, CasFinalizeCommitOutput,
    CasInspectCachePolicyOutput, CasOutput, CasPinProjectOutput, CasServeHitOutput,
    CasServedTarball, CasUnpinProjectOutput,
};

/// Internal admission return alias shared across boundary-admitted closed-set helpers in [`super`].
pub(super) type InternalPortAdmissionReturn<T> = Result<T, CasPortValidationError>;

/// Maximum number of `MerkleVerifiedSliceProduct` entries admitted on `CommitArtifact` and `ServeHit` (`262_144`, `1 GiB / 4 KiB`).
pub const MAX_CAS_COMMIT_SLICE_COUNT: usize = 262_144;

/// Maximum number of [`CasEvictionWarningRecord`] entries admitted inside [`CasCachePolicyReport`] (`4_096`).
pub const MAX_CAS_EVICTION_WARNING_RECORDS: usize = 4_096;

/// Nonzero leading transcript frame version tag (`1_u8`) for runtime payload fingerprinting in [`super`].
pub const CAS_PORT_FINGERPRINT_FRAME_VERSION_V1: u8 = 1;

/// Maximum caller context byte length (`32_768`, `32 KiB`) admitted by [`CasInput::input_fingerprint`].
pub const MAX_CAS_PORT_FINGERPRINT_CONTEXT_BYTES: usize = 32_768;

/// Maximum sponge chunk byte length (`32_768`, `32 KiB`) per chained `KMAC256` digest call over variable-length commitment buffers.
pub const MAX_CAS_PORT_DIGEST_CHUNK_BYTES: usize = 32_768;

/// Non-empty `37`-byte `NIST SP 800-185` `KMAC256` customization string isolating `cas-port::port` payload fingerprints.
pub const CAS_PORT_PAYLOAD_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.cas-port.port.payload.v1";

/// Non-empty `41`-byte `NIST SP 800-185` `KMAC256` customization string isolating chunk-chain intermediate digests in [`super`].
pub const CAS_PORT_SLICE_CHAIN_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.cas-port.port.slice-chain.v1";

/// Integer basis-point scale (`10_000`) expressing `PR-05` CAS hit-rate ratios deterministically without floating-point drift.
pub const CAS_HIT_RATE_BASIS_POINTS_SCALE: u16 = 10_000;

/// Closed identifier naming every boundary-admitted unit closed-set domain in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPortDomain {
    /// The [`CasPortDomain`] closed set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// The [`CasCommitVisibility`] closed set (`"commit_visibility"`, wire code `2_u8`).
    CommitVisibility,
    /// The [`CasCompensationOutcomeKind`] closed set (`"compensation_outcome_kind"`, wire code `3_u8`).
    CompensationOutcomeKind,
    /// The [`CasInvocationEnvelopeKind`] closed set (`"invocation_envelope_kind"`, wire code `4_u8`).
    InvocationEnvelopeKind,
}

/// Two-arm boundary admission outcome for [`CasPortDomain`].
pub type CasPortDomainAdmissionReturn = Result<CasPortDomain, CasPortValidationError>;

/// Closed visibility classification distinguishing finalized serveable tarballs from provisional `Compensable` commits (`PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: CasCommitVisibility exposes canonical spellings and nonzero wire codes and round-trips boundary admission.
/// // Arrange: CasCommitVisibility::ServeableFinalized.
/// // Act: inspect name() and wire_code(), then re-admit via try_from_name and try_from_wire_code.
/// // Assert: name equals "serveable_finalized", wire_code equals 1_u8, and both admissions return Ok(ServeableFinalized).
/// use cas_port::port::{CasCommitVisibility, CasPortValidationError};
///
/// // Arrange
/// let visibility = CasCommitVisibility::ServeableFinalized;
///
/// // Act
/// let name = visibility.name();
/// let code = visibility.wire_code();
/// let from_name = CasCommitVisibility::try_from_name(name)?;
/// let from_code = CasCommitVisibility::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(name, "serveable_finalized");
/// assert_eq!(code, 1_u8);
/// assert_eq!(from_name, CasCommitVisibility::ServeableFinalized);
/// assert_eq!(from_code, CasCommitVisibility::ServeableFinalized);
/// # Ok::<(), CasPortValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCommitVisibility {
    /// Atomically finalized tarball immediately serveable on local CAS hit (`"serveable_finalized"`, wire code `1_u8`).
    ServeableFinalized,
    /// Provisional `Compensable` commit awaiting `FinalizeCommit` or `CompensateCommit` (`"provisional_awaiting_finalizer"`, wire code `2_u8`).
    ProvisionalAwaitingFinalizer,
}

/// Two-arm boundary admission outcome for [`CasCommitVisibility`].
pub type CasCommitVisibilityAdmissionReturn = Result<CasCommitVisibility, CasPortValidationError>;

/// Closed settlement classification for `CompensateCommit` outcomes distinguishing active rollback from idempotent replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasCompensationOutcomeKind {
    /// Active provisional artifact was removed by compensation (`"provisional_removed"`, wire code `1_u8`).
    ProvisionalRemoved,
    /// Target provisional artifact was already absent or compensated on idempotent replay (`"already_absent_or_compensated"`, wire code `2_u8`).
    AlreadyAbsentOrCompensated,
}

/// Two-arm boundary admission outcome for [`CasCompensationOutcomeKind`].
pub type CasCompensationOutcomeKindAdmissionReturn =
    Result<CasCompensationOutcomeKind, CasPortValidationError>;

/// Closed envelope-arm identifier classifying [`CasInvocationEnvelope`] without storing arm names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasInvocationEnvelopeKind {
    /// Fresh invocation carrying a full [`CasInput`] (`"fresh"`, wire code `1_u8`).
    Fresh,
    /// Key-only saga resume after crash or lapsed lease (`"resume_by_key"`, wire code `2_u8`).
    ResumeByKey,
}

/// Two-arm boundary admission outcome for [`CasInvocationEnvelopeKind`].
pub type CasInvocationEnvelopeKindAdmissionReturn =
    Result<CasInvocationEnvelopeKind, CasPortValidationError>;

/// Move-only fresh-or-resume invocation envelope carried inside [`CasCallPayload`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum CasInvocationEnvelope {
    /// Fresh execution carrying the boxed full [`CasInput`] and optional non-secret single-use ticket.
    Fresh(Box<CasInput>),
    /// Key-only durable-custody resume carrying zero single-use ticket.
    ResumeByKey,
}

/// Copyable runtime port call parameters wrapping [`CasStagePlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPortParams {
    /// Stage plan parameters governing CAS acceptance, quota, eviction, and fingerprinting.
    pub plan_params: CasStagePlanParams,
}

/// Closed pre-effect execution-context refusal separating ticket-eligible scope refusals from read-only `ResumeByKey` refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPreEffectContextRefusal {
    /// Pre-effect ticket-eligible refusal eligible to return an unconsumed single-use wrapper by move.
    TicketEligible(CasTicketEligibleRefusalDetail),
    /// `ResumeByKey` refusal on a side-effect-free read-only CAS operation carrying zero single-use ticket.
    ReadOnlyResume {
        /// Read-only CAS operation that refused `ResumeByKey`.
        operation: CasReadOnlyOperationKind,
    },
}

/// Parameters consumed by [`CasCallPayload::validate_execution_context`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasValidateExecutionContextParams<'a> {
    /// Declared operation metadata governing admitted execution scopes and mutating vs read-only classification.
    pub operation_declaration: &'a CasOperationDeclaration,
}

/// Two-arm execution-context validation outcome returned by [`CasCallPayload::validate_execution_context`].
pub type CasExecutionContextCheckReturn =
    Result<ExecutionStageIdempotencyKey, Box<CasPreEffectContextRefusal>>;

/// Move-only execution payload crossing [`ICasPort::invoke`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: PR-05, PR-06, BRANCH-ENVELOPE-FRESH-INSPECT-AND-EXTRACT, BRANCH-EXECUTION-CONTEXT-VALID
/// // Contract: CasCallPayload::validate_execution_context admits a Fresh InspectCachePolicy call under StageExecution with no fencing token, and into_unconsumed_single_use_ticket moves out any carried ticket.
/// // Arrange: Fresh InspectCachePolicy CasCallPayload carrying a StageExecution idempotency key, None recovery_fencing_token, and a PublicUnscoped SingleUseWrapper.
/// // Act: validate execution context against a valid InspectCachePolicy CasOperationDeclaration and extract the unconsumed ticket by move.
/// // Assert: validation returns Ok(ExecutionStageIdempotencyKey) at StageExecution and extraction returns Some(SingleUseWrapper).
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use cas_port::declaration::{
///     CasOperationDeclaration, CasReadOnlyOperationKind, CasValidOperationDeclarationParams,
///     CasValidReadOnlyOperationParams,
/// };
/// use cas_port::port::{
///     CasCallPayload, CasInput, CasInspectCachePolicyInput, CasInvocationEnvelope,
///     CasInvocationEnvelopeKind, CasOperationInput, CasValidateExecutionContextParams,
/// };
///
/// // Arrange
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 8,
///     },
///     material: SingleUseMaterial::Public(vec![0xAB_u8; 8]),
/// })?;
/// let decl = CasOperationDeclaration::from_valid(CasValidOperationDeclarationParams::ReadOnly {
///     operation: CasReadOnlyOperationKind::InspectCachePolicy,
///     params: CasValidReadOnlyOperationParams {
///         can_raise_post_admission_refusal: true,
///     },
/// });
/// let payload = CasCallPayload {
///     idempotency_key: key,
///     recovery_fencing_token: None,
///     envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
///         operation_input: CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
///         single_use_ticket: Some(ticket),
///     })),
/// };
///
/// // Act
/// let envelope_kind = payload.envelope.kind();
/// let admitted_key = payload
///     .validate_execution_context(CasValidateExecutionContextParams {
///         operation_declaration: &decl,
///     })
///     .map_err(|refusal| format!("{refusal:?}"))?;
/// let recovered_ticket = payload.into_unconsumed_single_use_ticket();
///
/// // Assert
/// assert_eq!(envelope_kind, CasInvocationEnvelopeKind::Fresh);
/// assert_eq!(
///     admitted_key.execution_scope_kind(),
///     ExecutionIdempotencyScopeKind::StageExecution
/// );
/// assert!(recovered_ticket.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CasCallPayload {
    /// Run- or execution-scoped idempotency key narrowed and validated prior to side effects.
    pub idempotency_key: StageIdempotencyKey,
    /// Optional monotonic fencing token for mutating lease recovery (forbidden on read-only operations).
    pub recovery_fencing_token: Option<FencingToken>,
    /// Fresh input or key-only durable-custody resume envelope.
    pub envelope: CasInvocationEnvelope,
}

/// Direct two-arm outcome returned by [`ICasPort::invoke`] with zero per-function return wrapper.
pub type CasCallReturn = Result<CasOutput, CasError>;

/// Dynamically dispatchable `Send` future returned by [`ICasPort::invoke`].
pub type CasCallFuture<'a> = Pin<Box<dyn Future<Output = CasCallReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable (`Send + Sync`) plaintext CAS port trait without concrete, vendor, or OS path coupling (`PR-04`, `PR-05`, `PR-06`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, BRANCH-PORT-DYN-DISPATCH-SUCCESS-AND-ERROR-RECOVERY
/// // Contract: ICasPort is dynamically dispatchable behind &dyn ICasPort and resolves CasCallFuture directly to Result<CasOutput, CasError>.
/// // Arrange: minimal Send + Sync stub implementing ICasPort that returns a valid InspectCachePolicy CasOutput, invoked through &dyn ICasPort.
/// // Act: call port.invoke(params, payload) behind &dyn ICasPort and poll the returned CasCallFuture once with Waker::noop().
/// // Assert: future resolves to Poll::Ready(Ok(CasOutput::InspectCachePolicy(_))) with None settled_fencing_token.
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use cas_port::declaration::{
///     CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
///     CasIndependentCiphertextGuarantee, CasOperationKind, CasQuotaFormDescriptor,
///     CasStagePlanParams, CasSymlinkPolicyForm, CasZeroSymlinkGuarantee,
/// };
/// use cas_port::port::{
///     CasCachePolicyReport, CasCallFuture, CasCallPayload, CasInput, CasInspectCachePolicyInput,
///     CasInspectCachePolicyOutput, CasInvocationEnvelope, CasOperationInput, CasOutput,
///     CasPortParams, ICasPort,
/// };
///
/// struct StubCasPort;
///
/// impl ICasPort for StubCasPort {
///     fn invoke<'a>(&'a self, _params: CasPortParams, _payload: CasCallPayload) -> CasCallFuture<'a> {
///         Box::pin(async {
///             Ok(CasOutput::InspectCachePolicy(CasInspectCachePolicyOutput {
///                 cache_policy_report: CasCachePolicyReport {
///                     quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///                     eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///                     symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
///                     ciphertext_isolation: CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///                     exposes_eviction_warnings: true,
///                     retained_artifact_count: 0,
///                     retained_plaintext_bytes: 0,
///                     available_quota_headroom_bytes: None,
///                     pinned_artifact_count: 0,
///                     pinned_plaintext_bytes: 0,
///                     unpinned_evictable_bytes: 0,
///                     active_project_pin_count: 0,
///                     evicted_artifact_count: 0,
///                     evicted_plaintext_bytes: 0,
///                     hit_count: 0,
///                     miss_count: 0,
///                     cross_project_shared_artifact_count: 0,
///                     cross_project_reuse_count: 0,
///                     eviction_warnings: Vec::new(),
///                 },
///             }))
///         })
///     }
/// }
///
/// // Arrange
/// let stub = StubCasPort;
/// let dyn_port: &dyn ICasPort = &stub;
/// let params = CasPortParams {
///     plan_params: CasStagePlanParams {
///         operation: CasOperationKind::InspectCachePolicy,
///         requested_finality: None,
///         finalizer_wired: false,
///         compensation_wired: false,
///         admit_crash_repetition: false,
///         quota_form: CasQuotaFormDescriptor::UnboundedRetention,
///         eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///         symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
///         ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
///         hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
///         declared_tarball_byte_ceiling: None,
///     },
/// };
/// let payload = CasCallPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     recovery_fencing_token: None,
///     envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
///         operation_input: CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
///         single_use_ticket: None,
///     })),
/// };
///
/// // Act
/// let mut fut = dyn_port.invoke(params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let polled = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// match polled {
///     Poll::Ready(Ok(output)) => {
///         assert_eq!(output.operation_kind(), CasOperationKind::InspectCachePolicy);
///         assert_eq!(output.settled_fencing_token(), None);
///     }
///     Poll::Ready(Err(err)) => return Err(err.into()),
///     Poll::Pending => return Err("expected immediately ready future".into()),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ICasPort: Send + Sync {
    /// Executes one verified atomic commit, finalizer, compensation, local hit serve, pin/unpin, quota eviction, or policy inspection call.
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a>;
}
