//! Public collaborator, four-slot parameter and payload, success report, outcome-slot and observed-fact frame, return, future, and function-pointer types alongside identifier and error re-exports for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, StageIdempotencyKey,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{
    CasIdentifier, CasInputSlotForms, CasMemberDeclaration, CasOperationKind, CasStagePlanParams,
};
use crate::error::CasIrreversibleOperationTarget;
use crate::port::{CasOperationInput, CasOutput, ICasPort};

pub use super::interface_errors::{
    CasReconcileError, CasReconcileErrorRecoverySplit, CasReconcileOutcomeCodecError,
    CasReconcileRecordViolation, CasReconcileRetryInputRefusal, CasReconcileSettledFailure,
    CasReconcileUnresolvedCause, CasReconcileUnresolvedFailure,
};
pub use super::interface_identifiers::{
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CAS_RECONCILE_OUTCOME_SLOT_INDEX,
    CasReconcileAdmissionError, CasReconcileDomain, CasReconcileDomainAdmissionReturn,
    CasReconcileExecutionPath, CasReconcileExecutionPathAdmissionReturn, CasReconcileFailureKind,
    CasReconcileFailureKindAdmissionReturn, CasReconcileOutcomeEncodingVersion,
    CasReconcileOutcomeEncodingVersionAdmissionReturn, CasReconcileRetryModeKind,
    CasReconcileRetryModeKindAdmissionReturn, CasReconcileSuccessKind,
    CasReconcileSuccessKindAdmissionReturn, CasRootTargetedOperationKind,
    CasValidObservedFactParams, MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
    MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES, MAX_CAS_RECONCILE_PINNED_PROJECTS,
};

/// Shared dynamically dispatchable [`ICasPort`] handle registered in [`CasReconcileRegisteredMember`].
pub type SharedCasPort = Arc<dyn ICasPort>;

/// Deterministic ordered map of constructed CAS adapter members keyed by [`CasIdentifier`].
pub type CasReconcileMemberMap = BTreeMap<CasIdentifier, CasReconcileRegisteredMember>;

/// Constructed CAS member declaration paired with its shared dynamically dispatchable [`ICasPort`] handle.
#[derive(Clone)]
pub struct CasReconcileRegisteredMember {
    /// Static cohesive CAS member capability and policy declaration.
    pub declaration: CasMemberDeclaration,
    /// Shared dynamically dispatchable [`ICasPort`] handle.
    pub port: SharedCasPort,
}

/// Collaborator dependency collections invoked by [`super::reconcile_cas`].
#[derive(Clone, Debug)]
pub struct CasReconcileDeps {
    /// Durable idempotency-store collaborator map passed to `call_idempotency_store`.
    pub store_call_deps: IdempotencyStoreCallDeps,
    /// Registered CAS adapter member map keyed by [`CasIdentifier`].
    pub cas_members: CasReconcileMemberMap,
}

/// Stage and store plan parameters selecting CAS and idempotency-store members and policies for [`super::reconcile_cas`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasReconcileParams {
    /// Selected CAS member identifier.
    pub cas_identifier: CasIdentifier,
    /// CAS stage plan parameters governing acceptance, finality, quota, eviction, and policy checks.
    pub cas_plan_params: CasStagePlanParams,
    /// Selected durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority idempotency-store plan parameters requiring `ResumeStageByKey` and `SettleStageOutcome`.
    pub store_plan_params: IdempotencyStorePlanParams,
}

/// Closed retry posture controlling whether `reconcile_cas` stops at `ResumeByKey` or re-runs `Fresh` on `UnknownResumeKey` without duplicating moved single-use custody (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasReconcileRetryMode {
    /// Probe the CAS adapter via `CasInvocationEnvelope::ResumeByKey` only.
    KeyOnly,
    /// Probe via `ResumeByKey` first and re-run `Fresh` (attaching any reconstructed custody ticket) exclusively when the CAS adapter reports `UnknownResumeKey`.
    RerunOnUnknownKey(Box<CasOperationInput>),
}

/// Runtime execution payload for [`super::reconcile_cas`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasReconcilePayload {
    /// Enclosing run or stage key supplying structured `tracing` span attribution.
    pub run_key: StageIdempotencyKey,
    /// Target execution stage key (`IdempotencyScopeKind::SagaRun` is refused) being reconciled.
    pub stage_key: StageIdempotencyKey,
    /// Caller `clock-port`-issued observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Stage input slot forms checked by `accept_cas_forms` ahead of store access.
    pub input_forms: CasInputSlotForms,
    /// Optional composite [`InputFingerprint`] checked against the persisted stage record during `ResumeStageByKey`.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional verified `CT-MERKLE-512-4K-V1` target root checked against retry inputs, deduplication identity, and settled outputs (`None` on rootless `EnforceQuotaEviction`).
    pub expected_target_root: Option<CtMerkle512Root>,
    /// Key-only vs probe-then-rerun retry posture.
    pub retry_mode: CasReconcileRetryMode,
}

/// Committed reconciliation report emitted when a reclaimed in-flight CAS lease completes and settles in the idempotency store (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasReconcileCommittedReport {
    /// Narrowed execution stage idempotency key that settled.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Selected CAS member identifier.
    pub cas_identifier: CasIdentifier,
    /// Selected idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Whether settlement resolved via `DirectResume` or `ReranAfterUnknownKey`.
    pub execution_path: CasReconcileExecutionPath,
    /// Prior lapsed fencing token superseded by this reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Authoritative fencing token under which the CAS mutation and store settlement committed.
    pub settled_fencing_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Validated mutating [`CasOutput`] persisted into the settlement record.
    pub cas_output: CasOutput,
}

/// Replay report emitted when `ResumeStageByKey` discovers an already-settled `OutputProducts` record and replays it with zero `ICasPort` call (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasReconcileReplayReport {
    /// Narrowed execution stage idempotency key that replayed.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Selected CAS member identifier.
    pub cas_identifier: CasIdentifier,
    /// Selected idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Authoritative fencing token recorded on the settled outcome record.
    pub settled_fencing_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Validated mutating [`CasOutput`] decoded from the persisted outcome slot.
    pub cas_output: CasOutput,
}

/// Closed boxed success outcome returned directly by [`super::reconcile_cas`] (`size_of == 16` bytes on 64-bit targets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasReconcileSuccessReturn {
    /// Reclaimed in-flight lease executed against `ICasPort` and settled in the idempotency store.
    ReconciledCommitted(Box<CasReconcileCommittedReport>),
    /// Already-settled `OutputProducts` record replayed directly with zero `ICasPort` invocation.
    SettledOutputReplay(Box<CasReconcileReplayReport>),
}

/// Closed input source selector consumed by [`CasOutcomeSlotFrame::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasOutcomeSlotSource<'a> {
    /// Encode a validated mutating [`CasOutput`] into canonical `V1` outcome-slot bytes.
    MutatingOutput(&'a CasOutput),
    /// Decode and receipt-validate persisted `V1` outcome-slot bytes for `expected_operation`.
    EncodedSlot {
        /// Expected mutating CAS operation kind.
        expected_operation: CasOperationKind,
        /// Untrusted persisted outcome-slot bytes (`1..=MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES`).
        encoded_bytes: &'a [u8],
    },
}

/// Constructor parameters consumed by [`CasOutcomeSlotFrame::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CasOutcomeSlotFrameConstructorParams<'a> {
    /// Borrowed mutating output or persisted outcome-slot bytes to validate and frame.
    pub source: CasOutcomeSlotSource<'a>,
}

/// Two-arm construction outcome returned by [`CasOutcomeSlotFrame::try_new`].
pub type CasOutcomeSlotFrameTryNewReturn =
    Result<CasOutcomeSlotFrame, CasReconcileOutcomeCodecError>;

/// Owned additive-versioned, strictly data-only outcome-slot frame pairing a receipt-validated mutating [`CasOutput`] with its canonical `V1` wire bytes (`XA-03`, `PR-04`, `PR-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, PR-04, BRANCH-OUTCOME-ENCODE-VALID, BRANCH-OUTCOME-DECODE-VALID
/// // Contract: CasOutcomeSlotFrame encodes a validated mutating CasOutput into canonical V1 bytes and decodes those bytes back identically.
/// // Arrange: valid CompensateCommit CasOutput carrying a non-zero CtMerkle512Root and initial FencingToken.
/// // Act: encode via CasOutcomeSlotFrame::try_new(MutatingOutput), then decode via CasOutcomeSlotFrame::try_new(EncodedSlot).
/// // Assert: encoded bytes start with version 1_u8, decoded cas_output equals the input, and into_settled_output_slot succeeds at slot 0.
/// use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};
/// use cas_port::declaration::CasOperationKind;
/// use cas_port::port::{CasCompensateCommitOutput, CasCompensationOutcomeKind, CasOutput};
/// use cas_port::reconcile::{
///     CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CAS_RECONCILE_OUTCOME_SLOT_INDEX,
///     CasOutcomeSlotFrame, CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotSource,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let output = CasOutput::CompensateCommit(CasCompensateCommitOutput {
///     compensated_root: root,
///     disposition: CasCompensationOutcomeKind::ProvisionalRemoved,
///     settled_fencing_token: FencingToken::initial(),
/// });
///
/// // Act
/// let encoded = CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
///     source: CasOutcomeSlotSource::MutatingOutput(&output),
/// })?;
/// let decoded = CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
///     source: CasOutcomeSlotSource::EncodedSlot {
///         expected_operation: CasOperationKind::CompensateCommit,
///         encoded_bytes: encoded.as_encoded_bytes(),
///     },
/// })?;
/// let decoded_output = decoded.cas_output().clone();
/// let slot = decoded.into_settled_output_slot()?;
///
/// // Assert
/// assert_eq!(
///     encoded.as_encoded_bytes().first().copied(),
///     Some(CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1)
/// );
/// assert_eq!(encoded.cas_output(), &output);
/// assert_eq!(decoded_output, output);
/// assert_eq!(slot.slot_index(), CAS_RECONCILE_OUTCOME_SLOT_INDEX);
/// assert_eq!(slot.custody_mode(), OutputSlotCustodyMode::PublicMultiUse);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasOutcomeSlotFrame {
    pub(super) cas_output: CasOutput,
    pub(super) encoded_bytes: Vec<u8>,
}

/// Constructor parameters consumed by [`CasObservedFactFrame::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CasObservedFactFrameConstructorParams<'a> {
    /// Untrusted persisted observed-fact bytes (`3` or `67` bytes within `MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES`).
    pub encoded_bytes: &'a [u8],
}

/// Two-arm construction outcome returned by [`CasObservedFactFrame::try_new`].
pub type CasObservedFactFrameTryNewReturn =
    Result<CasObservedFactFrame, CasReconcileOutcomeCodecError>;

/// Owned canonical `3`- or `67`-byte observed-fact wire frame returned by [`CasObservedFactFrame::encode_fact_bytes`].
pub type CasEncodedObservedFactBytes = Vec<u8>;

/// Copyable additive-versioned, strictly data-only observed-fact frame carrying objective target identity data with zero error or secret bytes (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, PR-04, BRANCH-OBSERVED-FACT-FROM-VALID-AND-ENCODE, BRANCH-OBSERVED-FACT-TRY-NEW
/// // Contract: CasObservedFactFrame::from_valid encodes objective target identity into 67 bytes and try_new decodes it back identically.
/// // Arrange: CommitArtifact CasValidObservedFactParams carrying a non-zero CtMerkle512Root.
/// // Act: build via from_valid, encode via encode_fact_bytes, and decode via try_new.
/// // Assert: encoded length equals MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES (67) and decoded frame matches operation_kind and target_root.
/// use cas_port::declaration::CasOperationKind;
/// use cas_port::reconcile::{
///     CasObservedFactFrame, CasObservedFactFrameConstructorParams, CasRootTargetedOperationKind,
///     CasValidObservedFactParams, MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
/// };
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x3C_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let frame = CasObservedFactFrame::from_valid(CasValidObservedFactParams::RootTargeted {
///     operation: CasRootTargetedOperationKind::CommitArtifact,
///     target_root: Some(root),
/// });
///
/// // Act
/// let bytes = frame.encode_fact_bytes();
/// let decoded = CasObservedFactFrame::try_new(CasObservedFactFrameConstructorParams {
///     encoded_bytes: &bytes,
/// })?;
///
/// // Assert
/// assert_eq!(bytes.len(), MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES);
/// assert_eq!(decoded.operation_kind(), CasOperationKind::CommitArtifact);
/// assert_eq!(decoded.target_root(), Some(root));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasObservedFactFrame {
    pub(super) operation: CasIrreversibleOperationTarget,
    pub(super) target_root: Option<CtMerkle512Root>,
}

/// Direct two-arm reconciliation outcome returned by [`super::reconcile_cas`] with zero per-function return wrapper.
pub type CasReconcileReturn = Result<CasReconcileSuccessReturn, CasReconcileError>;

/// Internal pre-store retry-input validation outcome naming the composed optional target root arm.
pub(super) type RetryInputsValidationReturn = Result<Option<CtMerkle512Root>, CasReconcileError>;

/// Internal settlement outcome paired with its computed store-relative duration in milliseconds.
pub(super) struct TimedCasReconcileOutcome {
    pub(super) outcome: CasReconcileReturn,
    pub(super) duration_millis: u64,
}

#[cfg(test)]
pub(super) struct SeededStageLease {
    pub(super) fingerprint: InputFingerprint,
    pub(super) fencing_token: FencingToken,
}

#[cfg(test)]
pub(super) enum SeededSettlementKind<'a> {
    Output(&'a CasOutput),
    ObservedFact(boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind),
}

/// Heap-allocated dynamically dispatchable `Send` future returned by [`super::reconcile_cas`].
pub type CasReconcileFuture<'a> = Pin<Box<dyn Future<Output = CasReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function pointer signature implemented by [`super::reconcile_cas`].
pub type CasReconcileFn = for<'a> fn(
    &'a CasReconcileDeps,
    CasReconcileParams,
    CasReconcilePayload,
) -> CasReconcileFuture<'a>;
