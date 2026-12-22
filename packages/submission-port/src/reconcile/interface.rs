//! Public closed reconciliation identifiers, collaborator/future/function-pointer aliases, four-slot input structs, and structured outcome types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
};
use idempotency_store_port::port::SettledOutputSlotClaimEntry;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::TlsProfileDescriptor;

use crate::declaration::{
    QuotaAllowance, SponsorshipEnvelope, SubmissionDeduplicationKey, SubmissionIdentifier,
    SubmissionMemberDeclaration, SubmissionOutcomeRecord, SubmissionPlanParameters,
    SubmissionReceipt,
};
use crate::port::{ISubmissionPort, SubmissionPendingStatus};

pub use super::interface_error::SubmissionReconcileError;

/// Closed identifier domain typing unknown-spelling refusals without carrying closed-set names as text (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionReconcileDomain {
    /// Domain selector for [`SubmissionReconcileDomain`] itself.
    Domain,
    /// Domain selector for [`SubmissionReconcileAbsencePolicy`].
    AbsencePolicy,
    /// Domain selector for [`SubmissionReconcileOutcomeKind`].
    OutcomeKind,
}

/// Closed policy controlling reconciliation behavior when `QueryReceipt` returns `SubmissionOutput::Absent` (`XA-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionReconcileAbsencePolicy {
    /// Re-execute the original irreversible operation under the identical `X33` explicit-`IntentNonce` deduplication key and active [`FencingToken`].
    RerunUnderDeduplicationKey,
    /// Settle `ObservedSettlementFactKind::NoEffectObserved` directly so the store erases durable custody and returns any unconsumed [`SignedIntentProduct`] once by move.
    SettleNoEffectObserved,
}

/// Closed six-arm classification of reconciled outcomes returned by [`super::reconcile_submission_lapsed_lease`] (`XA-03`, `LC-13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionReconcileOutcomeKind {
    /// Stage was already settled in `idempotency-store-port` with a positive [`SubmissionReceipt`].
    AlreadySettledReceipt,
    /// Stage was already settled in `idempotency-store-port` with a data-only [`ObservedServiceSettlement`].
    AlreadySettledObservedRefusal,
    /// Reclaimed lapsed lease settled from a positive [`SubmissionReceipt`] returned by `QueryReceipt`.
    SettledFromQueryReceipt,
    /// Reclaimed lapsed lease settled from a positive [`SubmissionReceipt`] returned after deduplicated re-execution.
    SettledAfterRerun,
    /// Reclaimed lapsed lease settled with a data-only [`ObservedServiceSettlement`].
    SettledObservedRefusal,
    /// Outside service still reports the submission pending below the minimum confirmation tier; lease remains open.
    StillPendingOnChain,
}

/// Direct two-arm boundary admission outcome for [`SubmissionReconcileDomain`].
pub type SubmissionReconcileDomainAdmissionReturn =
    Result<SubmissionReconcileDomain, SubmissionReconcileError>;

/// Direct two-arm boundary admission outcome for [`SubmissionReconcileAbsencePolicy`].
pub type SubmissionReconcileAbsencePolicyAdmissionReturn =
    Result<SubmissionReconcileAbsencePolicy, SubmissionReconcileError>;

/// Direct two-arm boundary admission outcome for [`SubmissionReconcileOutcomeKind`].
pub type SubmissionReconcileOutcomeKindAdmissionReturn =
    Result<SubmissionReconcileOutcomeKind, SubmissionReconcileError>;

/// Shared dynamically dispatchable [`ISubmissionPort`] handle stored inside [`SubmissionReconcileRegisteredMember`].
pub type SharedSubmissionPort = Arc<dyn ISubmissionPort>;

/// Deterministic ordered member map keying constructed [`SubmissionReconcileRegisteredMember`] entries by [`SubmissionIdentifier`].
pub type SubmissionReconcileMemberMap =
    BTreeMap<SubmissionIdentifier, SubmissionReconcileRegisteredMember>;

/// Direct two-arm return type for [`super::reconcile_submission_lapsed_lease`].
pub type SubmissionReconcileReturn = Result<SubmissionReconcileOutcome, SubmissionReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_submission_lapsed_lease`].
pub type SubmissionReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = SubmissionReconcileReturn> + Send + 'a>>;

/// Standalone function-pointer alias matching [`super::reconcile_submission_lapsed_lease`].
pub type ReconcileSubmissionLapsedLeaseFn = for<'a> fn(
    &'a SubmissionReconcileDeps,
    SubmissionReconcileParams,
    SubmissionReconcilePayload,
) -> SubmissionReconcileFuture<'a>;

/// Constructed `submission-port` member pairing its validated [`SubmissionMemberDeclaration`] with its dynamically dispatchable [`SharedSubmissionPort`] (`XA-03`, `LC-13`).
///
/// Formats via a custom metadata-only [`std::fmt::Debug`] implementation rendering `declaration` alone without requiring `Debug` on `dyn ISubmissionPort` or exposing private adapter state.
#[derive(Clone)]
pub struct SubmissionReconcileRegisteredMember {
    /// Validated submission member capability, funding, operation, confirmation, and version declaration.
    pub declaration: SubmissionMemberDeclaration,
    /// Shared dynamically dispatchable [`ISubmissionPort`] handle.
    pub port: SharedSubmissionPort,
}

/// Collaborator dependency bundle for [`super::reconcile_submission_lapsed_lease`] holding solely constructed `ISubmissionPort` members and `idempotency-store-port/call` dependencies (`XA-03`).
#[derive(Clone, Debug)]
pub struct SubmissionReconcileDeps {
    /// Deterministic ordered map of constructed submission members keyed by [`SubmissionIdentifier`].
    pub submission_members: SubmissionReconcileMemberMap,
    /// Constructed `idempotency-store-port/call` collaborator map invoked for `ResumeStageByKey` and `SettleStageOutcome`.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
}

/// Fixed-plan reconciliation parameters selecting the submission member, original irreversible plan, store holder authority, outcome record version, and absence policy (`XA-03`, `LC-13`, `LC07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReconcileParams {
    /// Selected [`SubmissionIdentifier`] indexing `deps.submission_members` without branching on identifier variants.
    pub identifier: SubmissionIdentifier,
    /// Original irreversible submission plan (`SubmitIntent`, `CompensateProvisional`, or `FinalizeProvisional`) from which the `Resumable` `QueryReceipt` plan is derived deterministically.
    pub submission_plan_params: SubmissionPlanParameters,
    /// Holder-scoped `idempotency-store-port/call` parameters granting `StageLeasesAndOutcomes` with `ResumeStageByKey` and `SettleStageOutcome`.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Additive durable settlement outcome-record version verified against `member.declaration.emitted_outcome_record_versions()`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Policy governing behavior when `QueryReceipt` returns `SubmissionOutput::Absent`.
    pub absence_policy: SubmissionReconcileAbsencePolicy,
}

/// Per-reconciliation runtime payload supplying execution attribution, narrowed stage key, `X33` deduplication key, optional input fingerprint, `XA-11` TLS profile, and optional `LC07` sponsorship slots (`XA-03`, `LC-13`, `LC07`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReconcilePayload {
    /// Enclosing run key and caller's `clock-port`-issued call start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub execution_context: IdempotencyCallExecutionContext,
    /// Narrowed non-`SagaRun` execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Signature-byte-independent `X33` explicit-`IntentNonce` deduplication key.
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Optional secret-safe `64`-byte `KMAC256` input fingerprint verified during `ResumeStageByKey`.
    pub expected_input_fingerprint: Option<InputFingerprint>,
    /// `XA-11` `0-RTT`-rejecting TLS 1.3 transport profile descriptor.
    pub tls_profile: TlsProfileDescriptor,
    /// Optional multi-use `LC07` sponsorship envelope (`None` on `SelfFunded`, non-`SubmitIntent`, or plans omitting it; required `Some` on `SubmitIntent` with `RerunUnderDeduplicationKey` when declared).
    pub sponsorship_envelope: Option<SponsorshipEnvelope>,
    /// Optional multi-use `LC07` account quota allowance (`None` on `SelfFunded`, non-`SubmitIntent`, or plans omitting it; required `Some` on `SubmitIntent` with `RerunUnderDeduplicationKey` when declared).
    pub quota_allowance: Option<QuotaAllowance>,
}

/// Replayed settled positive-receipt reconciliation outcome returned without invoking [`ISubmissionPort`] (`XA-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReconcileAlreadySettledReceipt {
    /// Narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Canonical data-only [`SubmissionOutcomeRecord`] narrowed from the store's settled envelope.
    pub outcome_record: SubmissionOutcomeRecord,
    /// Canonical positive [`SubmissionReceipt`] extracted from slot `0`.
    pub receipt: SubmissionReceipt,
    /// Durable store retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Per-slot claim statuses aligned with the settled store outcome record.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Replayed settled observed-refusal reconciliation outcome returned without invoking [`ISubmissionPort`] (`XA-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReconcileAlreadySettledRefusal {
    /// Narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Canonical data-only [`SubmissionOutcomeRecord`] carrying the retained [`ObservedServiceSettlement`].
    pub outcome_record: SubmissionOutcomeRecord,
    /// Authoritative [`FencingToken`] under which the refusal settled.
    pub fencing_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Strictly data-only outside-service settlement observation.
    pub observation: ObservedServiceSettlement,
}

/// Newly settled positive-receipt reconciliation outcome persisted via `SettleStageOutcome` (`XA-03`, `LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReconcileSettledReceipt {
    /// Narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Advanced authoritative [`FencingToken`] under which settlement committed.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Canonical data-only [`SubmissionOutcomeRecord`] persisted for the stage.
    pub outcome_record: SubmissionOutcomeRecord,
    /// Canonical positive [`SubmissionReceipt`] persisted in slot `0`.
    pub receipt: SubmissionReceipt,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable store retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
}

/// Move-only newly settled observed-refusal reconciliation outcome carrying any single-use [`SignedIntentProduct`] released once by move on `NoEffectObserved` (`XA-03`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SubmissionReconcileSettledRefusal {
    /// Narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Advanced authoritative [`FencingToken`] under which settlement committed.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Canonical data-only [`SubmissionOutcomeRecord`] carrying the settled [`ObservedServiceSettlement`].
    pub outcome_record: SubmissionOutcomeRecord,
    /// Strictly data-only outside-service settlement observation.
    pub observation: ObservedServiceSettlement,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable store retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Unconsumed single-use [`SignedIntentProduct`] moved out exclusively when `SettleStageOutcome` commits `NoEffectObserved` on `SubmitIntent` and erases durable custody.
    pub released_unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Non-terminal pending reconciliation outcome leaving the reclaimed lease and durable custody open in `idempotency-store-port` (`XA-03`, `LC-13`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReconcilePending {
    /// Narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Advanced authoritative [`FencingToken`] guarding the reclaimed open lease.
    pub active_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Pending status observation returned by the submission port.
    pub pending_status: SubmissionPendingStatus,
}

/// Closed move-only six-arm reconciliation outcome returned by [`super::reconcile_submission_lapsed_lease`] (`XA-03`, `LC-13`, `X33`).
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SubmissionReconcileOutcome {
    /// Stage had already settled with a positive receipt in `idempotency-store-port`.
    AlreadySettledReceipt(Box<SubmissionReconcileAlreadySettledReceipt>),
    /// Stage had already settled with a data-only observed refusal in `idempotency-store-port`.
    AlreadySettledObservedRefusal(Box<SubmissionReconcileAlreadySettledRefusal>),
    /// Reclaimed lapsed lease settled from a positive receipt returned by `QueryReceipt`.
    SettledFromQueryReceipt(Box<SubmissionReconcileSettledReceipt>),
    /// Reclaimed lapsed lease settled from a positive receipt returned after deduplicated re-execution.
    SettledAfterRerun(Box<SubmissionReconcileSettledReceipt>),
    /// Reclaimed lapsed lease settled with a data-only observed refusal (and optional released unconsumed [`SignedIntentProduct`]).
    SettledObservedRefusal(Box<SubmissionReconcileSettledRefusal>),
    /// Outside service still reports the submission pending below the minimum confirmation tier.
    StillPendingOnChain(Box<SubmissionReconcilePending>),
}
