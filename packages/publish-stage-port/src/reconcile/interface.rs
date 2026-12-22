//! Public named aliases, closed reconciliation identifiers, four-slot reconciliation inputs, reconciled outcome payloads, operator-escalation report, and uniquely owned protocol error surface for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    OutcomeOutputSlotDeclaration, SingleUseCustodySlot, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::DeduplicationDescriptorSummary;
use idempotency_store_port::port::{SettledStageReplay, StageOutcomeSettledResponse};
use protocol_products::credential_forms::ParameterSetProduct;
use protocol_products::deployment_identity::DeploymentId;

use crate::declaration::{
    PublishStageFinalityMode, PublishStageIdentifier, PublishStageInputForms,
    PublishStageMemberDeclaration, PublishStageOperationKind, PublishStagePlanParams,
};
use crate::error::PublishStageError;
use crate::port::{BoxedPublishStagePort, DerivedPieceGroupKeyMaterial, PublishStageOutput};

/// Deterministic ordered member map keying [`PublishStageReconcileMember`] entries by [`PublishStageIdentifier`].
pub type PublishStageReconcileMemberMap =
    BTreeMap<PublishStageIdentifier, PublishStageReconcileMember>;

/// Direct two-arm reconciliation return yielding [`PublishStageReconcileOutcome`] or concrete-independent [`PublishStageError`] with zero per-function return wrapper (`XA-03`).
pub type PublishStageReconcileReturn = Result<PublishStageReconcileOutcome, PublishStageError>;

/// Heap-allocated sendable future returned by [`super::reconcile_publish_stage`].
pub type PublishStageReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = PublishStageReconcileReturn> + Send + 'a>>;

/// Standalone reconciliation function pointer type matching [`super::reconcile_publish_stage`] (`XA-03`).
pub type ReconcilePublishStageFn = for<'a> fn(
    &'a PublishStageReconcileDeps,
    PublishStageReconcileParams,
    PublishStageReconcilePayload,
) -> PublishStageReconcileFuture<'a>;

/// Closed classification of every reconciled lapsed-lease resolution emitted by [`super::reconcile_publish_stage`] (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECONCILE-CLOSED-SET-ORDER-AND-SPELLING
/// // Contract: PublishStageReconcileResolutionKind, PublishStageReexecutionTrigger, and PublishStageEscalationReason rank in strictly ascending ALL order under BTreeSet and project distinct canonical snake-case names.
/// // Arrange: all variants of all three closed reconciliation enums reversed from ALL.
/// // Act: collect each reversed sequence into a BTreeSet and map each variant via name().
/// // Assert: every BTreeSet iteration matches ALL verbatim and every variant projects its exact canonical lowercase snake-case spelling.
/// use std::collections::BTreeSet;
///
/// use publish_stage_port::reconcile::{
///     PublishStageEscalationReason, PublishStageReconcileResolutionKind,
///     PublishStageReexecutionTrigger,
/// };
///
/// // Arrange
/// let mut kinds = PublishStageReconcileResolutionKind::ALL.to_vec();
/// kinds.reverse();
/// let mut triggers = PublishStageReexecutionTrigger::ALL.to_vec();
/// triggers.reverse();
/// let mut reasons = PublishStageEscalationReason::ALL.to_vec();
/// reasons.reverse();
///
/// // Act
/// let ordered_kinds: Vec<_> = kinds.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let ordered_triggers: Vec<_> = triggers.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let ordered_reasons: Vec<_> = reasons.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered_kinds.as_slice(), PublishStageReconcileResolutionKind::ALL.as_slice());
/// assert_eq!(
///     ordered_kinds.iter().copied().map(PublishStageReconcileResolutionKind::name).collect::<Vec<_>>(),
///     vec![
///         "already_settled_replay",
///         "observed_output_settled",
///         "observed_definitive_refusal_settled",
///         "reexecuted_and_settled",
///         "requires_operator_escalation",
///     ]
/// );
/// assert_eq!(ordered_triggers.as_slice(), PublishStageReexecutionTrigger::ALL.as_slice());
/// assert_eq!(
///     ordered_triggers.iter().copied().map(PublishStageReexecutionTrigger::name).collect::<Vec<_>>(),
///     vec!["no_effect_recorded", "admitted_crash_repetition"]
/// );
/// assert_eq!(ordered_reasons.as_slice(), PublishStageEscalationReason::ALL.as_slice());
/// assert_eq!(
///     ordered_reasons.iter().copied().map(PublishStageEscalationReason::name).collect::<Vec<_>>(),
///     vec!["unqueryable_without_crash_repetition_admission"]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageReconcileResolutionKind {
    /// Existing settled `OutputProducts` outcome replayed directly from durable storage (`"already_settled_replay"`).
    AlreadySettledReplay,
    /// External publication or closure output observed via `observe_settlement` and settled into durable storage (`"observed_output_settled"`).
    ObservedOutputSettled,
    /// External definitive refusal observed via `observe_settlement` and settled as data-only `ObservedServiceSettlement` (`"observed_definitive_refusal_settled"`).
    ObservedDefinitiveRefusalSettled,
    /// Authorized key-only `invoke(ResumeByKey)` re-execution completed and settled (`"reexecuted_and_settled"`).
    ReexecutedAndSettled,
    /// Unqueryable non-admitted lapsed lease surfaced for explicit operator escalation (`"requires_operator_escalation"`).
    RequiresOperatorEscalation,
}

/// Closed authorization trigger explaining why [`super::reconcile_publish_stage`] re-executed via `PublishInvocationEnvelope::ResumeByKey` (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageReexecutionTrigger {
    /// External settlement observation confirmed `NoEffectRecorded` (`"no_effect_recorded"`).
    NoEffectRecorded,
    /// External settlement was `IndeterminateUnqueryable` while declaration and plan explicitly admitted crash repetition (`"admitted_crash_repetition"`).
    AdmittedCrashRepetition,
}

/// Closed reason classifying why [`super::reconcile_publish_stage`] refused unapproved repetition and escalated a lapsed lease (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageEscalationReason {
    /// External settlement was `IndeterminateUnqueryable` and the plan/declaration did not admit crash repetition (`"unqueryable_without_crash_repetition_admission"`).
    UnqueryableWithoutCrashRepetitionAdmission,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) registered publish-stage member pairing its static [`PublishStageMemberDeclaration`] with its uniquely owned [`BoxedPublishStagePort`].
///
/// Custom `std::fmt::Debug` formats `declaration` metadata alone without requiring `Debug` on `dyn IPublishStagePort`.
pub struct PublishStageReconcileMember {
    /// Static member capability, accepted form sets, inner-family, and finality declarations.
    pub declaration: PublishStageMemberDeclaration,
    /// Uniquely owned dynamically dispatchable publish-stage port handle.
    pub port: BoxedPublishStagePort,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) collaborator dependencies for [`super::reconcile_publish_stage`], holding solely `store_deps` (entered exclusively via `idempotency_store_port::call::call_idempotency_store`) and registered publish-stage members.
///
/// Custom `std::fmt::Debug` formats `store_deps` and member declarations alone.
pub struct PublishStageReconcileDeps {
    /// Durable idempotency-store family-call collaborator dependencies.
    pub store_deps: IdempotencyStoreCallDeps,
    /// Deterministic ordered map of registered publish-stage reconciliation members.
    pub members: PublishStageReconcileMemberMap,
}

/// Admitted fixed-plan reconciliation parameters selecting the publish-stage member, validating `PC-01` to `PC-03` and `FF-09` forms ahead of store/port calls, scoping durable store custody, and listing positional single-use custodied input slots (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStageReconcileParams {
    /// Selected publish-stage member identifier.
    pub identifier: PublishStageIdentifier,
    /// Fold-admitted publish-stage plan parameters.
    pub plan_params: PublishStagePlanParams,
    /// Pre-fold input form descriptors checked via `admit_publish_stage_composition`.
    pub input_forms: PublishStageInputForms,
    /// Holder-scoped least-authority idempotency-store call parameters.
    pub store_params: IdempotencyStoreCallParams,
    /// Positional custodied single-use input slot descriptors (`0..slot_count`) matching the recorded stage lease.
    pub custodied_input_slots: Vec<SingleUseCustodySlotForm>,
}

/// Per-call reconciliation invocation payload supplying caller-issued execution context, narrowed stage key, optional expected fingerprint, and optional target deployment identifier (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStageReconcilePayload {
    /// Caller `clock-port`-issued execution context supplying span attribution and start timestamp.
    pub execution_context: IdempotencyCallExecutionContext,
    /// Narrowed execution-stage idempotency key (`SagaRun` unrepresentable by type).
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Optional expected composite input fingerprint forwarded to `ResumeStageByKeyRequest` for `KeyPayloadMismatch` checks.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional allocated deployment identifier forwarded to `PublishStageSettlementQueryPayload`.
    pub target_deployment_id: Option<DeploymentId>,
}

/// Move-only reconciled `DerivePublisherKeys` output returned after moving `IssuanceSecretProduct` into durable claim-once `idempotency-store-port` output custody (`CR-05`, `PC-01`, `XA-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconciledDerivePublisherKeysCustody {
    /// Committed deployment identifier allocated for this derivation.
    pub deployment_id: DeploymentId,
    /// Secret-free commit receipt proving consumption of the single-use deployment allocation.
    pub deployment_allocation_receipt: SingleUseCommitReceipt,
    /// Derived public deployment credential parameter set.
    pub parameter_set: ParameterSetProduct,
    /// Per-group derived key material ordered 1-to-1 with `target_group_indices`.
    pub derived_group_keys: Vec<DerivedPieceGroupKeyMaterial>,
}

/// Closed two-arm move-only reconciled output payload distinguishing full [`PublishStageOutput`] returns from `DerivePublisherKeys` outputs whose `IssuanceSecretProduct` entered claim-once store custody (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum PublishStageReconciledOutputPayload {
    /// Complete [`PublishStageOutput`] for `PublicMultiUse` operations or `DerivePublisherKeys` settled internally by the port.
    Complete(Box<PublishStageOutput>),
    /// Reconciled `DerivePublisherKeys` output whose move-only `IssuanceSecretProduct` entered claim-once output custody at slot `0`.
    CustodiedDeriveKeys(Box<ReconciledDerivePublisherKeysCustody>),
}

/// Reconciled outcome payload returned when `ResumeStageByKey` directly replayed an already-settled data-only `OutputProducts` record (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStageAlreadySettledReplay {
    /// Reconciled narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Retained data-only settled stage replay from `idempotency-store-port`.
    pub settled_replay: SettledStageReplay,
}

/// Move-only reconciled outcome payload returned when external `observe_settlement` confirmed a settled output and `SettleStageOutcome` persisted it under the reclaimed fencing token (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublishStageObservedOutputSettled {
    /// Reconciled narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Monotonically advanced authoritative fencing token under which the outcome settled.
    pub reclaimed_fencing_token: FencingToken,
    /// Prior lapsed fencing token superseded by reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Reconciled output payload (`Complete` or `CustodiedDeriveKeys`).
    pub settled_output: PublishStageReconciledOutputPayload,
    /// Durable store settlement confirmation response.
    pub settled_response: StageOutcomeSettledResponse,
}

/// Move-only reconciled outcome payload returned when external `observe_settlement` confirmed a definitive refusal and `SettleStageOutcome` persisted it as data-only `ObservedServiceSettlement` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublishStageObservedRefusalSettled {
    /// Reconciled narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Monotonically advanced authoritative fencing token under which the observed refusal settled.
    pub reclaimed_fencing_token: FencingToken,
    /// Prior lapsed fencing token superseded by reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Strictly data-only observed outside-service settlement outcome.
    pub observed_outcome: ObservedSettlementOutcome,
    /// Durable store settlement confirmation response carrying `released_unconsumed_inputs` by move on `NoEffectObserved`.
    pub settled_response: StageOutcomeSettledResponse,
}

/// Move-only reconciled outcome payload returned when authorized key-only `invoke(ResumeByKey)` re-execution completed and settled (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PublishStageReexecutedAndSettled {
    /// Reconciled narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Monotonically advanced authoritative fencing token governing re-execution.
    pub reclaimed_fencing_token: FencingToken,
    /// Prior lapsed fencing token superseded by reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Closed authorization trigger (`NoEffectRecorded` or `AdmittedCrashRepetition`).
    pub trigger: PublishStageReexecutionTrigger,
    /// Reconciled output payload (`Complete` or `CustodiedDeriveKeys`).
    pub reexecuted_output: PublishStageReconciledOutputPayload,
    /// Durable store settlement response when committed by `reconcile_publish_stage`, or `None` when settled internally by `IPublishStagePort::invoke`.
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Secret-free operator-escalation report emitted when an unqueryable lapsed lease lacks crash-repetition admission so `plan-orchestrator/completer` escalates cleanly through `operator-escalation-port` (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStageEscalationReport {
    /// Reconciled narrowed execution-stage idempotency key.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Planned publish-stage operation kind.
    pub operation: PublishStageOperationKind,
    /// Selected publish-stage member identifier.
    pub member_identifier: PublishStageIdentifier,
    /// Declared static saga finality mode.
    pub finality_mode: PublishStageFinalityMode,
    /// Monotonically advanced authoritative fencing token held on the unsettled lease.
    pub reclaimed_fencing_token: FencingToken,
    /// Prior lapsed fencing token superseded by reconciliation.
    pub previous_lapsed_token: FencingToken,
    /// Recorded composite input fingerprint of the unsettled stage lease.
    pub recorded_input_fingerprint: InputFingerprint,
    /// Secret-free form-descriptor-only summary of any recorded service deduplication identity.
    pub recorded_deduplication_summary: Option<DeduplicationDescriptorSummary>,
    /// Closed reason prohibiting automatic re-execution.
    pub reason: PublishStageEscalationReason,
}

/// Closed five-arm move-only reconciliation outcome union returned by [`super::reconcile_publish_stage`] (`XA-03`, `PC-01` to `PC-03`, `FF-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECONCILE-OUTCOME-PROJECTIONS
/// // Contract: PublishStageReconcileOutcome::resolution_kind and stage_key project each closed arm onto its matching PublishStageReconcileResolutionKind and ExecutionStageIdempotencyKey.
/// // Arrange: an AlreadySettledReplay outcome and a RequiresOperatorEscalation outcome built via test-support builders sharing distinct stage keys.
/// // Act: query resolution_kind() and stage_key() on both outcomes.
/// // Assert: resolution_kind() and stage_key() match each arm's expected kind and key identically.
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     build_execution_stage_idempotency_key,
/// };
/// use publish_stage_port::reconcile::{
///     PublishStageAlreadySettledReplayOverrides, PublishStageEscalationReportOverrides,
///     PublishStageReconcileOutcome, PublishStageReconcileResolutionKind,
///     build_publish_stage_already_settled_replay, build_publish_stage_escalation_report,
/// };
///
/// // Arrange
/// let replay_key = build_execution_stage_idempotency_key(
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides {
///         correlation_id: Some([0x21_u8; CORRELATION_ID_BYTE_LENGTH]),
///         ..Default::default()
///     },
/// );
/// let escalation_key = build_execution_stage_idempotency_key(
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides {
///         correlation_id: Some([0x42_u8; CORRELATION_ID_BYTE_LENGTH]),
///         ..Default::default()
///     },
/// );
/// let replay_outcome = PublishStageReconcileOutcome::AlreadySettledReplay(Box::new(
///     build_publish_stage_already_settled_replay(PublishStageAlreadySettledReplayOverrides {
///         stage_key: Some(replay_key),
///         ..Default::default()
///     }),
/// ));
/// let escalation_outcome = PublishStageReconcileOutcome::RequiresOperatorEscalation(Box::new(
///     build_publish_stage_escalation_report(PublishStageEscalationReportOverrides {
///         stage_key: Some(escalation_key),
///         ..Default::default()
///     }),
/// ));
///
/// // Act
/// let replay_pair = (replay_outcome.resolution_kind(), replay_outcome.stage_key());
/// let escalation_pair = (
///     escalation_outcome.resolution_kind(),
///     escalation_outcome.stage_key(),
/// );
///
/// // Assert
/// assert_eq!(
///     replay_pair,
///     (PublishStageReconcileResolutionKind::AlreadySettledReplay, replay_key)
/// );
/// assert_eq!(
///     escalation_pair,
///     (
///         PublishStageReconcileResolutionKind::RequiresOperatorEscalation,
///         escalation_key,
///     )
/// );
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum PublishStageReconcileOutcome {
    /// Durable store replayed an already-settled `OutputProducts` outcome directly.
    AlreadySettledReplay(Box<PublishStageAlreadySettledReplay>),
    /// External settled output observed and persisted under the reclaimed fencing token.
    ObservedOutputSettled(Box<PublishStageObservedOutputSettled>),
    /// External definitive refusal observed and persisted as data-only `ObservedServiceSettlement`.
    ObservedDefinitiveRefusalSettled(Box<PublishStageObservedRefusalSettled>),
    /// Authorized key-only `invoke(ResumeByKey)` re-execution completed and settled.
    ReexecutedAndSettled(Box<PublishStageReexecutedAndSettled>),
    /// Unqueryable non-admitted lapsed lease surfaced for explicit operator escalation.
    RequiresOperatorEscalation(Box<PublishStageEscalationReport>),
}

/// Uniquely owned, secret-free protocol error boxed as `BoxedMemberError` inside [`PublishStageError`] and recoverable by reference via `PublishStageError::downcast_member_source::<PublishStageReconcileProtocolError>()` (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-RECONCILE-DIAGNOSTICS-SECRET-FREE
/// // Contract: PublishStageReconcileProtocolError renders secret-free Display text naming closed operation/token fields and exposes std::error::Error::source solely on InvalidOutcomeRecord.
/// // Arrange: one direct MissingSettlementOutcomeEnvelope variant and one InvalidOutcomeRecord(EmptyOutcomeOutputSlots) variant.
/// // Act: format Display and inspect std::error::Error::source() on both variants.
/// // Assert: direct variant names "publish_deployment" with source() == None; InvalidOutcomeRecord names the declaration error with source().is_some().
/// use std::error::Error;
///
/// use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
/// use publish_stage_port::declaration::PublishStageOperationKind;
/// use publish_stage_port::reconcile::PublishStageReconcileProtocolError;
///
/// // Arrange
/// let direct = PublishStageReconcileProtocolError::MissingSettlementOutcomeEnvelope {
///     operation: PublishStageOperationKind::PublishDeployment,
/// };
/// let wrapped = PublishStageReconcileProtocolError::InvalidOutcomeRecord(
///     IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots,
/// );
///
/// // Act
/// let direct_display = format!("{direct}");
/// let wrapped_display = format!("{wrapped}");
/// let direct_source = direct.source();
/// let wrapped_source = wrapped.source();
///
/// // Assert
/// assert!(direct_display.contains("publish_deployment"));
/// assert!(direct_source.is_none());
/// assert!(!wrapped_display.is_empty());
/// assert!(wrapped_source.is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageReconcileProtocolError {
    /// `call_idempotency_store` emitted a variant belonging to a different store operation than requested.
    UnexpectedStoreOutputVariant {
        /// Store operation kind requested by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Conflicting store operation kind emitted in the response variant.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Observed or re-executed [`PublishStageOutput`] belonged to a different operation than `params.plan_params.operation()`.
    OutputOperationMismatch {
        /// Planned publish-stage operation kind.
        expected_operation: PublishStageOperationKind,
        /// Conflicting publish-stage operation kind carried by the port output.
        actual_operation: PublishStageOperationKind,
    },
    /// `observe_settlement` returned `Settled(output)` without a `SettlementOutcomeEnvelope` to persist.
    MissingSettlementOutcomeEnvelope {
        /// Planned publish-stage operation kind.
        operation: PublishStageOperationKind,
    },
    /// Observed or re-executed settlement envelope carried a [`FencingToken`] disagreeing with the reclaimed lease's active token.
    SettlementEnvelopeFencingMismatch {
        /// Reclaimed lease's authoritative active [`FencingToken`].
        expected_token: FencingToken,
        /// Conflicting [`FencingToken`] carried by the port's settlement envelope or observation.
        actual_token: FencingToken,
    },
    /// Validated [`idempotency_store_port::declaration::IdempotencyOutcomeRecord`] failed `matches_form(&expected_output_outcome_form)`.
    OutcomeRecordFormMismatch {
        /// Planned publish-stage operation kind.
        operation: PublishStageOperationKind,
    },
    /// Upstream [`IdempotencyStoreDeclarationError`] surfaced while constructing an outcome record, preserved intact via [`std::error::Error::source`].
    InvalidOutcomeRecord(IdempotencyStoreDeclarationError),
    /// Defensive fail-closed refusal if a `ReplayedFailure` record ever narrowed to `OutputProducts` instead of `ObservedSettlement`.
    UnexpectedObservedSettlementArm {
        /// Planned publish-stage operation kind.
        operation: PublishStageOperationKind,
    },
}

pub(super) struct ReconcileStepOutcome {
    pub(super) result: PublishStageReconcileReturn,
    pub(super) exit_timestamp_unix_millis: Option<u64>,
}

pub(super) struct ExpectedOutputSlotAndForm {
    pub(super) slot: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) struct SplitSettlementOutput {
    pub(super) payload: PublishStageReconciledOutputPayload,
    pub(super) single_use_output_custody: Vec<SingleUseCustodySlot>,
}
