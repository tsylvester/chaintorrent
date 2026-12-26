//! Closed policy/mode/resolution/conflict/violation identifiers, named collaborator/return/future/function aliases, four-slot input objects, and re-exported outcome and error types for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindings,
};
use crate::declaration::{
    DegradedDependencyKind, OperatorEscalationAlertProduct, OperatorEscalationIdentifier,
    OperatorEscalationMemberDeclaration, OperatorEscalationPlanParams, OperatorRecoveryAction,
};
use crate::port::IOperatorEscalationPort;

pub use super::interface_enums::{
    EscalationDescriptorConflictField, EscalationReconcileResolutionKind,
    OperatorEscalationAbsentSinkPolicy, OperatorEscalationReconcileMode,
    ReconciledReceiptViolationKind,
};
pub use super::interface_outcomes::{
    CommittedEscalationReceiptRecord, EscalationRecordReconcileOutcome,
    LapsedEscalationBatchReconcileReport, NoEffectEscalationSettledRecord,
    OperatorEscalationReconcileErrorReturn, OperatorEscalationReconcileProtocolError,
    OperatorEscalationReconcileSuccessReturn, PendingEscalationRetryRecord,
    SettledEscalationReplayRecord,
};

/// Shared dynamically dispatchable [`IOperatorEscalationPort`] handle held inside [`OperatorEscalationReconcileMember`].
pub type SharedOperatorEscalationPort = Arc<dyn IOperatorEscalationPort>;

/// Deterministic ordered map keying registered [`OperatorEscalationReconcileMember`] entries by [`OperatorEscalationIdentifier`].
pub type OperatorEscalationReconcileMemberMap =
    BTreeMap<OperatorEscalationIdentifier, OperatorEscalationReconcileMember>;

/// Direct two-arm reconciliation return yielding [`OperatorEscalationReconcileSuccessReturn`] or [`OperatorEscalationReconcileErrorReturn`].
pub type OperatorEscalationReconcileReturn =
    Result<OperatorEscalationReconcileSuccessReturn, OperatorEscalationReconcileErrorReturn>;

/// Heap-allocated sendable future returned by [`super::reconcile_operator_escalation`].
pub type OperatorEscalationReconcileFuture<'a> =
    Pin<Box<dyn Future<Output = OperatorEscalationReconcileReturn> + Send + 'a>>;

/// Standalone four-slot reconciliation function pointer signature implemented by [`super::reconcile_operator_escalation`].
pub type ReconcileOperatorEscalationFn = for<'a> fn(
    &'a OperatorEscalationReconcileDeps,
    OperatorEscalationReconcileParams,
    OperatorEscalationReconcilePayload,
) -> OperatorEscalationReconcileFuture<'a>;

/// Registered `operator-escalation-port` member pairing its validated `Resumable` [`OperatorEscalationMemberDeclaration`] with its dynamically dispatchable [`SharedOperatorEscalationPort`] handle.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-MEMBER-DEBUG-METADATA-ONLY
/// // Contract: OperatorEscalationReconcileMember formats declaration metadata alone via Debug without requiring Debug on dyn IOperatorEscalationPort or exposing private adapter fields.
/// // Arrange: a non-Debug IOperatorEscalationPort implementer carrying a private sentinel string paired with Ipc canonical_declaration().
/// // Act: wrap both in OperatorEscalationReconcileMember and format via std::fmt::Debug.
/// // Assert: Debug text names OperatorEscalationReconcileMember and declaration metadata while omitting the private sentinel string.
/// use std::sync::Arc;
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
/// use operator_escalation_port::port::{
///     EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
///     IOperatorEscalationPort, ReconcileIncidentFuture, ReconcileIncidentOutput,
///     ReconcileIncidentParams, ReconcileIncidentPayload,
/// };
/// use operator_escalation_port::reconcile::OperatorEscalationReconcileMember;
///
/// struct OpaqueEscalationAdapter {
///     private_sentinel: &'static str,
/// }
///
/// impl IOperatorEscalationPort for OpaqueEscalationAdapter {
///     fn escalate_incident<'a>(
///         &'a self,
///         _params: EscalateIncidentParams,
///         _payload: EscalateIncidentPayload,
///     ) -> EscalateIncidentFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(async { unreachable!("not invoked in Debug test") })
///     }
///
///     fn reconcile_incident<'a>(
///         &'a self,
///         _params: ReconcileIncidentParams,
///         _payload: ReconcileIncidentPayload,
///     ) -> ReconcileIncidentFuture<'a> {
///         let _ = self.private_sentinel;
///         Box::pin(async {
///             Ok(ReconcileIncidentOutput {
///                 recorded_receipt: None,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let member = OperatorEscalationReconcileMember {
///     declaration: OperatorEscalationIdentifier::Ipc.canonical_declaration(),
///     port: Arc::new(OpaqueEscalationAdapter {
///         private_sentinel: "PRIVATE_ESCALATION_SENTINEL_99AA",
///     }),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("OperatorEscalationReconcileMember"));
/// assert!(rendered.contains("Ipc"));
/// assert!(!rendered.contains("PRIVATE_ESCALATION_SENTINEL_99AA"));
/// ```
#[derive(Clone)]
pub struct OperatorEscalationReconcileMember {
    /// Validated `Resumable` escalation member declaration.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Shared dynamically dispatchable [`IOperatorEscalationPort`] handle.
    pub port: SharedOperatorEscalationPort,
}

/// Collaborator dependencies for [`super::reconcile_operator_escalation`], holding exclusively the durable store call dependencies and registered escalation port members.
#[derive(Clone, Debug)]
pub struct OperatorEscalationReconcileDeps {
    /// Durable idempotency-store call dependencies handed to [`idempotency_store_port::call::call_idempotency_store`].
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Ordered map of registered `operator-escalation-port` members invoked via `reconcile_incident`.
    pub escalation_members: OperatorEscalationReconcileMemberMap,
}

/// Admitted stage, policy, diagnostic-context, and durable-store parameters for [`super::reconcile_operator_escalation`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationReconcileParams and EscalationReconcileExecutionContext maintain deterministic total ordering under Ord and BTreeSet.
/// // Arrange: two OperatorEscalationReconcileParams differing in absent_sink_policy (AwaitRetry vs SettleNoEffect) and two EscalationReconcileExecutionContext values differing in reconcile_started_at_unix_millis.
/// // Act: insert both pairs in reverse order into BTreeSet instances.
/// // Assert: BTreeSet iteration yields AwaitRetry ahead of SettleNoEffect and earlier start timestamp ahead of later start timestamp.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use operator_escalation_port::acceptance::{
///     EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
/// };
/// use operator_escalation_port::declaration::{
///     DegradedDependencyKind, EscalationProtocolProfile, OperatorEscalationIdentifier,
///     OperatorEscalationIncidentKind, OperatorEscalationPlanParams, OperatorRecoveryAction,
/// };
/// use operator_escalation_port::reconcile::{
///     EscalationReconcileExecutionContext, OperatorEscalationAbsentSinkPolicy,
///     OperatorEscalationReconcileParams,
/// };
///
/// // Arrange
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///         namespace: "stage.escalation.reconcile".to_owned(),
///     })?,
///     timing_policy: RetentionAndLeasePolicy::try_new(
///         RetentionAndLeasePolicyConstructorParams {
///             lease_duration_millis: 5_000,
///             retention_duration_millis: 60_000,
///         },
///     )?,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
///     additional_operations: BTreeSet::from([
///         IdempotencyStoreOperationKind::SettleStageOutcome,
///         IdempotencyStoreOperationKind::ListLapsedRecords,
///     ]),
/// });
/// let make_params = |policy: OperatorEscalationAbsentSinkPolicy| OperatorEscalationReconcileParams {
///     escalation_identifier: OperatorEscalationIdentifier::Ipc,
///     escalation_plan_params: OperatorEscalationPlanParams {
///         expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
///         expected_protocol_profile: EscalationProtocolProfile::HostOnly,
///     },
///     finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
///     repetition_policy: EscalationStageRepetitionPolicy::KeyDeduplicatedOnly,
///     absent_sink_policy: policy,
///     degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params: store_plan_params.clone(),
/// };
/// let await_params = make_params(OperatorEscalationAbsentSinkPolicy::AwaitRetry);
/// let settle_params = make_params(OperatorEscalationAbsentSinkPolicy::SettleNoEffect);
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let ctx_early = EscalationReconcileExecutionContext {
///     run_key,
///     reconcile_started_at_unix_millis: 1_700_000_001_000,
/// };
/// let ctx_late = EscalationReconcileExecutionContext {
///     run_key,
///     reconcile_started_at_unix_millis: 1_700_000_002_000,
/// };
///
/// // Act
/// let ordered_params: Vec<_> = BTreeSet::from([settle_params.clone(), await_params.clone()])
///     .into_iter()
///     .collect();
/// let ordered_ctx: Vec<_> = BTreeSet::from([ctx_late, ctx_early]).into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered_params, vec![await_params, settle_params]);
/// assert_eq!(ordered_ctx, vec![ctx_early, ctx_late]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationReconcileParams {
    /// Selected `operator-escalation-port` member identifier.
    pub escalation_identifier: OperatorEscalationIdentifier,
    /// Admitted stage plan parameters fixing expected incident kind and protocol profile.
    pub escalation_plan_params: OperatorEscalationPlanParams,
    /// DAG topological-ordering context relative to refusal-capable stages.
    pub finality_order_context: EscalationFinalityOrderContext,
    /// Stage admission policy governing crash-repeating escalation members.
    pub repetition_policy: EscalationStageRepetitionPolicy,
    /// Policy governing absent external-sink state (`recorded_receipt: None`) during key-only probes.
    pub absent_sink_policy: OperatorEscalationAbsentSinkPolicy,
    /// Explicit degraded outside dependency for pre-decode family `OperatorEscalationError` construction (`XA-04`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Explicit non-bypass safe operator recovery action for pre-decode family `OperatorEscalationError` construction (`XA-04`).
    pub recovery_action: OperatorRecoveryAction,
    /// Selected durable idempotency-store member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority namespace, timing policy, admitted tables, and admitted operations.
    pub store_plan_params: IdempotencyStorePlanParams,
}

/// Per-invocation reconciliation execution context supplying run attribution and caller clock-issued start timestamp without reading operating-system clocks directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationReconcileExecutionContext {
    /// Enclosing run or stage [`StageIdempotencyKey`] supplying run attribution for `call_idempotency_store`.
    pub run_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued reconciliation start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub reconcile_started_at_unix_millis: u64,
}

/// Optional `KMAC256` keyed-digest witness material verifying supplied `retry_alert` products without exposing raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-MEMBER-DEBUG-METADATA-ONLY
/// // Contract: EscalationDigestKeyMaterial formats form-descriptor and byte-length metadata via Debug without exposing raw secret, digest_key, or transcript_context bytes.
/// // Arrange: EscalationDigestKeyMaterial carrying recognizable ASCII marker bytes in secret_bytes, digest_key, and transcript_context.
/// // Act: format via std::fmt::Debug.
/// // Assert: Debug output names EscalationDigestKeyMaterial, WrappingKey, and byte lengths while omitting all raw secret/key/context marker text.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use operator_escalation_port::reconcile::EscalationDigestKeyMaterial;
///
/// // Arrange
/// let material = EscalationDigestKeyMaterial {
///     key_secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: SecretFormDescriptor::WrappingKey {
///             declared_byte_length: 32,
///         },
///         secret_bytes: b"SECRET_WITNESS_BYTES_32_MARKER!!".to_vec(),
///     })?,
///     digest_key: b"DIGEST_KEY_SENTINEL".to_vec(),
///     transcript_context: b"TRANSCRIPT_CTX_SENTINEL".to_vec(),
/// };
///
/// // Act
/// let rendered = format!("{material:?}");
///
/// // Assert
/// assert!(rendered.contains("EscalationDigestKeyMaterial"));
/// assert!(rendered.contains("WrappingKey"));
/// assert!(rendered.contains("19"));
/// assert!(rendered.contains("23"));
/// assert!(!rendered.contains("SECRET_WITNESS_BYTES"));
/// assert!(!rendered.contains("DIGEST_KEY_SENTINEL"));
/// assert!(!rendered.contains("TRANSCRIPT_CTX_SENTINEL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct EscalationDigestKeyMaterial {
    /// Zeroize-on-drop [`SecretWrapper`] witness custody backing `KMAC256` digest calculation.
    pub key_secret: SecretWrapper,
    /// Bounded `KMAC256` keying material bytes.
    pub digest_key: Vec<u8>,
    /// Bounded `KMAC256` transcript context bytes.
    pub transcript_context: Vec<u8>,
}

/// Targeted single-record reconciliation request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleEscalationReconcileRequest {
    /// Lapsed or settled stage [`StageIdempotencyKey`] to reconcile.
    pub stage_key: StageIdempotencyKey,
    /// Optional expected composite payload [`InputFingerprint`].
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional retry [`OperatorEscalationAlertProduct`] (`None` for read-only sink probe; `Some` to complete unrecorded delivery).
    pub retry_alert: Option<OperatorEscalationAlertProduct>,
}

/// Bounded lapsed-batch discovery and reconciliation request over `StageLeasesAndOutcomes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedEscalationBatchReconcileRequest {
    /// Maximum lapsed records scanned and reconciled in this batch (`1..=declaration.max_scan_batch_records()`).
    pub batch_limit: u16,
    /// Optional exclusive lower-bound [`StageIdempotencyKey`] pagination cursor.
    pub resume_after_key: Option<StageIdempotencyKey>,
    /// Optional closed-descriptor [`LapsedRecordFilter`] narrowing the scan.
    pub filter: Option<LapsedRecordFilter>,
    /// Optional pre-supplied retry alert products keyed deterministically by [`StageIdempotencyKey`].
    pub retry_alerts_by_key: BTreeMap<StageIdempotencyKey, OperatorEscalationAlertProduct>,
}

/// Closed reconciliation request mode selecting targeted single-key reconciliation versus bounded lapsed-batch discovery.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-UNION-PROJECTIONS
/// // Contract: OperatorEscalationReconcileRequest::mode projects SingleKey and LapsedBatch onto OperatorEscalationReconcileMode.
/// // Arrange: one SingleKey request and one LapsedBatch request.
/// // Act: inspect mode() on both requests.
/// // Assert: returns SingleKey and LapsedBatch respectively.
/// use std::collections::BTreeMap;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use operator_escalation_port::reconcile::{
///     LapsedEscalationBatchReconcileRequest, OperatorEscalationReconcileMode,
///     OperatorEscalationReconcileRequest, SingleEscalationReconcileRequest,
/// };
///
/// // Arrange
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let single = OperatorEscalationReconcileRequest::SingleKey(SingleEscalationReconcileRequest {
///     stage_key,
///     expected_fingerprint: None,
///     retry_alert: None,
/// });
/// let batch = OperatorEscalationReconcileRequest::LapsedBatch(
///     LapsedEscalationBatchReconcileRequest {
///         batch_limit: 8,
///         resume_after_key: None,
///         filter: None,
///         retry_alerts_by_key: BTreeMap::new(),
///     },
/// );
///
/// // Act
/// let modes = (single.mode(), batch.mode());
///
/// // Assert
/// assert_eq!(
///     modes,
///     (
///         OperatorEscalationReconcileMode::SingleKey,
///         OperatorEscalationReconcileMode::LapsedBatch,
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorEscalationReconcileRequest {
    /// Targeted single-key reconciliation request.
    SingleKey(SingleEscalationReconcileRequest),
    /// Bounded lapsed-batch discovery and reconciliation request.
    LapsedBatch(LapsedEscalationBatchReconcileRequest),
}

/// Per-invocation reconciliation payload pairing [`EscalationReconcileExecutionContext`], [`OperatorEscalationReconcileRequest`], optional upstream DAG descriptor bindings, and optional `KMAC256` digest witness material.
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct OperatorEscalationReconcilePayload {
    /// Caller execution context supplying run key and start timestamp.
    pub execution_context: EscalationReconcileExecutionContext,
    /// Single-key or lapsed-batch reconciliation request.
    pub request: OperatorEscalationReconcileRequest,
    /// Optional caller-supplied [`EscalationUpstreamDescriptorBindings`] merged and checked against projected alert and deduplication descriptors.
    pub upstream_descriptors: Option<EscalationUpstreamDescriptorBindings>,
    /// Optional `KMAC256` digest witness material verifying supplied `retry_alert` fingerprints without exposing raw secret bytes.
    pub digest_witness: Option<EscalationDigestKeyMaterial>,
}
