//! Public interface surface, dynamically dispatchable [`IIdempotencyStorePort`] trait, and named two-arm return and `Send` future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{IdempotencyStoreInputForm, IdempotencyStorePlanParams};
use crate::error::IdempotencyStoreError;

pub use super::interface_saga_and_envelopes::{
    CheckpointSagaRunRequest, ExpiredRecordsPurgedResponse, IdempotencyStoreInput,
    IdempotencyStoreOutput, LapsedRecordEntry, LapsedRecordFilter, LapsedRecordsListedResponse,
    LapsedSagaRunSummary, LapsedStageLeaseSummary, ListLapsedRecordsRequest,
    PurgeExpiredRecordsRequest, SagaCheckpointTransition, SagaRunCheckpointedResponse,
};
pub use super::interface_stage::{
    AcquireStageLeaseRequest, ClaimSingleUseOutputsRequest, CustodyCommitConfirmation,
    RenewStageLeaseRequest, ResumeStageByKeyRequest, ResumedInFlightStage,
    SettleStageOutcomeRequest, SettledOutputSlotClaimEntry, SettledOutputSlotStatus,
    SettledStageReplay, SingleUseOutputsClaimedResponse, StageLeaseAcquisitionDecision,
    StageLeaseGrant, StageLeaseOrReplayResponse, StageLeaseRenewedResponse,
    StageOutcomeSettledResponse, StageResumeDecision, StageResumedOrReplayResponse,
};

/// Direct two-arm port invocation outcome returning [`IdempotencyStoreOutput`] or concrete-independent [`IdempotencyStoreError`].
pub type IdempotencyStorePortReturn = Result<IdempotencyStoreOutput, IdempotencyStoreError>;

/// Heap-allocated sendable future returned by [`IIdempotencyStorePort::invoke`].
pub type IdempotencyStoreCallFuture<'a> =
    Pin<Box<dyn Future<Output = IdempotencyStorePortReturn> + Send + 'a>>;

/// Cohesive, dynamically dispatchable durable idempotency and saga-progress store port enforcing monotonic fencing tokens, superseded-token write rejection, single-use custody, and data-only outcome records.
///
/// # Examples
///
/// ```
/// // Covers: XA-03
/// // Contract: Arc<dyn IIdempotencyStorePort> is Send + Sync object-safe and dispatches boxed Send futures returning IdempotencyStorePortReturn across the port boundary.
/// // Arrange: a thread-safe IIdempotencyStorePort implementer behind Arc<dyn IIdempotencyStorePort>, holder-scoped IdempotencyStorePortParams, and a RenewStageLease IdempotencyStorePayload.
/// // Act: invoke the port through Arc<dyn IIdempotencyStorePort> and poll the returned Send future to completion.
/// // Assert: dyn IIdempotencyStorePort satisfies Send + Sync and the future resolves to Ok(IdempotencyStoreOutput::StageLeaseRenewed) carrying the holder-namespaced StageExecution output_form, stage_key, initial active_fencing_token, renewed_at_unix_millis, and extended lease_expires_at_unix_millis.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
///     IdempotencyStoreOutputForm, IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, IdempotencyStoreUniversalSlotKind,
///     OperationScopedReceiptSlot, PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext,
///     ScopedReceiptFormRefusalParams,
/// };
/// use idempotency_store_port::port::{
///     IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
///     IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePortParams,
///     RenewStageLeaseRequest, StageLeaseRenewedResponse,
/// };
///
/// struct RenewalEchoPort {
///     now_unix_millis: u64,
/// }
///
/// impl IIdempotencyStorePort for RenewalEchoPort {
///     fn invoke<'a>(
///         &'a self,
///         params: IdempotencyStorePortParams,
///         payload: IdempotencyStorePayload,
///     ) -> IdempotencyStoreCallFuture<'a> {
///         Box::pin(async move {
///             let (scope_kind, req) = match payload.input_form {
///                 IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
///                     match payload.input {
///                         IdempotencyStoreInput::RenewStageLease(req)
///                             if scope_kind == req.stage_key.scope_kind() =>
///                         {
///                             (scope_kind, Some(req))
///                         }
///                         IdempotencyStoreInput::AcquireStageLease(_)
///                         | IdempotencyStoreInput::ResumeStageByKey(_)
///                         | IdempotencyStoreInput::RenewStageLease(_)
///                         | IdempotencyStoreInput::SettleStageOutcome(_)
///                         | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
///                         | IdempotencyStoreInput::CheckpointSagaRun(_)
///                         | IdempotencyStoreInput::ListLapsedRecords(_)
///                         | IdempotencyStoreInput::PurgeExpiredRecords(_) => (scope_kind, None),
///                     }
///                 }
///                 IdempotencyStoreInputForm::AcquireStageLease { scope_kind, .. }
///                 | IdempotencyStoreInputForm::ResumeStageByKey { scope_kind, .. }
///                 | IdempotencyStoreInputForm::SettleStageOutcome { scope_kind, .. }
///                 | IdempotencyStoreInputForm::ClaimSingleUseOutputs { scope_kind, .. }
///                 | IdempotencyStoreInputForm::CheckpointSagaRun { scope_kind, .. } => {
///                     (scope_kind, None)
///                 }
///                 IdempotencyStoreInputForm::ListLapsedRecords { .. }
///                 | IdempotencyStoreInputForm::PurgeExpiredRecords { .. } => {
///                     (IdempotencyScopeKind::StageExecution, None)
///                 }
///             };
///             match req {
///                 Some(req) => {
///                     let lease_expires_at_unix_millis = self
///                         .now_unix_millis
///                         .saturating_add(params.plan_params.timing_policy().lease_duration_millis());
///                     Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
///                         StageLeaseRenewedResponse {
///                             output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
///                                 namespace: params.plan_params.namespace().clone(),
///                                 scope_kind,
///                             },
///                             stage_key: req.stage_key,
///                             active_fencing_token: req.fencing_token,
///                             renewed_at_unix_millis: self.now_unix_millis,
///                             lease_expires_at_unix_millis,
///                         },
///                     )))
///                 }
///                 None => {
///                     let receipt_refusal = ReceiptFormRefusalContext::from_scoped_slot(
///                         ScopedReceiptFormRefusalParams {
///                             target: OperationScopedReceiptSlot::Universal {
///                                 operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
///                                 rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
///                             },
///                             declaration_error: None,
///                         },
///                     );
///                     Err(IdempotencyStoreError::from_pre_custody_receipt_refusal(
///                         PreCustodyReceiptRefusalErrorParams {
///                             disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
///                             member_identifier: None,
///                             receipt_refusal,
///                             unconsumed_single_use_slots: Vec::new(),
///                         },
///                     ))
///                 }
///             }
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// let port: Arc<dyn IIdempotencyStorePort> = Arc::new(RenewalEchoPort {
///     now_unix_millis: 1_700_000_002_000,
/// });
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "stage.escrow.renew".to_owned(),
/// })?;
/// let timing_policy = RetentionAndLeasePolicy::try_new(
///     RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     },
/// )?;
/// let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: namespace.clone(),
///     timing_policy,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
///     additional_operations: BTreeSet::new(),
/// });
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = IdempotencyStorePayload {
///     input_form: IdempotencyStoreInputForm::RenewStageLease {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///     },
///     input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
///         stage_key,
///         fencing_token: FencingToken::initial(),
///     }),
/// };
///
/// // Act
/// let mut future = port.invoke(IdempotencyStorePortParams { plan_params }, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match future.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("ready future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_send_sync::<dyn IIdempotencyStorePort>();
/// assert!(matches!(
///     outcome,
///     IdempotencyStoreOutput::StageLeaseRenewed(ref renewed)
///         if renewed.output_form
///             == IdempotencyStoreOutputForm::StageLeaseRenewed {
///                 namespace: namespace.clone(),
///                 scope_kind: IdempotencyScopeKind::StageExecution,
///             }
///             && renewed.stage_key == stage_key
///             && renewed.active_fencing_token == FencingToken::initial()
///             && renewed.renewed_at_unix_millis == 1_700_000_002_000
///             && renewed.lease_expires_at_unix_millis == 1_700_000_007_000
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IIdempotencyStorePort: Send + Sync {
    /// Executes one admitted store operation within the holder-scoped namespace declared on `params.plan_params`.
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a>;
}

/// Holder-scoped plan parameters passed to [`IIdempotencyStorePort::invoke`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyStorePortParams {
    /// Least-authority holder namespace, retention and lease timing policy, admitted tables, and admitted operations.
    pub plan_params: IdempotencyStorePlanParams,
}

/// Move-only invocation payload pairing an explicit pre-inspection [`IdempotencyStoreInputForm`] descriptor with [`IdempotencyStoreInput`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IdempotencyStorePayload {
    /// Closed operation input form descriptor checked during receipt acceptance ahead of payload inspection or single-use custody consumption.
    pub input_form: IdempotencyStoreInputForm,
    /// Move-only boundary operation request envelope.
    pub input: IdempotencyStoreInput,
}
