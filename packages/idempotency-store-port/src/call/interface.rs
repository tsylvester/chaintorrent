//! Public family-call collaborator, map, return, `Send` future, and function-pointer aliases alongside production `deps`, `params`, execution-context, and `payload` structs for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
};
use crate::error::IdempotencyStoreError;
use crate::port::{IIdempotencyStorePort, IdempotencyStoreOutput, IdempotencyStorePayload};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreContractKind,
    IdempotencyStoreContractReport, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractRunnerParams, IdempotencyStoreContractRunnerPayload,
    IdempotencyStoreContractRunnerReturn, IdempotencyStoreContractViolation,
    IdempotencyStoreOutputConformanceCheck, PrepareRegisteredMemberParams,
    PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn, RunIdempotencyStoreContractFn,
    SharedIdempotencyStoreContractSubjectFactory,
};

/// Shared dynamically dispatchable [`IIdempotencyStorePort`] handle stored inside [`IdempotencyStoreRegisteredMember`].
pub type SharedIdempotencyStorePort = Arc<dyn IIdempotencyStorePort>;

/// Deterministic ordered member map keying constructed [`IdempotencyStoreRegisteredMember`] entries by [`IdempotencyStoreIdentifier`].
pub type IdempotencyStoreMemberMap =
    BTreeMap<IdempotencyStoreIdentifier, IdempotencyStoreRegisteredMember>;

/// Direct two-arm family-call return yielding [`IdempotencyStoreOutput`] or concrete-independent [`IdempotencyStoreError`].
pub type IdempotencyStoreFamilyReturn = Result<IdempotencyStoreOutput, IdempotencyStoreError>;

/// Heap-allocated sendable future returned by [`super::call_idempotency_store`].
pub type IdempotencyStoreFamilyCallFuture<'a> =
    Pin<Box<dyn Future<Output = IdempotencyStoreFamilyReturn> + Send + 'a>>;

/// Standalone family-call function pointer signature implemented by [`super::call_idempotency_store`].
pub type CallIdempotencyStoreFn = for<'a> fn(
    &'a IdempotencyStoreCallDeps,
    IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload,
) -> IdempotencyStoreFamilyCallFuture<'a>;

/// Constructed durable idempotency-store adapter member paired with its capability and bound [`IdempotencyStoreDeclaration`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-DEBUG-METADATA-AND-FORM-DESCRIPTORS-ONLY
/// // Contract: IdempotencyStoreRegisteredMember formats declaration metadata alone via Debug without requiring Debug on dyn IIdempotencyStorePort or exposing adapter state.
/// // Arrange: a non-Debug IIdempotencyStorePort implementer holding a private sentinel string and a validated Redb IdempotencyStoreDeclaration.
/// // Act: wrap the member in IdempotencyStoreRegisteredMember and format it via std::fmt::Debug.
/// // Assert: the formatted Debug text includes "IdempotencyStoreRegisteredMember" and "Redb" while omitting the private adapter sentinel string.
/// use std::collections::BTreeSet;
/// use std::sync::Arc;
///
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use idempotency_store_port::call::IdempotencyStoreRegisteredMember;
/// use idempotency_store_port::declaration::{
///     IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
///     IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, LeaseDurationBounds, LeaseDurationBoundsConstructorParams,
///     MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS,
///     MIN_RETENTION_DURATION_MILLIS, RetentionBounds, RetentionBoundsConstructorParams,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
///     IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
/// };
/// use idempotency_store_port::port::{
///     IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
///     IdempotencyStorePortParams,
/// };
///
/// struct OpaqueAdapter {
///     private_sentinel: &'static str,
/// }
///
/// impl IIdempotencyStorePort for OpaqueAdapter {
///     fn invoke<'a>(
///         &'a self,
///         _params: IdempotencyStorePortParams,
///         payload: IdempotencyStorePayload,
///     ) -> IdempotencyStoreCallFuture<'a> {
///         let _ = self.private_sentinel;
///         let op = payload.input_form.operation_kind();
///         Box::pin(std::future::ready(Err(
///             IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
///                 disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
///                 operation_kind: op,
///                 member_identifier: Some(IdempotencyStoreIdentifier::Redb),
///                 refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
///                     identifier: IdempotencyStoreIdentifier::Redb,
///                 },
///                 unconsumed_single_use_slots: Vec::new(),
///             }),
///         )))
///     }
/// }
///
/// // Arrange
/// let declaration = IdempotencyStoreDeclaration::try_new(
///     IdempotencyStoreDeclarationConstructorParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         supported_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
///         supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
///         supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         lease_duration_bounds: LeaseDurationBounds::try_new(
///             LeaseDurationBoundsConstructorParams {
///                 min_millis: MIN_LEASE_DURATION_MILLIS,
///                 max_millis: MAX_LEASE_DURATION_MILLIS,
///             },
///         )?,
///         retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
///             min_millis: MIN_RETENTION_DURATION_MILLIS,
///             max_millis: MAX_RETENTION_DURATION_MILLIS,
///         })?,
///         max_fingerprint_slots: 8,
///         max_single_use_custody_slots: 8,
///         max_saga_compensable_stages: 16,
///         max_scan_batch_records: 128,
///         enforces_at_rest_secret_encryption: true,
///         can_raise_post_admission_failure: true,
///     },
/// )?;
/// let member = IdempotencyStoreRegisteredMember {
///     declaration,
///     port: Arc::new(OpaqueAdapter {
///         private_sentinel: "ADAPTER_PRIVATE_SENTINEL_7F9E",
///     }),
/// };
///
/// // Act
/// let rendered = format!("{member:?}");
///
/// // Assert
/// assert!(rendered.contains("IdempotencyStoreRegisteredMember"));
/// assert!(rendered.contains("Redb"));
/// assert!(!rendered.contains("ADAPTER_PRIVATE_SENTINEL_7F9E"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct IdempotencyStoreRegisteredMember {
    /// Selected store member's capability, table, operation, version, timing, and slot bound declaration.
    pub declaration: IdempotencyStoreDeclaration,
    /// Shared dynamically dispatchable [`IIdempotencyStorePort`] handle.
    pub port: SharedIdempotencyStorePort,
}

/// Collaborator dependency map for [`super::call_idempotency_store`] holding solely registered [`IIdempotencyStorePort`] members keyed by [`IdempotencyStoreIdentifier`].
#[derive(Clone, Debug)]
pub struct IdempotencyStoreCallDeps {
    /// Ordered map of constructed idempotency-store members keyed by [`IdempotencyStoreIdentifier`].
    pub members: IdempotencyStoreMemberMap,
}

/// Admitted plan parameters for [`super::call_idempotency_store`] selecting an [`IdempotencyStoreIdentifier`] and holder [`IdempotencyStorePlanParams`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// // Contract: IdempotencyStoreCallParams and IdempotencyCallExecutionContext maintain deterministic total ordering under Ord and BTreeSet.
/// // Arrange: two IdempotencyStoreCallParams differing in namespace ("stage.alpha" vs "stage.zeta") and two IdempotencyCallExecutionContext values differing in call_started_at_unix_millis.
/// // Act: insert both pairs in reverse order into BTreeSet instances.
/// // Assert: BTreeSet iteration yields "stage.alpha" before "stage.zeta" and earlier call_started_at_unix_millis before later.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContext, IdempotencyStoreCallParams,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
///
/// // Arrange
/// let timing_policy = RetentionAndLeasePolicy::try_new(
///     RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     },
/// )?;
/// let make_params = |ns: &str| -> Result<IdempotencyStoreCallParams, Box<dyn std::error::Error>> {
///     Ok(IdempotencyStoreCallParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///             namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///                 namespace: ns.to_owned(),
///             })?,
///             timing_policy,
///             primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///             additional_tables: BTreeSet::new(),
///             primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
///             additional_operations: BTreeSet::new(),
///         }),
///     })
/// };
/// let alpha = make_params("stage.alpha")?;
/// let zeta = make_params("stage.zeta")?;
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let ctx_early = IdempotencyCallExecutionContext {
///     run_key,
///     call_started_at_unix_millis: 1_700_000_000_100,
/// };
/// let ctx_late = IdempotencyCallExecutionContext {
///     run_key,
///     call_started_at_unix_millis: 1_700_000_000_900,
/// };
///
/// // Act
/// let ordered_params: Vec<_> = BTreeSet::from([zeta.clone(), alpha.clone()])
///     .into_iter()
///     .collect();
/// let ordered_ctx: Vec<_> = BTreeSet::from([ctx_late, ctx_early]).into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered_params, vec![alpha, zeta]);
/// assert_eq!(ordered_ctx, vec![ctx_early, ctx_late]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreCallParams {
    /// Selected durable idempotency-store member identifier.
    pub identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority namespace, timing policy, admitted tables, and admitted operations.
    pub plan_params: IdempotencyStorePlanParams,
}

/// Per-call execution context supplying span attribution and caller-issued clock start timestamp without reading operating-system clocks directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyCallExecutionContext {
    /// Enclosing run or stage [`StageIdempotencyKey`] supplying span `run_key` attribution across all eight operations.
    pub run_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub call_started_at_unix_millis: u64,
}

/// Move-only invocation payload for [`super::call_idempotency_store`] pairing [`IdempotencyCallExecutionContext`], [`IdempotencyStoreOperationSlotForms`], and [`IdempotencyStorePayload`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IdempotencyStoreCallPayload {
    /// Enclosing run key and caller clock start timestamp.
    pub execution_context: IdempotencyCallExecutionContext,
    /// Per-operation slot form descriptors and optional cross-slot protocol relation constraints.
    pub operation_slots: IdempotencyStoreOperationSlotForms,
    /// Move-only store operation input form and boundary request envelope.
    pub store_payload: IdempotencyStorePayload,
}

pub(super) type InternalEnvelopeValidationReturn =
    Result<(), crate::error::OperationScopedReceiptSlot>;
