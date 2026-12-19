//! Collaborator registry, shared port handle, family call parameters, and named constructor and call aliases for [`super`].

use std::collections::BTreeMap;
#[cfg(test)]
use std::future::Future;
#[cfg(test)]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

use crate::acceptance::{StorageInputForms, StorageOperationDomain};
use crate::declaration::{
    StorageDeclaration, StorageIdentifier, StorageInputSlot, StoragePlanParams,
    StorageRootIdentifier, StorageTableSchemaForm,
};
use crate::error::StorageFailureScope;
#[cfg(test)]
use crate::port::StoragePortParams;
use crate::port::{IStoragePort, StorageCallFuture, StoragePayload, StoragePortReturn};

/// Shared dynamically dispatchable collaborator handle over [`IStoragePort`], used strictly for injected port instances in [`StorageCallDeps`].
pub type SharedStoragePort = Arc<dyn IStoragePort>;

/// Two-arm boundary construction outcome returned by [`StorageCallDeps::try_new`].
pub type StorageCallDepsTryNewReturn = Result<StorageCallDeps, StorageCallDepsError>;

/// Direct two-arm `storage-port` family call outcome returning [`crate::port::StorageOutput`] or [`crate::error::StorageError`] with zero return wrapper.
pub type StorageCallReturn = StoragePortReturn;

/// Higher-ranked function signature alias for [`super::call_storage`] and `mock_call_storage`.
pub type StorageCallFn =
    for<'a> fn(&'a StorageCallDeps, StorageCallParams, StoragePayload) -> StorageCallFuture<'a>;

#[cfg(test)]
pub(super) type RecordedPortInvocations = Arc<Mutex<Vec<StoragePortParams>>>;

#[cfg(test)]
pub(super) type BoxedSendTestFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) started_at: std::time::Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CallSpanMetadata {
    pub(super) operation_domain: StorageOperationDomain,
    pub(super) store_root: StorageRootIdentifier,
    pub(super) table_schema: Option<StorageTableSchemaForm>,
    pub(super) failure_scope: StorageFailureScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ResumeByKeyPlanProjection {
    pub(super) input_forms: StorageInputForms,
    pub(super) primary_plan_slot: StorageInputSlot,
    pub(super) failure_scope: StorageFailureScope,
    pub(super) mutates_state: bool,
}

/// Registered `storage-port` collaborator pairing pre-fold [`StorageDeclaration`] metadata with a post-fold [`SharedStoragePort`] handle.
#[derive(Clone)]
pub struct StorageRegisteredMember {
    /// Pre-fold static capability and holder-scoped store-root declaration for `port`.
    pub declaration: StorageDeclaration,
    /// Post-fold dynamically dispatchable `IStoragePort` collaborator handle.
    pub port: SharedStoragePort,
}

/// Constructor parameters moved into [`StorageCallDeps::try_new`].
#[derive(Clone, Debug)]
pub struct StorageCallDepsConstructorParams {
    /// Registered `storage-port` collaborators indexed strictly by `entry.declaration.member_id()`.
    pub members: Vec<StorageRegisteredMember>,
}

/// Closed construction refusal error returned by [`StorageCallDeps::try_new`] (`Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCallDepsError {
    /// Two [`StorageRegisteredMember`] entries claimed the same [`StorageIdentifier`].
    DuplicateMemberIdentifier {
        /// Colliding [`StorageIdentifier`] refused during [`StorageCallDeps::try_new`].
        identifier: StorageIdentifier,
    },
}

/// Deterministic [`BTreeMap`]-backed collaborator registry consumed by [`super::call_storage`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-CALL-DEPS-TRY-NEW-VALID-AND-INSPECT, BRANCH-CALL-DEPS-TRY-NEW-DUPLICATE-IDENTIFIER, BRANCH-CALL-DEPS-DIAGNOSTICS-AND-ERROR-SOURCE
/// // Contract: StorageCallDeps::try_new admits empty and distinct StorageIdentifier registries while refusing duplicate identifiers fail-closed and formatting opaque port markers.
/// // Arrange: an ExampleStoragePort wrapped in Arc<dyn IStoragePort> and a JobStore-scoped StorageDeclaration for StorageIdentifier::Redb.
/// // Act: construct empty StorageCallDeps, construct a single-member StorageCallDeps, format Debug, and attempt duplicate Redb registration.
/// // Assert: empty registry reports is_empty() == true, len() == 0, and member(Redb) == None; single-member registry reports is_empty() == false, len() == 1, member(Redb).is_some(), members().len() == 1, and opaque "<dyn IStoragePort>" Debug text; duplicate registration fails with DuplicateMemberIdentifier { identifier: Redb } whose Display contains "redb" and source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
/// use std::sync::Arc;
/// use storage_port::call::{
///     SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParams,
///     StorageCallDepsError, StorageRegisteredMember,
/// };
/// use storage_port::declaration::{
///     MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm, StorageCrashRepetitionBehavior,
///     StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
///     StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StorageRootIdentifier,
///     StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
/// };
/// use storage_port::error::{
///     EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
///     StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
/// };
/// use storage_port::port::{
///     IStoragePort, StorageCallFuture, StoragePayload, StoragePortParams,
/// };
///
/// struct ExampleStoragePort;
///
/// impl IStoragePort for ExampleStoragePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: StoragePortParams,
///         _payload: StoragePayload,
///     ) -> StorageCallFuture<'a> {
///         Box::pin(async move {
///             Err(StorageError::from_pre_custody_refusal(
///                 PreCustodyRefusalStorageErrorParams {
///                     disposition: StoragePreCustodyDisposition::ValueRefusal,
///                     detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
///                         identifier: StorageIdentifier::Redb,
///                     },
///                     context: None,
///                     unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
///                         EmptyStorageUnconsumedInputsParams,
///                     ),
///                 },
///             ))
///         })
///     }
/// }
///
/// // Arrange
/// let jobs_schema = StorageTableSchemaForm::Jobs {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let declaration = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
///     member_id: StorageIdentifier::Redb,
///     scoped_store_roots: BTreeSet::from([StorageRootIdentifier::JobStore]),
///     accepted_table_schemas: BTreeSet::from([jobs_schema]),
///     accepted_transaction_forms: BTreeSet::from([StorageTransactionForm::ReadSnapshot {
///         table_schema: jobs_schema,
///     }]),
///     accepted_checkpoint_forms: BTreeSet::from([StorageCheckpointForm::CreateCheckpoint {
///         store_root: StorageRootIdentifier::JobStore,
///         schema_version: StorageSchemaVersion::V1,
///     }]),
///     min_retained_schema_version: StorageSchemaVersion::V1,
///     max_supported_schema_version: StorageSchemaVersion::V1,
///     max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
///     cross_slot_relations: BTreeSet::from([
///         StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
///         StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
///     ]),
///     inner_backing: StorageInnerBackingKind::ScopedFilesystem,
///     performs_irreversible_effect: true,
///     finality_mode: Some(StorageFinalityMode::Compensable),
///     crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let port: SharedStoragePort = Arc::new(ExampleStoragePort);
/// let entry = StorageRegisteredMember { declaration, port };
///
/// // Act
/// let empty_deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
///     members: Vec::new(),
/// })?;
/// let populated_deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
///     members: vec![entry.clone()],
/// })?;
/// let debug_text = format!("{populated_deps:?}");
/// let duplicate_result = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
///     members: vec![entry.clone(), entry],
/// });
///
/// // Assert
/// assert!(empty_deps.is_empty());
/// assert_eq!(empty_deps.len(), 0);
/// assert!(empty_deps.member(StorageIdentifier::Redb).is_none());
/// assert!(!populated_deps.is_empty());
/// assert_eq!(populated_deps.len(), 1);
/// assert!(populated_deps.member(StorageIdentifier::Redb).is_some());
/// assert_eq!(populated_deps.members().len(), 1);
/// assert!(debug_text.contains("<dyn IStoragePort>"));
/// let dup_err = duplicate_result.expect_err("duplicate Redb registration must fail closed");
/// assert_eq!(
///     dup_err,
///     StorageCallDepsError::DuplicateMemberIdentifier {
///         identifier: StorageIdentifier::Redb,
///     }
/// );
/// assert!(dup_err.to_string().contains("redb"));
/// assert!(dup_err.source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct StorageCallDeps {
    pub(super) members: BTreeMap<StorageIdentifier, StorageRegisteredMember>,
}

/// Per-call member selection and fold-admitted stage plan parameters passed to [`super::call_storage`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-CALL-PORT-SUCCESS
/// // Contract: call_storage resolves params.identifier in StorageCallDeps, validates on-receipt form acceptance, and returns StorageOutput directly.
/// // Arrange: an ExampleStoragePort registered under StorageIdentifier::Redb returning a Jobs SnapshotRecords response product.
/// // Act: invoke call_storage with a Fresh(Transaction) ReadSnapshot payload.
/// // Assert: resolves to Ok(StorageOutput::Transaction) whose decoded SnapshotRecords view is empty.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use storage_port::call::{
///     SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParams, StorageCallParams,
///     StorageRegisteredMember, call_storage,
/// };
/// use storage_port::declaration::{
///     DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16,
///     STORAGE_BYTES64_WIDTH, StorageCheckpointForm, StorageCrashRepetitionBehavior,
///     StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
///     StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StoragePlanParams,
///     StoragePlanParamsConstructorParams, StorageRootIdentifier, StorageSchemaVersion,
///     StorageStageOperationPlan, StorageTableKeyView, StorageTableOperationView,
///     StorageTableSchemaForm, StorageTransactionFencingView, StorageTransactionForm,
///     StorageTransactionMode, StorageTransactionRequestConstructorParams,
///     StorageTransactionRequestProduct, StorageTransactionRequestView,
///     StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
///     StorageTransactionResponseView, StorageTransactionResultForm,
/// };
/// use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
/// use storage_port::port::{
///     IStoragePort, StorageCallFuture, StorageInput, StorageInvocationEnvelope, StorageOutput,
///     StoragePayload, StoragePortParams, StorageTransactionInvocationInputs,
///     StorageTransactionInvocationInputsParts,
/// };
///
/// struct ReadySnapshotPort {
///     response: StorageTransactionResponseProduct,
/// }
///
/// impl IStoragePort for ReadySnapshotPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: StoragePortParams,
///         _payload: StoragePayload,
///     ) -> StorageCallFuture<'a> {
///         let response = self.response.clone();
///         Box::pin(async move { Ok(StorageOutput::Transaction(response)) })
///     }
/// }
///
/// // Arrange
/// let jobs_schema = StorageTableSchemaForm::Jobs {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let req_form = StorageTransactionForm::ReadSnapshot {
///     table_schema: jobs_schema,
/// };
/// let res_form = StorageTransactionResultForm::from_request_form(req_form);
/// let declaration = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
///     member_id: StorageIdentifier::Redb,
///     scoped_store_roots: BTreeSet::from([StorageRootIdentifier::JobStore]),
///     accepted_table_schemas: BTreeSet::from([jobs_schema]),
///     accepted_transaction_forms: BTreeSet::from([req_form]),
///     accepted_checkpoint_forms: BTreeSet::from([StorageCheckpointForm::CreateCheckpoint {
///         store_root: StorageRootIdentifier::JobStore,
///         schema_version: StorageSchemaVersion::V1,
///     }]),
///     min_retained_schema_version: StorageSchemaVersion::V1,
///     max_supported_schema_version: StorageSchemaVersion::V1,
///     max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
///     cross_slot_relations: BTreeSet::from([
///         StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
///         StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
///     ]),
///     inner_backing: StorageInnerBackingKind::ScopedFilesystem,
///     performs_irreversible_effect: true,
///     finality_mode: Some(StorageFinalityMode::Compensable),
///     crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
///     can_raise_post_admission_refusal: true,
///     refusal_can_follow_own_effect: false,
/// })?;
/// let response = StorageTransactionResponseProduct::try_new(
///     StorageTransactionResponseConstructorParams {
///         form: res_form,
///         view: StorageTransactionResponseView::SnapshotRecords {
///             records: Vec::new(),
///         },
///     },
/// )?;
/// let port: SharedStoragePort = Arc::new(ReadySnapshotPort { response });
/// let deps = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
///     members: vec![StorageRegisteredMember { declaration, port }],
/// })?;
/// let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: StorageStageOperationPlan::Transaction {
///         expected_table_schema: jobs_schema,
///         required_mode: StorageTransactionMode::ReadOnlySnapshot,
///         requires_fencing_token: false,
///         max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
///     },
/// })?;
/// let request = StorageTransactionRequestProduct::try_new(
///     StorageTransactionRequestConstructorParams {
///         form: req_form,
///         view: StorageTransactionRequestView {
///             fencing: StorageTransactionFencingView::ReadOnly,
///             operations: vec![StorageTableOperationView::GetByKey {
///                 key: StorageTableKeyView::Bytes64Key([0x19_u8; STORAGE_BYTES64_WIDTH]),
///             }],
///         },
///     },
/// )?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = StoragePayload {
///     idempotency_key,
///     fencing_token: None,
///     input_fingerprint: None,
///     envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
///         StorageTransactionInvocationInputs::from_parts(
///             StorageTransactionInvocationInputsParts {
///                 request,
///                 attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
///                     EmptyStorageUnconsumedInputsParams,
///                 ),
///             },
///         ),
///     )),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut fut = call_storage(
///     &deps,
///     StorageCallParams {
///         identifier: StorageIdentifier::Redb,
///         plan_params,
///     },
///     payload,
/// );
/// let Poll::Ready(result) = fut.as_mut().poll(&mut cx) else {
///     return Err("in-memory call_storage future must resolve immediately".into());
/// };
///
/// // Assert
/// let StorageOutput::Transaction(product) = result? else {
///     return Err("expected StorageOutput::Transaction".into());
/// };
/// let decoded = product.decode_receipt(DecodeStorageTransactionResponseParams {
///     accepted_form: res_form,
///     expected_request_form: Some(req_form),
/// })?;
/// assert_eq!(
///     decoded.view,
///     StorageTransactionResponseView::SnapshotRecords {
///         records: Vec::new(),
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageCallParams {
    /// Selected `storage-port` member identifier resolved inside [`StorageCallDeps`].
    pub identifier: StorageIdentifier,
    /// Validated transaction or store-root checkpoint stage plan fixed at DAG fold time.
    pub plan_params: StoragePlanParams,
}
