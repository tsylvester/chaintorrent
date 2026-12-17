//! Dynamically dispatchable [`IStoragePort`] trait, [`StoragePortParams`], move-only transaction invocation input
//! carriers, [`StorageInput`], [`StorageInvocationEnvelope`], [`StoragePayload`], [`StorageOutput`], and named return
//! and `Send` future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::declaration::{
    StorageCheckpointInvocationInputs, StorageCheckpointResponseProduct, StoragePlanParams,
    StorageTransactionRequestProduct, StorageTransactionResponseProduct,
};
use crate::error::{StorageError, StorageSingleUseInput, StorageUnconsumedInputs};

/// Per-call stage plan parameters passed across [`IStoragePort::invoke`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortParams {
    /// Validated transaction or store-root checkpoint stage plan fixed at DAG fold time.
    pub plan_params: StoragePlanParams,
}

/// Unvalidated boundary constructor parameters moved into [`StorageTransactionInvocationInputs::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StorageTransactionInvocationInputsConstructorParams {
    /// Canonical `V1`-prefixed transaction request boundary product.
    pub request: StorageTransactionRequestProduct,
    /// Unvalidated batch of move-only single-use inputs validated against [`crate::error::MAX_UNCONSUMED_SINGLE_USE_INPUTS`].
    pub attached_single_use_inputs: Vec<StorageSingleUseInput>,
}

/// Validated parts moved infallibly into [`StorageTransactionInvocationInputs::from_parts`] and extracted from [`StorageTransactionInvocationInputs::into_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StorageTransactionInvocationInputsParts {
    /// Canonical `V1`-prefixed transaction request boundary product.
    pub request: StorageTransactionRequestProduct,
    /// Bounded (`0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS`) move-only single-use inputs accompanying `request`.
    pub attached_single_use_inputs: StorageUnconsumedInputs,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) fresh transaction invocation bundle pairing
/// a [`StorageTransactionRequestProduct`] with bounded [`StorageUnconsumedInputs`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-ZERO-SINGLE-USE-INPUTS, BRANCH-TX-INVOCATION-INPUTS-FROM-PARTS, BRANCH-TX-INVOCATION-INPUTS-INSPECT-AND-INTO-PARTS
/// // Contract: StorageTransactionInvocationInputs::try_new admits empty single-use batches while from_parts infallibly binds validated request and single-use carriers for inspection and pre-custody StorageError recovery.
/// // Arrange: Jobs ReadSnapshot request product and a SingleUseStorageCheckpointTicket wrapped via StorageUnconsumedInputs::from_single_input.
/// // Act: construct empty inputs via try_new, construct single-input bundle via from_parts, inspect non-consuming accessors, destructure via into_parts, and transfer unconsumed inputs into StorageError::from_pre_custody_refusal.
/// // Assert: empty inputs report has_attached_single_use_inputs() == false and empty carrier and slice views; from_parts preserves tx_form across request() and into_parts(), reports has_attached_single_use_inputs() == true with 1 attached CheckpointTicket input, and transfers 1 unconsumed single-use item into StorageError.
/// use storage_port::declaration::{
///     STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView,
///     SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketConstructorParams,
///     StorageCheckpointForm, StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion,
///     StorageTableKeyView, StorageTableOperationView, StorageTableSchemaForm,
///     StorageTransactionFencingView, StorageTransactionForm,
///     StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
///     StorageTransactionRequestView,
/// };
/// use storage_port::error::{
///     PreCustodyRefusalStorageErrorParams, SingleStorageUnconsumedInputParams, StorageError,
///     StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageSingleUseInput,
///     StorageSingleUseInputKind, StorageUnconsumedInputs,
/// };
/// use storage_port::port::{
///     StorageTransactionInvocationInputs, StorageTransactionInvocationInputsConstructorParams,
///     StorageTransactionInvocationInputsParts,
/// };
///
/// // Arrange
/// let tx_form = StorageTransactionForm::ReadSnapshot {
///     table_schema: StorageTableSchemaForm::Jobs {
///         schema_version: StorageSchemaVersion::V1,
///     },
/// };
/// let request = StorageTransactionRequestProduct::try_new(
///     StorageTransactionRequestConstructorParams {
///         form: tx_form,
///         view: StorageTransactionRequestView {
///             fencing: StorageTransactionFencingView::ReadOnly,
///             operations: vec![StorageTableOperationView::GetByKey {
///                 key: StorageTableKeyView::Bytes64Key([0x11_u8; STORAGE_BYTES64_WIDTH]),
///             }],
///         },
///     },
/// )?;
/// let ticket = SingleUseStorageCheckpointTicket::try_new(
///     SingleUseStorageCheckpointTicketConstructorParams {
///         checkpoint_form: StorageCheckpointForm::PrepareMigration {
///             store_root: StorageRootIdentifier::JobStore,
///             source_version: StorageSchemaVersion::V1,
///             target_version: StorageSchemaVersion::V1,
///         },
///         view: SingleUseCheckpointTicketView {
///             presence_nonce: [0x22_u8; STORAGE_PRESENCE_NONCE_BYTES],
///             migration_target_commitment: [0x33_u8; STORAGE_BYTES64_WIDTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     },
/// )?;
///
/// // Act
/// let empty_inputs = StorageTransactionInvocationInputs::try_new(
///     StorageTransactionInvocationInputsConstructorParams {
///         request: request.clone(),
///         attached_single_use_inputs: Vec::new(),
///     },
/// )?;
/// let attached = StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
///     input: StorageSingleUseInput::CheckpointTicket(ticket),
/// });
/// let parts_inputs = StorageTransactionInvocationInputs::from_parts(
///     StorageTransactionInvocationInputsParts {
///         request,
///         attached_single_use_inputs: attached,
///     },
/// );
/// let inspected_form = parts_inputs.request().form();
/// let has_attached = parts_inputs.has_attached_single_use_inputs();
/// let attached_kind = parts_inputs.attached_single_use_inputs()[0].kind();
/// let attached_len = parts_inputs.attached_unconsumed_inputs().len();
/// let parts = parts_inputs.into_parts();
/// let refusal = StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
///     disposition: StoragePreCustodyDisposition::ValueRefusal,
///     detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
///         expected_slot: StorageInputSlot::TransactionRequestSlot,
///     },
///     context: None,
///     unconsumed_single_use_inputs: parts.attached_single_use_inputs,
/// });
///
/// // Assert
/// assert!(!empty_inputs.has_attached_single_use_inputs());
/// assert!(empty_inputs.attached_unconsumed_inputs().is_empty());
/// assert!(empty_inputs.attached_single_use_inputs().is_empty());
/// assert_eq!(inspected_form, tx_form);
/// assert!(has_attached);
/// assert_eq!(attached_kind, StorageSingleUseInputKind::CheckpointTicket);
/// assert_eq!(attached_len, 1);
/// assert_eq!(parts.request.form(), tx_form);
/// assert_eq!(refusal.into_unconsumed_single_use_inputs().len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StorageTransactionInvocationInputs {
    pub(super) request: StorageTransactionRequestProduct,
    pub(super) attached_single_use_inputs: StorageUnconsumedInputs,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`) boundary construction refusal returned by
/// [`StorageTransactionInvocationInputs::try_new`] when `attached_single_use_inputs` exceeds
/// [`crate::error::MAX_UNCONSUMED_SINGLE_USE_INPUTS`], preserving every rejected [`StorageSingleUseInput`] by move.
pub struct StorageTransactionInvocationInputsError {
    pub(super) actual_count: usize,
    pub(super) max_count: usize,
    pub(super) unconsumed_single_use_inputs: Vec<StorageSingleUseInput>,
}

/// Two-arm boundary construction return alias for [`StorageTransactionInvocationInputs::try_new`].
pub type StorageTransactionInvocationInputsReturn =
    Result<StorageTransactionInvocationInputs, StorageTransactionInvocationInputsError>;

/// Closed fresh boundary input sum unifying table transactions and store-root checkpoints across [`IStoragePort`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum StorageInput {
    /// Fresh table-scoped transaction request paired with bounded move-only single-use attachments.
    Transaction(StorageTransactionInvocationInputs),
    /// Fresh store-root checkpoint or schema-migration request paired with an optional single-use migration ticket.
    Checkpoint(StorageCheckpointInvocationInputs),
}

/// Closed stage invocation envelope separating fresh move-only inputs from key-only crash/lease resumptions.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum StorageInvocationEnvelope {
    /// Fresh invocation delivering a move-only [`StorageInput`] verified ahead of single-use custody commitment.
    Fresh(StorageInput),
    /// Key-only resumption or reconciliation by [`StageIdempotencyKey`] when single-use inputs are already in durable store custody.
    ResumeByKey,
}

/// Per-call execution payload pairing idempotency, lease-fencing, and payload-fingerprint metadata with [`StorageInvocationEnvelope`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StoragePayload {
    /// Deterministic stage or child execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Optional active monotonic lease fencing token (`Some` on lease-fenced writes, fenced checkpoints, and lease-fenced resumptions).
    pub fencing_token: Option<FencingToken>,
    /// Optional `64`-byte `KMAC256` payload fingerprint (`Some` when verifying idempotent retries against `KeyPayloadMismatch`).
    pub input_fingerprint: Option<InputFingerprint>,
    /// Fresh input bundle or payload-free `ResumeByKey` resumption envelope.
    pub envelope: StorageInvocationEnvelope,
}

/// Closed boundary output sum wrapping canonical `V1`-prefixed transaction and checkpoint response products.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageOutput {
    /// Canonical transaction response product (`SnapshotRecords` or `CommittedWriteReceipt`).
    Transaction(StorageTransactionResponseProduct),
    /// Canonical store-root checkpoint or schema-migration response product.
    Checkpoint(StorageCheckpointResponseProduct),
}

/// Direct two-arm `storage-port` call outcome returning [`StorageOutput`] or [`StorageError`] with zero return wrapper.
pub type StoragePortReturn = Result<StorageOutput, StorageError>;

/// Heap-allocated `Send` future returned by [`IStoragePort::invoke`], tying `'a` strictly to `&'a self`.
pub type StorageCallFuture<'a> = Pin<Box<dyn Future<Output = StoragePortReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable (`dyn`-compatible) port trait for crash-consistent embedded tables, transactions, and checkpoints.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SW-05, BRANCH-INVOCATION-ENVELOPE-AND-INPUT-INTO-UNCONSUMED-INPUTS
/// // Contract: IStoragePort dispatches Fresh SW-05 CiphertextIndex calls and ResumeByKey resumptions dynamically over &dyn IStoragePort and Box<dyn IStoragePort> while into_unconsumed_inputs extracts empty recovery on ResumeByKey.
/// // Arrange: dyn-dispatched ExampleStoragePort returning an empty SnapshotRecords receipt for a CtMerkle512_4kV1 CiphertextIndex ReadSnapshot plan and StageIdempotencyKey.
/// // Act: invoke &dyn IStoragePort with a Fresh(Transaction) payload, invoke Box<dyn IStoragePort> with a ResumeByKey payload, and extract ResumeByKey.into_unconsumed_inputs().
/// // Assert: both dynamic port calls resolve to StorageOutput::Transaction decoding to empty SnapshotRecords, CiphertextIndex reports CiphertextStore budget domain, and ResumeByKey yields 0 unconsumed inputs.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use storage_port::declaration::{
///     DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16,
///     StorageBudgetDomain, StoragePlanParams, StoragePlanParamsConstructorParams,
///     StorageSchemaVersion, StorageStageOperationPlan, StorageTableKeyView,
///     StorageTableOperationView, StorageTableSchemaForm, StorageTransactionFencingView,
///     StorageTransactionForm, StorageTransactionMode, StorageTransactionRequestConstructorParams,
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
/// struct ExampleStoragePort {
///     canned_response: StorageTransactionResponseProduct,
/// }
///
/// impl IStoragePort for ExampleStoragePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: StoragePortParams,
///         _payload: StoragePayload,
///     ) -> StorageCallFuture<'a> {
///         let response = self.canned_response.clone();
///         Box::pin(async move { Ok(StorageOutput::Transaction(response)) })
///     }
/// }
///
/// // Arrange
/// let ct_schema = StorageTableSchemaForm::CiphertextIndex {
///     schema_version: StorageSchemaVersion::V1,
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
/// };
/// let req_form = StorageTransactionForm::ReadSnapshot {
///     table_schema: ct_schema,
/// };
/// let res_form = StorageTransactionResultForm::from_request_form(req_form);
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let request = StorageTransactionRequestProduct::try_new(
///     StorageTransactionRequestConstructorParams {
///         form: req_form,
///         view: StorageTransactionRequestView {
///             fencing: StorageTransactionFencingView::ReadOnly,
///             operations: vec![StorageTableOperationView::GetByKey {
///                 key: StorageTableKeyView::CiphertextRoot(root),
///             }],
///         },
///     },
/// )?;
/// let response = StorageTransactionResponseProduct::try_new(
///     StorageTransactionResponseConstructorParams {
///         form: res_form,
///         view: StorageTransactionResponseView::SnapshotRecords {
///             records: Vec::new(),
///         },
///     },
/// )?;
/// let port_params = StoragePortParams {
///     plan_params: StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///         operation_plan: StorageStageOperationPlan::Transaction {
///             expected_table_schema: ct_schema,
///             required_mode: StorageTransactionMode::ReadOnlySnapshot,
///             requires_fencing_token: false,
///             max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
///         },
///     })?,
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let fresh_payload = StoragePayload {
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
/// let resume_payload = StoragePayload {
///     idempotency_key,
///     fencing_token: None,
///     input_fingerprint: None,
///     envelope: StorageInvocationEnvelope::ResumeByKey,
/// };
/// let concrete_port = ExampleStoragePort {
///     canned_response: response,
/// };
/// let borrowed_port: &dyn IStoragePort = &concrete_port;
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(fresh_result) = borrowed_port.invoke(port_params, fresh_payload).as_mut().poll(&mut cx) else {
///     return Err("ready future must resolve immediately".into());
/// };
/// let boxed_port: Box<dyn IStoragePort> = Box::new(concrete_port);
/// let Poll::Ready(resume_result) = boxed_port.invoke(port_params, resume_payload).as_mut().poll(&mut cx) else {
///     return Err("ready future must resolve immediately".into());
/// };
/// let resume_unconsumed = StorageInvocationEnvelope::ResumeByKey.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(ct_schema.budget_domain(), StorageBudgetDomain::CiphertextStore);
/// let StorageOutput::Transaction(fresh_tx_resp) = fresh_result? else {
///     return Err("expected transaction output".into());
/// };
/// let decoded = fresh_tx_resp.decode_receipt(DecodeStorageTransactionResponseParams {
///     accepted_form: res_form,
///     expected_request_form: Some(req_form),
/// })?;
/// assert_eq!(
///     decoded.view,
///     StorageTransactionResponseView::SnapshotRecords {
///         records: Vec::new(),
///     }
/// );
/// let StorageOutput::Transaction(resume_tx_resp) = resume_result? else {
///     return Err("expected transaction output on ResumeByKey".into());
/// };
/// let resume_decoded = resume_tx_resp.decode_receipt(DecodeStorageTransactionResponseParams {
///     accepted_form: res_form,
///     expected_request_form: Some(req_form),
/// })?;
/// assert_eq!(
///     resume_decoded.view,
///     StorageTransactionResponseView::SnapshotRecords {
///         records: Vec::new(),
///     }
/// );
/// assert!(resume_unconsumed.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IStoragePort: Send + Sync {
    /// Executes or resumes a stage transaction or store-root checkpoint under `params` and `payload`.
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a>;
}
