//! Concrete-independent failure dispositions, closed refusal details, validated failure context, move-only
//! single-use input recovery, and thread-safe [`StorageError`] surface for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeEnvelope, StageIdempotencyKey,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    StorageCheckpointForm, StorageIdentifier, StorageInputSlot, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

pub use super::interface_recovery::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    PostCustodyMemberStorageErrorParams, PreCustodyMemberStorageErrorParams,
    PreCustodyRefusalStorageErrorParams, SingleStorageUnconsumedInputParams, StorageError,
    StorageErrorCause, StorageErrorConstructionError, StorageErrorConstructionReason,
    StorageErrorConstructorParams, StorageErrorParts, StorageSingleUseInput,
    StorageSingleUseInputDescriptor, StorageUnconsumedInputs,
    StorageUnconsumedInputsConstructorParams, ZeroRecoveryRefusalStorageErrorParams,
};

/// Maximum unconsumed move-only single-use inputs carried by one [`StorageError`] (`16`, aligned with
/// [`crate::declaration::MAX_TRANSACTION_OPERATIONS`] and
/// [`boundary_wrappers::idempotency_primitives::MAX_SETTLED_OUTPUT_SLOTS`]).
pub const MAX_UNCONSUMED_SINGLE_USE_INPUTS: usize = 16;

/// Uniquely owned thread-safe opaque adapter member error stored inside [`StorageErrorCause::MemberSource`].
pub type BoxedStorageMemberError = Box<dyn Error + Send + Sync + 'static>;

/// Borrowed thread-safe opaque adapter member error projected by [`StorageError::member_source`].
pub type BorrowedStorageMemberError<'a> = &'a (dyn Error + Send + Sync + 'static);

/// Optional borrowed opaque adapter member error returned by [`StorageError::member_source`].
pub type OptionalBorrowedStorageMemberError<'a> = Option<BorrowedStorageMemberError<'a>>;

/// Optional borrowed standard error cause returned by [`std::error::Error::source`].
pub type OptionalStdErrorSource<'a> = Option<&'a (dyn Error + 'static)>;

/// Two-arm validation outcome returned by [`StorageFailureContext::try_new`].
pub type StorageFailureContextTryNewReturn =
    Result<StorageFailureContext, StorageErrorConstructionReason>;

/// Two-arm validation outcome returned by [`StorageUnconsumedInputs::try_new`].
pub type StorageUnconsumedInputsTryNewReturn =
    Result<StorageUnconsumedInputs, StorageErrorConstructionError>;

/// Two-arm validation outcome returned by [`StorageError::try_new`].
pub type StorageErrorTryNewReturn = Result<StorageError, StorageErrorConstructionError>;

/// Concrete-independent failure disposition governing retry, durable custody, and unconsumed single-use input recovery.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY, BRANCH-DISPOSITION-IN-FLIGHT-OR-SETTLED-CUSTODY
/// // Contract: StorageDisposition renders canonical snake-case spellings, classifies pre-custody vs post-custody dispositions via classify_custody, and round-trips through into_disposition.
/// // Arrange: ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// // Act: query name, Display, recovery/effect flags, classify_custody, and narrowed into_disposition mappings.
/// // Assert: spellings match canonical names, pre-custody variants narrow to PreCustody with (true, false), and post-custody variants narrow to PostCustody with (false, true).
/// use storage_port::error::{
///     StorageCustodyDisposition, StorageDisposition, StoragePostCustodyDisposition,
///     StoragePreCustodyDisposition,
/// };
///
/// // Arrange
/// let value_refusal = StorageDisposition::ValueRefusal;
/// let pre_effect = StorageDisposition::PreEffectFailure;
/// let settled = StorageDisposition::SettledPostEffectFailure;
/// let ambiguous = StorageDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let pre_flags = (
///     value_refusal.admits_unconsumed_single_use_recovery(),
///     value_refusal.effect_may_have_occurred(),
///     pre_effect.admits_unconsumed_single_use_recovery(),
///     pre_effect.effect_may_have_occurred(),
/// );
/// let post_flags = (
///     settled.admits_unconsumed_single_use_recovery(),
///     settled.effect_may_have_occurred(),
///     ambiguous.admits_unconsumed_single_use_recovery(),
///     ambiguous.effect_may_have_occurred(),
/// );
/// let value_custody = value_refusal.classify_custody();
/// let settled_custody = settled.classify_custody();
///
/// // Assert
/// assert_eq!(value_refusal.name(), "value_refusal");
/// assert_eq!(ambiguous.to_string(), "ambiguous_in_flight_failure");
/// assert_eq!(pre_flags, (true, false, true, false));
/// assert_eq!(post_flags, (false, true, false, true));
/// assert_eq!(
///     value_custody,
///     StorageCustodyDisposition::PreCustody(StoragePreCustodyDisposition::ValueRefusal)
/// );
/// assert_eq!(
///     StoragePreCustodyDisposition::PreEffectFailure.into_disposition(),
///     StorageDisposition::PreEffectFailure
/// );
/// assert_eq!(
///     settled_custody,
///     StorageCustodyDisposition::PostCustody(StoragePostCustodyDisposition::SettledPostEffectFailure)
/// );
/// assert_eq!(
///     StoragePostCustodyDisposition::AmbiguousInFlightFailure.into_disposition(),
///     StorageDisposition::AmbiguousInFlightFailure
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageDisposition {
    /// Payload, form, or domain refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled in durable custody (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Narrowed pre-custody failure disposition (`ValueRefusal` or `PreEffectFailure`) admitting unconsumed single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoragePreCustodyDisposition {
    /// Payload, form, or domain refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Narrowed post-custody failure disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) forbidding unconsumed single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoragePostCustodyDisposition {
    /// Observed failure after an effect settled in durable custody (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed partition sum returned by [`StorageDisposition::classify_custody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCustodyDisposition {
    /// Pre-custody disposition admitting unconsumed single-use input move recovery.
    PreCustody(StoragePreCustodyDisposition),
    /// In-flight or settled post-custody disposition forbidding single-use input recovery.
    PostCustody(StoragePostCustodyDisposition),
}

/// Closed identifier classifying all six family-level [`StorageRefusalDetail`] causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageRefusalKind {
    /// Received product wrapper form descriptor disagreed with the accepted input slot (`"receipt_form_refusal"`).
    ReceiptFormRefusal,
    /// Requested [`StorageIdentifier`] was absent from injected `deps` (`"unselected_identifier"`).
    UnselectedIdentifier,
    /// Settled failure observation replayed from durable idempotency custody (`"replayed_failure"`).
    ReplayedFailure,
    /// Retry arrived while an unsettled record holds a live [`FencingToken`] lease (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] was reused with a divergent `InputFingerprint` (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Duplicate claim arrived after a settled single-use output was already delivered and erased (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
}

/// Closed identifier classifying the three move-only [`StorageSingleUseInput`] recovery variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageSingleUseInputKind {
    /// Move-only [`crate::declaration::SingleUseStorageCheckpointTicket`] migration ticket (`"checkpoint_ticket"`).
    CheckpointTicket,
    /// Move-only [`protocol_products::deployment_identity::SingleUseDeploymentId`] deployment allocation (`"deployment_id"`).
    DeploymentId,
    /// Move-only [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] boundary product (`"boundary_wrapper"`).
    BoundaryWrapper,
}

/// Closed transaction-form selector pairing with [`StorageTableSchemaForm`] inside [`StorageFailureScope::CiphertextTransactionObject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageTransactionScopeKind {
    /// Non-mutating consistent read snapshot (`"read_snapshot"`).
    ReadSnapshot,
    /// Unfenced stage-idempotent atomic write batch (`"atomic_write"`).
    AtomicWrite,
    /// Lease-fenced stage-idempotent atomic write batch (`"lease_fenced_atomic_write"`).
    LeaseFencedAtomicWrite,
}

/// Closed family-level refusal detail where no live adapter member error exists.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-REFUSAL-KIND-FORBIDS-RECOVERY, BRANCH-REFUSAL-KIND-PERMITS-PRE-EFFECT-RECOVERY, BRANCH-REFUSAL-DETAIL-KIND-AND-SECRET-FREE-DISPLAY, BRANCH-REFUSAL-DETAIL-CLASSIFY-AND-WIDEN-RECOVERY
/// // Contract: StorageRefusalDetail projects onto StorageRefusalKind, partitions into recovery-permitting vs zero-recovery narrowed refusal details via classify_recovery, and formats secret-free Display text.
/// // Arrange: ReceiptFormRefusal on TransactionRequestSlot and ReplayedFailure carrying a data-only SettlementOutcomeEnvelope with marker bytes.
/// // Act: project kind(), evaluate forbids_unconsumed_single_use_recovery(), format Display text, and narrow/widen via classify_recovery and into_refusal_detail.
/// // Assert: ReceiptFormRefusal narrows to RecoveryPermitted and round-trips, ReplayedFailure narrows to ZeroRecovery and round-trips, and Display omits raw payload bytes.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyPrimitiveError, OutputSlotCustodyMode, SettledOutputSlot,
///     SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
///     SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
///     SettlementOutcomeRecordVersion,
/// };
/// use storage_port::declaration::StorageInputSlot;
/// use storage_port::error::{
///     StorageClassifiedRefusalDetail, StorageRecoverableRefusalDetail, StorageRefusalDetail,
///     StorageRefusalKind, StorageZeroRecoveryRefusalDetail,
/// };
///
/// // Arrange
/// let receipt_refusal = StorageRefusalDetail::ReceiptFormRefusal {
///     expected_slot: StorageInputSlot::TransactionRequestSlot,
/// };
/// let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
///     slot_index: 0,
///     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///     encoded_bytes: b"RAW_OUTCOME_SLOT_MARKER".to_vec(),
/// })?;
/// let outcome = SettlementOutcomeEnvelope::try_new(
///     SettlementOutcomeEnvelopeConstructorParams {
///         record_version: SettlementOutcomeRecordVersion::V1,
///         fencing_token: FencingToken::initial(),
///         settled_at_unix_millis: 1_700_000_000_000,
///         payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
///     },
/// )?;
/// let replayed = StorageRefusalDetail::ReplayedFailure {
///     outcome: outcome.clone(),
/// };
///
/// // Act
/// let receipt_kind = receipt_refusal.kind();
/// let replayed_kind = replayed.kind();
/// let receipt_text = receipt_refusal.to_string();
/// let replayed_text = replayed.to_string();
/// let classified_receipt = receipt_refusal.clone().classify_recovery();
/// let classified_replayed = replayed.clone().classify_recovery();
///
/// // Assert
/// assert_eq!(receipt_kind, StorageRefusalKind::ReceiptFormRefusal);
/// assert!(!receipt_kind.forbids_unconsumed_single_use_recovery());
/// assert_eq!(replayed_kind, StorageRefusalKind::ReplayedFailure);
/// assert!(replayed_kind.forbids_unconsumed_single_use_recovery());
/// assert!(receipt_text.contains("transaction_request_slot"));
/// assert!(replayed_text.contains("output_products"));
/// assert!(!replayed_text.contains("RAW_OUTCOME_SLOT_MARKER"));
/// assert_eq!(
///     classified_receipt,
///     StorageClassifiedRefusalDetail::RecoveryPermitted(
///         StorageRecoverableRefusalDetail::ReceiptFormRefusal {
///             expected_slot: StorageInputSlot::TransactionRequestSlot,
///         }
///     )
/// );
/// assert_eq!(
///     StorageZeroRecoveryRefusalDetail::ReplayedFailure { outcome }.into_refusal_detail(),
///     replayed
/// );
/// assert!(matches!(
///     classified_replayed,
///     StorageClassifiedRefusalDetail::ZeroRecovery(_)
/// ));
/// # Ok::<(), IdempotencyPrimitiveError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageRefusalDetail {
    /// Received product form descriptor failed acceptance or receipt decoding on `expected_slot`.
    ReceiptFormRefusal {
        /// Typed input slot whose form descriptor or receipt conformance failed.
        expected_slot: StorageInputSlot,
    },
    /// Requested storage member `identifier` was not selected in `deps`.
    UnselectedIdentifier {
        /// Unselected storage member identifier.
        identifier: StorageIdentifier,
    },
    /// Settled failure replayed from an additive-versioned data-only [`SettlementOutcomeEnvelope`].
    ReplayedFailure {
        /// Data-only settled outcome envelope carrying zero stored errors, error codes, or single-use wrappers.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Concurrent retry arrived while an unsettled record holds a live [`FencingToken`] lease.
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] was presented with a divergent `InputFingerprint`.
    KeyPayloadMismatch,
    /// Duplicate claim arrived for a settled key whose single-use output was already delivered once by move and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed family-level refusal detail permitting unconsumed single-use input recovery under a pre-custody disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageRecoverableRefusalDetail {
    /// Received product form descriptor failed acceptance or receipt decoding on `expected_slot`.
    ReceiptFormRefusal {
        /// Typed input slot whose form descriptor or receipt conformance failed.
        expected_slot: StorageInputSlot,
    },
    /// Requested storage member `identifier` was not selected in `deps`.
    UnselectedIdentifier {
        /// Unselected storage member identifier.
        identifier: StorageIdentifier,
    },
    /// Concurrent retry arrived while an unsettled record holds a live [`FencingToken`] lease.
    LiveLeaseConflict,
    /// Existing [`StageIdempotencyKey`] was presented with a divergent `InputFingerprint`.
    KeyPayloadMismatch,
}

/// Narrowed family-level refusal detail forbidding unconsumed single-use input recovery (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageZeroRecoveryRefusalDetail {
    /// Settled failure replayed from an additive-versioned data-only [`SettlementOutcomeEnvelope`].
    ReplayedFailure {
        /// Data-only settled outcome envelope carrying zero stored errors, error codes, or single-use wrappers.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Duplicate claim arrived for a settled key whose single-use output was already delivered once by move and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Closed partition sum returned by [`StorageRefusalDetail::classify_recovery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageClassifiedRefusalDetail {
    /// Refusal detail permitting unconsumed single-use input recovery under pre-custody dispositions.
    RecoveryPermitted(StorageRecoverableRefusalDetail),
    /// Refusal detail requiring zero unconsumed single-use inputs.
    ZeroRecovery(StorageZeroRecoveryRefusalDetail),
}

/// Closed selector identifying whether a failed storage operation targeted a transaction or store-root checkpoint form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageFailedOperationForm {
    /// Failed transactional read snapshot or atomic write batch under [`StorageTransactionForm`].
    Transaction(StorageTransactionForm),
    /// Failed store-root checkpoint or additive schema-migration step under [`StorageCheckpointForm`].
    Checkpoint(StorageCheckpointForm),
}

/// Closed coherent failure-scope sum guaranteeing `(store_root, table_schema, operation_form, target_object_root,
/// commitment_scheme_id, locator_kind)` invariants by construction inside [`StorageFailureContext::from_scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageFailureScope {
    /// No store-root, table-schema, operation-form, or object-root scope attached.
    Unscoped,
    /// Store-root-only scope.
    StoreRoot(StorageRootIdentifier),
    /// Table-schema scope projecting `(store_root, commitment_scheme_id, locator_kind)` from [`StorageTableSchemaForm`].
    TableSchema(StorageTableSchemaForm),
    /// Transaction scope projecting `(store_root, table_schema, commitment_scheme_id, locator_kind)` from [`StorageTransactionForm`].
    Transaction(StorageTransactionForm),
    /// Store-root checkpoint scope projecting `store_root` from [`StorageCheckpointForm`].
    Checkpoint(StorageCheckpointForm),
    /// Standalone content-addressed object-root scope fixing `commitment_scheme_id` to `target_object_root.scheme_id()`.
    ObjectRoot {
        /// Optional owning [`StorageRootIdentifier`].
        store_root: Option<StorageRootIdentifier>,
        /// Target content-addressed [`MerkleRoot`].
        target_object_root: MerkleRoot,
        /// Optional swarm [`SwarmLocatorKind`].
        locator_kind: Option<SwarmLocatorKind>,
    },
    /// Checkpoint-scoped object-root failure fixing `store_root` from `checkpoint_form` and `commitment_scheme_id` from `target_object_root`.
    CheckpointObjectRoot {
        /// Failed [`StorageCheckpointForm`].
        checkpoint_form: StorageCheckpointForm,
        /// Target content-addressed [`MerkleRoot`].
        target_object_root: MerkleRoot,
        /// Optional swarm [`SwarmLocatorKind`].
        locator_kind: Option<SwarmLocatorKind>,
    },
    /// Multi-homed `CiphertextIndex` table object scope fixing `scheme_id` from `target_object_root`.
    CiphertextTableObject {
        /// Persisted [`StorageSchemaVersion`] of the `CiphertextIndex` table.
        schema_version: StorageSchemaVersion,
        /// Transport-independent [`SwarmLocatorKind`] of the `CiphertextIndex` table.
        locator_kind: SwarmLocatorKind,
        /// Target ciphertext or sidecar [`MerkleRoot`].
        target_object_root: MerkleRoot,
    },
    /// Multi-homed `CiphertextIndex` transaction object scope fixing `scheme_id` from `target_object_root` and transaction form from `transaction_kind`.
    CiphertextTransactionObject {
        /// Persisted [`StorageSchemaVersion`] of the `CiphertextIndex` table.
        schema_version: StorageSchemaVersion,
        /// Transport-independent [`SwarmLocatorKind`] of the `CiphertextIndex` table.
        locator_kind: SwarmLocatorKind,
        /// Transaction-form selector combined with the derived `CiphertextIndex` table schema.
        transaction_kind: StorageTransactionScopeKind,
        /// Target ciphertext or sidecar [`MerkleRoot`].
        target_object_root: MerkleRoot,
    },
}

/// Typed infallible constructor parameters for [`StorageFailureContext::from_scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScopedStorageFailureContextParams {
    /// Closed coherent [`StorageFailureScope`] fixing store-root, table-schema, operation-form, and commitment metadata.
    pub scope: StorageFailureScope,
    /// Optional run- or stage-scoped [`StageIdempotencyKey`].
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional authoritative or presented [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
}

/// Constructor parameters validated by [`StorageFailureContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageFailureContextConstructorParams {
    /// Optional target [`StorageRootIdentifier`] store root.
    pub store_root: Option<StorageRootIdentifier>,
    /// Optional target [`StorageTableSchemaForm`] table schema.
    pub table_schema: Option<StorageTableSchemaForm>,
    /// Optional failed transaction or checkpoint [`StorageFailedOperationForm`].
    pub operation_form: Option<StorageFailedOperationForm>,
    /// Optional run- or stage-scoped [`StageIdempotencyKey`].
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional authoritative or presented [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional target CAS or ciphertext [`MerkleRoot`].
    pub target_object_root: Option<MerkleRoot>,
    /// Optional [`CommitmentSchemeId`] governing content-addressed index operations.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional [`SwarmLocatorKind`] governing multi-homed `CiphertextIndex` operations.
    pub locator_kind: Option<SwarmLocatorKind>,
}

/// Validated secret-free failure attribution metadata attached optionally to [`StorageError`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-FAILED-OPERATION-FORM-PROJECTIONS, BRANCH-FAILURE-CONTEXT-INFALLIBLE-FROM-SCOPE, BRANCH-FAILURE-CONTEXT-VALID-AND-PROJECTIONS
/// // Contract: StorageFailureContext::from_scope constructs coherent contexts infallibly from StorageFailureScope, and try_new validates cross-field coherence and derives effective projections.
/// // Arrange: StorageTransactionScopeKind::AtomicWrite over CasIndex V1 for try_new and StorageFailureScope::TableSchema(CasIndex) for infallible from_scope.
/// // Act: build a transaction form via into_transaction_form, project store_root and table_schema, and construct contexts via from_scope and try_new.
/// // Assert: projected root and schema equal (PlaintextCas, Some(CasIndex)), from_scope and try_new expose coherent accessors, and Display renders canonical spellings.
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use storage_port::declaration::{
///     StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
/// };
/// use storage_port::error::{
///     ScopedStorageFailureContextParams, StorageErrorConstructionReason,
///     StorageFailedOperationForm, StorageFailureContext,
///     StorageFailureContextConstructorParams, StorageFailureScope,
///     StorageTransactionScopeKind,
/// };
///
/// // Arrange
/// let cas_schema = StorageTableSchemaForm::CasIndex {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let tx_form = StorageTransactionScopeKind::AtomicWrite.into_transaction_form(cas_schema);
/// let op_form = StorageFailedOperationForm::Transaction(tx_form);
///
/// // Act
/// let projected = (op_form.store_root(), op_form.table_schema());
/// let scoped_context = StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
///     scope: StorageFailureScope::TableSchema(cas_schema),
///     stage_idempotency_key: None,
///     fencing_token: None,
/// });
/// let context = StorageFailureContext::try_new(StorageFailureContextConstructorParams {
///     store_root: None,
///     table_schema: None,
///     operation_form: Some(op_form),
///     stage_idempotency_key: None,
///     fencing_token: None,
///     target_object_root: None,
///     commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
///     locator_kind: None,
/// })?;
/// let rendered = context.to_string();
///
/// // Assert
/// assert_eq!(projected, (StorageRootIdentifier::PlaintextCas, Some(cas_schema)));
/// assert_eq!(scoped_context.store_root(), Some(StorageRootIdentifier::PlaintextCas));
/// assert_eq!(scoped_context.commitment_scheme_id(), Some(CommitmentSchemeId::CtMerkle512_4kV1));
/// assert_eq!(context.effective_store_root(), Some(StorageRootIdentifier::PlaintextCas));
/// assert_eq!(context.effective_table_schema(), Some(cas_schema));
/// assert!(rendered.contains("ct_merkle_512_4k_v1"));
/// # Ok::<(), StorageErrorConstructionReason>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageFailureContext {
    pub(super) store_root: Option<StorageRootIdentifier>,
    pub(super) table_schema: Option<StorageTableSchemaForm>,
    pub(super) operation_form: Option<StorageFailedOperationForm>,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) target_object_root: Option<MerkleRoot>,
    pub(super) commitment_scheme_id: Option<CommitmentSchemeId>,
    pub(super) locator_kind: Option<SwarmLocatorKind>,
}
