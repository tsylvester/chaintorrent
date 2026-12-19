//! Typed table keys, data-only record views, keyed-digest parameters, and transaction boundary product wrappers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    STORAGE_BYTES64_WIDTH, StorageDeclarationError, StorageHoldingKind, StorageSchemaVersion,
};
use super::interface_forms::{StorageTransactionForm, StorageTransactionResultForm};

pub use super::interface_checkpoint_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeSingleUseStorageCheckpointTicketReturn,
    DecodeStorageCheckpointRequestParams, DecodeStorageCheckpointRequestReturn,
    DecodeStorageCheckpointRequestSuccessReturn, DecodeStorageCheckpointResponseParams,
    DecodeStorageCheckpointResponseReturn, DecodeStorageCheckpointResponseSuccessReturn,
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketCommitError, SingleUseStorageCheckpointTicketCommitOutcome,
    SingleUseStorageCheckpointTicketCommitReturn,
    SingleUseStorageCheckpointTicketConstructorParams,
    SingleUseStorageCheckpointTicketTryNewReturn, StorageCheckpointInvocationInputs,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
    StorageCheckpointRequestTryNewReturn, StorageCheckpointRequestView,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseTryNewReturn, StorageCheckpointResponseView,
    ValidateCheckpointInvocationReturn, ValidatedCheckpointInvocationView,
};
pub(super) use super::interface_checkpoint_products::{
    InternalDeploymentIdReturn, InternalEntitlementIdReturn, InternalFencingTokenReturn,
    InternalFencingViewReturn, InternalFixedArrayReturn, InternalFrameReaderReturn,
    InternalInputFingerprintReturn, InternalIntervalIndexReturn, InternalKeyViewReturn,
    InternalKeyedEntryViewReturn, InternalMerkleRootReturn, InternalOperationViewReturn,
    InternalOptionalDeploymentIdReturn, InternalOptionalFencingTokenReturn,
    InternalOptionalHoldingKindReturn, InternalOptionalPrincipalIdReturn,
    InternalOptionalRecordViewReturn, InternalOptionalSettlementTierReturn,
    InternalOptionalStageKeyReturn, InternalOptionalStringReturn, InternalParameterSetDigestReturn,
    InternalPrincipalIdReturn, InternalRecordViewReturn, InternalSidecarBindingReturn,
    InternalSliceReturn, InternalStageKeyReturn, InternalStringReturn,
    InternalSwarmLocatorFormReturn, InternalSwarmLocatorReturn, InternalSwarmPayloadViewReturn,
    InternalSwarmTargetViewReturn, SingleUseCheckpointTicketCommitErrorState,
};

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting parameters shared across all five storage boundary products.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct StorageProductKeyedDigestParams<'a> {
    /// Zeroize-on-drop [`SecretWrapper`] delegating `KMAC256` evaluation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_STORAGE_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest outcome returned by `<Product>::keyed_digest`.
pub type StorageProductKeyedDigestReturn = Result<KeyedDigest, StorageDeclarationError>;

/// Closed typed table key view matched against [`super::StorageTableSchemaForm`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StorageTableKeyView {
    /// `MerkleRoot` key for `CiphertextIndex` matching the table schema's `CommitmentSchemeId`.
    CiphertextRoot(MerkleRoot),
    /// `MerkleRoot` key for `CasIndex` enforcing [`protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1`].
    CasAssetRoot(MerkleRoot),
    /// `EntitlementId` key for `Entitlements` matching the table schema's `EntitlementIdFormDescriptor`.
    Entitlement(EntitlementId),
    /// Non-zero `64`-byte canonical key for `Jobs`, `Resolutions`, `Requests`, `Independence`, `StateViews`, `Settings`, `Health`, and `ConsentTrace`.
    Bytes64Key([u8; STORAGE_BYTES64_WIDTH]),
}

/// Two-arm return type for [`StorageTableKeyView::canonical_sort_bytes`].
pub type StorageCanonicalKeyBytesReturn = Result<Vec<u8>, StorageDeclarationError>;

/// Per-live-parameter-set sidecar commitment binding recorded on a [`CiphertextHoldingRecordView`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HeldSidecarBindingView {
    /// Live parameter-set digest identifying the sidecar header slot.
    pub parameter_set_digest: ParameterSetDigest,
    /// Authenticated `MerkleRoot` of the held sidecar object matching the ciphertext table's `CommitmentSchemeId`.
    pub sidecar_root: MerkleRoot,
}

/// Data-only `ciphertext_index` record view sharing one `MerkleRoot`-keyed ciphertext across multi-homed locators (`SW-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CiphertextHoldingRecordView {
    /// Closed `SW-05` retention classification (`Obligated` non-evictable vs `Voluntary` evictable).
    pub holding_kind: StorageHoldingKind,
    /// Stored ciphertext object byte length (`1..=MAX_STORED_OBJECT_BYTES`).
    pub ciphertext_byte_length: u64,
    /// Optional deployment identifier associated with the held ciphertext.
    pub deployment_id: Option<DeploymentId>,
    /// Distinct multi-homed swarm locators (`1..=MAX_LOCATORS_PER_CIPHERTEXT`) sharing this ciphertext copy.
    pub locators: Vec<SwarmLocatorProduct>,
    /// Distinct per-live-parameter-set sidecar bindings (`0..=MAX_HELD_SIDECARS_PER_CIPHERTEXT`).
    pub held_sidecars: Vec<HeldSidecarBindingView>,
}

/// Data-only `cas_index` record view separately budgeted under [`super::StorageBudgetDomain::PlaintextCas`] (`SW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CasIndexRecordView {
    /// Stored CAS tarball byte length (`1..=MAX_STORED_OBJECT_BYTES`).
    pub tarball_byte_length: u64,
    /// Non-zero `64`-byte tarball integrity digest.
    pub integrity_digest: [u8; STORAGE_BYTES64_WIDTH],
    /// Count of resolving projects referencing this CAS tarball.
    pub resolving_project_count: u32,
    /// Whether at least one live project pins this tarball against eviction.
    pub pinned_by_live_project: bool,
    /// Last-used Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
    pub last_used_unix_millis: u64,
}

/// Data-only `entitlements` record view storing opaque `custody-port` slot digests with zero raw secrets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntitlementStorageRecordView {
    /// Authenticated `64`-byte asset Merkle root.
    pub asset_root: MerkleRoot,
    /// Live parameter-set digest governing the entitlement envelope.
    pub parameter_set_digest: ParameterSetDigest,
    /// Validated entitlement interval index.
    pub interval_index: IntervalIndex,
    /// Non-zero `64`-byte encrypted envelope digest.
    pub envelope_digest: [u8; STORAGE_BYTES64_WIDTH],
    /// Non-zero `64`-byte opaque `custody-port` envelope slot digest.
    pub custody_envelope_slot_digest: [u8; STORAGE_BYTES64_WIDTH],
}

/// Data-only principal-scoped record view for `settings` and `consent_trace` tables.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PrincipalScopedMetadataRecordView {
    /// Additive persisted record schema version matching the table schema's `StorageSchemaVersion`.
    pub record_schema_version: StorageSchemaVersion,
    /// Optional acting principal validated against the table schema's `PrincipalIdFormDescriptor`.
    pub acting_principal: Option<PrincipalId>,
    /// Record creation/update Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
    pub recorded_at_unix_millis: u64,
    /// Bounded non-secret canonical record payload (`1..=MAX_TABLE_RECORD_VALUE_BYTES`).
    pub canonical_data_bytes: Vec<u8>,
}

/// Data-only transactional metadata record view for `jobs`, `resolutions`, `requests`, `independence`, `state_views`, and `health`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransactionalMetadataRecordView {
    /// Additive persisted record schema version matching the table schema's `StorageSchemaVersion`.
    pub record_schema_version: StorageSchemaVersion,
    /// Settlement finality tier (`Some` exclusively on `state_views`, `None` on all other metadata tables).
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Stage idempotency key (`Some` permitted exclusively on `jobs`, `None` on all other metadata tables).
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Record update Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
    pub updated_at_unix_millis: u64,
    /// Bounded non-secret canonical record payload (`1..=MAX_TABLE_RECORD_VALUE_BYTES`).
    pub canonical_data_bytes: Vec<u8>,
}

/// Closed data-only record view matched against [`super::StorageTableSchemaForm`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StorageTableRecordView {
    /// Multi-homed `ciphertext_index` holding record (`SW-05`).
    CiphertextHolding(Box<CiphertextHoldingRecordView>),
    /// Separately budgeted `cas_index` record (`SW-05`).
    CasIndex(Box<CasIndexRecordView>),
    /// Opaque-custody-referenced `entitlements` record.
    Entitlement(Box<EntitlementStorageRecordView>),
    /// Principal-scoped `settings` or `consent_trace` record.
    PrincipalScopedMetadata(Box<PrincipalScopedMetadataRecordView>),
    /// Transactional metadata record (`jobs`, `resolutions`, `requests`, `independence`, `state_views`, `health`).
    TransactionalMetadata(Box<TransactionalMetadataRecordView>),
}

/// Closed typed per-record operation inside a [`StorageTransactionRequestView`] batch.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StorageTableOperationView {
    /// Point lookup by canonical table key.
    GetByKey {
        /// Target key matching the transaction's `StorageTableSchemaForm`.
        key: StorageTableKeyView,
    },
    /// Bounded inclusive lexicographic range scan (`1..=MAX_SNAPSHOT_RETURNED_RECORDS`).
    RangeScan {
        /// Inclusive lower-bound key (`<= end_key_inclusive` under `canonical_sort_bytes`).
        start_key_inclusive: StorageTableKeyView,
        /// Inclusive upper-bound key (`>= start_key_inclusive` under `canonical_sort_bytes`).
        end_key_inclusive: StorageTableKeyView,
        /// Maximum returned records (`1..=MAX_SNAPSHOT_RETURNED_RECORDS`).
        max_records: u16,
    },
    /// Unconditional insert-or-replace record write.
    UpsertRecord {
        /// Target key matching the transaction's `StorageTableSchemaForm`.
        key: StorageTableKeyView,
        /// Replacement record matching the transaction's `StorageTableSchemaForm`.
        record: StorageTableRecordView,
    },
    /// Atomic compare-and-swap write conditioned on `expected_existing`.
    CompareAndSwapRecord {
        /// Target key matching the transaction's `StorageTableSchemaForm`.
        key: StorageTableKeyView,
        /// Expected current record (`None` requires key absence; `Some` requires exact record match).
        expected_existing: Option<StorageTableRecordView>,
        /// Replacement record written when `expected_existing` matches.
        replacement: StorageTableRecordView,
    },
    /// Point deletion by canonical table key.
    DeleteByKey {
        /// Target key matching the transaction's `StorageTableSchemaForm`.
        key: StorageTableKeyView,
    },
}

/// Key-record pair returned inside [`StorageTransactionResponseView::SnapshotRecords`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageKeyedRecordEntryView {
    /// Canonical table key ordered strictly ascending across snapshot entries.
    pub key: StorageTableKeyView,
    /// Typed data-only record view stored at `key`.
    pub record: StorageTableRecordView,
}

/// Closed idempotency and lease-fencing header carried by [`StorageTransactionRequestView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageTransactionFencingView {
    /// Read-only snapshot requiring zero mutation idempotency or fencing state.
    ReadOnly,
    /// Stage-idempotent unfenced atomic write (`AtomicWrite`).
    StageIdempotent {
        /// Deterministic stage or child idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Secret-safe `64`-byte `KMAC256` payload fingerprint.
        input_fingerprint: InputFingerprint,
    },
    /// Lease-fenced stage-idempotent atomic write (`LeaseFencedAtomicWrite`).
    LeaseFenced {
        /// Deterministic stage or child idempotency key.
        idempotency_key: StageIdempotencyKey,
        /// Active monotonic lease fencing token.
        fencing_token: FencingToken,
        /// Secret-safe `64`-byte `KMAC256` payload fingerprint.
        input_fingerprint: InputFingerprint,
    },
}

/// Decoded typed view for [`StorageTransactionRequestProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageTransactionRequestView {
    /// Fencing and idempotency header aligned with the request's [`StorageTransactionForm`].
    pub fencing: StorageTransactionFencingView,
    /// Non-empty bounded operation batch (`1..=MAX_TRANSACTION_OPERATIONS`).
    pub operations: Vec<StorageTableOperationView>,
}

/// Form-encoder input parameters for [`StorageTransactionRequestProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageTransactionRequestConstructorParams {
    /// Closed transaction-request form descriptor.
    pub form: StorageTransactionForm,
    /// Typed transaction-request view matching `form`.
    pub view: StorageTransactionRequestView,
}

/// Receipt-decoder conformance parameters for [`StorageTransactionRequestProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionRequestParams {
    /// Expected closed transaction-request form descriptor accepted by the consumer.
    pub accepted_form: StorageTransactionForm,
}

/// Success return carrying the validated [`StorageTransactionRequestView`] decoded from [`StorageTransactionRequestProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionRequestSuccessReturn {
    /// Decoded typed transaction-request view matching `accepted_form`.
    pub view: StorageTransactionRequestView,
}

/// Two-arm form-encoder return type for [`StorageTransactionRequestProduct::try_new`].
pub type StorageTransactionRequestTryNewReturn =
    Result<StorageTransactionRequestProduct, StorageDeclarationError>;

/// Two-arm receipt-decoder return type for [`StorageTransactionRequestProduct::decode_receipt`].
pub type DecodeStorageTransactionRequestReturn =
    Result<DecodeStorageTransactionRequestSuccessReturn, StorageDeclarationError>;

/// Owned boundary product wrapper pairing a [`StorageTransactionForm`] with a private `V1`-prefixed canonical byte frame.
///
/// # Examples
///
/// ```
/// // Covers: SW-05@v2, XA-03@v2, BRANCH-TX-REQUEST-ENCODE-VALID, BRANCH-TX-REQUEST-DECODE-VALID
/// // Contract: StorageTransactionRequestProduct canonically encodes and decodes a SW-05 CiphertextIndex snapshot lookup round-trip.
/// // Arrange: ReadSnapshot CiphertextIndex transaction request parameters over a CtMerkle512_4kV1 CiphertextRoot key.
/// // Act: construct StorageTransactionRequestProduct via try_new and validate via decode_receipt.
/// // Assert: product.form() matches the declared form and decode_receipt returns the exact StorageTransactionRequestView.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::SwarmLocatorKind;
/// use storage_port::declaration::{
///     DecodeStorageTransactionRequestParams, StorageDeclarationError, StorageSchemaVersion,
///     StorageTableKeyView, StorageTableOperationView, StorageTableSchemaForm,
///     StorageTransactionFencingView, StorageTransactionForm,
///     StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
///     StorageTransactionRequestView,
/// };
///
/// // Arrange
/// let root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(StorageDeclarationError::MerkleCommitment)?;
/// let form = StorageTransactionForm::ReadSnapshot {
///     table_schema: StorageTableSchemaForm::CiphertextIndex {
///         schema_version: StorageSchemaVersion::V1,
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///     },
/// };
/// let expected_view = StorageTransactionRequestView {
///     fencing: StorageTransactionFencingView::ReadOnly,
///     operations: vec![StorageTableOperationView::GetByKey {
///         key: StorageTableKeyView::CiphertextRoot(root),
///     }],
/// };
///
/// // Act
/// let product = StorageTransactionRequestProduct::try_new(
///     StorageTransactionRequestConstructorParams {
///         form,
///         view: expected_view.clone(),
///     },
/// )?;
/// let decoded = product.decode_receipt(DecodeStorageTransactionRequestParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(product.form(), form);
/// assert_eq!(decoded.view, expected_view);
/// # Ok::<(), StorageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageTransactionRequestProduct {
    pub(super) form: StorageTransactionForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Decoded typed view for [`StorageTransactionResponseProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StorageTransactionResponseView {
    /// Strictly ascending keyed records returned by a `ReadSnapshot` transaction (`0..=MAX_SNAPSHOT_RETURNED_RECORDS`).
    SnapshotRecords {
        /// Keyed records sorted strictly by `key.canonical_sort_bytes()`.
        records: Vec<StorageKeyedRecordEntryView>,
    },
    /// Commit receipt returned by an `AtomicWrite` or `LeaseFencedAtomicWrite` transaction.
    CommittedWrite {
        /// Count of atomic operations applied (`1..=MAX_TRANSACTION_OPERATIONS_U16`).
        applied_operation_count: u16,
        /// Commit completion Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
        committed_at_unix_millis: u64,
        /// Authoritative fencing token (`Some` iff `form.is_fenced()`).
        authoritative_fencing_token: Option<FencingToken>,
        /// Effective retained `SW-05` holding kind (`Some` permitted exclusively on `CiphertextIndex`).
        retained_holding_kind: Option<StorageHoldingKind>,
    },
}

/// Form-encoder input parameters for [`StorageTransactionResponseProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageTransactionResponseConstructorParams {
    /// Closed transaction-response form descriptor.
    pub form: StorageTransactionResultForm,
    /// Typed transaction-response view matching `form`.
    pub view: StorageTransactionResponseView,
}

/// Receipt-decoder conformance parameters for [`StorageTransactionResponseProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionResponseParams {
    /// Expected closed transaction-response form descriptor accepted by the consumer.
    pub accepted_form: StorageTransactionResultForm,
    /// Optional originating request form verified against `StorageTransactionResultForm::from_request_form`.
    pub expected_request_form: Option<StorageTransactionForm>,
}

/// Success return carrying the validated [`StorageTransactionResponseView`] decoded from [`StorageTransactionResponseProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionResponseSuccessReturn {
    /// Decoded typed transaction-response view matching `accepted_form`.
    pub view: StorageTransactionResponseView,
}

/// Two-arm form-encoder return type for [`StorageTransactionResponseProduct::try_new`].
pub type StorageTransactionResponseTryNewReturn =
    Result<StorageTransactionResponseProduct, StorageDeclarationError>;

/// Two-arm receipt-decoder return type for [`StorageTransactionResponseProduct::decode_receipt`].
pub type DecodeStorageTransactionResponseReturn =
    Result<DecodeStorageTransactionResponseSuccessReturn, StorageDeclarationError>;

/// Owned boundary product wrapper pairing a [`StorageTransactionResultForm`] with a private `V1`-prefixed canonical byte frame.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageTransactionResponseProduct {
    pub(super) form: StorageTransactionResultForm,
    pub(super) canonical_bytes: Vec<u8>,
}
