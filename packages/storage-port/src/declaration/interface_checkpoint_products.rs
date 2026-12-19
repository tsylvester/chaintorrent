//! Move-only single-use migration ticket, checkpoint request/response boundary product wrappers, invocation input
//! bundle, and internal codec return aliases for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseWrapper, SingleUseWrapperError,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdentityError, EntitlementId, IntervalIndex, ParameterSetDigest,
    PrincipalId, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError, MerkleRoot};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorsError};

use super::interface::{
    STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, StorageDeclarationDomain,
    StorageHoldingKind,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTableSchemaForm,
};
use super::interface_products::{
    HeldSidecarBindingView, StorageKeyedRecordEntryView, StorageTableKeyView,
    StorageTableOperationView, StorageTableRecordView, StorageTransactionFencingView,
};

/// Decoded typed view for [`SingleUseStorageCheckpointTicket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseCheckpointTicketView {
    /// Non-zero `32`-byte interactive operator/device presence-confirmation nonce.
    pub presence_nonce: [u8; STORAGE_PRESENCE_NONCE_BYTES],
    /// Non-zero `64`-byte target schema-migration commitment digest.
    pub migration_target_commitment: [u8; STORAGE_BYTES64_WIDTH],
    /// Ticket issuance Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
    pub issued_at_unix_millis: u64,
}

/// Form-encoder input parameters for [`SingleUseStorageCheckpointTicket::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseStorageCheckpointTicketConstructorParams {
    /// Migration [`StorageCheckpointForm`] (`PrepareMigration` or `CommitMigration`).
    pub checkpoint_form: StorageCheckpointForm,
    /// Typed migration-ticket view encoded into [`SingleUseWrapper`] custody.
    pub view: SingleUseCheckpointTicketView,
}

/// Receipt-decoder conformance parameters for [`SingleUseStorageCheckpointTicket::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeSingleUseStorageCheckpointTicketParams {
    /// Expected migration [`StorageCheckpointForm`] accepted by the consumer.
    pub accepted_form: StorageCheckpointForm,
}

/// Two-arm form-encoder return type for [`SingleUseStorageCheckpointTicket::try_new`].
pub type SingleUseStorageCheckpointTicketTryNewReturn =
    Result<SingleUseStorageCheckpointTicket, StorageDeclarationError>;

/// Two-arm borrow-only receipt-decoder return type for [`SingleUseStorageCheckpointTicket::decode_receipt`].
pub type DecodeSingleUseStorageCheckpointTicketReturn =
    Result<SingleUseCheckpointTicketView, StorageDeclarationError>;

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) single-use schema-migration ticket wrapping [`SingleUseWrapper`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SINGLE-USE-TICKET-ENCODE-VALID, BRANCH-SINGLE-USE-TICKET-DECODE-VALID, BRANCH-SINGLE-USE-TICKET-COMMIT-SUCCESS
/// // Contract: SingleUseStorageCheckpointTicket wraps a 109-byte migration ticket in move-only custody, supports borrow-only decode_receipt, and consumes once via commit.
/// // Arrange: PrepareMigration checkpoint form and non-zero SingleUseCheckpointTicketView.
/// // Act: construct SingleUseStorageCheckpointTicket, borrow-decode via decode_receipt, and consume via commit(DurableStoreCustody).
/// // Assert: borrowed view matches input view and commit returns DurableStoreCustody receipt with matching checkpoint_form and ticket_view.
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use storage_port::declaration::{
///     DecodeSingleUseStorageCheckpointTicketParams, STORAGE_BYTES64_WIDTH,
///     STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView,
///     SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketConstructorParams,
///     StorageCheckpointForm, StorageDeclarationError, StorageRootIdentifier,
///     StorageSchemaVersion,
/// };
///
/// // Arrange
/// let checkpoint_form = StorageCheckpointForm::PrepareMigration {
///     store_root: StorageRootIdentifier::JobStore,
///     source_version: StorageSchemaVersion::V1,
///     target_version: StorageSchemaVersion::V1,
/// };
/// let expected_view = SingleUseCheckpointTicketView {
///     presence_nonce: [0x31_u8; STORAGE_PRESENCE_NONCE_BYTES],
///     migration_target_commitment: [0x62_u8; STORAGE_BYTES64_WIDTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// };
/// let ticket = SingleUseStorageCheckpointTicket::try_new(
///     SingleUseStorageCheckpointTicketConstructorParams {
///         checkpoint_form,
///         view: expected_view,
///     },
/// )?;
///
/// // Act
/// let inspected = ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
///     accepted_form: checkpoint_form,
/// })?;
/// let outcome = ticket
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::DurableStoreCustody,
///     })
///     .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(inspected, expected_view);
/// assert_eq!(outcome.commit_receipt.commit_mode, SingleUseCommitMode::DurableStoreCustody);
/// assert_eq!(outcome.checkpoint_form, checkpoint_form);
/// assert_eq!(outcome.ticket_view, expected_view);
/// # Ok::<(), StorageDeclarationError>(())
/// ```
pub struct SingleUseStorageCheckpointTicket {
    pub(super) checkpoint_form: StorageCheckpointForm,
    pub(super) wrapper: SingleUseWrapper,
}

/// Secret-free consumption receipt paired with decoded ticket metadata returned by [`SingleUseStorageCheckpointTicket::commit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseStorageCheckpointTicketCommitOutcome {
    /// Consumption receipt emitted by [`SingleUseWrapper::commit`].
    pub commit_receipt: SingleUseCommitReceipt,
    /// Admitted migration [`StorageCheckpointForm`].
    pub checkpoint_form: StorageCheckpointForm,
    /// Validated [`SingleUseCheckpointTicketView`] recorded at consumption.
    pub ticket_view: SingleUseCheckpointTicketView,
}

pub(super) struct SingleUseCheckpointTicketCommitErrorState {
    pub(super) reason: StorageDeclarationError,
    pub(super) unconsumed: SingleUseStorageCheckpointTicket,
}

/// Move-only pre-effect commit refusal preserving the unconsumed [`SingleUseStorageCheckpointTicket`] by move.
pub struct SingleUseStorageCheckpointTicketCommitError {
    pub(super) inner: Box<SingleUseCheckpointTicketCommitErrorState>,
}

/// Two-arm consuming transition return type for [`SingleUseStorageCheckpointTicket::commit`].
pub type SingleUseStorageCheckpointTicketCommitReturn = Result<
    SingleUseStorageCheckpointTicketCommitOutcome,
    SingleUseStorageCheckpointTicketCommitError,
>;

/// Decoded typed view for [`StorageCheckpointRequestProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageCheckpointRequestView {
    /// Deterministic stage or child idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Optional monotonic lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Secret-safe `64`-byte `KMAC256` payload fingerprint.
    pub input_fingerprint: InputFingerprint,
    /// Non-zero `64`-byte checkpoint identifier digest.
    pub checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    /// Checkpoint request Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
    pub requested_at_unix_millis: u64,
    /// Non-empty ordered set of table schemas (`1..=MAX_CHECKPOINT_TABLE_SCHEMAS`) matching `source_or_active_version`.
    pub table_schemas: BTreeSet<StorageTableSchemaForm>,
}

/// Form-encoder input parameters for [`StorageCheckpointRequestProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageCheckpointRequestConstructorParams {
    /// Closed checkpoint-request form descriptor.
    pub form: StorageCheckpointForm,
    /// Typed checkpoint-request view matching `form`.
    pub view: StorageCheckpointRequestView,
}

/// Receipt-decoder conformance parameters for [`StorageCheckpointRequestProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointRequestParams {
    /// Expected closed checkpoint-request form descriptor accepted by the consumer.
    pub accepted_form: StorageCheckpointForm,
}

/// Success return carrying the validated [`StorageCheckpointRequestView`] decoded from [`StorageCheckpointRequestProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointRequestSuccessReturn {
    /// Decoded typed checkpoint-request view matching `accepted_form`.
    pub view: StorageCheckpointRequestView,
}

/// Two-arm form-encoder return type for [`StorageCheckpointRequestProduct::try_new`].
pub type StorageCheckpointRequestTryNewReturn =
    Result<StorageCheckpointRequestProduct, StorageDeclarationError>;

/// Two-arm receipt-decoder return type for [`StorageCheckpointRequestProduct::decode_receipt`].
pub type DecodeStorageCheckpointRequestReturn =
    Result<DecodeStorageCheckpointRequestSuccessReturn, StorageDeclarationError>;

/// Owned boundary product wrapper pairing a [`StorageCheckpointForm`] with a private `V1`-prefixed canonical byte frame.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageCheckpointRequestProduct {
    pub(super) form: StorageCheckpointForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Non-consuming validated views projected by [`StorageCheckpointInvocationInputs::validate_for_form`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedCheckpointInvocationView {
    /// Validated checkpoint-request view.
    pub request_view: StorageCheckpointRequestView,
    /// Validated migration-ticket view when `accepted_form.requires_single_use_ticket()` is `true`.
    pub ticket_view: Option<SingleUseCheckpointTicketView>,
}

/// Two-arm borrow-only validation return type for [`StorageCheckpointInvocationInputs::validate_for_form`].
pub type ValidateCheckpointInvocationReturn =
    Result<ValidatedCheckpointInvocationView, StorageDeclarationError>;

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) checkpoint stage invocation bundle pairing a request product with an optional single-use migration ticket.
pub struct StorageCheckpointInvocationInputs {
    /// Checkpoint or schema-migration request product.
    pub request: StorageCheckpointRequestProduct,
    /// Single-use migration ticket (`Some` on `PrepareMigration` and `CommitMigration`, `None` otherwise).
    pub migration_ticket: Option<SingleUseStorageCheckpointTicket>,
}

/// Decoded typed view for [`StorageCheckpointResponseProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageCheckpointResponseView {
    /// Non-zero `64`-byte checkpoint identifier digest.
    pub checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    /// Checkpoint completion Unix timestamp in milliseconds (`>= MIN_STORAGE_UNIX_MILLIS`).
    pub completed_at_unix_millis: u64,
    /// Optional authoritative lease fencing token under which the checkpoint settled.
    pub authoritative_fencing_token: Option<FencingToken>,
    /// Count of table schemas verified or migrated (`1..=MAX_CHECKPOINT_TABLE_SCHEMAS`).
    pub verified_table_count: u16,
    /// Non-zero `64`-byte post-operation store-root state commitment digest.
    pub state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
}

/// Form-encoder input parameters for [`StorageCheckpointResponseProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageCheckpointResponseConstructorParams {
    /// Closed checkpoint-response form descriptor.
    pub form: StorageCheckpointResultForm,
    /// Typed checkpoint-response view matching `form`.
    pub view: StorageCheckpointResponseView,
}

/// Receipt-decoder conformance parameters for [`StorageCheckpointResponseProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointResponseParams {
    /// Expected closed checkpoint-response form descriptor accepted by the consumer.
    pub accepted_form: StorageCheckpointResultForm,
    /// Optional originating checkpoint-request form verified against `StorageCheckpointResultForm::from_request_form`.
    pub expected_request_form: Option<StorageCheckpointForm>,
}

/// Success return carrying the validated [`StorageCheckpointResponseView`] decoded from [`StorageCheckpointResponseProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointResponseSuccessReturn {
    /// Decoded typed checkpoint-response view matching `accepted_form`.
    pub view: StorageCheckpointResponseView,
}

/// Two-arm form-encoder return type for [`StorageCheckpointResponseProduct::try_new`].
pub type StorageCheckpointResponseTryNewReturn =
    Result<StorageCheckpointResponseProduct, StorageDeclarationError>;

/// Two-arm receipt-decoder return type for [`StorageCheckpointResponseProduct::decode_receipt`].
pub type DecodeStorageCheckpointResponseReturn =
    Result<DecodeStorageCheckpointResponseSuccessReturn, StorageDeclarationError>;

/// Owned boundary product wrapper pairing a [`StorageCheckpointResultForm`] with a private `V1`-prefixed canonical byte frame.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StorageCheckpointResponseProduct {
    pub(super) form: StorageCheckpointResultForm,
    pub(super) canonical_bytes: Vec<u8>,
}

pub(super) type InternalFrameReaderReturn<'a> =
    Result<super::wire_reader::FrameReader<'a>, StorageDeclarationError>;
pub(super) type InternalSliceReturn<'a> = Result<&'a [u8], StorageDeclarationError>;
pub(super) type InternalFixedArrayReturn<const N: usize> = Result<[u8; N], StorageDeclarationError>;
pub(super) type InternalStringReturn = Result<String, StorageDeclarationError>;
pub(super) type InternalOptionalStringReturn = Result<Option<String>, StorageDeclarationError>;
pub(super) type InternalStageKeyReturn = Result<StageIdempotencyKey, StorageDeclarationError>;
pub(super) type InternalOptionalStageKeyReturn =
    Result<Option<StageIdempotencyKey>, StorageDeclarationError>;
pub(super) type InternalFencingTokenReturn = Result<FencingToken, StorageDeclarationError>;
pub(super) type InternalOptionalFencingTokenReturn =
    Result<Option<FencingToken>, StorageDeclarationError>;
pub(super) type InternalInputFingerprintReturn = Result<InputFingerprint, StorageDeclarationError>;
pub(super) type InternalMerkleRootReturn = Result<MerkleRoot, StorageDeclarationError>;
pub(super) type InternalDeploymentIdReturn = Result<DeploymentId, StorageDeclarationError>;
pub(super) type InternalOptionalDeploymentIdReturn =
    Result<Option<DeploymentId>, StorageDeclarationError>;
pub(super) type InternalParameterSetDigestReturn =
    Result<ParameterSetDigest, StorageDeclarationError>;
pub(super) type InternalPrincipalIdReturn = Result<PrincipalId, StorageDeclarationError>;
pub(super) type InternalOptionalPrincipalIdReturn =
    Result<Option<PrincipalId>, StorageDeclarationError>;
pub(super) type InternalEntitlementIdReturn = Result<EntitlementId, StorageDeclarationError>;
pub(super) type InternalIntervalIndexReturn = Result<IntervalIndex, StorageDeclarationError>;
pub(super) type InternalOptionalSettlementTierReturn =
    Result<Option<SettlementTierIdentifier>, StorageDeclarationError>;
pub(super) type InternalOptionalHoldingKindReturn =
    Result<Option<StorageHoldingKind>, StorageDeclarationError>;
pub(super) type InternalSwarmLocatorFormReturn =
    Result<protocol_products::swarm_locators::SwarmLocatorForm, StorageDeclarationError>;
pub(super) type InternalSwarmTargetViewReturn =
    Result<protocol_products::swarm_locators::SwarmLocatorTargetView, StorageDeclarationError>;
pub(super) type InternalSwarmPayloadViewReturn =
    Result<protocol_products::swarm_locators::SwarmLocatorPayloadView, StorageDeclarationError>;
pub(super) type InternalSwarmLocatorReturn = Result<SwarmLocatorProduct, StorageDeclarationError>;
pub(super) type InternalSidecarBindingReturn =
    Result<HeldSidecarBindingView, StorageDeclarationError>;
pub(super) type InternalKeyViewReturn = Result<StorageTableKeyView, StorageDeclarationError>;
pub(super) type InternalRecordViewReturn = Result<StorageTableRecordView, StorageDeclarationError>;
pub(super) type InternalOptionalRecordViewReturn =
    Result<Option<StorageTableRecordView>, StorageDeclarationError>;
pub(super) type InternalOperationViewReturn =
    Result<StorageTableOperationView, StorageDeclarationError>;
pub(super) type InternalKeyedEntryViewReturn =
    Result<StorageKeyedRecordEntryView, StorageDeclarationError>;
pub(super) type InternalFencingViewReturn =
    Result<StorageTransactionFencingView, StorageDeclarationError>;

/// Uniquely owned thread-safe secret-free error surface for [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageDeclarationError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] error surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] error surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`boundary_wrappers::idempotency_primitives`] error surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`protocol_products::deployment_identity`] error surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::merkle_commitment`] error surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`protocol_products::swarm_locators`] error surfaced unchanged.
    SwarmLocators(SwarmLocatorsError),
    /// Canonical product encoding buffer was empty and lacked the leading [`super::StorageEncodingVersion`] wire byte.
    EmptyCanonicalEncoding,
    /// Leading encoding-version wire byte matched no retained [`super::StorageEncodingVersion`] variant.
    UnsupportedEncodingVersion {
        /// Rejected leading `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Encoded product frame exceeded its declared maximum byte ceiling.
    EncodedPayloadExceedsMaximum {
        /// Actual byte length of the rejected payload.
        actual_bytes: usize,
        /// Maximum permitted byte length for the product wrapper.
        max_bytes: usize,
    },
    /// Binary product frame was truncated, carried trailing bytes, or had mismatched wire tags.
    MalformedCanonicalFrame,
    /// Canonical `V1`-prefixed re-encoding of the decoded view differed from the stored wire bytes.
    NonCanonicalReencoding,
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain rejecting `unrecognized_name`.
        domain: StorageDeclarationDomain,
        /// Rejected boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed domain rejecting `wire_code`.
        domain: StorageDeclarationDomain,
        /// Rejected `u8` wire code.
        wire_code: u8,
    },
    /// Caller `context` slice supplied to `keyed_digest` exceeded [`super::MAX_STORAGE_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual byte length of `context`.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length ([`super::MAX_STORAGE_DIGEST_CONTEXT_BYTES`]).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while sizing a `KMAC256` transcript.
    DigestTranscriptLengthOverflow {
        /// Caller context byte count.
        context_bytes: usize,
        /// Canonical product encoding byte count.
        encoding_bytes: usize,
    },
    /// Product wrapper form descriptor disagreed with `accepted_form` or typed view arm.
    FormDescriptorMismatch,
    /// Output product form disagreed with `from_request_form(expected_request_form)`.
    OutputFormInheritanceMismatch,
    /// Transaction fencing header arm disagreed with the [`super::StorageTransactionForm`] fencing mode.
    FencingModeMismatch,
    /// Mutating record operation appeared inside a `ReadSnapshot` transaction.
    MutationInReadOnlySnapshot,
    /// Transaction request contained zero operations.
    EmptyTransactionOperations,
    /// Transaction request operation count exceeded [`super::MAX_TRANSACTION_OPERATIONS`].
    TransactionOperationsExceedMaximum {
        /// Actual operation count supplied.
        actual_count: usize,
        /// Maximum permitted operations per transaction ([`super::MAX_TRANSACTION_OPERATIONS`]).
        max_count: usize,
    },
    /// `RangeScan` had `max_records` outside `1..=MAX_SNAPSHOT_RETURNED_RECORDS` or inverted key bounds.
    InvalidRangeScanBounds,
    /// Table key variant or commitment scheme disagreed with the target [`super::StorageTableSchemaForm`].
    KeyDoesNotMatchTableSchema,
    /// Table record variant, schema version, or table-specific optional field disagreed with [`super::StorageTableSchemaForm`].
    RecordDoesNotMatchTableSchema,
    /// Canonical `64`-byte key, integrity digest, commitment, or slot digest was all zeros.
    AllZeroBytes64Value,
    /// Unix millisecond timestamp was `0`, below [`super::MIN_STORAGE_UNIX_MILLIS`].
    ZeroUnixMillisTimestamp,
    /// Stored CAS tarball or ciphertext byte length was `0` or exceeded [`super::MAX_STORED_OBJECT_BYTES`].
    ObjectByteLengthExceedsMaximum {
        /// Rejected object byte length.
        actual_bytes: u64,
        /// Maximum permitted object byte length ([`super::MAX_STORED_OBJECT_BYTES`]).
        max_bytes: u64,
    },
    /// Metadata row `canonical_data_bytes` length lay outside `1..=MAX_TABLE_RECORD_VALUE_BYTES`.
    RecordPayloadLengthOutOfBounds {
        /// Actual payload byte length.
        actual_bytes: usize,
        /// Maximum permitted metadata payload byte length ([`super::MAX_TABLE_RECORD_VALUE_BYTES`]).
        max_bytes: usize,
    },
    /// `CasIndex` key carried a [`CommitmentSchemeId`] other than [`CommitmentSchemeId::CtMerkle512_4kV1`] (`SW-05`).
    CasIndexRequiresCtMerkle512 {
        /// Rejected non-`CtMerkle512_4kV1` commitment scheme.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// `CiphertextIndex` entry carried `0` or more than [`super::MAX_LOCATORS_PER_CIPHERTEXT`] swarm locators (`SW-05`).
    InvalidCiphertextLocatorCount {
        /// Actual locator count supplied.
        actual_count: usize,
        /// Maximum permitted locators per ciphertext ([`super::MAX_LOCATORS_PER_CIPHERTEXT`]).
        max_count: usize,
    },
    /// `CiphertextIndex` locator duplicated another locator or disagreed with `(scheme_id, locator_kind, ciphertext_root)`.
    DuplicateOrMismatchedCiphertextLocator,
    /// `CiphertextIndex` entry carried more than [`super::MAX_HELD_SIDECARS_PER_CIPHERTEXT`] sidecar bindings.
    HeldSidecarsExceedMaximum {
        /// Actual sidecar binding count supplied.
        actual_count: usize,
        /// Maximum permitted sidecar bindings per ciphertext ([`super::MAX_HELD_SIDECARS_PER_CIPHERTEXT`]).
        max_count: usize,
    },
    /// `CiphertextIndex` sidecar binding duplicated `parameter_set_digest` or disagreed with `scheme_id`.
    DuplicateOrMismatchedSidecarBinding,
    /// `SnapshotRecords` entries were not ordered strictly ascending by `canonical_sort_bytes()`.
    NonAscendingSnapshotRecordKeys,
    /// `SnapshotRecords` entry count exceeded [`super::MAX_SNAPSHOT_RETURNED_RECORDS`].
    SnapshotRecordCountExceedsMaximum {
        /// Actual snapshot record count supplied.
        actual_count: usize,
        /// Maximum permitted snapshot records ([`super::MAX_SNAPSHOT_RETURNED_RECORDS`]).
        max_count: usize,
    },
    /// `CommittedWrite` receipt violated applied count, fencing presence, or `CiphertextIndex`-only retention invariants.
    InvalidCommittedWriteReceipt,
    /// Non-migration [`super::StorageCheckpointForm`] attempted to construct or decode a [`super::SingleUseStorageCheckpointTicket`].
    CheckpointFormDisallowsSingleUseTicket,
    /// Migration [`super::StorageCheckpointForm`] lacked its required [`super::SingleUseStorageCheckpointTicket`].
    MissingRequiredMigrationTicket,
    /// Non-migration [`super::StorageCheckpointForm`] carried an unexpected [`super::SingleUseStorageCheckpointTicket`].
    UnexpectedMigrationTicket,
    /// [`super::SingleUseCheckpointTicketView::presence_nonce`] was all zeros.
    AllZeroPresenceNonce,
    /// Checkpoint request `table_schemas` set was empty, exceeded [`super::MAX_CHECKPOINT_TABLE_SCHEMAS`], or disagreed on schema version.
    InvalidCheckpointTableSchemaList,
    /// Checkpoint response `verified_table_count` lay outside `1..=MAX_CHECKPOINT_TABLE_SCHEMAS`.
    InvalidCheckpointResponseReceipt,
    /// [`super::StorageDeclaration::try_new`] or [`super::StoragePlanParams::try_new`] violated scope, retention, batch, relation, or finality invariants.
    InvalidStorageDeclaration,
}
