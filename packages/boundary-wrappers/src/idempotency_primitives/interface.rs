//! Public idempotency-key, fencing-token, input-fingerprint, settlement outcome-record, constant, and typed error surface for [`super`].

use crate::secret_wrapper::{KeyedDigest, SecretWrapper, SecretWrapperError};

/// Fixed byte length of [`StageIdempotencyKey`] correlation identifiers (`32`).
pub const CORRELATION_ID_BYTE_LENGTH: usize = 32;

/// Fixed byte length of [`StageIdempotencyKey`] stage or call identity digests (`64`).
pub const STAGE_IDENTITY_DIGEST_BYTE_LENGTH: usize = 64;

/// Minimum admitted clock-issued, service-observation, and settlement Unix timestamp in milliseconds (`1`).
pub const MIN_ISSUED_AT_UNIX_MILLIS: u64 = 1;

/// Domain-separation customization string `S` for `KMAC256` child idempotency-key derivation.
pub const CHILD_IDEMPOTENCY_CUSTOMIZATION: &[u8] = b"chaintorrent.idempotency.child.v1";

/// Maximum byte length of [`ChildIdempotencyKeyParams::child_identity_label`] (`256`).
pub const MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH: usize = 256;

/// Initial nonzero sequence value assigned by [`FencingToken::initial`] (`1`).
pub const INITIAL_FENCING_TOKEN_VALUE: u64 = 1;

/// Maximum byte length of [`CompositeInputFingerprintParams::public_input_bytes`] (`1_048_576`, 1 MiB).
pub const MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH: usize = 1_048_576;

/// Maximum count of pre-computed [`KeyedDigest`] items in [`CompositeInputFingerprintParams::secret_digests`] (`64`).
pub const MAX_FINGERPRINT_SECRET_DIGEST_COUNT: usize = 64;

/// Maximum byte length of [`SettledOutputSlotConstructorParams::encoded_bytes`] (`16_777_216`, 16 MiB).
pub const MAX_OUTCOME_PAYLOAD_BYTE_LENGTH: usize = 16_777_216;

/// Maximum byte length of [`ObservedServiceSettlementConstructorParams::observed_fact_bytes`] (`65_536`, 64 KiB).
pub const MAX_OBSERVED_FACT_BYTE_LENGTH: usize = 65_536;

/// Maximum number of [`SettledOutputSlot`] items in [`SettlementOutcomePayload::OutputProducts`] (`16`).
pub const MAX_SETTLED_OUTPUT_SLOTS: usize = 16;

/// Closed execution-scope identifier classifying idempotency records across saga runs, stages, inner calls, compensations, and finalizers.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-SCOPE-KIND-SPELLING, BRANCH-SCOPE-KIND-TAG, BRANCH-SCOPE-KIND-FROM-TAG-VALID
/// // Contract: IdempotencyScopeKind maps each closed variant to a canonical spelling and round-trips its nonzero framing tag.
/// // Arrange: IdempotencyScopeKind::StageExecution.
/// // Act: read name(), read tag(), and decode via IdempotencyScopeKind::from_tag.
/// // Assert: name equals "stage_execution", tag equals 2_u8, and from_tag(2_u8) returns Ok(StageExecution).
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyPrimitiveError, IdempotencyScopeKind,
/// };
///
/// // Arrange
/// let scope = IdempotencyScopeKind::StageExecution;
///
/// // Act
/// let spelling = scope.name();
/// let tag = scope.tag();
/// let decoded = IdempotencyScopeKind::from_tag(tag)?;
///
/// // Assert
/// assert_eq!(spelling, "stage_execution");
/// assert_eq!(tag, 2_u8);
/// assert_eq!(decoded, IdempotencyScopeKind::StageExecution);
/// Ok::<(), IdempotencyPrimitiveError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyScopeKind {
    /// Top-level saga run coordination scope.
    SagaRun,
    /// Primary DAG stage execution scope.
    StageExecution,
    /// Inner irreversible family call derived from an enclosing stage key.
    InnerFamilyCall,
    /// Reverse-topological saga compensation derived from an enclosing key.
    SagaCompensation,
    /// Post-refusal-window saga finalizer derived from an enclosing key.
    SagaFinalizer,
}

/// Constructor parameters for [`StageIdempotencyKey::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageIdempotencyKeyConstructorParams {
    /// Closed execution scope classified by [`IdempotencyScopeKind`].
    pub scope_kind: IdempotencyScopeKind,
    /// Non-zero `32`-byte correlation identifier shared across a run and its derived child keys.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Non-zero `64`-byte stage or derived child call identity digest.
    pub stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    /// Clock-issued Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub issued_at_unix_millis: u64,
}

/// Parameters consumed by [`StageIdempotencyKey::derive_child`] to derive a deterministic child key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChildIdempotencyKeyParams<'a> {
    /// Derived child execution scope (any [`IdempotencyScopeKind`] other than [`IdempotencyScopeKind::SagaRun`]).
    pub child_scope_kind: IdempotencyScopeKind,
    /// Non-empty child call, compensation, or finalizer label bounded to `1..=MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`.
    pub child_identity_label: &'a [u8],
    /// Child clock-issued Unix timestamp in milliseconds (`>= parent.issued_at_unix_millis()`).
    pub issued_at_unix_millis: u64,
}

/// Deterministic run- and stage-scoped idempotency key carrying scope classification, correlation identity, stage digest, and issue time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageIdempotencyKey {
    pub(super) scope_kind: IdempotencyScopeKind,
    pub(super) correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    pub(super) stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
    pub(super) issued_at_unix_millis: u64,
}

/// Closed grant-ordering classification comparing a presented [`FencingToken`] against the store's current active grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FencingTokenComparison {
    /// Presented token sequence is strictly less than the current active grant sequence.
    Superseded,
    /// Presented token sequence equals the current active grant sequence.
    Current,
    /// Presented token sequence exceeds the store's highest issued grant sequence.
    AheadOfGrant,
}

/// Constructor parameters for [`FencingToken::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingTokenConstructorParams {
    /// Nonzero monotonic grant sequence (`>= INITIAL_FENCING_TOKEN_VALUE`).
    pub sequence: u64,
}

/// Nonzero monotonic lease fencing token guarding in-flight renewals and settlement outcome writes.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-FENCING-TOKEN-INITIAL, BRANCH-FENCING-TOKEN-ADVANCE-SUCCESS, BRANCH-FENCING-TOKEN-VERIFY-ACTIVE, BRANCH-FENCING-TOKEN-VERIFY-SUPERSEDED, BRANCH-FENCING-TOKEN-SEQUENCE
/// // Contract: advancing a FencingToken supersedes prior lease holders and verify_active_grant refuses superseded tokens.
/// // Arrange: create an initial FencingToken and advance it once to represent a newer lease grant.
/// // Act: verify both the current grant and the superseded initial token against the newer grant, and read active_check.sequence().
/// // Assert: active_check.sequence() equals 2_u64 while stale_check fails with SupersededFencingToken.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyPrimitiveError,
/// };
///
/// // Arrange
/// let first_grant = FencingToken::initial();
/// let second_grant = first_grant.advance()?;
///
/// // Act
/// let active_check = second_grant.verify_active_grant(second_grant)?;
/// let stale_check = first_grant.verify_active_grant(second_grant);
///
/// // Assert
/// assert_eq!(active_check.sequence(), 2_u64);
/// assert_eq!(
///     stale_check,
///     Err(IdempotencyPrimitiveError::SupersededFencingToken {
///         presented: first_grant,
///         current_grant: second_grant,
///     })
/// );
/// Ok::<(), IdempotencyPrimitiveError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingToken {
    pub(super) sequence: u64,
}

/// Constructor parameters wrapping a pre-computed non-zero [`KeyedDigest`] into [`InputFingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputFingerprintConstructorParams {
    /// Non-zero `64`-byte `KMAC256` [`KeyedDigest`].
    pub digest: KeyedDigest,
}

/// Parameters deriving an [`InputFingerprint`] directly from a [`SecretWrapper`] without exposing raw secret bytes.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SecretInputFingerprintParams<'a> {
    /// Borrowed [`SecretWrapper`] whose private secret bytes are fingerprinted in place.
    pub secret: &'a SecretWrapper,
    /// Keying material for `KMAC256`, bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Non-empty domain customization string `S`, bounded to `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`.
    pub customization: &'a [u8],
    /// Optional public stage context bytes, bounded to `0..=MAX_DIGEST_CONTEXT_BYTE_LENGTH`.
    pub public_context: &'a [u8],
}

/// Parameters deriving a composite [`InputFingerprint`] across public non-secret bytes and pre-computed secret [`KeyedDigest`] slices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CompositeInputFingerprintParams<'a> {
    /// Keying material for `KMAC256`, bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Non-empty domain customization string `S`, bounded to `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`.
    pub customization: &'a [u8],
    /// Canonical public non-secret input encoding bytes, bounded to `0..=MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`.
    pub public_input_bytes: &'a [u8],
    /// Pre-computed secret [`KeyedDigest`] components, bounded to `0..=MAX_FINGERPRINT_SECRET_DIGEST_COUNT`.
    pub secret_digests: &'a [KeyedDigest],
}

/// Secret-safe `64`-byte keyed payload fingerprint detecting `KeyPayloadMismatch` across idempotent retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputFingerprint {
    pub(super) digest: KeyedDigest,
}

/// Closed additive record-version identifier for [`SettlementOutcomeEnvelope`] durable schema evolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementOutcomeRecordVersion {
    /// Initial retained settlement outcome-record schema (`"v1"`, tag `1_u8`).
    V1,
}

/// Closed identifier classifying the two data-only arms of [`SettlementOutcomePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementOutcomeKind {
    /// Committed stage output product encodings or at-rest ciphertexts.
    OutputProducts,
    /// Objective external-service settlement observation recorded without error objects or codes.
    ObservedServiceSettlement,
}

/// Closed custody mode classifying each [`SettledOutputSlot`] by at-rest encryption and single-use delivery rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutputSlotCustodyMode {
    /// Plain non-secret canonical product encoding replayable across matching retries.
    PublicMultiUse,
    /// At-rest authenticated ciphertext of a secret-bearing multi-use output product.
    EncryptedMultiUse,
    /// Plain non-secret single-use product encoding delivered by move at most once and then erased.
    PublicSingleUseClaimOnce,
    /// At-rest authenticated ciphertext of a single-use secret-bearing output delivered at most once and then erased.
    EncryptedSingleUseClaimOnce,
}

/// Closed identifier classifying objective external-service settlement facts for `ReplayedFailure` data records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservedSettlementFactKind {
    /// Service confirmed zero state mutation occurred under the stage's deduplication identity.
    NoEffectObserved,
    /// Counterparty or target resource state was already occupied on the outside service.
    CounterpartyStateOccupied,
    /// Protocol or service deadline elapsed before the effect could be fulfilled.
    DeadlineElapsedUnfulfilled,
    /// Service execution reverted cleanly on remote state without committing the effect.
    RevertedOnServiceState,
}

/// Constructor parameters for [`SettledOutputSlot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledOutputSlotConstructorParams {
    /// Zero-based canonical output slot index within the settled stage output object.
    pub slot_index: u16,
    /// Persistence encryption and single-use delivery mode for this output slot.
    pub custody_mode: OutputSlotCustodyMode,
    /// Non-empty canonical public product bytes or at-rest authenticated ciphertext (`1..=MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`).
    pub encoded_bytes: Vec<u8>,
}

/// Owned data-only settled output-slot record carrying slot index, custody classification, and bounded payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledOutputSlot {
    pub(super) slot_index: u16,
    pub(super) custody_mode: OutputSlotCustodyMode,
    pub(super) encoded_bytes: Vec<u8>,
}

/// Constructor parameters for [`ObservedServiceSettlement::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedServiceSettlementConstructorParams {
    /// Closed external-service observation classification.
    pub fact_kind: ObservedSettlementFactKind,
    /// Unix timestamp in milliseconds when the service state was observed (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Bounded non-secret canonical service-fact bytes (`0..=MAX_OBSERVED_FACT_BYTE_LENGTH`).
    pub observed_fact_bytes: Vec<u8>,
}

/// Owned data-only external-service settlement observation carrying zero stored errors, error strings, or raw secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedServiceSettlement {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
}

/// Closed two-arm data-only settlement payload stored inside [`SettlementOutcomeEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettlementOutcomePayload {
    /// Non-empty strictly ascending output-slot records (`1..=MAX_SETTLED_OUTPUT_SLOTS`).
    OutputProducts {
        /// Canonical settled output slots ordered strictly by ascending `slot_index`.
        slots: Vec<SettledOutputSlot>,
    },
    /// Objective external-service settlement observation for `ReplayedFailure` replay.
    ObservedSettlement(ObservedServiceSettlement),
}

/// Constructor parameters for [`SettlementOutcomeEnvelope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementOutcomeEnvelopeConstructorParams {
    /// Explicit additive [`SettlementOutcomeRecordVersion`] governing durable outcome-record decoding.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Authoritative [`FencingToken`] under which the lease holder settled the record.
    pub fencing_token: FencingToken,
    /// Unix timestamp in milliseconds when the outcome envelope settled (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub settled_at_unix_millis: u64,
    /// Closed two-arm data-only settlement payload.
    pub payload: SettlementOutcomePayload,
}

/// Lease-fenced, additive-versioned, strictly data-only durable settlement outcome envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementOutcomeEnvelope {
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
    pub(super) payload: SettlementOutcomePayload,
}

/// Constructor parameters for [`ObservedSettlementOutcome::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSettlementOutcomeConstructorParams {
    /// Explicit additive [`SettlementOutcomeRecordVersion`] governing durable outcome-record decoding.
    pub record_version: SettlementOutcomeRecordVersion,
    /// Authoritative [`FencingToken`] under which the lease holder settled the record.
    pub fencing_token: FencingToken,
    /// Unix timestamp in milliseconds when the observed failure settled (`>= MIN_ISSUED_AT_UNIX_MILLIS` and `>= observation.observed_at_unix_millis()`).
    pub settled_at_unix_millis: u64,
    /// Objective external-service settlement observation recorded without error objects or codes.
    pub observation: ObservedServiceSettlement,
}

/// Owned lease-fenced, additive-versioned, strictly data-only settled-failure outcome record narrowed to an external-service observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSettlementOutcome {
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
    pub(super) observation: ObservedServiceSettlement,
}

/// Closed consuming outcome-narrowing sum partitioning a validated [`SettlementOutcomeEnvelope`] by settlement arm without fallible re-validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettlementOutcomeNarrowing {
    /// Unchanged validated [`SettlementOutcomeEnvelope`] carrying [`SettlementOutcomePayload::OutputProducts`].
    OutputProducts(SettlementOutcomeEnvelope),
    /// Narrowed validated [`ObservedSettlementOutcome`] carrying the settled external-service observation.
    ObservedSettlement(ObservedSettlementOutcome),
}

/// Secret-free, uniquely owned validation and fencing error returned by idempotency primitives.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-SECRET-WRAPPER
/// // Contract: IdempotencyPrimitiveError::SecretWrapper renders secret-free diagnostics and exposes SecretWrapperError via Error::source.
/// // Arrange: wrap SecretWrapperError::EmptyDigestKey in IdempotencyPrimitiveError::SecretWrapper.
/// // Act: format Display text and downcast std::error::Error::source.
/// // Assert: Display text contains "empty" and Error::source downcasts to Some(&SecretWrapperError::EmptyDigestKey).
/// use std::error::Error;
/// use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
///
/// // Arrange
/// let error = IdempotencyPrimitiveError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
///
/// // Act
/// let rendered = error.to_string();
/// let source = error
///     .source()
///     .and_then(|cause| cause.downcast_ref::<SecretWrapperError>());
///
/// // Assert
/// assert!(rendered.contains("empty"));
/// assert_eq!(source, Some(&SecretWrapperError::EmptyDigestKey));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdempotencyPrimitiveError {
    /// Unrecognized [`IdempotencyScopeKind`] framing tag outside `1_u8..=5_u8`.
    UnknownScopeKindTag {
        /// Rejected framing tag byte.
        tag: u8,
    },
    /// [`StageIdempotencyKeyConstructorParams::correlation_id`] was all zeros.
    ZeroCorrelationId,
    /// [`StageIdempotencyKeyConstructorParams::stage_identity_digest`] was all zeros.
    ZeroStageIdentityDigest,
    /// Supplied key issue timestamp was `0`, below [`MIN_ISSUED_AT_UNIX_MILLIS`].
    ZeroIssueTimestamp,
    /// [`ChildIdempotencyKeyParams::child_scope_kind`] attempted to derive [`IdempotencyScopeKind::SagaRun`].
    InvalidChildScopeKind {
        /// Disallowed derived child scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// [`ChildIdempotencyKeyParams::child_identity_label`] was empty.
    EmptyChildIdentityLabel,
    /// [`ChildIdempotencyKeyParams::child_identity_label`] exceeded [`MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`].
    ChildIdentityLabelExceedsMaximum {
        /// Actual byte length of the rejected child label.
        actual_byte_length: usize,
        /// Maximum permitted child label byte length ([`MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Child key issue timestamp causally preceded the parent key's `issued_at_unix_millis`.
    ChildTimestampPrecedesParent {
        /// Parent key's `issued_at_unix_millis`.
        parent_issued_at_unix_millis: u64,
        /// Rejected child key `issued_at_unix_millis`.
        child_issued_at_unix_millis: u64,
    },
    /// [`FencingTokenConstructorParams::sequence`] was `0`, below [`INITIAL_FENCING_TOKEN_VALUE`].
    ZeroFencingToken,
    /// [`FencingToken::advance`] reached `u64::MAX` saturation.
    FencingTokenOverflow,
    /// Presented [`FencingToken`] was superseded by a newer grant.
    SupersededFencingToken {
        /// Stale token presented by the caller.
        presented: FencingToken,
        /// Store's active grant token.
        current_grant: FencingToken,
    },
    /// Presented [`FencingToken`] exceeded the store's highest issued grant.
    UnissuedFencingToken {
        /// Unissued ahead-of-grant token presented by the caller.
        presented: FencingToken,
        /// Store's active grant token.
        current_grant: FencingToken,
    },
    /// [`InputFingerprintConstructorParams::digest`] was all zeros.
    ZeroInputFingerprintDigest,
    /// [`CompositeInputFingerprintParams::digest_key`] was empty.
    EmptyFingerprintDigestKey,
    /// [`CompositeInputFingerprintParams::digest_key`] exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    FingerprintDigestKeyExceedsMaximum {
        /// Actual byte length of the rejected digest key.
        actual_byte_length: usize,
        /// Maximum permitted digest key byte length.
        max_byte_length: usize,
    },
    /// [`CompositeInputFingerprintParams::customization`] was empty.
    EmptyFingerprintCustomization,
    /// [`CompositeInputFingerprintParams::customization`] exceeded `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`.
    FingerprintCustomizationExceedsMaximum {
        /// Actual byte length of the rejected customization tag.
        actual_byte_length: usize,
        /// Maximum permitted customization tag byte length.
        max_byte_length: usize,
    },
    /// [`CompositeInputFingerprintParams`] carried neither public input bytes nor secret digests.
    EmptyFingerprintInput,
    /// [`CompositeInputFingerprintParams::public_input_bytes`] exceeded [`MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`].
    FingerprintPublicInputExceedsMaximum {
        /// Actual byte length of the rejected public input slice.
        actual_byte_length: usize,
        /// Maximum permitted public input byte length ([`MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`CompositeInputFingerprintParams::secret_digests`] exceeded [`MAX_FINGERPRINT_SECRET_DIGEST_COUNT`].
    FingerprintSecretDigestCountExceedsMaximum {
        /// Actual number of supplied secret digests.
        actual_count: usize,
        /// Maximum permitted secret digest count ([`MAX_FINGERPRINT_SECRET_DIGEST_COUNT`]).
        max_count: usize,
    },
    /// Candidate [`InputFingerprint`] differed from the recorded stage fingerprint.
    InputFingerprintMismatch,
    /// Underlying [`SecretWrapper::keyed_digest`] validation error carried unchanged.
    SecretWrapper(SecretWrapperError),
    /// Unrecognized or unretained [`SettlementOutcomeRecordVersion`] framing tag.
    UnknownSettlementOutcomeRecordVersionTag {
        /// Rejected record-version framing tag byte.
        tag: u8,
    },
    /// Unrecognized [`SettlementOutcomeKind`] framing tag outside `1_u8..=2_u8`.
    UnknownSettlementOutcomeKindTag {
        /// Rejected framing tag byte.
        tag: u8,
    },
    /// Unrecognized [`OutputSlotCustodyMode`] framing tag outside `1_u8..=4_u8`.
    UnknownOutputSlotCustodyModeTag {
        /// Rejected framing tag byte.
        tag: u8,
    },
    /// Unrecognized [`ObservedSettlementFactKind`] framing tag outside `1_u8..=4_u8`.
    UnknownObservedSettlementFactKindTag {
        /// Rejected framing tag byte.
        tag: u8,
    },
    /// [`SettledOutputSlotConstructorParams::encoded_bytes`] was empty.
    EmptyOutcomePayload,
    /// [`SettledOutputSlotConstructorParams::encoded_bytes`] exceeded [`MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`].
    OutcomePayloadExceedsMaximum {
        /// Actual byte length of the rejected output payload.
        actual_byte_length: usize,
        /// Maximum permitted output payload byte length ([`MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`ObservedServiceSettlementConstructorParams::observed_at_unix_millis`] was `0`.
    ZeroObservationTimestamp,
    /// [`ObservedServiceSettlementConstructorParams::observed_fact_bytes`] exceeded [`MAX_OBSERVED_FACT_BYTE_LENGTH`].
    ObservedFactExceedsMaximum {
        /// Actual byte length of the rejected service fact payload.
        actual_byte_length: usize,
        /// Maximum permitted service fact byte length ([`MAX_OBSERVED_FACT_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Settlement outcome `settled_at_unix_millis` was `0`.
    ZeroSettlementTimestamp,
    /// [`SettlementOutcomePayload::OutputProducts`] contained zero output slots.
    EmptyOutputSlotList,
    /// [`SettlementOutcomePayload::OutputProducts`] exceeded [`MAX_SETTLED_OUTPUT_SLOTS`].
    OutputSlotCountExceedsMaximum {
        /// Actual number of supplied output slots.
        actual_count: usize,
        /// Maximum permitted output slot count ([`MAX_SETTLED_OUTPUT_SLOTS`]).
        max_count: usize,
    },
    /// Adjacent [`SettledOutputSlot`] items were duplicate or not in strictly ascending `slot_index` order.
    NonAscendingOutputSlotOrder {
        /// Preceding slot index in the non-ascending pair.
        previous_slot_index: u16,
        /// Duplicate or lesser following slot index.
        offending_slot_index: u16,
    },
    /// Settlement outcome `settled_at_unix_millis` preceded [`ObservedServiceSettlement::observed_at_unix_millis`].
    SettlementTimestampPrecedesObservation {
        /// Underlying service observation timestamp in milliseconds.
        observed_at_unix_millis: u64,
        /// Rejected envelope settlement timestamp in milliseconds.
        settled_at_unix_millis: u64,
    },
}

/// Two-arm outcome returned by [`IdempotencyScopeKind::from_tag`].
pub type IdempotencyScopeKindReturn = Result<IdempotencyScopeKind, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`StageIdempotencyKey::try_new`] and [`StageIdempotencyKey::derive_child`].
pub type StageIdempotencyKeyReturn = Result<StageIdempotencyKey, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`FencingToken::try_new`], [`FencingToken::advance`], and [`FencingToken::verify_active_grant`].
pub type FencingTokenReturn = Result<FencingToken, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`InputFingerprint`] constructors and [`InputFingerprint::verify_matches`].
pub type InputFingerprintReturn = Result<InputFingerprint, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`SettlementOutcomeRecordVersion::from_tag`].
pub type SettlementOutcomeRecordVersionReturn =
    Result<SettlementOutcomeRecordVersion, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`SettlementOutcomeKind::from_tag`].
pub type SettlementOutcomeKindReturn = Result<SettlementOutcomeKind, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`OutputSlotCustodyMode::from_tag`].
pub type OutputSlotCustodyModeReturn = Result<OutputSlotCustodyMode, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`ObservedSettlementFactKind::from_tag`].
pub type ObservedSettlementFactKindReturn =
    Result<ObservedSettlementFactKind, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`SettledOutputSlot::try_new`].
pub type SettledOutputSlotReturn = Result<SettledOutputSlot, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`ObservedServiceSettlement::try_new`].
pub type ObservedServiceSettlementReturn =
    Result<ObservedServiceSettlement, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`SettlementOutcomeEnvelope::try_new`].
pub type SettlementOutcomeEnvelopeReturn =
    Result<SettlementOutcomeEnvelope, IdempotencyPrimitiveError>;

/// Two-arm outcome returned by [`ObservedSettlementOutcome::try_new`].
pub type ObservedSettlementOutcomeReturn =
    Result<ObservedSettlementOutcome, IdempotencyPrimitiveError>;
