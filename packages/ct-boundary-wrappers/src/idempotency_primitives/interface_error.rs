//! Secret-free validation error enum and two-arm `Result` aliases for [`super`].

use crate::secret_wrapper::SecretWrapperError;

use super::interface::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyScopeKind, InputFingerprint,
    ObservedServiceSettlement, ObservedSettlementFactKind, ObservedSettlementOutcome,
    OutputSlotCustodyMode, SettledOutputSlot, SettlementOutcomeEnvelope, SettlementOutcomeKind,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};

/// Secret-free, uniquely owned validation and fencing error returned by idempotency primitives.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, BRANCH-ERROR-DISPLAY-SECRET-FREE@v2, BRANCH-ERROR-SOURCE-SECRET-WRAPPER
/// // Contract: IdempotencyPrimitiveError::SecretWrapper renders secret-free diagnostics and exposes SecretWrapperError via Error::source.
/// // Arrange: wrap SecretWrapperError::EmptyDigestKey in IdempotencyPrimitiveError::SecretWrapper.
/// // Act: format Display text and downcast std::error::Error::source.
/// // Assert: Display text contains "empty" and Error::source downcasts to Some(&SecretWrapperError::EmptyDigestKey).
/// use std::error::Error;
/// use ct_boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
/// use ct_boundary_wrappers::secret_wrapper::SecretWrapperError;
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
    /// [`super::StageIdempotencyKeyConstructorParams::correlation_id`] or [`super::ExecutionStageIdempotencyKeyConstructorParams::correlation_id`] was all zeros.
    ZeroCorrelationId,
    /// [`super::StageIdempotencyKeyConstructorParams::stage_identity_digest`] or [`super::ExecutionStageIdempotencyKeyConstructorParams::stage_identity_digest`] was all zeros.
    ZeroStageIdentityDigest,
    /// Supplied key issue timestamp was `0`, below [`super::MIN_ISSUED_AT_UNIX_MILLIS`].
    ZeroIssueTimestamp,
    /// [`super::ChildIdempotencyKeyParams::child_scope_kind`] attempted to derive [`IdempotencyScopeKind::SagaRun`].
    InvalidChildScopeKind {
        /// Disallowed derived child scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// [`super::ChildIdempotencyKeyParams::child_identity_label`] was empty.
    EmptyChildIdentityLabel,
    /// [`super::ChildIdempotencyKeyParams::child_identity_label`] exceeded [`super::MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`].
    ChildIdentityLabelExceedsMaximum {
        /// Actual byte length of the rejected child label.
        actual_byte_length: usize,
        /// Maximum permitted child label byte length ([`super::MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Child key issue timestamp causally preceded the parent key's `issued_at_unix_millis`.
    ChildTimestampPrecedesParent {
        /// Parent key's `issued_at_unix_millis`.
        parent_issued_at_unix_millis: u64,
        /// Rejected child key `issued_at_unix_millis`.
        child_issued_at_unix_millis: u64,
    },
    /// [`super::FencingTokenConstructorParams::sequence`] was `0`, below [`super::INITIAL_FENCING_TOKEN_VALUE`].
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
    /// [`super::InputFingerprintConstructorParams::digest`] was all zeros.
    ZeroInputFingerprintDigest,
    /// [`super::CompositeInputFingerprintParams::digest_key`] was empty.
    EmptyFingerprintDigestKey,
    /// [`super::CompositeInputFingerprintParams::digest_key`] exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    FingerprintDigestKeyExceedsMaximum {
        /// Actual byte length of the rejected digest key.
        actual_byte_length: usize,
        /// Maximum permitted digest key byte length.
        max_byte_length: usize,
    },
    /// [`super::CompositeInputFingerprintParams::customization`] was empty.
    EmptyFingerprintCustomization,
    /// [`super::CompositeInputFingerprintParams::customization`] exceeded `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`.
    FingerprintCustomizationExceedsMaximum {
        /// Actual byte length of the rejected customization tag.
        actual_byte_length: usize,
        /// Maximum permitted customization tag byte length.
        max_byte_length: usize,
    },
    /// [`super::CompositeInputFingerprintParams`] carried neither public input bytes nor secret digests.
    EmptyFingerprintInput,
    /// [`super::CompositeInputFingerprintParams::public_input_bytes`] exceeded [`super::MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`].
    FingerprintPublicInputExceedsMaximum {
        /// Actual byte length of the rejected public input slice.
        actual_byte_length: usize,
        /// Maximum permitted public input byte length ([`super::MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`super::CompositeInputFingerprintParams::secret_digests`] exceeded [`super::MAX_FINGERPRINT_SECRET_DIGEST_COUNT`].
    FingerprintSecretDigestCountExceedsMaximum {
        /// Actual number of supplied secret digests.
        actual_count: usize,
        /// Maximum permitted secret digest count ([`super::MAX_FINGERPRINT_SECRET_DIGEST_COUNT`]).
        max_count: usize,
    },
    /// Candidate [`InputFingerprint`] differed from the recorded stage fingerprint.
    InputFingerprintMismatch,
    /// Underlying [`crate::secret_wrapper::SecretWrapper::keyed_digest`] validation error carried unchanged.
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
    /// [`super::SettledOutputSlotConstructorParams::encoded_bytes`] was empty.
    EmptyOutcomePayload,
    /// [`super::SettledOutputSlotConstructorParams::encoded_bytes`] exceeded [`super::MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`].
    OutcomePayloadExceedsMaximum {
        /// Actual byte length of the rejected output payload.
        actual_byte_length: usize,
        /// Maximum permitted output payload byte length ([`super::MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`super::ObservedServiceSettlementConstructorParams::observed_at_unix_millis`] was `0`.
    ZeroObservationTimestamp,
    /// [`super::ObservedServiceSettlementConstructorParams::observed_fact_bytes`] exceeded [`super::MAX_OBSERVED_FACT_BYTE_LENGTH`].
    ObservedFactExceedsMaximum {
        /// Actual byte length of the rejected service fact payload.
        actual_byte_length: usize,
        /// Maximum permitted service fact byte length ([`super::MAX_OBSERVED_FACT_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Settlement outcome `settled_at_unix_millis` was `0`.
    ZeroSettlementTimestamp,
    /// [`super::SettlementOutcomePayload::OutputProducts`] contained zero output slots.
    EmptyOutputSlotList,
    /// [`super::SettlementOutcomePayload::OutputProducts`] exceeded [`super::MAX_SETTLED_OUTPUT_SLOTS`].
    OutputSlotCountExceedsMaximum {
        /// Actual number of supplied output slots.
        actual_count: usize,
        /// Maximum permitted output slot count ([`super::MAX_SETTLED_OUTPUT_SLOTS`]).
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

/// Two-arm outcome returned by [`ExecutionStageIdempotencyKey::try_new`].
pub type ExecutionStageIdempotencyKeyReturn =
    Result<ExecutionStageIdempotencyKey, IdempotencyPrimitiveError>;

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
