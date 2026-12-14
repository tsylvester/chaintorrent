//! Typed secret-free validation and receipt-decode error [`ClockDeclarationError`] and named two-arm return aliases for [`super`].

use super::interface::{
    ClockAuthorityScope, ClockDeclaration, ClockEncodingVersion, ClockFreshnessVerdict,
    ClockIdentifier, ClockOperationKind, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    ClockTimestampForm, ClockTimestampProduct, ClockTimestampView, FreshnessEvaluation,
    FreshnessWindowBounds, RetryBackoffBounds,
};

/// Secret-free, heap-free, thread-safe typed validation and receipt-decode error owned by [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockDeclarationError {
    /// Configuration spelling matched no canonical [`ClockIdentifier::name`].
    UnknownClockIdentifierName,
    /// Settings spelling matched no canonical [`ClockAuthorityScope::name`].
    UnknownClockAuthorityScopeName,
    /// Wire framing byte matched no [`ClockOperationKind::tag`].
    UnknownClockOperationKindTag {
        /// Unrecognized operation framing byte.
        tag: u8,
    },
    /// Wire framing byte matched no retained [`ClockEncodingVersion::tag`].
    UnsupportedEncodingVersion {
        /// Unrecognized or unretained encoding version byte.
        version_tag: u8,
    },
    /// Wire framing byte matched no [`ClockFreshnessVerdict::tag`].
    UnknownClockFreshnessVerdictTag {
        /// Unrecognized freshness verdict byte.
        tag: u8,
    },
    /// Declared `τ_soft` or `τ_wallet` freshness window was zero (`< MIN_FRESHNESS_WINDOW_MILLIS`).
    ZeroFreshnessWindow,
    /// Declared freshness window exceeded [`super::MAX_REPRESENTABLE_CLOCK_MILLIS`].
    FreshnessWindowExceedsMaximum {
        /// Rejected window duration in milliseconds.
        actual_millis: u64,
        /// Maximum representable millisecond ceiling.
        max_millis: u64,
    },
    /// Optional local client policy cap was `Some(0)`.
    ZeroLocalPolicyCap,
    /// Local client policy cap exceeded the deployment's declared freshness window.
    LocalPolicyCapExceedsDeclaredWindow {
        /// Rejected local policy cap in milliseconds.
        local_cap_millis: u64,
        /// Deployment-declared freshness window in milliseconds.
        declared_window_millis: u64,
    },
    /// Wall-clock Unix timestamp fell below [`super::MIN_WALL_CLOCK_UNIX_MILLIS`] (`0`).
    ZeroWallClockTimestamp,
    /// Wall-clock or monotonic timestamp exceeded [`super::MAX_REPRESENTABLE_CLOCK_MILLIS`].
    TimestampExceedsMaximum {
        /// Rejected timestamp value in milliseconds.
        actual_millis: u64,
        /// Maximum representable millisecond ceiling.
        max_millis: u64,
    },
    /// Checked timestamp or duration addition wrapped `u64` or exceeded [`super::MAX_REPRESENTABLE_CLOCK_MILLIS`].
    TimestampArithmeticOverflow,
    /// Retry base delay or backoff ceiling was zero (`< MIN_RETRY_DELAY_MILLIS`).
    ZeroRetryDelay,
    /// Retry backoff ceiling exceeded [`super::MAX_RETRY_CEILING_MILLIS`].
    RetryCeilingExceedsMaximum {
        /// Rejected retry ceiling in milliseconds.
        actual_millis: u64,
        /// Maximum admitted retry ceiling (`3_600_000` ms).
        max_millis: u64,
    },
    /// Retry base delay exceeded `max_ceiling_millis`.
    RetryBaseDelayExceedsCeiling {
        /// Rejected retry base delay in milliseconds.
        base_delay_millis: u64,
        /// Declared retry backoff ceiling in milliseconds.
        max_ceiling_millis: u64,
    },
    /// Retry attempt budget lay outside `1..=MAX_RETRY_ATTEMPTS`.
    InvalidRetryMaxAttempts {
        /// Rejected retry attempt budget.
        actual_attempts: u32,
        /// Maximum admitted retry attempt budget (`63`).
        max_attempts: u32,
    },
    /// Zero-based `attempt_index` was greater than or equal to `max_attempts`.
    RetryAttemptExceedsMaxAttempts {
        /// Rejected zero-based retry attempt index.
        attempt_index: u32,
        /// Declared retry attempt budget.
        max_attempts: u32,
    },
    /// Additive jitter exceeded `max_ceiling_millis`.
    RetryJitterExceedsCeiling {
        /// Rejected jitter duration in milliseconds.
        jitter_millis: u64,
        /// Declared retry backoff ceiling in milliseconds.
        max_ceiling_millis: u64,
    },
    /// [`ClockDeclaration`] advertised zero accepted request forms.
    EmptyAcceptedRequestForms,
    /// [`ClockDeclaration`] advertised more than [`super::MAX_DECLARED_CLOCK_FORMS`] request forms.
    AcceptedRequestFormsExceedMaximum {
        /// Rejected accepted-form count.
        actual_count: usize,
        /// Maximum admitted accepted-form count (`16`).
        max_count: usize,
    },
    /// [`ClockDeclaration`] accepted request forms were unsorted or contained duplicates.
    NonAscendingOrDuplicateAcceptedForms,
    /// [`ClockDeclaration`] advertised a request form outside its `granted_authority_scope`.
    AcceptedFormExceedsAuthorityScope {
        /// Holder-scoped authority granted to the declaration.
        granted_scope: ClockAuthorityScope,
        /// Operation kind of the offending request form.
        offending_operation: ClockOperationKind,
    },
    /// [`ClockDeclaration`] set `can_raise_post_admission_refusal_or_failure` to `false`.
    PostAdmissionFailureFlagRequired,
    /// Encoder form descriptor and typed view carried mismatched [`ClockOperationKind`]s.
    FormViewOperationMismatch {
        /// Operation kind of the form descriptor.
        form_operation: ClockOperationKind,
        /// Operation kind of the typed view.
        view_operation: ClockOperationKind,
    },
    /// Request `computed_wait_millis` differed from [`RetryBackoffBounds::compute_backoff_delay`].
    ComputedBackoffMismatch {
        /// Expected ceiling-clamped backoff wait in milliseconds.
        expected_wait_millis: u64,
        /// Actual `computed_wait_millis` carried by the view or frame.
        actual_wait_millis: u64,
    },
    /// Completed retry `waited_millis` lay outside `MIN_RETRY_DELAY_MILLIS..=max_ceiling_millis`.
    RetryWaitOutOfBounds {
        /// Rejected completed wait duration in milliseconds.
        actual_wait_millis: u64,
        /// Declared retry backoff ceiling in milliseconds.
        max_ceiling_millis: u64,
    },
    /// Completed monotonic timestamp fell below `started_monotonic_millis + waited_millis`.
    MonotonicCompletionRegression {
        /// Minimum expected post-wait monotonic reading (`started + waited`).
        min_expected_millis: u64,
        /// Actual post-wait monotonic reading.
        actual_completed_millis: u64,
    },
    /// Encoded or supplied [`FreshnessEvaluation`] differed from recomputed `XA-06` freshness classification.
    FreshnessEvaluationMismatch {
        /// Recomputed freshness evaluation from `FreshnessWindowBounds::evaluate_freshness`.
        expected: FreshnessEvaluation,
        /// Supplied or decoded freshness evaluation.
        actual: FreshnessEvaluation,
    },
    /// Encoded product buffer exceeded [`super::MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH`] (`256`).
    EncodingExceedsMaxByteLength {
        /// Rejected encoded buffer length in bytes.
        actual_byte_length: usize,
        /// Pre-parse byte-length ceiling (`256`).
        max_byte_length: usize,
    },
    /// Encoded product buffer was shorter than [`super::CLOCK_PRODUCT_HEADER_BYTE_LENGTH`] (`4`).
    TruncatedProductHeader {
        /// Rejected truncated buffer length in bytes.
        actual_byte_length: usize,
    },
    /// [`ClockRequestProduct::decode_receipt`] wrapper form differed from `accepted_form`.
    RequestFormDescriptorMismatch {
        /// Caller-accepted request form descriptor.
        expected: ClockRequestForm,
        /// Wrapper's actual request form descriptor.
        actual: ClockRequestForm,
    },
    /// [`ClockTimestampProduct::decode_receipt`] wrapper form differed from `accepted_form`.
    TimestampFormDescriptorMismatch {
        /// Caller-accepted timestamp form descriptor.
        expected: ClockTimestampForm,
        /// Wrapper's actual timestamp form descriptor.
        actual: ClockTimestampForm,
    },
    /// Two-byte product domain magic prefix differed from the slot's canonical magic.
    InvalidDomainMagic {
        /// Rejected two-byte domain magic prefix.
        actual_magic: [u8; 2],
    },
    /// Encoded `V1` frame byte length differed from `accepted_form`'s fixed canonical byte length.
    InvalidFrameByteLength {
        /// Canonical `V1` frame byte length for `accepted_form`.
        expected_byte_length: usize,
        /// Actual buffer byte length.
        actual_byte_length: usize,
    },
    /// Wire boolean flag byte was neither `0_u8` nor `1_u8`.
    InvalidBooleanFlagByte {
        /// Non-canonical boolean flag byte (`> 1_u8`).
        byte: u8,
    },
    /// Disabled optional local policy cap (`has_local_cap == 0_u8`) carried non-zero trailing cap bytes.
    NonCanonicalDisabledCapField {
        /// Non-zero disabled cap field value.
        non_zero_value: u64,
    },
    /// Decoded operation tag or embedded form-bound fields differed from `accepted_form`.
    EncodedFormBoundsMismatch,
}

/// Named return alias for [`ClockIdentifier::from_name`].
pub type ClockIdentifierReturn = Result<ClockIdentifier, ClockDeclarationError>;

/// Named return alias for [`ClockOperationKind::from_tag`].
pub type ClockOperationKindReturn = Result<ClockOperationKind, ClockDeclarationError>;

/// Named return alias for [`ClockAuthorityScope::from_name`].
pub type ClockAuthorityScopeReturn = Result<ClockAuthorityScope, ClockDeclarationError>;

/// Named return alias for [`ClockEncodingVersion::from_tag`].
pub type ClockEncodingVersionReturn = Result<ClockEncodingVersion, ClockDeclarationError>;

/// Named return alias for [`ClockFreshnessVerdict::from_tag`].
pub type ClockFreshnessVerdictReturn = Result<ClockFreshnessVerdict, ClockDeclarationError>;

/// Named return alias for [`FreshnessWindowBounds::try_new`].
pub type FreshnessWindowBoundsReturn = Result<FreshnessWindowBounds, ClockDeclarationError>;

/// Named return alias for [`FreshnessWindowBounds::evaluate_freshness`].
pub type FreshnessEvaluationReturn = Result<FreshnessEvaluation, ClockDeclarationError>;

/// Named return alias for checked millisecond deadline and retry-backoff calculations.
pub type ClockMillisReturn = Result<u64, ClockDeclarationError>;

/// Named return alias for [`RetryBackoffBounds::try_new`].
pub type RetryBackoffBoundsReturn = Result<RetryBackoffBounds, ClockDeclarationError>;

/// Named return alias for [`ClockDeclaration::try_new`].
pub type ClockDeclarationReturn = Result<ClockDeclaration, ClockDeclarationError>;

/// Named return alias for [`ClockRequestProduct::encode`].
pub type ClockRequestProductReturn = Result<ClockRequestProduct, ClockDeclarationError>;

/// Named return alias for [`ClockRequestProduct::decode_receipt`].
pub type ClockRequestViewReturn = Result<ClockRequestView, ClockDeclarationError>;

/// Named return alias for [`ClockTimestampProduct::encode`].
pub type ClockTimestampProductReturn = Result<ClockTimestampProduct, ClockDeclarationError>;

/// Named return alias for [`ClockTimestampProduct::decode_receipt`].
pub type ClockTimestampViewReturn = Result<ClockTimestampView, ClockDeclarationError>;
