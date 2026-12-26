//! Public identifier, least-authority scope, form descriptor, boundary product, declaration, constant, and return-alias surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

/// Canonical input slot name for [`ClockRequestProduct`] (`"clock_request"`).
pub const CLOCK_REQUEST_INPUT_SLOT: &str = "clock_request";

/// Canonical output slot name for [`ClockTimestampProduct`] (`"clock_timestamp"`).
pub const CLOCK_TIMESTAMP_OUTPUT_SLOT: &str = "clock_timestamp";

/// Two-byte ASCII domain magic prefixing canonical [`ClockRequestProduct`] frames (`*b"CR"`).
pub const CLOCK_REQUEST_DOMAIN_MAGIC: [u8; 2] = *b"CR";

/// Two-byte ASCII domain magic prefixing canonical [`ClockTimestampProduct`] frames (`*b"CT"`).
pub const CLOCK_TIMESTAMP_DOMAIN_MAGIC: [u8; 2] = *b"CT";

/// Fixed canonical header byte length (`2`B domain magic + `1`B version tag + `1`B operation tag = `4`B).
pub const CLOCK_PRODUCT_HEADER_BYTE_LENGTH: usize = 4;

/// Pre-parse size ceiling (`256`B) enforced on clock product buffers ahead of header parsing.
pub const MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH: usize = 256;

/// Minimum admitted wall-clock Unix timestamp in milliseconds (`1`, anchored to [`MIN_ISSUED_AT_UNIX_MILLIS`]).
pub const MIN_WALL_CLOCK_UNIX_MILLIS: u64 = MIN_ISSUED_AT_UNIX_MILLIS;

/// Maximum admitted wall-clock or monotonic timestamp and duration in milliseconds (`9_223_372_036_854_775_807`, matching `i64::MAX`).
pub const MAX_REPRESENTABLE_CLOCK_MILLIS: u64 = 9_223_372_036_854_775_807_u64;

/// Minimum admitted `τ_soft` or `τ_wallet` freshness window in milliseconds (`1`).
pub const MIN_FRESHNESS_WINDOW_MILLIS: u64 = 1_u64;

/// Minimum admitted `XA-10` retry base delay, backoff ceiling, and completed wait duration in milliseconds (`1`).
pub const MIN_RETRY_DELAY_MILLIS: u64 = 1_u64;

/// Maximum admitted `XA-10` single-wait retry backoff ceiling in milliseconds (`3_600_000`, one hour).
pub const MAX_RETRY_CEILING_MILLIS: u64 = 3_600_000_u64;

/// Maximum admitted `XA-10` retry attempt budget (`63`, keeping shift exponents within 63-bit millisecond arithmetic).
pub const MAX_RETRY_ATTEMPTS: u32 = 63_u32;

/// Maximum admitted `0`-based `XA-10` retry attempt index (`62`, corresponding to [`MAX_RETRY_ATTEMPTS`]).
pub const MAX_RETRY_ATTEMPT_INDEX: u32 = 62_u32;

/// Maximum number of strictly ascending accepted request forms in a [`ClockDeclaration`] (`16`).
pub const MAX_DECLARED_CLOCK_FORMS: usize = 16_usize;

/// Closed production member identifier for `clock-port` carrying zero test-double variants.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-CLOCK-ID-SPELLING, BRANCH-CLOCK-ID-FROM-NAME-VALID
/// // Contract: ClockIdentifier::name renders "os_clock" and ClockIdentifier::from_name round-trips it.
/// // Arrange: ClockIdentifier::OsClock.
/// // Act: render canonical spelling via name() and parse via ClockIdentifier::from_name.
/// // Assert: spelling equals "os_clock" and from_name returns Ok(ClockIdentifier::OsClock).
/// use clock_port::declaration::{ClockDeclarationError, ClockIdentifier};
///
/// // Arrange
/// let identifier = ClockIdentifier::OsClock;
///
/// // Act
/// let spelling = identifier.name();
/// let admitted = ClockIdentifier::from_name(spelling)?;
///
/// // Assert
/// assert_eq!(spelling, "os_clock");
/// assert_eq!(admitted, ClockIdentifier::OsClock);
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockIdentifier {
    /// Production operating-system clock adapter member implemented by `adapter-clock-os`.
    OsClock,
}

/// Cohesive clock operation identifier classifying wall-clock reads, monotonic reads, freshness checks, and retry sleeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockOperationKind {
    /// Calendar wall-clock Unix timestamp sample (`1_u8`).
    WallClockSample,
    /// Monotonic elapsed-tick sample (`2_u8`).
    MonotonicSample,
    /// Bounded `τ_soft` or `τ_wallet` freshness evaluation (`3_u8`).
    FreshnessWindowCheck,
    /// Cancel-safe `XA-10` retry-backoff wait (`4_u8`).
    RetryBackoffWait,
}

/// Holder-scoped least-authority clock handle descriptor bounding permitted clock domains and sleep capability.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-AUTHORITY-PERMITS-OPERATION-TRUE, BRANCH-AUTHORITY-PERMITS-OPERATION-FALSE, BRANCH-AUTHORITY-PERMITS-SCOPE-TRUE, BRANCH-AUTHORITY-PERMITS-SCOPE-FALSE
/// // Contract: ClockAuthorityScope enforces least-authority operation grants and partial-order scope containment.
/// // Arrange: WallAndMonotonicReadOnly granted scope, WallClockReadOnly narrower scope, and MonotonicReadAndWait sleep-bearing scope.
/// // Act: inspect operation permissions and scope containment predicates on the granted scope.
/// // Assert: freshness check is permitted, retry sleep is denied, narrower read-only scope is permitted, and sleep-bearing scope widening is denied.
/// use clock_port::declaration::{ClockAuthorityScope, ClockOperationKind};
///
/// // Arrange
/// let granted = ClockAuthorityScope::WallAndMonotonicReadOnly;
/// let narrower = ClockAuthorityScope::WallClockReadOnly;
/// let sleep_widening = ClockAuthorityScope::MonotonicReadAndWait;
///
/// // Act
/// let allows_freshness = granted.permits_operation(ClockOperationKind::FreshnessWindowCheck);
/// let allows_wait = granted.permits_operation(ClockOperationKind::RetryBackoffWait);
/// let contains_narrower = granted.permits_scope(narrower);
/// let contains_widening = granted.permits_scope(sleep_widening);
///
/// // Assert
/// assert!(allows_freshness);
/// assert!(!allows_wait);
/// assert!(contains_narrower);
/// assert!(!contains_widening);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockAuthorityScope {
    /// Permits only calendar wall-clock sampling (`WallClockSample`).
    WallClockReadOnly,
    /// Permits only monotonic elapsed-tick sampling (`MonotonicSample`).
    MonotonicReadOnly,
    /// Permits wall-clock sampling, monotonic sampling, and `τ_soft`/`τ_wallet` freshness checks without wait capability.
    WallAndMonotonicReadOnly,
    /// Permits monotonic sampling and `XA-10` retry-backoff sleeps without calendar wall-clock exposure.
    MonotonicReadAndWait,
    /// Permits wall-clock sampling, monotonic sampling, freshness checks, and retry-backoff sleeps.
    WallAndMonotonicReadAndWait,
}

/// Additive canonical encoding-version identifier framing [`ClockRequestProduct`] and [`ClockTimestampProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockEncodingVersion {
    /// Initial canonical little-endian clock product framing version (`1_u8`).
    V1,
}

/// Closed `XA-06` freshness classification distinguishing valid in-window age, stale over-age, and backward clock regression.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockFreshnessVerdict {
    /// Evaluated reading is at or ahead of the anchor and within the effective freshness window (`1_u8`).
    FreshWithinWindow,
    /// Evaluated reading exceeds the effective `τ_soft` or `τ_wallet` freshness window (`2_u8`).
    StalePastWindow,
    /// Evaluated reading regressed strictly below the anchor timestamp (`3_u8`).
    ClockRegressionDetected,
}

/// Constructor parameters for [`FreshnessWindowBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshnessWindowBoundsParams {
    /// Deployment-declared `τ_soft` or `τ_wallet` freshness window (`MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
    pub declared_window_millis: u64,
    /// Optional stricter-only local client policy cap (`Some(cap)` bounded to `MIN_FRESHNESS_WINDOW_MILLIS..=declared_window_millis`).
    pub stricter_local_cap_millis: Option<u64>,
}

/// Validated `τ_soft` or `τ_wallet` freshness bound descriptor preventing local policy from loosening a deployment's window.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-FRESHNESS-BOUNDS-VALID, BRANCH-FRESHNESS-EFFECTIVE-CAPPED, BRANCH-EVALUATE-FRESHNESS-WITHIN-WINDOW, BRANCH-EVALUATE-FRESHNESS-STALE, BRANCH-EXPIRY-DEADLINE-VALID
/// // Contract: FreshnessWindowBounds applies a stricter local policy cap to freshness classification and checked deadline calculation.
/// // Arrange: declared 60_000 ms window with stricter 15_000 ms local cap, evaluated at +15_000 ms and +15_001 ms from anchor 1_700_000_000_000.
/// // Act: compute effective window, classify both evaluated readings, and compute the expiry deadline.
/// // Assert: effective window is 15_000 ms, +15_000 ms is FreshWithinWindow, +15_001 ms is StalePastWindow, and expiry deadline equals 1_700_000_015_000.
/// use clock_port::declaration::{
///     ClockDeclarationError, ClockFreshnessVerdict, EvaluateFreshnessParams, FreshnessEvaluation,
///     FreshnessWindowBounds, FreshnessWindowBoundsParams,
/// };
///
/// // Arrange
/// let bounds = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
///     declared_window_millis: 60_000,
///     stricter_local_cap_millis: Some(15_000),
/// })?;
///
/// // Act
/// let effective = bounds.effective_window_millis();
/// let in_window = bounds.evaluate_freshness(EvaluateFreshnessParams {
///     anchor_millis: 1_700_000_000_000,
///     evaluated_millis: 1_700_000_015_000,
///     require_nonzero_unix_anchor: true,
/// })?;
/// let over_window = bounds.evaluate_freshness(EvaluateFreshnessParams {
///     anchor_millis: 1_700_000_000_000,
///     evaluated_millis: 1_700_000_015_001,
///     require_nonzero_unix_anchor: true,
/// })?;
/// let deadline = bounds.compute_expiry_deadline(1_700_000_000_000)?;
///
/// // Assert
/// assert_eq!(effective, 15_000);
/// assert_eq!(
///     in_window,
///     FreshnessEvaluation {
///         verdict: ClockFreshnessVerdict::FreshWithinWindow,
///         delta_millis: 15_000,
///     }
/// );
/// assert_eq!(
///     over_window,
///     FreshnessEvaluation {
///         verdict: ClockFreshnessVerdict::StalePastWindow,
///         delta_millis: 15_001,
///     }
/// );
/// assert_eq!(deadline, 1_700_000_015_000);
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshnessWindowBounds {
    pub(super) declared_window_millis: u64,
    pub(super) stricter_local_cap_millis: Option<u64>,
}

/// Parameters consumed by [`FreshnessWindowBounds::evaluate_freshness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateFreshnessParams {
    /// Reference anchor timestamp in milliseconds against which age or backward regression is measured.
    pub anchor_millis: u64,
    /// Observed wall-clock or monotonic timestamp in milliseconds being evaluated.
    pub evaluated_millis: u64,
    /// When `true`, requires both `anchor_millis` and `evaluated_millis` to satisfy `>= MIN_WALL_CLOCK_UNIX_MILLIS`.
    pub require_nonzero_unix_anchor: bool,
}

/// Checked-subtraction `XA-06` freshness classification pairing [`ClockFreshnessVerdict`] with unsigned millisecond delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FreshnessEvaluation {
    /// Fresh, stale, or regressed classification against [`FreshnessWindowBounds::effective_window_millis`].
    pub verdict: ClockFreshnessVerdict,
    /// Unsigned elapsed age (`evaluated - anchor`) or backward regression magnitude (`anchor - evaluated`) in milliseconds.
    pub delta_millis: u64,
}

/// Constructor parameters for [`RetryBackoffBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBackoffBoundsParams {
    /// Initial `attempt_index = 0` exponential base delay (`MIN_RETRY_DELAY_MILLIS..=max_ceiling_millis`).
    pub base_delay_millis: u64,
    /// Per-wait upper backoff ceiling (`MIN_RETRY_DELAY_MILLIS..=MAX_RETRY_CEILING_MILLIS`).
    pub max_ceiling_millis: u64,
    /// Total admitted retry attempt budget (`1..=MAX_RETRY_ATTEMPTS`).
    pub max_attempts: u32,
}

/// Validated `XA-10` exponential-backoff bound descriptor enforcing positive waits and one-hour ceiling clamping.
///
/// # Examples
///
/// ```
/// // Covers: XA-10@v3, BRANCH-RETRY-BOUNDS-VALID, BRANCH-COMPUTE-BACKOFF-UNCAPPED, BRANCH-COMPUTE-BACKOFF-CLAMPED-TO-CEILING
/// // Contract: RetryBackoffBounds computes exact exponential delay plus jitter below ceiling and clamps oversized waits to max_ceiling_millis.
/// // Arrange: base_delay_millis = 250, max_ceiling_millis = 2_000, max_attempts = 10.
/// // Act: compute backoff for attempt 2 with 75 ms jitter (250 * 4 + 75 = 1_075) and attempt 5 with 500 ms jitter (clamped to 2_000).
/// // Assert: attempt 2 returns 1_075 ms and attempt 5 returns 2_000 ms.
/// use clock_port::declaration::{
///     ClockDeclarationError, RetryBackoffBounds, RetryBackoffBoundsParams,
///     RetryBackoffDelayParams,
/// };
///
/// // Arrange
/// let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: 250,
///     max_ceiling_millis: 2_000,
///     max_attempts: 10,
/// })?;
///
/// // Act
/// let uncapped = bounds.compute_backoff_delay(RetryBackoffDelayParams {
///     attempt_index: 2,
///     jitter_millis: 75,
/// })?;
/// let clamped = bounds.compute_backoff_delay(RetryBackoffDelayParams {
///     attempt_index: 5,
///     jitter_millis: 500,
/// })?;
///
/// // Assert
/// assert_eq!(uncapped, 1_075);
/// assert_eq!(clamped, 2_000);
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBackoffBounds {
    pub(super) base_delay_millis: u64,
    pub(super) max_ceiling_millis: u64,
    pub(super) max_attempts: u32,
}

/// Per-attempt parameters consumed by [`RetryBackoffBounds::compute_backoff_delay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBackoffDelayParams {
    /// Zero-based retry attempt index (`0..max_attempts`).
    pub attempt_index: u32,
    /// Bounded additive jitter in milliseconds (`0..=max_ceiling_millis`).
    pub jitter_millis: u64,
}

/// Closed input form descriptor on [`CLOCK_REQUEST_INPUT_SLOT`] computable from declarations and plan parameters before execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockRequestForm {
    /// Calendar wall-clock Unix timestamp sample emitting [`ClockTimestampForm::WallClock`].
    WallClockSample,
    /// Monotonic elapsed-tick sample emitting [`ClockTimestampForm::Monotonic`].
    MonotonicSample,
    /// `τ_soft` or `τ_wallet` freshness check inheriting [`FreshnessWindowBounds`] into [`ClockTimestampForm::FreshnessEvaluated`].
    FreshnessWindowCheck(FreshnessWindowBounds),
    /// `XA-10` retry-backoff wait inheriting [`RetryBackoffBounds`] into [`ClockTimestampForm::RetryWindowCompleted`].
    RetryBackoffWait(RetryBackoffBounds),
}

/// Closed output form descriptor on [`CLOCK_TIMESTAMP_OUTPUT_SLOT`] inherited deterministically from [`ClockRequestForm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockTimestampForm {
    /// Calendar wall-clock Unix timestamp sample output form.
    WallClock,
    /// Monotonic elapsed-tick sample output form.
    Monotonic,
    /// `τ_soft` or `τ_wallet` freshness evaluation output form inheriting [`FreshnessWindowBounds`].
    FreshnessEvaluated(FreshnessWindowBounds),
    /// Completed `XA-10` retry-backoff window output form inheriting [`RetryBackoffBounds`].
    RetryWindowCompleted(RetryBackoffBounds),
}

/// Stage plan parameters fixing required handle authority and input/output clock forms during pre-run fold admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockStagePlanParams {
    /// Minimum [`ClockAuthorityScope`] required by this stage's execution plan.
    pub required_authority_scope: ClockAuthorityScope,
    /// Requested input [`ClockRequestForm`] on [`CLOCK_REQUEST_INPUT_SLOT`].
    pub requested_form: ClockRequestForm,
}

/// Constructor parameters for [`ClockDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockDeclarationConstructorParams {
    /// Selected production member [`ClockIdentifier`].
    pub identifier: ClockIdentifier,
    /// Holder-scoped [`ClockAuthorityScope`] granted to this adapter handle.
    pub granted_authority_scope: ClockAuthorityScope,
    /// Non-empty, ordered, unique set (`1..=MAX_DECLARED_CLOCK_FORMS`) of accepted [`ClockRequestForm`]s.
    pub accepted_request_forms: BTreeSet<ClockRequestForm>,
    /// Post-admission runtime failure capability flag (must be `true` for process-boundary clock adapters).
    pub can_raise_post_admission_refusal_or_failure: bool,
}

/// Static member declaration advertising holder-scoped authority, accepted forms, and non-irreversible effect semantics.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-DECLARATION-VALID@v2, BRANCH-DECLARATION-ACCEPTS-FORM-TRUE, BRANCH-DECLARATION-ACCEPTS-FORM-FALSE, BRANCH-DECLARATION-NO-IRREVERSIBLE-EFFECT, BRANCH-DECLARATION-NO-INNER-SELECTIONS, BRANCH-DECLARATION-INSPECT-POST-ADMISSION-FAILURE
/// // Contract: ClockDeclaration admits an ordered BTreeSet of forms within granted_authority_scope and reports non-irreversible leaf semantics.
/// // Arrange: OsClock declaration under WallAndMonotonicReadOnly accepting WallClockSample and MonotonicSample.
/// // Act: construct ClockDeclaration and query accepts_request_form and lifecycle flags.
/// // Assert: WallClockSample is accepted, unadvertised RetryBackoffWait is rejected, irreversible and inner-selection flags are false, and post-admission flag is true.
/// use std::collections::BTreeSet;
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
///     ClockDeclarationError, ClockIdentifier, ClockRequestForm, RetryBackoffBounds,
///     RetryBackoffBoundsParams,
/// };
///
/// // Arrange
/// let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: 100,
///     max_ceiling_millis: 1_000,
///     max_attempts: 4,
/// })?;
/// let declaration = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([
///         ClockRequestForm::WallClockSample,
///         ClockRequestForm::MonotonicSample,
///     ]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
///
/// // Act
/// let accepts_wall = declaration.accepts_request_form(ClockRequestForm::WallClockSample);
/// let accepts_retry =
///     declaration.accepts_request_form(ClockRequestForm::RetryBackoffWait(retry_bounds));
///
/// // Assert
/// assert!(accepts_wall);
/// assert!(!accepts_retry);
/// assert!(!declaration.performs_irreversible_effect());
/// assert!(!declaration.has_inner_family_selections());
/// assert!(declaration.can_raise_post_admission_refusal_or_failure());
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockDeclaration {
    pub(super) identifier: ClockIdentifier,
    pub(super) granted_authority_scope: ClockAuthorityScope,
    pub(super) accepted_request_forms: BTreeSet<ClockRequestForm>,
    pub(super) can_raise_post_admission_refusal_or_failure: bool,
}

/// Typed request view paired with [`ClockRequestForm`] across [`ClockRequestProduct::encode`] and [`ClockRequestProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockRequestView {
    /// Parameterless wall-clock sample request (`4`-byte `V1` frame).
    WallClockSample,
    /// Parameterless monotonic elapsed-tick sample request (`4`-byte `V1` frame).
    MonotonicSample,
    /// Freshness check request against a wall-clock or monotonic anchor (`30`-byte `V1` frame).
    FreshnessWindowCheck {
        /// Reference anchor timestamp in milliseconds (`>= MIN_WALL_CLOCK_UNIX_MILLIS` when `require_nonzero_unix_anchor` is `true`, `<= MAX_REPRESENTABLE_CLOCK_MILLIS`).
        anchor_millis: u64,
        /// When `true`, compares `anchor_millis` against wall-clock Unix time and enforces nonzero Unix bounds; when `false`, compares against monotonic ticks.
        require_nonzero_unix_anchor: bool,
    },
    /// Cancel-safe `XA-10` retry-backoff wait request (`44`-byte `V1` frame).
    RetryBackoffWait {
        /// Zero-based attempt index (`0..bounds.max_attempts()`).
        attempt_index: u32,
        /// Bounded additive jitter in milliseconds (`0..=bounds.max_ceiling_millis()`).
        jitter_millis: u64,
        /// Checked ceiling-clamped total wait duration matching [`RetryBackoffBounds::compute_backoff_delay`].
        computed_wait_millis: u64,
    },
}

/// Encoder parameters consumed by [`ClockRequestProduct::encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeClockRequestParams {
    /// Emitted [`ClockRequestForm`] descriptor stored alongside the canonical `V1` frame.
    pub form: ClockRequestForm,
    /// Typed [`ClockRequestView`] whose invariants must conform to `form`.
    pub view: ClockRequestView,
}

/// Additive-versioned boundary product wrapper on [`CLOCK_REQUEST_INPUT_SLOT`] holding a private [`ClockRequestForm`] and canonical frame.
///
/// # Examples
///
/// ```
/// // Covers: XA-10@v3, BRANCH-REQUEST-ENCODE-VALID, BRANCH-REQUEST-PRODUCT-INSPECT-FORM, BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH, BRANCH-REQUEST-DECODE-VALID
/// // Contract: ClockRequestProduct encodes a conforming RetryBackoffWait view into a 44-byte V1 frame and decodes back to the exact ClockRequestView.
/// // Arrange: RetryBackoffBounds (base 100 ms, ceiling 5_000 ms, 6 attempts) and attempt 1 with 25 ms jitter (computed wait 225 ms).
/// // Act: encode ClockRequestProduct, read form() and encoded_byte_length(), and decode via decode_receipt.
/// // Assert: form matches, encoded_byte_length equals 44, and decode_receipt returns the original ClockRequestView.
/// use clock_port::declaration::{
///     ClockDeclarationError, ClockRequestForm, ClockRequestProduct, ClockRequestView,
///     EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffBoundsParams,
/// };
///
/// // Arrange
/// let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: 100,
///     max_ceiling_millis: 5_000,
///     max_attempts: 6,
/// })?;
/// let form = ClockRequestForm::RetryBackoffWait(bounds);
/// let view = ClockRequestView::RetryBackoffWait {
///     attempt_index: 1,
///     jitter_millis: 25,
///     computed_wait_millis: 225,
/// };
///
/// // Act
/// let product = ClockRequestProduct::encode(EncodeClockRequestParams { form, view })?;
/// let decoded = product.decode_receipt(form)?;
///
/// // Assert
/// assert_eq!(product.form(), form);
/// assert_eq!(product.encoded_byte_length(), 44);
/// assert_eq!(decoded, view);
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockRequestProduct {
    pub(super) form: ClockRequestForm,
    pub(super) encoding: Vec<u8>,
}

/// Typed timestamp view paired with [`ClockTimestampForm`] across [`ClockTimestampProduct::encode`] and [`ClockTimestampProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockTimestampView {
    /// Emitted wall-clock Unix timestamp in milliseconds (`12`-byte `V1` frame).
    WallClock {
        /// Nonzero wall-clock Unix timestamp (`MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
        unix_millis: u64,
    },
    /// Emitted monotonic elapsed-tick timestamp in milliseconds (`12`-byte `V1` frame).
    Monotonic {
        /// Monotonic elapsed milliseconds (`0..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
        monotonic_millis: u64,
    },
    /// Emitted `XA-06` freshness evaluation receipt (`55`-byte `V1` frame).
    FreshnessEvaluated {
        /// Reference anchor timestamp in milliseconds.
        anchor_millis: u64,
        /// Sampled wall-clock Unix timestamp (`MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
        evaluated_unix_millis: u64,
        /// Sampled monotonic timestamp (`0..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
        evaluated_monotonic_millis: u64,
        /// Selects `evaluated_unix_millis` when `true` and `evaluated_monotonic_millis` when `false` for [`FreshnessWindowBounds::evaluate_freshness`].
        require_nonzero_unix_anchor: bool,
        /// Verified [`FreshnessEvaluation`] matching [`FreshnessWindowBounds::evaluate_freshness`].
        evaluation: FreshnessEvaluation,
    },
    /// Emitted `XA-10` retry-window completion receipt (`48`-byte `V1` frame).
    RetryWindowCompleted {
        /// Monotonic timestamp recorded immediately before sleeping (`0..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
        started_monotonic_millis: u64,
        /// Monotonic timestamp recorded after sleep completion (`started_monotonic_millis + waited_millis..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
        completed_monotonic_millis: u64,
        /// Positive completed wait duration (`MIN_RETRY_DELAY_MILLIS..=bounds.max_ceiling_millis()`).
        waited_millis: u64,
    },
}

/// Encoder parameters consumed by [`ClockTimestampProduct::encode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeClockTimestampParams {
    /// Emitted [`ClockTimestampForm`] descriptor stored alongside the canonical `V1` frame.
    pub form: ClockTimestampForm,
    /// Typed [`ClockTimestampView`] whose invariants must conform to `form`.
    pub view: ClockTimestampView,
}

/// Additive-versioned boundary product wrapper on [`CLOCK_TIMESTAMP_OUTPUT_SLOT`] holding a private [`ClockTimestampForm`] and canonical frame.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-TIMESTAMP-ENCODE-VALID, BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM, BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH, BRANCH-TIMESTAMP-DECODE-VALID
/// // Contract: ClockTimestampProduct encodes a conforming WallClock view into a 12-byte V1 frame and decodes back to the exact ClockTimestampView.
/// // Arrange: ClockTimestampForm::WallClock and unix_millis = 1_700_000_000_123.
/// // Act: encode ClockTimestampProduct, inspect form() and encoded_byte_length(), and decode via decode_receipt.
/// // Assert: form equals WallClock, encoded_byte_length equals 12, and decode_receipt returns WallClock { unix_millis: 1_700_000_000_123 }.
/// use clock_port::declaration::{
///     ClockDeclarationError, ClockTimestampForm, ClockTimestampProduct, ClockTimestampView,
///     EncodeClockTimestampParams,
/// };
///
/// // Arrange
/// let form = ClockTimestampForm::WallClock;
/// let view = ClockTimestampView::WallClock {
///     unix_millis: 1_700_000_000_123,
/// };
///
/// // Act
/// let product = ClockTimestampProduct::encode(EncodeClockTimestampParams { form, view })?;
/// let decoded = product.decode_receipt(form)?;
///
/// // Assert
/// assert_eq!(product.form(), form);
/// assert_eq!(product.encoded_byte_length(), 12);
/// assert_eq!(decoded, view);
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockTimestampProduct {
    pub(super) form: ClockTimestampForm,
    pub(super) encoding: Vec<u8>,
}
