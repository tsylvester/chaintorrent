//! Public `test-support` substitute constants, fault and service-state identifiers, member error, stateful [`ClockPortSubstitute`], and four-slot [`super::run_clock_port_contract`] runner types for [`super`].

use std::collections::VecDeque;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, StageIdempotencyKey};

use crate::call::{CallClockDeps, ClockPortHandle};
use crate::declaration::{
    ClockDeclaration, ClockDeclarationError, ClockFreshnessVerdict, ClockIdentifier,
    ClockOperationKind, ClockRequestForm, FreshnessWindowBounds, RetryBackoffBounds,
};
use crate::error::{ClockDisposition, ClockError};

/// Default initial calendar wall-clock Unix timestamp in milliseconds (`1_700_000_000_000`).
pub const DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

/// Default initial process-monotonic elapsed timestamp in milliseconds (`10_000`).
pub const DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS: u64 = 10_000_u64;

/// Default automatic per-sample forward step in milliseconds (`0`, stationary until explicit advancement or retry wait).
pub const DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS: u64 = 0_u64;

/// Maximum number of FIFO one-shot [`ClockSubstituteFault`] entries queued in [`ClockPortSubstitute`] (`64`).
pub const MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS: usize = 64_usize;

/// Closed concrete-independent outer-edge and post-sample fault identifier injected into [`ClockPortSubstitute`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-FAULT-SPELLING@v2, BRANCH-SUBSTITUTE-FAULT-PRE-EFFECT-DISPOSITION@v2, BRANCH-SUBSTITUTE-FAULT-VALUE-REFUSAL-DISPOSITION, BRANCH-SUBSTITUTE-SERVICE-STATE-OPERATIONAL, BRANCH-SUBSTITUTE-SERVICE-STATE-FAULT-LATCH@v2, BRANCH-FAULT-PROBE-MODE-SPELLING
/// // Contract: closed substitute fault, service-state, and fault-probe identifiers render distinct snake-case spellings and single-source ClockDisposition classification.
/// // Arrange: SourceUnavailable and ReadingCorrupted faults, Operational and FaultLatch(DeadlineElapsed) service states, and Mandatory and OmittedForLiveService probe modes.
/// // Act: inspect name() across all identifiers and disposition() across pre-effect and post-sample faults.
/// // Assert: spellings match canonical snake-case names, SourceUnavailable classifies as PreEffectFailure, and ReadingCorrupted classifies as ValueRefusal.
/// use clock_port::error::ClockDisposition;
/// use clock_port::port_substitute::{
///     ClockFaultProbeMode, ClockSubstituteFault, ClockSubstituteServiceState,
/// };
///
/// // Arrange
/// let unavailable = ClockSubstituteFault::SourceUnavailable;
/// let corrupted = ClockSubstituteFault::ReadingCorrupted;
/// let operational = ClockSubstituteServiceState::Operational;
/// let latched = ClockSubstituteServiceState::FaultLatch(ClockSubstituteFault::DeadlineElapsed);
/// let mandatory = ClockFaultProbeMode::Mandatory;
/// let omitted = ClockFaultProbeMode::OmittedForLiveService;
///
/// // Act
/// let unavailable_name = unavailable.name();
/// let unavailable_disposition = unavailable.disposition();
/// let corrupted_name = corrupted.name();
/// let corrupted_disposition = corrupted.disposition();
/// let operational_name = operational.name();
/// let latched_name = latched.name();
/// let mandatory_name = mandatory.name();
/// let omitted_name = omitted.name();
///
/// // Assert
/// assert_eq!(unavailable_name, "source_unavailable");
/// assert_eq!(unavailable_disposition, ClockDisposition::PreEffectFailure);
/// assert_eq!(corrupted_name, "reading_corrupted");
/// assert_eq!(corrupted_disposition, ClockDisposition::ValueRefusal);
/// assert_eq!(operational_name, "operational");
/// assert_eq!(latched_name, "deadline_elapsed");
/// assert_eq!(mandatory_name, "mandatory");
/// assert_eq!(omitted_name, "omitted_for_live_service");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockSubstituteFault {
    /// Simulated operating-system hardware, pre-epoch, or out-of-range clock fault (`"source_unavailable"`).
    SourceUnavailable,
    /// Simulated adapter operational deadline expiry before `IClockPort::wait_retry` completion (`"deadline_elapsed"`).
    DeadlineElapsed,
    /// Simulated out-of-bounds or post-wait monotonic-regressed raw reading rejected by post-sample encoding (`"reading_corrupted"`).
    ReadingCorrupted,
}

/// Closed initial or runtime service-state configuration for [`ClockPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockSubstituteServiceState {
    /// Normal advancing or stationary deterministic timekeeping (`"operational"`).
    Operational,
    /// Persistently latched outer-edge or post-sample fault state delegating canonical spelling to [`ClockSubstituteFault::name`].
    FaultLatch(ClockSubstituteFault),
}

/// Closed outer-edge fault-verification policy consumed by [`ClockPortContractParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockFaultProbeMode {
    /// Requires `pre_effect_fault_port` to be `Some(...)` and verifies outer-edge `PreEffectFailure` classification (`"mandatory"`).
    Mandatory,
    /// Explicitly omits outer-edge fault probing for out-of-band live OS verification runs (`"omitted_for_live_service"`).
    OmittedForLiveService,
}

/// Uniquely owned thread-safe member error emitted by [`ClockPortSubstitute`] constructors, control transitions, and [`crate::port::IClockPort::read`] / [`crate::port::IClockPort::wait_retry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSubstituteError {
    /// Initial wall-clock Unix timestamp fell below [`crate::declaration::MIN_WALL_CLOCK_UNIX_MILLIS`] (`0_u64`).
    ZeroInitialWallClock,
    /// Initial timestamp reading or `auto_step_millis` exceeded [`crate::declaration::MAX_REPRESENTABLE_CLOCK_MILLIS`].
    TimestampOutOfBounds {
        /// Rejected timestamp or step duration in milliseconds.
        actual_millis: u64,
        /// Maximum representable non-negative signed-64-bit millisecond ceiling.
        max_millis: u64,
    },
    /// Initial `queued_faults` length or `enqueue_fault` exceeded [`MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS`] (`64`).
    FaultQueueOverflow {
        /// Rejected fault queue entry count.
        actual_count: usize,
        /// Maximum admitted FIFO fault queue length (`64`).
        max_count: usize,
    },
    /// Checked forward clock advancement or post-sample step overflowed `u64` or exceeded [`crate::declaration::MAX_REPRESENTABLE_CLOCK_MILLIS`].
    ClockStepOverflow {
        /// Pre-step timestamp reading in milliseconds.
        base_millis: u64,
        /// Forward step delta in milliseconds.
        delta_millis: u64,
        /// Maximum representable millisecond ceiling.
        max_millis: u64,
    },
    /// Backward wall-clock regression received `backward_delta_millis == 0_u64`.
    ZeroWallRegressionDelta,
    /// Backward wall-clock regression underflowed `u64` or dropped below [`crate::declaration::MIN_WALL_CLOCK_UNIX_MILLIS`].
    WallRegressionBelowFloor {
        /// Current wall-clock Unix timestamp prior to attempted regression.
        current_wall_unix_millis: u64,
        /// Requested backward skew delta in milliseconds.
        backward_delta_millis: u64,
        /// Minimum admitted wall-clock Unix timestamp (`1_u64`).
        min_wall_unix_millis: u64,
    },
    /// [`crate::declaration::ClockRequestProduct::decode_receipt`] rejected a corrupt or out-of-bounds canonical request frame.
    MalformedRequestReceipt {
        /// Underlying receipt-decoder error from [`crate::declaration`].
        source: ClockDeclarationError,
    },
    /// Post-sample freshness evaluation or [`crate::declaration::ClockTimestampProduct::encode`] rejected an out-of-bounds or completion-regressed reading.
    TimestampEncodingRejected {
        /// Underlying declaration or timestamp-encoding error from [`crate::declaration`].
        source: ClockDeclarationError,
    },
    /// Active latched or FIFO-dequeued outer-edge [`ClockSubstituteFault`] rejected the decoded clock operation.
    InjectedFaultTriggered {
        /// Active pre-effect substitute fault variant.
        fault: ClockSubstituteFault,
        /// Decoded cohesive clock operation kind rejected by `fault`.
        operation: ClockOperationKind,
    },
}

/// Named two-arm return alias for [`ClockPortSubstitute::try_new`].
pub type ClockPortSubstituteReturn = Result<ClockPortSubstitute, ClockSubstituteError>;

/// Named two-arm return alias for [`ClockPortSubstitute::advance_clock`], [`ClockPortSubstitute::regress_wall_clock`], and [`ClockPortSubstitute::enqueue_fault`].
pub type ClockSubstituteSnapshotReturn = Result<ClockSubstituteSnapshot, ClockSubstituteError>;

pub(super) type SubstituteMillisReturn = Result<u64, ClockSubstituteError>;

/// Constructor parameters consumed by [`ClockPortSubstitute::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockPortSubstituteConstructorParams {
    /// Immutable holder-scoped [`ClockDeclaration`] advertised by this substitute.
    pub declaration: ClockDeclaration,
    /// Initial operational or latched-fault service state.
    pub initial_service_state: ClockSubstituteServiceState,
    /// Initial calendar wall-clock Unix timestamp in milliseconds (`MIN_WALL_CLOCK_UNIX_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
    pub initial_wall_unix_millis: u64,
    /// Initial process-monotonic timestamp in milliseconds (`0..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
    pub initial_monotonic_millis: u64,
    /// Automatic forward millisecond step applied after each successful invocation (`0..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
    pub auto_step_millis: u64,
    /// When `true`, `RetryBackoffWait` advances `current_wall_unix_millis` alongside `current_monotonic_millis` by `computed_wait_millis`.
    pub couple_retry_wait_to_wall_clock: bool,
    /// Bounded FIFO queue (`0..=MAX_CLOCK_SUBSTITUTE_QUEUED_FAULTS`) of one-shot faults consumed when `service_state` is `Operational`.
    pub queued_faults: Vec<ClockSubstituteFault>,
}

/// Point-in-time read-only state and counter snapshot inspected from [`ClockPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockSubstituteSnapshot {
    /// Current operational or latched-fault service state.
    pub service_state: ClockSubstituteServiceState,
    /// Current simulated calendar wall-clock Unix timestamp in milliseconds.
    pub current_wall_unix_millis: u64,
    /// Current simulated process-monotonic timestamp in milliseconds.
    pub current_monotonic_millis: u64,
    /// Configured automatic per-sample forward step in milliseconds.
    pub auto_step_millis: u64,
    /// Whether `RetryBackoffWait` couples `computed_wait_millis` into `current_wall_unix_millis`.
    pub couple_retry_wait_to_wall_clock: bool,
    /// Remaining FIFO one-shot fault count in `queued_faults`.
    pub queued_fault_count: usize,
    /// Saturating count of [`crate::port::IClockPort::read`] and polled [`crate::port::IClockPort::wait_retry`] calls observed on this state core.
    pub invocation_count: u64,
    /// Saturating total of `computed_wait_millis` completed across `RetryBackoffWait` calls.
    pub accumulated_retry_wait_millis: u64,
}

/// Forward clock-advancement parameters consumed by [`ClockPortSubstitute::advance_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSubstituteClockParams {
    /// Non-negative forward wall-clock step in milliseconds.
    pub wall_delta_millis: u64,
    /// Non-negative forward monotonic step in milliseconds.
    pub monotonic_delta_millis: u64,
}

/// Backward wall-clock skew parameters consumed by [`ClockPortSubstitute::regress_wall_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegressSubstituteWallClockParams {
    /// Strictly positive backward wall-clock delta in milliseconds (`>= 1`).
    pub backward_delta_millis: u64,
}

/// Service-state update parameters consumed by [`ClockPortSubstitute::set_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetSubstituteServiceStateParams {
    /// Replacement [`ClockSubstituteServiceState`] (`Operational` or `FaultLatch(fault)`).
    pub service_state: ClockSubstituteServiceState,
}

/// One-shot FIFO fault injection parameters consumed by [`ClockPortSubstitute::enqueue_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnqueueSubstituteFaultParams {
    /// Fault variant appended to the back of the substitute's FIFO fault queue.
    pub fault: ClockSubstituteFault,
}

pub(super) struct ClockSubstituteStateCore {
    pub(super) service_state: ClockSubstituteServiceState,
    pub(super) current_wall_unix_millis: u64,
    pub(super) current_monotonic_millis: u64,
    pub(super) auto_step_millis: u64,
    pub(super) couple_retry_wait_to_wall_clock: bool,
    pub(super) queued_faults: VecDeque<ClockSubstituteFault>,
    pub(super) invocation_count: u64,
    pub(super) accumulated_retry_wait_millis: u64,
}

/// Controllable advancing stateful [`crate::port::IClockPort`] substitute sharing a single synchronous state core across clones.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-SUBSTITUTE-TRY-NEW-VALID, BRANCH-SUBSTITUTE-INSPECT-DECLARATION, BRANCH-SUBSTITUTE-SNAPSHOT, BRANCH-SUBSTITUTE-ADVANCE-VALID, BRANCH-SUBSTITUTE-REGRESS-VALID, BRANCH-SUBSTITUTE-READ-FRESHNESS-WINDOW-CHECK, BRANCH-SUBSTITUTE-WAIT-RETRY-BACKOFF-COMPLETED
/// // Contract: cloning ClockPortSubstitute into CallClockDeps shares mutable clocks across instantaneous XA-10 retry waits, advance_clock, and backward XA-06 wall-clock regressions.
/// // Arrange: default four-form ClockPortSubstitute cloned into CallClockDeps, a 250 ms RetryBackoffWait call, a 100 ms forward step, and a 1_000 ms backward wall-clock regression ahead of a FreshnessWindowCheck anchored at the post-advance wall clock.
/// // Act: dispatch RetryBackoffWait through wait_clock_retry, advance_clock, regress_wall_clock, and dispatch FreshnessWindowCheck synchronously through read_clock.
/// // Assert: retry wait completes with waited_millis 250 without sleeping, wall regression leaves monotonic ticks non-decreasing, FreshnessWindowCheck reports ClockRegressionDetected with delta_millis 1_000, and snapshot() matches expected counters and timestamps.
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::call::{
///     CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
///     WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
///     build_call_clock_payload, build_wired_clock_member, read_clock, wait_clock_retry,
/// };
/// use clock_port::declaration::{
///     ClockFreshnessVerdict, ClockIdentifier, ClockRequestForm, ClockRequestProductOverrides,
///     ClockRequestView, ClockStagePlanParamsOverrides, ClockTimestampForm, ClockTimestampView,
///     FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
///     build_clock_stage_plan_params, build_freshness_evaluation, build_freshness_window_bounds,
///     build_retry_backoff_bounds, FreshnessEvaluationOverrides,
/// };
/// use clock_port::port::ClockInvocationEnvelope;
/// use clock_port::port_substitute::{
///     AdvanceSubstituteClockParamsOverrides, ClockPortSubstituteConstructorParamsOverrides,
///     ClockSubstituteSnapshotOverrides, DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
///     DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS, RegressSubstituteWallClockParamsOverrides,
///     build_advance_substitute_clock_params, build_clock_port_substitute,
///     build_clock_substitute_snapshot, build_regress_substitute_wall_clock_params,
/// };
///
/// // Arrange
/// let substitute =
///     build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides::default());
/// let declaration = substitute.declaration().clone();
/// let deps = build_call_clock_deps(
///     BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         build_wired_clock_member(
///             Box::new(substitute.clone()),
///             WiredClockMemberOverrides {
///                 declaration: Some(declaration),
///             },
///         ),
///     )]),
///     CallClockDepsOverrides::default(),
/// );
/// let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
/// let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
/// let retry_params = build_call_clock_params(CallClockParamsOverrides {
///     identifier: None,
///     plan_params: Some(build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
///         required_authority_scope: None,
///         requested_form: Some(retry_form),
///     })),
/// });
/// let retry_payload = build_call_clock_payload(CallClockPayloadOverrides {
///     idempotency_key: None,
///     envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
///         ClockRequestProductOverrides {
///             form: Some(retry_form),
///             view: None,
///         },
///     ))),
/// });
/// let advance_params = build_advance_substitute_clock_params(
///     AdvanceSubstituteClockParamsOverrides {
///         wall_delta_millis: Some(100_u64),
///         monotonic_delta_millis: Some(100_u64),
///     },
/// );
/// let regress_params = build_regress_substitute_wall_clock_params(
///     RegressSubstituteWallClockParamsOverrides {
///         backward_delta_millis: Some(1_000_u64),
///     },
/// );
/// let freshness_bounds =
///     build_freshness_window_bounds(FreshnessWindowBoundsOverrides::default());
/// let freshness_form = ClockRequestForm::FreshnessWindowCheck(freshness_bounds);
/// let post_advance_wall = DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS + 350_u64;
/// let freshness_params = build_call_clock_params(CallClockParamsOverrides {
///     identifier: None,
///     plan_params: Some(build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
///         required_authority_scope: None,
///         requested_form: Some(freshness_form),
///     })),
/// });
/// let freshness_payload = build_call_clock_payload(CallClockPayloadOverrides {
///     idempotency_key: None,
///     envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
///         ClockRequestProductOverrides {
///             form: Some(freshness_form),
///             view: Some(ClockRequestView::FreshnessWindowCheck {
///                 anchor_millis: post_advance_wall,
///                 require_nonzero_unix_anchor: true,
///             }),
///         },
///     ))),
/// });
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut retry_future = wait_clock_retry(&deps, retry_params, retry_payload);
/// let retry_poll = retry_future.as_mut().poll(&mut context);
/// let advanced_snapshot = substitute.advance_clock(advance_params)?;
/// let regressed_snapshot = substitute.regress_wall_clock(regress_params)?;
/// let freshness_result = read_clock(&deps, freshness_params, freshness_payload);
/// let final_snapshot = substitute.snapshot();
///
/// // Assert
/// let retry_view = match retry_poll {
///     Poll::Ready(Ok(product)) => {
///         Some(product.decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds))?)
///     }
///     Poll::Ready(Err(_)) | Poll::Pending => None,
/// };
/// assert_eq!(
///     retry_view,
///     Some(ClockTimestampView::RetryWindowCompleted {
///         started_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
///         completed_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 250_u64,
///         waited_millis: 250_u64,
///     })
/// );
/// assert_eq!(advanced_snapshot.current_wall_unix_millis, post_advance_wall);
/// assert_eq!(
///     regressed_snapshot.current_monotonic_millis,
///     DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 350_u64
/// );
/// let freshness_view = match freshness_result {
///     Ok(product) => Some(
///         product.decode_receipt(ClockTimestampForm::FreshnessEvaluated(freshness_bounds))?,
///     ),
///     Err(_) => None,
/// };
/// assert_eq!(
///     freshness_view,
///     Some(ClockTimestampView::FreshnessEvaluated {
///         anchor_millis: post_advance_wall,
///         evaluated_unix_millis: post_advance_wall - 1_000_u64,
///         evaluated_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 350_u64,
///         require_nonzero_unix_anchor: true,
///         evaluation: build_freshness_evaluation(FreshnessEvaluationOverrides {
///             verdict: Some(ClockFreshnessVerdict::ClockRegressionDetected),
///             delta_millis: Some(1_000_u64),
///         }),
///     })
/// );
/// assert_eq!(
///     final_snapshot,
///     build_clock_substitute_snapshot(ClockSubstituteSnapshotOverrides {
///         current_wall_unix_millis: Some(post_advance_wall - 1_000_u64),
///         current_monotonic_millis: Some(
///             DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS + 350_u64
///         ),
///         invocation_count: Some(2_u64),
///         accumulated_retry_wait_millis: Some(250_u64),
///         ..ClockSubstituteSnapshotOverrides::default()
///     })
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct ClockPortSubstitute {
    pub(super) declaration: ClockDeclaration,
    pub(super) state: Arc<Mutex<ClockSubstituteStateCore>>,
}

/// Uniquely owned thread-safe port-contract violation returned by [`super::run_clock_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClockPortContractViolation {
    /// Target `params.identifier` is absent from `deps.call_deps.members`.
    UnwiredTargetIdentifier {
        /// Unwired target member identifier.
        identifier: ClockIdentifier,
    },
    /// `params.fault_probe_mode` is [`ClockFaultProbeMode::Mandatory`] while `deps.pre_effect_fault_port` is `None`.
    MissingRequiredFaultProbe,
    /// Per-sample child [`StageIdempotencyKey`] derivation failed against `payload.base_idempotency_key`.
    IdempotencyPrimitives {
        /// Underlying idempotency key derivation error.
        source: IdempotencyPrimitiveError,
    },
    /// Valid request under an accepted [`ClockRequestForm`] returned `Err(error)` across [`crate::call::read_clock`]/[`crate::call::wait_clock_retry`] or direct [`crate::port::IClockPort::read`]/[`crate::port::IClockPort::wait_retry`].
    PositiveInvocationFailed {
        /// Accepted clock request form being verified.
        form: ClockRequestForm,
        /// Triggering family error surfaced unchanged.
        error: ClockError,
    },
    /// Emitted [`crate::declaration::ClockTimestampProduct`] failed `decode_receipt` conformance verification (or probe request encoding failed).
    ClockDeclaration {
        /// Underlying receipt-decode or request-encode validation error.
        source: ClockDeclarationError,
    },
    /// Authority, descriptor, divergence, or `ResumeByKey` refusal probe failed to refuse fail-closed on `CLOCK_REQUEST_INPUT_SLOT`.
    ReceiptRefusalViolated {
        /// Attempted or diverging clock request form whose receipt refusal failed.
        attempted_form: ClockRequestForm,
    },
    /// Malformed [`crate::declaration::ClockRequestProduct`] under an accepted [`ClockRequestForm`] failed to classify as `ValueRefusal` with an opaque member source.
    MalformedInputMisclassified {
        /// Accepted outer clock request form under which the malformed product ran.
        accepted_form: ClockRequestForm,
        /// Observed failure disposition (`None` when the malformed request succeeded with `Ok`).
        observed_disposition: Option<ClockDisposition>,
    },
    /// Sequential `MonotonicSample` readings or pre-/post-`RetryBackoffWait` monotonic samples regressed (`observed_millis < previous_millis`).
    MonotonicRegressionObserved {
        /// Earlier monotonic timestamp reading in milliseconds.
        previous_millis: u64,
        /// Regressed subsequent monotonic timestamp reading in milliseconds.
        observed_millis: u64,
    },
    /// `FreshnessWindowCheck(bounds)` echoed a mismatched anchor or flag or yielded `observed_verdict != expected_verdict`.
    FreshnessTransitionViolated {
        /// Verified `XA-06` freshness window bounds.
        bounds: FreshnessWindowBounds,
        /// Expected freshness verdict computed from `bounds.evaluate_freshness`.
        expected_verdict: ClockFreshnessVerdict,
        /// Observed freshness verdict decoded from the emitted product.
        observed_verdict: ClockFreshnessVerdict,
    },
    /// `RetryBackoffWait(bounds)` completed with `waited_millis != expected_wait_millis`.
    RetryWaitAccountingViolated {
        /// Verified `XA-10` retry backoff bounds.
        bounds: RetryBackoffBounds,
        /// Expected backoff wait duration in milliseconds.
        expected_wait_millis: u64,
        /// Observed completed `waited_millis` decoded from the emitted product.
        observed_wait_millis: u64,
    },
    /// `deps.pre_effect_fault_port` failed to return `Err(ClockError)` with `ClockDisposition::PreEffectFailure` and an opaque member source.
    OuterEdgeFaultMisclassified {
        /// Accepted clock request form probed against `pre_effect_fault_port`.
        form: ClockRequestForm,
        /// Observed failure disposition (`None` when the fault probe succeeded with `Ok`).
        observed_disposition: Option<ClockDisposition>,
    },
}

/// Collaborator container consumed by [`super::run_clock_port_contract`] pairing wired [`CallClockDeps`] with an optional outer-edge fault probe port.
pub struct ClockPortContractDeps {
    /// Wired family-call dependencies under verification.
    pub call_deps: CallClockDeps,
    /// Optional dynamically dispatchable handle configured in an outer-edge `PreEffectFailure` state.
    pub pre_effect_fault_port: Option<ClockPortHandle>,
}

/// Target member, sample budget, deterministic seed, and fault-probe policy consumed by [`super::run_clock_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockPortContractParams {
    /// Target wired member [`ClockIdentifier`] to verify.
    pub identifier: ClockIdentifier,
    /// Non-zero count of seeded interior samples generated per accepted request form.
    pub sample_count_per_form: NonZeroUsize,
    /// Deterministic 64-bit seed driving valid and malformed request generation.
    pub deterministic_seed: u64,
    /// Explicit outer-edge `PreEffectFailure` probe policy (`Mandatory` or `OmittedForLiveService`).
    pub fault_probe_mode: ClockFaultProbeMode,
}

/// Per-run base idempotency context and child issue timestamp consumed by [`super::run_clock_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockPortContractPayload {
    /// Enclosing [`StageIdempotencyKey`] from which per-probe child keys are derived.
    pub base_idempotency_key: StageIdempotencyKey,
    /// Unix timestamp in milliseconds supplied to `StageIdempotencyKey::derive_child` (`>= base_idempotency_key.issued_at_unix_millis()`).
    pub sample_key_issued_at_unix_millis: u64,
}

/// Summary verification report returned by [`super::run_clock_port_contract`] when every port contract obligation passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClockPortContractReport {
    /// Verified member [`ClockIdentifier`].
    pub verified_member: ClockIdentifier,
    /// Count of accepted [`ClockRequestForm`] descriptors verified.
    pub verified_form_count: usize,
    /// Total positive multi-sample checks verified across `read_clock`/`wait_clock_retry` and direct `IClockPort::read`/`IClockPort::wait_retry`.
    pub positive_sample_count: usize,
    /// Total receipt-before-decode and malformed-encoding refusal checks verified.
    pub refusal_check_count: usize,
    /// Total monotonic non-regression, `XA-06` freshness transition, and `XA-10` retry-wait checks verified.
    pub state_transition_check_count: usize,
    /// Total outer-edge `PreEffectFailure` checks verified on `pre_effect_fault_port`.
    pub fault_probe_check_count: usize,
}

/// Direct two-arm return alias for [`super::run_clock_port_contract`].
pub type ClockPortContractReturn = Result<ClockPortContractReport, ClockPortContractViolation>;

/// Heap-allocated, pinned, sendable future resolving to [`ClockPortContractReturn`] for `'a`.
pub type ClockPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClockPortContractReturn> + Send + 'a>>;

/// Trusted four-slot function-pointer signature matching [`super::run_clock_port_contract`].
pub type RunClockPortContractFn = for<'a> fn(
    &'a ClockPortContractDeps,
    ClockPortContractParams,
    ClockPortContractPayload,
) -> ClockPortContractFuture<'a>;

pub(super) type ContractKeyReturn = Result<StageIdempotencyKey, ClockPortContractViolation>;
pub(super) type ContractRequestReturn =
    Result<crate::declaration::ClockRequestProduct, ClockPortContractViolation>;
pub(super) type ContractRequestsReturn =
    Result<Vec<crate::declaration::ClockRequestProduct>, ClockPortContractViolation>;
pub(super) type ContractTimestampViewReturn =
    Result<crate::declaration::ClockTimestampView, ClockPortContractViolation>;
pub(super) type ContractMillisReturn = Result<u64, ClockPortContractViolation>;
pub(super) type ContractStepReturn = Result<(), ClockPortContractViolation>;
