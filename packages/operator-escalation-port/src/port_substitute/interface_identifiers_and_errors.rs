//! Constants, closed service-state/fault-coverage/check identifiers, secret-free error types, and named two-arm return and future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, ObservedSettlementFactKind, StageIdempotencyKey,
};
use idempotency_store_port::error::IdempotencyStoreError;

use crate::call::{
    MAX_CONTRACT_SAMPLES_PER_FORM, MIN_CONTRACT_SAMPLES_PER_FORM, OperatorEscalationContractError,
};
use crate::declaration::OperatorEscalationDeclarationError;
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationRefusalKind,
};
use crate::reconcile::OperatorEscalationReconcileErrorReturn;

use super::interface_contract::{
    OperatorEscalationPortContractReport, OperatorEscalationSubstituteSubjectFactory,
    PreparedEscalationPortContractSubject,
};
use super::interface_substitute::{
    EscalationSubstituteClockAdvanced, EscalationSubstituteStateTransitioned,
    OperatorEscalationPortSubstitute,
};

/// Fixed `256`-bit `SecretFormDescriptor::WrappingKey` byte width used by `test-support` builders for deterministic `KMAC256` alert fingerprinting without operating-system entropy (`32`).
pub const DEFAULT_SUBSTITUTE_DIGEST_SECRET_BYTES: usize = 32;

/// Default virtual-clock in-flight lease duration in Unix milliseconds (`5_000`), within `MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`.
pub const DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS: u64 = 5_000_u64;

/// Default virtual-clock retention duration in Unix milliseconds (`60_000`), `>= DEFAULT_SUBSTITUTE_LEASE_DURATION_MILLIS`.
pub const DEFAULT_SUBSTITUTE_RETENTION_DURATION_MILLIS: u64 = 60_000_u64;

/// Minimum permitted `sample_count_per_form` for [`super::run_operator_escalation_port_contract`] (`1_u32`).
pub const MIN_PORT_CONTRACT_SAMPLES_PER_FORM: u32 = MIN_CONTRACT_SAMPLES_PER_FORM;

/// Maximum permitted `sample_count_per_form` for [`super::run_operator_escalation_port_contract`] (`256_u32`).
pub const MAX_PORT_CONTRACT_SAMPLES_PER_FORM: u32 = MAX_CONTRACT_SAMPLES_PER_FORM;

/// Default `sample_count_per_form` for [`super::run_operator_escalation_port_contract`] (`8_u32`).
pub const DEFAULT_PORT_CONTRACT_SAMPLES_PER_FORM: u32 = 8_u32;

/// Closed explicit service state governing outer-edge refusal, in-flight interruption, post-commit response loss, and observed counterparty rejection on [`OperatorEscalationPortSubstitute`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationSubstituteState::ALL is strictly ascending under Ord and maps each variant to its canonical snake-case spelling.
/// // Arrange: OperatorEscalationSubstituteState::ALL.
/// // Act: project canonical spellings via name() and compare adjacent variants under Ord.
/// // Assert: spellings match all seven declared names and ALL is strictly ascending.
/// use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;
///
/// // Arrange
/// let all = OperatorEscalationSubstituteState::ALL;
///
/// // Act
/// let spellings = all.map(OperatorEscalationSubstituteState::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "healthy",
///         "channel_unavailable_before_effect",
///         "sink_policy_value_rejected",
///         "interrupted_in_flight_before_record",
///         "response_lost_after_sink_commit",
///         "post_settlement_notification_failed",
///         "observed_service_rejection_settled",
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationSubstituteState {
    /// Normal operational state committing deduplicated incidents and returning `Ok` (`"healthy"`).
    Healthy,
    /// Outer-edge pre-effect IPC channel unavailability refusing before payload decode or lease acquisition (`"channel_unavailable_before_effect"`).
    ChannelUnavailableBeforeEffect,
    /// Outer-edge sink intake policy rejection refusing before lease acquisition (`"sink_policy_value_rejected"`).
    SinkPolicyValueRejected,
    /// Simulated in-flight crash persisting an unsettled fenced lease and returning `AmbiguousInFlightFailure` (`"interrupted_in_flight_before_record"`).
    InterruptedInFlightBeforeRecord,
    /// Simulated post-commit response loss committing the incident and returning `AmbiguousInFlightFailure` (`"response_lost_after_sink_commit"`).
    ResponseLostAfterSinkCommit,
    /// Simulated post-settlement operator notification failure committing the incident and returning `SettledPostEffectFailure` (`"post_settlement_notification_failed"`).
    PostSettlementNotificationFailed,
    /// Simulated counterparty rejection committing a data-only `ObservedSettlementOutcome` and returning `SettledPostEffectFailure` (`"observed_service_rejection_settled"`).
    ObservedServiceRejectionSettled,
}

/// Closed fault-coverage selector governing whether [`super::run_operator_escalation_port_contract`] requires full fault and lease injection or runs externally reachable checks only.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationPortContractFaultCoverage::ALL orders FullFaultAndLeaseInjection before LiveServiceReachableOnly with canonical snake-case spellings.
/// // Arrange: OperatorEscalationPortContractFaultCoverage::ALL.
/// // Act: project canonical spellings via name() and compare variants under Ord.
/// // Assert: spellings equal ["full_fault_and_lease_injection", "live_service_reachable_only"] and ALL[0] < ALL[1].
/// use operator_escalation_port::port_substitute::OperatorEscalationPortContractFaultCoverage;
///
/// // Arrange
/// let all = OperatorEscalationPortContractFaultCoverage::ALL;
///
/// // Act
/// let spellings = all.map(OperatorEscalationPortContractFaultCoverage::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "full_fault_and_lease_injection",
///         "live_service_reachable_only",
///     ]
/// );
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationPortContractFaultCoverage {
    /// Executes all six checks including fault-controller state transitions and virtual-clock lease-lapse checks (`"full_fault_and_lease_injection"`).
    FullFaultAndLeaseInjection,
    /// Executes the four externally reachable checks without requiring fault-controller injection (`"live_service_reachable_only"`).
    LiveServiceReachableOnly,
}

/// Closed identifier naming each behavioral check executed by [`super::run_operator_escalation_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OperatorEscalationPortContractCheck::ALL orders all six checks strictly ascending with canonical snake-case spellings.
/// // Arrange: OperatorEscalationPortContractCheck::ALL.
/// // Act: project canonical spellings via name() and verify strict ascending Ord.
/// // Assert: spellings match all six declared check names and ALL is strictly ascending.
/// use operator_escalation_port::port_substitute::OperatorEscalationPortContractCheck;
///
/// // Arrange
/// let all = OperatorEscalationPortContractCheck::ALL;
///
/// // Act
/// let spellings = all.map(OperatorEscalationPortContractCheck::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "producer_and_consumer_baseline_conformance",
///         "fresh_deduplication_and_resume_by_key_replay",
///         "key_payload_mismatch_and_plan_form_refusal",
///         "reconcile_absent_probe_and_fenced_retry_delivery",
///         "live_lease_conflict_and_lapsed_recovery",
///         "outer_edge_dispositions_and_data_only_replayed_failure",
///     ]
/// );
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationPortContractCheck {
    /// Verifies producer (`WithResumeReplay`) and consumer conformance including narrowed member declarations (`"producer_and_consumer_baseline_conformance"`).
    ProducerAndConsumerBaselineConformance,
    /// Verifies fresh deduplication, `ResumeByKey` replay invariance, and unknown-key `ValueRefusal` (`"fresh_deduplication_and_resume_by_key_replay"`).
    FreshDeduplicationAndResumeByKeyReplay,
    /// Verifies `KeyPayloadMismatch` and plan-disagreeing `ReceiptFormRefusal` (`"key_payload_mismatch_and_plan_form_refusal"`).
    KeyPayloadMismatchAndPlanFormRefusal,
    /// Verifies read-only absent-sink probes, fenced retry delivery, and superseded-token rejection over `reconcile_operator_escalation` (`"reconcile_absent_probe_and_fenced_retry_delivery"`).
    ReconcileAbsentProbeAndFencedRetryDelivery,
    /// Verifies `LiveLeaseConflict` and post-lapse monotonic `FencingToken` recovery (`"live_lease_conflict_and_lapsed_recovery"`).
    LiveLeaseConflictAndLapsedRecovery,
    /// Verifies outer-edge `PreEffectFailure`, `ValueRefusal`, `AmbiguousInFlightFailure`, `SettledPostEffectFailure`, opaque source recovery, and data-only `ReplayedFailure` (`"outer_edge_dispositions_and_data_only_replayed_failure"`).
    OuterEdgeDispositionsAndDataOnlyReplayedFailure,
}

/// Secret-free setup validation error returned by [`OperatorEscalationPortSubstitute::try_new`] and [`OperatorEscalationSubstituteSubjectFactory::try_new`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-VIOLATION-AND-ERROR-SOURCE-DELEGATION
/// // Contract: OperatorEscalationSubstituteSetupError formats secret-free diagnostics and returns None from Error::source.
/// // Arrange: OperatorEscalationSubstituteSetupError::DigestKeyExceedsMaximum { actual_bytes: 2048, max_bytes: 1024 }.
/// // Act: format via Display and inspect std::error::Error::source.
/// // Assert: Display names the numeric bounds and source() returns None.
/// use std::error::Error;
/// use operator_escalation_port::port_substitute::OperatorEscalationSubstituteSetupError;
///
/// // Arrange
/// let err = OperatorEscalationSubstituteSetupError::DigestKeyExceedsMaximum {
///     actual_bytes: 2048,
///     max_bytes: 1024,
/// };
///
/// // Act
/// let message = err.to_string();
/// let source = err.source();
///
/// // Assert
/// assert!(message.contains("2048"));
/// assert!(message.contains("1024"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorEscalationSubstituteSetupError {
    /// Initial virtual-clock Unix timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Digest witness `key_secret` bytes were all `0_u8`.
    AllZeroDigestSecretMaterial,
    /// Digest witness `digest_key` was empty (`0` bytes).
    EmptyDigestKey,
    /// Digest witness `digest_key` exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    DigestKeyExceedsMaximum {
        /// Supplied `digest_key` byte length.
        actual_bytes: usize,
        /// Maximum permitted `digest_key` byte length (`1_024`).
        max_bytes: usize,
    },
    /// Digest witness `transcript_context` exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    TranscriptContextExceedsMaximum {
        /// Supplied `transcript_context` byte length.
        actual_bytes: usize,
        /// Maximum permitted `transcript_context` byte length (`32_768`).
        max_bytes: usize,
    },
}

/// Secret-free control error returned by [`OperatorEscalationPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorEscalationSubstituteControlError {
    /// `current_unix_millis.checked_add(delta_millis)` overflowed `u64::MAX`.
    VirtualClockOverflow {
        /// Virtual-clock timestamp before the attempted advance.
        current_unix_millis: u64,
        /// Rejected advance delta in milliseconds.
        delta_millis: u64,
    },
}

/// Uniquely owned secret-free member error boxed inside [`crate::error::OperatorEscalationErrorCause::MemberSource`] on [`OperatorEscalationPortSubstitute`] failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorEscalationSubstituteMemberError {
    /// Simulated outer-edge pre-effect IPC channel unavailability.
    IpcChannelUnavailable,
    /// Simulated outer-edge sink intake policy value refusal.
    SinkIntakePolicyRejected,
    /// Simulated in-flight delivery interruption leaving an unsettled lease.
    InFlightDeliveryInterrupted,
    /// Simulated post-commit response loss after durable incident recording.
    PostCommitAcknowledgementLost,
    /// Simulated post-settlement operator notification failure after durable incident recording.
    OperatorSurfaceNotificationFailed,
    /// Simulated settled counterparty rejection persisted as a data-only [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
    ObservedCounterpartyRejectionSettled {
        /// Objective external-service settlement fact kind persisted on the record.
        fact_kind: ObservedSettlementFactKind,
    },
    /// `ResumeByKey` targeted an [`StageIdempotencyKey`] absent from the substitute's table.
    UnknownResumeKey {
        /// Unrecognized idempotency key supplied on `ResumeByKey`.
        idempotency_key: StageIdempotencyKey,
    },
    /// `reconcile_incident` presented a [`FencingToken`] superseded by the active or settled grant.
    SupersededReconcileFencingToken {
        /// Superseded token presented by the stale caller.
        presented_token: FencingToken,
        /// Higher active or settled token stored by the substitute.
        active_token: FencingToken,
    },
    /// Monotonic [`FencingToken::advance`] reached `u64::MAX`.
    FencingSequenceExhausted {
        /// Highest previously issued fencing token sequence.
        last_issued_token: FencingToken,
    },
    /// Checked lease-deadline or virtual-clock addition overflowed `u64::MAX`.
    LeaseDeadlineArithmeticOverflow {
        /// Base Unix timestamp in milliseconds.
        granted_at_unix_millis: u64,
        /// Lease duration or delta in milliseconds that overflowed.
        lease_duration_millis: u64,
    },
}

/// Uniquely owned thread-safe (`!Clone`, `Send + Sync + 'static`) port-contract violation returned by [`super::run_operator_escalation_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v4, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-VIOLATION-AND-ERROR-SOURCE-DELEGATION
/// // Contract: OperatorEscalationPortContractViolation formats canonical check/disposition spellings via Display and delegates Error::source on upstream variants while returning None on local assertions.
/// // Arrange: local MissingFaultControllerForFullCoverage and upstream DeclarationInvariant wrapping EmptyProductEncoding.
/// // Act: format both via Display and inspect Error::source.
/// // Assert: local source() is None while DeclarationInvariant downcasts source() to OperatorEscalationDeclarationError::EmptyProductEncoding.
/// use std::error::Error;
/// use operator_escalation_port::declaration::OperatorEscalationDeclarationError;
/// use operator_escalation_port::port_substitute::{
///     OperatorEscalationPortContractCheck, OperatorEscalationPortContractViolation,
/// };
///
/// // Arrange
/// let local = OperatorEscalationPortContractViolation::MissingFaultControllerForFullCoverage;
/// let upstream = OperatorEscalationPortContractViolation::DeclarationInvariant {
///     check: OperatorEscalationPortContractCheck::FreshDeduplicationAndResumeByKeyReplay,
///     source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
/// };
///
/// // Act
/// let local_source = local.source();
/// let upstream_source = upstream
///     .source()
///     .and_then(|err| err.downcast_ref::<OperatorEscalationDeclarationError>());
/// let upstream_msg = upstream.to_string();
///
/// // Assert
/// assert!(local_source.is_none());
/// assert_eq!(
///     upstream_source,
///     Some(&OperatorEscalationDeclarationError::EmptyProductEncoding)
/// );
/// assert!(upstream_msg.contains("fresh_deduplication_and_resume_by_key_replay"));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum OperatorEscalationPortContractViolation {
    /// `sample_count_per_form` fell outside `MIN_PORT_CONTRACT_SAMPLES_PER_FORM..=MAX_PORT_CONTRACT_SAMPLES_PER_FORM`.
    SampleCountOutOfBounds {
        /// Supplied per-form sample count.
        actual_samples: u32,
        /// Minimum permitted per-form sample count (`1`).
        min_samples: u32,
        /// Maximum permitted per-form sample count (`256`).
        max_samples: u32,
    },
    /// `initial_unix_millis` was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// `FullFaultAndLeaseInjection` was requested on a prepared subject exposing `fault_controller: None`.
    MissingFaultControllerForFullCoverage,
    /// Delegated `crate::call` producer or consumer baseline contract runner returned an error.
    BaselineCallContract(Box<OperatorEscalationContractError>),
    /// Subject factory failed while preparing an isolated subject for `check`.
    SubjectPreparation {
        /// Check whose subject preparation failed.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged preparation error from [`super::IOperatorEscalationPortContractSubjectFactory`].
        source: Box<OperatorEscalationError>,
    },
    /// Fault controller failed while transitioning state or advancing virtual time during `check`.
    FaultOrClockControl {
        /// Check during which controller invocation failed.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged controller error from [`super::IOperatorEscalationPortContractController`].
        source: Box<OperatorEscalationError>,
    },
    /// Escalation port or family call returned an unexpected [`OperatorEscalationError`] during `check`.
    UnexpectedEscalationError {
        /// Check observing the unexpected escalation error.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged escalation error.
        source: Box<OperatorEscalationError>,
    },
    /// Reconciliation entrypoint returned an unexpected [`OperatorEscalationReconcileErrorReturn`] during `check`.
    UnexpectedReconcileError {
        /// Check observing the unexpected reconciliation error.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged reconciliation error.
        source: Box<OperatorEscalationReconcileErrorReturn>,
    },
    /// Seeding or driving `idempotency-store-port` failed unexpectedly during `check`.
    IdempotencyStoreSeed {
        /// Check during which durable store seeding failed.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged idempotency-store error.
        source: Box<IdempotencyStoreError>,
    },
    /// Upstream `crate::declaration` product encoding, decoding, or keyed-digest evaluation failed unexpectedly.
    DeclarationInvariant {
        /// Check observing the declaration failure.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged declaration error.
        source: Box<OperatorEscalationDeclarationError>,
    },
    /// Upstream `boundary-wrappers::idempotency_primitives` invariant failed unexpectedly.
    IdempotencyPrimitiveInvariant {
        /// Check observing the idempotency-primitive failure.
        check: OperatorEscalationPortContractCheck,
        /// Unchanged idempotency-primitive error.
        source: IdempotencyPrimitiveError,
    },
    /// A refusal or failure case unexpectedly resolved to `Ok`.
    ExpectedRefusalMissing {
        /// Check expecting a refusal or failure.
        check: OperatorEscalationPortContractCheck,
        /// Expected [`OperatorEscalationDisposition`].
        expected_disposition: OperatorEscalationDisposition,
        /// Optional expected closed [`OperatorEscalationRefusalKind`].
        expected_refusal: Option<OperatorEscalationRefusalKind>,
    },
    /// A refusal or failure resolved to `Err`, but its disposition or refusal kind disagreed with expectations.
    ErrorClassificationMismatch {
        /// Check observing the classification mismatch.
        check: OperatorEscalationPortContractCheck,
        /// Expected [`OperatorEscalationDisposition`].
        expected_disposition: OperatorEscalationDisposition,
        /// Actual [`OperatorEscalationDisposition`].
        actual_disposition: OperatorEscalationDisposition,
        /// Optional expected [`OperatorEscalationRefusalKind`].
        expected_refusal: Option<OperatorEscalationRefusalKind>,
        /// Optional actual [`OperatorEscalationRefusalKind`].
        actual_refusal: Option<OperatorEscalationRefusalKind>,
    },
    /// Emitted acknowledgement receipt, fencing progression, replay disposition, or state invariant disagreed with contract expectations.
    ReceiptOrStateInvariantMismatch {
        /// Check observing the receipt or state mismatch.
        check: OperatorEscalationPortContractCheck,
    },
}

/// Two-arm constructor outcome for [`OperatorEscalationPortSubstitute::try_new`].
pub type OperatorEscalationPortSubstituteTryNewReturn =
    Result<OperatorEscalationPortSubstitute, OperatorEscalationSubstituteSetupError>;

/// Two-arm constructor outcome for [`OperatorEscalationSubstituteSubjectFactory::try_new`].
pub type OperatorEscalationSubstituteSubjectFactoryTryNewReturn =
    Result<OperatorEscalationSubstituteSubjectFactory, OperatorEscalationSubstituteSetupError>;

/// Two-arm virtual-clock advance outcome for [`OperatorEscalationPortSubstitute::advance_virtual_clock`].
pub type AdvanceEscalationSubstituteClockReturn =
    Result<EscalationSubstituteClockAdvanced, OperatorEscalationSubstituteControlError>;

/// Two-arm state-transition outcome for [`super::IOperatorEscalationPortContractController::transition_subject_state`].
pub type TransitionSubjectStateReturn =
    Result<EscalationSubstituteStateTransitioned, Box<OperatorEscalationError>>;

/// Two-arm clock-advance outcome for [`super::IOperatorEscalationPortContractController::advance_subject_clock`].
pub type AdvanceSubjectClockReturn = Result<u64, Box<OperatorEscalationError>>;

/// Two-arm subject preparation outcome for [`super::IOperatorEscalationPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareEscalationPortContractSubjectReturn =
    Result<PreparedEscalationPortContractSubject, OperatorEscalationError>;

/// Heap-allocated sendable future returned by [`super::IOperatorEscalationPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareEscalationPortContractSubjectFuture<'a> =
    Pin<Box<dyn Future<Output = PrepareEscalationPortContractSubjectReturn> + Send + 'a>>;

/// Two-arm outcome returned by [`super::run_operator_escalation_port_contract`].
pub type OperatorEscalationPortContractReturn =
    Result<OperatorEscalationPortContractReport, OperatorEscalationPortContractViolation>;

/// Heap-allocated sendable future returned by [`super::run_operator_escalation_port_contract`].
pub type OperatorEscalationPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = OperatorEscalationPortContractReturn> + Send + 'a>>;
