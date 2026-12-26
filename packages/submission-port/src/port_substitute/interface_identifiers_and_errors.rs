//! Constants, closed domain/state/confirmation/check identifiers, secret-free error enums, and named two-arm return aliases for [`super`].

use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentNonce};

use crate::call::{MAX_CONTRACT_RUNNER_CASES, MIN_CONTRACT_RUNNER_CASES, SubmissionContractError};
use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionOperationKind,
    SubmissionSettlementStatus,
};
use crate::error::{SubmissionDisposition, SubmissionError};
use crate::reconcile::SubmissionReconcileError;

use super::interface_contract::{SubmissionPortContractReport, SubmissionSubstituteSubjectFactory};
use super::interface_substitute::{
    ConfirmationTierAdvanced, ObservedRefusalRecorded, SponsorBudgetUpdated,
    SubmissionClockAdvanced, SubmissionPortSubstitute,
};

/// Inclusive minimum seeded `proptest` case count accepted by [`super::run_submission_port_contract`] (`1`).
pub const MIN_PORT_CONTRACT_CASES: u32 = MIN_CONTRACT_RUNNER_CASES;

/// Inclusive maximum seeded `proptest` case count accepted by [`super::run_submission_port_contract`] (`64`).
pub const MAX_PORT_CONTRACT_CASES: u32 = MAX_CONTRACT_RUNNER_CASES;

/// Fixed `47`-byte `KMAC256` keying material deriving deterministic signature-byte-independent `64`-byte transaction/operation IDs from [`crate::declaration::SubmissionDeduplicationKey::input_fingerprint`] (`X33`).
pub const SUBSTITUTE_TX_ID_DIGEST_KEY: &[u8] = b"chaintorrent.submission-substitute.tx-id.key.v1";

/// Fixed `32`-byte `SecretFormDescriptor::WrappingKey` width used when [`super::run_submission_port_contract`] constructs an isolated `IdempotencyStorePortSubstitute` (`XA-03`).
pub const PORT_CONTRACT_STORE_WRAPPING_KEY_BYTES: usize = SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES;

/// Closed identifier domain typing unknown-spelling refusals across [`super`] without carrying closed-set domain names as raw text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionSubstituteDomain {
    /// Domain of [`SubmissionSubstituteDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`SubmissionSubstituteState`] (`"service_state"`).
    ServiceState,
    /// Domain of [`SubmissionConfirmationMode`] (`"confirmation_mode"`).
    ConfirmationMode,
    /// Domain of [`SubmissionPortContractCheck`] (`"contract_check"`).
    ContractCheck,
}

/// Direct two-arm boundary text admission outcome for [`SubmissionSubstituteDomain`].
pub type SubmissionSubstituteDomainAdmissionReturn =
    Result<SubmissionSubstituteDomain, SubmissionSubstituteSetupError>;

/// Closed explicit outer-edge refusal, deadline, ambiguous-broadcast, pool-depletion, and post-effect-revert state set for [`SubmissionPortSubstitute`] (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v2, RO-01@v2, RO-02@v2, XA-03@v2, X33@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-FROM-NAME-VALID, BRANCH-IDENTIFIER-FROM-NAME-UNKNOWN
/// // Contract: SubmissionSubstituteState::ALL is strictly ascending under Ord, every variant maps to a distinct snake-case name() and Display spelling, and try_from_name admits exact spellings while refusing unrecognized text fail-closed.
/// // Arrange: all variants of SubmissionSubstituteState::ALL plus an unrecognized name "mock_only".
/// // Act: verify adjacent Ord order, round-trip every variant through name, Display, and try_from_name, and refuse "mock_only".
/// // Assert: ALL has 7 strictly ascending variants, all canonical spellings round-trip, and "mock_only" returns UnknownIdentifierName under ServiceState.
/// use submission_port::port_substitute::{
///     SubmissionSubstituteDomain, SubmissionSubstituteSetupError, SubmissionSubstituteState,
/// };
///
/// // Arrange
/// let all = SubmissionSubstituteState::ALL;
///
/// // Act
/// let ascending = all.windows(2).all(|w| w[0] < w[1]);
/// let round_trips = all.iter().all(|&s| {
///     s.to_string() == s.name()
///         && SubmissionSubstituteState::try_from_name(s.name()) == Ok(s)
///         && SubmissionSubstituteState::try_from(s.name()) == Ok(s)
/// });
/// let refused = SubmissionSubstituteState::try_from_name("mock_only");
///
/// // Assert
/// assert_eq!(all.len(), 7);
/// assert!(ascending);
/// assert!(round_trips);
/// assert_eq!(
///     refused,
///     Err(SubmissionSubstituteSetupError::UnknownIdentifierName {
///         domain: SubmissionSubstituteDomain::ServiceState,
///         unrecognized_name: "mock_only".to_owned(),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionSubstituteState {
    /// Normal operational state serving all admitted submission, provisional, and query operations (`"healthy"`).
    Healthy,
    /// Outer-edge transport unavailability returning `PreEffectFailure` with intact move-only `SignedIntentProduct` recovery (`"pre_effect_unavailable"`).
    PreEffectUnavailable,
    /// Outer-edge policy refusal returning `ValueRefusal` with intact move-only `SignedIntentProduct` recovery (`"pre_effect_policy_rejected"`).
    PreEffectPolicyRejected,
    /// Pre-broadcast deadline-elapsed refusal returning `PreEffectFailure` with intact move-only `SignedIntentProduct` recovery (`"deadline_elapsed_before_effect"`).
    DeadlineElapsedBeforeEffect,
    /// Post-effect ambiguous broadcast recording an unsettled pending entry (`observed_tier: None`) and returning `AmbiguousInFlightFailure` (`"ambiguous_broadcast_in_flight"`).
    AmbiguousBroadcastInFlight,
    /// Depleted sponsorship pool refusing `Sponsored` `SubmitIntent` with `PreEffectFailure` (`SponsorshipBudgetOrQuotaRefused`) while leaving `SelfFunded` unaffected (`"sponsor_pool_depleted"`).
    SponsorPoolDepleted,
    /// Post-effect on-chain revert recording `ObservedServiceSettlement` (`RevertedOnServiceState`) and returning `SettledPostEffectFailure` (`"settled_post_effect_revert"`).
    SettledPostEffectRevert,
}

/// Direct two-arm boundary text admission outcome for [`SubmissionSubstituteState`].
pub type SubmissionSubstituteStateAdmissionReturn =
    Result<SubmissionSubstituteState, SubmissionSubstituteSetupError>;

/// Closed confirmation progression mode controlling whether [`SubmissionPortSubstitute`] confirms `SubmitIntent` immediately or stages pending confirmation until advanced (`LC-13`, `XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionConfirmationMode {
    /// Immediately confirms `SubmitIntent` at `plan_params.minimum_confirmation_tier()` (`"immediate_at_requested_tier"`).
    ImmediateAtRequestedTier,
    /// Places `SubmitIntent` in pending broadcast state (`observed_tier: None`) until `advance_confirmation_tier` progresses it monotonically (`"pending_until_advanced"`).
    PendingUntilAdvanced,
}

/// Direct two-arm boundary text admission outcome for [`SubmissionConfirmationMode`].
pub type SubmissionConfirmationModeAdmissionReturn =
    Result<SubmissionConfirmationMode, SubmissionSubstituteSetupError>;

/// Closed eight-check identifier set enumerating every port-contract verification step executed by [`super::run_submission_port_contract`] (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubmissionPortContractCheck {
    /// Delegated `crate::call` producer and consumer baseline contract runners (`"producer_and_consumer_baseline"`).
    ProducerAndConsumerBaseline,
    /// Explicit monotonic `IntentNonce` replay rejection and signature-byte invariance (`"explicit_nonce_replay_and_signature_invariance"`).
    ExplicitNonceReplayAndSignatureInvariance,
    /// Direct `SelfFunded` nonzero paid routing vs `Sponsored` nonzero paid and `Lock` refusal (`"nonzero_paid_self_funded_isolation"`).
    NonzeroPaidSelfFundedIsolation,
    /// Checked-arithmetic `SponsorshipEnvelope` and `QuotaAllowance` pool/account exhaustion vs `SelfFunded` sponsorship refusal (`"sponsorship_budget_and_quota_exhaustion"`).
    SponsorshipBudgetAndQuotaExhaustion,
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 profile enforcement (`"zero_rtt_rejecting_tls_profile_enforcement"`).
    ZeroRttRejectingTlsProfileEnforcement,
    /// Staged `PendingUntilAdvanced` chain confirmation and `QueryReceipt` lifecycle (`"staged_chain_confirmation_and_receipt_query"`).
    StagedChainConfirmationAndReceiptQuery,
    /// Provisional `Compensable` reservation, idempotent finalization/compensation, and transition conflict enforcement (`"provisional_compensable_lifecycle"`).
    ProvisionalCompensableLifecycle,
    /// Lapsed-lease `idempotency-store-port` reconciliation over `IdempotencyStorePortSubstitute` and `reconcile_submission_lapsed_lease` (`"lapsed_lease_store_reconciliation"`).
    LapsedLeaseStoreReconciliation,
}

/// Direct two-arm boundary text admission outcome for [`SubmissionPortContractCheck`].
pub type SubmissionPortContractCheckAdmissionReturn =
    Result<SubmissionPortContractCheck, SubmissionSubstituteSetupError>;

/// Uniquely owned secret-free setup validation error returned by [`SubmissionPortSubstitute::try_new`], [`SubmissionSubstituteSubjectFactory::try_new`], and identifier boundary admissions (`RO-01`, `RO-02`, `LC07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionSubstituteSetupError {
    /// Boundary text did not match any declared canonical spelling for `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain refusing the boundary spelling.
        domain: SubmissionSubstituteDomain,
        /// Unrecognized boundary spelling string.
        unrecognized_name: String,
    },
    /// Initial virtual-clock Unix timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// `SelfFunded` declaration received a nonzero initial sponsorship pool budget (`RO-02`).
    SelfFundedForbidsSponsorBudget {
        /// Rejected nonzero sponsor pool budget units.
        actual_units: u64,
    },
    /// `Sponsored` declaration received an initial sponsor pool budget exceeding `MAX_SPONSOR_UNITS` (`RO-01`, `LC07`).
    SponsorBudgetExceedsMaximum {
        /// Rejected sponsor pool budget units.
        actual_units: u64,
        /// Inclusive maximum allowed sponsor units (`MAX_SPONSOR_UNITS`).
        max_units: u64,
    },
    /// Per-submission sponsorship cost fell outside the funding mode and declaration bounds (`RO-01`, `RO-02`, `LC07`).
    SponsorCostOutOfBounds {
        /// Funding mode governing the allowed per-submission cost range.
        funding_mode: SubmissionFundingMode,
        /// Rejected per-submission cost units.
        actual_units: u64,
        /// Inclusive minimum allowed cost units (`0` on `SelfFunded`; `MIN_SPONSOR_UNITS` on `Sponsored`).
        min_units: u64,
        /// Inclusive maximum allowed cost units (`0` on `SelfFunded`; `declaration.max_sponsor_units()` on `Sponsored`).
        max_units: u64,
    },
}

/// Direct two-arm constructor return alias for [`SubmissionPortSubstitute::try_new`].
pub type SubmissionPortSubstituteTryNewReturn =
    Result<SubmissionPortSubstitute, SubmissionSubstituteSetupError>;

/// Direct two-arm constructor return alias for [`SubmissionSubstituteSubjectFactory::try_new`].
pub type SubmissionSubstituteSubjectFactoryTryNewReturn =
    Result<SubmissionSubstituteSubjectFactory, SubmissionSubstituteSetupError>;

/// Uniquely owned secret-free control error returned by [`SubmissionPortSubstitute`] clock, confirmation-staging, observed-refusal, and budget mutation methods (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionSubstituteControlError {
    /// Adding `delta_millis` to `current_unix_millis` overflowed `u64`.
    VirtualClockOverflow {
        /// Current virtual-clock Unix timestamp in milliseconds before the rejected advance.
        current_unix_millis: u64,
        /// Overflowing virtual-clock delta in milliseconds.
        delta_millis: u64,
    },
    /// Target `SubmissionDeduplicationKey` was not found in the substitute's submissions table.
    UnknownSubmissionKey,
    /// Target `SettlementTierIdentifier` is not declared in `declaration.supported_confirmation_tiers()`.
    ConfirmationTierNotSupported {
        /// Unsupported target settlement tier.
        tier: SettlementTierIdentifier,
    },
    /// Requested confirmation tier regressed strictly below the submission's already-observed confirmation tier (`LC-13`).
    ConfirmationTierRegression {
        /// Currently observed higher settlement tier.
        current_tier: SettlementTierIdentifier,
        /// Rejected lower target settlement tier.
        requested_tier: SettlementTierIdentifier,
    },
    /// Submission key already stores an immutable data-only `ObservedServiceSettlement` refusal (`XA-03`).
    RecordAlreadyObservedRefusal,
    /// Submission key already holds a confirmed positive receipt and cannot be overwritten by an observed refusal (`XA-03`).
    RecordAlreadyPositiveReceipt,
    /// Observed refusal timestamp preceded the submission's recorded submission timestamp (`XA-03`).
    ObservationPrecedesSubmission {
        /// Recorded submission timestamp in Unix milliseconds.
        submitted_at_unix_millis: u64,
        /// Rejected earlier observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
    },
    /// `SelfFunded` substitute refused a nonzero sponsor pool budget update (`RO-02`).
    SelfFundedForbidsSponsorBudget {
        /// Rejected nonzero sponsor pool budget units.
        actual_units: u64,
    },
    /// `Sponsored` substitute refused a sponsor pool budget exceeding `MAX_SPONSOR_UNITS` (`RO-01`, `LC07`).
    SponsorBudgetExceedsMaximum {
        /// Rejected sponsor pool budget units.
        actual_units: u64,
        /// Inclusive maximum allowed sponsor units (`MAX_SPONSOR_UNITS`).
        max_units: u64,
    },
}

/// Direct two-arm return alias for [`SubmissionPortSubstitute::advance_virtual_clock`].
pub type AdvanceSubmissionClockReturn =
    Result<SubmissionClockAdvanced, SubmissionSubstituteControlError>;

/// Direct two-arm return alias for [`SubmissionPortSubstitute::advance_confirmation_tier`].
pub type AdvanceConfirmationTierReturn =
    Result<ConfirmationTierAdvanced, SubmissionSubstituteControlError>;

/// Direct two-arm return alias for [`SubmissionPortSubstitute::record_observed_refusal`].
pub type RecordObservedRefusalReturn =
    Result<ObservedRefusalRecorded, SubmissionSubstituteControlError>;

/// Direct two-arm return alias for [`SubmissionPortSubstitute::set_remaining_sponsor_budget`].
pub type SetSponsorBudgetReturn = Result<SponsorBudgetUpdated, SubmissionSubstituteControlError>;

/// Uniquely owned secret-free opaque member error boxed inside [`SubmissionError`] by [`SubmissionPortSubstitute`] (`LC-13`, `XA-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionSubstituteMemberError {
    /// Outer-edge transport unavailability refused execution before any effect (`PreEffectUnavailable`).
    TransportUnavailable {
        /// Operation rejected ahead of effect.
        operation_kind: SubmissionOperationKind,
    },
    /// Outer-edge adapter policy refused execution before any effect (`PreEffectPolicyRejected`).
    PolicyRejected {
        /// Operation rejected ahead of effect.
        operation_kind: SubmissionOperationKind,
    },
    /// Operational deadline elapsed before broadcast could be dispatched (`DeadlineElapsedBeforeEffect`).
    DeadlineElapsedBeforeBroadcast {
        /// Operation rejected ahead of broadcast.
        operation_kind: SubmissionOperationKind,
        /// Configured plan operational deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Broadcast entered in-flight pending state with an ambiguous outcome (`AmbiguousBroadcastInFlight`).
    BroadcastOutcomeAmbiguous {
        /// Operation whose broadcast outcome was ambiguous.
        operation_kind: SubmissionOperationKind,
    },
    /// On-chain execution reverted post-effect and recorded an `ObservedServiceSettlement` (`SettledPostEffectRevert`).
    OnChainExecutionReverted {
        /// Operation whose on-chain execution reverted.
        operation_kind: SubmissionOperationKind,
    },
    /// Explicit `IntentNonce` was already consumed on `(chain_id, acting_identity)` regardless of signature bytes (`X33`, `LC-13`).
    IntentNonceReplayRefused {
        /// Already-consumed explicit `IntentNonce`.
        intent_nonce: IntentNonce,
        /// `true` when the replayed request derived the identical `SubmissionDeduplicationKey`; `false` on a conflicting payload at the same nonce.
        same_deduplication_key: bool,
    },
    /// Presented `IntentNonce` fell at or below the account's consumed monotonic nonce floor (`X33`, `LC-13`).
    StaleIntentNonceRefused {
        /// Rejected stale `IntentNonce`.
        presented_nonce: IntentNonce,
        /// Highest previously consumed `IntentNonce` for `(chain_id, acting_identity)`.
        highest_consumed_nonce: IntentNonce,
    },
    /// Provisional lifecycle transition conflicted with the submission's existing terminal provisional status.
    ProvisionalTransitionConflict {
        /// Existing terminal provisional status (`Compensated` or `Finalized`).
        existing_status: SubmissionSettlementStatus,
        /// Conflicting requested provisional hook operation.
        requested_operation: SubmissionOperationKind,
    },
    /// Virtual-clock arithmetic overflowed inside [`super::ISubmissionPortContractDriver::advance_subject_clock`].
    ClockArithmeticOverflow {
        /// Virtual-clock timestamp before the rejected advance.
        current_unix_millis: u64,
        /// Overflowing virtual-clock delta in milliseconds.
        delta_millis: u64,
    },
    /// Confirmation progression control call was rejected inside [`super::ISubmissionPortContractDriver::advance_confirmation`].
    ConfirmationControlRejected {
        /// Rejected target settlement tier.
        target_tier: SettlementTierIdentifier,
    },
}

/// Uniquely owned secret-free port-contract violation returned by [`super::run_submission_port_contract`] (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).
#[derive(Debug, PartialEq, Eq)]
pub enum SubmissionPortContractViolation {
    /// Runner `proptest_cases` lay outside `MIN_PORT_CONTRACT_CASES..=MAX_PORT_CONTRACT_CASES`.
    InvalidCaseCount {
        /// Caller-supplied case count.
        actual_cases: u32,
        /// Inclusive minimum allowed case count (`1`).
        min_cases: u32,
        /// Inclusive maximum allowed case count (`64`).
        max_cases: u32,
    },
    /// Runner `initial_unix_millis` was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// `payload.target_chain_ids` omitted a `CAIP-2` chain namespace accepted by the subject's declaration.
    MissingTargetChainId {
        /// Missing `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
    },
    /// A `payload.target_chain_ids` entry carried a `Caip2ChainId` whose namespace disagreed with its map key.
    TargetChainNamespaceMismatch {
        /// Expected namespace from the map key.
        expected_namespace: Caip2ChainNamespace,
        /// Actual namespace carried by the `Caip2ChainId`.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Delegated `crate::call` producer or consumer baseline contract runner returned a [`SubmissionContractError`].
    BaselineCallContract(Box<SubmissionContractError>),
    /// Subject factory refused to prepare an isolated subject for `check`.
    SubjectPreparation {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Underlying subject-preparation [`SubmissionError`].
        source: Box<SubmissionError>,
    },
    /// Port-contract driver failed while advancing confirmation or virtual clock for `check`.
    DriverOperationFailed {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Underlying driver [`SubmissionError`].
        source: Box<SubmissionError>,
    },
    /// Bound submission port returned an unexpected [`SubmissionError`] during `check`.
    UnexpectedPortError {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Operation kind whose invocation failed unexpectedly.
        operation_kind: SubmissionOperationKind,
        /// Underlying port [`SubmissionError`].
        source: Box<SubmissionError>,
    },
    /// `reconcile_submission_lapsed_lease` failed unexpectedly during `check`.
    ReconciliationFailed {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Underlying [`SubmissionReconcileError`].
        source: Box<SubmissionReconcileError>,
    },
    /// `call_idempotency_store` failed unexpectedly while driving `IdempotencyStorePortSubstitute` during `check`.
    IdempotencyStoreFailed {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Underlying [`IdempotencyStoreError`].
        source: Box<IdempotencyStoreError>,
    },
    /// Upstream `submission-port/declaration` validation failed while constructing or decoding a fixture during `check`.
    DeclarationFailed {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Underlying [`SubmissionDeclarationError`].
        source: Box<SubmissionDeclarationError>,
    },
    /// An operation expected to fail closed unexpectedly succeeded (`Ok(_)`).
    ExpectedRefusalMissing {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Operation kind that unexpectedly succeeded.
        operation_kind: SubmissionOperationKind,
    },
    /// A refusal returned a concrete-independent [`SubmissionDisposition`] disagreeing with the contract expectation.
    RefusalDispositionMismatch {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Expected failure disposition.
        expected_disposition: SubmissionDisposition,
        /// Actual failure disposition returned by the port.
        actual_disposition: SubmissionDisposition,
    },
    /// A pre-effect refusal omitted, altered, or failed to return the intact move-only `SignedIntentProduct` (`X33`).
    SingleUseRecoveryMismatch {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Operation kind whose single-use move recovery failed.
        operation_kind: SubmissionOperationKind,
    },
    /// Observed port output, receipt, lifecycle transition, or reconciliation outcome violated the contract invariant.
    StateInvariantMismatch {
        /// Failing port-contract check.
        check: SubmissionPortContractCheck,
        /// Operation kind whose state invariant failed.
        operation_kind: SubmissionOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_submission_port_contract`].
pub type SubmissionPortContractRunnerReturn =
    Result<SubmissionPortContractReport, SubmissionPortContractViolation>;
