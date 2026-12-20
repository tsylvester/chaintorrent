//! Constants, closed service-state and contract-check identifiers, secret-free error enums, and named two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::call::IdempotencyStoreContractViolation;
use crate::declaration::{
    IdempotencyNamespace, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use crate::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};

use super::interface_contract::{
    IdempotencyStorePortContractReport, IdempotencyStoreSubstituteSubjectFactory,
    PreparedPortContractSubject,
};
use super::interface_substitute::{IdempotencyStorePortSubstitute, SubstituteClockAdvanced};

/// Fixed `256`-bit `SecretFormDescriptor::WrappingKey` byte length required by [`IdempotencyStorePortSubstitute`] and [`IdempotencyStoreSubstituteSubjectFactory`].
pub const SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES: usize = 32;

/// `128`-bit `KMAC256` authentication tag width appended to every encrypted custody buffer so `1`-byte secret payloads satisfy `MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES = 17`.
pub const SUBSTITUTE_AT_REST_AUTH_TAG_BYTES: usize = 16;

/// `NIST SP 800-185` `KMAC256` customization tag isolating per-slot [`crate::port::CustodyCommitConfirmation::payload_digest`] fingerprints.
pub const SUBSTITUTE_CUSTODY_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.idempotency-substitute.custody-digest.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating counter-mode at-rest custody keystream blocks.
pub const SUBSTITUTE_AT_REST_STREAM_CUSTOMIZATION: &[u8] =
    b"chaintorrent.idempotency-substitute.at-rest-stream.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating `128`-bit at-rest custody authentication tags.
pub const SUBSTITUTE_AT_REST_TAG_CUSTOMIZATION: &[u8] =
    b"chaintorrent.idempotency-substitute.at-rest-tag.v1";

/// Nonzero unrecognized `SettlementOutcomeRecordVersion` wire tag reported when [`IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion`] exercises fail-closed `ValueRefusal` handling.
pub const UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG: u8 = 255_u8;

/// Closed explicit outer-edge refusal and crash state set for [`IdempotencyStorePortSubstitute`] without adding mock variants to [`crate::declaration::IdempotencyStoreIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: IdempotencyStoreSubstituteState::ALL orders every closed state in strictly ascending Ord order with distinct canonical snake-case name() spellings.
/// // Arrange: all variants of IdempotencyStoreSubstituteState::ALL inserted in reverse order into a BTreeSet.
/// // Act: collect the ordered variants and project each variant's canonical name().
/// // Assert: BTreeSet iteration reproduces IdempotencyStoreSubstituteState::ALL verbatim with six distinct snake-case spellings.
/// use std::collections::BTreeSet;
///
/// use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteState;
///
/// // Arrange
/// let mut reversed = IdempotencyStoreSubstituteState::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<IdempotencyStoreSubstituteState> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names: Vec<&'static str> = ordered.iter().copied().map(IdempotencyStoreSubstituteState::name).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), IdempotencyStoreSubstituteState::ALL.as_slice());
/// assert_eq!(
///     names,
///     vec![
///         "healthy",
///         "pre_custody_unavailable",
///         "pre_custody_value_rejected",
///         "ambiguous_after_custody_commit",
///         "post_settlement_notification_lost",
///         "corrupted_retained_record_version",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreSubstituteState {
    /// Normal operational state serving all admitted operations.
    Healthy,
    /// Outer-edge backend offline state returning `PreEffectFailure` with pre-custody single-use move recovery.
    PreCustodyUnavailable,
    /// Outer-edge policy rejection state returning `ValueRefusal` with pre-custody single-use move recovery.
    PreCustodyValueRejected,
    /// Post-commit in-flight interruption state persisting unsettled grants/renewals/reclamations/checkpoints before returning `AmbiguousInFlightFailure`.
    AmbiguousAfterCustodyCommit,
    /// Post-settlement dropped-response state committing settlements/claims/terminal checkpoints/purges before returning `SettledPostEffectFailure`.
    PostSettlementNotificationLost,
    /// Fail-closed retained-record corruption state refusing settled stage reads with `UnreadableRetainedRecordVersion`.
    CorruptedRetainedRecordVersion,
}

/// Closed identifier enumerating all ten port-contract verification checks executed by [`super::run_idempotency_store_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: IdempotencyStorePortContractCheck::ALL orders all ten checks in strictly ascending Ord order with distinct snake-case name() spellings.
/// // Arrange: all ten IdempotencyStorePortContractCheck::ALL variants reversed.
/// // Act: collect into a BTreeSet and project name() across each entry.
/// // Assert: BTreeSet iteration equals IdempotencyStorePortContractCheck::ALL with ten unique names.
/// use std::collections::BTreeSet;
///
/// use idempotency_store_port::port_substitute::IdempotencyStorePortContractCheck;
///
/// // Arrange
/// let mut reversed = IdempotencyStorePortContractCheck::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<IdempotencyStorePortContractCheck> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let unique_names: BTreeSet<&'static str> = ordered
///     .iter()
///     .copied()
///     .map(IdempotencyStorePortContractCheck::name)
///     .collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), IdempotencyStorePortContractCheck::ALL.as_slice());
/// assert_eq!(unique_names.len(), 10);
/// assert_eq!(
///     ordered[0].name(),
///     "producer_and_consumer_baseline_conformance"
/// );
/// assert_eq!(
///     ordered[9].name(),
///     "settled_only_retention_purge_and_escalation_preservation"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStorePortContractCheck {
    /// Delegated `crate::call` producer and consumer baseline contract suites.
    ProducerAndConsumerBaselineConformance,
    /// Holder-scoped namespace isolation and confined-handle refusal enforcement.
    HolderNamespaceIsolationAndConfinement,
    /// Initial and monotonic fencing tokens and live-lease conflict refusal.
    MonotonicFencingAndLiveLeaseConflict,
    /// Rejection of superseded and ahead-of-grant fencing tokens across renewals, settlements, and saga updates.
    SupersededAndAheadFencingTokenRejection,
    /// Lapsed-lease reclamation reconstructing custodied single-use inputs across crash-retry durability.
    LapsedCustodyReclamationAndCrashRetryDurability,
    /// Key-payload mismatch rejection preserving unconsumed single-use custody inputs by move.
    KeyPayloadMismatchAndPreCustodySingleUseMoveRecovery,
    /// Single-use claim-once settled output delivery, at-rest erasure, and duplicate-claim refusal.
    ClaimOnceOutputCustodyAndAtRestErasure,
    /// Strictly data-only observed service settlement commits, `NoEffectObserved` input release, and `ReplayedFailure`.
    DataOnlyObservedSettlementAndReplayedFailure,
    /// Bounded cursor-paginated lapsed-record scans and closed-descriptor filter matching.
    BoundedLapsedRecordScansAndFilteredPagination,
    /// Settled-only retention purge evicting expired settled records while preserving unsettled and escalated records.
    SettledOnlyRetentionPurgeAndEscalationPreservation,
}

/// Uniquely owned secret-free setup validation error returned by [`IdempotencyStorePortSubstitute::try_new`] and [`IdempotencyStoreSubstituteSubjectFactory::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreSubstituteSetupError {
    /// Initial virtual-clock timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Wrapping key did not carry `SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }`.
    InvalidWrappingKeyForm {
        /// Actual [`SecretFormDescriptor`] carried by the rejected wrapping key.
        actual_form: SecretFormDescriptor,
    },
    /// `32`-byte `WrappingKey` carried degenerate all-zero secret bytes.
    AllZeroWrappingKeyMaterial,
}

/// Uniquely owned secret-free control error returned by [`IdempotencyStorePortSubstitute::scope_to_namespace`] and [`IdempotencyStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreSubstituteControlError {
    /// Attempted to re-scope or widen an already-confined substitute handle to a distinct namespace.
    NamespaceScopeWideningForbidden {
        /// Existing confining [`IdempotencyNamespace`] bound to the handle.
        existing_namespace: IdempotencyNamespace,
        /// Distinct requested [`IdempotencyNamespace`] rejected to enforce least authority.
        requested_namespace: IdempotencyNamespace,
    },
    /// Adding `delta_millis` to `current_unix_millis` overflowed `u64`.
    VirtualClockOverflow {
        /// Current virtual-clock Unix timestamp in milliseconds before the rejected advance.
        current_unix_millis: u64,
        /// Overflowing delta in milliseconds.
        delta_millis: u64,
    },
}

/// Uniquely owned secret-free opaque member error boxed inside [`IdempotencyStoreError`] by [`IdempotencyStorePortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdempotencyStoreSubstituteMemberError {
    /// Simulated outer-edge offline storage failure (`PreCustodyUnavailable`).
    StorageBackendOffline {
        /// Store operation kind rejected before taking durable custody.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Simulated outer-edge adapter policy refusal (`PreCustodyValueRejected`).
    AdapterPolicyRejected {
        /// Store operation kind rejected before taking durable custody.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Simulated post-commit interruption leaving unsettled custody in flight (`AmbiguousAfterCustodyCommit`).
    InFlightCommitInterrupted {
        /// Store operation kind interrupted after committing unsettled custody or state.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Simulated post-settlement dropped notification after durable commit (`PostSettlementNotificationLost`).
    PostCommitResponseDropped {
        /// Store operation kind whose response was lost after durable settlement or purge.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Simulated fail-closed unreadable retained outcome record version (`CorruptedRetainedRecordVersion`).
    UnreadableRetainedRecordVersion {
        /// Unsupported nonzero wire version tag reported by the simulated corrupted record.
        unsupported_version_tag: u8,
    },
    /// Monotonic [`FencingToken`] sequence reached `u64::MAX` and cannot advance.
    FencingSequenceExhausted {
        /// Last authoritative [`FencingToken`] issued before exhaustion.
        last_issued_token: FencingToken,
    },
    /// Checked virtual-clock or deadline addition overflowed `u64`.
    DeadlineArithmeticOverflow {
        /// Observed Unix timestamp in milliseconds at overflow.
        observed_at_unix_millis: u64,
        /// Duration or delta in milliseconds causing overflow.
        duration_millis: u64,
    },
    /// At-rest custody `KMAC256` authentication tag or decode integrity check failed on persisted ciphertext.
    CustodyCipherIntegrityFailed {
        /// Zero-based custody slot index whose ciphertext failed integrity verification.
        slot_index: u16,
    },
}

/// Uniquely owned secret-free typed violation returned when a subject fails [`super::run_idempotency_store_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyStorePortContractViolation {
    /// `params.generated_cases_per_operation` was configured as `0`.
    ZeroGeneratedCasesConfigured,
    /// `params.initial_unix_millis` was configured as `0` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// Delegated `crate::call` producer or consumer baseline contract check failed.
    BaselineCallContract(Box<IdempotencyStoreContractViolation>),
    /// Subject factory failed to prepare an isolated port-contract subject.
    SubjectPreparation {
        /// Active [`IdempotencyStorePortContractCheck`] during which preparation failed.
        check: IdempotencyStorePortContractCheck,
        /// Underlying [`IdempotencyStoreError`] preserved intact.
        source: Box<IdempotencyStoreError>,
    },
    /// Subject virtual clock driver failed to advance time.
    ClockAdvancement {
        /// Active [`IdempotencyStorePortContractCheck`] during which clock advancement failed.
        check: IdempotencyStorePortContractCheck,
        /// Underlying [`IdempotencyStoreError`] preserved intact.
        source: Box<IdempotencyStoreError>,
    },
    /// An expected-valid store invocation returned an unexpected [`IdempotencyStoreError`].
    UnexpectedPortError {
        /// Active [`IdempotencyStorePortContractCheck`] observing the error.
        check: IdempotencyStorePortContractCheck,
        /// Store operation kind that unexpectedly failed.
        operation_kind: IdempotencyStoreOperationKind,
        /// Underlying [`IdempotencyStoreError`] preserved intact.
        source: Box<IdempotencyStoreError>,
    },
    /// An operation expected to refuse with `expected_refusal` succeeded instead.
    ExpectedRefusalMissing {
        /// Active [`IdempotencyStorePortContractCheck`] expecting refusal.
        check: IdempotencyStorePortContractCheck,
        /// Store operation kind that unexpectedly succeeded.
        operation_kind: IdempotencyStoreOperationKind,
        /// Expected [`IdempotencyStoreRefusalKind`].
        expected_refusal: IdempotencyStoreRefusalKind,
    },
    /// An expected refusal diverged in `(IdempotencyStoreDisposition, IdempotencyStoreRefusalKind)`.
    RefusalMismatch {
        /// Active [`IdempotencyStorePortContractCheck`] observing the mismatch.
        check: IdempotencyStorePortContractCheck,
        /// Store operation kind returning the mismatched refusal.
        operation_kind: IdempotencyStoreOperationKind,
        /// Expected failure disposition.
        expected_disposition: IdempotencyStoreDisposition,
        /// Actual failure disposition returned by the subject.
        actual_disposition: IdempotencyStoreDisposition,
        /// Expected refusal kind.
        expected_refusal: IdempotencyStoreRefusalKind,
        /// Actual refusal kind returned by the subject, if any.
        actual_refusal: Option<IdempotencyStoreRefusalKind>,
    },
    /// Pre-custody, `NoEffectObserved`, or `ClaimSingleUseOutputs` single-use move recovery count diverged.
    SingleUseMoveRecoveryMismatch {
        /// Active [`IdempotencyStorePortContractCheck`] observing the slot count mismatch.
        check: IdempotencyStorePortContractCheck,
        /// Store operation kind returning the wrong recovered slot count.
        operation_kind: IdempotencyStoreOperationKind,
        /// Expected single-use slot count.
        expected_slots: usize,
        /// Actual single-use slot count delivered by move.
        actual_slots: usize,
    },
    /// Reclaimed, recovered, released, or claimed single-use slot failed its owning package's `decode_receipt` or `inspect_for_receipt`.
    ReceiptConformanceFailure {
        /// Active [`IdempotencyStorePortContractCheck`] observing the receipt failure.
        check: IdempotencyStorePortContractCheck,
        /// Closed single-use custody slot form descriptor that failed receipt decoding.
        slot_form: SingleUseCustodySlotForm,
    },
    /// A monotonic fencing, replay, cursor-pagination, closed-filter, or settled-only purge invariant failed.
    StateInvariantMismatch {
        /// Active [`IdempotencyStorePortContractCheck`] observing the invariant failure.
        check: IdempotencyStorePortContractCheck,
        /// Store operation kind whose returned state violated the protocol invariant.
        operation_kind: IdempotencyStoreOperationKind,
    },
}

/// Direct two-arm constructor return alias for [`IdempotencyStorePortSubstitute::try_new`].
pub type IdempotencyStorePortSubstituteTryNewReturn =
    Result<IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteSetupError>;

/// Direct two-arm constructor return alias for [`IdempotencyStoreSubstituteSubjectFactory::try_new`].
pub type IdempotencyStoreSubstituteSubjectFactoryTryNewReturn =
    Result<IdempotencyStoreSubstituteSubjectFactory, IdempotencyStoreSubstituteSetupError>;

/// Direct two-arm control return alias for [`IdempotencyStorePortSubstitute::scope_to_namespace`].
pub type ScopeSubstituteNamespaceReturn =
    Result<IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteControlError>;

/// Direct two-arm control return alias for [`IdempotencyStorePortSubstitute::advance_virtual_clock`].
pub type AdvanceSubstituteClockReturn =
    Result<SubstituteClockAdvanced, IdempotencyStoreSubstituteControlError>;

/// Direct two-arm clock advancement return alias for [`super::IIdempotencyStorePortContractClock::advance_subject_clock`].
pub type AdvancePortContractClockReturn = Result<u64, IdempotencyStoreError>;

/// Direct two-arm subject preparation return alias for [`super::IIdempotencyStorePortContractSubjectFactory::prepare_port_contract_subject`].
pub type PreparePortContractSubjectReturn =
    Result<PreparedPortContractSubject, IdempotencyStoreError>;

/// Direct two-arm port-contract runner return alias for [`super::run_idempotency_store_port_contract`].
pub type IdempotencyStorePortContractRunnerReturn =
    Result<IdempotencyStorePortContractReport, IdempotencyStorePortContractViolation>;
