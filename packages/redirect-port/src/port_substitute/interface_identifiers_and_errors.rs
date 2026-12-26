//! Constants, closed-set identifiers, secret-free error enums, and named two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};

use crate::call::RedirectContractViolation;
use crate::declaration::{
    RedirectBackupPolicy, RedirectDeclarationError, RedirectOperationKind, RedirectScope,
};
use crate::error::{RedirectDisposition, RedirectError, RedirectRefusalKind};
use crate::reconcile::{RedirectReconcileError, RedirectSettledSlotDecodeError};

use super::interface_contract::{RedirectPortContractReport, RedirectPortSubstituteSubjectFactory};
use super::interface_substitute::{
    RedirectPortSubstitute, RedirectSubstituteClockAdvanced, RedirectSubstituteDriftInjected,
    RedirectSubstituteHostConfigSummary,
};

/// Fixed `256`-bit `SecretFormDescriptor::DerivedKeyMaterial` (`MemoryOnly`) byte width required by [`RedirectPortSubstitute`] and [`RedirectPortSubstituteSubjectFactory`].
pub const SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES: usize = 32_usize;

/// `NIST SP 800-185` `KMAC256` customization tag (`47` bytes) isolating applied simulated redirect configuration `MerkleRoot` commitments.
pub const SUBSTITUTE_REDIRECT_ROOT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.redirect-substitute.config-root.v1";

/// `NIST SP 800-185` `KMAC256` customization tag (`48` bytes) isolating externally drifted simulated configuration `MerkleRoot` commitments.
pub const SUBSTITUTE_REDIRECT_DRIFT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.redirect-substitute.config-drift.v1";

/// Closed identifier naming every unit identifier domain in [`super`] for typed boundary admission refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectSubstituteDomain {
    /// The [`RedirectSubstituteDomain`] domain itself (`"domain"`, tag `1`).
    Domain,
    /// The [`RedirectSubstituteState`] domain (`"service_state"`, tag `2`).
    ServiceState,
    /// The [`RedirectPortContractCheck`] domain (`"contract_check"`, tag `3`).
    ContractCheck,
}

/// Two-arm boundary admission outcome for [`RedirectSubstituteDomain`].
pub type RedirectSubstituteDomainReturn =
    Result<RedirectSubstituteDomain, RedirectSubstituteAdmissionError>;

/// Explicit initial and transitionable outer-edge refusal, config-drift, and mid-effect crash state set for [`RedirectPortSubstitute`] without adding mock variants to [`crate::declaration::RedirectIdentifier`] (`SI-07`, `IC-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// // Contract: RedirectSubstituteState::ALL orders all 8 states in strictly ascending Ord and nonzero tag order, round-trips names and tags, and refuses unknown names and tag 0_u8.
/// // Arrange: reversed RedirectSubstituteState::ALL plus unknown name "npm_mock" and reserved tag 0_u8.
/// // Act: collect into BTreeSet, round-trip from_name and from_tag on ConfigDriftDetected, and test invalid boundary values.
/// // Assert: BTreeSet order matches ALL with tags 1_u8..=8_u8, valid inputs admit ConfigDriftDetected, and invalid inputs yield typed RedirectSubstituteAdmissionError values.
/// use std::collections::BTreeSet;
///
/// use redirect_port::port_substitute::{
///     RedirectSubstituteAdmissionError, RedirectSubstituteDomain, RedirectSubstituteState,
/// };
///
/// // Arrange
/// let mut reversed = RedirectSubstituteState::ALL.to_vec();
/// reversed.reverse();
/// let drift = RedirectSubstituteState::ConfigDriftDetected;
///
/// // Act
/// let ordered: Vec<RedirectSubstituteState> = reversed
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let by_name = RedirectSubstituteState::from_name(drift.name())?;
/// let by_tag = RedirectSubstituteState::from_tag(drift.tag())?;
/// let bad_name = RedirectSubstituteState::from_name("npm_mock");
/// let bad_tag = RedirectSubstituteState::from_tag(0_u8);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), RedirectSubstituteState::ALL.as_slice());
/// assert_eq!(ordered[0].tag(), 1_u8);
/// assert_eq!(ordered[7].tag(), 8_u8);
/// assert_eq!(by_name, RedirectSubstituteState::ConfigDriftDetected);
/// assert_eq!(by_tag, RedirectSubstituteState::ConfigDriftDetected);
/// assert_eq!(
///     bad_name,
///     Err(RedirectSubstituteAdmissionError::UnrecognizedName {
///         domain: RedirectSubstituteDomain::ServiceState,
///         unrecognized_name: "npm_mock".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_tag,
///     Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
///         domain: RedirectSubstituteDomain::ServiceState,
///         tag: 0_u8,
///     })
/// );
/// # Ok::<(), RedirectSubstituteAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectSubstituteState {
    /// Normal operational state applying, restoring, finalizing, and observing host configurations (`"healthy"`, tag `1`).
    Healthy,
    /// Outer-edge host unavailable refusal prior to durable custody (`"pre_custody_host_unavailable"`, tag `2`).
    PreCustodyHostUnavailable,
    /// Outer-edge host permission denied refusal prior to durable custody (`"pre_custody_permission_denied"`, tag `3`).
    PreCustodyPermissionDenied,
    /// Simulated external host configuration drift triggering fail-closed refusal unless `ForceRestoreFromSnapshotOnDrift` applies (`"config_drift_detected"`, tag `4`).
    ConfigDriftDetected,
    /// Post-custody crash prior to mutating host configurations, leaving the store lease unsettled (`"crash_before_host_mutation"`, tag `5`).
    CrashBeforeHostMutation,
    /// Post-custody crash after mutating host configurations and recording committed output, leaving the store lease unsettled (`"crash_after_host_mutation"`, tag `6`).
    CrashAfterHostMutation,
    /// Post-custody external drift occurring mid-write, recording `CounterpartyStateOccupied` while leaving the store lease unsettled (`"external_drift_during_in_flight"`, tag `7`).
    ExternalDriftDuringInFlight,
    /// Post-settlement response drop after host mutation and store settlement (`"post_settlement_notification_lost"`, tag `8`).
    PostSettlementNotificationLost,
}

/// Two-arm boundary admission outcome for [`RedirectSubstituteState`].
pub type RedirectSubstituteStateReturn =
    Result<RedirectSubstituteState, RedirectSubstituteAdmissionError>;

/// Closed identifier enumerating all ten port-contract verification checks executed by [`super::run_redirect_port_contract`] (`SI-07`, `IC-06`, `XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectPortContractCheck {
    /// Delegated `crate::call` producer and consumer baseline contract suites (`"baseline_producer_and_consumer"`, tag `1`).
    BaselineProducerAndConsumer,
    /// Forward apply and compensating restore over an initially absent host configuration (`"prior_absent_apply_and_restore"`, tag `2`).
    PriorAbsentApplyAndRestore,
    /// Forward apply and compensating restore over a pre-existing host configuration preserving `@scope:registry` passthrough counts (`"prior_present_passthrough_preservation"`, tag `3`).
    PriorPresentPassthroughPreservation,
    /// Provisional apply -> `FinalizeRedirect` -> post-finalize `CompensateRestore` lifecycle (`"finalizer_and_post_finalize_revert"`, tag `4`).
    FinalizerAndPostFinalizeRevert,
    /// External configuration drift causing `FailClosedOnConfigDrift` refusal with intact single-use recovery (`"fail_closed_drift_refusal"`, tag `5`).
    FailClosedDriftRefusal,
    /// External configuration drift overridden by `ForceRestoreFromSnapshotOnDrift` rollback (`"force_restore_over_drift"`, tag `6`).
    ForceRestoreOverDrift,
    /// `ResumeByKey` settled replay returning identical output with zero duplicate host mutation (`"idempotent_resume_by_key_replay"`, tag `7`).
    IdempotentResumeByKeyReplay,
    /// Reusing a settled execution key with a distinct `Fresh` payload refuses with `KeyPayloadMismatch` and recovers single-use input (`"key_payload_mismatch_and_recovery"`, tag `8`).
    KeyPayloadMismatchAndRecovery,
    /// Lapsed-lease reclamation, `UnappliedOnHost` observation, fenced `ResumeByKey` re-execution, and subsequent `ReplayedOutput` via `reconcile_redirect` (`"lapsed_lease_reconciliation"`, tag `9`).
    LapsedLeaseReconciliation,
    /// Independent backup/restore lifecycles across `User`, `Project`, `Workspace`, `Proxy`, and `CustomRegistry` scopes (`"multi_scope_isolation"`, tag `10`).
    MultiScopeIsolation,
}

/// Two-arm boundary admission outcome for [`RedirectPortContractCheck`].
pub type RedirectPortContractCheckReturn =
    Result<RedirectPortContractCheck, RedirectSubstituteAdmissionError>;

/// Secret-free uniquely owned boundary admission error for closed identifiers in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectSubstituteAdmissionError {
    /// Boundary text matched no canonical snake-case spelling in `domain`.
    UnrecognizedName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: RedirectSubstituteDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` tag was reserved zero (`0_u8`) or exceeded `domain`'s declared tag ceiling.
    OutOfRangeTag {
        /// Closed identifier domain that rejected `tag`.
        domain: RedirectSubstituteDomain,
        /// Rejected `u8` tag value.
        tag: u8,
    },
}

/// Uniquely owned secret-free setup validation error returned by [`RedirectPortSubstitute::try_new`] and [`RedirectPortSubstituteSubjectFactory::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectSubstituteSetupError {
    /// Initial virtual-clock timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Digest key did not carry `SecretFormDescriptor::DerivedKeyMaterial { declared_byte_length: 32 }`.
    InvalidDigestKeyForm {
        /// Actual [`SecretFormDescriptor`] carried by the rejected digest key.
        actual_form: SecretFormDescriptor,
    },
    /// `32`-byte `DerivedKeyMaterial` carried degenerate all-zero secret bytes.
    AllZeroDigestKeyMaterial,
    /// Underlying [`IdempotencyStoreSubstituteSetupError`] surfaced unchanged via `Error::source`.
    StoreSetup(IdempotencyStoreSubstituteSetupError),
    /// Requested `store_member` was absent from `params.idempotency_store.members`.
    UnregisteredStoreMember {
        /// Unregistered durable idempotency-store member identifier.
        store_member: IdempotencyStoreIdentifier,
    },
}

/// Uniquely owned secret-free control error returned by [`RedirectPortSubstitute::advance_virtual_clock`], [`RedirectPortSubstitute::seed_host_config`], and [`RedirectPortSubstitute::simulate_config_drift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectSubstituteControlError {
    /// Adding `delta_millis` to `current_unix_millis` overflowed `u64`.
    VirtualClockOverflow {
        /// Current virtual-clock Unix timestamp in milliseconds before the rejected advance.
        current_unix_millis: u64,
        /// Overflowing delta in milliseconds.
        delta_millis: u64,
    },
    /// Attached [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] clock control failed.
    StoreClockControl(IdempotencyStoreSubstituteControlError),
    /// Boxed [`RedirectDeclarationError`] from binding, baseline, or drifted-root receipt validation or derivation.
    HostConfigReceipt(Box<RedirectDeclarationError>),
    /// Declared `scoped_binding_form.scope()` disagreed with `params.scope`.
    TargetScopeMismatch {
        /// Target redirect scope declared on control params.
        target_scope: RedirectScope,
        /// Actual redirect scope projected from `scoped_binding_form`.
        binding_scope: RedirectScope,
    },
}

/// Uniquely owned secret-free thread-safe opaque member error boxed inside [`RedirectError`] by [`RedirectPortSubstitute`] (`!Clone`, `!Copy`).
#[derive(Debug, PartialEq, Eq)]
pub enum RedirectSubstituteMemberError {
    /// Outer-edge simulated host unavailability (`PreCustodyHostUnavailable`).
    HostConfigUnavailable {
        /// Redirect operation refused prior to durable custody.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
    },
    /// Outer-edge simulated host permission denial (`PreCustodyPermissionDenied`).
    ConfigPermissionDenied {
        /// Redirect operation refused prior to durable custody.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
    },
    /// Pre-mutation host configuration drift refused fail-closed under `backup_policy`.
    ExternalConfigDriftDetected {
        /// Redirect operation refused due to external configuration drift.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
        /// Active backup drift policy governing refusal.
        backup_policy: RedirectBackupPolicy,
    },
    /// Simulated post-custody interruption before mutating simulated host configurations (`CrashBeforeHostMutation`).
    MutationInterruptedBeforeWrite {
        /// Redirect operation interrupted prior to host write.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
    },
    /// Simulated post-custody interruption after mutating host configurations and before settling store outcome (`CrashAfterHostMutation`).
    MutationSettledBeforeStoreCommit {
        /// Redirect operation whose host write settled ahead of store settlement.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
    },
    /// Simulated external configuration drift occurring while an in-flight write held durable lease custody (`ExternalDriftDuringInFlight`).
    ExternalDriftDuringInFlightWrite {
        /// Redirect operation interrupted by mid-flight external drift.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
    },
    /// Simulated response drop after both host transition and store settlement succeeded (`PostSettlementNotificationLost`).
    PostSettlementResponseDropped {
        /// Redirect operation whose post-settlement response was dropped.
        operation: RedirectOperationKind,
        /// Target redirect scope.
        scope: RedirectScope,
    },
    /// Unfenced `ResumeByKey` targeted an execution key absent from durable storage (`RecordNotFound`).
    UnrecordedResumeKey {
        /// Redirect operation requested on an unrecorded resume key.
        operation: RedirectOperationKind,
    },
    /// Reclaimed or resumed execution lacked a recorded or cached execution context aligned with the active stage plan.
    UnknownReclaimedExecutionContext {
        /// Redirect operation lacking execution context.
        operation: RedirectOperationKind,
        /// Presented or active lease fencing token.
        fencing_token: FencingToken,
    },
    /// Reclaimed `ResumeByKey` presented a fencing token strictly older than the highest token already observed for the key.
    SupersededReclaimedLeaseToken {
        /// Superseded fencing token presented by the caller.
        presented_token: FencingToken,
        /// Higher active fencing token already recorded for the key.
        active_token: FencingToken,
    },
    /// Underlying durable idempotency-store call failed (`Error::source` delegated).
    StoreOperationFailed(Box<IdempotencyStoreError>),
    /// Persisted settled-output record failed canonical decoding (`Error::source` delegated).
    SettledRecordDecodeFailed(Box<RedirectSettledSlotDecodeError>),
    /// Durable `IdempotencyOutcomeRecord` assembly failed prior to settlement (`Error::source` delegated).
    OutcomeRecordAssemblyFailed(Box<IdempotencyStoreDeclarationError>),
    /// Durable idempotency store returned an unexpected output variant for `expected_operation`.
    UnexpectedStoreResponseArm {
        /// Expected store operation kind.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual store operation kind returned by the store.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Simulated output commitment or backup-snapshot assembly failed (`Error::source` delegated).
    SimulatedOutputAssemblyFailed(Box<RedirectDeclarationError>),
}

/// Uniquely owned secret-free typed violation returned when a subject fails [`super::run_redirect_port_contract`] (`!Clone`, `!Copy`).
#[derive(Debug, PartialEq, Eq)]
pub enum RedirectPortContractViolation {
    /// `params.sample_count` was configured as `0`.
    ZeroSamplesConfigured,
    /// `params.initial_unix_millis` was configured as `0` (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// Delegated `crate::call` producer or consumer baseline contract check failed (`Error::source` delegated).
    BaselineCallContract(Box<RedirectContractViolation>),
    /// Subject factory failed to prepare an isolated port-contract subject (`Error::source` delegated).
    SubjectPreparation {
        /// Active [`RedirectPortContractCheck`] during which preparation failed.
        check: RedirectPortContractCheck,
        /// Underlying [`RedirectError`] preserved intact.
        source: Box<RedirectError>,
    },
    /// Subject driver failed to advance virtual clock or inject host configuration drift (`Error::source` delegated).
    DriverControl {
        /// Active [`RedirectPortContractCheck`] during which driver control failed.
        check: RedirectPortContractCheck,
        /// Underlying [`RedirectError`] preserved intact.
        source: Box<RedirectError>,
    },
    /// An expected-valid redirect invocation returned an unexpected [`RedirectError`] (`Error::source` delegated).
    UnexpectedPortError {
        /// Active [`RedirectPortContractCheck`] observing the error.
        check: RedirectPortContractCheck,
        /// Redirect operation that unexpectedly failed.
        operation: RedirectOperationKind,
        /// Underlying [`RedirectError`] preserved intact.
        source: Box<RedirectError>,
    },
    /// An expected-valid `reconcile_redirect` call returned an unexpected [`RedirectReconcileError`] (`Error::source` delegated).
    UnexpectedReconcileError {
        /// Active [`RedirectPortContractCheck`] observing the error.
        check: RedirectPortContractCheck,
        /// Redirect operation under reconciliation.
        operation: RedirectOperationKind,
        /// Underlying [`RedirectReconcileError`] preserved intact.
        source: Box<RedirectReconcileError>,
    },
    /// An emitted `RedirectOutput` failed [`crate::declaration::RedirectOutput::verify_receipt`] (`Error::source` delegated).
    OutputReceiptFailure {
        /// Active [`RedirectPortContractCheck`] observing the receipt failure.
        check: RedirectPortContractCheck,
        /// Redirect operation whose output failed receipt verification.
        operation: RedirectOperationKind,
        /// Underlying [`RedirectDeclarationError`] preserved intact.
        source: Box<RedirectDeclarationError>,
    },
    /// An invocation expected to refuse with `expected_disposition` succeeded instead.
    ExpectedRefusalMissing {
        /// Active [`RedirectPortContractCheck`] expecting refusal.
        check: RedirectPortContractCheck,
        /// Redirect operation that unexpectedly succeeded.
        operation: RedirectOperationKind,
        /// Expected [`RedirectDisposition`].
        expected_disposition: RedirectDisposition,
    },
    /// A refusal diverged from `expected_disposition` or expected [`RedirectRefusalKind`].
    RefusalDispositionMismatch {
        /// Active [`RedirectPortContractCheck`] observing the mismatch.
        check: RedirectPortContractCheck,
        /// Redirect operation returning the mismatched refusal.
        operation: RedirectOperationKind,
        /// Expected failure disposition.
        expected_disposition: RedirectDisposition,
        /// Actual failure disposition returned by the subject.
        actual_disposition: RedirectDisposition,
        /// Actual refusal kind returned by the subject, when present.
        actual_refusal: Option<RedirectRefusalKind>,
    },
    /// Single-use pre-effect recovery presence or constant-time equality diverged.
    SingleUseRecoveryMismatch {
        /// Active [`RedirectPortContractCheck`] observing the recovery mismatch.
        check: RedirectPortContractCheck,
        /// Redirect operation returning the mismatched recovery outcome.
        operation: RedirectOperationKind,
        /// Whether intact single-use recovery was expected.
        expected_recovered: bool,
        /// Whether intact single-use recovery was actually observed.
        actual_recovered: bool,
    },
    /// A lifecycle, passthrough-preservation, replay, reconciliation, or scope-isolation invariant failed.
    StateInvariantViolation {
        /// Active [`RedirectPortContractCheck`] observing the invariant failure.
        check: RedirectPortContractCheck,
        /// Redirect operation violating the state invariant.
        operation: RedirectOperationKind,
        /// Secret-free diagnostic description of the invariant violation.
        detail: String,
    },
}

/// Direct two-arm constructor return alias for [`RedirectPortSubstitute::try_new`].
pub type RedirectPortSubstituteTryNewReturn =
    Result<RedirectPortSubstitute, RedirectSubstituteSetupError>;

/// Direct two-arm constructor return alias for [`RedirectPortSubstituteSubjectFactory::try_new`].
pub type RedirectPortSubstituteSubjectFactoryTryNewReturn =
    Result<RedirectPortSubstituteSubjectFactory, RedirectSubstituteSetupError>;

/// Direct two-arm virtual-clock control return alias for [`RedirectPortSubstitute::advance_virtual_clock`].
pub type AdvanceRedirectSubstituteClockReturn =
    Result<RedirectSubstituteClockAdvanced, RedirectSubstituteControlError>;

/// Direct two-arm host-baseline seeding return alias for [`RedirectPortSubstitute::seed_host_config`].
pub type SeedRedirectHostConfigReturn =
    Result<RedirectSubstituteHostConfigSummary, RedirectSubstituteControlError>;

/// Direct two-arm external drift simulation return alias for [`RedirectPortSubstitute::simulate_config_drift`].
pub type SimulateRedirectConfigDriftReturn =
    Result<RedirectSubstituteDriftInjected, RedirectSubstituteControlError>;

/// Direct two-arm port-contract runner return alias for [`super::run_redirect_port_contract`].
pub type RedirectPortContractRunnerReturn =
    Result<RedirectPortContractReport, RedirectPortContractViolation>;
