//! Secret-free uniquely owned thread-safe error enums and named two-arm return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::call::LifecycleContractError;
use crate::declaration::{
    LifecycleDeclarationError, LifecycleInspectionOperation, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleUnitName,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleReceiptSlot, LifecycleRefusalKind,
};
use crate::reconcile::{LifecycleReconcileError, LifecycleReconcileResolutionKind};

use super::interface_contract::{LifecyclePortContractReport, LifecycleSubstituteSubjectFactory};
use super::interface_identifiers_and_errors::{
    LifecyclePortContractCheck, LifecycleSubstituteInstanceId,
};
use super::interface_substitute::{
    LifecycleLockStateSeeded, LifecyclePortSubstitute, LifecycleServiceStateSeeded,
    LifecycleSubstituteClockAdvanced,
};

/// Secret-free setup validation error returned by [`LifecycleSubstituteInstanceId::try_new`], [`LifecyclePortSubstitute::try_new`], and [`LifecycleSubstituteSubjectFactory::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleSubstituteSetupError {
    /// Initial virtual-clock timestamp was zero (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestamp,
    /// Raw peer-instance identifier was zero.
    ZeroInstanceIdentifier,
    /// Configured backing `idempotency-store-port` member identifier was unregistered or miskeyed.
    UnregisteredBackingStoreMember {
        /// Unregistered or miskeyed store member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// `fingerprint_check.digest_key` exceeded `MAX_DIGEST_KEY_BYTE_LENGTH`.
    FingerprintDigestKeyExceedsMaximum {
        /// Actual byte length of the rejected digest key.
        actual_byte_length: usize,
        /// Inclusive maximum admitted digest key length.
        max_byte_length: usize,
    },
    /// `fingerprint_check.context` exceeded `MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual byte length of the rejected context buffer.
        actual_byte_length: usize,
        /// Inclusive maximum admitted context length.
        max_byte_length: usize,
    },
    /// Configured supervisor deadline ceiling fell outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`.
    DeadlineCeilingOutOfBounds {
        /// Out-of-bounds supervisor deadline ceiling in milliseconds.
        configured_deadline_millis: u64,
    },
    /// Backing `idempotency-store-port` declaration or plan failed `accept_idempotency_store_forms`.
    StoreComposition(IdempotencyStoreCompositionRefusal),
}

/// Two-arm boundary constructor return alias for [`LifecycleSubstituteInstanceId::try_new`].
pub type LifecycleSubstituteInstanceIdTryNewReturn =
    Result<LifecycleSubstituteInstanceId, LifecycleSubstituteSetupError>;

/// Two-arm boundary constructor return alias for [`LifecyclePortSubstitute::try_new`].
pub type LifecyclePortSubstituteTryNewReturn =
    Result<LifecyclePortSubstitute, LifecycleSubstituteSetupError>;

/// Two-arm boundary constructor return alias for [`LifecycleSubstituteSubjectFactory::try_new`].
pub type LifecycleSubstituteSubjectFactoryTryNewReturn =
    Result<LifecycleSubstituteSubjectFactory, LifecycleSubstituteSetupError>;

/// Secret-free control error returned by peer-spawning, virtual-clock advance, and host-seeding methods on [`LifecyclePortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleSubstituteControlError {
    /// Adding `delta_millis` to `current_unix_millis` overflowed `u64`.
    VirtualClockOverflow {
        /// Current virtual-clock timestamp before the attempted advance.
        current_unix_millis: u64,
        /// Requested advance delta that overflowed `u64`.
        delta_millis: u64,
    },
    /// Peer-instance sequence reached `u64::MAX` and cannot allocate a higher identifier.
    InstanceSequenceExhausted {
        /// Last allocated peer-instance identifier (`u64::MAX`).
        last_instance_id: LifecycleSubstituteInstanceId,
    },
    /// Seeded lock or service entry's `owner_principal` width disagreed with `unit_key.principal_id_form`.
    PrincipalFormDisagreesWithUnitKey {
        /// Principal form declared on the host unit key.
        expected_form: PrincipalIdFormDescriptor,
        /// Disagreeing principal form carried by the seeded entry.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Seeded lock or service entry carried a zero timestamp (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroSeedTimestamp,
    /// Seeded installed daemon service entry omitted `active_binary_root`.
    InstalledSeedMissingBinaryRoot {
        /// Non-`NotInstalled` registration state requiring a binary root commitment.
        registration_state: LifecycleServiceRegistrationState,
    },
    /// Seeded `NotInstalled` daemon service entry unexpectedly carried `active_binary_root`.
    UninstalledSeedCarriesBinaryRoot,
    /// Seeded lock entry had `lease_expires_at_unix_millis <= acquired_at_unix_millis`.
    InvalidSeedLockExpiry {
        /// Acquisition timestamp in Unix milliseconds.
        acquired_at_unix_millis: u64,
        /// Non-advancing lease expiry timestamp in Unix milliseconds.
        lease_expires_at_unix_millis: u64,
    },
}

/// Two-arm control return alias for [`LifecyclePortSubstitute::advance_virtual_clock`].
pub type AdvanceLifecycleSubstituteClockReturn =
    Result<LifecycleSubstituteClockAdvanced, LifecycleSubstituteControlError>;

/// Two-arm control return alias for [`LifecyclePortSubstitute::spawn_peer_instance`].
pub type SpawnLifecyclePeerInstanceReturn =
    Result<LifecyclePortSubstitute, LifecycleSubstituteControlError>;

/// Two-arm control return alias for [`LifecyclePortSubstitute::seed_host_lock_state`].
pub type SeedLifecycleLockStateReturn =
    Result<LifecycleLockStateSeeded, LifecycleSubstituteControlError>;

/// Two-arm control return alias for [`LifecyclePortSubstitute::seed_host_service_state`].
pub type SeedLifecycleServiceStateReturn =
    Result<LifecycleServiceStateSeeded, LifecycleSubstituteControlError>;

/// Move-only (`!Clone`, `!Copy`) thread-safe opaque member error boxed inside [`LifecycleError`] by [`LifecyclePortSubstitute`].
#[derive(Debug, PartialEq, Eq)]
pub enum LifecycleSubstituteMemberError {
    /// Simulated OS supervisor unavailable prior to custody handoff.
    SupervisorUnavailable {
        /// Operation refused while supervisor was unavailable.
        operation: LifecycleOperationKind,
    },
    /// Simulated OS supervisor IPC deadline exceeded prior to custody handoff.
    OperationDeadlineExceeded {
        /// Operation refused due to deadline expiry.
        operation: LifecycleOperationKind,
        /// Configured deadline ceiling observed on the substitute.
        effective_deadline_millis: u64,
    },
    /// Simulated OS privilege elevation refused prior to custody handoff.
    PrivilegeElevationRefused {
        /// Operation refused due to insufficient OS privilege.
        operation: LifecycleOperationKind,
        /// Privilege scope requested by the stage plan.
        privilege_scope: LifecyclePrivilegeScope,
    },
    /// Caller supplied a non-`SagaRun` execution scope outside `accepted_forms.admitted_execution_scopes`.
    ExecutionScopeRejected {
        /// Operation whose stage plan refused the execution scope.
        operation: LifecycleOperationKind,
        /// Unadmitted execution scope carried by the stage key.
        actual_scope: ExecutionIdempotencyScopeKind,
    },
    /// Caller supplied `LifecycleInvocationEnvelope::ResumeByKey` for a read-only inspection operation.
    InspectionForbidsResumeByKey {
        /// Read-only inspection operation forbidding key-only resumption.
        operation: LifecycleInspectionOperation,
    },
    /// Command, authorization, or replayed outcome failed product receipt verification.
    ProductReceipt {
        /// Closed lifecycle slot whose receipt decoding failed.
        slot: LifecycleReceiptSlot,
        /// Underlying typed declaration receipt error.
        source: LifecycleDeclarationError,
    },
    /// `ResumeByKey` reclaimed an in-flight lease with no staged command entry recorded for replay.
    MissingStagedCommandForResume {
        /// Operation whose staged command entry was absent on resume.
        operation: LifecycleOperationKind,
    },
    /// Backing `idempotency-store-port` invocation failed with an unmapped store error preserved intact.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Live single-instance lock is currently held by a competing peer handle.
    SingleInstanceLockContention {
        /// Contended lock unit name.
        unit_name: LifecycleUnitName,
        /// Contended lock scope.
        lock_scope: LifecycleLockScope,
    },
    /// Strict-prerequisite check observed a `NotInstalled` daemon service unit ahead of mutation.
    ServiceUnitNotInstalled {
        /// Mutating operation requiring an installed daemon service.
        operation: LifecycleOperationKind,
        /// Missing daemon service unit name.
        unit_name: LifecycleUnitName,
    },
    /// Strict-prerequisite `Compensable` install collided with a conflicting committed daemon service entry.
    ExistingCommittedServiceConflict {
        /// Conflicting daemon service unit name.
        unit_name: LifecycleUnitName,
        /// Existing committed registration state observed on the host.
        registration_state: LifecycleServiceRegistrationState,
    },
    /// Command presented a fencing token superseded by the host entry's `observed_fencing_token`.
    SupersededCommandFencingToken {
        /// Targeted daemon service unit name.
        unit_name: LifecycleUnitName,
        /// Superseded fencing token carried by the command.
        presented_token: FencingToken,
        /// Higher fencing token already observed on the host.
        observed_token: FencingToken,
    },
    /// Host daemon service runtime state (`Failed`, `Starting`, or `Stopping`) blocks safe mutation.
    ServiceUnitUnresolvableRuntimeState {
        /// Operation blocked by the unresolvable runtime state.
        operation: LifecycleOperationKind,
        /// Blocked daemon service unit name.
        unit_name: LifecycleUnitName,
        /// Unresolvable runtime state observed on the host.
        runtime_state: LifecycleServiceRuntimeState,
    },
    /// Simulated mid-flight crash after durable lease custody grant and before host mutation.
    InFlightInterruptedBeforeEffect {
        /// Operation interrupted after lease custody grant.
        operation: LifecycleOperationKind,
    },
    /// Simulated mid-flight crash after host mutation and before durable `SettleStageOutcome`.
    InFlightInterruptedBeforeSettle {
        /// Operation interrupted after host mutation.
        operation: LifecycleOperationKind,
    },
    /// Simulated post-settlement verification failure after durable `OutputProducts` settlement.
    PostSettlementVerificationFailed {
        /// Operation whose post-settlement verification failed.
        operation: LifecycleOperationKind,
    },
    /// Checked `u64` timestamp/TTL addition overflowed.
    DeadlineArithmeticOverflow {
        /// Base virtual-clock Unix timestamp in milliseconds.
        current_unix_millis: u64,
        /// Duration in milliseconds whose addition overflowed `u64`.
        duration_millis: u64,
    },
}

/// Move-only (`!Clone`, `!Copy`) thread-safe error returned by [`super::run_lifecycle_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum LifecyclePortContractError {
    /// Caller supplied `cases_per_form` outside `1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`.
    CasesPerFormOutOfBounds {
        /// Out-of-bounds per-form sample count.
        cases_per_form: u32,
        /// Inclusive upper bound admitted by the runner.
        max_cases_per_form: u32,
    },
    /// Caller configured a zero `initial_unix_millis` timestamp (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroInitialTimestampConfigured,
    /// Caller set `require_fault_injection: true` while the prepared subject omitted `fault_injector`.
    FaultInjectorRequired,
    /// Subject factory failed to prepare an isolated contract subject.
    SubjectPreparation {
        /// Contract check during which subject preparation failed.
        check: LifecyclePortContractCheck,
        /// Preserved [`LifecycleError`] returned by the subject factory.
        source: Box<LifecycleError>,
    },
    /// Subject clock driver or fault injector returned an error during a contract check.
    SubjectControl {
        /// Contract check during which subject control failed.
        check: LifecyclePortContractCheck,
        /// Preserved [`LifecycleError`] returned by the clock driver or fault injector.
        source: Box<LifecycleError>,
    },
    /// Delegated `run_lifecycle_producer_contract` or `run_lifecycle_consumer_contract` failed.
    BaselineCallContract {
        /// Contract check (`BaselineProducerAndConsumerConformance`).
        check: LifecyclePortContractCheck,
        /// Preserved [`LifecycleContractError`] including any minimal regression fixture.
        source: Box<LifecycleContractError>,
    },
    /// Lifecycle port or family call returned an unexpected `Err(LifecycleError)`.
    LifecycleInvocation {
        /// Contract check during which the unexpected error occurred.
        check: LifecyclePortContractCheck,
        /// Lifecycle operation invoked.
        operation: LifecycleOperationKind,
        /// Preserved [`LifecycleError`].
        source: Box<LifecycleError>,
    },
    /// A call required to fail returned `Ok` instead of refusing.
    ExpectedRefusalMissing {
        /// Contract check expecting refusal.
        check: LifecyclePortContractCheck,
        /// Lifecycle operation that unexpectedly succeeded.
        operation: LifecycleOperationKind,
    },
    /// Refusal returned a disposition or `LifecycleRefusalKind` differing from the contract.
    DispositionOrRefusalMismatch {
        /// Contract check observing the mismatch.
        check: LifecyclePortContractCheck,
        /// Lifecycle operation invoked.
        operation: LifecycleOperationKind,
        /// Expected failure disposition.
        expected_disposition: LifecycleDisposition,
        /// Actual failure disposition returned.
        actual_disposition: LifecycleDisposition,
        /// Expected optional closed refusal kind.
        expected_refusal: Option<LifecycleRefusalKind>,
        /// Actual optional closed refusal kind returned.
        actual_refusal: Option<LifecycleRefusalKind>,
    },
    /// Refusal failed to match expected single-use authorization move recovery presence.
    SingleUseRecoveryMismatch {
        /// Contract check observing the recovery mismatch.
        check: LifecyclePortContractCheck,
        /// Lifecycle operation invoked.
        operation: LifecycleOperationKind,
        /// Whether an unconsumed single-use authorization was required.
        expected_present: bool,
        /// Whether an unconsumed single-use authorization was actually returned.
        actual_present: bool,
    },
    /// Decoded lock or daemon service outcome disagreed with expected state transitions.
    OutcomeOrStateMismatch {
        /// Contract check observing the state mismatch.
        check: LifecyclePortContractCheck,
        /// Lifecycle operation whose emitted outcome disagreed.
        operation: LifecycleOperationKind,
    },
    /// Delegated `reconcile_lifecycle` call failed with an unexpected [`LifecycleReconcileError`].
    Reconciliation {
        /// Contract check invoking `reconcile_lifecycle`.
        check: LifecyclePortContractCheck,
        /// Preserved [`LifecycleReconcileError`].
        source: Box<LifecycleReconcileError>,
    },
    /// `reconcile_lifecycle` resolved with a [`LifecycleReconcileResolutionKind`] differing from the contract.
    ReconciliationResolutionMismatch {
        /// Contract check observing the resolution mismatch.
        check: LifecyclePortContractCheck,
        /// Expected reconciliation resolution kind.
        expected_resolution: LifecycleReconcileResolutionKind,
        /// Actual reconciliation resolution kind returned.
        actual_resolution: LifecycleReconcileResolutionKind,
    },
    /// Checked verified check or case counter overflowed.
    CaseCountOverflow,
}

/// Direct two-arm return alias for [`super::run_lifecycle_port_contract`].
pub type LifecyclePortContractReturn =
    Result<LifecyclePortContractReport, LifecyclePortContractError>;
