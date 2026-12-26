//! Closed domain, simulated service-state, and port-contract check identifiers, thread-safe error surfaces, failure details, and named return aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::call::{FirewallConsumerContractError, FirewallProducerContractError};
use crate::declaration::{
    FirewallDeclarationError, FirewallIdentifier, FirewallOperationKind, FirewallPortRange,
    FirewallPrivilegeScope, FirewallRuleAppliedStatus, FirewallRuleLabel,
};
use crate::error::FirewallError;
use crate::port::FirewallPortConstructionError;
use crate::reconcile::{FirewallOutcomeCodecError, FirewallReconcileError};

use super::interface_contract::{
    FirewallPortContractSuccessReturn, FirewallSubstituteSubjectFactory,
    PreparedFirewallContractSubject,
};
use super::interface_substitute::{
    FirewallPortSubstitute, FirewallSubstituteClockAdvanced, FirewallSubstituteRuleSnapshot,
};

/// Closed identifier naming every unit identifier domain in [`super`] for typed unknown-name refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallSubstituteDomain {
    /// Closed domain identifier set itself (`"domain"`).
    Domain,
    /// Simulated host firewall service state set (`"service_state"`).
    ServiceState,
    /// Reusable port-contract verification check set (`"contract_check"`).
    ContractCheck,
}

/// Two-arm boundary text admission return type for [`FirewallSubstituteDomain`].
pub type FirewallSubstituteDomainAdmissionReturn =
    Result<FirewallSubstituteDomain, FirewallSubstituteIdentifierError>;

/// Explicit initial and transitionable outer-edge refusal, NAT port-mapping fallback, and mid-flight crash state for [`FirewallPortSubstitute`] (`SI-19`, `ST-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: FirewallSubstituteState round-trips canonical snake-case spellings via try_from_name and refuses unrecognized state names with FirewallSubstituteDomain::ServiceState.
/// // Arrange: FirewallSubstituteState::PrivilegeRefused and unknown state spelling "vendor_mock".
/// // Act: inspect name(), admit via try_from_name, and attempt admission of "vendor_mock".
/// // Assert: "privilege_refused" admits PrivilegeRefused and "vendor_mock" returns Err(UnknownIdentifierName) under ServiceState.
/// use firewall_port::port_substitute::{
///     FirewallSubstituteDomain, FirewallSubstituteIdentifierError, FirewallSubstituteState,
/// };
///
/// // Arrange
/// let state = FirewallSubstituteState::PrivilegeRefused;
///
/// // Act
/// let spelling = state.name();
/// let admitted = FirewallSubstituteState::try_from_name(spelling)?;
/// let rejected = FirewallSubstituteState::try_from_name("vendor_mock");
///
/// // Assert
/// assert_eq!(spelling, "privilege_refused");
/// assert_eq!(admitted, FirewallSubstituteState::PrivilegeRefused);
/// assert_eq!(
///     rejected,
///     Err(FirewallSubstituteIdentifierError::UnknownIdentifierName {
///         domain: FirewallSubstituteDomain::ServiceState,
///         unrecognized_name: "vendor_mock".to_owned(),
///     })
/// );
/// # Ok::<(), FirewallSubstituteIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallSubstituteState {
    /// Normal operational host firewall and NAT port-mapping service (`"healthy"`).
    Healthy,
    /// Host firewall operational while gateway NAT port mapping falls back (`"port_mapping_gateway_unavailable"`).
    PortMappingGatewayUnavailable,
    /// Operating-system privilege boundary refuses rule mutation pre-effect (`"privilege_refused"`).
    PrivilegeRefused,
    /// Local operator declines interactive `SI-19` consent prompt on apply or finalize (`"interactive_consent_declined"`).
    InteractiveConsentDeclined,
    /// Operating-system firewall daemon is unreachable ahead of store or rule access (`"firewall_daemon_unavailable"`).
    FirewallDaemonUnavailable,
    /// Process crashes after durable lease acquisition ahead of mutating host rules (`"crash_after_lease_before_host_mutation"`).
    CrashAfterLeaseBeforeHostMutation,
    /// Process crashes after mutating host rules ahead of durable settlement (`"crash_after_host_mutation_before_settlement"`).
    CrashAfterHostMutationBeforeSettlement,
    /// Post-effect verification fails and host rule is reverted (`"post_effect_rollback_failed"`).
    PostEffectRollbackFailed,
}

/// Two-arm boundary text admission return type for [`FirewallSubstituteState`].
pub type FirewallSubstituteStateAdmissionReturn =
    Result<FirewallSubstituteState, FirewallSubstituteIdentifierError>;

/// Closed verification check classification executed by [`super::run_firewall_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPortContractCheck {
    /// Reusable producer-contract and consumer-contract baseline sweeps (`"producer_and_consumer_baseline"`).
    ProducerAndConsumerBaseline,
    /// Provisional apply, query, finalize without re-prompt, and idempotent rollback (`"compensable_lifecycle_and_idempotent_rollback"`).
    CompensableLifecycleAndIdempotentRollback,
    /// Resumable direct commit, settled replay, and gateway fallback (`"resumable_apply_and_port_mapping_fallback"`).
    ResumableApplyAndPortMappingFallback,
    /// Privilege, interactive-consent, and daemon refusals with single-use recovery (`"privilege_and_consent_refusal_single_use_recovery"`).
    PrivilegeAndConsentRefusalSingleUseRecovery,
    /// Live-lease conflict, key-payload mismatch, monotonic fencing, and superseded-token rejection (`"monotonic_fencing_key_mismatch_and_superseded_rejection"`).
    MonotonicFencingKeyMismatchAndSupersededRejection,
    /// Lapsed-lease reconciliation covering re-execution, host observation, replay, and drift escalation (`"lapsed_lease_reconcile_reexecute_and_observed_on_host"`).
    LapsedLeaseReconcileReexecuteAndObservedOnHost,
}

/// Two-arm boundary text admission return type for [`FirewallPortContractCheck`].
pub type FirewallPortContractCheckAdmissionReturn =
    Result<FirewallPortContractCheck, FirewallSubstituteIdentifierError>;

/// Uniquely owned thread-safe boundary text admission error for closed identifiers in [`super`] (`< 128` bytes, `source()` returns `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallSubstituteIdentifierError {
    /// Boundary string matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain queried.
        domain: FirewallSubstituteDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
}

/// Uniquely owned thread-safe setup validation error for [`FirewallPortSubstitute::try_new`] and [`FirewallSubstituteSubjectFactory::try_new`] (`< 128` bytes, `source()` returns `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallSubstituteSetupError {
    /// Initial virtual-clock timestamp was `0_u64` below [`boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS`].
    ZeroInitialTimestamp,
    /// Supplied [`idempotency_store_port::call::IdempotencyStoreCallDeps`] registry contained zero members.
    EmptyIdempotencyStoreMembers,
    /// Target [`IdempotencyStoreIdentifier`] was absent or mismatched in the store registry.
    UnregisteredIdempotencyStoreMember {
        /// Requested durable idempotency-store identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Required [`IdempotencyRecordTableKind`] was absent from store declaration or plan parameters.
    MissingRequiredStoreTable {
        /// Required durable idempotency-store table missing from admission.
        required_table: IdempotencyRecordTableKind,
    },
    /// Required [`IdempotencyStoreOperationKind`] was absent from store declaration or plan parameters.
    MissingRequiredStoreOperation {
        /// Required durable idempotency-store operation missing from admission.
        required_operation: IdempotencyStoreOperationKind,
    },
    /// Supplied `store_wrapping_key` did not match `32`-byte [`SecretFormDescriptor::WrappingKey`].
    InvalidStoreWrappingKeyForm {
        /// Actual secret form descriptor carried by `store_wrapping_key`.
        actual_form: SecretFormDescriptor,
    },
    /// Supplied `32`-byte `WrappingKey` contained only `0_u8` bytes.
    AllZeroStoreWrappingKey,
}

/// Two-arm construction return type for [`FirewallPortSubstitute::try_new`].
pub type FirewallPortSubstituteTryNewReturn =
    Result<FirewallPortSubstitute, FirewallSubstituteSetupError>;

/// Two-arm construction return type for [`FirewallSubstituteSubjectFactory::try_new`].
pub type FirewallSubstituteSubjectFactoryTryNewReturn =
    Result<FirewallSubstituteSubjectFactory, FirewallSubstituteSetupError>;

/// Uniquely owned thread-safe control, clock, seeding, and staging error for [`FirewallPortSubstitute`] (`< 128` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallSubstituteControlError {
    /// Virtual-clock advance overflowed `u64::MAX` (`source()` returns `None`).
    VirtualClockOverflow {
        /// Current virtual-clock Unix timestamp in milliseconds before attempted addition.
        current_unix_millis: u64,
        /// Requested advance delta in milliseconds.
        delta_millis: u64,
    },
    /// Supplied rule specification targeted a different operating-system platform than `declared_identifier` (`source()` returns `None`).
    PlatformMismatch {
        /// Operating-system firewall platform declared by the substitute.
        declared_identifier: FirewallIdentifier,
        /// Conflicting platform declared on the supplied rule specification.
        actual_platform: FirewallIdentifier,
    },
    /// Supplied `PrincipalId` failed canonical receipt decoding (`source()` delegates to `Some(inner)`).
    InvalidPrincipalReceipt(Box<DeploymentIdentityError>),
    /// Seeded rule projection failed [`crate::port::FirewallOutput`] construction or conformity verification (`source()` delegates to `Some(inner)`).
    InvalidRuleProjection(Box<FirewallPortConstructionError>),
}

/// Two-arm return type for [`FirewallPortSubstitute::advance_virtual_clock`].
pub type AdvanceFirewallSubstituteClockReturn =
    Result<FirewallSubstituteClockAdvanced, FirewallSubstituteControlError>;

/// Two-arm return type for [`FirewallPortSubstitute::seed_host_rule`].
pub type SeedFirewallHostRuleReturn =
    Result<FirewallSubstituteRuleSnapshot, FirewallSubstituteControlError>;

/// Two-arm return type for [`FirewallPortSubstitute::stage_in_flight_spec`].
pub type StageFirewallInFlightSpecReturn =
    Result<FirewallRuleLabel, FirewallSubstituteControlError>;

/// Uniquely owned thread-safe opaque member error boxed inside [`FirewallError`] by [`FirewallPortSubstitute`] (`!Clone`, `!Copy`, `< 128` bytes).
#[derive(Debug, PartialEq, Eq)]
pub enum FirewallSubstituteMemberError {
    /// Authorizing `PrincipalId` failed canonical receipt decoding (`source()` delegates).
    InvalidPrincipalReceipt(Box<DeploymentIdentityError>),
    /// Single-use `FirewallPresenceNonce` failed borrow-only receipt inspection (`source()` delegates).
    InvalidPresenceReceipt(Box<FirewallDeclarationError>),
    /// Settled outcome-slot encoding or decoding failed (`source()` delegates).
    OutcomeCodec(Box<FirewallOutcomeCodecError>),
    /// Emitted [`crate::port::FirewallOutput`] construction or conformity check failed (`source()` delegates).
    OutputConstruction(Box<FirewallPortConstructionError>),
    /// Underlying `idempotency-store-port` failure surfaced unchanged after hoisting pre-custody slots (`source()` delegates).
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Simulated operating-system privilege refusal (`source()` returns `None`).
    PrivilegeRefused {
        /// Target operating-system host firewall member identifier.
        identifier: FirewallIdentifier,
        /// Refused host firewall operation kind.
        operation: FirewallOperationKind,
        /// Privilege scope refused by the simulated OS boundary.
        privilege_scope: FirewallPrivilegeScope,
    },
    /// Simulated interactive `SI-19` consent prompt decline (`source()` returns `None`).
    InteractiveConsentDeclined {
        /// Target operating-system host firewall member identifier.
        identifier: FirewallIdentifier,
        /// Refused host firewall operation kind.
        operation: FirewallOperationKind,
    },
    /// Simulated unreachable operating-system firewall daemon (`source()` returns `None`).
    FirewallDaemonUnavailable {
        /// Target operating-system host firewall member identifier.
        identifier: FirewallIdentifier,
        /// Refused host firewall operation kind.
        operation: FirewallOperationKind,
    },
    /// Simulated crash after durable lease acquisition before host rule mutation (`source()` returns `None`).
    InterruptedBeforeHostMutation {
        /// Target operating-system host firewall member identifier.
        identifier: FirewallIdentifier,
        /// Interrupted host firewall operation kind.
        operation: FirewallOperationKind,
    },
    /// Simulated crash after host rule mutation before durable settlement (`source()` returns `None`).
    InterruptedAfterHostMutation {
        /// Target operating-system host firewall member identifier.
        identifier: FirewallIdentifier,
        /// Interrupted host firewall operation kind.
        operation: FirewallOperationKind,
    },
    /// Simulated post-effect verification failure after reverting host rule (`source()` returns `None`).
    PostEffectVerificationFailed {
        /// Target operating-system host firewall member identifier.
        identifier: FirewallIdentifier,
        /// Failed host firewall operation kind.
        operation: FirewallOperationKind,
    },
    /// `FinalizeRule` observed `Absent` or `CompensatedRemoved` instead of an active provisional rule (`source()` returns `None`).
    MissingProvisionalRuleForFinalize {
        /// Owned host firewall rule label targeted by finalization.
        rule_label: FirewallRuleLabel,
        /// Observed host rule status lacking a provisional rule.
        observed_status: FirewallRuleAppliedStatus,
    },
    /// Target `FirewallRuleLabel` was already occupied by an incompatible active rule (`source()` returns `None`).
    ConflictingActiveRuleForLabel {
        /// Occupied host firewall rule label.
        rule_label: FirewallRuleLabel,
        /// Existing occupied rule status.
        observed_status: FirewallRuleAppliedStatus,
    },
    /// `Random` port allocation exhausted every port inside `requested_range` (`source()` returns `None`).
    NoAvailablePortInRequestedRange {
        /// Requested inclusive listening-port range containing zero free ports.
        requested_range: FirewallPortRange,
    },
    /// `ResumeByKey` execution found no staged [`crate::declaration::FirewallRuleSpec`] for the execution key (`source()` returns `None`).
    MissingStagedRuleSpecForResume(Box<ExecutionStageIdempotencyKey>),
}

/// Two-arm subject preparation return type for [`super::IFirewallPortContractSubjectFactory::prepare_firewall_contract_subject`].
pub type PrepareFirewallContractSubjectReturn =
    Result<PreparedFirewallContractSubject, FirewallError>;

/// Heap-allocated sendable future returned by [`super::IFirewallPortContractSubjectFactory::prepare_firewall_contract_subject`].
pub type PrepareFirewallContractSubjectFuture<'a> =
    Pin<Box<dyn Future<Output = PrepareFirewallContractSubjectReturn> + Send + 'a>>;

/// Boxed failure detail carried by [`FirewallPortContractError::SubjectPreparation`].
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallSubjectFailureDetail {
    /// Active port-contract check during which subject preparation failed.
    pub check: FirewallPortContractCheck,
    /// Requested initial [`FirewallSubstituteState`] for the subject.
    pub requested_state: FirewallSubstituteState,
    /// Underlying [`FirewallError`] surfaced unchanged from the subject factory.
    pub source: FirewallError,
}

/// Boxed failure detail carried by [`FirewallPortContractError::ClockAdvancement`].
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallClockFailureDetail {
    /// Active port-contract check during which virtual-clock advancement failed.
    pub check: FirewallPortContractCheck,
    /// Requested virtual-clock delta in Unix milliseconds.
    pub delta_millis: u64,
    /// Underlying [`IdempotencyStoreError`] surfaced unchanged from the clock driver.
    pub source: IdempotencyStoreError,
}

/// Boxed failure detail carried by [`FirewallPortContractError::UnexpectedFirewallError`].
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallUnexpectedCallErrorDetail {
    /// Active port-contract check encountering an unexpected port or family call error.
    pub check: FirewallPortContractCheck,
    /// Secret-free diagnostic describing the failing step.
    pub diagnostic: String,
    /// Underlying [`FirewallError`] preserved intact.
    pub source: FirewallError,
}

/// Boxed failure detail carried by [`FirewallPortContractError::UnexpectedReconcileError`].
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallUnexpectedReconcileErrorDetail {
    /// Active port-contract check encountering an unexpected reconciliation error.
    pub check: FirewallPortContractCheck,
    /// Secret-free diagnostic describing the failing reconciliation step.
    pub diagnostic: String,
    /// Underlying [`FirewallReconcileError`] preserved intact.
    pub source: FirewallReconcileError,
}

/// Boxed secret-free assertion failure detail carried by [`FirewallPortContractError::CheckFailed`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortContractFailureDetail {
    /// Failing port-contract check identifier.
    pub check: FirewallPortContractCheck,
    /// Secret-free diagnostic explaining the invariant violation.
    pub diagnostic: String,
}

/// Uniquely owned thread-safe error surface returned by [`super::run_firewall_port_contract`] (`< 128` bytes).
#[derive(Debug, PartialEq, Eq)]
pub enum FirewallPortContractError {
    /// Supplied `samples_per_form` lay outside `[min, max]` (`source()` returns `None`).
    SampleCountOutOfBounds {
        /// Supplied per-form sample count.
        actual: usize,
        /// Inclusive minimum admitted per-form sample count.
        min: usize,
        /// Inclusive maximum admitted per-form sample count.
        max: usize,
    },
    /// Supplied `initial_unix_millis` was `0_u64` (`source()` returns `None`).
    ZeroInitialTimestamp,
    /// Reusable producer-contract baseline failed (`source()` delegates).
    ProducerBaseline(Box<FirewallProducerContractError>),
    /// Reusable consumer-contract baseline failed (`source()` delegates).
    ConsumerBaseline(Box<FirewallConsumerContractError>),
    /// Subject preparation failed during a contract check (`source()` delegates to `detail.source`).
    SubjectPreparation(Box<FirewallSubjectFailureDetail>),
    /// Virtual-clock advancement failed during a contract check (`source()` delegates to `detail.source`).
    ClockAdvancement(Box<FirewallClockFailureDetail>),
    /// Expected-valid `invoke_firewall` or `IFirewallPort::invoke` failed unexpectedly (`source()` delegates to `detail.source`).
    UnexpectedFirewallError(Box<FirewallUnexpectedCallErrorDetail>),
    /// Expected-valid `reconcile_firewall` failed unexpectedly (`source()` delegates to `detail.source`).
    UnexpectedReconcileError(Box<FirewallUnexpectedReconcileErrorDetail>),
    /// Stateful contract invariant failed (`source()` returns `None`).
    CheckFailed(Box<FirewallPortContractFailureDetail>),
}

/// Two-arm return type for [`super::run_firewall_port_contract`].
pub type FirewallPortContractReturn =
    Result<FirewallPortContractSuccessReturn, FirewallPortContractError>;

/// Heap-allocated sendable future returned by [`super::run_firewall_port_contract`].
pub type FirewallPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = FirewallPortContractReturn> + Send + 'a>>;

pub(super) type InternalSubstituteIdentifierReturn<T> =
    Result<T, FirewallSubstituteIdentifierError>;
pub(super) type InternalPortContractUnitReturn = Result<u32, FirewallPortContractError>;
