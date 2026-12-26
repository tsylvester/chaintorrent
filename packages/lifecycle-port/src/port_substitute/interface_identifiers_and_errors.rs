//! Constants, closed substitute-state/fault-mode/contract-check identifiers, peer-instance identifier, host keys, simulated records, and metadata snapshot for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::declaration::IdempotencyNamespace;
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{
    LifecycleHostPlatform, LifecycleLockScope, LifecycleMemberDeclaration, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleUnitName,
};

/// Deterministic nonzero virtual-clock origin (`>= MIN_ISSUED_AT_UNIX_MILLIS`) used by `test-support` builders so lock TTLs and durable store leases advance without wall-clock sleeps.
pub const DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;

/// Canonical lowercase ASCII `IdempotencyNamespace` default within `MIN_NAMESPACE_BYTE_LENGTH..=MAX_NAMESPACE_BYTE_LENGTH`.
pub const DEFAULT_LIFECYCLE_SUBSTITUTE_NAMESPACE: &str = "chaintorrent.lifecycle-port.substitute";

/// Canonical prefix framing `ServiceDeduplicationIdentity::HostResource` labels strictly within `1..=MAX_LOCAL_DEDUPLICATION_LABEL_BYTES`.
pub const LIFECYCLE_SUBSTITUTE_DEDUP_PREFIX: &str = "chaintorrent.lifecycle-port.unit.v1";

/// Explicit initial and transitionable outer-edge refusal, strict-prerequisite, and mid-flight crash states for [`super::LifecyclePortSubstitute`].
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// // Contract: LifecycleSubstituteState::ALL is strictly ascending under Ord and maps every variant to its canonical snake-case spelling and Display output.
/// // Arrange: reversed LifecycleSubstituteState::ALL variants.
/// // Act: collect into BTreeSet and project name() and Display text.
/// // Assert: BTreeSet iteration equals ALL and every variant's Display matches its distinct snake-case name.
/// use std::collections::BTreeSet;
///
/// use lifecycle_port::port_substitute::LifecycleSubstituteState;
///
/// // Arrange
/// let reversed: Vec<LifecycleSubstituteState> = LifecycleSubstituteState::ALL
///     .into_iter()
///     .rev()
///     .collect();
///
/// // Act
/// let ordered: Vec<LifecycleSubstituteState> = reversed
///     .into_iter()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names: Vec<&str> = ordered.iter().map(|state| state.name()).collect();
/// let displayed: Vec<String> = ordered.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), LifecycleSubstituteState::ALL.as_slice());
/// assert_eq!(
///     names,
///     vec![
///         "healthy",
///         "pre_custody_supervisor_unavailable",
///         "pre_custody_deadline_exceeded",
///         "pre_custody_privilege_refused",
///         "strict_installed_unit_prerequisite",
///         "post_custody_crash_before_effect",
///         "post_effect_crash_before_settle",
///         "settled_post_effect_verification_failed",
///     ]
/// );
/// assert_eq!(displayed, names);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleSubstituteState {
    /// Normal operational state admitting lock and daemon service transitions (`"healthy"`).
    Healthy,
    /// Outer-edge refusal simulating an offline OS service supervisor before custody (`"pre_custody_supervisor_unavailable"`).
    PreCustodySupervisorUnavailable,
    /// Outer-edge refusal simulating supervisor IPC deadline expiry before custody (`"pre_custody_deadline_exceeded"`).
    PreCustodyDeadlineExceeded,
    /// Outer-edge refusal simulating OS privilege elevation denial before custody (`"pre_custody_privilege_refused"`).
    PreCustodyPrivilegeRefused,
    /// Strict host-prerequisite enforcement refusing missing-unit mutations and committed-unit conflicts via observed settlement (`"strict_installed_unit_prerequisite"`).
    StrictInstalledUnitPrerequisite,
    /// Mid-flight crash after durable lease custody grant and before host mutation (`"post_custody_crash_before_effect"`).
    PostCustodyCrashBeforeEffect,
    /// Mid-flight crash after host mutation and before durable `SettleStageOutcome` (`"post_effect_crash_before_settle"`).
    PostEffectCrashBeforeSettle,
    /// Post-settlement verification failure raised after durable `OutputProducts` settlement commits (`"settled_post_effect_verification_failed"`).
    SettledPostEffectVerificationFailed,
}

/// Vendor-neutral fault postures applied through [`super::ILifecyclePortContractFaultInjector`] across substitutes and deterministic OS adapter fixtures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePortContractFaultMode {
    /// Normal healthy execution with zero injected faults (`"normal"`).
    Normal,
    /// Supervisor offline prior to durable store custody (`"supervisor_unavailable_before_custody"`).
    SupervisorUnavailableBeforeCustody,
    /// Privilege elevation denied prior to durable store custody (`"privilege_refused_before_custody"`).
    PrivilegeRefusedBeforeCustody,
    /// Strict installed-unit prerequisite conflict prior to host effect (`"strict_prerequisite_before_effect"`).
    StrictPrerequisiteBeforeEffect,
    /// Crash after durable store lease grant and ahead of host mutation (`"crash_after_custody_before_effect"`).
    CrashAfterCustodyBeforeEffect,
    /// Crash after host mutation and ahead of durable settlement (`"crash_after_effect_before_settle"`).
    CrashAfterEffectBeforeSettle,
    /// Post-settlement verification error raised after durable settlement (`"verification_failed_after_settle"`).
    VerificationFailedAfterSettle,
    /// Forces `LifecycleServiceRuntimeState::Failed` on the targeted unit or inspected daemon units for escalation testing (`"wedged_failed_runtime_for_escalation"`).
    WedgedFailedRuntimeForEscalation,
}

/// Closed identifier naming every verification check executed by [`super::run_lifecycle_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePortContractCheck {
    /// Validates `cases_per_form`, `initial_unix_millis`, subject preparation, and required fault injector (`"registered_subject_and_parameter_bounds"`).
    RegisteredSubjectAndParameterBounds,
    /// Delegates to `run_lifecycle_producer_contract` and `run_lifecycle_consumer_contract` (`"baseline_producer_and_consumer_conformance"`).
    BaselineProducerAndConsumerConformance,
    /// Verifies competing peer-handle single-instance lock contention and virtual-clock TTL takeover (`"single_instance_lock_contention_and_ttl_expiry"`).
    SingleInstanceLockContentionAndTtlExpiry,
    /// Verifies `Compensable` provisional `InstallService` followed by `FinalizeService` (`"compensable_service_install_and_finalize_transition"`).
    CompensableServiceInstallAndFinalizeTransition,
    /// Verifies `Compensable` provisional `InstallService` followed by `CompensateService` rollback (`"compensable_service_install_and_compensate_rollback"`).
    CompensableServiceInstallAndCompensateRollback,
    /// Verifies `Resumable` daemon service lifecycle, reboot enablement, and removal (`"resumable_service_lifecycle_and_reboot_enablement"`).
    ResumableServiceLifecycleAndRebootEnablement,
    /// Verifies settled `OutputProducts` replay, `KeyPayloadMismatch`, and `LiveLeaseConflict` (`"idempotent_replay_key_mismatch_and_live_lease_conflict"`).
    IdempotentReplayKeyMismatchAndLiveLeaseConflict,
    /// Verifies pre-custody and strict-prerequisite single-use move recovery plus `ReplayedFailure` zero-wrapper replay (`"pre_custody_and_strict_prerequisite_single_use_recovery"`).
    PreCustodyAndStrictPrerequisiteSingleUseRecovery,
    /// Verifies lapsed-lease reconciliation via `AlreadySettled`, `SettledFromHost`, and `Resumed` (`"lapsed_lease_reconciliation_host_applied_and_resumed"`).
    LapsedLeaseReconciliationHostAppliedAndResumed,
    /// Verifies lapsed-lease reconciliation via `ObservedConflict` and `EscalationRequired` (`"lapsed_lease_reconciliation_conflict_and_escalation"`).
    LapsedLeaseReconciliationConflictAndEscalation,
}

/// Infallible constructor parameters for [`LifecycleSubstituteInstanceId::from_nonzero`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteInstanceIdFromNonZeroParams {
    /// Validated nonzero peer-instance identifier (`>= 1`).
    pub id: NonZeroU64,
}

/// Fallible boundary constructor parameters for [`LifecycleSubstituteInstanceId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteInstanceIdConstructorParams {
    /// Raw candidate peer-instance identifier (`0` is refused fail-closed).
    pub raw_id: u64,
}

/// Validated nonzero peer-process instance identifier distinguishing competing handles over a shared [`super::LifecyclePortSubstitute`] host kernel.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-INSTANCE-ID-CONSTRUCTORS, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// // Contract: LifecycleSubstituteInstanceId::initial() returns 1, from_nonzero wraps NonZeroU64, and try_new admits nonzero raw ids while refusing 0.
/// // Arrange: NonZeroU64::new(3), valid raw_id 7, and invalid raw_id 0.
/// // Act: construct via initial(), from_nonzero(), and try_new() and project get() and Display.
/// // Assert: initial is 1, from_nonzero is 3, try_new(7) is Ok(7) with Display "7", and try_new(0) returns Err(ZeroInstanceIdentifier).
/// use std::num::NonZeroU64;
///
/// use lifecycle_port::port_substitute::{
///     LifecycleSubstituteInstanceId, LifecycleSubstituteInstanceIdConstructorParams,
///     LifecycleSubstituteInstanceIdFromNonZeroParams, LifecycleSubstituteSetupError,
/// };
///
/// // Arrange
/// let Some(three) = NonZeroU64::new(3) else {
///     return Err("3 is nonzero".into());
/// };
///
/// // Act
/// let first = LifecycleSubstituteInstanceId::initial();
/// let third = LifecycleSubstituteInstanceId::from_nonzero(
///     LifecycleSubstituteInstanceIdFromNonZeroParams { id: three },
/// );
/// let seventh = LifecycleSubstituteInstanceId::try_new(
///     LifecycleSubstituteInstanceIdConstructorParams { raw_id: 7 },
/// )?;
/// let zero = LifecycleSubstituteInstanceId::try_new(
///     LifecycleSubstituteInstanceIdConstructorParams { raw_id: 0 },
/// );
///
/// // Assert
/// assert_eq!(first.get(), 1);
/// assert_eq!(third.get(), 3);
/// assert_eq!(seventh.get(), 7);
/// assert_eq!(seventh.to_string(), "7");
/// assert_eq!(zero, Err(LifecycleSubstituteSetupError::ZeroInstanceIdentifier));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteInstanceId {
    pub(super) id: NonZeroU64,
}

/// Totally ordered composite host-unit key indexing in-memory lock and daemon service `BTreeMap` tables without `HashMap`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleHostUnitKey {
    /// Target OS host platform.
    pub host_platform: LifecycleHostPlatform,
    /// Privilege scope governing lock or service custody.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Single-instance lock contention scope.
    pub lock_scope: LifecycleLockScope,
    /// Principal identifier width form descriptor.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Validated canonical OS lock or service unit name.
    pub service_unit_id: LifecycleUnitName,
}

/// Simulated in-memory single-instance lock record held in [`super::LifecyclePortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleSimulatedLockEntry {
    /// Peer process handle currently holding the lock lease.
    pub holder_instance_id: LifecycleSubstituteInstanceId,
    /// Holder principal bound to the lock lease.
    pub owner_principal: PrincipalId,
    /// Authoritative monotonic lease fencing token.
    pub fencing_token: FencingToken,
    /// Virtual-clock acquisition timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub acquired_at_unix_millis: u64,
    /// Virtual-clock lease expiry deadline in Unix milliseconds (`> acquired_at_unix_millis`).
    pub lease_expires_at_unix_millis: u64,
    /// Whether this lock entry was acquired under a provisional `Compensable` stage.
    pub provisional: bool,
}

/// Simulated in-memory OS daemon service record held in [`super::LifecyclePortSubstitute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleSimulatedServiceEntry {
    /// Holder principal bound to the managed daemon service.
    pub owner_principal: PrincipalId,
    /// Compatibility suite identifier bound to the managed daemon service.
    pub compatibility_suite: CompatibilitySuiteId,
    /// Current OS service registration state.
    pub registration_state: LifecycleServiceRegistrationState,
    /// Current OS service runtime state.
    pub runtime_state: LifecycleServiceRuntimeState,
    /// Configured OS supervisor restart policy.
    pub restart_policy: LifecycleRestartPolicy,
    /// Canonical `CtMerkle512Root` binary commitment (`Some` whenever installed, `None` when `NotInstalled`).
    pub active_binary_root: Option<CtMerkle512Root>,
    /// Latest authoritative monotonic fencing token applied to this service entry.
    pub observed_fencing_token: FencingToken,
    /// Virtual-clock last-update timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub updated_at_unix_millis: u64,
}

/// Secret-free diagnostic snapshot returned by [`super::LifecyclePortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleSubstituteSnapshot {
    /// Peer-instance identifier of the inspected handle.
    pub instance_id: LifecycleSubstituteInstanceId,
    /// Static OS lifecycle member declaration bound to the substitute.
    pub declaration: LifecycleMemberDeclaration,
    /// Holder-scoped `idempotency-store-port` namespace used by the substitute.
    pub store_namespace: IdempotencyNamespace,
    /// Current active [`LifecycleSubstituteState`].
    pub active_state: LifecycleSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Count of lock entries (all or strictly live depending on `include_expired_locks`).
    pub active_lock_count: usize,
    /// Count of tracked daemon service entries in the host table.
    pub tracked_service_count: usize,
    /// Count of staged in-flight command entries awaiting `ResumeByKey` recovery or settlement.
    pub staged_command_count: usize,
}
