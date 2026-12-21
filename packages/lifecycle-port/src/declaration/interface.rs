//! Public constants, closed domain, encoding-version, member, platform, scope, operation, finality, state, provenance, admission-set, and finality-spec types for [`super`].

use super::interface_error::LifecycleDeclarationError;

/// Single leading nonzero `u8` [`LifecycleEncodingVersion`] wire tag prepended ahead of every product frame (`1`).
pub const LIFECYCLE_ENCODING_VERSION_TAG_BYTES: usize = 1;

/// Inclusive minimum byte length of a validated [`super::LifecycleUnitName`] (`1`).
pub const MIN_LIFECYCLE_UNIT_NAME_BYTES: usize = 1;

/// Inclusive maximum byte length of a validated [`super::LifecycleUnitName`] (`64`).
pub const MAX_LIFECYCLE_UNIT_NAME_BYTES: usize = 64;

/// Fixed byte width of a single-use presence-confirmation or lock-release nonce (`32`).
pub const LIFECYCLE_CONFIRMATION_NONCE_BYTES: usize = 32;

/// Inclusive minimum single-instance lock lease TTL in milliseconds (`1_000`, `1` second).
pub const MIN_LIFECYCLE_LEASE_TTL_MILLIS: u64 = 1_000;

/// Inclusive maximum single-instance lock lease TTL in milliseconds (`86_400_000`, `24` hours).
pub const MAX_LIFECYCLE_LEASE_TTL_MILLIS: u64 = 86_400_000;

/// Inclusive minimum OS supervisor IPC operation deadline in milliseconds (`500`).
pub const MIN_LIFECYCLE_DEADLINE_MILLIS: u64 = 500;

/// Inclusive maximum OS supervisor IPC operation deadline in milliseconds (`300_000`, `5` minutes).
pub const MAX_LIFECYCLE_DEADLINE_MILLIS: u64 = 300_000;

/// Fixed `V1` canonical frame byte length for an `EvmBytes20` single-instance lock command (`107`).
pub const VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES: usize = 107;

/// Fixed `V1` canonical frame byte length for a `ProtocolBytes64` single-instance lock command (`151`).
pub const VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES: usize = 151;

/// Fixed `V1` canonical frame byte length for an `EvmBytes20` daemon service command (`239`).
pub const VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES: usize = 239;

/// Fixed `V1` canonical frame byte length for a `ProtocolBytes64` daemon service command (`283`).
pub const VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES: usize = 283;

/// Fixed `V1` canonical frame byte length for an `EvmBytes20` single-use lifecycle authorization (`138`).
pub const VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES: usize = 138;

/// Fixed `V1` canonical frame byte length for a `ProtocolBytes64` single-use lifecycle authorization (`182`).
pub const VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES: usize = 182;

/// Fixed `V1` canonical frame byte length for an `EvmBytes20` single-instance lock outcome (`109`).
pub const VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES: usize = 109;

/// Fixed `V1` canonical frame byte length for a `ProtocolBytes64` single-instance lock outcome (`153`).
pub const VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES: usize = 153;

/// Fixed `V1` canonical frame byte length for an `EvmBytes20` daemon service outcome (`241`).
pub const VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES: usize = 241;

/// Fixed `V1` canonical frame byte length for a `ProtocolBytes64` daemon service outcome (`285`).
pub const VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES: usize = 285;

/// Pre-parse maximum encoded byte ceiling for [`super::LifecycleCommandProduct`] (`512`).
pub const MAX_LIFECYCLE_COMMAND_ENCODED_BYTES: usize = 512;

/// Pre-parse maximum encoded byte ceiling for [`super::LifecycleOutcomeProduct`] (`512`).
pub const MAX_LIFECYCLE_OUTCOME_ENCODED_BYTES: usize = 512;

/// Transcript header byte width `[product_kind_tag, discriminant_wire_code]` (`2`).
pub const LIFECYCLE_DIGEST_HEADER_BYTES: usize = 2;

/// Little-endian `u32` length-prefix width used in keyed-digest transcripts (`4`).
pub const LIFECYCLE_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum caller-supplied `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES: usize = 32_768;

/// Non-empty `NIST SP 800-185` `KMAC256` domain customization tag for lifecycle product digests.
pub const LIFECYCLE_KEYED_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.lifecycle-port.digest.v1";

/// Closed identifier naming every wire-coded identifier domain in [`super`] for typed refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleDeclarationDomain {
    /// [`LifecycleDeclarationDomain`] itself (`1_u8`).
    Domain,
    /// [`LifecycleEncodingVersion`] (`2_u8`).
    EncodingVersion,
    /// [`LifecycleIdentifier`] (`3_u8`).
    Identifier,
    /// [`LifecycleHostPlatform`] (`4_u8`).
    HostPlatform,
    /// [`LifecyclePrivilegeScope`] (`5_u8`).
    PrivilegeScope,
    /// [`LifecycleLockScope`] (`6_u8`).
    LockScope,
    /// [`LifecycleTargetKind`] (`7_u8`).
    TargetKind,
    /// [`LifecycleOperationKind`] (`8_u8`).
    OperationKind,
    /// [`LifecycleFinalityMode`] (`9_u8`).
    FinalityMode,
    /// [`LifecycleRefusalPosture`] (`10_u8`).
    RefusalPosture,
    /// [`LifecycleCrashRepetitionBehavior`] (`11_u8`).
    CrashRepetitionBehavior,
    /// [`LifecycleRestartPolicy`] (`12_u8`).
    RestartPolicy,
    /// [`LifecycleAuthorizationKind`] (`13_u8`).
    AuthorizationKind,
    /// [`LifecycleLockStatus`] (`14_u8`).
    LockStatus,
    /// [`LifecycleServiceRegistrationState`] (`15_u8`).
    ServiceRegistrationState,
    /// [`LifecycleServiceRuntimeState`] (`16_u8`).
    ServiceRuntimeState,
    /// [`LifecycleInputSlot`] (`17_u8`).
    InputSlot,
    /// [`LifecycleInheritedProperty`] (`18_u8`).
    InheritedProperty,
    /// [`LifecycleSlotRelation`] (`19_u8`).
    SlotRelation,
}

/// Two-arm boundary admission return type for [`LifecycleDeclarationDomain`].
pub type LifecycleDeclarationDomainAdmissionReturn =
    Result<LifecycleDeclarationDomain, LifecycleDeclarationError>;

/// Closed additive canonical wire encoding version prepended ahead of every lifecycle product frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleEncodingVersion {
    /// Initial `1`-byte-tagged fixed-width canonical encoding (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`LifecycleEncodingVersion`].
pub type LifecycleEncodingVersionAdmissionReturn =
    Result<LifecycleEncodingVersion, LifecycleDeclarationError>;

/// Closed operating-system lifecycle family member identifier.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: LifecycleIdentifier maps all four OS lifecycle adapters to canonical spellings and nonzero wire codes 1..=4 that round-trip.
/// // Arrange: LifecycleIdentifier::ALL.
/// // Act: project name() and wire_code() and re-admit each variant through try_from_name and try_from_wire_code.
/// // Assert: spellings equal ("systemd", "launchd", "windows_service", "scheduled_task"), wire codes equal 1..=4, and admissions round-trip.
/// use lifecycle_port::declaration::{LifecycleDeclarationError, LifecycleIdentifier};
///
/// // Arrange
/// let all = LifecycleIdentifier::ALL;
///
/// // Act
/// let projected: Vec<(&'static str, u8)> =
///     all.iter().map(|id| (id.name(), id.wire_code())).collect();
///
/// // Assert
/// assert_eq!(
///     projected,
///     vec![
///         ("systemd", 1_u8),
///         ("launchd", 2_u8),
///         ("windows_service", 3_u8),
///         ("scheduled_task", 4_u8),
///     ]
/// );
/// for id in all {
///     assert_eq!(LifecycleIdentifier::try_from_name(id.name()), Ok(id));
///     assert_eq!(LifecycleIdentifier::try_from_wire_code(id.wire_code()), Ok(id));
/// }
/// # Ok::<(), LifecycleDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleIdentifier {
    /// Linux `systemd` service manager (`"systemd"`, wire code `1_u8`).
    Systemd,
    /// macOS `launchd` service manager (`"launchd"`, wire code `2_u8`).
    Launchd,
    /// Windows Service Control Manager (`"windows_service"`, wire code `3_u8`).
    WindowsService,
    /// Windows Task Scheduler persistent user task (`"scheduled_task"`, wire code `4_u8`).
    ScheduledTask,
}

/// Two-arm boundary admission return type for [`LifecycleIdentifier`].
pub type LifecycleIdentifierAdmissionReturn =
    Result<LifecycleIdentifier, LifecycleDeclarationError>;

/// Closed operating-system host platform classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleHostPlatform {
    /// Linux host platform (`"linux"`, wire code `1_u8`).
    Linux,
    /// macOS host platform (`"macos"`, wire code `2_u8`).
    MacOs,
    /// Windows host platform (`"windows"`, wire code `3_u8`).
    Windows,
}

/// Two-arm boundary admission return type for [`LifecycleHostPlatform`].
pub type LifecycleHostPlatformAdmissionReturn =
    Result<LifecycleHostPlatform, LifecycleDeclarationError>;

/// Closed privilege scope governing OS service registration and lock custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePrivilegeScope {
    /// System-wide elevated supervisor scope (`"system_elevated"`, wire code `1_u8`).
    SystemElevated,
    /// Unprivileged persistent per-user scope (`"user_persistent"`, wire code `2_u8`).
    UserPersistent,
}

/// Two-arm boundary admission return type for [`LifecyclePrivilegeScope`].
pub type LifecyclePrivilegeScopeAdmissionReturn =
    Result<LifecyclePrivilegeScope, LifecycleDeclarationError>;

/// Closed single-instance lock contention scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleLockScope {
    /// Machine-wide single-instance lock (`"machine_single_instance"`, wire code `1_u8`).
    MachineSingleInstance,
    /// Per-user principal single-instance lock (`"user_principal_single_instance"`, wire code `2_u8`).
    UserPrincipalSingleInstance,
}

/// Two-arm boundary admission return type for [`LifecycleLockScope`].
pub type LifecycleLockScopeAdmissionReturn = Result<LifecycleLockScope, LifecycleDeclarationError>;

/// Closed target-resource kind distinguishing single-instance locks from daemon services.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleTargetKind {
    /// Single-instance process lock (`"single_instance_lock"`, wire code `1_u8`).
    SingleInstanceLock,
    /// Managed operating-system daemon service (`"daemon_service"`, wire code `2_u8`).
    DaemonService,
}

/// Two-arm boundary admission return type for [`LifecycleTargetKind`].
pub type LifecycleTargetKindAdmissionReturn =
    Result<LifecycleTargetKind, LifecycleDeclarationError>;

/// Closed operating-system lifecycle operation identifier across locks, daemon services, and saga completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleOperationKind {
    /// Acquire or renew a single-instance lock lease (`"acquire_lock"`, wire code `1_u8`).
    AcquireLock,
    /// Release a held single-instance lock lease (`"release_lock"`, wire code `2_u8`).
    ReleaseLock,
    /// Read-only inspection of single-instance lock custody (`"inspect_lock"`, wire code `3_u8`).
    InspectLock,
    /// Install or register a daemon service definition (`"install_service"`, wire code `4_u8`).
    InstallService,
    /// Start a registered daemon service (`"start_service"`, wire code `5_u8`).
    StartService,
    /// Stop a running daemon service (`"stop_service"`, wire code `6_u8`).
    StopService,
    /// Restart a registered daemon service (`"restart_service"`, wire code `7_u8`).
    RestartService,
    /// Enable boot-time auto-start for a registered daemon service (`"enable_service"`, wire code `8_u8`).
    EnableService,
    /// Read-only inspection of daemon service registration and runtime state (`"inspect_service"`, wire code `9_u8`).
    InspectService,
    /// Remove a daemon service definition (`"remove_service"`, wire code `10_u8`).
    RemoveService,
    /// Finalize a provisional daemon service installation (`"finalize_service"`, wire code `11_u8`).
    FinalizeService,
    /// Compensate and roll back a provisional daemon service installation (`"compensate_service"`, wire code `12_u8`).
    CompensateService,
}

/// Two-arm boundary admission return type for [`LifecycleOperationKind`].
pub type LifecycleOperationKindAdmissionReturn =
    Result<LifecycleOperationKind, LifecycleDeclarationError>;

/// Narrowed closed subset of read-only inspection lifecycle operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleInspectionOperation {
    /// Read-only lock inspection (`"inspect_lock"`).
    InspectLock,
    /// Read-only service inspection (`"inspect_service"`).
    InspectService,
}

/// Narrowed closed subset of primary mutating lifecycle operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePrimaryMutationOperation {
    /// Acquire or renew a single-instance lock (`"acquire_lock"`).
    AcquireLock,
    /// Release a held single-instance lock (`"release_lock"`).
    ReleaseLock,
    /// Install a daemon service (`"install_service"`).
    InstallService,
    /// Start a daemon service (`"start_service"`).
    StartService,
    /// Stop a daemon service (`"stop_service"`).
    StopService,
    /// Restart a daemon service (`"restart_service"`).
    RestartService,
    /// Enable boot-time auto-start (`"enable_service"`).
    EnableService,
    /// Remove a daemon service (`"remove_service"`).
    RemoveService,
}

/// Narrowed closed subset of saga finalizer and compensation lifecycle operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleSagaCompletionOperation {
    /// Finalize a provisional service registration (`"finalize_service"`).
    FinalizeService,
    /// Compensate a provisional service registration (`"compensate_service"`).
    CompensateService,
}

/// Closed consuming narrowing sum partitioning [`LifecycleOperationKind`] without runtime re-checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleOperationNarrowing {
    /// Read-only inspection operation.
    Inspection(LifecycleInspectionOperation),
    /// Primary mutating lock or service operation.
    PrimaryMutation(LifecyclePrimaryMutationOperation),
    /// Saga finalizer or compensation completion operation.
    SagaCompletion(LifecycleSagaCompletionOperation),
}

/// Closed finality mode for mutating OS lifecycle stages (`Compensable` or `Resumable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleFinalityMode {
    /// Provisional mutation requiring both idempotent finalizer and compensation wiring (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Mutation retried idempotently to completion under its key (`"resumable"`, wire code `2_u8`).
    Resumable,
}

/// Two-arm boundary admission return type for [`LifecycleFinalityMode`].
pub type LifecycleFinalityModeAdmissionReturn =
    Result<LifecycleFinalityMode, LifecycleDeclarationError>;

/// Closed post-admission refusal posture for lifecycle finality declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleRefusalPosture {
    /// Refusals occur strictly before the stage commits its own effect (`"pre_effect_only"`, wire code `1_u8`).
    PreEffectOnly,
    /// Refusals may follow the stage's own provisional effect (`"may_follow_own_effect"`, wire code `2_u8`).
    MayFollowOwnEffect,
}

/// Two-arm boundary admission return type for [`LifecycleRefusalPosture`].
pub type LifecycleRefusalPostureAdmissionReturn =
    Result<LifecycleRefusalPosture, LifecycleDeclarationError>;

/// Closed crash-repetition classification for mutating lifecycle operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleCrashRepetitionBehavior {
    /// Crash retries are deduplicated by observed OS service or lock state (`"deduplicated_by_service_state"`, wire code `1_u8`).
    DeduplicatedByServiceState,
    /// Operation may repeat its OS supervisor call after an unacknowledged crash (`"may_repeat_after_crash"`, wire code `2_u8`).
    MayRepeatAfterCrash,
}

/// Two-arm boundary admission return type for [`LifecycleCrashRepetitionBehavior`].
pub type LifecycleCrashRepetitionBehaviorAdmissionReturn =
    Result<LifecycleCrashRepetitionBehavior, LifecycleDeclarationError>;

/// Closed daemon service restart policy configured with the OS supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleRestartPolicy {
    /// Restart daemon only on non-zero failure exit (`"on_failure"`, wire code `1_u8`).
    OnFailure,
    /// Always restart daemon on exit (`"always"`, wire code `2_u8`).
    Always,
    /// Never automatically restart daemon (`"never"`, wire code `3_u8`).
    Never,
}

/// Two-arm boundary admission return type for [`LifecycleRestartPolicy`].
pub type LifecycleRestartPolicyAdmissionReturn =
    Result<LifecycleRestartPolicy, LifecycleDeclarationError>;

/// Closed single-use lifecycle authorization artifact kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleAuthorizationKind {
    /// Presence-confirmed operator authorization for a mutating service operation (`"presence_confirmed_mutation"`, wire code `1_u8`).
    PresenceConfirmedMutation,
    /// Single-use lease-release authorization (`"lock_lease_release"`, wire code `2_u8`).
    LockLeaseRelease,
}

/// Two-arm boundary admission return type for [`LifecycleAuthorizationKind`].
pub type LifecycleAuthorizationKindAdmissionReturn =
    Result<LifecycleAuthorizationKind, LifecycleDeclarationError>;

/// Closed observed single-instance lock custody status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleLockStatus {
    /// Lock is currently held by the calling instance (`"held_by_caller"`, wire code `1_u8`).
    HeldByCaller,
    /// Lock is currently unheld (`"unlocked"`, wire code `2_u8`).
    Unlocked,
    /// Lock is currently held by another competing instance (`"held_by_other_instance"`, wire code `3_u8`).
    HeldByOtherInstance,
}

/// Two-arm boundary admission return type for [`LifecycleLockStatus`].
pub type LifecycleLockStatusAdmissionReturn =
    Result<LifecycleLockStatus, LifecycleDeclarationError>;

/// Closed observed daemon service registration state in the OS supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleServiceRegistrationState {
    /// Service definition is not installed (`"not_installed"`, wire code `1_u8`).
    NotInstalled,
    /// Service definition is installed and boot auto-start is disabled (`"installed_disabled"`, wire code `2_u8`).
    InstalledDisabled,
    /// Service definition is installed and boot auto-start is enabled (`"installed_enabled"`, wire code `3_u8`).
    InstalledEnabled,
    /// Provisional service registration awaiting saga finalization (`"provisional_pending_finalize"`, wire code `4_u8`).
    ProvisionalPendingFinalize,
}

/// Two-arm boundary admission return type for [`LifecycleServiceRegistrationState`].
pub type LifecycleServiceRegistrationStateAdmissionReturn =
    Result<LifecycleServiceRegistrationState, LifecycleDeclarationError>;

/// Closed observed daemon service runtime state in the OS supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleServiceRuntimeState {
    /// Service process is stopped (`"stopped"`, wire code `1_u8`).
    Stopped,
    /// Service process is starting (`"starting"`, wire code `2_u8`).
    Starting,
    /// Service process is actively running (`"running"`, wire code `3_u8`).
    Running,
    /// Service process is stopping (`"stopping"`, wire code `4_u8`).
    Stopping,
    /// Service process exited in a failed state (`"failed"`, wire code `5_u8`).
    Failed,
}

/// Two-arm boundary admission return type for [`LifecycleServiceRuntimeState`].
pub type LifecycleServiceRuntimeStateAdmissionReturn =
    Result<LifecycleServiceRuntimeState, LifecycleDeclarationError>;

/// Closed input-slot identifier naming the slots of [`super::LifecycleFamilyInput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleInputSlot {
    /// Primary lifecycle command slot (`"command"`, wire code `1_u8`).
    Command,
    /// Optional single-use lifecycle authorization slot (`"authorization"`, wire code `2_u8`).
    Authorization,
}

/// Two-arm boundary admission return type for [`LifecycleInputSlot`].
pub type LifecycleInputSlotAdmissionReturn = Result<LifecycleInputSlot, LifecycleDeclarationError>;

/// Closed inherited outcome property identifier declaring output-form provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleInheritedProperty {
    /// Host platform inherited from command slot (`"host_platform"`, wire code `1_u8`).
    HostPlatform,
    /// Privilege scope inherited from command slot (`"privilege_scope"`, wire code `2_u8`).
    PrivilegeScope,
    /// Lock scope inherited from command slot (`"lock_scope"`, wire code `3_u8`).
    LockScope,
    /// Principal form descriptor inherited from command slot (`"principal_id_form"`, wire code `4_u8`).
    PrincipalIdForm,
    /// Compatibility suite form descriptor inherited from command slot (`"suite_id_form"`, wire code `5_u8`).
    SuiteIdForm,
    /// Binary Merkle root codec inherited from command slot (`"binary_root_codec"`, wire code `6_u8`).
    BinaryRootCodec,
}

/// Two-arm boundary admission return type for [`LifecycleInheritedProperty`].
pub type LifecycleInheritedPropertyAdmissionReturn =
    Result<LifecycleInheritedProperty, LifecycleDeclarationError>;

/// Provenance pairing binding an inherited outcome property to its source [`LifecycleInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleInheritedFieldBinding {
    /// Source input slot from which `property` is inherited.
    pub source_slot: LifecycleInputSlot,
    /// Outcome property inherited from `source_slot`.
    pub property: LifecycleInheritedProperty,
}

/// Closed cross-slot relational constraint between command and authorization input slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleSlotRelation {
    /// Principal, unit name, and non-superseded fencing-token floor match (`"matching_principal_unit_and_fencing_floor"`, wire code `1_u8`).
    MatchingPrincipalUnitAndFencingFloor,
}

/// Two-arm boundary admission return type for [`LifecycleSlotRelation`].
pub type LifecycleSlotRelationAdmissionReturn =
    Result<LifecycleSlotRelation, LifecycleDeclarationError>;

pub use super::interface_specs::{
    LifecycleCompensableRefusalSpec, LifecycleDeclaredSetField, LifecycleFinalitySpec,
    LifecycleLockScopeAdmission, LifecycleMemberFinalityProfile, LifecyclePrincipalWidthAdmission,
    LifecyclePrivilegeScopeAdmission,
};
