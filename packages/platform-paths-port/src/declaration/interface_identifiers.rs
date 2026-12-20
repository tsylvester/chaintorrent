//! Bounded constants, closed-set identifiers, boundary admission return aliases, and unified slot enum for [`super`].

use super::interface_descriptors::PlatformPathsDeclarationError;

/// Exact count of the `ST-02` repointable store-root directories (`Config`, `PlaintextCas`, `CiphertextStore`, `JobStore`, `LogsAndMetrics`, `Temporary`).
pub const ST02_STORE_ROOT_COUNT: usize = 6;

/// Minimum admitted store-root path-byte ceiling (`16` bytes) so short absolute user/service home roots fit while refusing zero/trivially unusable budgets.
pub const MIN_STORE_ROOT_PATH_BYTES: u16 = 16;

/// Maximum admitted store-root path-byte ceiling (`4_096` bytes) bounding OS path allocation to standard POSIX `PATH_MAX` and bounded Windows path lengths.
pub const MAX_STORE_ROOT_PATH_BYTES: u16 = 4_096;

/// Minimum admitted per-call OS discovery deadline in milliseconds (`50` ms) preventing zero-timeout misconfiguration.
pub const MIN_DISCOVERY_DEADLINE_MILLIS: u64 = 50;

/// Maximum admitted per-call OS discovery deadline in milliseconds (`30_000` ms) failing closed on wedged host APIs.
pub const MAX_DISCOVERY_DEADLINE_MILLIS: u64 = 30_000;

/// Maximum admitted transient retry count (`3`) for bounded non-irreversible OS directory discovery.
pub const MAX_DISCOVERY_RETRY_ATTEMPTS: u8 = 3;

/// Minimum admitted base retry backoff in milliseconds (`10` ms) whenever retries are enabled (`max_retry_attempts > 0`).
pub const MIN_RETRY_BACKOFF_MILLIS: u64 = 10;

/// Maximum admitted base retry backoff in milliseconds (`5_000` ms) whenever retries are enabled (`max_retry_attempts > 0`).
pub const MAX_RETRY_BACKOFF_MILLIS: u64 = 5_000;

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, PlatformPathsDeclarationError>;

/// Closed domain identifier typing boundary admission refusals across [`super`] without holding closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsDeclarationDomain {
    /// Domain for [`PlatformPathsDeclarationDomain`].
    DeclarationDomain,
    /// Domain for [`PlatformPathsIdentifier`].
    PlatformIdentifier,
    /// Domain for [`HostArchitectureIdentifier`].
    HostArchitecture,
    /// Domain for [`PathSyntaxKind`].
    PathSyntax,
    /// Domain for [`PrincipalPermissionScope`].
    PrincipalPermissionScope,
    /// Domain for [`StoreRootKind`].
    StoreRootKind,
    /// Domain for [`StoreRootPersistenceClass`].
    StoreRootPersistenceClass,
    /// Domain for [`StoreRootRelocationMode`].
    StoreRootRelocationMode,
    /// Domain for [`PlatformPathsInputSlot`].
    InputSlot,
    /// Domain for [`PlatformPathsSlotRelation`].
    SlotRelation,
    /// Domain for [`PlatformPathsInheritedProperty`].
    InheritedProperty,
    /// Domain for [`PlatformPathsIrreversibilityMode`].
    IrreversibilityMode,
    /// Domain for [`PlatformPathsTransientFailureClass`].
    TransientFailureClass,
}

/// Two-arm boundary admission return type for [`PlatformPathsDeclarationDomain`].
pub type PlatformPathsDeclarationDomainAdmissionReturn =
    Result<PlatformPathsDeclarationDomain, PlatformPathsDeclarationError>;

/// Closed selectable OS platform-paths adapter family member identifier (`SI-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, BRANCH-IDENTIFIER-SPELLING, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-WIRE-CODE-VALID
/// // Contract: PlatformPathsIdentifier exposes canonical snake-case names and 1..=3 wire codes with total boundary admission.
/// // Arrange: PlatformPathsIdentifier::Windows alongside independent boundary literals "windows" and 3_u8.
/// // Act: inspect name() and wire_code() and admit "windows" and 3_u8 via try_from_name and try_from_wire_code.
/// // Assert: name() is "windows", wire_code() is 3_u8, and both boundary admissions return Ok(PlatformPathsIdentifier::Windows).
/// use platform_paths_port::declaration::{
///     PlatformPathsDeclarationError, PlatformPathsIdentifier,
/// };
///
/// // Arrange
/// let member = PlatformPathsIdentifier::Windows;
///
/// // Act
/// let spelling = member.name();
/// let code = member.wire_code();
/// let by_name = PlatformPathsIdentifier::try_from_name("windows")?;
/// let by_code = PlatformPathsIdentifier::try_from_wire_code(3_u8)?;
///
/// // Assert
/// assert_eq!(spelling, "windows");
/// assert_eq!(code, 3_u8);
/// assert_eq!(by_name, PlatformPathsIdentifier::Windows);
/// assert_eq!(by_code, PlatformPathsIdentifier::Windows);
/// Ok::<(), PlatformPathsDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsIdentifier {
    /// Linux OS platform-paths adapter member (`linux`).
    Linux,
    /// macOS OS platform-paths adapter member (`macos`).
    Macos,
    /// Windows OS platform-paths adapter member (`windows`).
    Windows,
}

/// Two-arm boundary admission return type for [`PlatformPathsIdentifier`].
pub type PlatformPathsIdentifierAdmissionReturn =
    Result<PlatformPathsIdentifier, PlatformPathsDeclarationError>;

/// Closed supported host CPU architecture identifier for deterministic adapter selection (`SI-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostArchitectureIdentifier {
    /// 64-bit x86 host architecture (`x86_64`).
    X86_64,
    /// 64-bit ARM host architecture (`aarch64`).
    Aarch64,
}

/// Two-arm boundary admission return type for [`HostArchitectureIdentifier`].
pub type HostArchitectureIdentifierAdmissionReturn =
    Result<HostArchitectureIdentifier, PlatformPathsDeclarationError>;

/// Closed absolute host path-syntax classification carried on form descriptors and member declarations (`SI-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathSyntaxKind {
    /// Absolute POSIX slash-delimited path syntax (`posix_absolute`).
    PosixAbsolute,
    /// Absolute Windows path syntax (`windows_absolute`).
    WindowsAbsolute,
}

/// Two-arm boundary admission return type for [`PathSyntaxKind`].
pub type PathSyntaxKindAdmissionReturn = Result<PathSyntaxKind, PlatformPathsDeclarationError>;

/// Closed principal-exclusive store-root permission scope (`SI-05`); shared or world-readable scopes are unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalPermissionScope {
    /// Exclusive to the intended ordinary holder user principal (`holder_user_exclusive`).
    HolderUserExclusive,
    /// Exclusive to the intended local service principal (`service_principal_exclusive`).
    ServicePrincipalExclusive,
}

/// Two-arm boundary admission return type for [`PrincipalPermissionScope`].
pub type PrincipalPermissionScopeAdmissionReturn =
    Result<PrincipalPermissionScope, PlatformPathsDeclarationError>;

/// Closed identifier for all six `ST-02` repointable store-root directories (`SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05, ST-02, BRANCH-STORE-ROOT-PERSISTENCE-DURABLE, BRANCH-STORE-ROOT-PERSISTENCE-EPHEMERAL, BRANCH-STORE-ROOT-RELOCATION-MIGRATION-ONLY, BRANCH-STORE-ROOT-RELOCATION-MIGRATION-WITH-RESTART
/// // Contract: StoreRootKind classifies durability across restarts and checkpointed relocation restart semantics across all six ST-02 store roots.
/// // Arrange: StoreRootKind::PlaintextCas and StoreRootKind::Temporary.
/// // Act: inspect persistence_class and relocation_mode on both roots.
/// // Assert: StoreRootKind::ALL has length ST02_STORE_ROOT_COUNT, PlaintextCas is DurableAcrossRestart with RepointableMigrationRequired, and Temporary is EphemeralRepointable with RepointableMigrationWithRestart.
/// use platform_paths_port::declaration::{
///     ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootPersistenceClass, StoreRootRelocationMode,
/// };
///
/// // Arrange
/// let cas = StoreRootKind::PlaintextCas;
/// let tmp = StoreRootKind::Temporary;
///
/// // Act
/// let cas_persistence = cas.persistence_class();
/// let cas_relocation = cas.relocation_mode();
/// let tmp_persistence = tmp.persistence_class();
/// let tmp_relocation = tmp.relocation_mode();
///
/// // Assert
/// assert_eq!(StoreRootKind::ALL.len(), ST02_STORE_ROOT_COUNT);
/// assert_eq!(cas_persistence, StoreRootPersistenceClass::DurableAcrossRestart);
/// assert_eq!(cas_relocation, StoreRootRelocationMode::RepointableMigrationRequired);
/// assert_eq!(tmp_persistence, StoreRootPersistenceClass::EphemeralRepointable);
/// assert_eq!(tmp_relocation, StoreRootRelocationMode::RepointableMigrationWithRestart);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreRootKind {
    /// Configuration directory store root (`config`).
    Config,
    /// Plaintext content-addressed store root (`plaintext_cas`).
    PlaintextCas,
    /// Owned ciphertext store root (`ciphertext_store`).
    CiphertextStore,
    /// Job and idempotency store root (`job_store`).
    JobStore,
    /// Logs and metrics store root (`logs_and_metrics`).
    LogsAndMetrics,
    /// Principal-isolated repointable temporary directory (`temporary`).
    Temporary,
}

/// Two-arm boundary admission return type for [`StoreRootKind`].
pub type StoreRootKindAdmissionReturn = Result<StoreRootKind, PlatformPathsDeclarationError>;

/// Closed persistence classification distinguishing reboot-surviving stores from the ephemeral repointable temporary root (`SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreRootPersistenceClass {
    /// Store root whose durable state survives host and daemon restarts (`durable_across_restart`).
    DurableAcrossRestart,
    /// Principal-isolated temporary store root that is ephemeral across restarts yet repointable (`ephemeral_repointable`).
    EphemeralRepointable,
}

/// Two-arm boundary admission return type for [`StoreRootPersistenceClass`].
pub type StoreRootPersistenceClassAdmissionReturn =
    Result<StoreRootPersistenceClass, PlatformPathsDeclarationError>;

/// Closed relocation requirement classifying checkpointed reversible migration and restart semantics for each `ST-02` store root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreRootRelocationMode {
    /// Repointable via checkpointed reversible migration without requiring daemon restart (`repointable_migration_required`).
    RepointableMigrationRequired,
    /// Repointable via checkpointed reversible migration followed by daemon restart (`repointable_migration_with_restart`).
    RepointableMigrationWithRestart,
}

/// Two-arm boundary admission return type for [`StoreRootRelocationMode`].
pub type StoreRootRelocationModeAdmissionReturn =
    Result<StoreRootRelocationMode, PlatformPathsDeclarationError>;

/// Closed identifier for the input slots accepted by the `platform-paths-port` family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsInputSlot {
    /// Holder principal identity input slot (`holder_principal`).
    HolderPrincipal,
    /// Host target architecture, path syntax, and permission scope input slot (`host_target`).
    HostTarget,
}

/// Two-arm boundary admission return type for [`PlatformPathsInputSlot`].
pub type PlatformPathsInputSlotAdmissionReturn =
    Result<PlatformPathsInputSlot, PlatformPathsDeclarationError>;

/// Unified closed input/output slot identifier for receipt-form refusals and fold diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSlot {
    /// Input slot arm carrying [`PlatformPathsInputSlot`].
    Input(PlatformPathsInputSlot),
    /// Output slot arm carrying [`StoreRootKind`].
    Output(StoreRootKind),
}

/// Closed cross-slot invariant identifier declared on every member and enforced by acceptance and runtime adapters (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsSlotRelation {
    /// Host target path syntax matches the selected member's declared path syntax (`host_target_path_syntax_matches_member`).
    HostTargetPathSyntaxMatchesMember,
    /// Host architecture is supported by the selected member (`host_architecture_supported_by_member`).
    HostArchitectureSupportedByMember,
    /// Principal-exclusive permission scope is enforced uniformly across all six store roots (`permission_scope_enforced_across_all_six_roots`).
    PermissionScopeEnforcedAcrossAllSixRoots,
    /// All six discovered `ST-02` store roots are pairwise distinct and non-coincident (`all_six_store_roots_distinct_and_non_coincident`).
    AllSixStoreRootsDistinctAndNonCoincident,
}

/// Two-arm boundary admission return type for [`PlatformPathsSlotRelation`].
pub type PlatformPathsSlotRelationAdmissionReturn =
    Result<PlatformPathsSlotRelation, PlatformPathsDeclarationError>;

/// Closed property identifier describing each output store root's deterministic inheritance from an input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsInheritedProperty {
    /// Holder principal scope inherited from [`PlatformPathsInputSlot::HolderPrincipal`] (`holder_principal_scope`).
    HolderPrincipalScope,
    /// Absolute path syntax inherited from [`PlatformPathsInputSlot::HostTarget`] (`path_syntax`).
    PathSyntax,
    /// Principal-exclusive permission scope inherited from [`PlatformPathsInputSlot::HostTarget`] (`principal_permission_scope`).
    PrincipalPermissionScope,
}

/// Two-arm boundary admission return type for [`PlatformPathsInheritedProperty`].
pub type PlatformPathsInheritedPropertyAdmissionReturn =
    Result<PlatformPathsInheritedProperty, PlatformPathsDeclarationError>;

/// Closed irreversibility mode making compensable, resumable, or terminal finality unrepresentable on this read-only family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsIrreversibilityMode {
    /// Non-irreversible read-only host-boundary discovery (`non_irreversible_read_only`).
    NonIrreversibleReadOnly,
}

/// Two-arm boundary admission return type for [`PlatformPathsIrreversibilityMode`].
pub type PlatformPathsIrreversibilityModeAdmissionReturn =
    Result<PlatformPathsIrreversibilityMode, PlatformPathsDeclarationError>;

/// Closed transient host-boundary failure class eligible for bounded retry under backoff with jitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsTransientFailureClass {
    /// OS environment lookup temporarily busy (`os_environment_lookup_busy`).
    OsEnvironmentLookupBusy,
    /// Platform directory query API temporarily unavailable (`platform_directory_api_temporarily_unavailable`).
    PlatformDirectoryApiTemporarilyUnavailable,
}

/// Two-arm boundary admission return type for [`PlatformPathsTransientFailureClass`].
pub type PlatformPathsTransientFailureClassAdmissionReturn =
    Result<PlatformPathsTransientFailureClass, PlatformPathsDeclarationError>;
