//! Bound constants and core closed-set identifier enums (domains 1–20) with boundary admission return aliases for [`super`].

use super::interface_error::InstallStageDeclarationError;

/// Inclusive lower bound in milliseconds for active end-to-end readiness probe timeouts (`1_000`, `SI-13`).
pub const MIN_ACTIVE_PROBE_TIMEOUT_MILLIS: u64 = 1_000_u64;

/// Inclusive upper bound in milliseconds for active end-to-end readiness probe timeouts (`300_000`, `SI-13`).
pub const MAX_ACTIVE_PROBE_TIMEOUT_MILLIS: u64 = 300_000_u64;

/// Inclusive lower bound in milliseconds for durable checkpoint lease TTLs (`5_000`, `SI-15`, `IC-07`).
pub const MIN_CHECKPOINT_LEASE_TTL_MILLIS: u64 = 5_000_u64;

/// Inclusive upper bound in milliseconds for durable checkpoint lease TTLs (`3_600_000`, `SI-15`, `IC-07`).
pub const MAX_CHECKPOINT_LEASE_TTL_MILLIS: u64 = 3_600_000_u64;

/// Inclusive minimum live configuration registry schema version refusing zero-initialized version slots (`1`, `IC-04`, `SI-17`).
pub const MIN_CONFIG_SCHEMA_VERSION: u32 = 1_u32;

/// Closed identifier domain typing unknown-spelling and unknown-wire-code refusals across [`super`] (`1_u8..=36_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageDeclarationDomain {
    /// Domain of [`InstallStageDeclarationDomain`] itself (`"domain"`, wire code `1`).
    Domain,
    /// Domain of [`InstallStageDeclarationEncodingVersion`] (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// Domain of [`InstallStageIdentifier`] (`"member_identifier"`, wire code `3`).
    MemberIdentifier,
    /// Domain of [`OnboardingEntrySurface`] (`"entry_surface"`, wire code `4`).
    EntrySurface,
    /// Domain of [`InstallControlSurface`] (`"control_surface"`, wire code `5`).
    ControlSurface,
    /// Domain of [`InstallOperationKind`] (`"operation"`, wire code `6`).
    Operation,
    /// Domain of [`InstallCheckpointKind`] (`"checkpoint"`, wire code `7`).
    Checkpoint,
    /// Domain of [`TargetOperatingSystem`] (`"operating_system"`, wire code `8`).
    OperatingSystem,
    /// Domain of [`TargetCpuArchitecture`] (`"cpu_architecture"`, wire code `9`).
    CpuArchitecture,
    /// Domain of [`ArtifactSignatureScheme`] (`"artifact_signature"`, wire code `10`).
    ArtifactSignature,
    /// Domain of [`ServiceFacilityKind`] (`"service_facility"`, wire code `11`).
    ServiceFacility,
    /// Domain of [`ServiceLifecycleAction`] (`"service_action"`, wire code `12`).
    ServiceAction,
    /// Domain of [`InstallStoreRootKind`] (`"store_root"`, wire code `13`).
    StoreRoot,
    /// Domain of [`StorePermissionScope`] (`"store_permission"`, wire code `14`).
    StorePermission,
    /// Domain of [`SupportedPackageManager`] (`"package_manager"`, wire code `15`).
    PackageManager,
    /// Domain of [`RedirectScopeKind`] (`"redirect_scope"`, wire code `16`).
    RedirectScope,
    /// Domain of [`RedirectConsentDecision`] (`"consent_decision"`, wire code `17`).
    ConsentDecision,
    /// Domain of [`InstallOperatingMode`] (`"operating_mode"`, wire code `18`).
    OperatingMode,
    /// Domain of [`InstallConsentItem`] (`"consent_item"`, wire code `19`).
    ConsentItem,
    /// Domain of [`FirstRunClosureDisclosure`] (`"closure_disclosure"`, wire code `20`).
    ClosureDisclosure,
    /// Domain of [`super::SwarmClientProvisioningMode`] (`"swarm_provisioning"`, wire code `21`).
    SwarmProvisioning,
    /// Domain of [`super::IdentityOnboardingMode`] (`"identity_onboarding"`, wire code `22`).
    IdentityOnboarding,
    /// Domain of [`super::ConfigurableEndpointRole`] (`"endpoint_role"`, wire code `23`).
    EndpointRole,
    /// Domain of [`super::InstallComposedFamilyRole`] (`"composed_family"`, wire code `24`).
    ComposedFamily,
    /// Domain of [`super::SubsetCollaboratorFamilyRole`] (`"subset_collaborator"`, wire code `25`).
    SubsetCollaborator,
    /// Domain of [`super::InstallHealthState`] (`"health_state"`, wire code `26`).
    HealthState,
    /// Domain of [`super::HealthProbeBasis`] (`"health_probe"`, wire code `27`).
    HealthProbe,
    /// Domain of [`super::UpdateSchemaTransitionKind`] (`"update_transition"`, wire code `28`).
    UpdateTransition,
    /// Domain of [`super::UninstallPreservationPolicy`] (`"uninstall_policy"`, wire code `29`).
    UninstallPolicy,
    /// Domain of [`super::RepairComponentKind`] (`"repair_component"`, wire code `30`).
    RepairComponent,
    /// Domain of [`super::InstallStageInputSlot`] (`"input_slot"`, wire code `31`).
    InputSlot,
    /// Domain of [`super::InstallStageOutputSlot`] (`"output_slot"`, wire code `32`).
    OutputSlot,
    /// Domain of [`super::InstallStageFinalityMode`] (`"finality_mode"`, wire code `33`).
    FinalityMode,
    /// Domain of [`super::InstallStageCrashRepetitionBehavior`] (`"crash_repetition"`, wire code `34`).
    CrashRepetition,
    /// Domain of [`super::InstallStageInnerFamilyKind`] (`"inner_family"`, wire code `35`).
    InnerFamily,
    /// Domain of [`super::InstallStageSlotRelation`] (`"slot_relation"`, wire code `36`).
    SlotRelation,
}

/// Two-arm boundary admission return type for [`InstallStageDeclarationDomain`].
pub type InstallStageDeclarationDomainAdmissionReturn =
    Result<InstallStageDeclarationDomain, InstallStageDeclarationError>;

/// Closed additive declaration record encoding version (`IC-04`, `SI-17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageDeclarationEncodingVersion {
    /// Initial additive declaration record version (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`InstallStageDeclarationEncodingVersion`].
pub type InstallStageDeclarationEncodingVersionAdmissionReturn =
    Result<InstallStageDeclarationEncodingVersion, InstallStageDeclarationError>;

/// Closed member identifier for the `install-stage-port` family (`IC-01`).
///
/// # Examples
///
/// ```
/// // Covers: IC-01, BRANCH-IDENTIFIER-METADATA, BRANCH-ADMIT-NAME-KNOWN, BRANCH-ADMIT-NAME-UNKNOWN, BRANCH-ADMIT-WIRE-CODE-KNOWN, BRANCH-ADMIT-WIRE-CODE-UNKNOWN
/// // Contract: InstallStageIdentifier admits "coordinator" and wire code 1_u8 and refuses unknown names or 0_u8.
/// // Arrange: InstallStageIdentifier::Coordinator alongside an unknown name and reserved wire code 0_u8.
/// // Act: inspect name and wire_code, round-trip through try_from_name and try_from_wire_code, and submit invalid inputs.
/// // Assert: valid inputs return Ok(Coordinator) while invalid inputs return UnknownIdentifierName and UnknownWireCode.
/// use install_stage_port::declaration::{
///     InstallStageDeclarationDomain, InstallStageDeclarationError, InstallStageIdentifier,
/// };
///
/// // Arrange
/// let member = InstallStageIdentifier::Coordinator;
///
/// // Act
/// let by_name = InstallStageIdentifier::try_from_name(member.name())?;
/// let by_code = InstallStageIdentifier::try_from_wire_code(member.wire_code())?;
/// let bad_name = InstallStageIdentifier::try_from_name("mock_installer");
/// let bad_code = InstallStageIdentifier::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(member.name(), "coordinator");
/// assert_eq!(member.wire_code(), 1_u8);
/// assert_eq!(by_name, InstallStageIdentifier::Coordinator);
/// assert_eq!(by_code, InstallStageIdentifier::Coordinator);
/// assert_eq!(
///     bad_name,
///     Err(InstallStageDeclarationError::UnknownIdentifierName {
///         domain: InstallStageDeclarationDomain::MemberIdentifier,
///         unrecognized_name: String::from("mock_installer"),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(InstallStageDeclarationError::UnknownWireCode {
///         domain: InstallStageDeclarationDomain::MemberIdentifier,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), InstallStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageIdentifier {
    /// Sole production Rust bootstrap coordinator member (`"coordinator"`, wire code `1`).
    Coordinator,
}

/// Two-arm boundary admission return type for [`InstallStageIdentifier`].
pub type InstallStageIdentifierAdmissionReturn =
    Result<InstallStageIdentifier, InstallStageDeclarationError>;

/// Closed onboarding entry surface converging on [`InstallStageIdentifier::Coordinator`] (`SI-01`, `SI-02`, `IC-01`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-02, IC-01, BRANCH-ENTRY-SURFACE-NPM-NO-SCRIPTS, BRANCH-ENTRY-SURFACE-VSCODE-HOST
/// // Contract: OnboardingEntrySurface forbids install-time scripts on NpmBootstrap and identifies extension hosting on VsCodeExtension.
/// // Arrange: both closed OnboardingEntrySurface variants.
/// // Act: query forbids_install_time_scripts on NpmBootstrap and VsCodeExtension.
/// // Assert: NpmBootstrap returns true and VsCodeExtension returns false.
/// use install_stage_port::declaration::OnboardingEntrySurface;
///
/// // Arrange
/// let npm = OnboardingEntrySurface::NpmBootstrap;
/// let vscode = OnboardingEntrySurface::VsCodeExtension;
///
/// // Act
/// let npm_forbids = npm.forbids_install_time_scripts();
/// let vscode_forbids = vscode.forbids_install_time_scripts();
///
/// // Assert
/// assert!(npm_forbids);
/// assert!(!vscode_forbids);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OnboardingEntrySurface {
    /// VS Code extension-hosted onboarding entry (`"vscode_extension"`, wire code `1`).
    VsCodeExtension,
    /// `npx chaintorrent` bootstrap CLI entry forbidding install-time scripts (`"npm_bootstrap"`, wire code `2`).
    NpmBootstrap,
}

/// Two-arm boundary admission return type for [`OnboardingEntrySurface`].
pub type OnboardingEntrySurfaceAdmissionReturn =
    Result<OnboardingEntrySurface, InstallStageDeclarationError>;

/// Closed control surface unifying repair, configuration registry, and health reporting (`SI-16`, `IC-04`, `IC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallControlSurface {
    /// Command-line interface control surface (`"cli"`, wire code `1`).
    Cli,
    /// Tauri desktop application control surface (`"desktop_tauri"`, wire code `2`).
    DesktopTauri,
    /// VS Code extension control surface (`"vscode_extension"`, wire code `3`).
    VsCodeExtension,
    /// Local authenticated daemon IPC control surface (`"daemon_ipc"`, wire code `4`).
    DaemonIpc,
}

/// Two-arm boundary admission return type for [`InstallControlSurface`].
pub type InstallControlSurfaceAdmissionReturn =
    Result<InstallControlSurface, InstallStageDeclarationError>;

/// Closed installation lifecycle operation kind (`SI-08`, `SI-14` to `SI-18`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallOperationKind {
    /// Clean-machine initial onboarding and installation (`"clean_install"`, wire code `1`).
    CleanInstall,
    /// Idempotent reinstall preserving user configuration and stores (`"idempotent_reinstall"`, wire code `2`).
    IdempotentReinstall,
    /// Checkpoint-driven resume of an interrupted installation (`"resume_interrupted"`, wire code `3`).
    ResumeInterrupted,
    /// Six-store-root directory migration (`"store_root_migration"`, wire code `4`).
    StoreRootMigration,
    /// State-preserving installation repair (`"repair"`, wire code `5`).
    Repair,
    /// Signed atomic binary and configuration schema update (`"signed_atomic_update"`, wire code `6`).
    SignedAtomicUpdate,
    /// Reversible state-preserving uninstall saga (`"state_preserving_uninstall"`, wire code `7`).
    StatePreservingUninstall,
}

/// Two-arm boundary admission return type for [`InstallOperationKind`].
pub type InstallOperationKindAdmissionReturn =
    Result<InstallOperationKind, InstallStageDeclarationError>;

/// Closed ordered durable recovery checkpoint identifier (`SI-08`, `SI-15`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallCheckpointKind {
    /// Target OS, architecture, service facility, and verifier detected (`"platform_detected"`, wire code `1`).
    PlatformDetected,
    /// Downloaded or bundled release artifacts cryptographically verified (`"artifacts_authenticated"`, wire code `2`).
    ArtifactsAuthenticated,
    /// Six store roots and IPC endpoint permissions provisioned (`"stores_provisioned"`, wire code `3`).
    StoresProvisioned,
    /// Existing configuration and redirect files backed up prior to mutation (`"config_backed_up"`, wire code `4`).
    ConfigBackedUp,
    /// Host daemon service or scheduled task registered (`"service_registered"`, wire code `5`).
    ServiceRegistered,
    /// Package-manager redirect applied after explicit consent (`"redirect_applied"`, wire code `6`).
    RedirectApplied,
    /// Full composed family plan admitted against release compatibility set (`"composition_admitted"`, wire code `7`).
    CompositionAdmitted,
    /// Identity and encrypted custody initialized (`"identity_and_custody_initialized"`, wire code `8`).
    IdentityAndCustodyInitialized,
    /// Active end-to-end readiness probe succeeded (`"health_verified"`, wire code `9`).
    HealthVerified,
}

/// Two-arm boundary admission return type for [`InstallCheckpointKind`].
pub type InstallCheckpointKindAdmissionReturn =
    Result<InstallCheckpointKind, InstallStageDeclarationError>;

/// Closed supported target operating system (`SI-03`, `IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetOperatingSystem {
    /// Linux host (`"linux"`, wire code `1`).
    Linux,
    /// macOS host (`"macos"`, wire code `2`).
    MacOs,
    /// Windows host (`"windows"`, wire code `3`).
    Windows,
}

/// Two-arm boundary admission return type for [`TargetOperatingSystem`].
pub type TargetOperatingSystemAdmissionReturn =
    Result<TargetOperatingSystem, InstallStageDeclarationError>;

/// Closed supported target CPU architecture (`SI-03`, `IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetCpuArchitecture {
    /// 64-bit x86 architecture (`"x86_64"`, wire code `1`).
    X86_64,
    /// 64-bit ARM architecture (`"aarch64"`, wire code `2`).
    Aarch64,
}

/// Two-arm boundary admission return type for [`TargetCpuArchitecture`].
pub type TargetCpuArchitectureAdmissionReturn =
    Result<TargetCpuArchitecture, InstallStageDeclarationError>;

/// Closed release artifact signature verification scheme (`SI-04`, `IC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactSignatureScheme {
    /// Cross-platform Sigstore transparency and bundle verification (`"sigstore"`, wire code `1`).
    Sigstore,
    /// Windows-native Authenticode binary verification (`"authenticode"`, wire code `2`).
    Authenticode,
    /// macOS-native Apple notarization and code-signing verification (`"apple_notarization"`, wire code `3`).
    AppleNotarization,
}

/// Two-arm boundary admission return type for [`ArtifactSignatureScheme`].
pub type ArtifactSignatureSchemeAdmissionReturn =
    Result<ArtifactSignatureScheme, InstallStageDeclarationError>;

/// Closed host daemon service registration facility (`SI-06`, `IC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceFacilityKind {
    /// Unprivileged Linux systemd user unit (`"systemd_user"`, wire code `1`).
    SystemdUser,
    /// Elevated Linux systemd system unit (`"systemd_system"`, wire code `2`).
    SystemdSystem,
    /// Unprivileged macOS launchd user agent (`"launchd_user_agent"`, wire code `3`).
    LaunchdUserAgent,
    /// Elevated macOS launchd system daemon (`"launchd_system_daemon"`, wire code `4`).
    LaunchdSystemDaemon,
    /// Elevated Windows Service Control Manager service (`"windows_service"`, wire code `5`).
    WindowsService,
    /// Unprivileged Windows user scheduled task (`"windows_scheduled_task"`, wire code `6`).
    WindowsScheduledTask,
}

/// Two-arm boundary admission return type for [`ServiceFacilityKind`].
pub type ServiceFacilityKindAdmissionReturn =
    Result<ServiceFacilityKind, InstallStageDeclarationError>;

/// Closed daemon service lifecycle action (`SI-06`, `IC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceLifecycleAction {
    /// Install service unit or task definition (`"install"`, wire code `1`).
    Install,
    /// Start daemon service (`"start"`, wire code `2`).
    Start,
    /// Stop daemon service (`"stop"`, wire code `3`).
    Stop,
    /// Restart daemon service (`"restart"`, wire code `4`).
    Restart,
    /// Enable automatic service startup (`"enable"`, wire code `5`).
    Enable,
    /// Inspect daemon service status (`"inspect"`, wire code `6`).
    Inspect,
    /// Remove daemon service definition (`"remove"`, wire code `7`).
    Remove,
}

/// Two-arm boundary admission return type for [`ServiceLifecycleAction`].
pub type ServiceLifecycleActionAdmissionReturn =
    Result<ServiceLifecycleAction, InstallStageDeclarationError>;

/// Closed six-store-root directory classification (`SI-05`, `SI-14`, `SI-18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStoreRootKind {
    /// Configuration registry and identity/recovery reference root (`"configuration"`, wire code `1`).
    Configuration,
    /// Plaintext content-addressed store root (`"plaintext_cas"`, wire code `2`).
    PlaintextCas,
    /// Owned encrypted ciphertext payload store root (`"owned_ciphertext"`, wire code `3`).
    OwnedCiphertext,
    /// Durable idempotency and job-state store root (`"durable_job"`, wire code `4`).
    DurableJob,
    /// Logs and metrics store root (`"logs_and_metrics"`, wire code `5`).
    LogsAndMetrics,
    /// Ephemeral scratch temporary root (`"temporary"`, wire code `6`).
    Temporary,
}

/// Two-arm boundary admission return type for [`InstallStoreRootKind`].
pub type InstallStoreRootKindAdmissionReturn =
    Result<InstallStoreRootKind, InstallStageDeclarationError>;

/// Closed filesystem and IPC permission isolation scope (`SI-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorePermissionScope {
    /// Restricted strictly to the invoking local user principal (`"current_principal_only"`, wire code `1`).
    CurrentPrincipalOnly,
    /// Scoped strictly to the dedicated service principal (`"service_principal_scoped"`, wire code `2`).
    ServicePrincipalScoped,
}

/// Two-arm boundary admission return type for [`StorePermissionScope`].
pub type StorePermissionScopeAdmissionReturn =
    Result<StorePermissionScope, InstallStageDeclarationError>;

/// Closed supported package manager for reversible redirect configuration (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupportedPackageManager {
    /// Node package manager (`"npm"`, wire code `1`).
    Npm,
}

/// Two-arm boundary admission return type for [`SupportedPackageManager`].
pub type SupportedPackageManagerAdmissionReturn =
    Result<SupportedPackageManager, InstallStageDeclarationError>;

/// Closed package-manager redirect scope classification (`SI-07`, `SI-08`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectScopeKind {
    /// User-level package-manager configuration (`"user"`, wire code `1`).
    User,
    /// Single-project package-manager configuration (`"project"`, wire code `2`).
    Project,
    /// Multi-package workspace configuration (`"workspace"`, wire code `3`).
    Workspace,
    /// Local HTTP proxy redirect configuration (`"proxy"`, wire code `4`).
    Proxy,
    /// Custom registry URL redirect configuration (`"custom_registry"`, wire code `5`).
    CustomRegistry,
}

/// Two-arm boundary admission return type for [`RedirectScopeKind`].
pub type RedirectScopeKindAdmissionReturn = Result<RedirectScopeKind, InstallStageDeclarationError>;

/// Closed explicit user consent decision (`SI-07`, `SI-19`, `SI-20`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectConsentDecision {
    /// Explicit user acceptance (`"accepted"`, wire code `1`).
    Accepted,
    /// Explicit user refusal (`"declined"`, wire code `2`).
    Declined,
}

/// Two-arm boundary admission return type for [`RedirectConsentDecision`].
pub type RedirectConsentDecisionAdmissionReturn =
    Result<RedirectConsentDecision, InstallStageDeclarationError>;

/// Closed installation operating mode separating full networked operation from zero-identity cache-only mode (`SI-19`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallOperatingMode {
    /// Full networked protocol operation (`"full_networked"`, wire code `1`).
    FullNetworked,
    /// Local cache-only mode forbidding chain, identity, custody, and network consent prompts (`"cache_only"`, wire code `2`).
    CacheOnly,
}

/// Two-arm boundary admission return type for [`InstallOperatingMode`].
pub type InstallOperatingModeAdmissionReturn =
    Result<InstallOperatingMode, InstallStageDeclarationError>;

/// Closed first-run storage and bandwidth doubling closure disclosure state (`SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstRunClosureDisclosure {
    /// Cache-only mode where networked disk/bandwidth doubling does not apply (`"not_applicable_cache_only"`, wire code `1`).
    NotApplicableCacheOnly,
    /// Explicit disclosure of full-networked disk and bandwidth doubling presented at first run (`"disclosed_disk_and_bandwidth_doubling"`, wire code `2`).
    DisclosedDiskAndBandwidthDoubling,
}

/// Two-arm boundary admission return type for [`FirstRunClosureDisclosure`].
pub type FirstRunClosureDisclosureAdmissionReturn =
    Result<FirstRunClosureDisclosure, InstallStageDeclarationError>;

/// Closed explicit installation consent prompt item (`SI-19`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallConsentItem {
    /// Host OS permission or local firewall rule prompt (`"os_permission_or_firewall"`, wire code `1`).
    OsPermissionOrFirewall,
    /// Reversible package-manager redirect prompt (`"package_manager_redirect"`, wire code `2`).
    PackageManagerRedirect,
    /// Automatic zero-price grant request submission prompt (`"automatic_grant_requests"`, wire code `3`).
    AutomaticGrantRequests,
    /// Background ciphertext prefetch prompt (`"ciphertext_prefetch"`, wire code `4`).
    CiphertextPrefetch,
    /// Custody user-presence verification prompt (`"custody_user_presence"`, wire code `5`).
    CustodyUserPresence,
    /// Identity recovery material confirmation prompt (`"recovery_confirmation"`, wire code `6`).
    RecoveryConfirmation,
    /// Paid dogfood funding opt-in prompt (`"paid_dogfood_funding"`, wire code `7`).
    PaidDogfoodFunding,
}

/// Two-arm boundary admission return type for [`InstallConsentItem`].
pub type InstallConsentItemAdmissionReturn =
    Result<InstallConsentItem, InstallStageDeclarationError>;
