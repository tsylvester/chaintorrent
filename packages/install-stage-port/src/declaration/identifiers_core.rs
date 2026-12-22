//! Closed-set identifier `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, and semantic projections for core identifiers (domains 1–20) in [`super`].

use super::interface::{
    ArtifactSignatureScheme, ArtifactSignatureSchemeAdmissionReturn, FirstRunClosureDisclosure,
    FirstRunClosureDisclosureAdmissionReturn, InstallCheckpointKind,
    InstallCheckpointKindAdmissionReturn, InstallConsentItem, InstallConsentItemAdmissionReturn,
    InstallControlSurface, InstallControlSurfaceAdmissionReturn, InstallOperatingMode,
    InstallOperatingModeAdmissionReturn, InstallOperationKind, InstallOperationKindAdmissionReturn,
    InstallStageDeclarationDomain, InstallStageDeclarationDomainAdmissionReturn,
    InstallStageDeclarationEncodingVersion, InstallStageDeclarationEncodingVersionAdmissionReturn,
    InstallStageDeclarationError, InstallStageIdentifier, InstallStageIdentifierAdmissionReturn,
    InstallStoreRootKind, InstallStoreRootKindAdmissionReturn, OnboardingEntrySurface,
    OnboardingEntrySurfaceAdmissionReturn, RedirectConsentDecision,
    RedirectConsentDecisionAdmissionReturn, RedirectScopeKind, RedirectScopeKindAdmissionReturn,
    ServiceFacilityKind, ServiceFacilityKindAdmissionReturn, ServiceLifecycleAction,
    ServiceLifecycleActionAdmissionReturn, StorePermissionScope,
    StorePermissionScopeAdmissionReturn, SupportedPackageManager,
    SupportedPackageManagerAdmissionReturn, TargetCpuArchitecture,
    TargetCpuArchitectureAdmissionReturn, TargetOperatingSystem,
    TargetOperatingSystemAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: InstallStageDeclarationDomain,
    name: &str,
) -> Result<T, InstallStageDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(InstallStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: InstallStageDeclarationDomain,
    wire_code: u8,
) -> Result<T, InstallStageDeclarationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(InstallStageDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier {
    (
        $ty:ty,
        $ret:ty,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text into this closed identifier.
            pub fn try_from_name(name: &str) -> $ret {
                super::identifiers_core::admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`1_u8..=N_u8`; `0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a nonzero boundary `u8` wire code into this closed identifier.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                super::identifiers_core::admit_by_wire_code(
                    &Self::ALL,
                    Self::wire_code,
                    $domain,
                    wire_code,
                )
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = super::interface::InstallStageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = super::interface::InstallStageDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

pub(super) use impl_closed_identifier;

impl_closed_identifier!(
    InstallStageDeclarationDomain,
    InstallStageDeclarationDomainAdmissionReturn,
    InstallStageDeclarationDomain::Domain,
    36,
    [
        (Domain, "domain", 1_u8),
        (EncodingVersion, "encoding_version", 2_u8),
        (MemberIdentifier, "member_identifier", 3_u8),
        (EntrySurface, "entry_surface", 4_u8),
        (ControlSurface, "control_surface", 5_u8),
        (Operation, "operation", 6_u8),
        (Checkpoint, "checkpoint", 7_u8),
        (OperatingSystem, "operating_system", 8_u8),
        (CpuArchitecture, "cpu_architecture", 9_u8),
        (ArtifactSignature, "artifact_signature", 10_u8),
        (ServiceFacility, "service_facility", 11_u8),
        (ServiceAction, "service_action", 12_u8),
        (StoreRoot, "store_root", 13_u8),
        (StorePermission, "store_permission", 14_u8),
        (PackageManager, "package_manager", 15_u8),
        (RedirectScope, "redirect_scope", 16_u8),
        (ConsentDecision, "consent_decision", 17_u8),
        (OperatingMode, "operating_mode", 18_u8),
        (ConsentItem, "consent_item", 19_u8),
        (ClosureDisclosure, "closure_disclosure", 20_u8),
        (SwarmProvisioning, "swarm_provisioning", 21_u8),
        (IdentityOnboarding, "identity_onboarding", 22_u8),
        (EndpointRole, "endpoint_role", 23_u8),
        (ComposedFamily, "composed_family", 24_u8),
        (SubsetCollaborator, "subset_collaborator", 25_u8),
        (HealthState, "health_state", 26_u8),
        (HealthProbe, "health_probe", 27_u8),
        (UpdateTransition, "update_transition", 28_u8),
        (UninstallPolicy, "uninstall_policy", 29_u8),
        (RepairComponent, "repair_component", 30_u8),
        (InputSlot, "input_slot", 31_u8),
        (OutputSlot, "output_slot", 32_u8),
        (FinalityMode, "finality_mode", 33_u8),
        (CrashRepetition, "crash_repetition", 34_u8),
        (InnerFamily, "inner_family", 35_u8),
        (SlotRelation, "slot_relation", 36_u8),
    ]
);

impl_closed_identifier!(
    InstallStageDeclarationEncodingVersion,
    InstallStageDeclarationEncodingVersionAdmissionReturn,
    InstallStageDeclarationDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_closed_identifier!(
    InstallStageIdentifier,
    InstallStageIdentifierAdmissionReturn,
    InstallStageDeclarationDomain::MemberIdentifier,
    1,
    [(Coordinator, "coordinator", 1_u8)]
);

impl_closed_identifier!(
    OnboardingEntrySurface,
    OnboardingEntrySurfaceAdmissionReturn,
    InstallStageDeclarationDomain::EntrySurface,
    2,
    [
        (VsCodeExtension, "vscode_extension", 1_u8),
        (NpmBootstrap, "npm_bootstrap", 2_u8),
    ]
);

impl OnboardingEntrySurface {
    /// Returns `true` for `NpmBootstrap` (`SI-02` zero install-time scripts) and `false` for `VsCodeExtension` (`SI-01`).
    #[must_use]
    pub const fn forbids_install_time_scripts(self) -> bool {
        match self {
            Self::NpmBootstrap => true,
            Self::VsCodeExtension => false,
        }
    }
}

impl_closed_identifier!(
    InstallControlSurface,
    InstallControlSurfaceAdmissionReturn,
    InstallStageDeclarationDomain::ControlSurface,
    4,
    [
        (Cli, "cli", 1_u8),
        (DesktopTauri, "desktop_tauri", 2_u8),
        (VsCodeExtension, "vscode_extension", 3_u8),
        (DaemonIpc, "daemon_ipc", 4_u8),
    ]
);

impl_closed_identifier!(
    InstallOperationKind,
    InstallOperationKindAdmissionReturn,
    InstallStageDeclarationDomain::Operation,
    7,
    [
        (CleanInstall, "clean_install", 1_u8),
        (IdempotentReinstall, "idempotent_reinstall", 2_u8),
        (ResumeInterrupted, "resume_interrupted", 3_u8),
        (StoreRootMigration, "store_root_migration", 4_u8),
        (Repair, "repair", 5_u8),
        (SignedAtomicUpdate, "signed_atomic_update", 6_u8),
        (StatePreservingUninstall, "state_preserving_uninstall", 7_u8),
    ]
);

impl InstallOperationKind {
    /// Returns `true` for operations mandating [`super::InstallStageFinalityMode::Compensable`] (`SI-08`, `SI-17`, `SI-18`, `IC-07`).
    #[must_use]
    pub const fn requires_compensable_finality(self) -> bool {
        match self {
            Self::CleanInstall
            | Self::StoreRootMigration
            | Self::SignedAtomicUpdate
            | Self::StatePreservingUninstall => true,
            Self::IdempotentReinstall | Self::ResumeInterrupted | Self::Repair => false,
        }
    }

    /// Returns `true` for operations that unconditionally preserve existing user state (`SI-14` to `SI-17`).
    #[must_use]
    pub const fn preserves_existing_user_state(self) -> bool {
        match self {
            Self::IdempotentReinstall
            | Self::ResumeInterrupted
            | Self::StoreRootMigration
            | Self::Repair
            | Self::SignedAtomicUpdate => true,
            Self::CleanInstall | Self::StatePreservingUninstall => false,
        }
    }
}

impl_closed_identifier!(
    InstallCheckpointKind,
    InstallCheckpointKindAdmissionReturn,
    InstallStageDeclarationDomain::Checkpoint,
    9,
    [
        (PlatformDetected, "platform_detected", 1_u8),
        (ArtifactsAuthenticated, "artifacts_authenticated", 2_u8),
        (StoresProvisioned, "stores_provisioned", 3_u8),
        (ConfigBackedUp, "config_backed_up", 4_u8),
        (ServiceRegistered, "service_registered", 5_u8),
        (RedirectApplied, "redirect_applied", 6_u8),
        (CompositionAdmitted, "composition_admitted", 7_u8),
        (
            IdentityAndCustodyInitialized,
            "identity_and_custody_initialized",
            8_u8
        ),
        (HealthVerified, "health_verified", 9_u8),
    ]
);

impl_closed_identifier!(
    TargetOperatingSystem,
    TargetOperatingSystemAdmissionReturn,
    InstallStageDeclarationDomain::OperatingSystem,
    3,
    [
        (Linux, "linux", 1_u8),
        (MacOs, "macos", 2_u8),
        (Windows, "windows", 3_u8),
    ]
);

impl_closed_identifier!(
    TargetCpuArchitecture,
    TargetCpuArchitectureAdmissionReturn,
    InstallStageDeclarationDomain::CpuArchitecture,
    2,
    [(X86_64, "x86_64", 1_u8), (Aarch64, "aarch64", 2_u8)]
);

impl_closed_identifier!(
    ArtifactSignatureScheme,
    ArtifactSignatureSchemeAdmissionReturn,
    InstallStageDeclarationDomain::ArtifactSignature,
    3,
    [
        (Sigstore, "sigstore", 1_u8),
        (Authenticode, "authenticode", 2_u8),
        (AppleNotarization, "apple_notarization", 3_u8),
    ]
);

impl ArtifactSignatureScheme {
    /// Returns `true` when this artifact signature scheme is supported on `operating_system` (`SI-04`, `IC-02`).
    #[must_use]
    pub const fn admits_operating_system(self, operating_system: TargetOperatingSystem) -> bool {
        match (self, operating_system) {
            (
                Self::Sigstore,
                TargetOperatingSystem::Linux
                | TargetOperatingSystem::MacOs
                | TargetOperatingSystem::Windows,
            )
            | (Self::Authenticode, TargetOperatingSystem::Windows)
            | (Self::AppleNotarization, TargetOperatingSystem::MacOs) => true,
            (Self::Authenticode, TargetOperatingSystem::Linux | TargetOperatingSystem::MacOs)
            | (
                Self::AppleNotarization,
                TargetOperatingSystem::Linux | TargetOperatingSystem::Windows,
            ) => false,
        }
    }
}

impl_closed_identifier!(
    ServiceFacilityKind,
    ServiceFacilityKindAdmissionReturn,
    InstallStageDeclarationDomain::ServiceFacility,
    6,
    [
        (SystemdUser, "systemd_user", 1_u8),
        (SystemdSystem, "systemd_system", 2_u8),
        (LaunchdUserAgent, "launchd_user_agent", 3_u8),
        (LaunchdSystemDaemon, "launchd_system_daemon", 4_u8),
        (WindowsService, "windows_service", 5_u8),
        (WindowsScheduledTask, "windows_scheduled_task", 6_u8),
    ]
);

impl ServiceFacilityKind {
    /// Projects the owning [`TargetOperatingSystem`] for this host service facility (`SI-06`, `IC-03`).
    #[must_use]
    pub const fn operating_system(self) -> TargetOperatingSystem {
        match self {
            Self::SystemdUser | Self::SystemdSystem => TargetOperatingSystem::Linux,
            Self::LaunchdUserAgent | Self::LaunchdSystemDaemon => TargetOperatingSystem::MacOs,
            Self::WindowsService | Self::WindowsScheduledTask => TargetOperatingSystem::Windows,
        }
    }

    /// Returns `true` for system daemons/services requiring elevated host privileges (`SI-06`, `IC-03`).
    #[must_use]
    pub const fn requires_elevation(self) -> bool {
        match self {
            Self::SystemdUser | Self::LaunchdUserAgent | Self::WindowsScheduledTask => false,
            Self::SystemdSystem | Self::LaunchdSystemDaemon | Self::WindowsService => true,
        }
    }
}

impl_closed_identifier!(
    ServiceLifecycleAction,
    ServiceLifecycleActionAdmissionReturn,
    InstallStageDeclarationDomain::ServiceAction,
    7,
    [
        (Install, "install", 1_u8),
        (Start, "start", 2_u8),
        (Stop, "stop", 3_u8),
        (Restart, "restart", 4_u8),
        (Enable, "enable", 5_u8),
        (Inspect, "inspect", 6_u8),
        (Remove, "remove", 7_u8),
    ]
);

impl_closed_identifier!(
    InstallStoreRootKind,
    InstallStoreRootKindAdmissionReturn,
    InstallStageDeclarationDomain::StoreRoot,
    6,
    [
        (Configuration, "configuration", 1_u8),
        (PlaintextCas, "plaintext_cas", 2_u8),
        (OwnedCiphertext, "owned_ciphertext", 3_u8),
        (DurableJob, "durable_job", 4_u8),
        (LogsAndMetrics, "logs_and_metrics", 5_u8),
        (Temporary, "temporary", 6_u8),
    ]
);

impl InstallStoreRootKind {
    /// Returns `true` for store roots preserved during idempotent reinstall (`SI-14`).
    #[must_use]
    pub const fn preserves_on_reinstall(self) -> bool {
        match self {
            Self::Configuration
            | Self::PlaintextCas
            | Self::OwnedCiphertext
            | Self::DurableJob
            | Self::LogsAndMetrics => true,
            Self::Temporary => false,
        }
    }

    /// Returns `true` for store roots preserved during default state-preserving uninstall (`SI-18`).
    #[must_use]
    pub const fn preserves_on_default_uninstall(self) -> bool {
        match self {
            Self::Configuration | Self::PlaintextCas => true,
            Self::OwnedCiphertext | Self::DurableJob | Self::LogsAndMetrics | Self::Temporary => {
                false
            }
        }
    }
}

impl_closed_identifier!(
    StorePermissionScope,
    StorePermissionScopeAdmissionReturn,
    InstallStageDeclarationDomain::StorePermission,
    2,
    [
        (CurrentPrincipalOnly, "current_principal_only", 1_u8),
        (ServicePrincipalScoped, "service_principal_scoped", 2_u8),
    ]
);

impl_closed_identifier!(
    SupportedPackageManager,
    SupportedPackageManagerAdmissionReturn,
    InstallStageDeclarationDomain::PackageManager,
    1,
    [(Npm, "npm", 1_u8)]
);

impl_closed_identifier!(
    RedirectScopeKind,
    RedirectScopeKindAdmissionReturn,
    InstallStageDeclarationDomain::RedirectScope,
    5,
    [
        (User, "user", 1_u8),
        (Project, "project", 2_u8),
        (Workspace, "workspace", 3_u8),
        (Proxy, "proxy", 4_u8),
        (CustomRegistry, "custom_registry", 5_u8),
    ]
);

impl_closed_identifier!(
    RedirectConsentDecision,
    RedirectConsentDecisionAdmissionReturn,
    InstallStageDeclarationDomain::ConsentDecision,
    2,
    [(Accepted, "accepted", 1_u8), (Declined, "declined", 2_u8)]
);

impl_closed_identifier!(
    InstallOperatingMode,
    InstallOperatingModeAdmissionReturn,
    InstallStageDeclarationDomain::OperatingMode,
    2,
    [
        (FullNetworked, "full_networked", 1_u8),
        (CacheOnly, "cache_only", 2_u8),
    ]
);

impl_closed_identifier!(
    FirstRunClosureDisclosure,
    FirstRunClosureDisclosureAdmissionReturn,
    InstallStageDeclarationDomain::ClosureDisclosure,
    2,
    [
        (NotApplicableCacheOnly, "not_applicable_cache_only", 1_u8),
        (
            DisclosedDiskAndBandwidthDoubling,
            "disclosed_disk_and_bandwidth_doubling",
            2_u8
        ),
    ]
);

impl_closed_identifier!(
    InstallConsentItem,
    InstallConsentItemAdmissionReturn,
    InstallStageDeclarationDomain::ConsentItem,
    7,
    [
        (OsPermissionOrFirewall, "os_permission_or_firewall", 1_u8),
        (PackageManagerRedirect, "package_manager_redirect", 2_u8),
        (AutomaticGrantRequests, "automatic_grant_requests", 3_u8),
        (CiphertextPrefetch, "ciphertext_prefetch", 4_u8),
        (CustodyUserPresence, "custody_user_presence", 5_u8),
        (RecoveryConfirmation, "recovery_confirmation", 6_u8),
        (PaidDogfoodFunding, "paid_dogfood_funding", 7_u8),
    ]
);

impl InstallConsentItem {
    /// Returns `true` for host-local prompts admitted under `CacheOnly` mode (`SI-19`, `SI-20`).
    #[must_use]
    pub const fn admitted_in_cache_only(self) -> bool {
        match self {
            Self::OsPermissionOrFirewall | Self::PackageManagerRedirect => true,
            Self::AutomaticGrantRequests
            | Self::CiphertextPrefetch
            | Self::CustodyUserPresence
            | Self::RecoveryConfirmation
            | Self::PaidDogfoodFunding => false,
        }
    }
}
