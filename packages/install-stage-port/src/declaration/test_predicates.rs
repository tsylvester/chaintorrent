//! Unit tests for closed-set identifier predicate and projection methods in [`super`].

#![allow(clippy::expect_used)]

use super::interface::{
    ArtifactSignatureScheme, InstallConsentItem, InstallHealthState, InstallOperationKind,
    InstallStageFinalityMode, InstallStoreRootKind, OnboardingEntrySurface,
    RedirectConsentDecision, RedirectFormDescriptor, RedirectScopeKind, ServiceFacilityKind,
    SupportedPackageManager, TargetOperatingSystem, UninstallPreservationPolicy,
};

/// Covers: SI-01, SI-02, IC-01, BRANCH-ENTRY-SURFACE-NPM-NO-SCRIPTS, BRANCH-ENTRY-SURFACE-VSCODE-HOST
/// Contract: OnboardingEntrySurface::forbids_install_time_scripts returns true solely for NpmBootstrap and false for VsCodeExtension.
/// Arrange: OnboardingEntrySurface::NpmBootstrap and OnboardingEntrySurface::VsCodeExtension.
/// Act: evaluate forbids_install_time_scripts on both entry surfaces.
/// Assert: NpmBootstrap returns true and VsCodeExtension returns false.
#[test]
fn entry_surface_forbids_install_time_scripts_only_on_npm_bootstrap() {
    // Arrange
    let npm = OnboardingEntrySurface::NpmBootstrap;
    let vscode = OnboardingEntrySurface::VsCodeExtension;

    // Act
    let npm_forbids = npm.forbids_install_time_scripts();
    let vscode_forbids = vscode.forbids_install_time_scripts();

    // Assert
    assert!(npm_forbids);
    assert!(!vscode_forbids);
} // entry_surface_forbids_install_time_scripts_only_on_npm_bootstrap

/// Covers: SI-08, SI-14, SI-15, SI-16, SI-17, SI-18, IC-07, BRANCH-OPERATION-COMPENSABLE-REQUIRED, BRANCH-OPERATION-RESUMABLE-ADMITTED, BRANCH-OPERATION-STATE-PRESERVATION
/// Contract: InstallOperationKind requires compensable finality for CleanInstall, StoreRootMigration, SignedAtomicUpdate, and StatePreservingUninstall, admits resumable finality for IdempotentReinstall, ResumeInterrupted, and Repair, and preserves user state on all non-clean, non-uninstall operations.
/// Arrange: all seven closed InstallOperationKind variants.
/// Act: project (requires_compensable_finality, preserves_existing_user_state) for each variant in InstallOperationKind::ALL.
/// Assert: every operation matches its exact finality and state-preservation tuple.
#[test]
fn install_operation_kind_projects_finality_and_state_preservation() {
    // Arrange
    let operations = InstallOperationKind::ALL;

    // Act
    let actual: Vec<(InstallOperationKind, bool, bool)> = operations
        .into_iter()
        .map(|op| {
            (
                op,
                op.requires_compensable_finality(),
                op.preserves_existing_user_state(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        actual,
        vec![
            (InstallOperationKind::CleanInstall, true, false),
            (InstallOperationKind::IdempotentReinstall, false, true),
            (InstallOperationKind::ResumeInterrupted, false, true),
            (InstallOperationKind::StoreRootMigration, true, true),
            (InstallOperationKind::Repair, false, true),
            (InstallOperationKind::SignedAtomicUpdate, true, true),
            (InstallOperationKind::StatePreservingUninstall, true, false),
        ]
    );
} // install_operation_kind_projects_finality_and_state_preservation

/// Covers: SI-04, IC-02, BRANCH-VERIFIER-ADMITS-OS, BRANCH-VERIFIER-REFUSES-OS
/// Contract: ArtifactSignatureScheme::admits_operating_system admits Sigstore on all OSes, Authenticode solely on Windows, and AppleNotarization solely on MacOs.
/// Arrange: full Cartesian product of ArtifactSignatureScheme::ALL and TargetOperatingSystem::ALL.
/// Act: evaluate admits_operating_system for every (scheme, os) pair.
/// Assert: exact five admitted pairs return true and exact four mismatched native pairs return false.
#[test]
fn artifact_signature_scheme_admits_only_os_compatible_pairs() {
    // Arrange
    let schemes = ArtifactSignatureScheme::ALL;
    let oses = TargetOperatingSystem::ALL;

    // Act
    let matrix: Vec<(ArtifactSignatureScheme, TargetOperatingSystem, bool)> = schemes
        .into_iter()
        .flat_map(|scheme| {
            oses.into_iter()
                .map(move |os| (scheme, os, scheme.admits_operating_system(os)))
        })
        .collect();

    // Assert
    assert_eq!(
        matrix,
        vec![
            (
                ArtifactSignatureScheme::Sigstore,
                TargetOperatingSystem::Linux,
                true
            ),
            (
                ArtifactSignatureScheme::Sigstore,
                TargetOperatingSystem::MacOs,
                true
            ),
            (
                ArtifactSignatureScheme::Sigstore,
                TargetOperatingSystem::Windows,
                true
            ),
            (
                ArtifactSignatureScheme::Authenticode,
                TargetOperatingSystem::Linux,
                false
            ),
            (
                ArtifactSignatureScheme::Authenticode,
                TargetOperatingSystem::MacOs,
                false
            ),
            (
                ArtifactSignatureScheme::Authenticode,
                TargetOperatingSystem::Windows,
                true
            ),
            (
                ArtifactSignatureScheme::AppleNotarization,
                TargetOperatingSystem::Linux,
                false
            ),
            (
                ArtifactSignatureScheme::AppleNotarization,
                TargetOperatingSystem::MacOs,
                true
            ),
            (
                ArtifactSignatureScheme::AppleNotarization,
                TargetOperatingSystem::Windows,
                false
            ),
        ]
    );
} // artifact_signature_scheme_admits_only_os_compatible_pairs

/// Covers: SI-06, IC-03, BRANCH-SERVICE-FACILITY-PROJECTION
/// Contract: ServiceFacilityKind maps each facility to its owning TargetOperatingSystem and elevation requirement.
/// Arrange: all six closed ServiceFacilityKind variants.
/// Act: project (operating_system, requires_elevation) for each facility.
/// Assert: user agents/units/scheduled tasks are unprivileged and system daemons/services are elevated on their owning OS.
#[test]
fn service_facility_kind_projects_operating_system_and_elevation() {
    // Arrange
    let facilities = ServiceFacilityKind::ALL;

    // Act
    let actual: Vec<(ServiceFacilityKind, TargetOperatingSystem, bool)> = facilities
        .into_iter()
        .map(|f| (f, f.operating_system(), f.requires_elevation()))
        .collect();

    // Assert
    assert_eq!(
        actual,
        vec![
            (
                ServiceFacilityKind::SystemdUser,
                TargetOperatingSystem::Linux,
                false
            ),
            (
                ServiceFacilityKind::SystemdSystem,
                TargetOperatingSystem::Linux,
                true
            ),
            (
                ServiceFacilityKind::LaunchdUserAgent,
                TargetOperatingSystem::MacOs,
                false
            ),
            (
                ServiceFacilityKind::LaunchdSystemDaemon,
                TargetOperatingSystem::MacOs,
                true
            ),
            (
                ServiceFacilityKind::WindowsService,
                TargetOperatingSystem::Windows,
                true
            ),
            (
                ServiceFacilityKind::WindowsScheduledTask,
                TargetOperatingSystem::Windows,
                false
            ),
        ]
    );
} // service_facility_kind_projects_operating_system_and_elevation

/// Covers: SI-05, SI-14, SI-18, BRANCH-STORE-ROOT-PRESERVATION
/// Contract: InstallStoreRootKind preserves all roots except Temporary on reinstall, and preserves Configuration and PlaintextCas on default uninstall.
/// Arrange: all six closed InstallStoreRootKind variants.
/// Act: project (preserves_on_reinstall, preserves_on_default_uninstall) for each root kind.
/// Assert: every store root matches its reinstall and default-uninstall preservation flags.
#[test]
fn store_root_kind_projects_reinstall_and_default_uninstall_preservation() {
    // Arrange
    let roots = InstallStoreRootKind::ALL;

    // Act
    let actual: Vec<(InstallStoreRootKind, bool, bool)> = roots
        .into_iter()
        .map(|root| {
            (
                root,
                root.preserves_on_reinstall(),
                root.preserves_on_default_uninstall(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        actual,
        vec![
            (InstallStoreRootKind::Configuration, true, true),
            (InstallStoreRootKind::PlaintextCas, true, true),
            (InstallStoreRootKind::OwnedCiphertext, true, false),
            (InstallStoreRootKind::DurableJob, true, false),
            (InstallStoreRootKind::LogsAndMetrics, true, false),
            (InstallStoreRootKind::Temporary, false, false),
        ]
    );
} // store_root_kind_projects_reinstall_and_default_uninstall_preservation

/// Covers: SI-07, SI-08, IC-06, BRANCH-REDIRECT-DECLINED, BRANCH-REDIRECT-ACCEPTED-WITH-BACKUP
/// Contract: RedirectFormDescriptor reports Declined/false on DeclinedNoMutation and Accepted/true on AcceptedWithBackup across every redirect scope.
/// Arrange: DeclinedNoMutation and AcceptedWithBackup variants for every RedirectScopeKind.
/// Act: evaluate consent_decision and requires_backup_snapshot on each descriptor.
/// Assert: DeclinedNoMutation yields (Declined, false) and every AcceptedWithBackup yields (Accepted, true).
#[test]
fn redirect_form_descriptor_projects_consent_and_backup_requirement() {
    // Arrange
    let declined = RedirectFormDescriptor::DeclinedNoMutation;
    let accepted_forms: Vec<RedirectFormDescriptor> = RedirectScopeKind::ALL
        .into_iter()
        .map(|scope| RedirectFormDescriptor::AcceptedWithBackup {
            package_manager: SupportedPackageManager::Npm,
            scope,
        })
        .collect();

    // Act
    let declined_result = (
        declined.consent_decision(),
        declined.requires_backup_snapshot(),
    );
    let accepted_results: Vec<(RedirectConsentDecision, bool)> = accepted_forms
        .into_iter()
        .map(|form| (form.consent_decision(), form.requires_backup_snapshot()))
        .collect();

    // Assert
    assert_eq!(declined_result, (RedirectConsentDecision::Declined, false));
    assert!(
        accepted_results
            .into_iter()
            .all(|pair| pair == (RedirectConsentDecision::Accepted, true))
    );
} // redirect_form_descriptor_projects_consent_and_backup_requirement

/// Covers: SI-19, SI-20, BRANCH-CONSENT-ITEM-CACHE-ONLY-ADMITTED, BRANCH-CONSENT-ITEM-CACHE-ONLY-REFUSED
/// Contract: InstallConsentItem::admitted_in_cache_only admits solely OsPermissionOrFirewall and PackageManagerRedirect and refuses all five network/identity/custody/recovery/funding items.
/// Arrange: all seven closed InstallConsentItem variants.
/// Act: evaluate admitted_in_cache_only across InstallConsentItem::ALL.
/// Assert: host-local permission and redirect items return true and all other five items return false.
#[test]
fn consent_item_admits_only_host_local_prompts_in_cache_only() {
    // Arrange
    let items = InstallConsentItem::ALL;

    // Act
    let actual: Vec<(InstallConsentItem, bool)> = items
        .into_iter()
        .map(|item| (item, item.admitted_in_cache_only()))
        .collect();

    // Assert
    assert_eq!(
        actual,
        vec![
            (InstallConsentItem::OsPermissionOrFirewall, true),
            (InstallConsentItem::PackageManagerRedirect, true),
            (InstallConsentItem::AutomaticGrantRequests, false),
            (InstallConsentItem::CiphertextPrefetch, false),
            (InstallConsentItem::CustodyUserPresence, false),
            (InstallConsentItem::RecoveryConfirmation, false),
            (InstallConsentItem::PaidDogfoodFunding, false),
        ]
    );
} // consent_item_admits_only_host_local_prompts_in_cache_only

/// Covers: SI-13, SI-18, IC-07, IC-08, BRANCH-HEALTH-STATE-READY-ONLY, BRANCH-UNINSTALL-POLICY-PREDICATES, BRANCH-FINALITY-COMPENSATION-REQUIREMENT
/// Contract: InstallHealthState admits protected operations solely on Ready, UninstallPreservationPolicy projects identity/CAS preservation and explicit confirmation accurately, and InstallStageFinalityMode requires compensation/finalizer solely on Compensable.
/// Arrange: ALL slices of InstallHealthState, UninstallPreservationPolicy, and InstallStageFinalityMode.
/// Act: project predicates across all three closed enums.
/// Assert: every variant returns its exact expected boolean flags.
#[test]
fn health_uninstall_and_finality_predicates_match_contract() {
    // Arrange
    let health_states = InstallHealthState::ALL;
    let uninstall_policies = UninstallPreservationPolicy::ALL;
    let finality_modes = InstallStageFinalityMode::ALL;

    // Act
    let health_flags: Vec<(InstallHealthState, bool)> = health_states
        .into_iter()
        .map(|state| (state, state.admits_protected_operations()))
        .collect();
    let uninstall_flags: Vec<(UninstallPreservationPolicy, bool, bool, bool)> = uninstall_policies
        .into_iter()
        .map(|policy| {
            (
                policy,
                policy.preserves_identity_and_recovery(),
                policy.preserves_plaintext_cas(),
                policy.requires_explicit_removal_confirmation(),
            )
        })
        .collect();
    let finality_flags: Vec<(InstallStageFinalityMode, bool)> = finality_modes
        .into_iter()
        .map(|mode| (mode, mode.requires_compensation_and_finalizer()))
        .collect();

    // Assert
    assert_eq!(
        health_flags,
        vec![
            (InstallHealthState::Installed, false),
            (InstallHealthState::Configured, false),
            (InstallHealthState::Degraded, false),
            (InstallHealthState::Incompatible, false),
            (InstallHealthState::Ready, true),
        ]
    );
    assert_eq!(
        uninstall_flags,
        vec![
            (
                UninstallPreservationPolicy::PreserveUserStateDefault,
                true,
                true,
                false
            ),
            (
                UninstallPreservationPolicy::ExplicitRemoveIdentityAndRecovery,
                false,
                true,
                true,
            ),
            (
                UninstallPreservationPolicy::ExplicitRemovePlaintextCas,
                true,
                false,
                true,
            ),
            (
                UninstallPreservationPolicy::ExplicitRemoveAllUserState,
                false,
                false,
                true,
            ),
        ]
    );
    assert_eq!(
        finality_flags,
        vec![
            (InstallStageFinalityMode::Compensable, true),
            (InstallStageFinalityMode::Resumable, false),
        ]
    );
} // health_uninstall_and_finality_predicates_match_contract
