//! Unit tests for [`super::validate_coordinator_admission`] covering all pre-run admission refusal and acceptance branches.

use std::collections::BTreeMap;

use install_stage_port::declaration::{
    ArtifactSignatureScheme, FirstRunClosureDisclosure, HealthReportFormDescriptorOverrides,
    IdentityOnboardingMode, InstallCompositionFormDescriptorOverrides,
    InstallConsentFormDescriptorOverrides, InstallConsentItem, InstallControlSurface,
    InstallOperatingMode, InstallOperationKind, InstallStageInputSlot, InstallStoreRootKind,
    PlatformTargetFormDescriptorOverrides, RedirectConsentDecision, RedirectFormDescriptor,
    RedirectScopeKind, RepairFormDescriptorOverrides, ServiceFacilityKind, StorePermissionScope,
    StoreRootLayoutFormDescriptorOverrides, SupportedPackageManager, TargetOperatingSystem,
    UninstallPreservationPolicy, UpdateFormDescriptorOverrides,
    build_health_report_form_descriptor, build_install_composition_form_descriptor,
    build_install_consent_form_descriptor, build_onboarding_secret_form_descriptor,
    build_platform_target_form_descriptor, build_repair_form_descriptor,
    build_store_root_layout_form_descriptor, build_update_form_descriptor,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use crate::settings::{
    ServiceElevationPolicy, Settings, SettingsConstructorParamsOverrides, build_settings,
};

use super::interface::CoordinatorDeclarationError;
use super::logic::{coordinator_plan_params_for_settings, validate_coordinator_admission};
use super::mock::{
    CoordinatorAdmissionContextOverrides, CoordinatorPlanRequestOverrides,
    build_coordinator_admission_context, build_coordinator_plan_request,
};

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, BRANCH-ADMIT-VALID
/// Contract: validate_coordinator_admission returns Ok(()) when service facility policy, store/IPC scopes, release compatibility set, operating-mode consent, CacheOnly secret exclusion, operation-specific slots, update verifier, repair surface, and health-report surface are all coherent.
/// Arrange: coherent CleanInstall (FullNetworked + secret + AcceptedWithBackup redirect), CacheOnly, SignedAtomicUpdate, Repair, and StatePreservingUninstall contexts.
/// Act: derive plan parameters and call validate_coordinator_admission on each coherent context.
/// Assert: every coherent combination returns Ok(()).
#[test]
fn validate_coordinator_admission_admits_coherent_operations_and_modes() {
    // Arrange
    let settings = Settings::defaults();
    let cache_settings = build_settings(SettingsConstructorParamsOverrides {
        service_elevation_policy: Some(ServiceElevationPolicy::RequireUserServiceOnly),
        default_operating_mode: Some(InstallOperatingMode::CacheOnly),
        default_identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
        ..Default::default()
    });
    let clean_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides::default()),
    );
    let clean_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        redirect: Some(RedirectFormDescriptor::AcceptedWithBackup {
            package_manager: SupportedPackageManager::Npm,
            scope: RedirectScopeKind::User,
        }),
        onboarding_secret: Some(build_onboarding_secret_form_descriptor(Default::default())),
        ..Default::default()
    });
    let cache_plan = coordinator_plan_params_for_settings(
        &cache_settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides::default()),
    );
    let mut cache_items = BTreeMap::new();
    cache_items.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let cache_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        consent: Some(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::CacheOnly),
                item_decisions: Some(cache_items),
                closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
            },
        )),
        ..Default::default()
    });
    let update_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            ..Default::default()
        }),
    );
    let update_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        update: Some(build_update_form_descriptor(Default::default())),
        ..Default::default()
    });
    let repair_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::Repair),
            ..Default::default()
        }),
    );
    let repair_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        repair: Some(build_repair_form_descriptor(Default::default())),
        ..Default::default()
    });
    let uninstall_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::StatePreservingUninstall),
            ..Default::default()
        }),
    );
    let uninstall_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        uninstall_policy: Some(UninstallPreservationPolicy::PreserveUserStateDefault),
        ..Default::default()
    });

    // Act
    let r_clean =
        clean_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &clean_ctx));
    let r_cache =
        cache_plan.and_then(|p| validate_coordinator_admission(&cache_settings, &p, &cache_ctx));
    let r_update =
        update_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &update_ctx));
    let r_repair =
        repair_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &repair_ctx));
    let r_uninstall =
        uninstall_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &uninstall_ctx));

    // Assert
    assert_eq!(r_clean, Ok(()));
    assert_eq!(r_cache, Ok(()));
    assert_eq!(r_update, Ok(()));
    assert_eq!(r_repair, Ok(()));
    assert_eq!(r_uninstall, Ok(()));
} // validate_coordinator_admission_admits_coherent_operations_and_modes

/// Covers: SI-03, SI-05, SI-06, IC-03, BRANCH-ADMIT-SERVICE-FACILITY-DISALLOWED, BRANCH-ADMIT-USER-ONLY-SCOPE-CONFLICT
/// Contract: validate_coordinator_admission refuses elevated service facilities under RequireUserServiceOnly and refuses ServicePrincipalScoped store roots (in canonical InstallStoreRootKind::ALL order) or IPC endpoints under RequireUserServiceOnly.
/// Arrange: RequireUserServiceOnly Settings and contexts with SystemdSystem, ServicePrincipalScoped store roots (PlaintextCas and Temporary), and ServicePrincipalScoped ipc_endpoint_scope.
/// Act: call validate_coordinator_admission on each invalid context.
/// Assert: returns exact ServiceFacilityDisallowedByPolicy and UserOnlyElevationForbidsServicePrincipalScope errors naming "plaintext_cas" and "ipc_endpoint_scope".
#[test]
fn validate_coordinator_admission_refuses_disallowed_service_facility_and_user_only_scopes() {
    // Arrange
    let settings = build_settings(SettingsConstructorParamsOverrides {
        service_elevation_policy: Some(ServiceElevationPolicy::RequireUserServiceOnly),
        ..Default::default()
    });
    let plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides::default()),
    );
    let elevated_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        platform: Some(build_platform_target_form_descriptor(
            PlatformTargetFormDescriptorOverrides {
                service_facility: Some(ServiceFacilityKind::SystemdSystem),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut bad_roots: BTreeMap<InstallStoreRootKind, StorePermissionScope> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, StorePermissionScope::CurrentPrincipalOnly))
            .collect();
    bad_roots.insert(
        InstallStoreRootKind::PlaintextCas,
        StorePermissionScope::ServicePrincipalScoped,
    );
    bad_roots.insert(
        InstallStoreRootKind::Temporary,
        StorePermissionScope::ServicePrincipalScoped,
    );
    let bad_root_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        store_root_layout: Some(build_store_root_layout_form_descriptor(
            StoreRootLayoutFormDescriptorOverrides {
                root_scopes: Some(bad_roots),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let bad_ipc_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        store_root_layout: Some(build_store_root_layout_form_descriptor(
            StoreRootLayoutFormDescriptorOverrides {
                ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let r_facility = plan
        .clone()
        .and_then(|p| validate_coordinator_admission(&settings, &p, &elevated_ctx));
    let r_root = plan
        .clone()
        .and_then(|p| validate_coordinator_admission(&settings, &p, &bad_root_ctx));
    let r_ipc = plan.and_then(|p| validate_coordinator_admission(&settings, &p, &bad_ipc_ctx));

    // Assert
    assert_eq!(
        r_facility,
        Err(
            CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                facility: ServiceFacilityKind::SystemdSystem,
                policy: ServiceElevationPolicy::RequireUserServiceOnly,
            }
        )
    );
    assert_eq!(
        r_root,
        Err(
            CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                target: InstallStoreRootKind::PlaintextCas.name(),
            }
        )
    );
    assert_eq!(
        r_ipc,
        Err(
            CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                target: "ipc_endpoint_scope",
            }
        )
    );
} // validate_coordinator_admission_refuses_disallowed_service_facility_and_user_only_scopes

/// Covers: SI-10, SI-11, SI-19, SI-20, IC-05, BRANCH-ADMIT-RELEASE-SET-MISMATCH, BRANCH-ADMIT-MODE-CONSENT-MISMATCH, BRANCH-ADMIT-CACHE-ONLY-SECRET-FORBIDDEN
/// Contract: validate_coordinator_admission refuses composition release-set mismatch, operating-mode/consent mismatch, and onboarding secrets under CacheOnly.
/// Arrange: baseline DualStage Settings with PostQuantumOnly composition, CacheOnly consent against FullNetworked plan, and CacheOnly plan/consent carrying an OnboardingSecretFormDescriptor.
/// Act: call validate_coordinator_admission on each conflicting context.
/// Assert: returns exact ReleaseCompatibilitySetMismatch, OperatingModeConsentMismatch, and CacheOnlyForbidsOnboardingSecret errors.
#[test]
fn validate_coordinator_admission_refuses_release_set_mode_consent_and_cache_only_secret() {
    // Arrange
    let settings = Settings::defaults();
    let net_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides::default()),
    );
    let pq_only_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        composition: Some(build_install_composition_form_descriptor(
            InstallCompositionFormDescriptorOverrides {
                release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let cache_consent =
        build_install_consent_form_descriptor(InstallConsentFormDescriptorOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            item_decisions: Some(BTreeMap::new()),
            closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
        });
    let mode_mismatch_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            consent: Some(cache_consent.clone()),
            ..Default::default()
        });
    let cache_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operating_mode_override: Some(InstallOperatingMode::CacheOnly),
            ..Default::default()
        }),
    );
    let cache_secret_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            consent: Some(cache_consent),
            onboarding_secret: Some(build_onboarding_secret_form_descriptor(Default::default())),
            ..Default::default()
        });

    // Act
    let r_release = net_plan
        .clone()
        .and_then(|p| validate_coordinator_admission(&settings, &p, &pq_only_ctx));
    let r_consent =
        net_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &mode_mismatch_ctx));
    let r_secret =
        cache_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &cache_secret_ctx));

    // Assert
    assert_eq!(
        r_release,
        Err(
            CoordinatorDeclarationError::ReleaseCompatibilitySetMismatch {
                expected_release_set: ReleaseCompatibilitySetFormDescriptor::DualStage,
                actual_release_set: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            }
        )
    );
    assert_eq!(
        r_consent,
        Err(CoordinatorDeclarationError::OperatingModeConsentMismatch {
            plan_mode: InstallOperatingMode::FullNetworked,
            consent_mode: InstallOperatingMode::CacheOnly,
        })
    );
    assert_eq!(
        r_secret,
        Err(CoordinatorDeclarationError::CacheOnlyForbidsOnboardingSecret)
    );
} // validate_coordinator_admission_refuses_release_set_mode_consent_and_cache_only_secret

/// Covers: SI-16, SI-17, SI-18, IC-07, BRANCH-ADMIT-OPERATION-MISSING-REQUIRED-FORM, BRANCH-ADMIT-OPERATION-FORBIDS-UNRELATED-FORM
/// Contract: validate_coordinator_admission requires UpdateManifest on SignedAtomicUpdate, RepairRequest on Repair, and UninstallRequest on StatePreservingUninstall, and refuses unrelated operation slots in canonical InstallStageInputSlot order.
/// Arrange: missing-slot contexts for update/repair/uninstall and CleanInstall contexts carrying unrelated update, repair, uninstall, or combined slots.
/// Act: call validate_coordinator_admission on each context.
/// Assert: returns exact OperationMissingRequiredForm and OperationForbidsUnrelatedForm errors in canonical slot order.
#[test]
fn validate_coordinator_admission_enforces_operation_required_and_forbidden_slots() {
    // Arrange
    let settings = Settings::defaults();
    let empty_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides::default());
    let update_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            ..Default::default()
        }),
    );
    let repair_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::Repair),
            ..Default::default()
        }),
    );
    let uninstall_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::StatePreservingUninstall),
            ..Default::default()
        }),
    );
    let clean_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides::default()),
    );
    let extra_all_ctx = build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
        update: Some(build_update_form_descriptor(Default::default())),
        repair: Some(build_repair_form_descriptor(Default::default())),
        uninstall_policy: Some(UninstallPreservationPolicy::PreserveUserStateDefault),
        ..Default::default()
    });
    let extra_repair_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            repair: Some(build_repair_form_descriptor(Default::default())),
            uninstall_policy: Some(UninstallPreservationPolicy::PreserveUserStateDefault),
            ..Default::default()
        });
    let extra_uninstall_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            uninstall_policy: Some(UninstallPreservationPolicy::PreserveUserStateDefault),
            ..Default::default()
        });

    // Act
    let r_miss_upd =
        update_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &empty_ctx));
    let r_miss_rep =
        repair_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &empty_ctx));
    let r_miss_uni =
        uninstall_plan.and_then(|p| validate_coordinator_admission(&settings, &p, &empty_ctx));
    let r_unrel_upd = clean_plan
        .clone()
        .and_then(|p| validate_coordinator_admission(&settings, &p, &extra_all_ctx));
    let r_unrel_rep = clean_plan
        .clone()
        .and_then(|p| validate_coordinator_admission(&settings, &p, &extra_repair_ctx));
    let r_unrel_uni = clean_plan
        .and_then(|p| validate_coordinator_admission(&settings, &p, &extra_uninstall_ctx));

    // Assert
    assert_eq!(
        r_miss_upd,
        Err(CoordinatorDeclarationError::OperationMissingRequiredForm {
            operation: InstallOperationKind::SignedAtomicUpdate,
            missing_slot: InstallStageInputSlot::UpdateManifest,
        })
    );
    assert_eq!(
        r_miss_rep,
        Err(CoordinatorDeclarationError::OperationMissingRequiredForm {
            operation: InstallOperationKind::Repair,
            missing_slot: InstallStageInputSlot::RepairRequest,
        })
    );
    assert_eq!(
        r_miss_uni,
        Err(CoordinatorDeclarationError::OperationMissingRequiredForm {
            operation: InstallOperationKind::StatePreservingUninstall,
            missing_slot: InstallStageInputSlot::UninstallRequest,
        })
    );
    assert_eq!(
        r_unrel_upd,
        Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
            operation: InstallOperationKind::CleanInstall,
            unexpected_slot: InstallStageInputSlot::UpdateManifest,
        })
    );
    assert_eq!(
        r_unrel_rep,
        Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
            operation: InstallOperationKind::CleanInstall,
            unexpected_slot: InstallStageInputSlot::RepairRequest,
        })
    );
    assert_eq!(
        r_unrel_uni,
        Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
            operation: InstallOperationKind::CleanInstall,
            unexpected_slot: InstallStageInputSlot::UninstallRequest,
        })
    );
} // validate_coordinator_admission_enforces_operation_required_and_forbidden_slots

/// Covers: SI-04, SI-13, SI-16, SI-17, IC-02, IC-04, IC-08, BRANCH-ADMIT-UPDATE-VERIFIER-MISMATCH, BRANCH-ADMIT-REPAIR-SURFACE-MISMATCH, BRANCH-ADMIT-HEALTH-REPORT-SURFACE-MISMATCH
/// Contract: validate_coordinator_admission enforces exact artifact verifier parity between platform and update descriptor, and control-surface parity on repair and health-report descriptors.
/// Arrange: Windows/Authenticode platform with Sigstore update, Cli repair plan with DesktopTauri repair form, and Cli plan with VsCodeExtension health report.
/// Act: call validate_coordinator_admission on each mismatched context.
/// Assert: returns exact UpdateArtifactVerifierMismatch, RepairControlSurfaceMismatch, and HealthReportControlSurfaceMismatch errors.
#[test]
fn validate_coordinator_admission_enforces_update_verifier_repair_and_health_surface_parity() {
    // Arrange
    let settings = Settings::defaults();
    let update_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            ..Default::default()
        }),
    );
    let update_mismatch_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            platform: Some(build_platform_target_form_descriptor(
                PlatformTargetFormDescriptorOverrides {
                    operating_system: Some(TargetOperatingSystem::Windows),
                    service_facility: Some(ServiceFacilityKind::WindowsScheduledTask),
                    artifact_verifier: Some(ArtifactSignatureScheme::Authenticode),
                    ..Default::default()
                },
            )),
            update: Some(build_update_form_descriptor(
                UpdateFormDescriptorOverrides {
                    artifact_verifier: Some(ArtifactSignatureScheme::Sigstore),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let repair_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            control_surface: Some(InstallControlSurface::Cli),
            operation: Some(InstallOperationKind::Repair),
            ..Default::default()
        }),
    );
    let repair_mismatch_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            repair: Some(build_repair_form_descriptor(
                RepairFormDescriptorOverrides {
                    invoking_surface: Some(InstallControlSurface::DesktopTauri),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let health_plan = coordinator_plan_params_for_settings(
        &settings,
        build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
            control_surface: Some(InstallControlSurface::Cli),
            ..Default::default()
        }),
    );
    let health_mismatch_ctx =
        build_coordinator_admission_context(CoordinatorAdmissionContextOverrides {
            health_report: Some(build_health_report_form_descriptor(
                HealthReportFormDescriptorOverrides {
                    control_surface: Some(InstallControlSurface::VsCodeExtension),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let r_update = update_plan
        .and_then(|p| validate_coordinator_admission(&settings, &p, &update_mismatch_ctx));
    let r_repair = repair_plan
        .and_then(|p| validate_coordinator_admission(&settings, &p, &repair_mismatch_ctx));
    let r_health = health_plan
        .and_then(|p| validate_coordinator_admission(&settings, &p, &health_mismatch_ctx));

    // Assert
    assert_eq!(
        r_update,
        Err(
            CoordinatorDeclarationError::UpdateArtifactVerifierMismatch {
                platform_verifier: ArtifactSignatureScheme::Authenticode,
                update_verifier: ArtifactSignatureScheme::Sigstore,
            }
        )
    );
    assert_eq!(
        r_repair,
        Err(CoordinatorDeclarationError::RepairControlSurfaceMismatch {
            plan_surface: InstallControlSurface::Cli,
            repair_surface: InstallControlSurface::DesktopTauri,
        })
    );
    assert_eq!(
        r_health,
        Err(
            CoordinatorDeclarationError::HealthReportControlSurfaceMismatch {
                plan_surface: InstallControlSurface::Cli,
                report_surface: InstallControlSurface::VsCodeExtension,
            }
        )
    );
} // validate_coordinator_admission_enforces_update_verifier_repair_and_health_surface_parity
