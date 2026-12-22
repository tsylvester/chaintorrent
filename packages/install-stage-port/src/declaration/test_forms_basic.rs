//! Unit tests for platform, store-root, consent, health, update, repair, and onboarding-secret form descriptors in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};

use super::interface::{
    ArtifactSignatureScheme, FirstRunClosureDisclosure, HealthProbeBasis,
    InstallConsentFormDescriptor, InstallConsentItem, InstallControlSurface, InstallHealthState,
    InstallOperatingMode, InstallStageDeclarationError, InstallStoreRootKind,
    OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor, RedirectConsentDecision,
    RepairComponentKind, RepairFormDescriptor, ServiceFacilityKind, StorePermissionScope,
    StoreRootLayoutFormDescriptor, TargetCpuArchitecture, TargetOperatingSystem,
    UpdateFormDescriptor, UpdateSchemaTransitionKind,
};
use super::mock::{
    HealthReportFormDescriptorOverrides, InstallConsentFormDescriptorConstructorParamsOverrides,
    OnboardingSecretFormDescriptorConstructorParamsOverrides,
    PlatformTargetFormDescriptorConstructorParamsOverrides,
    RepairFormDescriptorConstructorParamsOverrides,
    StoreRootLayoutFormDescriptorConstructorParamsOverrides,
    UpdateFormDescriptorConstructorParamsOverrides, build_health_report_form_descriptor,
    build_install_consent_form_descriptor_constructor_params,
    build_onboarding_secret_form_descriptor_constructor_params,
    build_platform_target_form_descriptor_constructor_params,
    build_repair_form_descriptor_constructor_params,
    build_store_root_layout_form_descriptor_constructor_params,
    build_update_form_descriptor_constructor_params,
};

/// Covers: SI-03, SI-04, SI-06, IC-02, IC-03, BRANCH-PLATFORM-INCOMPATIBLE-SERVICE-FACILITY, BRANCH-PLATFORM-INCOMPATIBLE-ARTIFACT-VERIFIER, BRANCH-PLATFORM-VALID
/// Contract: PlatformTargetFormDescriptor::try_new refuses OS/service-facility mismatches, refuses OS-incompatible verifiers, and admits aligned tuples across Linux, macOS, and Windows.
/// Arrange: valid Windows/Authenticode parameters plus mismatched service-facility and mismatched artifact-verifier parameter variants built via overrides.
/// Act: invoke PlatformTargetFormDescriptor::try_new on each parameter set.
/// Assert: valid tuple returns Ok with matching accessors, mismatched service facility returns IncompatibleServiceFacility, and mismatched verifier returns IncompatibleArtifactVerifier.
#[test]
fn platform_target_form_validates_service_facility_and_artifact_verifier() {
    // Arrange
    let valid_params = build_platform_target_form_descriptor_constructor_params(
        PlatformTargetFormDescriptorConstructorParamsOverrides {
            operating_system: Some(TargetOperatingSystem::Windows),
            architecture: Some(TargetCpuArchitecture::Aarch64),
            service_facility: Some(ServiceFacilityKind::WindowsScheduledTask),
            artifact_verifier: Some(ArtifactSignatureScheme::Authenticode),
        },
    );
    let bad_facility = build_platform_target_form_descriptor_constructor_params(
        PlatformTargetFormDescriptorConstructorParamsOverrides {
            operating_system: Some(TargetOperatingSystem::MacOs),
            service_facility: Some(ServiceFacilityKind::WindowsService),
            artifact_verifier: Some(ArtifactSignatureScheme::AppleNotarization),
            ..Default::default()
        },
    );
    let bad_verifier = build_platform_target_form_descriptor_constructor_params(
        PlatformTargetFormDescriptorConstructorParamsOverrides {
            operating_system: Some(TargetOperatingSystem::Linux),
            service_facility: Some(ServiceFacilityKind::SystemdSystem),
            artifact_verifier: Some(ArtifactSignatureScheme::AppleNotarization),
            ..Default::default()
        },
    );

    // Act
    let valid = PlatformTargetFormDescriptor::try_new(valid_params);
    let facility_err = PlatformTargetFormDescriptor::try_new(bad_facility);
    let verifier_err = PlatformTargetFormDescriptor::try_new(bad_verifier);

    // Assert
    let descriptor = valid.expect("aligned Windows platform target must succeed");
    assert_eq!(
        descriptor.operating_system(),
        TargetOperatingSystem::Windows
    );
    assert_eq!(descriptor.architecture(), TargetCpuArchitecture::Aarch64);
    assert_eq!(
        descriptor.service_facility(),
        ServiceFacilityKind::WindowsScheduledTask
    );
    assert_eq!(
        descriptor.artifact_verifier(),
        ArtifactSignatureScheme::Authenticode
    );
    assert_eq!(
        facility_err,
        Err(InstallStageDeclarationError::IncompatibleServiceFacility {
            operating_system: TargetOperatingSystem::MacOs,
            service_facility: ServiceFacilityKind::WindowsService,
        })
    );
    assert_eq!(
        verifier_err,
        Err(InstallStageDeclarationError::IncompatibleArtifactVerifier {
            operating_system: TargetOperatingSystem::Linux,
            artifact_verifier: ArtifactSignatureScheme::AppleNotarization,
        })
    );
} // platform_target_form_validates_service_facility_and_artifact_verifier

/// Covers: SI-05, SI-14, IC-07, BRANCH-STORE-ROOT-MISSING, BRANCH-STORE-ROOT-LAYOUT-VALID
/// Contract: StoreRootLayoutFormDescriptor::try_new refuses any layout omitting one of the six store roots in canonical ALL order and admits complete six-root layouts with IPC scope.
/// Arrange: complete six-root params with ServicePrincipalScoped IPC and a layout omitting OwnedCiphertext.
/// Act: invoke StoreRootLayoutFormDescriptor::try_new on both parameter sets.
/// Assert: complete layout returns Ok exposing all six root scopes and IPC scope; incomplete layout returns Err(MissingStoreRoot { missing_root: OwnedCiphertext }).
#[test]
fn store_root_layout_form_enforces_complete_six_root_coverage() {
    // Arrange
    let valid_params = build_store_root_layout_form_descriptor_constructor_params(
        StoreRootLayoutFormDescriptorConstructorParamsOverrides {
            ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
            ..Default::default()
        },
    );
    let mut incomplete_scopes = valid_params.root_scopes.clone();
    incomplete_scopes.remove(&InstallStoreRootKind::OwnedCiphertext);
    let missing_params = build_store_root_layout_form_descriptor_constructor_params(
        StoreRootLayoutFormDescriptorConstructorParamsOverrides {
            root_scopes: Some(incomplete_scopes),
            ..Default::default()
        },
    );

    // Act
    let admitted = StoreRootLayoutFormDescriptor::try_new(valid_params);
    let refused = StoreRootLayoutFormDescriptor::try_new(missing_params);

    // Assert
    let layout = admitted.expect("complete six-root layout must succeed");
    assert_eq!(layout.root_scopes().len(), InstallStoreRootKind::ALL.len());
    assert_eq!(
        layout.ipc_endpoint_scope(),
        StorePermissionScope::ServicePrincipalScoped
    );
    assert_eq!(
        refused,
        Err(InstallStageDeclarationError::MissingStoreRoot {
            missing_root: InstallStoreRootKind::OwnedCiphertext,
        })
    );
} // store_root_layout_form_enforces_complete_six_root_coverage

/// Covers: SI-19, SI-20, BRANCH-CONSENT-CACHE-ONLY-FORBIDDEN-ITEM, BRANCH-CONSENT-CACHE-ONLY-DISCLOSURE-MISMATCH, BRANCH-CONSENT-FULL-NETWORKED-MISSING-DISCLOSURE, BRANCH-CONSENT-FULL-NETWORKED-MISSING-ITEM, BRANCH-CONSENT-FORM-VALID
/// Contract: InstallConsentFormDescriptor::try_new enforces mode-specific consent item admission, closure disclosure alignment, and mandatory networked dispositions.
/// Arrange: valid CacheOnly and FullNetworked params plus four invalid variants covering forbidden CacheOnly item, CacheOnly disclosure mismatch, FullNetworked missing disclosure, and FullNetworked missing CiphertextPrefetch.
/// Act: invoke InstallConsentFormDescriptor::try_new on all six parameter sets.
/// Assert: both valid forms return Ok with exact accessors and all four invalid variants return their exact InstallStageDeclarationError variants.
#[test]
fn install_consent_form_enforces_cache_only_and_full_networked_rules() {
    // Arrange
    let mut cache_only_items = BTreeMap::new();
    cache_only_items.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let valid_cache_only = build_install_consent_form_descriptor_constructor_params(
        InstallConsentFormDescriptorConstructorParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            item_decisions: Some(cache_only_items.clone()),
            closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
        },
    );
    let valid_full = build_install_consent_form_descriptor_constructor_params(Default::default());

    let mut forbidden_cache_items = cache_only_items.clone();
    forbidden_cache_items.insert(
        InstallConsentItem::PaidDogfoodFunding,
        RedirectConsentDecision::Declined,
    );
    let cache_forbidden_item = build_install_consent_form_descriptor_constructor_params(
        InstallConsentFormDescriptorConstructorParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            item_decisions: Some(forbidden_cache_items),
            closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
        },
    );
    let cache_bad_disclosure = build_install_consent_form_descriptor_constructor_params(
        InstallConsentFormDescriptorConstructorParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            item_decisions: Some(cache_only_items),
            closure_disclosure: Some(FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling),
        },
    );
    let full_missing_disclosure = build_install_consent_form_descriptor_constructor_params(
        InstallConsentFormDescriptorConstructorParamsOverrides {
            closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
            ..Default::default()
        },
    );
    let mut full_missing_prefetch_map = valid_full.item_decisions.clone();
    full_missing_prefetch_map.remove(&InstallConsentItem::CiphertextPrefetch);
    let full_missing_item = build_install_consent_form_descriptor_constructor_params(
        InstallConsentFormDescriptorConstructorParamsOverrides {
            item_decisions: Some(full_missing_prefetch_map),
            ..Default::default()
        },
    );

    // Act
    let cache_ok = InstallConsentFormDescriptor::try_new(valid_cache_only);
    let full_ok = InstallConsentFormDescriptor::try_new(valid_full);
    let err_cache_item = InstallConsentFormDescriptor::try_new(cache_forbidden_item);
    let err_cache_disclosure = InstallConsentFormDescriptor::try_new(cache_bad_disclosure);
    let err_full_disclosure = InstallConsentFormDescriptor::try_new(full_missing_disclosure);
    let err_full_item = InstallConsentFormDescriptor::try_new(full_missing_item);

    // Assert
    let cache_form = cache_ok.expect("valid CacheOnly consent form must succeed");
    assert_eq!(cache_form.operating_mode(), InstallOperatingMode::CacheOnly);
    assert_eq!(
        cache_form.closure_disclosure(),
        FirstRunClosureDisclosure::NotApplicableCacheOnly
    );
    assert_eq!(cache_form.item_decisions().len(), 1);
    let full_form = full_ok.expect("valid FullNetworked consent form must succeed");
    assert_eq!(
        full_form.operating_mode(),
        InstallOperatingMode::FullNetworked
    );
    assert_eq!(
        full_form.closure_disclosure(),
        FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling
    );
    assert_eq!(
        err_cache_item,
        Err(InstallStageDeclarationError::CacheOnlyForbidsConsentItem {
            item: InstallConsentItem::PaidDogfoodFunding,
        })
    );
    assert_eq!(
        err_cache_disclosure,
        Err(InstallStageDeclarationError::CacheOnlyRequiresNotApplicableDisclosure)
    );
    assert_eq!(
        err_full_disclosure,
        Err(InstallStageDeclarationError::FullNetworkedRequiresClosureDisclosure)
    );
    assert_eq!(
        err_full_item,
        Err(
            InstallStageDeclarationError::FullNetworkedMissingRequiredConsentItem {
                item: InstallConsentItem::CiphertextPrefetch,
            }
        )
    );
} // install_consent_form_enforces_cache_only_and_full_networked_rules

/// Covers: SI-04, SI-13, SI-17, IC-02, IC-04, IC-07, IC-08, BRANCH-UPDATE-ZERO-SCHEMA-VERSION, BRANCH-UPDATE-INVALID-VERSION-TRANSITION, BRANCH-UPDATE-FORM-VALID
/// Contract: UpdateFormDescriptor::try_new refuses zero schema versions and mismatched transition directions while admitting valid NoSchemaChange, ForwardAdditiveMigration, and RollbackPreviousVersion transitions, and HealthReportFormDescriptor binds ActiveEndToEndProbe across surfaces.
/// Arrange: valid NoSchemaChange, ForwardAdditiveMigration, and RollbackPreviousVersion params, zero-version params, mismatched direction params, and a built HealthReportFormDescriptor.
/// Act: invoke UpdateFormDescriptor::try_new across all five parameter sets and inspect the built HealthReportFormDescriptor.
/// Assert: all three valid directions succeed with exact accessors, zero version returns ZeroConfigSchemaVersion, invalid direction returns InvalidUpdateVersionTransition, and HealthReportFormDescriptor carries ActiveEndToEndProbe.
#[test]
fn update_and_health_report_forms_enforce_version_transitions_and_active_probe() {
    // Arrange
    let no_change = build_update_form_descriptor_constructor_params(
        UpdateFormDescriptorConstructorParamsOverrides {
            schema_transition: Some(UpdateSchemaTransitionKind::NoSchemaChange),
            from_config_version: Some(3),
            to_config_version: Some(3),
            ..Default::default()
        },
    );
    let forward = build_update_form_descriptor_constructor_params(Default::default());
    let rollback = build_update_form_descriptor_constructor_params(
        UpdateFormDescriptorConstructorParamsOverrides {
            schema_transition: Some(UpdateSchemaTransitionKind::RollbackPreviousVersion),
            from_config_version: Some(4),
            to_config_version: Some(2),
            ..Default::default()
        },
    );
    let zero_from = build_update_form_descriptor_constructor_params(
        UpdateFormDescriptorConstructorParamsOverrides {
            from_config_version: Some(0),
            to_config_version: Some(1),
            ..Default::default()
        },
    );
    let invalid_rollback = build_update_form_descriptor_constructor_params(
        UpdateFormDescriptorConstructorParamsOverrides {
            schema_transition: Some(UpdateSchemaTransitionKind::RollbackPreviousVersion),
            from_config_version: Some(2),
            to_config_version: Some(3),
            ..Default::default()
        },
    );
    let health = build_health_report_form_descriptor(HealthReportFormDescriptorOverrides {
        control_surface: Some(InstallControlSurface::DaemonIpc),
        ..Default::default()
    });

    // Act
    let no_change_res = UpdateFormDescriptor::try_new(no_change);
    let forward_res = UpdateFormDescriptor::try_new(forward);
    let rollback_res = UpdateFormDescriptor::try_new(rollback);
    let zero_res = UpdateFormDescriptor::try_new(zero_from);
    let invalid_res = UpdateFormDescriptor::try_new(invalid_rollback);

    // Assert
    let forward_desc = forward_res.expect("valid forward update must succeed");
    assert_eq!(
        forward_desc.artifact_verifier(),
        ArtifactSignatureScheme::Sigstore
    );
    assert_eq!(
        forward_desc.schema_transition(),
        UpdateSchemaTransitionKind::ForwardAdditiveMigration
    );
    assert_eq!(forward_desc.from_config_version(), 1);
    assert_eq!(forward_desc.to_config_version(), 2);
    let no_change_desc = no_change_res.expect("valid no-change update must succeed");
    assert_eq!(
        no_change_desc.schema_transition(),
        UpdateSchemaTransitionKind::NoSchemaChange
    );
    assert_eq!(no_change_desc.from_config_version(), 3);
    assert_eq!(no_change_desc.to_config_version(), 3);
    let rollback_desc = rollback_res.expect("valid rollback update must succeed");
    assert_eq!(
        rollback_desc.schema_transition(),
        UpdateSchemaTransitionKind::RollbackPreviousVersion
    );
    assert_eq!(rollback_desc.from_config_version(), 4);
    assert_eq!(rollback_desc.to_config_version(), 2);
    assert_eq!(
        zero_res,
        Err(InstallStageDeclarationError::ZeroConfigSchemaVersion)
    );
    assert_eq!(
        invalid_res,
        Err(
            InstallStageDeclarationError::InvalidUpdateVersionTransition {
                transition: UpdateSchemaTransitionKind::RollbackPreviousVersion,
                from_version: 2,
                to_version: 3,
            }
        )
    );
    assert_eq!(health.health_state, InstallHealthState::Ready);
    assert_eq!(health.probe_basis, HealthProbeBasis::ActiveEndToEndProbe);
    assert_eq!(health.control_surface, InstallControlSurface::DaemonIpc);
} // update_and_health_report_forms_enforce_version_transitions_and_active_probe

/// Covers: SI-11, SI-16, IC-04, IC-07, BRANCH-REPAIR-EMPTY-COMPONENTS, BRANCH-REPAIR-FORM-VALID, BRANCH-ONBOARDING-SECRET-REFUSED, BRANCH-ONBOARDING-SECRET-VALID
/// Contract: RepairFormDescriptor::try_new requires non-empty target components, and OnboardingSecretFormDescriptor::try_new admits solely CustodyProtected secret forms under DurableStoreCustody.
/// Arrange: valid and empty RepairFormDescriptor params, plus valid OnboardingSecretFormDescriptor params alongside MemoryOnly, PublicUnscoped, and OutputEmission invalid variants.
/// Act: invoke RepairFormDescriptor::try_new and OnboardingSecretFormDescriptor::try_new across all parameter sets.
/// Assert: valid forms return Ok with exact accessors and each invalid variant returns EmptyRepairComponentSet or InvalidOnboardingSecretForm.
#[test]
fn repair_and_onboarding_secret_forms_enforce_non_empty_and_custody_bounds() {
    // Arrange
    let valid_repair = build_repair_form_descriptor_constructor_params(
        RepairFormDescriptorConstructorParamsOverrides {
            invoking_surface: Some(InstallControlSurface::DesktopTauri),
            ..Default::default()
        },
    );
    let empty_repair = build_repair_form_descriptor_constructor_params(
        RepairFormDescriptorConstructorParamsOverrides {
            target_components: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let valid_secret =
        build_onboarding_secret_form_descriptor_constructor_params(Default::default());
    let memory_only_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 64,
        },
    };
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let bad_memory_only = build_onboarding_secret_form_descriptor_constructor_params(
        OnboardingSecretFormDescriptorConstructorParamsOverrides {
            single_use_form: Some(memory_only_form),
            ..Default::default()
        },
    );
    let bad_public = build_onboarding_secret_form_descriptor_constructor_params(
        OnboardingSecretFormDescriptorConstructorParamsOverrides {
            single_use_form: Some(public_form),
            ..Default::default()
        },
    );
    let bad_commit_mode = build_onboarding_secret_form_descriptor_constructor_params(
        OnboardingSecretFormDescriptorConstructorParamsOverrides {
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
            ..Default::default()
        },
    );

    // Act
    let repair_ok = RepairFormDescriptor::try_new(valid_repair);
    let repair_err = RepairFormDescriptor::try_new(empty_repair);
    let secret_ok = OnboardingSecretFormDescriptor::try_new(valid_secret);
    let mem_err = OnboardingSecretFormDescriptor::try_new(bad_memory_only);
    let pub_err = OnboardingSecretFormDescriptor::try_new(bad_public);
    let mode_err = OnboardingSecretFormDescriptor::try_new(bad_commit_mode);

    // Assert
    let repair_desc = repair_ok.expect("non-empty repair form must succeed");
    assert!(
        repair_desc
            .target_components()
            .contains(&RepairComponentKind::ServiceRegistration)
    );
    assert_eq!(
        repair_desc.invoking_surface(),
        InstallControlSurface::DesktopTauri
    );
    assert_eq!(
        repair_err,
        Err(InstallStageDeclarationError::EmptyRepairComponentSet)
    );
    let secret_desc = secret_ok.expect("valid custody-protected onboarding secret must succeed");
    assert_eq!(secret_desc.single_use_form(), valid_secret.single_use_form);
    assert_eq!(
        secret_desc.commit_mode(),
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        mem_err,
        Err(InstallStageDeclarationError::InvalidOnboardingSecretForm {
            single_use_form: memory_only_form,
            commit_mode: SingleUseCommitMode::DurableStoreCustody,
        })
    );
    assert_eq!(
        pub_err,
        Err(InstallStageDeclarationError::InvalidOnboardingSecretForm {
            single_use_form: public_form,
            commit_mode: SingleUseCommitMode::DurableStoreCustody,
        })
    );
    assert_eq!(
        mode_err,
        Err(InstallStageDeclarationError::InvalidOnboardingSecretForm {
            single_use_form: valid_secret.single_use_form,
            commit_mode: SingleUseCommitMode::OutputEmission,
        })
    );
} // repair_and_onboarding_secret_forms_enforce_non_empty_and_custody_bounds
