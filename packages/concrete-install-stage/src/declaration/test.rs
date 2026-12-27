//! Unit tests for static coordinator declaration, output-inheritance constants, finality projection, plan-parameter derivation, and [`CoordinatorDeclarationError`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use install_stage_port::declaration::{
    ArtifactSignatureScheme, IdentityOnboardingMode, InstallCheckpointKind, InstallControlSurface,
    InstallOperatingMode, InstallOperationKind, InstallStageCrashRepetitionBehavior,
    InstallStageDeclarationEncodingVersion, InstallStageDeclarationError, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStageInputSlot,
    InstallStageOutputInheritance, InstallStageOutputSlot, InstallStageSlotRelation,
    OnboardingEntrySurface, ServiceFacilityKind, SwarmClientProvisioningMode,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;

use crate::settings::{
    ServiceElevationPolicy, Settings, SettingsConstructorParamsOverrides, build_settings,
};

use super::interface::{
    COORDINATOR_CHECKPOINT_COUNT, COORDINATOR_ENCODING_VERSION, COORDINATOR_INNER_FAMILY_COUNT,
    COORDINATOR_INPUT_SLOT_COUNT, COORDINATOR_MEMBER_ID, COORDINATOR_OPERATION_COUNT,
    COORDINATOR_OUTPUT_INHERITANCE, COORDINATOR_OUTPUT_SLOT_COUNT, COORDINATOR_SLOT_RELATION_COUNT,
    CoordinatorDeclarationError,
};
use super::logic::{
    coordinator_default_finality_for_operation, coordinator_member_declaration,
    coordinator_plan_params_for_settings,
};
use super::mock::{CoordinatorPlanRequestOverrides, build_coordinator_plan_request};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, BRANCH-COORDINATOR-DECLARATION-STATIC
/// Contract: coordinator_member_declaration produces the validated static InstallStageMemberDeclaration for Coordinator covering all 10 input slots, 6 output slots, 12 strictly ascending output-inheritance entries, 9 slot relations, 32 inner families, 7 operations, 9 checkpoints, and Compensable lease-fenced finality.
/// Arrange: static coordinator constants and expected full-coverage slot, relation, family, operation, and checkpoint sets.
/// Act: invoke coordinator_member_declaration() and inspect COORDINATOR_OUTPUT_INHERITANCE ordering.
/// Assert: returns Ok with exact member_id, encoding_version, cardinality counts, strictly ascending inheritance links, custody families, and compensable post-effect refusal flags.
#[test]
fn coordinator_member_declaration_exposes_exact_static_slots_inheritance_and_finality() {
    // Arrange
    let expected_inputs: BTreeSet<InstallStageInputSlot> =
        InstallStageInputSlot::ALL.into_iter().collect();
    let expected_outputs: BTreeSet<InstallStageOutputSlot> =
        InstallStageOutputSlot::ALL.into_iter().collect();
    let expected_inheritance: BTreeSet<InstallStageOutputInheritance> =
        COORDINATOR_OUTPUT_INHERITANCE.into_iter().collect();
    let expected_relations: BTreeSet<InstallStageSlotRelation> =
        InstallStageSlotRelation::ALL.into_iter().collect();
    let expected_families: BTreeSet<InstallStageInnerFamilyKind> =
        InstallStageInnerFamilyKind::ALL.into_iter().collect();
    let expected_operations: BTreeSet<InstallOperationKind> =
        InstallOperationKind::ALL.into_iter().collect();
    let expected_checkpoints: BTreeSet<InstallCheckpointKind> =
        InstallCheckpointKind::ALL.into_iter().collect();

    // Act
    let result = coordinator_member_declaration();

    // Assert
    assert_eq!(COORDINATOR_MEMBER_ID, InstallStageIdentifier::Coordinator);
    assert_eq!(
        COORDINATOR_ENCODING_VERSION,
        InstallStageDeclarationEncodingVersion::V1
    );
    assert_eq!(COORDINATOR_INPUT_SLOT_COUNT, 10_usize);
    assert_eq!(COORDINATOR_OUTPUT_SLOT_COUNT, 6_usize);
    assert_eq!(COORDINATOR_SLOT_RELATION_COUNT, 9_usize);
    assert_eq!(COORDINATOR_INNER_FAMILY_COUNT, 32_usize);
    assert_eq!(COORDINATOR_OPERATION_COUNT, 7_usize);
    assert_eq!(COORDINATOR_CHECKPOINT_COUNT, 9_usize);
    assert_eq!(COORDINATOR_OUTPUT_INHERITANCE.len(), 12_usize);
    assert!(
        COORDINATOR_OUTPUT_INHERITANCE
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(result.is_ok());
    if let Ok(decl) = result {
        assert_eq!(decl.member_id(), COORDINATOR_MEMBER_ID);
        assert_eq!(decl.encoding_version(), COORDINATOR_ENCODING_VERSION);
        assert_eq!(decl.accepted_input_slots(), &expected_inputs);
        assert_eq!(decl.emitted_output_slots(), &expected_outputs);
        assert_eq!(decl.output_inheritance(), &expected_inheritance);
        assert_eq!(decl.cross_slot_relations(), &expected_relations);
        assert_eq!(decl.inner_families(), &expected_families);
        assert!(
            decl.inner_families()
                .contains(&InstallStageInnerFamilyKind::IdempotencyStore)
        );
        assert!(
            decl.inner_families()
                .contains(&InstallStageInnerFamilyKind::AtRestCipher)
        );
        assert_eq!(decl.admitted_operations(), &expected_operations);
        assert_eq!(decl.admitted_checkpoints(), &expected_checkpoints);
        assert!(decl.performs_irreversible_effect());
        assert_eq!(decl.finality_mode(), InstallStageFinalityMode::Compensable);
        assert!(decl.declares_idempotent_compensation());
        assert!(decl.declares_idempotent_finalizer());
        assert_eq!(
            decl.crash_repetition(),
            InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay
        );
        assert!(decl.can_refuse_after_admission());
        assert!(decl.refusal_can_follow_own_effect());
    }
} // coordinator_member_declaration_exposes_exact_static_slots_inheritance_and_finality

/// Covers: SI-08, SI-14, SI-15, SI-16, SI-17, SI-18, IC-07, BRANCH-FINALITY-FOR-OPERATION-COMPENSABLE, BRANCH-FINALITY-FOR-OPERATION-RESUMABLE
/// Contract: coordinator_default_finality_for_operation projects CleanInstall, StoreRootMigration, SignedAtomicUpdate, and StatePreservingUninstall to Compensable, and IdempotentReinstall, ResumeInterrupted, and Repair to Resumable.
/// Arrange: expected (InstallOperationKind, InstallStageFinalityMode) table across all 7 InstallOperationKind::ALL variants.
/// Act: evaluate coordinator_default_finality_for_operation on every variant.
/// Assert: every variant matches its exact documented finality projection and agrees with requires_compensable_finality().
#[test]
fn coordinator_default_finality_projects_all_operations() {
    // Arrange
    let cases = [
        (
            InstallOperationKind::CleanInstall,
            InstallStageFinalityMode::Compensable,
        ),
        (
            InstallOperationKind::IdempotentReinstall,
            InstallStageFinalityMode::Resumable,
        ),
        (
            InstallOperationKind::ResumeInterrupted,
            InstallStageFinalityMode::Resumable,
        ),
        (
            InstallOperationKind::StoreRootMigration,
            InstallStageFinalityMode::Compensable,
        ),
        (
            InstallOperationKind::Repair,
            InstallStageFinalityMode::Resumable,
        ),
        (
            InstallOperationKind::SignedAtomicUpdate,
            InstallStageFinalityMode::Compensable,
        ),
        (
            InstallOperationKind::StatePreservingUninstall,
            InstallStageFinalityMode::Compensable,
        ),
    ];

    // Act
    let actual: Vec<(InstallOperationKind, InstallStageFinalityMode)> = InstallOperationKind::ALL
        .into_iter()
        .map(|op| (op, coordinator_default_finality_for_operation(op)))
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), cases.as_slice());
    for (op, mode) in actual {
        assert_eq!(
            op.requires_compensable_finality(),
            mode == InstallStageFinalityMode::Compensable
        );
    }
} // coordinator_default_finality_projects_all_operations

/// Covers: SI-01, SI-02, SI-09, SI-11, SI-13, SI-15, SI-19, SI-20, IC-01, IC-04, IC-07, IC-08, BRANCH-PLAN-PARAMS-VALID
/// Contract: coordinator_plan_params_for_settings derives validated InstallStagePlanParams preserving settings bounds and versions while resolving operating-mode, identity-onboarding, swarm-provisioning, and finality defaults and overrides coherently.
/// Arrange: baseline FullNetworked settings, CacheOnly settings, ImportExistingIdentity settings, and three valid CoordinatorPlanRequest values.
/// Act: invoke coordinator_plan_params_for_settings on each (settings, request) pair.
/// Assert: every call returns Ok with exact resolved mode, identity, swarm, finality, V1 outcome version, StageExecution scope, probe timeout, and checkpoint lease TTL.
#[test]
fn coordinator_plan_params_derives_coherent_defaults_and_overrides() {
    // Arrange
    let baseline = Settings::defaults();
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        active_probe_timeout_millis: Some(12_000_u64),
        checkpoint_lease_ttl_millis: Some(45_000_u64),
        default_operating_mode: Some(InstallOperatingMode::CacheOnly),
        default_identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
        ..Default::default()
    });
    let import_settings = build_settings(SettingsConstructorParamsOverrides {
        default_identity_onboarding: Some(IdentityOnboardingMode::ImportExistingIdentity),
        ..Default::default()
    });
    let req_cache_override = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
        entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
        control_surface: Some(InstallControlSurface::VsCodeExtension),
        operation: Some(InstallOperationKind::Repair),
        operating_mode_override: Some(InstallOperatingMode::CacheOnly),
        swarm_provisioning_override: Some(SwarmClientProvisioningMode::OptionalThirdPartyDelegated),
        ..Default::default()
    });
    let req_network_from_cache = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
        operation: Some(InstallOperationKind::CleanInstall),
        operating_mode_override: Some(InstallOperatingMode::FullNetworked),
        ..Default::default()
    });
    let req_import_compensable = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
        operation: Some(InstallOperationKind::IdempotentReinstall),
        finality_override: Some(InstallStageFinalityMode::Compensable),
        ..Default::default()
    });

    // Act
    let cache_plan = coordinator_plan_params_for_settings(&baseline, req_cache_override);
    let net_plan =
        coordinator_plan_params_for_settings(&cache_only_settings, req_network_from_cache);
    let import_plan =
        coordinator_plan_params_for_settings(&import_settings, req_import_compensable);

    // Assert
    assert!(cache_plan.is_ok());
    if let Ok(plan) = cache_plan {
        assert_eq!(
            plan.entry_surface(),
            OnboardingEntrySurface::VsCodeExtension
        );
        assert_eq!(
            plan.control_surface(),
            InstallControlSurface::VsCodeExtension
        );
        assert_eq!(plan.operation(), InstallOperationKind::Repair);
        assert_eq!(plan.operating_mode(), InstallOperatingMode::CacheOnly);
        assert_eq!(
            plan.identity_onboarding(),
            IdentityOnboardingMode::DisabledCacheOnly
        );
        assert_eq!(
            plan.swarm_provisioning(),
            SwarmClientProvisioningMode::OptionalThirdPartyDelegated
        );
        assert_eq!(plan.finality_mode(), InstallStageFinalityMode::Resumable);
        assert_eq!(
            plan.outcome_record_version(),
            SettlementOutcomeRecordVersion::V1
        );
        assert_eq!(
            plan.idempotency_scope(),
            ExecutionIdempotencyScopeKind::StageExecution
        );
        assert_eq!(
            plan.active_probe_timeout_millis(),
            baseline.active_probe_timeout_millis()
        );
        assert_eq!(
            plan.checkpoint_lease_ttl_millis(),
            baseline.checkpoint_lease_ttl_millis()
        );
    }
    assert!(net_plan.is_ok());
    if let Ok(plan) = net_plan {
        assert_eq!(plan.operating_mode(), InstallOperatingMode::FullNetworked);
        assert_eq!(
            plan.identity_onboarding(),
            IdentityOnboardingMode::CreateNewIdentity
        );
        assert_eq!(plan.finality_mode(), InstallStageFinalityMode::Compensable);
        assert_eq!(plan.active_probe_timeout_millis(), 12_000_u64);
        assert_eq!(plan.checkpoint_lease_ttl_millis(), 45_000_u64);
    }
    assert!(import_plan.is_ok());
    if let Ok(plan) = import_plan {
        assert_eq!(
            plan.identity_onboarding(),
            IdentityOnboardingMode::ImportExistingIdentity
        );
        assert_eq!(plan.finality_mode(), InstallStageFinalityMode::Compensable);
    }
} // coordinator_plan_params_derives_coherent_defaults_and_overrides

/// Covers: SI-08, SI-11, SI-17, SI-18, SI-19, SI-20, IC-07, BRANCH-PLAN-PARAMS-MODE-IDENTITY-REFUSED, BRANCH-PLAN-PARAMS-FINALITY-REFUSED
/// Contract: coordinator_plan_params_for_settings refuses incoherent operating_mode/identity_onboarding pairs and Resumable overrides on compensable-required operations with exact Declaration errors.
/// Arrange: baseline Settings alongside conflicting CacheOnly/CreateNewIdentity, CacheOnly/ImportExistingIdentity, FullNetworked/DisabledCacheOnly, and compensable-operation Resumable requests.
/// Act: invoke coordinator_plan_params_for_settings on every invalid request.
/// Assert: each call returns the exact expected CoordinatorDeclarationError::Declaration variant.
#[test]
fn coordinator_plan_params_refuses_incoherent_mode_identity_and_finality() {
    // Arrange
    let settings = Settings::defaults();
    let cache_create = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
        operating_mode_override: Some(InstallOperatingMode::CacheOnly),
        identity_onboarding_override: Some(IdentityOnboardingMode::CreateNewIdentity),
        ..Default::default()
    });
    let cache_import = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
        operating_mode_override: Some(InstallOperatingMode::CacheOnly),
        identity_onboarding_override: Some(IdentityOnboardingMode::ImportExistingIdentity),
        ..Default::default()
    });
    let networked_disabled = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
        operating_mode_override: Some(InstallOperatingMode::FullNetworked),
        identity_onboarding_override: Some(IdentityOnboardingMode::DisabledCacheOnly),
        ..Default::default()
    });
    let compensable_ops = [
        InstallOperationKind::CleanInstall,
        InstallOperationKind::StoreRootMigration,
        InstallOperationKind::SignedAtomicUpdate,
        InstallOperationKind::StatePreservingUninstall,
    ];

    // Act
    let r_cache_create = coordinator_plan_params_for_settings(&settings, cache_create);
    let r_cache_import = coordinator_plan_params_for_settings(&settings, cache_import);
    let r_net_disabled = coordinator_plan_params_for_settings(&settings, networked_disabled);
    let r_finality: Vec<_> = compensable_ops
        .into_iter()
        .map(|op| {
            let req = build_coordinator_plan_request(CoordinatorPlanRequestOverrides {
                operation: Some(op),
                finality_override: Some(InstallStageFinalityMode::Resumable),
                ..Default::default()
            });
            (op, coordinator_plan_params_for_settings(&settings, req))
        })
        .collect();

    // Assert
    assert_eq!(
        r_cache_create,
        Err(CoordinatorDeclarationError::Declaration(
            InstallStageDeclarationError::CacheOnlyForbidsIdentityOnboarding {
                identity_onboarding: IdentityOnboardingMode::CreateNewIdentity,
            }
        ))
    );
    assert_eq!(
        r_cache_import,
        Err(CoordinatorDeclarationError::Declaration(
            InstallStageDeclarationError::CacheOnlyForbidsIdentityOnboarding {
                identity_onboarding: IdentityOnboardingMode::ImportExistingIdentity,
            }
        ))
    );
    assert_eq!(
        r_net_disabled,
        Err(CoordinatorDeclarationError::Declaration(
            InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding
        ))
    );
    for (op, result) in r_finality {
        assert_eq!(
            result,
            Err(CoordinatorDeclarationError::Declaration(
                InstallStageDeclarationError::OperationRequiresCompensableFinality {
                    operation: op,
                    finality_mode: InstallStageFinalityMode::Resumable,
                }
            ))
        );
    }
} // coordinator_plan_params_refuses_incoherent_mode_identity_and_finality

/// Covers: IC-04, BRANCH-ERROR-DISPLAY-REDACTED, BRANCH-ERROR-SOURCE-DECLARATION, BRANCH-ERROR-SOURCE-DIRECT
/// Contract: CoordinatorDeclarationError is Send + Sync + 'static, formats secret-free diagnostics naming closed identifiers across all 11 variants, surfaces InstallStageDeclarationError via Error::source on Declaration, and returns None on all direct variants.
/// Arrange: one instance of every CoordinatorDeclarationError variant.
/// Act: format each variant via Display and query std::error::Error::source().
/// Assert: Declaration returns Some(inner) downcastable to InstallStageDeclarationError and includes the inner error diagnostic in Display, all direct variants return None, and every direct variant Display string contains its expected closed-identifier spelling.
#[test]
fn coordinator_declaration_error_display_source_and_thread_safety() {
    // Arrange
    assert_send_sync_static::<CoordinatorDeclarationError>();
    let inner = InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding;
    let decl_err = CoordinatorDeclarationError::Declaration(inner.clone());
    let direct_cases: [(CoordinatorDeclarationError, &str); 10] = [
        (
            CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                facility: ServiceFacilityKind::SystemdSystem,
                policy: ServiceElevationPolicy::RequireUserServiceOnly,
            },
            "systemd_system",
        ),
        (
            CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                target: "ipc_endpoint_scope",
            },
            "ipc_endpoint_scope",
        ),
        (
            CoordinatorDeclarationError::ReleaseCompatibilitySetMismatch {
                expected_release_set: ReleaseCompatibilitySetFormDescriptor::DualStage,
                actual_release_set: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            },
            "release_compatibility_set_dual_stage",
        ),
        (
            CoordinatorDeclarationError::OperatingModeConsentMismatch {
                plan_mode: InstallOperatingMode::FullNetworked,
                consent_mode: InstallOperatingMode::CacheOnly,
            },
            "cache_only",
        ),
        (
            CoordinatorDeclarationError::CacheOnlyForbidsOnboardingSecret,
            "cache_only",
        ),
        (
            CoordinatorDeclarationError::OperationMissingRequiredForm {
                operation: InstallOperationKind::SignedAtomicUpdate,
                missing_slot: InstallStageInputSlot::UpdateManifest,
            },
            "update_manifest",
        ),
        (
            CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
                operation: InstallOperationKind::CleanInstall,
                unexpected_slot: InstallStageInputSlot::RepairRequest,
            },
            "repair_request",
        ),
        (
            CoordinatorDeclarationError::UpdateArtifactVerifierMismatch {
                platform_verifier: ArtifactSignatureScheme::Authenticode,
                update_verifier: ArtifactSignatureScheme::Sigstore,
            },
            "authenticode",
        ),
        (
            CoordinatorDeclarationError::RepairControlSurfaceMismatch {
                plan_surface: InstallControlSurface::Cli,
                repair_surface: InstallControlSurface::DesktopTauri,
            },
            "desktop_tauri",
        ),
        (
            CoordinatorDeclarationError::HealthReportControlSurfaceMismatch {
                plan_surface: InstallControlSurface::Cli,
                report_surface: InstallControlSurface::DaemonIpc,
            },
            "daemon_ipc",
        ),
    ];

    // Act
    let decl_display = decl_err.to_string();
    let decl_source_eq = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<InstallStageDeclarationError>())
        == Some(&inner);

    // Assert
    assert!(decl_display.contains(&inner.to_string()));
    assert!(decl_source_eq);
    for (err, expected_token) in direct_cases {
        let rendered = err.to_string();
        assert!(rendered.contains(expected_token));
        assert!(err.source().is_none());
    }
} // coordinator_declaration_error_display_source_and_thread_safety
