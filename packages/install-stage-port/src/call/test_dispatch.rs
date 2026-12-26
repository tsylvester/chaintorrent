//! Unit tests covering pre-dispatch refusal branches of [`super::call_install_stage`] including unregistered-member refusal, wrapper-form parity refusal, and exhaustive 31-variant receipt-acceptance slot mapping.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::acceptance::{
    InstallStageAcceptancePlanParams, InstallStageCompositionRefusal, InstallStageInputForms,
    InstallStageOutputForms,
};
use crate::declaration::{
    ArtifactSignatureScheme, InstallCheckpointKind, InstallConsentItem, InstallControlSurface,
    InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageMemberDeclaration,
    InstallStageOutputSlot, InstallStageSlotRelation, InstallStoreRootKind,
    RedirectConsentDecision, ServiceFacilityKind, StorePermissionScope, TargetCpuArchitecture,
    TargetOperatingSystem, UninstallPreservationPolicy, build_install_stage_member_declaration,
};
use crate::error::{
    InstallStageDisposition, InstallStageError, InstallStageReceiptFormRefusalParams,
    InstallStageUnselectedIdentifierParams, UnconsumedInstallStageInputs,
};
use crate::port::{
    InstallStageInputOverrides, InstallStageInvocationEnvelope, InstallStagePortPayloadOverrides,
    OnboardingSecretInputOverrides, build_install_stage_input, build_install_stage_port_payload,
    build_onboarding_secret_input,
};

use super::call_install_stage;
use super::dispatch::refusal_to_expected_slot;
use super::mock::{
    InstallStageCallDepsOverrides, build_install_stage_call_deps, build_install_stage_call_params,
};
use super::test_support::{
    ReferenceInstallStagePort, block_on_future, custom_single_use_wrapper, unconsumed_with_fill,
};

/// Covers: SI-01@v3, SI-02@v3, IC-01@v3, IC-05@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_install_stage refuses dispatch to an unregistered InstallStageIdentifier ahead of acceptance or port invocation on both Fresh and ResumeByKey envelopes, returning all unconsumed single-use inputs intact by move.
/// Arrange: InstallStageCallDeps with an empty member map, one Fresh payload carrying a 0xA1 onboarding secret, and one ResumeByKey payload.
/// Act: invoke call_install_stage on both payloads.
/// Assert: both return exact whole-error InstallStageError::unselected_identifier with ValueRefusal, Fresh recovers constant-time-equal 0xA1 secret bytes, ResumeByKey recovers empty inputs, and the port is never invoked.
#[test]
fn call_refuses_unselected_identifier_and_recovers_single_use_inputs() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides {
            members: Some(BTreeMap::new()),
            admit_composition: None,
        },
    );
    let params = build_install_stage_call_params(Default::default());
    let fresh_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
                        secret_material: Some(custom_single_use_wrapper(64_usize, 0xA1_u8)),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let resume_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let fresh_result = block_on_future(call_install_stage(&deps, params.clone(), fresh_payload));
    let resume_result = block_on_future(call_install_stage(&deps, params, resume_payload));

    // Assert
    let expected_fresh =
        InstallStageError::unselected_identifier(InstallStageUnselectedIdentifierParams {
            identifier: InstallStageIdentifier::Coordinator,
            operation: Some(InstallOperationKind::CleanInstall),
            checkpoint: None,
            unconsumed_inputs: unconsumed_with_fill(64_usize, 0xA1_u8),
        });
    let fresh_err = fresh_result.expect_err("unregistered member must refuse Fresh call");
    assert_eq!(fresh_err, expected_fresh);
    assert_eq!(
        fresh_err.disposition(),
        InstallStageDisposition::ValueRefusal
    );
    assert_eq!(
        fresh_err.into_unconsumed_inputs(),
        unconsumed_with_fill(64_usize, 0xA1_u8)
    );

    let expected_resume =
        InstallStageError::unselected_identifier(InstallStageUnselectedIdentifierParams {
            identifier: InstallStageIdentifier::Coordinator,
            operation: Some(InstallOperationKind::CleanInstall),
            checkpoint: None,
            unconsumed_inputs: UnconsumedInstallStageInputs::empty(),
        });
    let resume_err = resume_result.expect_err("unregistered member must refuse ResumeByKey call");
    assert_eq!(resume_err, expected_resume);
    assert!(resume_err.into_unconsumed_inputs().is_empty());
    assert_eq!(port.invocation_count(), 0_usize);
} // call_refuses_unselected_identifier_and_recovers_single_use_inputs

/// Covers: SI-11@v3, IC-04@v3, IC-05@v3, BRANCH-CALL-ONBOARDING-SECRET-WRAPPER-FORM-MISMATCH@v3
/// Contract: call_install_stage refuses a Fresh payload whose OnboardingSecretInput SingleUseWrapper form descriptor disagrees with form.single_use_form() ahead of acceptance and port invocation, returning the wrapper intact by move.
/// Arrange: registered Coordinator whose admit_composition would panic if reached, and a Fresh payload carrying a 32-byte 0xB2 wrapper under a 64-byte OnboardingSecretFormDescriptor.
/// Act: invoke call_install_stage.
/// Assert: returns exact whole-error ReceiptFormRefusal on OnboardingSecret with constant-time-equal recovered 32-byte 0xB2 wrapper and zero port invocations.
#[test]
fn call_refuses_onboarding_secret_wrapper_form_mismatch_ahead_of_acceptance() {
    // Arrange
    fn unreachable_acceptance(
        _declaration: &InstallStageMemberDeclaration,
        _plan_params: InstallStageAcceptancePlanParams,
        _input_forms: InstallStageInputForms,
    ) -> Result<InstallStageOutputForms, InstallStageCompositionRefusal> {
        panic!("admit_composition must not run when OnboardingSecret wrapper form disagrees")
    }
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides {
            members: None,
            admit_composition: Some(unreachable_acceptance),
        },
    );
    let params = build_install_stage_call_params(Default::default());
    let payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
                        secret_material: Some(custom_single_use_wrapper(32_usize, 0xB2_u8)),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    // Act
    let result = block_on_future(call_install_stage(&deps, params, payload));

    // Assert
    let expected = InstallStageError::receipt_form_refusal(InstallStageReceiptFormRefusalParams {
        expected_slot: InstallStageInputSlot::OnboardingSecret,
        operation: Some(InstallOperationKind::CleanInstall),
        checkpoint: None,
        unconsumed_inputs: unconsumed_with_fill(32_usize, 0xB2_u8),
    });
    let err = result.expect_err("mismatched SingleUseWrapper form must be refused");
    assert_eq!(err, expected);
    assert_eq!(
        err.into_unconsumed_inputs(),
        unconsumed_with_fill(32_usize, 0xB2_u8)
    );
    assert_eq!(port.invocation_count(), 0_usize);
} // call_refuses_onboarding_secret_wrapper_form_mismatch_ahead_of_acceptance

/// Covers: SI-01@v3, SI-02@v3, SI-03@v3, SI-04@v3, SI-05@v3, SI-06@v3, SI-07@v3, SI-08@v3, SI-09@v3, SI-10@v3, SI-11@v3, SI-12@v3, SI-13@v3, SI-14@v3, SI-15@v3, SI-16@v3, SI-17@v3, SI-18@v3, SI-19@v3, SI-20@v3, IC-01@v3, IC-02@v3, IC-03@v3, IC-04@v3, IC-05@v3, IC-06@v3, IC-07@v3, IC-08@v3, BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSED@v3
/// Contract: call_install_stage projects Fresh inputs into InstallStageInputForms, refuses when deps.admit_composition returns Err(refusal) without invoking member.port.invoke, maps every one of the 31 InstallStageCompositionRefusal variants to its exact expected_slot, and returns unconsumed single-use inputs intact by move.
/// Arrange: registered Coordinator, a Fresh payload failing real admit_install_stage_composition on RedirectConsentConflict with a 0xC3 onboarding secret, plus a table of all 31 InstallStageCompositionRefusal variants paired with their expected InstallStageInputSlot.
/// Act: invoke call_install_stage on the unadmitted Fresh payload and evaluate refusal_to_expected_slot across all 31 variants.
/// Assert: call_install_stage returns exact ReceiptFormRefusal on RedirectConfig with constant-time-equal 0xC3 secret recovery and zero port invocations, and all 31 refusal variants map to their declared InstallStageInputSlot.
#[test]
fn call_refuses_on_receipt_acceptance_failure_and_maps_all_refusal_variants() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_call_params(Default::default());
    // Default build_install_stage_input omits PackageManagerRedirect in consent while requesting AcceptedWithBackup.
    let unadmitted_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(
            build_install_stage_input(InstallStageInputOverrides {
                onboarding_secret: Some(Some(build_onboarding_secret_input(
                    OnboardingSecretInputOverrides {
                        secret_material: Some(custom_single_use_wrapper(64_usize, 0xC3_u8)),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    let all_refusal_mappings: Vec<(InstallStageCompositionRefusal, InstallStageInputSlot)> = vec![
        (
            InstallStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot: InstallStageInputSlot::UpdateManifest,
                descriptor_slot: InstallStageInputSlot::PlatformContext,
            },
            InstallStageInputSlot::UpdateManifest,
        ),
        (
            InstallStageCompositionRefusal::InputSlotNotDeclared {
                slot: InstallStageInputSlot::RepairRequest,
            },
            InstallStageInputSlot::RepairRequest,
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredInputSlot {
                operation: InstallOperationKind::CleanInstall,
                slot: InstallStageInputSlot::StoreRootLayout,
            },
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            InstallStageCompositionRefusal::UnexpectedInputSlot {
                operation: InstallOperationKind::Repair,
                slot: InstallStageInputSlot::UninstallRequest,
            },
            InstallStageInputSlot::UninstallRequest,
        ),
        (
            InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret,
            InstallStageInputSlot::OnboardingSecret,
        ),
        (
            InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem {
                missing_consent_item: InstallConsentItem::CustodyUserPresence,
            },
            InstallStageInputSlot::OnboardingSecret,
        ),
        (
            InstallStageCompositionRefusal::ArtifactPlatformMismatch {
                expected_operating_system: TargetOperatingSystem::Linux,
                actual_operating_system: TargetOperatingSystem::MacOs,
                expected_architecture: TargetCpuArchitecture::X86_64,
                actual_architecture: TargetCpuArchitecture::Aarch64,
            },
            InstallStageInputSlot::ArtifactBundle,
        ),
        (
            InstallStageCompositionRefusal::ArtifactVerifierMismatch {
                expected_verifier: ArtifactSignatureScheme::Sigstore,
                actual_verifier: ArtifactSignatureScheme::Authenticode,
            },
            InstallStageInputSlot::ArtifactBundle,
        ),
        (
            InstallStageCompositionRefusal::UpdateArtifactVerifierMismatch {
                platform_verifier: ArtifactSignatureScheme::Sigstore,
                update_verifier: ArtifactSignatureScheme::AppleNotarization,
            },
            InstallStageInputSlot::UpdateManifest,
        ),
        (
            InstallStageCompositionRefusal::StoreRootAssignmentIncomplete {
                missing_root: InstallStoreRootKind::PlaintextCas,
            },
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            InstallStageCompositionRefusal::CoincidentStoreRoots {
                first_root: InstallStoreRootKind::Configuration,
                second_root: InstallStoreRootKind::PlaintextCas,
                shared_partition: InstallStoreRootKind::Configuration,
            },
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot,
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
                service_facility: ServiceFacilityKind::SystemdUser,
                offending_scope: StorePermissionScope::ServicePrincipalScoped,
            },
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            InstallStageCompositionRefusal::ConsentOperatingModeMismatch {
                plan_mode: InstallOperatingMode::FullNetworked,
                consent_mode: InstallOperatingMode::CacheOnly,
            },
            InstallStageInputSlot::ConsentRecord,
        ),
        (
            InstallStageCompositionRefusal::RedirectConsentConflict {
                redirect_decision: RedirectConsentDecision::Accepted,
                consent_decision: None,
            },
            InstallStageInputSlot::RedirectConfig,
        ),
        (
            InstallStageCompositionRefusal::RedirectMutationRequiresCompensableFinality {
                operation: InstallOperationKind::Repair,
                finality_mode: InstallStageFinalityMode::Resumable,
            },
            InstallStageInputSlot::RedirectConfig,
        ),
        (
            InstallStageCompositionRefusal::RepairControlSurfaceMismatch {
                plan_surface: InstallControlSurface::Cli,
                invoking_surface: InstallControlSurface::DaemonIpc,
            },
            InstallStageInputSlot::RepairRequest,
        ),
        (
            InstallStageCompositionRefusal::UninstallExplicitRemovalConfirmationRequired {
                policy: UninstallPreservationPolicy::ExplicitRemoveAllUserState,
            },
            InstallStageInputSlot::UninstallRequest,
        ),
        (
            InstallStageCompositionRefusal::UnexpectedExplicitRemovalConfirmationForDefaultUninstall,
            InstallStageInputSlot::UninstallRequest,
        ),
        (
            InstallStageCompositionRefusal::CollaboratorSetMismatch {
                declared_families: BTreeSet::new(),
                wired_families: BTreeSet::new(),
            },
            InstallStageInputSlot::CompositionPlan,
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredInnerFamily {
                operation: InstallOperationKind::CleanInstall,
                inner_family: InstallStageInnerFamilyKind::Custody,
            },
            InstallStageInputSlot::CompositionPlan,
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredSlotRelation {
                operation: InstallOperationKind::CleanInstall,
                relation: InstallStageSlotRelation::CompositionMatchesReleaseCompatibilitySet,
            },
            InstallStageInputSlot::CompositionPlan,
        ),
        (
            InstallStageCompositionRefusal::OperationNotAdmitted {
                member_id: InstallStageIdentifier::Coordinator,
                operation: InstallOperationKind::Repair,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::FinalityModeMismatch {
                declaration_finality: InstallStageFinalityMode::Compensable,
                plan_finality: InstallStageFinalityMode::Resumable,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::DisallowedPrimaryExecutionScope {
                idempotency_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation: InstallOperationKind::Repair,
                finality_mode: InstallStageFinalityMode::Resumable,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation: InstallOperationKind::CleanInstall,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::CompensableSagaWiringMissing {
                operation: InstallOperationKind::CleanInstall,
                finalizer_wired: false,
                compensation_wired: true,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::UnexpectedSagaWiringForResumableStage {
                operation: InstallOperationKind::Repair,
                finalizer_wired: true,
                compensation_wired: false,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredCheckpoint {
                operation: InstallOperationKind::CleanInstall,
                checkpoint: InstallCheckpointKind::HealthVerified,
            },
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageCompositionRefusal::OutputSlotNotDeclared {
                operation: InstallOperationKind::CleanInstall,
                slot: InstallStageOutputSlot::HealthReport,
            },
            InstallStageInputSlot::PlatformContext,
        ),
    ];

    // Act
    let result = block_on_future(call_install_stage(&deps, params, unadmitted_payload));

    // Assert
    let expected = InstallStageError::receipt_form_refusal(InstallStageReceiptFormRefusalParams {
        expected_slot: InstallStageInputSlot::RedirectConfig,
        operation: Some(InstallOperationKind::CleanInstall),
        checkpoint: None,
        unconsumed_inputs: unconsumed_with_fill(64_usize, 0xC3_u8),
    });
    let err = result.expect_err("unadmitted Fresh payload must fail with ReceiptFormRefusal");
    assert_eq!(err, expected);
    assert_eq!(
        err.into_unconsumed_inputs(),
        unconsumed_with_fill(64_usize, 0xC3_u8)
    );
    assert_eq!(port.invocation_count(), 0_usize);
    assert_eq!(all_refusal_mappings.len(), 31_usize);
    for (refusal, expected_slot) in all_refusal_mappings {
        assert_eq!(refusal_to_expected_slot(&refusal), expected_slot);
    }
} // call_refuses_on_receipt_acceptance_failure_and_maps_all_refusal_variants
