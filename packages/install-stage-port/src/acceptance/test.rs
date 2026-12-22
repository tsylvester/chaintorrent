//! Unit tests for closed-set canonical `Ord` ordering, slot-form projections, function-mock conformance, and default CleanInstall admission in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    InstallStageFinalityMode, InstallStageIdentifier, InstallStageInputSlot,
    InstallStageOutputSlot, OnboardingEntrySurface, RedirectFormDescriptor, TargetCpuArchitecture,
    build_health_report_form_descriptor, build_install_composition_form_descriptor,
    build_install_consent_form_descriptor, build_install_stage_member_declaration,
    build_onboarding_secret_form_descriptor, build_platform_target_form_descriptor,
    build_repair_form_descriptor, build_update_form_descriptor,
};

use super::{
    AdmitInstallStageCompositionFn, ArtifactBundleFormDescriptor,
    ArtifactBundleFormDescriptorOverrides, CheckpointLedgerReceiptFormDescriptor,
    CheckpointLedgerReceiptFormDescriptorOverrides, InstallReceiptFormDescriptor,
    InstallReceiptFormDescriptorOverrides, InstallStageAcceptancePlanParams,
    InstallStageAcceptancePlanParamsOverrides, InstallStageFinalityOrderingContext,
    InstallStageFinalityOrderingContextOverrides, InstallStageInputForms,
    InstallStageInputFormsOverrides, InstallStageInputSlotForm, InstallStageOutputForms,
    InstallStageOutputFormsOverrides, InstallStageOutputSlotForm,
    RedirectBackupReceiptFormDescriptor, RedirectBackupReceiptFormDescriptorOverrides,
    StoreMigrationReceiptFormDescriptor, StoreMigrationReceiptFormDescriptorOverrides,
    StoreRootIsolationFormDescriptor, StoreRootIsolationFormDescriptorOverrides,
    UninstallRequestFormDescriptor, UninstallRequestFormDescriptorOverrides,
    admit_install_stage_composition, build_artifact_bundle_form_descriptor,
    build_checkpoint_ledger_receipt_form_descriptor, build_install_receipt_form_descriptor,
    build_install_stage_acceptance_plan_params, build_install_stage_finality_ordering_context,
    build_install_stage_input_forms, build_install_stage_output_forms,
    build_redirect_backup_receipt_form_descriptor, build_store_migration_receipt_form_descriptor,
    build_store_root_isolation_form_descriptor, build_uninstall_request_form_descriptor,
    mock_admit_install_stage_composition,
};

/// Covers: SI-01, SI-02, SI-03, SI-05, SI-07, SI-10, SI-11, SI-13, SI-16, SI-17, SI-18, IC-01, IC-05, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks InstallStageInputSlotForm and InstallStageOutputSlotForm strictly in ascending slot order and orders every owned struct deterministically across single-field differences.
/// Arrange: all ten InstallStageInputSlotForm variants, all six InstallStageOutputSlotForm variants, and ordered pairs for every owned struct.
/// Act: insert enum variants into BTreeSets, compare slot projections, and compare every owned struct pair via Ord::cmp.
/// Assert: BTreeSet iteration order matches ascending InstallStageInputSlot / InstallStageOutputSlot order and every struct pair orders strictly ascending.
#[test]
fn closed_set_order_ranks_slot_forms_and_owned_structs_deterministically() {
    // Arrange
    let input_forms_vec = vec![
        InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
            Default::default(),
        )),
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            Default::default(),
        )),
        InstallStageInputSlotForm::StoreRootLayout(build_store_root_isolation_form_descriptor(
            Default::default(),
        )),
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            Default::default(),
        )),
        InstallStageInputSlotForm::RedirectConfig(RedirectFormDescriptor::DeclinedNoMutation),
        InstallStageInputSlotForm::CompositionPlan(build_install_composition_form_descriptor(
            Default::default(),
        )),
        InstallStageInputSlotForm::OnboardingSecret(build_onboarding_secret_form_descriptor(
            Default::default(),
        )),
        InstallStageInputSlotForm::UpdateManifest(build_update_form_descriptor(Default::default())),
        InstallStageInputSlotForm::RepairRequest(build_repair_form_descriptor(Default::default())),
        InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
            Default::default(),
        )),
    ];
    let output_forms_vec = vec![
        InstallStageOutputSlotForm::InstallReceipt(build_install_receipt_form_descriptor(
            Default::default(),
        )),
        InstallStageOutputSlotForm::StoreMigrationReceipt(
            build_store_migration_receipt_form_descriptor(Default::default()),
        ),
        InstallStageOutputSlotForm::RedirectBackupReceipt(
            build_redirect_backup_receipt_form_descriptor(Default::default()),
        ),
        InstallStageOutputSlotForm::CompositionStatementReceipt(
            build_install_composition_form_descriptor(Default::default()),
        ),
        InstallStageOutputSlotForm::HealthReport(build_health_report_form_descriptor(
            Default::default(),
        )),
        InstallStageOutputSlotForm::CheckpointLedgerReceipt(
            build_checkpoint_ledger_receipt_form_descriptor(Default::default()),
        ),
    ];

    let artifact_lo: ArtifactBundleFormDescriptor =
        build_artifact_bundle_form_descriptor(ArtifactBundleFormDescriptorOverrides {
            architecture: Some(TargetCpuArchitecture::X86_64),
            ..Default::default()
        });
    let artifact_hi =
        build_artifact_bundle_form_descriptor(ArtifactBundleFormDescriptorOverrides {
            architecture: Some(TargetCpuArchitecture::Aarch64),
            ..Default::default()
        });
    let isolation_lo: StoreRootIsolationFormDescriptor =
        build_store_root_isolation_form_descriptor(StoreRootIsolationFormDescriptorOverrides {
            ipc_isolated_from_store_roots: Some(false),
            ..Default::default()
        });
    let isolation_hi = build_store_root_isolation_form_descriptor(Default::default());
    let uninstall_lo: UninstallRequestFormDescriptor =
        build_uninstall_request_form_descriptor(Default::default());
    let uninstall_hi =
        build_uninstall_request_form_descriptor(UninstallRequestFormDescriptorOverrides {
            explicit_removal_confirmed: Some(true),
            ..Default::default()
        });
    let receipt_lo: InstallReceiptFormDescriptor =
        build_install_receipt_form_descriptor(InstallReceiptFormDescriptorOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            ..Default::default()
        });
    let receipt_hi = build_install_receipt_form_descriptor(InstallReceiptFormDescriptorOverrides {
        entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
        ..Default::default()
    });
    let migration_lo: StoreMigrationReceiptFormDescriptor =
        build_store_migration_receipt_form_descriptor(
            StoreMigrationReceiptFormDescriptorOverrides {
                ipc_isolated_from_store_roots: Some(false),
                ..Default::default()
            },
        );
    let migration_hi = build_store_migration_receipt_form_descriptor(Default::default());
    let redirect_lo: RedirectBackupReceiptFormDescriptor =
        build_redirect_backup_receipt_form_descriptor(
            RedirectBackupReceiptFormDescriptorOverrides {
                redirect_form: Some(None),
                ..Default::default()
            },
        );
    let redirect_hi = build_redirect_backup_receipt_form_descriptor(Default::default());
    let ledger_lo: CheckpointLedgerReceiptFormDescriptor =
        build_checkpoint_ledger_receipt_form_descriptor(
            CheckpointLedgerReceiptFormDescriptorOverrides {
                finality_mode: Some(InstallStageFinalityMode::Compensable),
                ..Default::default()
            },
        );
    let ledger_hi = build_checkpoint_ledger_receipt_form_descriptor(
        CheckpointLedgerReceiptFormDescriptorOverrides {
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            ..Default::default()
        },
    );
    let finality_lo: InstallStageFinalityOrderingContext =
        build_install_stage_finality_ordering_context(
            InstallStageFinalityOrderingContextOverrides {
                compensation_wired_in_plan: Some(false),
                ..Default::default()
            },
        );
    let finality_hi = build_install_stage_finality_ordering_context(Default::default());
    let plan_lo: InstallStageAcceptancePlanParams =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            finality_ordering: Some(finality_lo),
            ..Default::default()
        });
    let plan_hi = build_install_stage_acceptance_plan_params(Default::default());
    let inputs_lo: InstallStageInputForms =
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(BTreeMap::new()),
        });
    let inputs_hi = build_install_stage_input_forms(Default::default());
    let outputs_lo: InstallStageOutputForms =
        build_install_stage_output_forms(InstallStageOutputFormsOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            ..Default::default()
        });
    let outputs_hi = build_install_stage_output_forms(Default::default());

    // Act
    let ordered_inputs: Vec<InstallStageInputSlotForm> = input_forms_vec
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_outputs: Vec<InstallStageOutputSlotForm> = output_forms_vec
        .iter()
        .rev()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let input_slots: Vec<InstallStageInputSlot> = ordered_inputs
        .iter()
        .map(InstallStageInputSlotForm::input_slot)
        .collect();
    let output_slots: Vec<InstallStageOutputSlot> = ordered_outputs
        .iter()
        .map(InstallStageOutputSlotForm::output_slot)
        .collect();

    // Assert
    assert_eq!(ordered_inputs, input_forms_vec);
    assert_eq!(ordered_outputs, output_forms_vec);
    assert_eq!(input_slots, InstallStageInputSlot::ALL.to_vec());
    assert_eq!(output_slots, InstallStageOutputSlot::ALL.to_vec());
    assert!(artifact_lo < artifact_hi);
    assert!(isolation_lo < isolation_hi);
    assert!(uninstall_lo < uninstall_hi);
    assert!(receipt_lo < receipt_hi);
    assert!(migration_lo < migration_hi);
    assert!(redirect_lo < redirect_hi);
    assert!(ledger_lo < ledger_hi);
    assert!(finality_lo < finality_hi);
    assert!(plan_lo < plan_hi);
    assert!(inputs_lo < inputs_hi);
    assert!(outputs_lo < outputs_hi);
    assert!(
        InstallStageInputSlotForm::ArtifactBundle(artifact_lo)
            < InstallStageInputSlotForm::ArtifactBundle(artifact_hi)
    );
    assert!(
        InstallStageOutputSlotForm::RedirectBackupReceipt(redirect_lo)
            < InstallStageOutputSlotForm::RedirectBackupReceipt(redirect_hi)
    );
} // closed_set_order_ranks_slot_forms_and_owned_structs_deterministically

/// Covers: IC-05, BRANCH-INPUT-SLOT-FORM-PROJECTION
/// Contract: InstallStageInputSlotForm::input_slot maps every one of the ten closed variants to its exact InstallStageInputSlot.
/// Arrange: table of all ten InstallStageInputSlotForm variants paired with their expected InstallStageInputSlot.
/// Act: invoke input_slot() on every variant.
/// Assert: each variant maps to its exact matching InstallStageInputSlot.
#[test]
fn input_slot_form_projects_every_variant_onto_matching_input_slot() {
    // Arrange
    let cases = [
        (
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::PlatformContext,
        ),
        (
            InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::ArtifactBundle,
        ),
        (
            InstallStageInputSlotForm::StoreRootLayout(build_store_root_isolation_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::ConsentRecord,
        ),
        (
            InstallStageInputSlotForm::RedirectConfig(RedirectFormDescriptor::DeclinedNoMutation),
            InstallStageInputSlot::RedirectConfig,
        ),
        (
            InstallStageInputSlotForm::CompositionPlan(build_install_composition_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::CompositionPlan,
        ),
        (
            InstallStageInputSlotForm::OnboardingSecret(build_onboarding_secret_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::OnboardingSecret,
        ),
        (
            InstallStageInputSlotForm::UpdateManifest(build_update_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::UpdateManifest,
        ),
        (
            InstallStageInputSlotForm::RepairRequest(build_repair_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::RepairRequest,
        ),
        (
            InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
                Default::default(),
            )),
            InstallStageInputSlot::UninstallRequest,
        ),
    ];

    // Act
    let actual: Vec<(InstallStageInputSlot, InstallStageInputSlot)> = cases
        .iter()
        .map(|(form, expected)| (form.input_slot(), *expected))
        .collect();

    // Assert
    assert_eq!(actual.len(), InstallStageInputSlot::ALL.len());
    for (got, expected) in actual {
        assert_eq!(got, expected);
    }
} // input_slot_form_projects_every_variant_onto_matching_input_slot

/// Covers: SI-11, IC-04, IC-05, BRANCH-OUTPUT-SLOT-FORM-PROJECTIONS
/// Contract: InstallStageOutputSlotForm::output_slot maps every variant to its exact InstallStageOutputSlot and custody_mode maps every variant to OutputSlotCustodyMode::PublicMultiUse.
/// Arrange: table of all six InstallStageOutputSlotForm variants paired with their expected InstallStageOutputSlot.
/// Act: invoke output_slot() and custody_mode() on every variant.
/// Assert: each variant projects to its exact InstallStageOutputSlot and PublicMultiUse custody mode.
#[test]
fn output_slot_form_projects_matching_output_slot_and_public_multi_use_custody() {
    // Arrange
    let cases = [
        (
            InstallStageOutputSlotForm::InstallReceipt(build_install_receipt_form_descriptor(
                Default::default(),
            )),
            InstallStageOutputSlot::InstallReceipt,
        ),
        (
            InstallStageOutputSlotForm::StoreMigrationReceipt(
                build_store_migration_receipt_form_descriptor(Default::default()),
            ),
            InstallStageOutputSlot::StoreMigrationReceipt,
        ),
        (
            InstallStageOutputSlotForm::RedirectBackupReceipt(
                build_redirect_backup_receipt_form_descriptor(Default::default()),
            ),
            InstallStageOutputSlot::RedirectBackupReceipt,
        ),
        (
            InstallStageOutputSlotForm::CompositionStatementReceipt(
                build_install_composition_form_descriptor(Default::default()),
            ),
            InstallStageOutputSlot::CompositionStatementReceipt,
        ),
        (
            InstallStageOutputSlotForm::HealthReport(build_health_report_form_descriptor(
                Default::default(),
            )),
            InstallStageOutputSlot::HealthReport,
        ),
        (
            InstallStageOutputSlotForm::CheckpointLedgerReceipt(
                build_checkpoint_ledger_receipt_form_descriptor(Default::default()),
            ),
            InstallStageOutputSlot::CheckpointLedgerReceipt,
        ),
    ];

    // Act
    let actual: Vec<(
        InstallStageOutputSlot,
        InstallStageOutputSlot,
        OutputSlotCustodyMode,
    )> = cases
        .iter()
        .map(|(form, expected)| (form.output_slot(), *expected, form.custody_mode()))
        .collect();

    // Assert
    assert_eq!(actual.len(), InstallStageOutputSlot::ALL.len());
    for (got_slot, expected_slot, custody) in actual {
        assert_eq!(got_slot, expected_slot);
        assert_eq!(custody, OutputSlotCustodyMode::PublicMultiUse);
    }
} // output_slot_form_projects_matching_output_slot_and_public_multi_use_custody

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-19, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, BRANCH-ACCEPT-ADMITTED
/// Contract: admit_install_stage_composition and mock_admit_install_stage_composition both conform to AdmitInstallStageCompositionFn and produce identical CleanInstall FullNetworked outputs on default fixtures.
/// Arrange: default Coordinator declaration, CleanInstall FullNetworked plan params, and aligned CleanInstall input forms, typed via AdmitInstallStageCompositionFn.
/// Act: invoke both real_fn and mock_fn on identical inputs.
/// Assert: both return identical Ok(InstallStageOutputForms) matching build_install_stage_output_forms(Default::default()).
#[test]
fn admit_clean_install_full_networked_matches_default_output_forms_and_mock() {
    // Arrange
    let real_fn: AdmitInstallStageCompositionFn = admit_install_stage_composition;
    let mock_fn: AdmitInstallStageCompositionFn = mock_admit_install_stage_composition;
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params = build_install_stage_acceptance_plan_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let expected = build_install_stage_output_forms(Default::default());

    // Act
    let admitted = real_fn(&declaration, plan_params.clone(), input_forms.clone())
        .expect("default CleanInstall FullNetworked composition must be admitted");
    let mocked = mock_fn(&declaration, plan_params, input_forms)
        .expect("mock must return default output forms");

    // Assert
    assert_eq!(admitted, expected);
    assert_eq!(mocked, expected);
    assert_eq!(admitted.member_id, InstallStageIdentifier::Coordinator);
    assert_eq!(
        admitted.consumed_single_use_input_slots,
        BTreeSet::from([InstallStageInputSlot::OnboardingSecret])
    );
    assert_eq!(
        admitted.single_use_commit_mode,
        Some(SingleUseCommitMode::DurableStoreCustody)
    );
    assert_eq!(admitted.output_slots.len(), 6);
    assert_eq!(admitted.output_custody_modes.len(), 6);
} // admit_clean_install_full_networked_matches_default_output_forms_and_mock
