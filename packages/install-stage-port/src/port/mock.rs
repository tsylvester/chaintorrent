//! Unified `test-support` exports consolidating all twenty owned-object `<Type>Overrides` structs and `build_<type>` builders for [`super`] (zero closed-enum builders, zero `Default` bounds on generic parameters, zero `port_substitute`, and zero configurable mock factories or call-recording bundles).

pub use super::mock_inputs::{
    ArtifactBundleInputOverrides, CompositionPlanInputOverrides, ConsentRecordInputOverrides,
    InstallStageInputOverrides, InstallStagePortParamsOverrides, InstallStagePortPayloadOverrides,
    OnboardingSecretInputOverrides, PlatformContextInputOverrides, RedirectConfigInputOverrides,
    RepairRequestInputOverrides, StoreRootLayoutInputOverrides, UninstallRequestInputOverrides,
    UpdateManifestInputOverrides, build_artifact_bundle_input, build_composition_plan_input,
    build_consent_record_input, build_install_stage_input, build_install_stage_port_params,
    build_install_stage_port_payload, build_onboarding_secret_input, build_platform_context_input,
    build_redirect_config_input, build_repair_request_input, build_store_root_layout_input,
    build_uninstall_request_input, build_update_manifest_input,
};
pub use super::mock_outputs::{
    CheckpointLedgerReceiptOutputOverrides, CompositionStatementReceiptOutputOverrides,
    HealthReportOutputOverrides, InstallReceiptOutputOverrides, InstallStageOutputOverrides,
    RedirectBackupReceiptOutputOverrides, StoreMigrationReceiptOutputOverrides,
    build_checkpoint_ledger_receipt_output, build_composition_statement_receipt_output,
    build_health_report_output, build_install_receipt_output, build_install_stage_output,
    build_redirect_backup_receipt_output, build_store_migration_receipt_output,
};
