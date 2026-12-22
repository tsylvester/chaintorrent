//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for the six public multi-use receipt output records and [`InstallStageOutput`] (zero closed-enum builders, zero `port_substitute`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, SettlementOutcomeEnvelope,
    SettlementOutcomeRecordVersion, build_fencing_token, build_settlement_outcome_envelope,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, build_compatibility_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, PqKeyCommitment, build_did_document_anchor, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{MerkleRoot, build_merkle_root};

use crate::declaration::{
    ConfigurableEndpointRole, HealthReportFormDescriptor, InstallCheckpointKind,
    InstallCompositionFormDescriptor, InstallControlSurface, InstallOperatingMode,
    InstallOperationKind, InstallStageCrashRepetitionBehavior, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStoreRootKind,
    MIN_CONFIG_SCHEMA_VERSION, OnboardingEntrySurface, PlatformTargetFormDescriptor,
    RedirectFormDescriptor, RedirectScopeKind, ServiceLifecycleAction,
    StoreRootLayoutFormDescriptor, SupportedPackageManager, SwarmClientProvisioningMode,
    UninstallPreservationPolicy, UpdateSchemaTransitionKind, build_health_report_form_descriptor,
    build_install_composition_form_descriptor, build_platform_target_form_descriptor,
    build_store_root_layout_form_descriptor,
};

use super::interface_outputs::{
    CheckpointLedgerReceiptOutput, CompositionStatementReceiptOutput, HealthReportOutput,
    InstallReceiptOutput, InstallStageOutput, RedirectBackupReceiptOutput,
    StoreMigrationReceiptOutput,
};

const DEFAULT_PROBED_AT_UNIX_MILLIS: u64 = 1_740_000_000_500_u64;
const DEFAULT_PROBE_ELAPSED_MILLIS: u64 = 120_u64;

/// Optional field overrides for [`build_install_receipt_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallReceiptOutputOverrides {
    /// Optional replacement member identifier.
    pub member_id: Option<InstallStageIdentifier>,
    /// Optional replacement installation operation.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement onboarding entry surface.
    pub entry_surface: Option<OnboardingEntrySurface>,
    /// Optional replacement control surface.
    pub control_surface: Option<InstallControlSurface>,
    /// Optional replacement installation operating mode.
    pub operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement validated platform target descriptor.
    pub platform: Option<PlatformTargetFormDescriptor>,
    /// Optional replacement existing-user-state preservation flag.
    pub preserves_existing_user_state: Option<bool>,
    /// Optional replacement active configuration schema version.
    pub config_schema_version: Option<u32>,
    /// Optional replacement schema transition (`Some(None)` clears, `Some(Some(v))` sets).
    pub update_schema_transition: Option<Option<UpdateSchemaTransitionKind>>,
    /// Optional replacement uninstall preservation policy (`Some(None)` clears, `Some(Some(v))` sets).
    pub uninstall_policy: Option<Option<UninstallPreservationPolicy>>,
    /// Optional replacement chronological daemon service actions applied.
    pub service_actions_applied: Option<Vec<ServiceLifecycleAction>>,
    /// Optional replacement authenticated artifact Merkle root (`Some(None)` clears, `Some(Some(v))` sets).
    pub authenticated_artifact_root: Option<Option<MerkleRoot>>,
    /// Optional replacement public PQ identity anchor (`Some(None)` clears, `Some(Some(v))` sets).
    pub identity_anchor_commitment: Option<Option<PqKeyCommitment>>,
    /// Optional replacement public DID document anchor (`Some(None)` clears, `Some(Some(v))` sets).
    pub did_document_anchor: Option<Option<DidDocumentAnchor>>,
}

/// Builds a valid secret-free [`InstallReceiptOutput`] for a clean `FullNetworked` install.
#[must_use]
pub fn build_install_receipt_output(
    overrides: InstallReceiptOutputOverrides,
) -> InstallReceiptOutput {
    InstallReceiptOutput {
        member_id: overrides
            .member_id
            .unwrap_or(InstallStageIdentifier::Coordinator),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        entry_surface: overrides
            .entry_surface
            .unwrap_or(OnboardingEntrySurface::VsCodeExtension),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        platform: overrides
            .platform
            .unwrap_or_else(|| build_platform_target_form_descriptor(Default::default())),
        preserves_existing_user_state: overrides.preserves_existing_user_state.unwrap_or(false),
        config_schema_version: overrides
            .config_schema_version
            .unwrap_or(MIN_CONFIG_SCHEMA_VERSION),
        update_schema_transition: overrides.update_schema_transition.unwrap_or(None),
        uninstall_policy: overrides.uninstall_policy.unwrap_or(None),
        service_actions_applied: overrides.service_actions_applied.unwrap_or_else(|| {
            vec![
                ServiceLifecycleAction::Install,
                ServiceLifecycleAction::Enable,
                ServiceLifecycleAction::Start,
            ]
        }),
        authenticated_artifact_root: overrides
            .authenticated_artifact_root
            .unwrap_or_else(|| Some(build_merkle_root(Default::default()))),
        identity_anchor_commitment: overrides
            .identity_anchor_commitment
            .unwrap_or_else(|| Some(build_pq_key_commitment(Default::default()))),
        did_document_anchor: overrides
            .did_document_anchor
            .unwrap_or_else(|| Some(build_did_document_anchor(Default::default()))),
    }
}

/// Optional field overrides for [`build_store_migration_receipt_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StoreMigrationReceiptOutputOverrides {
    /// Optional replacement six-store-root layout descriptor.
    pub layout: Option<StoreRootLayoutFormDescriptor>,
    /// Optional replacement IPC isolation flag.
    pub ipc_isolated_from_store_roots: Option<bool>,
    /// Optional replacement installation operation.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement set of provisioned or migrated store roots.
    pub provisioned_or_migrated_roots: Option<BTreeSet<InstallStoreRootKind>>,
    /// Optional replacement existing user-data preservation flag.
    pub existing_user_data_preserved: Option<bool>,
}

/// Builds a valid [`StoreMigrationReceiptOutput`] provisioning all six isolated store roots.
#[must_use]
pub fn build_store_migration_receipt_output(
    overrides: StoreMigrationReceiptOutputOverrides,
) -> StoreMigrationReceiptOutput {
    StoreMigrationReceiptOutput {
        layout: overrides
            .layout
            .unwrap_or_else(|| build_store_root_layout_form_descriptor(Default::default())),
        ipc_isolated_from_store_roots: overrides.ipc_isolated_from_store_roots.unwrap_or(true),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        provisioned_or_migrated_roots: overrides
            .provisioned_or_migrated_roots
            .unwrap_or_else(|| InstallStoreRootKind::ALL.into_iter().collect()),
        existing_user_data_preserved: overrides.existing_user_data_preserved.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_redirect_backup_receipt_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RedirectBackupReceiptOutputOverrides {
    /// Optional replacement redirect form (`Some(None)` clears, `Some(Some(v))` sets).
    pub redirect_form: Option<Option<RedirectFormDescriptor>>,
    /// Optional replacement mandatory pre-change backup flag.
    pub backup_snapshot_required: Option<bool>,
    /// Optional replacement authenticated pre-change snapshot Merkle root.
    pub backup_snapshot_root: Option<MerkleRoot>,
    /// Optional replacement prior configuration restoration flag.
    pub restored_prior_configuration: Option<bool>,
}

/// Builds a valid [`RedirectBackupReceiptOutput`] for an accepted user-scoped `Npm` redirect with backup.
#[must_use]
pub fn build_redirect_backup_receipt_output(
    overrides: RedirectBackupReceiptOutputOverrides,
) -> RedirectBackupReceiptOutput {
    RedirectBackupReceiptOutput {
        redirect_form: overrides.redirect_form.unwrap_or(Some(
            RedirectFormDescriptor::AcceptedWithBackup {
                package_manager: SupportedPackageManager::Npm,
                scope: RedirectScopeKind::User,
            },
        )),
        backup_snapshot_required: overrides.backup_snapshot_required.unwrap_or(true),
        backup_snapshot_root: overrides
            .backup_snapshot_root
            .unwrap_or_else(|| build_merkle_root(Default::default())),
        restored_prior_configuration: overrides.restored_prior_configuration.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_composition_statement_receipt_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompositionStatementReceiptOutputOverrides {
    /// Optional replacement composition form descriptor.
    pub form: Option<InstallCompositionFormDescriptor>,
    /// Optional replacement admitted compatibility statement product.
    pub admitted_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement configured replaceable endpoint roles.
    pub configured_endpoints: Option<BTreeSet<ConfigurableEndpointRole>>,
    /// Optional replacement swarm client provisioning mode.
    pub swarm_provisioning: Option<SwarmClientProvisioningMode>,
}

/// Builds a valid pure post-quantum [`CompositionStatementReceiptOutput`] with owned default swarm provisioning.
#[must_use]
pub fn build_composition_statement_receipt_output(
    overrides: CompositionStatementReceiptOutputOverrides,
) -> CompositionStatementReceiptOutput {
    CompositionStatementReceiptOutput {
        form: overrides
            .form
            .unwrap_or_else(|| build_install_composition_form_descriptor(Default::default())),
        admitted_statement: overrides
            .admitted_statement
            .unwrap_or_else(|| build_compatibility_statement_product(Default::default())),
        configured_endpoints: overrides
            .configured_endpoints
            .unwrap_or_else(|| ConfigurableEndpointRole::ALL.into_iter().collect()),
        swarm_provisioning: overrides
            .swarm_provisioning
            .unwrap_or(SwarmClientProvisioningMode::OwnedDefault),
    }
}

/// Optional field overrides for [`build_health_report_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HealthReportOutputOverrides {
    /// Optional replacement active-probe health report form descriptor.
    pub form: Option<HealthReportFormDescriptor>,
    /// Optional replacement probe completion timestamp in Unix milliseconds.
    pub probed_at_unix_millis: Option<u64>,
    /// Optional replacement elapsed active probe duration in milliseconds.
    pub probe_elapsed_millis: Option<u64>,
    /// Optional replacement set of actively probed inner families.
    pub probed_families: Option<BTreeSet<InstallStageInnerFamilyKind>>,
}

/// Builds a valid [`HealthReportOutput`] reporting `Ready` via `ActiveEndToEndProbe`.
#[must_use]
pub fn build_health_report_output(overrides: HealthReportOutputOverrides) -> HealthReportOutput {
    HealthReportOutput {
        form: overrides
            .form
            .unwrap_or_else(|| build_health_report_form_descriptor(Default::default())),
        probed_at_unix_millis: overrides
            .probed_at_unix_millis
            .unwrap_or(DEFAULT_PROBED_AT_UNIX_MILLIS),
        probe_elapsed_millis: overrides
            .probe_elapsed_millis
            .unwrap_or(DEFAULT_PROBE_ELAPSED_MILLIS),
        probed_families: overrides.probed_families.unwrap_or_else(|| {
            let mut families = BTreeSet::new();
            families.insert(InstallStageInnerFamilyKind::Ipc);
            families.insert(InstallStageInnerFamilyKind::Lifecycle);
            families.insert(InstallStageInnerFamilyKind::Cas);
            families.insert(InstallStageInnerFamilyKind::Custody);
            families
        }),
    }
}

/// Optional field overrides for [`build_checkpoint_ledger_receipt_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointLedgerReceiptOutputOverrides {
    /// Optional replacement executed operation kind.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement stage finality mode.
    pub finality_mode: Option<InstallStageFinalityMode>,
    /// Optional replacement crash-repetition recovery classification.
    pub crash_repetition: Option<InstallStageCrashRepetitionBehavior>,
    /// Optional replacement settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement non-repeating chronological checkpoint sequence.
    pub completed_checkpoints: Option<Vec<InstallCheckpointKind>>,
    /// Optional replacement authoritative fencing token.
    pub authoritative_fencing_token: Option<FencingToken>,
    /// Optional replacement additive-versioned data-only settlement outcome envelope.
    pub settlement_outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`CheckpointLedgerReceiptOutput`] recording all nine checkpoints for `CleanInstall`.
#[must_use]
pub fn build_checkpoint_ledger_receipt_output(
    overrides: CheckpointLedgerReceiptOutputOverrides,
) -> CheckpointLedgerReceiptOutput {
    CheckpointLedgerReceiptOutput {
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(InstallStageFinalityMode::Compensable),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        completed_checkpoints: overrides
            .completed_checkpoints
            .unwrap_or_else(|| InstallCheckpointKind::ALL.to_vec()),
        authoritative_fencing_token: overrides
            .authoritative_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settlement_outcome_envelope: overrides
            .settlement_outcome_envelope
            .unwrap_or_else(|| build_settlement_outcome_envelope(Default::default())),
    }
}

/// Optional field overrides for [`build_install_stage_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallStageOutputOverrides {
    /// Optional replacement mandatory installation receipt.
    pub install_receipt: Option<InstallReceiptOutput>,
    /// Optional replacement store migration receipt (`Some(None)` clears, `Some(Some(v))` sets).
    pub store_migration_receipt: Option<Option<StoreMigrationReceiptOutput>>,
    /// Optional replacement redirect backup receipt (`Some(None)` clears, `Some(Some(v))` sets).
    pub redirect_backup_receipt: Option<Option<RedirectBackupReceiptOutput>>,
    /// Optional replacement composition statement receipt (`Some(None)` clears, `Some(Some(v))` sets).
    pub composition_statement_receipt: Option<Option<CompositionStatementReceiptOutput>>,
    /// Optional replacement active health report (`Some(None)` clears, `Some(Some(v))` sets).
    pub health_report: Option<Option<HealthReportOutput>>,
    /// Optional replacement mandatory checkpoint ledger receipt.
    pub checkpoint_ledger_receipt: Option<CheckpointLedgerReceiptOutput>,
}

/// Builds a valid secret-free [`InstallStageOutput`] populated for a completed `Ready` clean install.
#[must_use]
pub fn build_install_stage_output(overrides: InstallStageOutputOverrides) -> InstallStageOutput {
    InstallStageOutput {
        install_receipt: overrides
            .install_receipt
            .unwrap_or_else(|| build_install_receipt_output(Default::default())),
        store_migration_receipt: overrides
            .store_migration_receipt
            .unwrap_or_else(|| Some(build_store_migration_receipt_output(Default::default()))),
        redirect_backup_receipt: overrides
            .redirect_backup_receipt
            .unwrap_or_else(|| Some(build_redirect_backup_receipt_output(Default::default()))),
        composition_statement_receipt: overrides.composition_statement_receipt.unwrap_or_else(
            || {
                Some(build_composition_statement_receipt_output(
                    Default::default(),
                ))
            },
        ),
        health_report: overrides
            .health_report
            .unwrap_or_else(|| Some(build_health_report_output(Default::default()))),
        checkpoint_ledger_receipt: overrides
            .checkpoint_ledger_receipt
            .unwrap_or_else(|| build_checkpoint_ledger_receipt_output(Default::default())),
    }
}
