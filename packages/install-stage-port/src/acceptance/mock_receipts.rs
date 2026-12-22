//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for receipt form descriptors in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};

use crate::declaration::{
    InstallCheckpointKind, InstallControlSurface, InstallOperatingMode, InstallOperationKind,
    InstallStageCrashRepetitionBehavior, InstallStageFinalityMode, OnboardingEntrySurface,
    PlatformTargetFormDescriptor, PlatformTargetFormDescriptorOverrides, RedirectFormDescriptor,
    RedirectScopeKind, StoreRootLayoutFormDescriptor, StoreRootLayoutFormDescriptorOverrides,
    SupportedPackageManager, UninstallPreservationPolicy, UpdateSchemaTransitionKind,
    build_platform_target_form_descriptor, build_store_root_layout_form_descriptor,
};

use super::interface::{
    CheckpointLedgerReceiptFormDescriptor, InstallReceiptFormDescriptor,
    RedirectBackupReceiptFormDescriptor, StoreMigrationReceiptFormDescriptor,
};

pub(super) fn default_accepted_redirect_form() -> RedirectFormDescriptor {
    RedirectFormDescriptor::AcceptedWithBackup {
        package_manager: SupportedPackageManager::Npm,
        scope: RedirectScopeKind::User,
    }
}

/// Optional field overrides for [`build_install_receipt_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallReceiptFormDescriptorOverrides {
    /// Optional replacement installation operation kind.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement onboarding entry surface.
    pub entry_surface: Option<OnboardingEntrySurface>,
    /// Optional replacement control surface.
    pub control_surface: Option<InstallControlSurface>,
    /// Optional replacement operating mode.
    pub operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement platform target descriptor.
    pub platform: Option<PlatformTargetFormDescriptor>,
    /// Optional replacement user-state preservation flag.
    pub preserves_existing_user_state: Option<bool>,
    /// Optional replacement `Option<UpdateSchemaTransitionKind>` (`Some(None)` clears; `Some(Some(v))` sets).
    pub update_schema_transition: Option<Option<UpdateSchemaTransitionKind>>,
    /// Optional replacement `Option<UninstallPreservationPolicy>` (`Some(None)` clears; `Some(Some(v))` sets).
    pub uninstall_policy: Option<Option<UninstallPreservationPolicy>>,
}

/// Builds a valid [`InstallReceiptFormDescriptor`] aligned with default `CleanInstall` `FullNetworked` admission.
#[must_use]
pub fn build_install_receipt_form_descriptor(
    overrides: InstallReceiptFormDescriptorOverrides,
) -> InstallReceiptFormDescriptor {
    InstallReceiptFormDescriptor {
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        entry_surface: overrides
            .entry_surface
            .unwrap_or(OnboardingEntrySurface::NpmBootstrap),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        platform: overrides.platform.unwrap_or_else(|| {
            build_platform_target_form_descriptor(PlatformTargetFormDescriptorOverrides::default())
        }),
        preserves_existing_user_state: overrides.preserves_existing_user_state.unwrap_or(false),
        update_schema_transition: overrides.update_schema_transition.unwrap_or(None),
        uninstall_policy: overrides.uninstall_policy.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_store_migration_receipt_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StoreMigrationReceiptFormDescriptorOverrides {
    /// Optional replacement validated six-store-root permission layout.
    pub layout: Option<StoreRootLayoutFormDescriptor>,
    /// Optional replacement IPC isolation flag.
    pub ipc_isolated_from_store_roots: Option<bool>,
    /// Optional replacement installation operation kind.
    pub operation: Option<InstallOperationKind>,
}

/// Builds a valid [`StoreMigrationReceiptFormDescriptor`] aligned with default `CleanInstall` admission.
#[must_use]
pub fn build_store_migration_receipt_form_descriptor(
    overrides: StoreMigrationReceiptFormDescriptorOverrides,
) -> StoreMigrationReceiptFormDescriptor {
    StoreMigrationReceiptFormDescriptor {
        layout: overrides.layout.unwrap_or_else(|| {
            build_store_root_layout_form_descriptor(
                StoreRootLayoutFormDescriptorOverrides::default(),
            )
        }),
        ipc_isolated_from_store_roots: overrides.ipc_isolated_from_store_roots.unwrap_or(true),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
    }
}

/// Optional field overrides for [`build_redirect_backup_receipt_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RedirectBackupReceiptFormDescriptorOverrides {
    /// Optional replacement `Option<RedirectFormDescriptor>` (`Some(None)` clears; `Some(Some(v))` sets).
    pub redirect_form: Option<Option<RedirectFormDescriptor>>,
    /// Optional replacement backup snapshot requirement flag.
    pub backup_snapshot_required: Option<bool>,
}

/// Builds a valid [`RedirectBackupReceiptFormDescriptor`] for accepted `Npm`/`User` redirect with mandatory backup snapshot.
#[must_use]
pub fn build_redirect_backup_receipt_form_descriptor(
    overrides: RedirectBackupReceiptFormDescriptorOverrides,
) -> RedirectBackupReceiptFormDescriptor {
    RedirectBackupReceiptFormDescriptor {
        redirect_form: overrides
            .redirect_form
            .unwrap_or_else(|| Some(default_accepted_redirect_form())),
        backup_snapshot_required: overrides.backup_snapshot_required.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_checkpoint_ledger_receipt_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CheckpointLedgerReceiptFormDescriptorOverrides {
    /// Optional replacement installation operation kind.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement stage finality mode.
    pub finality_mode: Option<InstallStageFinalityMode>,
    /// Optional replacement crash-repetition behavior.
    pub crash_repetition: Option<InstallStageCrashRepetitionBehavior>,
    /// Optional replacement settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement primary execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement required durable checkpoints.
    pub required_checkpoints: Option<BTreeSet<InstallCheckpointKind>>,
}

/// Builds a valid [`CheckpointLedgerReceiptFormDescriptor`] aligned with default `CleanInstall` `FullNetworked` admission.
#[must_use]
pub fn build_checkpoint_ledger_receipt_form_descriptor(
    overrides: CheckpointLedgerReceiptFormDescriptorOverrides,
) -> CheckpointLedgerReceiptFormDescriptor {
    CheckpointLedgerReceiptFormDescriptor {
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
        required_checkpoints: overrides
            .required_checkpoints
            .unwrap_or_else(|| InstallCheckpointKind::ALL.into_iter().collect()),
    }
}
