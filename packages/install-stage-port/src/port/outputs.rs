//! Slot projection and active-probe readiness gating for [`InstallStageOutput`] in [`super`].

use std::collections::BTreeSet;

use crate::declaration::InstallStageOutputSlot;

use super::interface_outputs::InstallStageOutput;

impl InstallStageOutput {
    /// Projects mandatory `InstallReceipt` and `CheckpointLedgerReceipt` plus every populated optional output slot onto a canonical `BTreeSet<InstallStageOutputSlot>`.
    #[must_use]
    pub fn present_slots(&self) -> BTreeSet<InstallStageOutputSlot> {
        let mut slots = BTreeSet::new();
        let _ = slots.insert(InstallStageOutputSlot::InstallReceipt);
        if self.store_migration_receipt.is_some() {
            let _ = slots.insert(InstallStageOutputSlot::StoreMigrationReceipt);
        }
        if self.redirect_backup_receipt.is_some() {
            let _ = slots.insert(InstallStageOutputSlot::RedirectBackupReceipt);
        }
        if self.composition_statement_receipt.is_some() {
            let _ = slots.insert(InstallStageOutputSlot::CompositionStatementReceipt);
        }
        if self.health_report.is_some() {
            let _ = slots.insert(InstallStageOutputSlot::HealthReport);
        }
        let _ = slots.insert(InstallStageOutputSlot::CheckpointLedgerReceipt);
        slots
    }

    /// Returns `true` solely when an active end-to-end readiness health report is present with [`crate::declaration::InstallHealthState::Ready`]; fails closed otherwise (`SI-13`, `SI-18`, `IC-08`).
    #[must_use]
    pub const fn admits_protected_operations(&self) -> bool {
        match &self.health_report {
            Some(report) => report.form.health_state.admits_protected_operations(),
            None => false,
        }
    }
}
