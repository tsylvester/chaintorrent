//! Store operation input/output form projections, holder plan parameters, and member declaration implementations for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;

use super::interface::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyRecordTableKind,
    IdempotencyStoreDeclaration, IdempotencyStoreDeclarationConstructorParams,
    IdempotencyStoreDeclarationError, IdempotencyStoreDeclarationReturn,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, IdempotencyStorePlanParamsReturn,
    LeaseDurationBounds, MAX_INPUT_FINGERPRINT_SLOTS, MAX_SAGA_STAGE_PROGRESS_ENTRIES,
    MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS, RetentionAndLeasePolicy, RetentionBounds,
};

impl IdempotencyStoreInputForm {
    /// Projects the [`IdempotencyStoreOperationKind`] classified by this input form.
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        match self {
            Self::AcquireStageLease { .. } => IdempotencyStoreOperationKind::AcquireStageLease,
            Self::ResumeStageByKey { .. } => IdempotencyStoreOperationKind::ResumeStageByKey,
            Self::RenewStageLease { .. } => IdempotencyStoreOperationKind::RenewStageLease,
            Self::SettleStageOutcome { .. } => IdempotencyStoreOperationKind::SettleStageOutcome,
            Self::ClaimSingleUseOutputs { .. } => {
                IdempotencyStoreOperationKind::ClaimSingleUseOutputs
            }
            Self::CheckpointSagaRun { .. } => IdempotencyStoreOperationKind::CheckpointSagaRun,
            Self::ListLapsedRecords { .. } => IdempotencyStoreOperationKind::ListLapsedRecords,
            Self::PurgeExpiredRecords { .. } => IdempotencyStoreOperationKind::PurgeExpiredRecords,
        }
    }

    /// Projects the target [`IdempotencyRecordTableKind`] governed by this input form.
    #[must_use]
    pub const fn target_table_kind(&self) -> IdempotencyRecordTableKind {
        match self {
            Self::AcquireStageLease { .. }
            | Self::ResumeStageByKey { .. }
            | Self::RenewStageLease { .. }
            | Self::SettleStageOutcome { .. }
            | Self::ClaimSingleUseOutputs { .. } => {
                IdempotencyRecordTableKind::StageLeasesAndOutcomes
            }
            Self::CheckpointSagaRun { .. } => IdempotencyRecordTableKind::SagaRuns,
            Self::ListLapsedRecords { table_kind, .. }
            | Self::PurgeExpiredRecords { table_kind, .. } => *table_kind,
        }
    }
}

impl IdempotencyStoreOutputForm {
    /// Projects the [`IdempotencyStoreOperationKind`] that emitted this output form.
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        match self {
            Self::StageLeaseOrReplay { .. } => IdempotencyStoreOperationKind::AcquireStageLease,
            Self::StageResumedOrReplay { .. } => IdempotencyStoreOperationKind::ResumeStageByKey,
            Self::StageLeaseRenewed { .. } => IdempotencyStoreOperationKind::RenewStageLease,
            Self::StageOutcomeSettled { .. } => IdempotencyStoreOperationKind::SettleStageOutcome,
            Self::SingleUseOutputsClaimed { .. } => {
                IdempotencyStoreOperationKind::ClaimSingleUseOutputs
            }
            Self::SagaRunCheckpointed { .. } => IdempotencyStoreOperationKind::CheckpointSagaRun,
            Self::LapsedRecordsListed { .. } => IdempotencyStoreOperationKind::ListLapsedRecords,
            Self::ExpiredRecordsPurged { .. } => IdempotencyStoreOperationKind::PurgeExpiredRecords,
        }
    }

    /// Borrows the holder-scoped [`IdempotencyNamespace`] bound to this output form.
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        match self {
            Self::StageLeaseOrReplay { namespace, .. }
            | Self::StageResumedOrReplay { namespace, .. }
            | Self::StageLeaseRenewed { namespace, .. }
            | Self::StageOutcomeSettled { namespace, .. }
            | Self::SingleUseOutputsClaimed { namespace, .. }
            | Self::SagaRunCheckpointed { namespace, .. }
            | Self::LapsedRecordsListed { namespace, .. }
            | Self::ExpiredRecordsPurged { namespace, .. } => namespace,
        }
    }
}

impl IdempotencyStorePlanParams {
    /// Derives non-empty table-consistent holder [`IdempotencyStorePlanParams`] without runtime checks.
    #[must_use]
    pub fn from_operations(params: DerivedTablePlanParams) -> Self {
        let mut admitted_operations = params.additional_operations;
        admitted_operations.insert(params.primary_operation);
        let mut admitted_tables = params.additional_tables;
        admitted_tables.insert(params.primary_table);
        for &operation_kind in &admitted_operations {
            if let Some(required_table) = operation_kind.fixed_table_kind() {
                admitted_tables.insert(required_table);
            }
        }
        Self {
            namespace: params.namespace,
            timing_policy: params.timing_policy,
            admitted_tables,
            admitted_operations,
        }
    }

    /// Validates non-empty capability `BTreeSet`s and fixed-table coverage for every admitted operation.
    pub fn try_new(
        params: IdempotencyStorePlanParamsConstructorParams,
    ) -> IdempotencyStorePlanParamsReturn {
        if params.admitted_tables.is_empty() || params.admitted_operations.is_empty() {
            return Err(IdempotencyStoreDeclarationError::EmptyAdmittedSet);
        }
        for &operation_kind in &params.admitted_operations {
            if let Some(required_table) = operation_kind.fixed_table_kind()
                && !params.admitted_tables.contains(&required_table)
            {
                return Err(
                    IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                        operation_kind,
                        required_table,
                    },
                );
            }
        }
        Ok(Self {
            namespace: params.namespace,
            timing_policy: params.timing_policy,
            admitted_tables: params.admitted_tables,
            admitted_operations: params.admitted_operations,
        })
    }

    /// Borrows the holder's validated [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the holder's validated [`RetentionAndLeasePolicy`].
    #[must_use]
    pub const fn timing_policy(&self) -> RetentionAndLeasePolicy {
        self.timing_policy
    }

    /// Borrows the ordered set of durable tables granted to this holder.
    #[must_use]
    pub const fn admitted_tables(&self) -> &BTreeSet<IdempotencyRecordTableKind> {
        &self.admitted_tables
    }

    /// Borrows the ordered set of store operations granted to this holder.
    #[must_use]
    pub const fn admitted_operations(&self) -> &BTreeSet<IdempotencyStoreOperationKind> {
        &self.admitted_operations
    }
}

impl IdempotencyStoreDeclaration {
    /// Validates capability sets, timing window overlap, slot/stage/scan ceilings, and mandatory at-rest secret encryption.
    pub fn try_new(
        params: IdempotencyStoreDeclarationConstructorParams,
    ) -> IdempotencyStoreDeclarationReturn {
        if params.supported_tables.is_empty()
            || params.supported_operations.is_empty()
            || params.supported_record_versions.is_empty()
        {
            return Err(IdempotencyStoreDeclarationError::EmptyAdmittedSet);
        }
        for &operation_kind in &params.supported_operations {
            if let Some(required_table) = operation_kind.fixed_table_kind()
                && !params.supported_tables.contains(&required_table)
            {
                return Err(
                    IdempotencyStoreDeclarationError::OperationTableNotAdmitted {
                        operation_kind,
                        required_table,
                    },
                );
            }
        }
        if params.retention_bounds.max_millis() < params.lease_duration_bounds.min_millis() {
            return Err(
                IdempotencyStoreDeclarationError::RetentionShorterThanLease {
                    lease_duration_millis: params.lease_duration_bounds.min_millis(),
                    retention_duration_millis: params.retention_bounds.max_millis(),
                },
            );
        }
        if params.max_fingerprint_slots == 0
            || params.max_fingerprint_slots > MAX_INPUT_FINGERPRINT_SLOTS
        {
            return Err(
                IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum {
                    actual_count: params.max_fingerprint_slots,
                    max_count: MAX_INPUT_FINGERPRINT_SLOTS,
                },
            );
        }
        if params.max_single_use_custody_slots == 0
            || params.max_single_use_custody_slots > MAX_SINGLE_USE_CUSTODY_SLOTS
        {
            return Err(
                IdempotencyStoreDeclarationError::OutcomeOutputSlotCountExceedsMaximum {
                    actual_count: params.max_single_use_custody_slots,
                    max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
                },
            );
        }
        let saga_stages_usize = usize::from(params.max_saga_compensable_stages);
        if saga_stages_usize == 0 || saga_stages_usize > MAX_SAGA_STAGE_PROGRESS_ENTRIES {
            return Err(
                IdempotencyStoreDeclarationError::SagaStageCountExceedsMaximum {
                    actual_count: saga_stages_usize,
                    max_count: MAX_SAGA_STAGE_PROGRESS_ENTRIES,
                },
            );
        }
        if params.max_scan_batch_records == 0
            || params.max_scan_batch_records > MAX_SCAN_BATCH_RECORDS
        {
            return Err(IdempotencyStoreDeclarationError::ScanBatchExceedsMaximum {
                actual_records: params.max_scan_batch_records,
                max_records: MAX_SCAN_BATCH_RECORDS,
            });
        }
        if !params.enforces_at_rest_secret_encryption {
            return Err(IdempotencyStoreDeclarationError::AtRestSecretEncryptionMandatory);
        }
        Ok(Self {
            identifier: params.identifier,
            supported_tables: params.supported_tables,
            supported_operations: params.supported_operations,
            supported_record_versions: params.supported_record_versions,
            lease_duration_bounds: params.lease_duration_bounds,
            retention_bounds: params.retention_bounds,
            max_fingerprint_slots: params.max_fingerprint_slots,
            max_single_use_custody_slots: params.max_single_use_custody_slots,
            max_saga_compensable_stages: params.max_saga_compensable_stages,
            max_scan_batch_records: params.max_scan_batch_records,
            enforces_at_rest_secret_encryption: params.enforces_at_rest_secret_encryption,
            can_raise_post_admission_failure: params.can_raise_post_admission_failure,
        })
    }

    /// Returns the selectable [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> IdempotencyStoreIdentifier {
        self.identifier
    }

    /// Borrows the ordered set of supported durable tables.
    #[must_use]
    pub const fn supported_tables(&self) -> &BTreeSet<IdempotencyRecordTableKind> {
        &self.supported_tables
    }

    /// Borrows the ordered set of supported store operations.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<IdempotencyStoreOperationKind> {
        &self.supported_operations
    }

    /// Borrows the ordered set of retained settlement outcome record versions.
    #[must_use]
    pub const fn supported_record_versions(&self) -> &BTreeSet<SettlementOutcomeRecordVersion> {
        &self.supported_record_versions
    }

    /// Returns the member's declared [`LeaseDurationBounds`].
    #[must_use]
    pub const fn lease_duration_bounds(&self) -> LeaseDurationBounds {
        self.lease_duration_bounds
    }

    /// Returns the member's declared [`RetentionBounds`].
    #[must_use]
    pub const fn retention_bounds(&self) -> RetentionBounds {
        self.retention_bounds
    }

    /// Returns the member's maximum input fingerprint slots per stage record.
    #[must_use]
    pub const fn max_fingerprint_slots(&self) -> usize {
        self.max_fingerprint_slots
    }

    /// Returns the member's maximum single-use input or claim-once output custody slots per record.
    #[must_use]
    pub const fn max_single_use_custody_slots(&self) -> usize {
        self.max_single_use_custody_slots
    }

    /// Returns the member's maximum compensable stages per `saga_runs` checkpoint.
    #[must_use]
    pub const fn max_saga_compensable_stages(&self) -> u16 {
        self.max_saga_compensable_stages
    }

    /// Returns the member's maximum scan batch record count.
    #[must_use]
    pub const fn max_scan_batch_records(&self) -> u16 {
        self.max_scan_batch_records
    }

    /// Reports whether the member enforces authenticated at-rest encryption on secret custody slots.
    #[must_use]
    pub const fn enforces_at_rest_secret_encryption(&self) -> bool {
        self.enforces_at_rest_secret_encryption
    }

    /// Reports whether the member can raise post-admission runtime failures.
    #[must_use]
    pub const fn can_raise_post_admission_failure(&self) -> bool {
        self.can_raise_post_admission_failure
    }
}
