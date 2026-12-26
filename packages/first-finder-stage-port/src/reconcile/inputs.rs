//! Validated constructors and read-only accessors for [`FirstFinderStageReconcileParams`], [`FirstFinderReconcileTargetKey`], [`FirstFinderReconcileTarget`], and [`FirstFinderStageReconcilePayload`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS, StageIdempotencyKey,
};
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    MAX_SCAN_BATCH_RECORDS, MAX_SINGLE_USE_CUSTODY_SLOTS, SingleUseCustodySlotForm,
};

use crate::acceptance::{
    FirstFinderStageCollaboratorSet, FirstFinderStageFinalityWiring,
    FirstFinderStageInputFormBundle,
};
use crate::declaration::{
    FirstFinderCheckpointKind, FirstFinderStageIdentifier, FirstFinderStagePlanParameters,
};

use super::interface_errors::FirstFinderStageReconcileValidationError;
use super::interface_identifiers::{FirstFinderDurablePhaseAction, FirstFinderReconcileTargetKind};
use super::interface_inputs::{
    FirstFinderReconcileTarget, FirstFinderReconcileTargetKey,
    FirstFinderReconcileTargetKeyConstructorParams, FirstFinderReconcileTargetKeyReturn,
    FirstFinderStageReconcileNonZeroPayloadParams, FirstFinderStageReconcileParams,
    FirstFinderStageReconcileParamsConstructorParams, FirstFinderStageReconcileParamsReturn,
    FirstFinderStageReconcilePayload, FirstFinderStageReconcilePayloadConstructorParams,
    FirstFinderStageReconcilePayloadReturn,
};

impl FirstFinderStageReconcileParams {
    /// Validates `StageLeasesAndOutcomes` table authority, `ResumeStageByKey` operation authority, and bounded `max_records_per_pass` (`1..=MAX_SCAN_BATCH_RECORDS`).
    pub fn try_new(
        params: FirstFinderStageReconcileParamsConstructorParams,
    ) -> FirstFinderStageReconcileParamsReturn {
        if !params
            .store_call_params
            .plan_params
            .admitted_tables()
            .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)
        {
            return Err(FirstFinderStageReconcileValidationError::MissingStageTableAdmission);
        }
        if !params
            .store_call_params
            .plan_params
            .admitted_operations()
            .contains(&IdempotencyStoreOperationKind::ResumeStageByKey)
        {
            return Err(FirstFinderStageReconcileValidationError::MissingResumeOperationAdmission);
        }
        if params.max_records_per_pass == 0_u16
            || params.max_records_per_pass > MAX_SCAN_BATCH_RECORDS
        {
            return Err(
                FirstFinderStageReconcileValidationError::ScanBatchLimitOutOfBounds {
                    actual_records: params.max_records_per_pass,
                    max_records: MAX_SCAN_BATCH_RECORDS,
                },
            );
        }
        Ok(Self {
            stage_member: params.stage_member,
            stage_plan_parameters: params.stage_plan_parameters,
            phase_action: params.phase_action,
            input_forms: params.input_forms,
            collaborators: params.collaborators,
            finality_wiring: params.finality_wiring,
            store_call_params: params.store_call_params,
            expected_outcome_form: params.expected_outcome_form,
            max_records_per_pass: params.max_records_per_pass,
        })
    }

    /// Returns the selected [`FirstFinderStageIdentifier`].
    #[must_use]
    pub const fn stage_member(&self) -> FirstFinderStageIdentifier {
        self.stage_member
    }

    /// Returns the admitted [`FirstFinderStagePlanParameters`].
    #[must_use]
    pub const fn stage_plan_parameters(&self) -> FirstFinderStagePlanParameters {
        self.stage_plan_parameters
    }

    /// Returns the validated [`FirstFinderDurablePhaseAction`].
    #[must_use]
    pub const fn phase_action(&self) -> FirstFinderDurablePhaseAction {
        self.phase_action
    }

    /// Returns the four-slot [`FirstFinderStageInputFormBundle`].
    #[must_use]
    pub const fn input_forms(&self) -> FirstFinderStageInputFormBundle {
        self.input_forms
    }

    /// Borrows the wired [`FirstFinderStageCollaboratorSet`].
    #[must_use]
    pub const fn collaborators(&self) -> &FirstFinderStageCollaboratorSet {
        &self.collaborators
    }

    /// Returns the pre-fold [`FirstFinderStageFinalityWiring`].
    #[must_use]
    pub const fn finality_wiring(&self) -> FirstFinderStageFinalityWiring {
        self.finality_wiring
    }

    /// Borrows the least-authority [`IdempotencyStoreCallParams`].
    #[must_use]
    pub const fn store_call_params(&self) -> &IdempotencyStoreCallParams {
        &self.store_call_params
    }

    /// Borrows the expected [`IdempotencyOutcomeRecordForm`].
    #[must_use]
    pub const fn expected_outcome_form(&self) -> &IdempotencyOutcomeRecordForm {
        &self.expected_outcome_form
    }

    /// Returns the bounded per-pass scan record ceiling (`1..=MAX_SCAN_BATCH_RECORDS`).
    #[must_use]
    pub const fn max_records_per_pass(&self) -> u16 {
        self.max_records_per_pass
    }
}

impl FirstFinderReconcileTargetKey {
    /// Validates bounded custody slot count (`0..=MAX_SINGLE_USE_CUSTODY_SLOTS`) and durable custody eligibility on every positional slot descriptor.
    pub fn try_new(
        params: FirstFinderReconcileTargetKeyConstructorParams,
    ) -> FirstFinderReconcileTargetKeyReturn {
        if params.custodied_input_slots.len() > MAX_SINGLE_USE_CUSTODY_SLOTS {
            return Err(
                FirstFinderStageReconcileValidationError::CustodiedInputSlotsExceedMaximum {
                    actual_count: params.custodied_input_slots.len(),
                    max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
                },
            );
        }
        for (slot_index, &slot_form) in params.custodied_input_slots.iter().enumerate() {
            if let Err(source) = slot_form.validate_custody_eligibility() {
                return Err(
                    FirstFinderStageReconcileValidationError::IneligibleCustodiedInputSlot {
                        slot_index,
                        slot_form,
                        source: Box::new(source),
                    },
                );
            }
        }
        Ok(Self {
            stage_key: params.stage_key,
            expected_input_fingerprint: params.expected_input_fingerprint,
            last_observed_checkpoint: params.last_observed_checkpoint,
            custodied_input_slots: params.custodied_input_slots,
        })
    }

    /// Returns the narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> ExecutionStageIdempotencyKey {
        self.stage_key
    }

    /// Returns the optional expected secret-safe composite [`InputFingerprint`].
    #[must_use]
    pub const fn expected_input_fingerprint(&self) -> Option<InputFingerprint> {
        self.expected_input_fingerprint
    }

    /// Returns the optional last observed [`FirstFinderCheckpointKind`].
    #[must_use]
    pub const fn last_observed_checkpoint(&self) -> Option<FirstFinderCheckpointKind> {
        self.last_observed_checkpoint
    }

    /// Borrows the validated positional custodied input slot descriptors.
    #[must_use]
    pub fn custodied_input_slots(&self) -> &[SingleUseCustodySlotForm] {
        self.custodied_input_slots.as_slice()
    }
}

impl FirstFinderReconcileTarget {
    /// Projects the closed [`FirstFinderReconcileTargetKind`] of `self`.
    #[must_use]
    pub const fn kind(&self) -> FirstFinderReconcileTargetKind {
        match self {
            Self::ScanBatch(_) => FirstFinderReconcileTargetKind::ScanBatch,
            Self::TargetKey(_) => FirstFinderReconcileTargetKind::TargetKey,
        }
    }
}

impl FirstFinderStageReconcilePayload {
    /// Validates `call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` and constructs [`Self`].
    pub fn try_new(
        params: FirstFinderStageReconcilePayloadConstructorParams,
    ) -> FirstFinderStageReconcilePayloadReturn {
        if params.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(FirstFinderStageReconcileValidationError::ZeroCallStartTimestamp);
        }
        Ok(Self {
            run_key: params.run_key,
            call_started_at_unix_millis: params.call_started_at_unix_millis,
            target: params.target,
        })
    }

    /// Infallibly constructs [`Self`] from a type-validated `NonZeroU64` caller clock timestamp with zero runtime checks.
    #[must_use]
    pub fn from_nonzero_start(params: FirstFinderStageReconcileNonZeroPayloadParams) -> Self {
        Self {
            run_key: params.run_key,
            call_started_at_unix_millis: params.call_started_at_unix_millis.get(),
            target: params.target,
        }
    }

    /// Returns the enclosing [`StageIdempotencyKey`] for the store call execution context.
    #[must_use]
    pub const fn run_key(&self) -> StageIdempotencyKey {
        self.run_key
    }

    /// Returns the caller `clock-port`-issued start timestamp in Unix milliseconds.
    #[must_use]
    pub const fn call_started_at_unix_millis(&self) -> u64 {
        self.call_started_at_unix_millis
    }

    /// Borrows the closed [`FirstFinderReconcileTarget`].
    #[must_use]
    pub const fn target(&self) -> &FirstFinderReconcileTarget {
        &self.target
    }

    /// Projects the closed [`FirstFinderReconcileTargetKind`] of `self.target()`.
    #[must_use]
    pub const fn target_kind(&self) -> FirstFinderReconcileTargetKind {
        self.target.kind()
    }
}
