//! Reusable `test-support` owned-object `<Type>Overrides` / `build_<type>` builders and production-typed function mock [`mock_reconcile_lapsed_identity_stage_leases`] for [`super`].

use std::collections::BTreeSet;
use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyCallExecutionContextOverrides,
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParamsOverrides, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_derived_table_plan_params,
};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummary, RecoveredSingleUseSlotSummary,
};
use idempotency_store_port::port::LapsedRecordFilter;

use crate::acceptance::{
    IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params,
};
use crate::declaration::{
    BoundIdentityOutputOverrides, IdentityStageCrashRepetitionBehavior, IdentityStageFinalityMode,
    IdentityStageIdentifier, IdentityStageInputFormBundle, IdentityStageMemberDeclaration,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOutput, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParamsOverrides, build_bound_identity_output,
    build_identity_stage_member_declaration, build_identity_stage_plan_parameters,
};
use crate::error::{
    IdentityStageFailedCapability, IdentityStagePreEffectRefusalParamsOverrides,
    IdentityStageRecoveryAction, build_identity_stage_error,
};

use super::interface::{
    IdentityStageEscalationCandidate, IdentityStageEscalationCause, IdentityStageEscalationReason,
    IdentityStageReconcileDeps, IdentityStageReconcileEntryOutcome,
    IdentityStageReconcileEntryRecord, IdentityStageReconcileFuture, IdentityStageReconcileMember,
    IdentityStageReconcileMemberMap, IdentityStageReconcileParams, IdentityStageReconcilePayload,
    IdentityStageReconcileReport, ReconcileLapsedIdentityStageLeasesFn, SharedIdentityStagePort,
};

const DEFAULT_RECONCILE_BATCH_RECORDS: u16 = 64;
const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_005_000;
const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;

/// Optional field overrides for [`build_identity_stage_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageReconcileMemberOverrides {
    /// Optional replacement static [`IdentityStageMemberDeclaration`].
    pub declaration: Option<IdentityStageMemberDeclaration>,
}

/// Builds a valid [`IdentityStageReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_identity_stage_reconcile_member(
    port: SharedIdentityStagePort,
    overrides: IdentityStageReconcileMemberOverrides,
) -> IdentityStageReconcileMember {
    IdentityStageReconcileMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_identity_stage_member_declaration(
                IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Optional field overrides for [`build_identity_stage_reconcile_deps`].
#[derive(Clone, Default)]
pub struct IdentityStageReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`IdentityStageReconcileMemberMap`].
    pub identity_stage_members: Option<IdentityStageReconcileMemberMap>,
}

/// Builds a valid [`IdentityStageReconcileDeps`] defaulting to empty member maps via upstream builders.
#[must_use]
pub fn build_identity_stage_reconcile_deps(
    overrides: IdentityStageReconcileDepsOverrides,
) -> IdentityStageReconcileDeps {
    IdentityStageReconcileDeps {
        idempotency_store: overrides.idempotency_store.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
        identity_stage_members: overrides.identity_stage_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_identity_stage_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageReconcileParamsOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`IdentityStageIdentifier`].
    pub identity_stage_identifier: Option<IdentityStageIdentifier>,
    /// Optional replacement [`IdentityStagePlanParameters`].
    pub identity_stage_plan_params: Option<IdentityStagePlanParameters>,
    /// Optional replacement [`IdentityStageInputFormBundle`].
    pub expected_input_forms: Option<IdentityStageInputFormBundle>,
    /// Optional replacement `max_lapsed_records_per_pass`.
    pub max_lapsed_records_per_pass: Option<u16>,
}

/// Builds valid [`IdentityStageReconcileParams`] with `ListLapsedRecords`-admitting store plan params and aligned `expected_input_forms`.
#[must_use]
pub fn build_identity_stage_reconcile_params(
    overrides: IdentityStageReconcileParamsOverrides,
) -> IdentityStageReconcileParams {
    let identity_stage_plan_params = overrides.identity_stage_plan_params.unwrap_or_else(|| {
        build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides::default(),
        )
    });
    let expected_input_forms = overrides.expected_input_forms.unwrap_or_else(|| {
        let default_declaration = build_identity_stage_member_declaration(
            IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
        );
        build_identity_stage_acceptance_params(
            &default_declaration,
            &identity_stage_plan_params,
            IdentityStageAcceptanceParamsOverrides::default(),
        )
        .input_forms
    });
    let store_plan_params = overrides.store_plan_params.unwrap_or_else(|| {
        IdempotencyStorePlanParams::from_operations(build_derived_table_plan_params(
            DerivedTablePlanParamsOverrides {
                primary_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                primary_operation: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                additional_operations: Some(BTreeSet::from([
                    IdempotencyStoreOperationKind::AcquireStageLease,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                    IdempotencyStoreOperationKind::SettleStageOutcome,
                ])),
                ..Default::default()
            },
        ))
    });
    IdentityStageReconcileParams {
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params,
        identity_stage_identifier: overrides
            .identity_stage_identifier
            .unwrap_or(IdentityStageIdentifier::AccountLifecycle),
        identity_stage_plan_params,
        expected_input_forms,
        max_lapsed_records_per_pass: overrides
            .max_lapsed_records_per_pass
            .unwrap_or(DEFAULT_RECONCILE_BATCH_RECORDS),
    }
}

/// Optional field overrides for [`build_identity_stage_reconcile_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityStageReconcilePayloadOverrides {
    /// Optional replacement [`IdempotencyCallExecutionContext`].
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional explicit `Option<StageIdempotencyKey>` pagination cursor.
    pub resume_after_key: Option<Option<StageIdempotencyKey>>,
    /// Optional explicit `Option<LapsedRecordFilter>` filter override.
    pub record_filter: Option<Option<LapsedRecordFilter>>,
}

/// Builds a valid [`IdentityStageReconcilePayload`] with a nonzero clock start timestamp and no cursor or extra filter.
#[must_use]
pub fn build_identity_stage_reconcile_payload(
    overrides: IdentityStageReconcilePayloadOverrides,
) -> IdentityStageReconcilePayload {
    IdentityStageReconcilePayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides::default(),
            )
        }),
        resume_after_key: overrides.resume_after_key.unwrap_or(None),
        record_filter: overrides.record_filter.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_identity_stage_escalation_candidate`].
#[derive(Debug, Default)]
pub struct IdentityStageEscalationCandidateOverrides {
    /// Optional replacement lapsed [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement lapsed [`FencingToken`].
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement [`IdentityStageOperationKind`].
    pub operation_kind: Option<IdentityStageOperationKind>,
    /// Optional replacement [`IdentityStageFinalityMode`].
    pub finality_mode: Option<IdentityStageFinalityMode>,
    /// Optional replacement [`IdentityStageEscalationReason`].
    pub escalation_reason: Option<IdentityStageEscalationReason>,
    /// Optional replacement [`IdentityStageFailedCapability`].
    pub failed_capability: Option<IdentityStageFailedCapability>,
    /// Optional replacement [`IdentityStageRecoveryAction`].
    pub recovery_action: Option<IdentityStageRecoveryAction>,
    /// Optional explicit `Option<DeduplicationDescriptorSummary>`.
    pub deduplication_summary: Option<Option<DeduplicationDescriptorSummary>>,
    /// Optional replacement `custodied_slot_summaries`.
    pub custodied_slot_summaries: Option<Vec<RecoveredSingleUseSlotSummary>>,
    /// Optional replacement move-only [`IdentityStageEscalationCause`].
    pub cause: Option<IdentityStageEscalationCause>,
}

/// Builds a valid move-only [`IdentityStageEscalationCandidate`].
#[must_use]
pub fn build_identity_stage_escalation_candidate(
    overrides: IdentityStageEscalationCandidateOverrides,
) -> IdentityStageEscalationCandidate {
    IdentityStageEscalationCandidate {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdentityStageOperationKind::BindIdentity),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(IdentityStageFinalityMode::Resumable),
        escalation_reason: overrides
            .escalation_reason
            .unwrap_or(IdentityStageEscalationReason::StageValueRefusal),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(IdentityStageFailedCapability::IdentityBinding),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityStageRecoveryAction::FixPlanOrReceiptForm),
        deduplication_summary: overrides.deduplication_summary.unwrap_or(None),
        custodied_slot_summaries: overrides.custodied_slot_summaries.unwrap_or_default(),
        cause: overrides.cause.unwrap_or_else(|| {
            IdentityStageEscalationCause::PortError(Box::new(build_identity_stage_error(
                IdentityStagePreEffectRefusalParamsOverrides::default(),
            )))
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_reconcile_entry_record`].
#[derive(Debug, Default)]
pub struct IdentityStageReconcileEntryRecordOverrides {
    /// Optional replacement scanned [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement lapsed [`FencingToken`].
    pub lapsed_fencing_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement move-only [`IdentityStageReconcileEntryOutcome`].
    pub outcome: Option<IdentityStageReconcileEntryOutcome>,
}

/// Builds a valid move-only [`IdentityStageReconcileEntryRecord`].
#[must_use]
pub fn build_identity_stage_reconcile_entry_record(
    overrides: IdentityStageReconcileEntryRecordOverrides,
) -> IdentityStageReconcileEntryRecord {
    IdentityStageReconcileEntryRecord {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        lapsed_fencing_token: overrides
            .lapsed_fencing_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
        outcome: overrides.outcome.unwrap_or_else(|| {
            IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(
                IdentityStageOutput::BoundIdentity(build_bound_identity_output(
                    BoundIdentityOutputOverrides::default(),
                )),
            ))
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_reconcile_report`].
#[derive(Debug, Default)]
pub struct IdentityStageReconcileReportOverrides {
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdentityStageIdentifier`].
    pub identity_stage_identifier: Option<IdentityStageIdentifier>,
    /// Optional replacement [`IdentityStageOperationKind`].
    pub operation_kind: Option<IdentityStageOperationKind>,
    /// Optional replacement [`IdentityStageFinalityMode`].
    pub finality_mode: Option<IdentityStageFinalityMode>,
    /// Optional replacement [`IdentityStageCrashRepetitionBehavior`].
    pub crash_repetition: Option<IdentityStageCrashRepetitionBehavior>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement `scanned_count`.
    pub scanned_count: Option<usize>,
    /// Optional replacement `settled_output_count`.
    pub settled_output_count: Option<usize>,
    /// Optional replacement `settled_observed_failure_count`.
    pub settled_observed_failure_count: Option<usize>,
    /// Optional replacement `settled_already_claimed_count`.
    pub settled_already_claimed_count: Option<usize>,
    /// Optional replacement `deferred_live_lease_count`.
    pub deferred_live_lease_count: Option<usize>,
    /// Optional replacement `deferred_pre_effect_retry_count`.
    pub deferred_pre_effect_retry_count: Option<usize>,
    /// Optional replacement `escalated_count`.
    pub escalated_count: Option<usize>,
    /// Optional explicit `Option<StageIdempotencyKey>` `next_cursor`.
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `entries`.
    pub entries: Option<Vec<IdentityStageReconcileEntryRecord>>,
}

/// Builds a valid move-only [`IdentityStageReconcileReport`] aligning omitted counts with `entries`.
#[must_use]
pub fn build_identity_stage_reconcile_report(
    overrides: IdentityStageReconcileReportOverrides,
) -> IdentityStageReconcileReport {
    let entries = overrides.entries.unwrap_or_default();
    let mut derived_settled_output = 0_usize;
    let mut derived_settled_observed = 0_usize;
    let mut derived_settled_claimed = 0_usize;
    let mut derived_deferred = 0_usize;
    let mut derived_deferred_pre_effect_retry = 0_usize;
    let mut derived_escalated = 0_usize;
    for entry in &entries {
        match &entry.outcome {
            IdentityStageReconcileEntryOutcome::SettledOutput(_) => {
                derived_settled_output = derived_settled_output.saturating_add(1);
            }
            IdentityStageReconcileEntryOutcome::SettledObservedFailure { .. } => {
                derived_settled_observed = derived_settled_observed.saturating_add(1);
            }
            IdentityStageReconcileEntryOutcome::SettledAlreadyClaimed { .. } => {
                derived_settled_claimed = derived_settled_claimed.saturating_add(1);
            }
            IdentityStageReconcileEntryOutcome::DeferredLiveLeaseConflict => {
                derived_deferred = derived_deferred.saturating_add(1);
            }
            IdentityStageReconcileEntryOutcome::DeferredPreEffectRetry { .. } => {
                derived_deferred_pre_effect_retry =
                    derived_deferred_pre_effect_retry.saturating_add(1);
            }
            IdentityStageReconcileEntryOutcome::EscalationRequired(_) => {
                derived_escalated = derived_escalated.saturating_add(1);
            }
        }
    }
    IdentityStageReconcileReport {
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        identity_stage_identifier: overrides
            .identity_stage_identifier
            .unwrap_or(IdentityStageIdentifier::AccountLifecycle),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IdentityStageOperationKind::BindIdentity),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(IdentityStageFinalityMode::Resumable),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        scanned_count: overrides.scanned_count.unwrap_or(entries.len()),
        settled_output_count: overrides
            .settled_output_count
            .unwrap_or(derived_settled_output),
        settled_observed_failure_count: overrides
            .settled_observed_failure_count
            .unwrap_or(derived_settled_observed),
        settled_already_claimed_count: overrides
            .settled_already_claimed_count
            .unwrap_or(derived_settled_claimed),
        deferred_live_lease_count: overrides
            .deferred_live_lease_count
            .unwrap_or(derived_deferred),
        deferred_pre_effect_retry_count: overrides
            .deferred_pre_effect_retry_count
            .unwrap_or(derived_deferred_pre_effect_retry),
        escalated_count: overrides.escalated_count.unwrap_or(derived_escalated),
        next_cursor: overrides.next_cursor.unwrap_or(None),
        entries,
    }
}

/// Exact-signature production-typed function mock implementing [`ReconcileLapsedIdentityStageLeasesFn`] with zero extra parameters, zero option bags, and zero call-recording state.
#[must_use]
pub fn mock_reconcile_lapsed_identity_stage_leases<'a>(
    _deps: &'a IdentityStageReconcileDeps,
    params: IdentityStageReconcileParams,
    _payload: IdentityStageReconcilePayload,
) -> IdentityStageReconcileFuture<'a> {
    let report = build_identity_stage_reconcile_report(IdentityStageReconcileReportOverrides {
        store_identifier: Some(params.store_identifier),
        identity_stage_identifier: Some(params.identity_stage_identifier),
        operation_kind: Some(params.identity_stage_plan_params.operation_kind()),
        ..Default::default()
    });
    Box::pin(ready(Ok(report)))
}

const _: ReconcileLapsedIdentityStageLeasesFn = mock_reconcile_lapsed_identity_stage_leases;
