//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and exact-signature function mock [`mock_reconcile_install_stage`] for [`super`] (zero closed-enum builders, zero `InstallStageReconcileError` builder, zero `port_substitute`, zero call-recording state).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedSettlementOutcome, StageIdempotencyKey,
    build_execution_stage_idempotency_key, build_fencing_token, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParamsConstructorParamsOverrides,
    ObservedSettlementOutcomeRecord, RetentionAndLeasePolicyConstructorParamsOverrides,
    build_idempotency_namespace, build_idempotency_outcome_record,
    build_idempotency_store_plan_params, build_observed_settlement_outcome_record,
    build_retention_and_lease_policy,
};
use idempotency_store_port::error::{RecoveredSingleUseInputs, build_recovered_single_use_inputs};
use idempotency_store_port::port::{
    SettledOutputSlotClaimEntry, build_settled_output_slot_claim_entry,
};

use crate::acceptance::{
    InstallStageAcceptancePlanParams, InstallStageInputForms,
    build_install_stage_acceptance_plan_params, build_install_stage_input_forms,
};
use crate::declaration::{
    InstallOperationKind, InstallStageIdentifier, InstallStageMemberDeclaration,
    build_install_stage_member_declaration,
};
use crate::error::{InstallStageError, build_install_stage_error};
use crate::port::{InstallStageOutput, build_install_stage_output};

use super::interface::{
    AlreadySettledFailureEntry, AlreadySettledOutputEntry, EscalationNeededEntry,
    FencingSupersededEntry, InstallStageEscalationReason, InstallStageReconcileDeps,
    InstallStageReconcileEntryOutcome, InstallStageReconcileFuture, InstallStageReconcileMemberMap,
    InstallStageReconcileMode, InstallStageReconcileOutcome, InstallStageReconcileParams,
    InstallStageReconcilePayload, InstallStageReconcileRegisteredMember,
    InstallStageReconcileTarget, LiveLeaseSkippedEntry, ReconcileInstallStageFn,
    ReconciledFailureEntry, ReconciledOutputEntry, RecordAbsentEntry, RetryableFailureEntry,
    SharedInstallStagePort,
};

const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_740_000_060_000_u64;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_740_000_002_000_u64;
const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_740_000_010_000_u64;

/// Optional field overrides for [`build_install_stage_reconcile_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallStageReconcileRegisteredMemberOverrides {
    /// Optional replacement static [`InstallStageMemberDeclaration`].
    pub declaration: Option<InstallStageMemberDeclaration>,
}

/// Builds a valid [`InstallStageReconcileRegisteredMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_install_stage_reconcile_registered_member(
    port: SharedInstallStagePort,
    overrides: InstallStageReconcileRegisteredMemberOverrides,
) -> InstallStageReconcileRegisteredMember {
    InstallStageReconcileRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_install_stage_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_install_stage_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct InstallStageReconcileDepsOverrides {
    /// Optional replacement `idempotency-store-port/call` dependency map.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement registered install-stage member map.
    pub install_stage_members: Option<InstallStageReconcileMemberMap>,
}

/// Builds a valid [`InstallStageReconcileDeps`] defaulting both member maps to empty ordered maps.
#[must_use]
pub fn build_install_stage_reconcile_deps(
    overrides: InstallStageReconcileDepsOverrides,
) -> InstallStageReconcileDeps {
    InstallStageReconcileDeps {
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
        install_stage_members: overrides.install_stage_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_install_stage_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallStageReconcileParamsOverrides {
    /// Optional replacement selected [`InstallStageIdentifier`].
    pub member_id: Option<InstallStageIdentifier>,
    /// Optional replacement admitted [`InstallStageAcceptancePlanParams`].
    pub stage_acceptance_params: Option<InstallStageAcceptancePlanParams>,
    /// Optional replacement holder-scoped [`IdempotencyStoreCallParams`].
    pub store_call_params: Option<IdempotencyStoreCallParams>,
}

/// Builds valid [`InstallStageReconcileParams`] aligning `checkpoint_lease_ttl_millis` with store `lease_duration_millis` and admitting all reconciliation store operations.
#[must_use]
pub fn build_install_stage_reconcile_params(
    overrides: InstallStageReconcileParamsOverrides,
) -> InstallStageReconcileParams {
    let stage_acceptance_params = overrides
        .stage_acceptance_params
        .unwrap_or_else(|| build_install_stage_acceptance_plan_params(Default::default()));
    let lease_ttl = stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let store_call_params = overrides.store_call_params.unwrap_or_else(|| {
        let timing_policy =
            build_retention_and_lease_policy(RetentionAndLeasePolicyConstructorParamsOverrides {
                lease_duration_millis: Some(lease_ttl),
                retention_duration_millis: Some(lease_ttl.saturating_mul(12_u64)),
            });
        let plan_params = build_idempotency_store_plan_params(
            IdempotencyStorePlanParamsConstructorParamsOverrides {
                timing_policy: Some(timing_policy),
                admitted_tables: Some(BTreeSet::from([
                    IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                ])),
                admitted_operations: Some(BTreeSet::from([
                    IdempotencyStoreOperationKind::AcquireStageLease,
                    IdempotencyStoreOperationKind::ResumeStageByKey,
                    IdempotencyStoreOperationKind::RenewStageLease,
                    IdempotencyStoreOperationKind::SettleStageOutcome,
                    IdempotencyStoreOperationKind::ListLapsedRecords,
                ])),
                ..Default::default()
            },
        );
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            plan_params: Some(plan_params),
            ..Default::default()
        })
    });
    InstallStageReconcileParams {
        member_id: overrides
            .member_id
            .unwrap_or(InstallStageIdentifier::Coordinator),
        stage_acceptance_params,
        store_call_params,
    }
}

/// Optional field overrides for [`build_install_stage_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallStageReconcilePayloadOverrides {
    /// Optional replacement caller [`IdempotencyCallExecutionContext`].
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional replacement admitted [`InstallStageInputForms`].
    pub stage_input_forms: Option<InstallStageInputForms>,
    /// Optional replacement [`InstallStageReconcileTarget`].
    pub target: Option<InstallStageReconcileTarget>,
}

/// Builds a valid [`InstallStageReconcilePayload`] targeting a single `StageExecution` key with default admitted `CleanInstall` input forms.
#[must_use]
pub fn build_install_stage_reconcile_payload(
    overrides: InstallStageReconcilePayloadOverrides,
) -> InstallStageReconcilePayload {
    InstallStageReconcilePayload {
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_idempotency_call_execution_context(Default::default())),
        stage_input_forms: overrides
            .stage_input_forms
            .unwrap_or_else(|| build_install_stage_input_forms(Default::default())),
        target: overrides
            .target
            .unwrap_or_else(|| InstallStageReconcileTarget::SingleKey {
                execution_key: build_execution_stage_idempotency_key(Default::default()),
                expected_fingerprint: None,
            }),
    }
}

/// Optional field overrides for [`build_already_settled_output_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlreadySettledOutputEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement settled `OutputProducts` outcome record.
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement retention expiry timestamp in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement per-slot claim availability statuses.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`AlreadySettledOutputEntry`].
#[must_use]
pub fn build_already_settled_output_entry(
    overrides: AlreadySettledOutputEntryOverrides,
) -> AlreadySettledOutputEntry {
    AlreadySettledOutputEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        outcome_record: overrides
            .outcome_record
            .unwrap_or_else(|| build_idempotency_outcome_record(Default::default())),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        output_slot_statuses: overrides
            .output_slot_statuses
            .unwrap_or_else(|| vec![build_settled_output_slot_claim_entry(Default::default())]),
    }
}

/// Optional field overrides for [`build_already_settled_failure_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlreadySettledFailureEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement data-only observed settlement outcome record.
    pub observed_outcome_record: Option<ObservedSettlementOutcomeRecord>,
    /// Optional replacement retention expiry timestamp (`Some(None)` clears; `Some(Some(v))` sets).
    pub retention_expires_at_unix_millis: Option<Option<u64>>,
}

/// Builds a valid [`AlreadySettledFailureEntry`].
#[must_use]
pub fn build_already_settled_failure_entry(
    overrides: AlreadySettledFailureEntryOverrides,
) -> AlreadySettledFailureEntry {
    AlreadySettledFailureEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        observed_outcome_record: overrides
            .observed_outcome_record
            .unwrap_or_else(|| build_observed_settlement_outcome_record(Default::default())),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(Some(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS)),
    }
}

/// Optional field overrides for [`build_reconciled_output_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledOutputEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement previous lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement authoritative fencing token.
    pub authoritative_fencing_token: Option<FencingToken>,
    /// Optional replacement conformant stage output bundle.
    pub output: Option<InstallStageOutput>,
    /// Optional replacement settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement retention expiry timestamp (`Some(None)` clears; `Some(Some(v))` sets).
    pub retention_expires_at_unix_millis: Option<Option<u64>>,
    /// Optional replacement `already_settled_by_port` flag.
    pub already_settled_by_port: Option<bool>,
}

/// Builds a valid [`ReconciledOutputEntry`] with monotonic tokens (`1` -> `2`).
#[must_use]
pub fn build_reconciled_output_entry(
    overrides: ReconciledOutputEntryOverrides,
) -> ReconciledOutputEntry {
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let authoritative_fencing_token = overrides.authoritative_fencing_token.unwrap_or_else(|| {
        build_fencing_token(
            boundary_wrappers::idempotency_primitives::FencingTokenConstructorParamsOverrides {
                sequence: Some(previous_lapsed_token.sequence().saturating_add(1_u64)),
            },
        )
    });
    ReconciledOutputEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        previous_lapsed_token,
        authoritative_fencing_token,
        output: overrides
            .output
            .unwrap_or_else(|| build_install_stage_output(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(Some(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS)),
        already_settled_by_port: overrides.already_settled_by_port.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_reconciled_failure_entry`].
#[derive(Default)]
pub struct ReconciledFailureEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement previous lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement authoritative fencing token.
    pub authoritative_fencing_token: Option<FencingToken>,
    /// Optional replacement data-only observed settlement outcome.
    pub observed_outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement retention expiry timestamp (`Some(None)` clears; `Some(Some(v))` sets).
    pub retention_expires_at_unix_millis: Option<Option<u64>>,
    /// Optional replacement `already_settled_by_port` flag.
    pub already_settled_by_port: Option<bool>,
    /// Optional replacement move-only released unconsumed single-use inputs.
    pub released_unconsumed_inputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`ReconciledFailureEntry`] with monotonic tokens (`1` -> `2`).
#[must_use]
pub fn build_reconciled_failure_entry(
    overrides: ReconciledFailureEntryOverrides,
) -> ReconciledFailureEntry {
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let authoritative_fencing_token = overrides.authoritative_fencing_token.unwrap_or_else(|| {
        build_fencing_token(
            boundary_wrappers::idempotency_primitives::FencingTokenConstructorParamsOverrides {
                sequence: Some(previous_lapsed_token.sequence().saturating_add(1_u64)),
            },
        )
    });
    ReconciledFailureEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        previous_lapsed_token,
        authoritative_fencing_token,
        observed_outcome: overrides
            .observed_outcome
            .unwrap_or_else(|| build_observed_settlement_outcome(Default::default())),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(Some(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS)),
        already_settled_by_port: overrides.already_settled_by_port.unwrap_or(false),
        released_unconsumed_inputs: overrides
            .released_unconsumed_inputs
            .unwrap_or_else(|| build_recovered_single_use_inputs(Default::default())),
    }
}

/// Optional field overrides for [`build_live_lease_skipped_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LiveLeaseSkippedEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement active fencing token (`Some(None)` clears; `Some(Some(v))` sets).
    pub active_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement active lease expiry (`Some(None)` clears; `Some(Some(v))` sets).
    pub lease_expires_at_unix_millis: Option<Option<u64>>,
}

/// Builds a valid [`LiveLeaseSkippedEntry`].
#[must_use]
pub fn build_live_lease_skipped_entry(
    overrides: LiveLeaseSkippedEntryOverrides,
) -> LiveLeaseSkippedEntry {
    LiveLeaseSkippedEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| Some(FencingToken::initial())),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(Some(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS)),
    }
}

/// Optional field overrides for [`build_fencing_superseded_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FencingSupersededEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement reclaimed fencing token.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement superseding fencing token (`Some(None)` clears; `Some(Some(v))` sets).
    pub superseding_fencing_token: Option<Option<FencingToken>>,
}

/// Builds a valid [`FencingSupersededEntry`].
#[must_use]
pub fn build_fencing_superseded_entry(
    overrides: FencingSupersededEntryOverrides,
) -> FencingSupersededEntry {
    let reclaimed_fencing_token = overrides
        .reclaimed_fencing_token
        .unwrap_or_else(FencingToken::initial);
    let superseding_fencing_token = overrides.superseding_fencing_token.unwrap_or_else(|| {
        Some(build_fencing_token(
            boundary_wrappers::idempotency_primitives::FencingTokenConstructorParamsOverrides {
                sequence: Some(reclaimed_fencing_token.sequence().saturating_add(1_u64)),
            },
        ))
    });
    FencingSupersededEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        reclaimed_fencing_token,
        superseding_fencing_token,
    }
}

/// Optional field overrides for [`build_record_absent_entry`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecordAbsentEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
}

/// Builds a valid [`RecordAbsentEntry`].
#[must_use]
pub fn build_record_absent_entry(overrides: RecordAbsentEntryOverrides) -> RecordAbsentEntry {
    RecordAbsentEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
    }
}

/// Optional field overrides for [`build_retryable_failure_entry`].
#[derive(Default)]
pub struct RetryableFailureEntryOverrides {
    /// Optional replacement execution stage key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement previous lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement reclaimed fencing token.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement move-only [`InstallStageError`].
    pub stage_error: Option<InstallStageError>,
}

/// Builds a valid move-only [`RetryableFailureEntry`].
#[must_use]
pub fn build_retryable_failure_entry(
    overrides: RetryableFailureEntryOverrides,
) -> RetryableFailureEntry {
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let reclaimed_fencing_token = overrides.reclaimed_fencing_token.unwrap_or_else(|| {
        build_fencing_token(
            boundary_wrappers::idempotency_primitives::FencingTokenConstructorParamsOverrides {
                sequence: Some(previous_lapsed_token.sequence().saturating_add(1_u64)),
            },
        )
    });
    RetryableFailureEntry {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        previous_lapsed_token,
        reclaimed_fencing_token,
        stage_error: overrides
            .stage_error
            .unwrap_or_else(|| build_install_stage_error(Default::default())),
    }
}

/// Optional field overrides for [`build_escalation_needed_entry`].
#[derive(Default)]
pub struct EscalationNeededEntryOverrides {
    /// Optional replacement exact stage idempotency key.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement reclaimed fencing token (`Some(None)` clears; `Some(Some(v))` sets).
    pub reclaimed_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement structured [`InstallStageEscalationReason`].
    pub reason: Option<InstallStageEscalationReason>,
}

/// Builds a valid move-only [`EscalationNeededEntry`].
#[must_use]
pub fn build_escalation_needed_entry(
    overrides: EscalationNeededEntryOverrides,
) -> EscalationNeededEntry {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    EscalationNeededEntry {
        stage_key,
        reclaimed_fencing_token: overrides.reclaimed_fencing_token.unwrap_or(None),
        reason: overrides
            .reason
            .unwrap_or(InstallStageEscalationReason::KeyPayloadMismatch { stage_key }),
    }
}

/// Optional field overrides for [`build_install_stage_reconcile_outcome`].
#[derive(Default)]
pub struct InstallStageReconcileOutcomeOverrides {
    /// Optional replacement selected member identifier.
    pub member_id: Option<InstallStageIdentifier>,
    /// Optional replacement admitted installation operation kind.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement confining holder namespace.
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement reconciliation mode.
    pub mode: Option<InstallStageReconcileMode>,
    /// Optional replacement per-record reconciliation entry outcomes.
    pub entries: Option<Vec<InstallStageReconcileEntryOutcome>>,
    /// Optional replacement exclusive pagination cursor (`Some(None)` clears; `Some(Some(v))` sets).
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement observation timestamp (`Some(None)` clears; `Some(Some(v))` sets).
    pub observed_at_unix_millis: Option<Option<u64>>,
}

/// Builds a valid move-only [`InstallStageReconcileOutcome`].
#[must_use]
pub fn build_install_stage_reconcile_outcome(
    overrides: InstallStageReconcileOutcomeOverrides,
) -> InstallStageReconcileOutcome {
    InstallStageReconcileOutcome {
        member_id: overrides
            .member_id
            .unwrap_or(InstallStageIdentifier::Coordinator),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        namespace: overrides
            .namespace
            .unwrap_or_else(|| build_idempotency_namespace(Default::default())),
        mode: overrides
            .mode
            .unwrap_or(InstallStageReconcileMode::SingleKey),
        entries: overrides.entries.unwrap_or_default(),
        next_cursor: overrides.next_cursor.unwrap_or(None),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(Some(DEFAULT_SETTLED_AT_UNIX_MILLIS)),
    }
}

/// Production-typed function mock matching [`ReconcileInstallStageFn`] with zero extra arguments and zero call-recording state.
#[must_use]
pub fn mock_reconcile_install_stage<'a>(
    _deps: &'a InstallStageReconcileDeps,
    params: InstallStageReconcileParams,
    payload: InstallStageReconcilePayload,
) -> InstallStageReconcileFuture<'a> {
    Box::pin(std::future::ready(Ok(InstallStageReconcileOutcome {
        member_id: params.member_id,
        operation: params.stage_acceptance_params.stage_params.operation(),
        namespace: params.store_call_params.plan_params.namespace().clone(),
        mode: payload.target.mode(),
        entries: Vec::new(),
        next_cursor: None,
        observed_at_unix_millis: Some(payload.execution_context.call_started_at_unix_millis),
    })))
}

const _: ReconcileInstallStageFn = mock_reconcile_install_stage;
