//! Owned-object `<Type>Overrides`, `build_<type>` builders, and `mock_reconcile_lapsed_leases` function mock for [`super`].

use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    build_idempotency_store_plan_params,
};
use idempotency_store_port::port::LapsedRecordFilter;
use identity_stage_port::reconcile::{
    IdentityStageReconcileReportOverrides, build_identity_stage_reconcile_report,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationProtocolProfile, OperatorEscalationIdentifier,
    OperatorEscalationIncidentKind, OperatorRecoveryAction, ProtocolEscalationAnchor,
};
use operator_escalation_port::port::{
    OperatorEscalationOutput, OperatorEscalationOutputOverrides, build_operator_escalation_output,
};

use crate::saga_runner::{
    ReconcileLapsedSagaInput, ReconcileLapsedSagaInputOverrides, SagaClockConfig,
    SagaClockConfigOverrides, SagaDrainDeadline, SagaRunnerParams,
    build_reconcile_lapsed_saga_input, build_saga_clock_config,
};

use super::interface::{
    CompleterDeps, CompleterEscalationConfig, CompleterEscalationFailureRecord,
    CompleterEscalationFailureStage, CompleterEscalationRecord, CompleterInternalError,
    CompleterInternalFailureKind, CompleterIrreversibleFamilyIdentifier, CompleterParams,
    CompleterPassFuture, CompleterPassReport, CompleterPassTarget, CompleterPassTargetKind,
    CompleterPayload, CompleterRecordEntry, CompleterRecordOutcome, CompleterUnresolvableCause,
    DirectStageReconcileInput, EmptyIrreversibleFamilyReconcileDepsParams, LapsedSagaBindingMap,
    LapsedSagaReconcileBinding, LapsedStageBindingMap, LapsedStageReconcileBinding,
    MIN_COMPLETER_SCAN_BATCH_RECORDS, ReconcileLapsedLeasesFn, SagaRunsSweepInput,
    StageBatchEscalationDispatch, StageBatchEscalationRecord, StageLeasesSweepInput,
    StageReconcileInvocation, StageReconcileOutput,
};

pub use super::mock_deps::{
    CompleterDepsOverrides, IrreversibleFamilyReconcileDepsOverrides, build_completer_deps,
    build_irreversible_family_reconcile_deps,
};

const DEFAULT_START_UNIX_MILLIS: u64 = 1_700_000_000_000;
const DEFAULT_END_UNIX_MILLIS: u64 = 1_700_000_000_500;

fn default_key(scope_kind: IdempotencyScopeKind) -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        issued_at_unix_millis: Some(DEFAULT_START_UNIX_MILLIS),
        ..Default::default()
    })
}

/// Override bundle for [`build_empty_irreversible_family_reconcile_deps_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmptyIrreversibleFamilyReconcileDepsParamsOverrides {}

/// Builds an [`EmptyIrreversibleFamilyReconcileDepsParams`].
#[must_use]
pub const fn build_empty_irreversible_family_reconcile_deps_params(
    _overrides: EmptyIrreversibleFamilyReconcileDepsParamsOverrides,
) -> EmptyIrreversibleFamilyReconcileDepsParams {
    EmptyIrreversibleFamilyReconcileDepsParams {}
}

/// Override bundle for [`build_completer_internal_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompleterInternalErrorOverrides {
    /// Optional override for `kind`.
    pub kind: Option<CompleterInternalFailureKind>,
    /// Optional override for `target_kind`.
    pub target_kind: Option<CompleterPassTargetKind>,
    /// Optional override for `family`.
    pub family: Option<Option<CompleterIrreversibleFamilyIdentifier>>,
    /// Optional override for `record_key`.
    pub record_key: Option<Option<StageIdempotencyKey>>,
}

/// Builds a [`CompleterInternalError`] with valid deterministic defaults.
#[must_use]
pub fn build_completer_internal_error(
    overrides: CompleterInternalErrorOverrides,
) -> CompleterInternalError {
    CompleterInternalError {
        kind: overrides
            .kind
            .unwrap_or(CompleterInternalFailureKind::MissingStageBinding),
        target_kind: overrides
            .target_kind
            .unwrap_or(CompleterPassTargetKind::StageLeasesBatch),
        family: overrides.family.unwrap_or(None),
        record_key: overrides.record_key.unwrap_or(None),
    }
}

/// Override bundle for [`build_completer_escalation_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompleterEscalationConfigOverrides {
    /// Optional override for `identifier`.
    pub identifier: Option<OperatorEscalationIdentifier>,
    /// Optional override for `protocol_profile`.
    pub protocol_profile: Option<EscalationProtocolProfile>,
    /// Optional override for `compatibility_status`.
    pub compatibility_status: Option<EscalationCompatibilityStatus>,
    /// Optional override for `attempt_count`.
    pub attempt_count: Option<u32>,
    /// Optional override for `protocol_anchor`.
    pub protocol_anchor: Option<Option<ProtocolEscalationAnchor>>,
}

/// Builds a valid host-only [`CompleterEscalationConfig`].
#[must_use]
pub fn build_completer_escalation_config(
    overrides: CompleterEscalationConfigOverrides,
) -> CompleterEscalationConfig {
    CompleterEscalationConfig {
        identifier: overrides
            .identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        protocol_profile: overrides
            .protocol_profile
            .unwrap_or(EscalationProtocolProfile::HostOnly),
        compatibility_status: overrides
            .compatibility_status
            .unwrap_or(EscalationCompatibilityStatus::SuiteAdmitted),
        attempt_count: overrides.attempt_count.unwrap_or(1_u32),
        protocol_anchor: overrides.protocol_anchor.unwrap_or(None),
    }
}

/// Override bundle for [`build_completer_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompleterParamsOverrides {
    /// Optional override for `completer_run_key`.
    pub completer_run_key: Option<StageIdempotencyKey>,
    /// Optional override for `clock_config`.
    pub clock_config: Option<SagaClockConfig>,
    /// Optional override for `store_identifier`.
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional override for `store_plan_params`.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional override for `saga_record_version`.
    pub saga_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional override for `escalation_config`.
    pub escalation_config: Option<CompleterEscalationConfig>,
    /// Optional override for `drain_deadline`.
    pub drain_deadline: Option<Option<SagaDrainDeadline>>,
    /// Optional override for `scan_batch_limit`.
    pub scan_batch_limit: Option<u16>,
}

/// Builds a valid [`CompleterParams`] with deterministic defaults.
#[must_use]
pub fn build_completer_params(overrides: CompleterParamsOverrides) -> CompleterParams {
    CompleterParams {
        completer_run_key: overrides
            .completer_run_key
            .unwrap_or_else(|| default_key(IdempotencyScopeKind::SagaRun)),
        clock_config: overrides
            .clock_config
            .unwrap_or_else(|| build_saga_clock_config(SagaClockConfigOverrides::default())),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(|| build_idempotency_store_plan_params(Default::default())),
        saga_record_version: overrides
            .saga_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        escalation_config: overrides.escalation_config.unwrap_or_else(|| {
            build_completer_escalation_config(CompleterEscalationConfigOverrides::default())
        }),
        drain_deadline: overrides.drain_deadline.unwrap_or(None),
        scan_batch_limit: overrides
            .scan_batch_limit
            .unwrap_or(MIN_COMPLETER_SCAN_BATCH_RECORDS.saturating_add(15)),
    }
}

/// Override bundle for [`build_lapsed_saga_reconcile_binding`].
#[derive(Default)]
pub struct LapsedSagaReconcileBindingOverrides<'a> {
    /// Optional override for `reconcile_input`.
    pub reconcile_input: Option<ReconcileLapsedSagaInput<'a>>,
    /// Optional override for `degraded_dependency_override`.
    pub degraded_dependency_override: Option<Option<DegradedDependencyKind>>,
    /// Optional override for `recovery_action_override`.
    pub recovery_action_override: Option<Option<OperatorRecoveryAction>>,
}

/// Builds a [`LapsedSagaReconcileBinding`] taking handed `runner_params` ahead of `overrides`.
#[must_use]
pub fn build_lapsed_saga_reconcile_binding<'a>(
    runner_params: SagaRunnerParams<'a>,
    overrides: LapsedSagaReconcileBindingOverrides<'a>,
) -> LapsedSagaReconcileBinding<'a> {
    LapsedSagaReconcileBinding {
        runner_params,
        reconcile_input: overrides.reconcile_input.unwrap_or_else(|| {
            build_reconcile_lapsed_saga_input(ReconcileLapsedSagaInputOverrides::default())
        }),
        degraded_dependency_override: overrides.degraded_dependency_override.unwrap_or(None),
        recovery_action_override: overrides.recovery_action_override.unwrap_or(None),
    }
}

/// Override bundle for [`build_lapsed_stage_reconcile_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LapsedStageReconcileBindingOverrides {
    /// Optional override for `degraded_dependency_override`.
    pub degraded_dependency_override: Option<Option<DegradedDependencyKind>>,
    /// Optional override for `recovery_action_override`.
    pub recovery_action_override: Option<Option<OperatorRecoveryAction>>,
}

/// Builds a [`LapsedStageReconcileBinding`] taking handed `invocation` ahead of `overrides`.
#[must_use]
pub fn build_lapsed_stage_reconcile_binding(
    invocation: StageReconcileInvocation,
    overrides: LapsedStageReconcileBindingOverrides,
) -> LapsedStageReconcileBinding {
    LapsedStageReconcileBinding {
        invocation,
        degraded_dependency_override: overrides.degraded_dependency_override.unwrap_or(None),
        recovery_action_override: overrides.recovery_action_override.unwrap_or(None),
    }
}

/// Override bundle for [`build_saga_runs_sweep_input`].
#[derive(Default)]
pub struct SagaRunsSweepInputOverrides<'a> {
    /// Optional override for `resume_after_key`.
    pub resume_after_key: Option<Option<StageIdempotencyKey>>,
    /// Optional override for `filter`.
    pub filter: Option<Option<LapsedRecordFilter>>,
    /// Optional override for `saga_bindings`.
    pub saga_bindings: Option<LapsedSagaBindingMap<'a>>,
}

/// Builds a [`SagaRunsSweepInput`] with empty default bindings.
#[must_use]
pub fn build_saga_runs_sweep_input<'a>(
    overrides: SagaRunsSweepInputOverrides<'a>,
) -> SagaRunsSweepInput<'a> {
    SagaRunsSweepInput {
        resume_after_key: overrides.resume_after_key.unwrap_or(None),
        filter: overrides.filter.unwrap_or(None),
        saga_bindings: overrides.saga_bindings.unwrap_or_default(),
    }
}

/// Override bundle for [`build_stage_leases_sweep_input`].
#[derive(Default)]
pub struct StageLeasesSweepInputOverrides {
    /// Optional override for `resume_after_key`.
    pub resume_after_key: Option<Option<StageIdempotencyKey>>,
    /// Optional override for `filter`.
    pub filter: Option<Option<LapsedRecordFilter>>,
    /// Optional override for `stage_bindings`.
    pub stage_bindings: Option<LapsedStageBindingMap>,
}

/// Builds a [`StageLeasesSweepInput`] with empty default bindings.
#[must_use]
pub fn build_stage_leases_sweep_input(
    overrides: StageLeasesSweepInputOverrides,
) -> StageLeasesSweepInput {
    StageLeasesSweepInput {
        resume_after_key: overrides.resume_after_key.unwrap_or(None),
        filter: overrides.filter.unwrap_or(None),
        stage_bindings: overrides.stage_bindings.unwrap_or_default(),
    }
}

/// Override bundle for [`build_direct_stage_reconcile_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectStageReconcileInputOverrides {
    /// Optional override for `fallback_stage_key`.
    pub fallback_stage_key: Option<StageIdempotencyKey>,
    /// Optional override for `fallback_fencing_token`.
    pub fallback_fencing_token: Option<FencingToken>,
    /// Optional override for `fallback_input_fingerprint`.
    pub fallback_input_fingerprint: Option<InputFingerprint>,
    /// Optional override for `degraded_dependency_override`.
    pub degraded_dependency_override: Option<Option<DegradedDependencyKind>>,
    /// Optional override for `recovery_action_override`.
    pub recovery_action_override: Option<Option<OperatorRecoveryAction>>,
}

/// Builds a [`DirectStageReconcileInput`] taking handed `invocation` ahead of `overrides`.
#[must_use]
pub fn build_direct_stage_reconcile_input(
    invocation: StageReconcileInvocation,
    overrides: DirectStageReconcileInputOverrides,
) -> DirectStageReconcileInput {
    DirectStageReconcileInput {
        invocation,
        fallback_stage_key: overrides
            .fallback_stage_key
            .unwrap_or_else(|| default_key(IdempotencyScopeKind::StageExecution)),
        fallback_fencing_token: overrides
            .fallback_fencing_token
            .unwrap_or_else(FencingToken::initial),
        fallback_input_fingerprint: overrides
            .fallback_input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        degraded_dependency_override: overrides.degraded_dependency_override.unwrap_or(None),
        recovery_action_override: overrides.recovery_action_override.unwrap_or(None),
    }
}

/// Override bundle for [`build_completer_payload`].
#[derive(Default)]
pub struct CompleterPayloadOverrides<'a> {
    /// Optional override for `target`.
    pub target: Option<CompleterPassTarget<'a>>,
}

/// Builds a [`CompleterPayload`] defaulting to an empty `StageLeasesBatch` sweep.
#[must_use]
pub fn build_completer_payload<'a>(
    overrides: CompleterPayloadOverrides<'a>,
) -> CompleterPayload<'a> {
    CompleterPayload {
        target: overrides.target.unwrap_or_else(|| {
            CompleterPassTarget::StageLeasesBatch(Box::new(build_stage_leases_sweep_input(
                StageLeasesSweepInputOverrides::default(),
            )))
        }),
    }
}

/// Override bundle for [`build_completer_escalation_record`].
#[derive(Default)]
pub struct CompleterEscalationRecordOverrides {
    /// Optional override for `incident_kind`.
    pub incident_kind: Option<OperatorEscalationIncidentKind>,
    /// Optional override for `failed_capability`.
    pub failed_capability: Option<EscalatedCapabilityKind>,
    /// Optional override for `degraded_dependency`.
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional override for `compatibility_status`.
    pub compatibility_status: Option<EscalationCompatibilityStatus>,
    /// Optional override for `durable_job_state`.
    pub durable_job_state: Option<EscalatedDurableJobState>,
    /// Optional override for `recovery_action`.
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional override for `escalation_key`.
    pub escalation_key: Option<StageIdempotencyKey>,
    /// Optional override for `escalation_receipt`.
    pub escalation_receipt: Option<OperatorEscalationOutput>,
    /// Optional override for `saga_alert_checkpointed`.
    pub saga_alert_checkpointed: Option<bool>,
    /// Optional override for `unresolvable_cause`.
    pub unresolvable_cause: Option<CompleterUnresolvableCause>,
}

/// Builds a valid [`CompleterEscalationRecord`].
#[must_use]
pub fn build_completer_escalation_record(
    overrides: CompleterEscalationRecordOverrides,
) -> CompleterEscalationRecord {
    CompleterEscalationRecord {
        incident_kind: overrides
            .incident_kind
            .unwrap_or(OperatorEscalationIncidentKind::UnresolvableLease),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(EscalatedCapabilityKind::ContentAddressedCas),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalFilesystem),
        compatibility_status: overrides
            .compatibility_status
            .unwrap_or(EscalationCompatibilityStatus::SuiteAdmitted),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::InspectStoreRootPermissions),
        escalation_key: overrides
            .escalation_key
            .unwrap_or_else(|| default_key(IdempotencyScopeKind::InnerFamilyCall)),
        escalation_receipt: overrides.escalation_receipt.unwrap_or_else(|| {
            build_operator_escalation_output(OperatorEscalationOutputOverrides::default())
        }),
        saga_alert_checkpointed: overrides.saga_alert_checkpointed.unwrap_or(false),
        unresolvable_cause: overrides.unresolvable_cause.unwrap_or_else(|| {
            CompleterUnresolvableCause::OpaqueError(Box::new(build_completer_internal_error(
                CompleterInternalErrorOverrides::default(),
            )))
        }),
    }
}

/// Override bundle for [`build_completer_escalation_failure_record`].
#[derive(Default)]
pub struct CompleterEscalationFailureRecordOverrides {
    /// Optional override for `failure_stage`.
    pub failure_stage: Option<CompleterEscalationFailureStage>,
    /// Optional override for `incident_kind`.
    pub incident_kind: Option<OperatorEscalationIncidentKind>,
    /// Optional override for `failed_capability`.
    pub failed_capability: Option<EscalatedCapabilityKind>,
    /// Optional override for `degraded_dependency`.
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional override for `durable_job_state`.
    pub durable_job_state: Option<EscalatedDurableJobState>,
    /// Optional override for `recovery_action`.
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional override for `escalation_receipt`.
    pub escalation_receipt: Option<Option<OperatorEscalationOutput>>,
    /// Optional override for `dispatch_error`.
    pub dispatch_error: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    /// Optional override for `unresolvable_cause`.
    pub unresolvable_cause: Option<CompleterUnresolvableCause>,
}

/// Builds a valid [`CompleterEscalationFailureRecord`].
#[must_use]
pub fn build_completer_escalation_failure_record(
    overrides: CompleterEscalationFailureRecordOverrides,
) -> CompleterEscalationFailureRecord {
    CompleterEscalationFailureRecord {
        failure_stage: overrides
            .failure_stage
            .unwrap_or(CompleterEscalationFailureStage::OperatorEscalationCall),
        incident_kind: overrides
            .incident_kind
            .unwrap_or(OperatorEscalationIncidentKind::UnresolvableLease),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(EscalatedCapabilityKind::ContentAddressedCas),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalFilesystem),
        durable_job_state: overrides
            .durable_job_state
            .unwrap_or(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::InspectStoreRootPermissions),
        escalation_receipt: overrides.escalation_receipt.unwrap_or(None),
        dispatch_error: overrides.dispatch_error.unwrap_or_else(|| {
            Box::new(build_completer_internal_error(
                CompleterInternalErrorOverrides::default(),
            ))
        }),
        unresolvable_cause: overrides.unresolvable_cause.unwrap_or_else(|| {
            CompleterUnresolvableCause::OpaqueError(Box::new(build_completer_internal_error(
                CompleterInternalErrorOverrides::default(),
            )))
        }),
    }
}

/// Override bundle for [`build_stage_batch_escalation_record`].
#[derive(Default)]
pub struct StageBatchEscalationRecordOverrides {
    /// Optional override for `stage_output`.
    pub stage_output: Option<StageReconcileOutput>,
    /// Optional override for `escalations`.
    pub escalations: Option<Vec<StageBatchEscalationDispatch>>,
}

/// Builds a valid [`StageBatchEscalationRecord`].
#[must_use]
pub fn build_stage_batch_escalation_record(
    overrides: StageBatchEscalationRecordOverrides,
) -> StageBatchEscalationRecord {
    StageBatchEscalationRecord {
        stage_output: overrides.stage_output.unwrap_or_else(|| {
            StageReconcileOutput::IdentityStage(Box::new(build_identity_stage_reconcile_report(
                IdentityStageReconcileReportOverrides::default(),
            )))
        }),
        escalations: overrides.escalations.unwrap_or_default(),
    }
}

/// Override bundle for [`build_completer_record_entry`].
#[derive(Default)]
pub struct CompleterRecordEntryOverrides {
    /// Optional override for `record_key`.
    pub record_key: Option<StageIdempotencyKey>,
    /// Optional override for `table_kind`.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional override for `family`.
    pub family: Option<Option<CompleterIrreversibleFamilyIdentifier>>,
    /// Optional override for `lapsed_fencing_token`.
    pub lapsed_fencing_token: Option<Option<FencingToken>>,
    /// Optional override for `outcome`.
    pub outcome: Option<CompleterRecordOutcome>,
}

/// Builds a valid [`CompleterRecordEntry`].
#[must_use]
pub fn build_completer_record_entry(
    overrides: CompleterRecordEntryOverrides,
) -> CompleterRecordEntry {
    CompleterRecordEntry {
        record_key: overrides
            .record_key
            .unwrap_or_else(|| default_key(IdempotencyScopeKind::StageExecution)),
        table_kind: overrides
            .table_kind
            .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        family: overrides.family.unwrap_or(None),
        lapsed_fencing_token: overrides.lapsed_fencing_token.unwrap_or(None),
        outcome: overrides
            .outcome
            .unwrap_or(CompleterRecordOutcome::SkippedAbsent),
    }
}

/// Override bundle for [`build_completer_pass_report`].
#[derive(Default)]
pub struct CompleterPassReportOverrides {
    /// Optional override for `target_kind`.
    pub target_kind: Option<CompleterPassTargetKind>,
    /// Optional override for `table_kind`.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional override for `completer_run_key`.
    pub completer_run_key: Option<StageIdempotencyKey>,
    /// Optional override for `started_at_unix_millis`.
    pub started_at_unix_millis: Option<u64>,
    /// Optional override for `completed_at_unix_millis`.
    pub completed_at_unix_millis: Option<u64>,
    /// Optional override for `store_observed_at_unix_millis`.
    pub store_observed_at_unix_millis: Option<Option<u64>>,
    /// Optional override for `next_cursor`.
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
    /// Optional override for `drain_deadline_reached`.
    pub drain_deadline_reached: Option<bool>,
    /// Optional override for `entries`.
    pub entries: Option<Vec<CompleterRecordEntry>>,
}

/// Builds a valid [`CompleterPassReport`] with deterministic defaults.
#[must_use]
pub fn build_completer_pass_report(overrides: CompleterPassReportOverrides) -> CompleterPassReport {
    CompleterPassReport {
        target_kind: overrides
            .target_kind
            .unwrap_or(CompleterPassTargetKind::StageLeasesBatch),
        table_kind: overrides
            .table_kind
            .unwrap_or(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
        completer_run_key: overrides
            .completer_run_key
            .unwrap_or_else(|| default_key(IdempotencyScopeKind::SagaRun)),
        started_at_unix_millis: overrides
            .started_at_unix_millis
            .unwrap_or(DEFAULT_START_UNIX_MILLIS),
        completed_at_unix_millis: overrides
            .completed_at_unix_millis
            .unwrap_or(DEFAULT_END_UNIX_MILLIS),
        store_observed_at_unix_millis: overrides
            .store_observed_at_unix_millis
            .unwrap_or(Some(DEFAULT_START_UNIX_MILLIS)),
        next_cursor: overrides.next_cursor.unwrap_or(None),
        drain_deadline_reached: overrides.drain_deadline_reached.unwrap_or(false),
        entries: overrides.entries.unwrap_or_default(),
    }
}

/// Standalone function mock implementing [`ReconcileLapsedLeasesFn`] with zero extra parameters or hidden state.
pub fn mock_reconcile_lapsed_leases<'a>(
    _deps: &'a CompleterDeps<'a>,
    _params: CompleterParams,
    _payload: CompleterPayload<'a>,
) -> CompleterPassFuture<'a> {
    let _: ReconcileLapsedLeasesFn = mock_reconcile_lapsed_leases;
    Box::pin(ready(Ok(build_completer_pass_report(
        CompleterPassReportOverrides::default(),
    ))))
}
