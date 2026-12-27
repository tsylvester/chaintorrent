//! Owned-object `<Type>Overrides`, `build_<type>` builders, and `mock_run_saga` function mock for [`super`].

use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherPlanParams,
    AtRestCipherPlanParamsOverrides, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestErasureReceiptProduct, build_at_rest_cipher_plan_params,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseWrapper, build_single_use_wrapper,
};
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, SagaRunProgressRecord,
    build_idempotency_store_plan_params,
};
use protocol_products::deployment_identity::{PrincipalId, build_principal_id};

use crate::error::{OrchestratorFamilyIdentifier, SlotName, StageId, build_slot_name};
use crate::fold::FoldedPlan;
use crate::plan_intake::{PlanName, build_plan_name};

use super::interface::{
    EmptySagaFamilyCallDepsParams, FreshSagaRunInput, QueuedSingleUseInput,
    QueuedSingleUseInputMap, ReconcileLapsedSagaInput, SagaAtRestCustodyConfig, SagaClockConfig,
    SagaCompletionStatus, SagaCustodyConfig, SagaDrainDeadline, SagaExecutionMode,
    SagaExecutionPhase, SagaInternalFailureKind, SagaRunOutput, SagaRunnerFuture,
    SagaRunnerInternalError, SagaRunnerParams, SagaRunnerPayload, StageInvocationMap,
    StageOutputMap,
};
use super::interface_deps::SagaRunnerDeps;

pub use super::mock_deps::{
    SagaFamilyCallDepsOverrides, SagaRunnerDepsOverrides, build_saga_family_call_deps,
    build_saga_runner_deps,
};

/// Override bundle for [`build_empty_saga_family_call_deps_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmptySagaFamilyCallDepsParamsOverrides {}

/// Builds an [`EmptySagaFamilyCallDepsParams`].
#[must_use]
pub const fn build_empty_saga_family_call_deps_params(
    _overrides: EmptySagaFamilyCallDepsParamsOverrides,
) -> EmptySagaFamilyCallDepsParams {
    EmptySagaFamilyCallDepsParams {}
}

/// Override bundle for [`build_saga_runner_internal_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaRunnerInternalErrorOverrides {
    /// Optional override for `kind`.
    pub kind: Option<SagaInternalFailureKind>,
    /// Optional override for `phase`.
    pub phase: Option<SagaExecutionPhase>,
    /// Optional override for `stage_id`.
    pub stage_id: Option<Option<StageId>>,
    /// Optional override for `family`.
    pub family: Option<Option<OrchestratorFamilyIdentifier>>,
}

/// Builds a [`SagaRunnerInternalError`] with valid deterministic defaults.
#[must_use]
pub fn build_saga_runner_internal_error(
    overrides: SagaRunnerInternalErrorOverrides,
) -> SagaRunnerInternalError {
    SagaRunnerInternalError {
        kind: overrides
            .kind
            .unwrap_or(SagaInternalFailureKind::DrainDeadlineElapsed),
        phase: overrides
            .phase
            .unwrap_or(SagaExecutionPhase::DrainAbandoned),
        stage_id: overrides.stage_id.unwrap_or(None),
        family: overrides.family.unwrap_or(None),
    }
}

/// Override bundle for [`build_saga_clock_config`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SagaClockConfigOverrides {
    /// Optional override for `identifier`.
    pub identifier: Option<ClockIdentifier>,
    /// Optional override for `wall_clock_scope`.
    pub wall_clock_scope: Option<ClockAuthorityScope>,
    /// Optional override for `monotonic_scope`.
    pub monotonic_scope: Option<ClockAuthorityScope>,
}

/// Builds a [`SagaClockConfig`] defaulting to `OsClock` and `WallAndMonotonicReadOnly`.
#[must_use]
pub fn build_saga_clock_config(overrides: SagaClockConfigOverrides) -> SagaClockConfig {
    SagaClockConfig {
        identifier: overrides.identifier.unwrap_or(ClockIdentifier::OsClock),
        wall_clock_scope: overrides
            .wall_clock_scope
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadOnly),
        monotonic_scope: overrides
            .monotonic_scope
            .unwrap_or(ClockAuthorityScope::WallAndMonotonicReadOnly),
    }
}

/// Override bundle for [`build_saga_custody_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaCustodyConfigOverrides {
    /// Optional override for `store_identifier`.
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional override for `store_plan_params`.
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional override for `record_version`.
    pub record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds a [`SagaCustodyConfig`] with valid deterministic defaults.
#[must_use]
pub fn build_saga_custody_config(overrides: SagaCustodyConfigOverrides) -> SagaCustodyConfig {
    SagaCustodyConfig {
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(|| build_idempotency_store_plan_params(Default::default())),
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Override bundle for [`build_saga_at_rest_custody_config`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaAtRestCustodyConfigOverrides {
    /// Optional override for `cipher_identifier`.
    pub cipher_identifier: Option<AtRestCipherIdentifier>,
    /// Optional override for `seal_plan_params`.
    pub seal_plan_params: Option<AtRestCipherPlanParams>,
    /// Optional override for `erase_plan_params`.
    pub erase_plan_params: Option<AtRestCipherPlanParams>,
    /// Optional override for `context_form`.
    pub context_form: Option<AtRestContextFormDescriptor>,
    /// Optional override for `holder_principal`.
    pub holder_principal: Option<PrincipalId>,
    /// Optional override for `input_fingerprint`.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Builds a [`SagaAtRestCustodyConfig`] with valid deterministic defaults.
#[must_use]
pub fn build_saga_at_rest_custody_config(
    overrides: SagaAtRestCustodyConfigOverrides,
) -> SagaAtRestCustodyConfig {
    SagaAtRestCustodyConfig {
        cipher_identifier: overrides
            .cipher_identifier
            .unwrap_or(AtRestCipherIdentifier::Aes256Gcm),
        seal_plan_params: overrides.seal_plan_params.unwrap_or_else(|| {
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Seal),
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                ..Default::default()
            })
        }),
        erase_plan_params: overrides.erase_plan_params.unwrap_or_else(|| {
            build_at_rest_cipher_plan_params(AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                ..Default::default()
            })
        }),
        context_form: overrides
            .context_form
            .unwrap_or(AtRestContextFormDescriptor::InFlightLeaseEvm),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
    }
}

/// Override bundle for [`build_saga_drain_deadline`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SagaDrainDeadlineOverrides {
    /// Optional override for `deadline_monotonic_millis`.
    pub deadline_monotonic_millis: Option<u64>,
}

/// Builds a [`SagaDrainDeadline`] defaulting to `60_000` ms.
#[must_use]
pub fn build_saga_drain_deadline(overrides: SagaDrainDeadlineOverrides) -> SagaDrainDeadline {
    SagaDrainDeadline {
        deadline_monotonic_millis: overrides.deadline_monotonic_millis.unwrap_or(60_000_u64),
    }
}

/// Override bundle for [`build_saga_runner_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SagaRunnerParamsOverrides {
    /// Optional override for `run_idempotency_key`.
    pub run_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional override for `clock_config`.
    pub clock_config: Option<SagaClockConfig>,
    /// Optional override for `saga_custody`.
    pub saga_custody: Option<Option<SagaCustodyConfig>>,
    /// Optional override for `at_rest_custody`.
    pub at_rest_custody: Option<Option<SagaAtRestCustodyConfig>>,
    /// Optional override for `drain_deadline`.
    pub drain_deadline: Option<Option<SagaDrainDeadline>>,
}

/// Builds a [`SagaRunnerParams`] taking a handed `folded_plan` ahead of `overrides`.
#[must_use]
pub fn build_saga_runner_params<'a>(
    folded_plan: &'a FoldedPlan,
    overrides: SagaRunnerParamsOverrides,
) -> SagaRunnerParams<'a> {
    SagaRunnerParams {
        folded_plan,
        run_idempotency_key: overrides.run_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            })
        }),
        clock_config: overrides
            .clock_config
            .unwrap_or_else(|| build_saga_clock_config(Default::default())),
        saga_custody: overrides.saga_custody.unwrap_or(None),
        at_rest_custody: overrides.at_rest_custody.unwrap_or(None),
        drain_deadline: overrides.drain_deadline.unwrap_or(None),
    }
}

/// Override bundle for [`build_queued_single_use_input`].
#[derive(Default)]
pub struct QueuedSingleUseInputOverrides {
    /// Optional override for `slot_name`.
    pub slot_name: Option<SlotName>,
    /// Optional override for `custody_slot_index`.
    pub custody_slot_index: Option<u16>,
    /// Optional override for `encrypt_in_flight`.
    pub encrypt_in_flight: Option<bool>,
    /// Optional override for `wrapper`.
    pub wrapper: Option<SingleUseWrapper>,
}

/// Builds a [`QueuedSingleUseInput`] with valid deterministic defaults.
#[must_use]
pub fn build_queued_single_use_input(
    overrides: QueuedSingleUseInputOverrides,
) -> QueuedSingleUseInput {
    QueuedSingleUseInput {
        slot_name: overrides
            .slot_name
            .unwrap_or_else(|| build_slot_name(Default::default())),
        custody_slot_index: overrides.custody_slot_index.unwrap_or(0_u16),
        encrypt_in_flight: overrides.encrypt_in_flight.unwrap_or(false),
        wrapper: overrides
            .wrapper
            .unwrap_or_else(|| build_single_use_wrapper(Default::default())),
    }
}

/// Override bundle for [`build_fresh_saga_run_input`].
#[derive(Default)]
pub struct FreshSagaRunInputOverrides<'a> {
    /// Optional override for `forward_invocations`.
    pub forward_invocations: Option<StageInvocationMap<'a>>,
    /// Optional override for `compensation_invocations`.
    pub compensation_invocations: Option<StageInvocationMap<'a>>,
    /// Optional override for `finalizer_invocations`.
    pub finalizer_invocations: Option<StageInvocationMap<'a>>,
    /// Optional override for `queued_single_use_inputs`.
    pub queued_single_use_inputs: Option<QueuedSingleUseInputMap>,
}

/// Builds a [`FreshSagaRunInput`] defaulting all four maps to empty.
#[must_use]
pub fn build_fresh_saga_run_input<'a>(
    overrides: FreshSagaRunInputOverrides<'a>,
) -> FreshSagaRunInput<'a> {
    FreshSagaRunInput {
        forward_invocations: overrides.forward_invocations.unwrap_or_default(),
        compensation_invocations: overrides.compensation_invocations.unwrap_or_default(),
        finalizer_invocations: overrides.finalizer_invocations.unwrap_or_default(),
        queued_single_use_inputs: overrides.queued_single_use_inputs.unwrap_or_default(),
    }
}

/// Override bundle for [`build_reconcile_lapsed_saga_input`].
#[derive(Default)]
pub struct ReconcileLapsedSagaInputOverrides<'a> {
    /// Optional override for `compensation_invocations`.
    pub compensation_invocations: Option<StageInvocationMap<'a>>,
    /// Optional override for `finalizer_invocations`.
    pub finalizer_invocations: Option<StageInvocationMap<'a>>,
}

/// Builds a [`ReconcileLapsedSagaInput`] defaulting both maps to empty.
#[must_use]
pub fn build_reconcile_lapsed_saga_input<'a>(
    overrides: ReconcileLapsedSagaInputOverrides<'a>,
) -> ReconcileLapsedSagaInput<'a> {
    ReconcileLapsedSagaInput {
        compensation_invocations: overrides.compensation_invocations.unwrap_or_default(),
        finalizer_invocations: overrides.finalizer_invocations.unwrap_or_default(),
    }
}

/// Override bundle for [`build_saga_runner_payload`].
#[derive(Default)]
pub struct SagaRunnerPayloadOverrides<'a> {
    /// Optional override for `mode`.
    pub mode: Option<SagaExecutionMode<'a>>,
}

/// Builds a [`SagaRunnerPayload`] defaulting to an empty `FreshRun`.
#[must_use]
pub fn build_saga_runner_payload<'a>(
    overrides: SagaRunnerPayloadOverrides<'a>,
) -> SagaRunnerPayload<'a> {
    SagaRunnerPayload {
        mode: overrides.mode.unwrap_or_else(|| {
            SagaExecutionMode::FreshRun(Box::new(build_fresh_saga_run_input(Default::default())))
        }),
    }
}

/// Override bundle for [`build_saga_run_output`].
#[derive(Default)]
pub struct SagaRunOutputOverrides {
    /// Optional override for `plan_name`.
    pub plan_name: Option<PlanName>,
    /// Optional override for `run_idempotency_key`.
    pub run_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional override for `completion_status`.
    pub completion_status: Option<SagaCompletionStatus>,
    /// Optional override for `active_fencing_token`.
    pub active_fencing_token: Option<Option<FencingToken>>,
    /// Optional override for `final_progress`.
    pub final_progress: Option<Option<SagaRunProgressRecord>>,
    /// Optional override for `stage_outputs`.
    pub stage_outputs: Option<StageOutputMap>,
    /// Optional override for `compensation_outputs`.
    pub compensation_outputs: Option<StageOutputMap>,
    /// Optional override for `finalizer_outputs`.
    pub finalizer_outputs: Option<StageOutputMap>,
    /// Optional override for `custody_commit_receipts`.
    pub custody_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional override for `erasure_receipts`.
    pub erasure_receipts: Option<Vec<AtRestErasureReceiptProduct>>,
    /// Optional override for `started_at_unix_millis`.
    pub started_at_unix_millis: Option<u64>,
    /// Optional override for `completed_at_unix_millis`.
    pub completed_at_unix_millis: Option<u64>,
}

/// Builds a [`SagaRunOutput`] with valid deterministic defaults.
#[must_use]
pub fn build_saga_run_output(overrides: SagaRunOutputOverrides) -> SagaRunOutput {
    SagaRunOutput {
        plan_name: overrides
            .plan_name
            .unwrap_or_else(|| build_plan_name(Default::default())),
        run_idempotency_key: overrides.run_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            })
        }),
        completion_status: overrides
            .completion_status
            .unwrap_or(SagaCompletionStatus::Finished),
        active_fencing_token: overrides.active_fencing_token.unwrap_or(None),
        final_progress: overrides.final_progress.unwrap_or(None),
        stage_outputs: overrides.stage_outputs.unwrap_or_default(),
        compensation_outputs: overrides.compensation_outputs.unwrap_or_default(),
        finalizer_outputs: overrides.finalizer_outputs.unwrap_or_default(),
        custody_commit_receipts: overrides.custody_commit_receipts.unwrap_or_default(),
        erasure_receipts: overrides.erasure_receipts.unwrap_or_default(),
        started_at_unix_millis: overrides
            .started_at_unix_millis
            .unwrap_or(1_700_000_000_000_u64),
        completed_at_unix_millis: overrides
            .completed_at_unix_millis
            .unwrap_or(1_700_000_001_000_u64),
    }
}

/// Standalone production-typed function mock matching [`super::RunSagaFn`] with zero extra parameters or hidden call-recording state.
#[must_use]
pub fn mock_run_saga<'a>(
    _deps: &'a SagaRunnerDeps<'a>,
    _params: SagaRunnerParams<'a>,
    _payload: SagaRunnerPayload<'a>,
) -> SagaRunnerFuture<'a> {
    Box::pin(std::future::ready(Ok(build_saga_run_output(
        Default::default(),
    ))))
}
