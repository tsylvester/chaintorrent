//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and production-typed function mock [`mock_reconcile_cas`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::ready;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, InputFingerprint, ObservedSettlementFactKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, build_idempotency_store_call_deps};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use protocol_products::merkle_commitment::{CtMerkle512Root, build_ct_merkle_512_root};

use crate::declaration::{
    CasIdentifier, CasInputSlotForms, CasMemberDeclaration, CasOperationKind, CasStagePlanParams,
    build_cas_input_slot_forms, build_cas_member_declaration, build_cas_stage_plan_params,
};
use crate::error::{
    CasDisposition, CasError, CasErrorCauseInput, CasErrorConstructorParamsOverrides,
    CasRefusalDetail, CasTicketEligibleRefusalDetail, build_cas_error,
};
use crate::port::{CasCommitArtifactOutputOverrides, CasOutput, build_cas_commit_artifact_output};

use super::interface::{
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CasObservedFactFrame,
    CasObservedFactFrameConstructorParams, CasOutcomeSlotFrame,
    CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotSource, CasReconcileCommittedReport,
    CasReconcileDeps, CasReconcileError, CasReconcileErrorRecoverySplit, CasReconcileExecutionPath,
    CasReconcileFuture, CasReconcileMemberMap, CasReconcileParams, CasReconcilePayload,
    CasReconcileRegisteredMember, CasReconcileReplayReport, CasReconcileRetryMode,
    CasReconcileSettledFailure, CasReconcileSuccessReturn, CasReconcileUnresolvedCause,
    CasReconcileUnresolvedFailure, CasRootTargetedOperationKind, CasValidObservedFactParams,
    SharedCasPort,
};

const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_070_000;
const DEFAULT_OBSERVED_FACT_BYTES: &[u8] = &[
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
    CasOperationKind::CommitArtifact.wire_code(),
    0_u8,
];

fn default_reconcile_store_plan_params() -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

fn default_settled_fencing_token() -> FencingToken {
    build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
}

fn default_commit_output() -> CasOutput {
    CasOutput::CommitArtifact(build_cas_commit_artifact_output(
        CasCommitArtifactOutputOverrides {
            settled_fencing_token: Some(default_settled_fencing_token()),
            ..Default::default()
        },
    ))
}

/// Optional field overrides for [`build_cas_reconcile_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasReconcileRegisteredMemberOverrides {
    /// Optional replacement cohesive [`CasMemberDeclaration`].
    pub declaration: Option<CasMemberDeclaration>,
}

/// Builds a valid [`CasReconcileRegisteredMember`] taking handed `port` ahead of `overrides` in field order.
#[must_use]
pub fn build_cas_reconcile_registered_member(
    port: SharedCasPort,
    overrides: CasReconcileRegisteredMemberOverrides,
) -> CasReconcileRegisteredMember {
    CasReconcileRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_cas_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_cas_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct CasReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub store_call_deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`CasReconcileMemberMap`].
    pub cas_members: Option<CasReconcileMemberMap>,
}

/// Builds a valid [`CasReconcileDeps`] defaulting to empty store and CAS member maps.
#[must_use]
pub fn build_cas_reconcile_deps(overrides: CasReconcileDepsOverrides) -> CasReconcileDeps {
    CasReconcileDeps {
        store_call_deps: overrides
            .store_call_deps
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
        cas_members: overrides.cas_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cas_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasReconcileParamsOverrides {
    /// Optional replacement [`CasIdentifier`].
    pub cas_identifier: Option<CasIdentifier>,
    /// Optional replacement [`CasStagePlanParams`].
    pub cas_plan_params: Option<CasStagePlanParams>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement holder [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds a valid [`CasReconcileParams`] admitting `CommitArtifact`, `ResumeStageByKey`, and `SettleStageOutcome`.
#[must_use]
pub fn build_cas_reconcile_params(overrides: CasReconcileParamsOverrides) -> CasReconcileParams {
    CasReconcileParams {
        cas_identifier: overrides
            .cas_identifier
            .unwrap_or(CasIdentifier::Filesystem),
        cas_plan_params: overrides
            .cas_plan_params
            .unwrap_or_else(|| build_cas_stage_plan_params(Default::default())),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(default_reconcile_store_plan_params),
    }
}

/// Optional field overrides for [`build_cas_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasReconcilePayloadOverrides {
    /// Optional replacement enclosing run [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement target execution [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement [`CasInputSlotForms`].
    pub input_forms: Option<CasInputSlotForms>,
    /// Optional replacement `Option<InputFingerprint>`.
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `Option<CtMerkle512Root>`.
    pub expected_target_root: Option<Option<CtMerkle512Root>>,
    /// Optional replacement [`CasReconcileRetryMode`].
    pub retry_mode: Option<CasReconcileRetryMode>,
}

/// Builds a valid [`CasReconcilePayload`] aligned with default `CommitArtifact` stage parameters.
#[must_use]
pub fn build_cas_reconcile_payload(overrides: CasReconcilePayloadOverrides) -> CasReconcilePayload {
    CasReconcilePayload {
        run_key: overrides.run_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            })
        }),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_cas_input_slot_forms(Default::default())),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        expected_target_root: overrides
            .expected_target_root
            .unwrap_or_else(|| Some(build_ct_merkle_512_root(Default::default()))),
        retry_mode: overrides
            .retry_mode
            .unwrap_or(CasReconcileRetryMode::KeyOnly),
    }
}

/// Optional field overrides for [`build_cas_reconcile_committed_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasReconcileCommittedReportOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`CasIdentifier`].
    pub cas_identifier: Option<CasIdentifier>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`CasReconcileExecutionPath`].
    pub execution_path: Option<CasReconcileExecutionPath>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement validated [`CasOutput`].
    pub cas_output: Option<CasOutput>,
}

/// Builds a valid [`CasReconcileCommittedReport`] defaulting to `DirectResume` on `CommitArtifact`.
#[must_use]
pub fn build_cas_reconcile_committed_report(
    overrides: CasReconcileCommittedReportOverrides,
) -> CasReconcileCommittedReport {
    CasReconcileCommittedReport {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        cas_identifier: overrides
            .cas_identifier
            .unwrap_or(CasIdentifier::Filesystem),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        execution_path: overrides
            .execution_path
            .unwrap_or(CasReconcileExecutionPath::DirectResume),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_settled_fencing_token),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        cas_output: overrides.cas_output.unwrap_or_else(default_commit_output),
    }
}

/// Optional field overrides for [`build_cas_reconcile_replay_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasReconcileReplayReportOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`CasIdentifier`].
    pub cas_identifier: Option<CasIdentifier>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement validated [`CasOutput`].
    pub cas_output: Option<CasOutput>,
}

/// Builds a valid [`CasReconcileReplayReport`] defaulting to a settled `CommitArtifact` output.
#[must_use]
pub fn build_cas_reconcile_replay_report(
    overrides: CasReconcileReplayReportOverrides,
) -> CasReconcileReplayReport {
    CasReconcileReplayReport {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        cas_identifier: overrides
            .cas_identifier
            .unwrap_or(CasIdentifier::Filesystem),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_settled_fencing_token),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        cas_output: overrides.cas_output.unwrap_or_else(default_commit_output),
    }
}

/// Empty field overrides for [`build_cas_outcome_slot_frame_constructor_params`] (the borrowed `source` field is handed ahead of `overrides`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasOutcomeSlotFrameConstructorParamsOverrides {}

/// Builds a valid [`CasOutcomeSlotFrameConstructorParams`] taking handed `source` ahead of `overrides`.
#[must_use]
pub const fn build_cas_outcome_slot_frame_constructor_params<'a>(
    source: CasOutcomeSlotSource<'a>,
    _overrides: CasOutcomeSlotFrameConstructorParamsOverrides,
) -> CasOutcomeSlotFrameConstructorParams<'a> {
    CasOutcomeSlotFrameConstructorParams { source }
}

/// Optional field overrides for [`build_cas_outcome_slot_frame`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasOutcomeSlotFrameOverrides {
    /// Optional replacement validated mutating [`CasOutput`] to frame.
    pub cas_output: Option<CasOutput>,
}

/// Builds a valid [`CasOutcomeSlotFrame`] encoding a receipt-conforming mutating [`CasOutput`].
#[must_use]
pub fn build_cas_outcome_slot_frame(
    overrides: CasOutcomeSlotFrameOverrides,
) -> CasOutcomeSlotFrame {
    let cas_output = overrides.cas_output.unwrap_or_else(default_commit_output);
    CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
        source: CasOutcomeSlotSource::MutatingOutput(&cas_output),
    })
    .expect("default or overridden mutating CasOutput constructs a valid CasOutcomeSlotFrame")
}

/// Optional field overrides for [`build_cas_observed_fact_frame_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasObservedFactFrameConstructorParamsOverrides<'a> {
    /// Optional replacement borrowed observed-fact bytes.
    pub encoded_bytes: Option<&'a [u8]>,
}

/// Builds a valid [`CasObservedFactFrameConstructorParams`] defaulting to a `3`-byte `V1` `CommitArtifact` rootless observed-fact frame.
#[must_use]
pub const fn build_cas_observed_fact_frame_constructor_params<'a>(
    overrides: CasObservedFactFrameConstructorParamsOverrides<'a>,
) -> CasObservedFactFrameConstructorParams<'a> {
    let encoded_bytes = match overrides.encoded_bytes {
        Some(bytes) => bytes,
        None => DEFAULT_OBSERVED_FACT_BYTES,
    };
    CasObservedFactFrameConstructorParams { encoded_bytes }
}

/// Optional field overrides for [`build_cas_observed_fact_frame`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasObservedFactFrameOverrides {
    /// Optional replacement [`CasValidObservedFactParams`].
    pub params: Option<CasValidObservedFactParams>,
}

/// Builds a valid [`CasObservedFactFrame`] defaulting to a `CommitArtifact` frame with a verified `CtMerkle512Root`.
#[must_use]
pub fn build_cas_observed_fact_frame(
    overrides: CasObservedFactFrameOverrides,
) -> CasObservedFactFrame {
    let params = overrides
        .params
        .unwrap_or_else(|| CasValidObservedFactParams::RootTargeted {
            operation: CasRootTargetedOperationKind::CommitArtifact,
            target_root: Some(build_ct_merkle_512_root(Default::default())),
        });
    CasObservedFactFrame::from_valid(params)
}

/// Optional field overrides for [`build_cas_reconcile_settled_failure`].
#[derive(Debug, Default)]
pub struct CasReconcileSettledFailureOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement [`ObservedSettlementFactKind`].
    pub observed_fact_kind: Option<ObservedSettlementFactKind>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement definitive [`CasError`].
    pub cas_error: Option<CasError>,
    /// Optional replacement `Option<SingleUseWrapper>` released on `NoEffectObserved`.
    pub released_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasReconcileSettledFailure`] defaulting to a `NoEffectObserved` symlink refusal with no released ticket.
#[must_use]
pub fn build_cas_reconcile_settled_failure(
    overrides: CasReconcileSettledFailureOverrides,
) -> CasReconcileSettledFailure {
    CasReconcileSettledFailure {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(default_settled_fencing_token),
        observed_fact_kind: overrides
            .observed_fact_kind
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        cas_error: overrides.cas_error.unwrap_or_else(|| {
            build_cas_error(CasErrorConstructorParamsOverrides {
                disposition: Some(CasDisposition::ValueRefusal),
                operation: Some(CasOperationKind::CommitArtifact),
                cause: Some(CasErrorCauseInput::Refusal {
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasRefusalDetail::SymlinkEntryRejected,
                }),
                unconsumed_single_use_ticket: Some(None),
            })
        }),
        released_single_use_ticket: overrides.released_single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_reconcile_unresolved_failure`].
#[derive(Debug, Default)]
pub struct CasReconcileUnresolvedFailureOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement [`CasReconcileExecutionPath`].
    pub execution_path: Option<CasReconcileExecutionPath>,
    /// Optional replacement [`CasReconcileUnresolvedCause`].
    pub cause: Option<CasReconcileUnresolvedCause>,
}

/// Builds a valid [`CasReconcileUnresolvedFailure`] defaulting to a `DirectResume` pre-effect `CasError` cause.
#[must_use]
pub fn build_cas_reconcile_unresolved_failure(
    overrides: CasReconcileUnresolvedFailureOverrides,
) -> CasReconcileUnresolvedFailure {
    CasReconcileUnresolvedFailure {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(default_settled_fencing_token),
        execution_path: overrides
            .execution_path
            .unwrap_or(CasReconcileExecutionPath::DirectResume),
        cause: overrides.cause.unwrap_or_else(|| {
            CasReconcileUnresolvedCause::CasExecution(Box::new(build_cas_error(
                CasErrorConstructorParamsOverrides {
                    disposition: Some(CasDisposition::PreEffectFailure),
                    operation: Some(CasOperationKind::CommitArtifact),
                    cause: Some(CasErrorCauseInput::Refusal {
                        member: Some(CasIdentifier::Filesystem),
                        detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected
                            .into_refusal_detail(),
                    }),
                    unconsumed_single_use_ticket: Some(None),
                },
            )))
        }),
    }
}

/// Optional field overrides for [`build_cas_reconcile_error_recovery_split`].
#[derive(Debug, Default)]
pub struct CasReconcileErrorRecoverySplitOverrides {
    /// Optional replacement [`CasReconcileError`].
    pub error: Option<CasReconcileError>,
    /// Optional replacement moved `Option<SingleUseWrapper>`.
    pub unconsumed_single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid [`CasReconcileErrorRecoverySplit`] defaulting to a `SettledCasFailure` with `None` residual ticket.
#[must_use]
pub fn build_cas_reconcile_error_recovery_split(
    overrides: CasReconcileErrorRecoverySplitOverrides,
) -> CasReconcileErrorRecoverySplit {
    CasReconcileErrorRecoverySplit {
        error: overrides.error.unwrap_or_else(|| {
            CasReconcileError::SettledCasFailure(Box::new(build_cas_reconcile_settled_failure(
                Default::default(),
            )))
        }),
        unconsumed_single_use_ticket: overrides.unconsumed_single_use_ticket.unwrap_or(None),
    }
}

/// Production-typed standalone function mock implementing [`super::CasReconcileFn`] with identical signature, zero extra parameters, and zero call-recording state.
#[must_use]
pub fn mock_reconcile_cas<'a>(
    _deps: &'a CasReconcileDeps,
    _params: CasReconcileParams,
    _payload: CasReconcilePayload,
) -> CasReconcileFuture<'a> {
    Box::pin(ready(Ok(CasReconcileSuccessReturn::ReconciledCommitted(
        Box::new(build_cas_reconcile_committed_report(Default::default())),
    ))))
}
