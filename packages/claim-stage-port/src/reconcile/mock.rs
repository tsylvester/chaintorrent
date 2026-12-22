//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed function mock for [`super`] (zero mock variants on `ClaimStageIdentifier`, zero `port_substitute`, and zero `panic!`, `unwrap`, `expect`, or `unsafe`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyScopeKind, InputFingerprint,
    ObservedSettlementOutcome, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallParamsOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, build_idempotency_namespace, build_retention_and_lease_policy,
};
use idempotency_store_port::port::{
    SettledStageReplay, StageOutcomeSettledResponse, build_settled_stage_replay,
    build_stage_outcome_settled_response,
};

use crate::acceptance::{
    ClaimStageAcceptancePlanParams, ClaimStageInputForms, build_claim_stage_acceptance_plan_params,
    build_claim_stage_input_forms,
};
use crate::declaration::{
    ClaimStageIdentifier, ClaimStageMemberDeclaration, ClaimStageOperation,
    build_claim_stage_member_declaration,
};
use crate::port::{
    ClaimStageDeduplicationIdentity, ClaimStageOutput, build_claim_escrow_output,
    build_claim_stage_deduplication_identity,
};

use super::interface::{
    AlreadySettledClaimOutput, ClaimStageReconcileDeps, ClaimStageReconcileFuture,
    ClaimStageReconcileMemberMap, ClaimStageReconcileOutcome, ClaimStageReconcileParams,
    ClaimStageReconcilePayload, ClaimStageRegisteredReconcileMember,
    SettledClaimOutputReconciliation, SettledClaimRefusalReconciliation, SharedClaimStagePort,
};

/// Optional field overrides for [`build_claim_stage_registered_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageRegisteredReconcileMemberOverrides {
    /// Optional replacement [`ClaimStageMemberDeclaration`].
    pub declaration: Option<ClaimStageMemberDeclaration>,
}

/// Builds a valid [`ClaimStageRegisteredReconcileMember`] taking handed `port` ahead of `overrides` in field order.
#[must_use]
pub fn build_claim_stage_registered_reconcile_member(
    port: SharedClaimStagePort,
    overrides: ClaimStageRegisteredReconcileMemberOverrides,
) -> ClaimStageRegisteredReconcileMember {
    ClaimStageRegisteredReconcileMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_claim_stage_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_claim_stage_reconcile_deps`].
#[derive(Clone, Default)]
pub struct ClaimStageReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`ClaimStageReconcileMemberMap`].
    pub claim_members: Option<ClaimStageReconcileMemberMap>,
}

/// Builds a valid [`ClaimStageReconcileDeps`] defaulting to empty store and claim member maps.
#[must_use]
pub fn build_claim_stage_reconcile_deps(
    overrides: ClaimStageReconcileDepsOverrides,
) -> ClaimStageReconcileDeps {
    ClaimStageReconcileDeps {
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
        claim_members: overrides.claim_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_claim_stage_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageReconcileParamsOverrides {
    /// Optional replacement [`ClaimStageIdentifier`].
    pub member_id: Option<ClaimStageIdentifier>,
    /// Optional replacement [`ClaimStageAcceptancePlanParams`].
    pub acceptance_plan_params: Option<ClaimStageAcceptancePlanParams>,
    /// Optional replacement [`ClaimStageInputForms`].
    pub input_forms: Option<ClaimStageInputForms>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_params: Option<IdempotencyStoreCallParams>,
}

/// Builds valid [`ClaimStageReconcileParams`] aligned to default `ClaimEscrow` on `ChainPq` with `ResumeStageByKey` and `SettleStageOutcome` admitted on `StageLeasesAndOutcomes`.
#[must_use]
pub fn build_claim_stage_reconcile_params(
    overrides: ClaimStageReconcileParamsOverrides,
) -> ClaimStageReconcileParams {
    let store_params = overrides.store_params.unwrap_or_else(|| {
        let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(Default::default()),
            timing_policy: build_retention_and_lease_policy(Default::default()),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
                IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            ]),
        });
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(plan_params),
        })
    });
    ClaimStageReconcileParams {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimStageIdentifier::EscrowClaim),
        acceptance_plan_params: overrides
            .acceptance_plan_params
            .unwrap_or_else(|| build_claim_stage_acceptance_plan_params(Default::default())),
        input_forms: overrides
            .input_forms
            .unwrap_or_else(|| build_claim_stage_input_forms(Default::default())),
        store_params,
    }
}

/// Optional field overrides for [`build_claim_stage_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageReconcilePayloadOverrides {
    /// Optional replacement enclosing run [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement explicit-nonce [`ClaimStageDeduplicationIdentity`].
    pub deduplication_identity: Option<ClaimStageDeduplicationIdentity>,
    /// Optional replacement `Option<InputFingerprint>` (`Some(None)` clears it; `Some(Some(fp))` sets `fp`).
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `reconcile_started_at_unix_millis`.
    pub reconcile_started_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ClaimStageReconcilePayload`] aligned to default `ClaimEscrow` on `ChainPq` with nonzero `reconcile_started_at_unix_millis`.
#[must_use]
pub fn build_claim_stage_reconcile_payload(
    overrides: ClaimStageReconcilePayloadOverrides,
) -> ClaimStageReconcilePayload {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default()));
    let reconcile_started_at_unix_millis = overrides
        .reconcile_started_at_unix_millis
        .unwrap_or_else(|| stage_key.issued_at_unix_millis().saturating_add(1_000_u64));
    ClaimStageReconcilePayload {
        run_key,
        stage_key,
        deduplication_identity: overrides
            .deduplication_identity
            .unwrap_or_else(|| build_claim_stage_deduplication_identity(Default::default())),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        reconcile_started_at_unix_millis,
    }
}

/// Optional field overrides for [`build_already_settled_claim_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlreadySettledClaimOutputOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`ClaimStageOperation`].
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement [`SettledStageReplay`].
    pub settled_replay: Option<SettledStageReplay>,
}

/// Builds a valid [`AlreadySettledClaimOutput`].
#[must_use]
pub fn build_already_settled_claim_output(
    overrides: AlreadySettledClaimOutputOverrides,
) -> AlreadySettledClaimOutput {
    AlreadySettledClaimOutput {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        operation: overrides
            .operation
            .unwrap_or(ClaimStageOperation::ClaimEscrow),
        settled_replay: overrides
            .settled_replay
            .unwrap_or_else(|| build_settled_stage_replay(Default::default())),
    }
}

/// Optional field overrides for [`build_settled_claim_output_reconciliation`].
#[derive(Default)]
pub struct SettledClaimOutputReconciliationOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`ClaimStageOperation`].
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement active [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement move-only [`StageOutcomeSettledResponse`].
    pub settled_response: Option<StageOutcomeSettledResponse>,
    /// Optional replacement move-only [`ClaimStageOutput`].
    pub output: Option<ClaimStageOutput>,
}

/// Builds a valid move-only [`SettledClaimOutputReconciliation`].
#[must_use]
pub fn build_settled_claim_output_reconciliation(
    overrides: SettledClaimOutputReconciliationOverrides,
) -> SettledClaimOutputReconciliation {
    let output = overrides.output.unwrap_or_else(|| {
        ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(Default::default())))
    });
    let operation = overrides.operation.unwrap_or_else(|| output.operation());
    SettledClaimOutputReconciliation {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        operation,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_response: overrides
            .settled_response
            .unwrap_or_else(|| build_stage_outcome_settled_response(Default::default())),
        output,
    }
}

/// Optional field overrides for [`build_settled_claim_refusal_reconciliation`].
#[derive(Default)]
pub struct SettledClaimRefusalReconciliationOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`ClaimStageOperation`].
    pub operation: Option<ClaimStageOperation>,
    /// Optional replacement active [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub observed_outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement move-only [`StageOutcomeSettledResponse`].
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Builds a valid move-only [`SettledClaimRefusalReconciliation`].
#[must_use]
pub fn build_settled_claim_refusal_reconciliation(
    overrides: SettledClaimRefusalReconciliationOverrides,
) -> SettledClaimRefusalReconciliation {
    SettledClaimRefusalReconciliation {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        operation: overrides
            .operation
            .unwrap_or(ClaimStageOperation::ClaimEscrow),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        observed_outcome: overrides
            .observed_outcome
            .unwrap_or_else(|| build_observed_settlement_outcome(Default::default())),
        settled_response: overrides
            .settled_response
            .unwrap_or_else(|| build_stage_outcome_settled_response(Default::default())),
    }
}

/// Production-typed function mock implementing [`super::ReconcileClaimStageFn`] with zero extra parameters and zero call-recording state.
pub fn mock_reconcile_claim_stage<'a>(
    _deps: &'a ClaimStageReconcileDeps,
    params: ClaimStageReconcileParams,
    payload: ClaimStageReconcilePayload,
) -> ClaimStageReconcileFuture<'a> {
    let outcome = ClaimStageReconcileOutcome::AlreadySettled(Box::new(AlreadySettledClaimOutput {
        stage_key: payload.stage_key,
        operation: params.acceptance_plan_params.plan_parameters.operation(),
        settled_replay: build_settled_stage_replay(Default::default()),
    }));
    Box::pin(std::future::ready(Ok(outcome)))
}
