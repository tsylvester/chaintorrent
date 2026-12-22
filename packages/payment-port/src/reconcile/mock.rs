//! Reusable `test-support` `Overrides` structs, valid-default `build_*` builders, and production-typed function mock [`mock_reconcile_payment_lease`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_observed_settlement_outcome, build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_namespace, build_idempotency_outcome_record,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port::{
    SettledOutputSlotClaimEntry, SettledOutputSlotClaimEntryOverrides,
    build_settled_output_slot_claim_entry,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::acceptance::{
    DownstreamRefusalPosture, PaymentStageFinalityWiring, PaymentStageFinalityWiringOverrides,
    build_payment_stage_finality_wiring,
};
use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParamsOverrides, PaymentFinalityMode,
    PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId,
    PaymentLockIdConstructorParamsOverrides, PaymentLockReceiptOverrides,
    PaymentLockStatusSnapshot, PaymentLockStatusSnapshotOverrides, PaymentMemberDeclaration,
    PaymentMemberDeclarationOverrides, PaymentOperationKind, PaymentPlanParams,
    PaymentPlanParamsOverrides, PaymentSettlementOutput, UnconsumedPaymentInputs,
    build_checked_payment_amount, build_payment_lock_id, build_payment_lock_receipt,
    build_payment_lock_status_snapshot, build_payment_member_declaration,
    build_payment_plan_params,
};

use super::interface::{
    PaymentReconcileDeps, PaymentReconcileEscalation, PaymentReconcileEscalationReason,
    PaymentReconcileFuture, PaymentReconcileMemberMap, PaymentReconcileObservedFailure,
    PaymentReconcileOutcome, PaymentReconcileParams, PaymentReconcilePayload,
    PaymentReconcileRegisteredMember, PaymentReconcileReplayOutcome, PaymentReconcileSettledOutput,
    SharedPaymentPort,
};

const DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 1_000;
const DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 10_000_000;
const DEFAULT_OBSERVED_AT_UNIX_SECONDS: u64 = 1_700_000_500;
const DEFAULT_RECONCILED_AT_UNIX_MILLIS: u64 = 1_700_000_500_000;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_501_000;
const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_530_000;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_086_900_000;

fn default_reconcile_store_params() -> IdempotencyStoreCallParams {
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("stage.payment.reconcile".to_owned()),
        }),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: None,
        plan_params: Some(plan_params),
    })
}

fn default_multi_use_outcome_form(
    version: SettlementOutcomeRecordVersion,
) -> IdempotencyOutcomeRecordForm {
    let output_slot = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: version,
        output_slot,
    })
}

const fn default_lock_creation_input_form() -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    }
}

/// Optional field overrides for [`build_payment_reconcile_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcileRegisteredMemberOverrides {
    /// Optional replacement [`PaymentMemberDeclaration`].
    pub declaration: Option<PaymentMemberDeclaration>,
}

/// Builds a valid [`PaymentReconcileRegisteredMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_payment_reconcile_registered_member(
    port: SharedPaymentPort,
    overrides: PaymentReconcileRegisteredMemberOverrides,
) -> PaymentReconcileRegisteredMember {
    PaymentReconcileRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_payment_member_declaration(PaymentMemberDeclarationOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_payment_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct PaymentReconcileDepsOverrides {
    /// Optional replacement [`PaymentReconcileMemberMap`].
    pub payment_members: Option<PaymentReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

/// Builds a valid [`PaymentReconcileDeps`] defaulting `payment_members` to an empty `BTreeMap` and `idempotency_store` via [`build_idempotency_store_call_deps`].
#[must_use]
pub fn build_payment_reconcile_deps(
    overrides: PaymentReconcileDepsOverrides,
) -> PaymentReconcileDeps {
    PaymentReconcileDeps {
        payment_members: overrides.payment_members.unwrap_or_default(),
        idempotency_store: overrides.idempotency_store.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_payment_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcileParamsOverrides {
    /// Optional replacement [`PaymentPlanParams`].
    pub payment_plan_params: Option<PaymentPlanParams>,
    /// Optional replacement inclusive minimum [`CheckedPaymentAmount`].
    pub min_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement inclusive maximum [`CheckedPaymentAmount`].
    pub max_payment_amount: Option<CheckedPaymentAmount>,
    /// Optional replacement [`PaymentStageFinalityWiring`] (`None` auto-aligns with `payment_plan_params.operation_kind`).
    pub finality_wiring: Option<PaymentStageFinalityWiring>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement multi-use `OutputProducts` [`IdempotencyOutcomeRecordForm`].
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
}

/// Builds a valid [`PaymentReconcileParams`] aligned by default for `Native` `CreateLock` reconciliation.
#[must_use]
pub fn build_payment_reconcile_params(
    overrides: PaymentReconcileParamsOverrides,
) -> PaymentReconcileParams {
    let payment_plan_params = overrides
        .payment_plan_params
        .unwrap_or_else(|| build_payment_plan_params(PaymentPlanParamsOverrides::default()));
    let min_payment_amount = overrides.min_payment_amount.unwrap_or_else(|| {
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(DEFAULT_MIN_PAYMENT_AMOUNT_MINOR_UNITS),
        })
    });
    let max_payment_amount = overrides.max_payment_amount.unwrap_or_else(|| {
        build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
            minor_units: Some(DEFAULT_MAX_PAYMENT_AMOUNT_MINOR_UNITS),
        })
    });
    let finality_wiring = overrides.finality_wiring.unwrap_or_else(|| {
        match payment_plan_params.operation_kind.finality_mode() {
            PaymentFinalityMode::Compensable => {
                build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides::default())
            }
            PaymentFinalityMode::Terminal => {
                build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
                    finalizer_operation: Some(None),
                    compensation_operation: Some(None),
                    downstream_refusal_posture: Some(DownstreamRefusalPosture::Isolated),
                })
            }
        }
    });
    let idempotency_store_params = overrides
        .idempotency_store_params
        .unwrap_or_else(default_reconcile_store_params);
    let expected_outcome_form = overrides.expected_outcome_form.unwrap_or_else(|| {
        default_multi_use_outcome_form(payment_plan_params.outcome_record_version)
    });
    PaymentReconcileParams {
        payment_plan_params,
        min_payment_amount,
        max_payment_amount,
        finality_wiring,
        idempotency_store_params,
        expected_outcome_form,
    }
}

/// Optional field overrides for [`build_payment_reconcile_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcilePayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement enclosing [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`PaymentLockId`].
    pub lock_id: Option<PaymentLockId>,
    /// Optional replacement [`PaymentInputFormDescriptor`].
    pub input_form: Option<PaymentInputFormDescriptor>,
    /// Optional replacement `Option<CheckedPaymentAmount>`.
    pub declared_amount: Option<Option<CheckedPaymentAmount>>,
    /// Optional replacement `Option<InputFingerprint>`.
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `observed_at_unix_seconds`.
    pub observed_at_unix_seconds: Option<u64>,
    /// Optional replacement `reconciled_at_unix_millis`.
    pub reconciled_at_unix_millis: Option<u64>,
}

/// Builds a valid [`PaymentReconcilePayload`] with causal caller-injected timestamps aligned to `execution_key`.
#[must_use]
pub fn build_payment_reconcile_payload(
    overrides: PaymentReconcilePayloadOverrides,
) -> PaymentReconcilePayload {
    let execution_key = overrides.execution_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        })
    });
    let reconciled_at_unix_millis = overrides.reconciled_at_unix_millis.unwrap_or_else(|| {
        DEFAULT_RECONCILED_AT_UNIX_MILLIS.max(execution_key.issued_at_unix_millis())
    });
    PaymentReconcilePayload {
        execution_key,
        run_key,
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        input_form: overrides
            .input_form
            .unwrap_or_else(default_lock_creation_input_form),
        declared_amount: overrides.declared_amount.unwrap_or(None),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        observed_at_unix_seconds: overrides
            .observed_at_unix_seconds
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_SECONDS),
        reconciled_at_unix_millis,
    }
}

/// Optional field overrides for [`build_payment_reconcile_replay_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcileReplayOutcomeOverrides {
    /// Optional replacement [`PaymentLockId`].
    pub lock_id: Option<PaymentLockId>,
    /// Optional replacement [`PaymentOperationKind`].
    pub operation_kind: Option<PaymentOperationKind>,
    /// Optional replacement settled [`IdempotencyOutcomeRecord`].
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `output_slot_statuses`.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`PaymentReconcileReplayOutcome`].
#[must_use]
pub fn build_payment_reconcile_replay_outcome(
    overrides: PaymentReconcileReplayOutcomeOverrides,
) -> PaymentReconcileReplayOutcome {
    PaymentReconcileReplayOutcome {
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PaymentOperationKind::CreateLock),
        outcome_record: overrides
            .outcome_record
            .unwrap_or_else(|| build_idempotency_outcome_record(Default::default())),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        output_slot_statuses: overrides.output_slot_statuses.unwrap_or_else(|| {
            vec![build_settled_output_slot_claim_entry(
                SettledOutputSlotClaimEntryOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_payment_reconcile_settled_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcileSettledOutputOverrides {
    /// Optional replacement [`PaymentSettlementOutput`].
    pub settlement_output: Option<PaymentSettlementOutput>,
    /// Optional replacement observed [`PaymentLockStatusSnapshot`].
    pub observed_snapshot: Option<PaymentLockStatusSnapshot>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement previous lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `resumed_from_existing_external_state`.
    pub resumed_from_existing_external_state: Option<bool>,
}

/// Builds a valid [`PaymentReconcileSettledOutput`].
#[must_use]
pub fn build_payment_reconcile_settled_output(
    overrides: PaymentReconcileSettledOutputOverrides,
) -> PaymentReconcileSettledOutput {
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let settled_fencing_token = overrides.settled_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1)),
        })
    });
    PaymentReconcileSettledOutput {
        settlement_output: overrides.settlement_output.unwrap_or_else(|| {
            PaymentSettlementOutput::Locked(Box::new(build_payment_lock_receipt(
                PaymentLockReceiptOverrides::default(),
            )))
        }),
        observed_snapshot: overrides.observed_snapshot.unwrap_or_else(|| {
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides::default())
        }),
        settled_fencing_token,
        previous_lapsed_token,
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        resumed_from_existing_external_state: overrides
            .resumed_from_existing_external_state
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_payment_reconcile_observed_failure`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcileObservedFailureOverrides {
    /// Optional replacement [`PaymentLockId`].
    pub lock_id: Option<PaymentLockId>,
    /// Optional replacement [`PaymentOperationKind`].
    pub operation_kind: Option<PaymentOperationKind>,
    /// Optional replacement observed [`PaymentLockStatusSnapshot`].
    pub observed_snapshot: Option<PaymentLockStatusSnapshot>,
    /// Optional replacement [`ObservedSettlementOutcome`].
    pub observed_settlement: Option<ObservedSettlementOutcome>,
    /// Optional replacement previous lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `Option<UnconsumedPaymentInputs>`.
    pub recovered_inputs: Option<Option<UnconsumedPaymentInputs>>,
}

/// Builds a valid move-only [`PaymentReconcileObservedFailure`].
#[must_use]
pub fn build_payment_reconcile_observed_failure(
    overrides: PaymentReconcileObservedFailureOverrides,
) -> PaymentReconcileObservedFailure {
    PaymentReconcileObservedFailure {
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PaymentOperationKind::CreateLock),
        observed_snapshot: overrides.observed_snapshot.unwrap_or_else(|| {
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides::default())
        }),
        observed_settlement: overrides.observed_settlement.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        recovered_inputs: overrides.recovered_inputs.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_payment_reconcile_escalation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaymentReconcileEscalationOverrides {
    /// Optional replacement [`PaymentLockId`].
    pub lock_id: Option<PaymentLockId>,
    /// Optional replacement [`PaymentOperationKind`].
    pub operation_kind: Option<PaymentOperationKind>,
    /// Optional replacement [`PaymentReconcileEscalationReason`].
    pub reason: Option<PaymentReconcileEscalationReason>,
    /// Optional replacement observed [`PaymentLockStatusSnapshot`].
    pub observed_snapshot: Option<PaymentLockStatusSnapshot>,
    /// Optional replacement active reclaimed [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement previous lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`PaymentReconcileEscalation`].
#[must_use]
pub fn build_payment_reconcile_escalation(
    overrides: PaymentReconcileEscalationOverrides,
) -> PaymentReconcileEscalation {
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let active_fencing_token = overrides.active_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1)),
        })
    });
    PaymentReconcileEscalation {
        lock_id: overrides.lock_id.unwrap_or_else(|| {
            build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default())
        }),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PaymentOperationKind::CreateLock),
        reason: overrides
            .reason
            .unwrap_or(PaymentReconcileEscalationReason::LockAttributesContradictPlan),
        observed_snapshot: overrides.observed_snapshot.unwrap_or_else(|| {
            build_payment_lock_status_snapshot(PaymentLockStatusSnapshotOverrides::default())
        }),
        active_fencing_token,
        previous_lapsed_token,
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Production-typed standalone function mock implementing [`super::ReconcilePaymentLeaseFn`] with zero extra parameters and zero call-recording state.
pub fn mock_reconcile_payment_lease<'a>(
    _deps: &'a PaymentReconcileDeps,
    _params: PaymentReconcileParams,
    _payload: PaymentReconcilePayload,
) -> PaymentReconcileFuture<'a> {
    Box::pin(async {
        Ok(PaymentReconcileOutcome::ReconciledOutput(Box::new(
            build_payment_reconcile_settled_output(
                PaymentReconcileSettledOutputOverrides::default(),
            ),
        )))
    })
}
