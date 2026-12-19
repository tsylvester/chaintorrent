//! Reusable `test-support` builders for stage lease renewal, fenced outcome settlement, and claim-once output delivery types in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeKind,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordFormOverrides,
    IdempotencyStoreOutputForm, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlot, build_idempotency_namespace,
    build_idempotency_outcome_record, build_idempotency_outcome_record_form,
    build_outcome_output_slot_declaration, build_single_use_custody_slot,
};
use crate::error::RecoveredSingleUseInputs;

use super::interface::{
    ClaimSingleUseOutputsRequest, CustodyCommitConfirmation, RenewStageLeaseRequest,
    SettleStageOutcomeRequest, SingleUseOutputsClaimedResponse, StageLeaseRenewedResponse,
    StageOutcomeSettledResponse,
};
use super::mock_stage::{
    DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS, build_stage_only_key,
    default_custody_slot_form,
};

/// Optional field overrides for [`build_renew_stage_lease_request`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RenewStageLeaseRequestOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
}

/// Builds a valid [`RenewStageLeaseRequest`].
#[must_use]
pub fn build_renew_stage_lease_request(
    overrides: RenewStageLeaseRequestOverrides,
) -> RenewStageLeaseRequest {
    RenewStageLeaseRequest {
        stage_key: build_stage_only_key(overrides.stage_key),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_stage_lease_renewed_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageLeaseRenewedResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `renewed_at_unix_millis`.
    pub renewed_at_unix_millis: Option<u64>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`StageLeaseRenewedResponse`].
#[must_use]
pub fn build_stage_lease_renewed_response(
    overrides: StageLeaseRenewedResponseOverrides,
) -> StageLeaseRenewedResponse {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let renewed_at_unix_millis = overrides
        .renewed_at_unix_millis
        .unwrap_or_else(|| stage_key.issued_at_unix_millis().saturating_add(1_000));
    let lease_expires_at_unix_millis = overrides
        .lease_expires_at_unix_millis
        .unwrap_or_else(|| renewed_at_unix_millis.saturating_add(DEFAULT_LEASE_DURATION_MILLIS));
    let output_form =
        overrides
            .output_form
            .unwrap_or_else(|| IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace: build_idempotency_namespace(Default::default()),
                scope_kind: stage_key.scope_kind(),
            });
    StageLeaseRenewedResponse {
        output_form,
        stage_key,
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(FencingToken::initial),
        renewed_at_unix_millis,
        lease_expires_at_unix_millis,
    }
}

/// Optional field overrides for [`build_settle_stage_outcome_request`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SettleStageOutcomeRequestOverrides {
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement [`IdempotencyOutcomeRecord`].
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement move-only `Vec<SingleUseCustodySlot>`.
    pub single_use_output_custody: Option<Vec<SingleUseCustodySlot>>,
}

/// Builds a valid move-only [`SettleStageOutcomeRequest`].
#[must_use]
pub fn build_settle_stage_outcome_request(
    overrides: SettleStageOutcomeRequestOverrides,
) -> SettleStageOutcomeRequest {
    let outcome_record = overrides
        .outcome_record
        .unwrap_or_else(|| build_idempotency_outcome_record(Default::default()));
    let fencing_token = overrides
        .fencing_token
        .unwrap_or_else(|| outcome_record.fencing_token());
    SettleStageOutcomeRequest {
        fencing_token,
        outcome_record,
        single_use_output_custody: overrides.single_use_output_custody.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_stage_outcome_settled_response`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StageOutcomeSettledResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement [`SettlementOutcomeKind`].
    pub outcome_kind: Option<SettlementOutcomeKind>,
    /// Optional explicit `Option<ObservedSettlementFactKind>`.
    pub observed_fact_kind: Option<Option<ObservedSettlementFactKind>>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `Vec<CustodyCommitConfirmation>`.
    pub output_custody_confirmations: Option<Vec<CustodyCommitConfirmation>>,
    /// Optional replacement move-only [`RecoveredSingleUseInputs`].
    pub released_unconsumed_inputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`StageOutcomeSettledResponse`].
#[must_use]
pub fn build_stage_outcome_settled_response(
    overrides: StageOutcomeSettledResponseOverrides,
) -> StageOutcomeSettledResponse {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let outcome_kind = overrides
        .outcome_kind
        .unwrap_or(SettlementOutcomeKind::OutputProducts);
    let observed_fact_kind = overrides.observed_fact_kind.unwrap_or(match outcome_kind {
        SettlementOutcomeKind::OutputProducts => None,
        SettlementOutcomeKind::ObservedServiceSettlement => {
            Some(ObservedSettlementFactKind::NoEffectObserved)
        }
    });
    let settled_at_unix_millis = overrides
        .settled_at_unix_millis
        .unwrap_or_else(|| stage_key.issued_at_unix_millis().saturating_add(1_000));
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| {
            settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_DURATION_MILLIS)
        });
    let output_form = overrides.output_form.unwrap_or_else(|| {
        let outcome_form = match outcome_kind {
            SettlementOutcomeKind::OutputProducts => {
                build_idempotency_outcome_record_form(Default::default())
            }
            SettlementOutcomeKind::ObservedServiceSettlement => {
                build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
                    minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
                    arm_form: Some(IdempotencyOutcomeArmForm::ObservedSettlement {
                        allowed_fact_kind: observed_fact_kind,
                    }),
                })
            }
        };
        IdempotencyStoreOutputForm::StageOutcomeSettled {
            namespace: build_idempotency_namespace(Default::default()),
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form,
        }
    });
    StageOutcomeSettledResponse {
        output_form,
        stage_key,
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
        outcome_kind,
        observed_fact_kind,
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
        output_custody_confirmations: overrides.output_custody_confirmations.unwrap_or_default(),
        released_unconsumed_inputs: overrides
            .released_unconsumed_inputs
            .unwrap_or_else(|| RecoveredSingleUseInputs::from_custody_slots(Vec::new())),
    }
}

/// Optional field overrides for [`build_claim_single_use_outputs_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimSingleUseOutputsRequestOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `Vec<OutcomeOutputSlotDeclaration>`.
    pub requested_slots: Option<Vec<OutcomeOutputSlotDeclaration>>,
}

/// Builds a valid [`ClaimSingleUseOutputsRequest`] with strictly ascending single-use output slot declarations.
#[must_use]
pub fn build_claim_single_use_outputs_request(
    overrides: ClaimSingleUseOutputsRequestOverrides,
) -> ClaimSingleUseOutputsRequest {
    ClaimSingleUseOutputsRequest {
        stage_key: build_stage_only_key(overrides.stage_key),
        requested_slots: overrides.requested_slots.unwrap_or_else(|| {
            vec![build_outcome_output_slot_declaration(
                OutcomeOutputSlotDeclarationOverrides {
                    slot_index: Some(0_u16),
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                    single_use_custody_form: None,
                },
            )]
        }),
    }
}

/// Optional field overrides for [`build_single_use_outputs_claimed_response`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseOutputsClaimedResponseOverrides {
    /// Optional replacement [`IdempotencyStoreOutputForm`].
    pub output_form: Option<IdempotencyStoreOutputForm>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `claimed_at_unix_millis`.
    pub claimed_at_unix_millis: Option<u64>,
    /// Optional replacement move-only [`RecoveredSingleUseInputs`].
    pub claimed_outputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`SingleUseOutputsClaimedResponse`].
#[must_use]
pub fn build_single_use_outputs_claimed_response(
    overrides: SingleUseOutputsClaimedResponseOverrides,
) -> SingleUseOutputsClaimedResponse {
    let stage_key = build_stage_only_key(overrides.stage_key);
    let claimed_at_unix_millis = overrides
        .claimed_at_unix_millis
        .unwrap_or_else(|| stage_key.issued_at_unix_millis().saturating_add(2_000));
    let output_form = overrides.output_form.unwrap_or_else(|| {
        IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
            namespace: build_idempotency_namespace(Default::default()),
            scope_kind: stage_key.scope_kind(),
            claimed_output_slots: vec![default_custody_slot_form(true)],
        }
    });
    SingleUseOutputsClaimedResponse {
        output_form,
        stage_key,
        claimed_at_unix_millis,
        claimed_outputs: overrides.claimed_outputs.unwrap_or_else(|| {
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                Default::default(),
            )])
        }),
    }
}
