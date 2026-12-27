//! `SettleStageOutcome` observed-fact and output-product settlement helpers and single-use nonce rehydration for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallFinalityMode, FirewallOperationKind, FirewallPresenceNonce,
    FirewallPresenceNonceConstructorParams, FirewallRuleAppliedStatus, FirewallRuleSpec,
};
use firewall_port::error::{FirewallError, FirewallPostCustodyDisposition};
use firewall_port::port::FirewallOutput;
use firewall_port::reconcile::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallObservedFactEncodeParams,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, ObservedSettlementOutcomeFormParams,
    ServiceDeduplicationIdentity,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest, StageOutcomeSettledResponse,
};

use crate::error::{
    LinuxFirewallError, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPostCustodyOsFailureParams,
};

use super::interface::LinuxFirewallAdapter;
use super::invoke_rules::{
    expected_store_outcome_form, outcome_slot_declaration, wrap_store_error_to_firewall,
};

pub(super) struct SettleObservedParams<'a> {
    pub(super) adapter: &'a LinuxFirewallAdapter,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) planned_operation: FirewallOperationKind,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) observed_status: FirewallRuleAppliedStatus,
    pub(super) rule_spec: &'a FirewallRuleSpec,
    pub(super) fact_kind: ObservedSettlementFactKind,
}

fn post_custody_protocol_error(
    adapter: &LinuxFirewallAdapter,
    operation: FirewallOperationKind,
) -> FirewallError {
    LinuxFirewallError::from_post_custody_os_failure(LinuxFirewallPostCustodyOsFailureParams {
        disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
        failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
        detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
            backend: adapter.backend_kind(),
            operation,
            category: LinuxFirewallOsFailureCategory::ProtocolOrParseError,
            os_errno: None,
            exit_status: None,
        }),
    })
    .into_firewall_error()
}

pub(super) async fn settle_observed_in_store(
    params: SettleObservedParams<'_>,
) -> Result<Box<StageOutcomeSettledResponse>, FirewallError> {
    let observed_fact_bytes =
        FirewallSettledOutcomeSlot::encode_observed_fact(FirewallObservedFactEncodeParams {
            planned_operation: params.planned_operation,
            finality_mode: params.finality_mode,
            observed_status: params.observed_status,
            port_range: params.rule_spec.port_range(),
            rule_label: params.rule_spec.rule_label().clone(),
        })
        .map_err(|_| post_custody_protocol_error(params.adapter, params.planned_operation))?;
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: params.fact_kind,
        observed_at_unix_millis: params.settled_at_unix_millis,
        observed_fact_bytes,
    })
    .map_err(|_| post_custody_protocol_error(params.adapter, params.planned_operation))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: params.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|_| post_custody_protocol_error(params.adapter, params.planned_operation))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.adapter.store_plan_params().namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.recorded_fingerprint,
            deduplication_identity: params.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| post_custody_protocol_error(params.adapter, params.planned_operation))?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(params.fact_kind),
        },
    );
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(params.fact_kind),
    };
    let input_form = op_slots.to_input_form();
    let store_out = call_idempotency_store(
        params.adapter.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: params.adapter.store_identifier(),
            plan_params: params.adapter.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: params.stage_key,
                call_started_at_unix_millis: params.call_started_at_unix_millis,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: params.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| wrap_store_error_to_firewall(params.adapter, err, None))?;
    match store_out {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(post_custody_protocol_error(
            params.adapter,
            params.planned_operation,
        )),
    }
}

pub(super) struct SettleOutputParams<'a> {
    pub(super) adapter: &'a LinuxFirewallAdapter,
    pub(super) operation: FirewallOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) output: FirewallOutput,
}

pub(super) async fn settle_output_in_store(
    params: SettleOutputParams<'_>,
) -> Result<(), FirewallError> {
    let encoded =
        FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams {
            output: params.output,
        })
        .map_err(|_| post_custody_protocol_error(params.adapter, params.operation))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: params.settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![encoded.into_slot()],
        },
    })
    .map_err(|_| post_custody_protocol_error(params.adapter, params.operation))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.adapter.store_plan_params().namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.recorded_fingerprint,
            deduplication_identity: params.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![outcome_slot_declaration()],
        })
        .map_err(|_| post_custody_protocol_error(params.adapter, params.operation))?;
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_store_outcome_form(),
        observed_fact_kind: None,
    };
    let input_form = op_slots.to_input_form();
    let _ = call_idempotency_store(
        params.adapter.idempotency_store(),
        IdempotencyStoreCallParams {
            identifier: params.adapter.store_identifier(),
            plan_params: params.adapter.store_plan_params().clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: params.stage_key,
                call_started_at_unix_millis: params.call_started_at_unix_millis,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: params.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| wrap_store_error_to_firewall(params.adapter, err, None))?;
    Ok(())
}

pub(super) fn rehydrate_released_nonce(
    released: RecoveredSingleUseInputs,
    active_form: FirewallActivePresenceForm,
) -> Option<FirewallPresenceNonce> {
    let mut raw_wrappers = released.raw_wrappers;
    if raw_wrappers.len() != 1 {
        return None;
    }
    let raw_slot = raw_wrappers.remove(0);
    if raw_slot.slot_index != FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX {
        return None;
    }
    let nonce_bytes = raw_slot.wrapper.expose_for_custody().ok()?.to_vec();
    let _ = raw_slot
        .wrapper
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .ok()?;
    FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
        slot_form: active_form.into_slot_form(),
        nonce_bytes,
    })
    .ok()
}
