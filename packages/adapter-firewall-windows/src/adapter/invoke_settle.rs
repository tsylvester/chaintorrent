//! `idempotency-store-port` settlement and released single-use nonce rehydration helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallFinalityMode,
    FirewallOperationKind, FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
    FirewallRuleAppliedStatus, FirewallRuleDigestParams, FirewallRuleSpec,
};
use firewall_port::error::{FirewallError, FirewallPostCustodyDisposition};
use firewall_port::port::{
    FIREWALL_RULE_OUTCOME_SLOT_INDEX, FirewallInput, FirewallOutput,
    FirewallPortInputFingerprintParams,
};
use firewall_port::reconcile::{
    FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX, FirewallObservedFactEncodeParams,
    FirewallSettledOutcomeSlot, FirewallSettledOutcomeSlotConstructorParams,
    MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
    SingleOutputOutcomeFormParams, SingleUseCustodySlot, SingleUseCustodySlotConstructorParams,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest, StageOutcomeSettledResponse,
};

use crate::error::{
    WindowsFirewallError, WindowsFirewallFailureKind, WindowsFirewallPostCustodyLocalParams,
};

use super::interface::{
    WINDOWS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX, WINDOWS_FIREWALL_RULE_DIGEST_SLOT_INDEX,
    WindowsFirewallAdapter,
};
use super::invoke_store::wrap_store_error_to_firewall;
use super::rules::build_local_detail;
use super::telemetry::call_store_instrumented;

pub(super) struct PreparedStoreAcquisition {
    pub(super) fingerprint_record: InputFingerprintRecord,
    pub(super) deduplication_identity: ServiceDeduplicationIdentity,
    pub(super) custody_slot: SingleUseCustodySlot,
    pub(super) active_presence_form: FirewallActivePresenceForm,
}

pub(super) enum PrepErr {
    Decl(FirewallDeclarationError),
    Envelope,
}

pub(super) fn build_store_acquisition_inputs(
    adapter: &WindowsFirewallAdapter,
    input: &FirewallInput,
    execution_key: &ExecutionStageIdempotencyKey,
) -> Result<PreparedStoreAcquisition, PrepErr> {
    let fp_ctx = &adapter.fingerprint_context;
    let composite_fingerprint = input
        .input_fingerprint(FirewallPortInputFingerprintParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            customization: fp_ctx.customization(),
            execution_key,
        })
        .map_err(PrepErr::Decl)?;
    let rule_digest = input
        .rule_spec()
        .keyed_digest(FirewallRuleDigestParams {
            secret: fp_ctx.secret(),
            digest_key: fp_ctx.digest_key(),
            context: fp_ctx.customization(),
        })
        .map_err(PrepErr::Decl)?;
    let Some(nonce) = input.presence_authorization() else {
        return Err(PrepErr::Decl(
            FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
        ));
    };
    let presence_digest = nonce
        .keyed_digest(fp_ctx.digest_key(), fp_ctx.customization())
        .map_err(PrepErr::Decl)?;
    let nonce_bytes = nonce
        .inspect_for_receipt(nonce.slot_form())
        .map_err(PrepErr::Decl)?
        .to_vec();
    let active_presence_form = nonce.active_form();
    let su_form = active_presence_form.single_use_form_descriptor();
    let slot_rule = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: WINDOWS_FIREWALL_RULE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES,
        },
        slot_digest: rule_digest,
    })
    .map_err(|_| PrepErr::Envelope)?;
    let slot_presence = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: WINDOWS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX,
        slot_form: InputFingerprintSlotForm::SingleUseWrapperDigest {
            single_use_form: su_form,
        },
        slot_digest: presence_digest,
    })
    .map_err(|_| PrepErr::Envelope)?;
    let fingerprint_record =
        InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
            composite_fingerprint,
            slots: vec![slot_rule, slot_presence],
        })
        .map_err(|_| PrepErr::Envelope)?;
    let deduplication_identity = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: input.rule_spec().rule_label().as_str().to_owned(),
        },
    )
    .map_err(|_| PrepErr::Envelope)?;
    let raw_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: su_form,
        material: SingleUseMaterial::Public(nonce_bytes),
    })
    .map_err(|err| PrepErr::Decl(FirewallDeclarationError::SingleUseWrapper(err)))?;
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX,
        slot_form: SingleUseCustodySlotForm::RawWrapper(su_form),
        value: SingleUseCustodyValue::RawWrapper(raw_wrapper),
    })
    .map_err(|_| PrepErr::Envelope)?;
    Ok(PreparedStoreAcquisition {
        fingerprint_record,
        deduplication_identity,
        custody_slot,
        active_presence_form,
    })
}

pub(super) fn outcome_slot_declaration() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: FIREWALL_RULE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn expected_store_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: outcome_slot_declaration(),
    })
}

pub(super) struct SettleObservedParams<'a> {
    pub(super) adapter: &'a WindowsFirewallAdapter,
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

fn ambiguous_drift_err(
    operation: FirewallOperationKind,
    label: firewall_port::declaration::FirewallRuleLabel,
) -> FirewallError {
    WindowsFirewallError::from_post_custody_local(WindowsFirewallPostCustodyLocalParams {
        disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
        detail: build_local_detail(
            WindowsFirewallFailureKind::RuleStateDriftObserved,
            operation,
            Some(label),
        ),
    })
    .into_firewall_error()
}

pub(super) async fn settle_observed_in_store(
    params: SettleObservedParams<'_>,
) -> Result<Box<StageOutcomeSettledResponse>, FirewallError> {
    let label = params.rule_spec.rule_label().clone();
    let observed_fact_bytes =
        FirewallSettledOutcomeSlot::encode_observed_fact(FirewallObservedFactEncodeParams {
            planned_operation: params.planned_operation,
            finality_mode: params.finality_mode,
            observed_status: params.observed_status,
            port_range: params.rule_spec.port_range(),
            rule_label: label.clone(),
        })
        .map_err(|_| ambiguous_drift_err(params.planned_operation, label.clone()))?;
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: params.fact_kind,
        observed_at_unix_millis: params.settled_at_unix_millis,
        observed_fact_bytes,
    })
    .map_err(|_| ambiguous_drift_err(params.planned_operation, label.clone()))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: params.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|_| ambiguous_drift_err(params.planned_operation, label.clone()))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.adapter.store_plan_params.namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.recorded_fingerprint,
            deduplication_identity: params.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| ambiguous_drift_err(params.planned_operation, label.clone()))?;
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
    let store_out = call_store_instrumented(
        &params.adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: params.adapter.store_identifier,
            plan_params: params.adapter.store_plan_params.clone(),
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
    .map_err(|err| {
        wrap_store_error_to_firewall(params.adapter, params.planned_operation, err, None)
    })?;
    match store_out {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err(ambiguous_drift_err(params.planned_operation, label))
        }
    }
}

pub(super) struct SettleOutputParams<'a> {
    pub(super) adapter: &'a WindowsFirewallAdapter,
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
    let label = params.output.rule_label().clone();
    let encoded =
        FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams {
            output: params.output,
        })
        .map_err(|_| ambiguous_drift_err(params.operation, label.clone()))?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: params.fencing_token,
        settled_at_unix_millis: params.settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![encoded.into_slot()],
        },
    })
    .map_err(|_| ambiguous_drift_err(params.operation, label.clone()))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.adapter.store_plan_params.namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.recorded_fingerprint,
            deduplication_identity: params.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![outcome_slot_declaration()],
        })
        .map_err(|_| ambiguous_drift_err(params.operation, label))?;
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_store_outcome_form(),
        observed_fact_kind: None,
    };
    let input_form = op_slots.to_input_form();
    let _ = call_store_instrumented(
        &params.adapter.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: params.adapter.store_identifier,
            plan_params: params.adapter.store_plan_params.clone(),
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
    .map_err(|err| wrap_store_error_to_firewall(params.adapter, params.operation, err, None))?;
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
