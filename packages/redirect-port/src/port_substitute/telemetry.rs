//! Direct workspace `tracing` spans, secret-free outcome-event emitters, hex key formatters, and store-output operation mapping for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::IdempotencyStoreOutput;

use crate::declaration::RedirectIdentifier;
use crate::error::RedirectRefusalDetail;
use crate::port::{
    RedirectObserveParams, RedirectObservePayload, RedirectPortCallReturn,
    RedirectPortObserveReturn, RedirectPortParams,
};

use super::interface::RedirectSubstituteState;

const INVOKE_SPAN_NAME: &str = "redirect_substitute.invoke";
const OBSERVE_SPAN_NAME: &str = "redirect_substitute.observe_settlement";
const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F_u8);
        out.push(char::from(HEX_LUT[hi]));
        out.push(char::from(HEX_LUT[lo]));
    }
    out
}

pub(super) const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) fn build_invoke_span(
    member_id: RedirectIdentifier,
    params: &RedirectPortParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    service_state: RedirectSubstituteState,
) -> tracing::Span {
    let run_key = encode_lower_hex(idempotency_key.correlation_id());
    let stage_id = encode_lower_hex(idempotency_key.stage_identity_digest());
    tracing::info_span!(
        INVOKE_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id.name(),
        operation = params.plan_params.operation.name(),
        scope = params.plan_params.scope.name(),
        backup_policy = params.plan_params.backup_policy.name(),
        service_state = service_state.name(),
        has_reclaimed_lease = params.reclaimed_lease_token.is_some(),
        fencing_token = params.reclaimed_lease_token.map(|t| t.sequence()),
    )
}

pub(super) fn build_observe_span(
    member_id: RedirectIdentifier,
    params: &RedirectObserveParams,
    payload: &RedirectObservePayload,
    service_state: RedirectSubstituteState,
) -> tracing::Span {
    let run_key = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_id = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    tracing::info_span!(
        OBSERVE_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id.name(),
        operation = params.plan_params.operation.name(),
        scope = params.plan_params.scope.name(),
        backup_policy = params.plan_params.backup_policy.name(),
        service_state = service_state.name(),
        has_reclaimed_lease = true,
        fencing_token = params.reclaimed_lease_token.sequence(),
    )
}

fn receipt_slot_name(detail: Option<&RedirectRefusalDetail>) -> Option<&'static str> {
    match detail {
        Some(RedirectRefusalDetail::ReceiptFormRefusal { expected_slot, .. }) => {
            Some(expected_slot.name())
        }
        Some(
            RedirectRefusalDetail::UnselectedIdentifier { .. }
            | RedirectRefusalDetail::ReplayedFailure { .. }
            | RedirectRefusalDetail::LiveLeaseConflict
            | RedirectRefusalDetail::KeyPayloadMismatch
            | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => None,
    }
}

pub(super) fn emit_invoke_outcome_event(duration_millis: u64, result: &RedirectPortCallReturn) {
    match result {
        Ok(output) => {
            tracing::info!(
                outcome = "ok",
                duration_millis,
                operation = output.operation.name(),
                lifecycle_state = output.backup_snapshot.form().lifecycle_state.name(),
                "redirect substitute invoke succeeded"
            );
        }
        Err(error) => {
            let refusal_kind = error.refusal_detail().map(|detail| detail.kind().name());
            let receipt_slot = receipt_slot_name(error.refusal_detail());
            let unconsumed_single_use_form = error
                .unconsumed_single_use_form()
                .map(|form| form.to_string());
            let unconsumed_secret_form =
                error.unconsumed_secret_form().map(|form| form.to_string());
            tracing::warn!(
                outcome = "err",
                duration_millis,
                disposition = error.disposition().name(),
                cause_kind = error.cause_kind().name(),
                refusal_kind,
                receipt_slot,
                has_unconsumed_single_use = error.has_unconsumed_single_use(),
                unconsumed_single_use_form = unconsumed_single_use_form.as_deref(),
                unconsumed_secret_form = unconsumed_secret_form.as_deref(),
                "redirect substitute invoke failed"
            );
        }
    }
}

pub(super) fn emit_observe_outcome_event(duration_millis: u64, result: &RedirectPortObserveReturn) {
    match result {
        Ok(observation) => {
            tracing::info!(
                outcome = "ok",
                duration_millis,
                observation_kind = observation.kind().name(),
                "redirect substitute observe_settlement succeeded"
            );
        }
        Err(error) => {
            let refusal_kind = error.refusal_detail().map(|detail| detail.kind().name());
            let receipt_slot = receipt_slot_name(error.refusal_detail());
            tracing::warn!(
                outcome = "err",
                duration_millis,
                disposition = error.disposition().name(),
                cause_kind = error.cause_kind().name(),
                refusal_kind,
                receipt_slot,
                "redirect substitute observe_settlement failed"
            );
        }
    }
}
