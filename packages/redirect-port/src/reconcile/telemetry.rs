//! Direct workspace `tracing` `"redirect_reconcile"` span, lease-reclamation event, secret-free outcome-event emitters, and store-output operation projection for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::IdempotencyStoreOutput;

use super::interface::{
    RedirectReconcileOutcome, RedirectReconcileParams, RedirectReconcilePayload,
    RedirectReconcileReturn,
};
use super::interface_errors::RedirectReconcileError;

const REDIRECT_RECONCILE_SPAN_NAME: &str = "redirect_reconcile";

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

pub(super) fn build_reconcile_span(
    params: &RedirectReconcileParams,
    payload: &RedirectReconcilePayload,
) -> tracing::Span {
    tracing::info_span!(
        REDIRECT_RECONCILE_SPAN_NAME,
        run_key_scope = payload.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis(),
        stage_namespace = params.store_plan_params.namespace().as_str(),
        stage_key_scope = payload.idempotency_key.execution_scope_kind().name(),
        stage_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        operation = params.redirect_plan_params.operation.name(),
        redirect_member = params.redirect_member.name(),
        store_member = params.store_member.name(),
    )
}

pub(super) fn emit_lease_reclaimed_event(
    configured_lease_duration_millis: u64,
    previous_lapsed_fencing_token: FencingToken,
    reclaimed_fencing_token: FencingToken,
) {
    tracing::info!(
        governed_setting = "timing_policy.lease_duration_millis",
        configured_lease_duration_millis,
        previous_lapsed_fencing_token = previous_lapsed_fencing_token.sequence(),
        reclaimed_fencing_token = reclaimed_fencing_token.sequence(),
        "reclaimed lapsed redirect stage lease"
    );
}

pub(super) fn emit_outcome_event(
    reconcile_started_at_unix_millis: u64,
    observed_end_unix_millis: u64,
    result: &RedirectReconcileReturn,
) {
    let duration_millis = observed_end_unix_millis.saturating_sub(reconcile_started_at_unix_millis);
    match result {
        Ok(outcome) => emit_ok_outcome_event(duration_millis, outcome),
        Err(error) => emit_err_outcome_event(duration_millis, error),
    }
}

fn emit_ok_outcome_event(duration_millis: u64, outcome: &RedirectReconcileOutcome) {
    let outcome_kind = outcome.kind().name();
    let active_fencing_token = match outcome {
        RedirectReconcileOutcome::ReplayedOutput(rec)
        | RedirectReconcileOutcome::CommittedHostOutput(rec)
        | RedirectReconcileOutcome::ReExecutedHostOutput(rec) => {
            rec.active_fencing_token.sequence()
        }
        RedirectReconcileOutcome::ObservedServiceSettlement(state) => {
            state.reclaimed_fencing_token.sequence()
        }
    };
    let released_single_use_form = outcome
        .released_single_use_form()
        .map(|descriptor| descriptor.to_string());
    let observed_fact_kind = outcome
        .observed_settlement()
        .map(|state| state.settled_outcome.observation().fact_kind().name());

    tracing::info!(
        outcome = "ok",
        outcome_kind,
        duration_millis,
        active_fencing_token,
        has_released_single_use = outcome.has_released_single_use(),
        released_single_use_form = released_single_use_form.as_deref(),
        observed_fact_kind,
        "redirect reconciliation succeeded"
    );
}

fn emit_err_outcome_event(duration_millis: u64, error: &RedirectReconcileError) {
    let error_kind = error.kind().name();
    let redirect_disposition = error
        .redirect_error()
        .map(|redirect_err| redirect_err.disposition().name());
    let redirect_refusal_kind = error
        .redirect_error()
        .and_then(|redirect_err| redirect_err.refusal_detail())
        .map(|detail| detail.kind().name());
    let store_disposition = error
        .idempotency_store_error()
        .map(|store_err| store_err.disposition().name());
    let store_refusal_kind = error
        .idempotency_store_error()
        .and_then(|store_err| store_err.refusal_kind())
        .map(|kind| kind.name());
    let unconsumed_single_use_form = error
        .unconsumed_single_use_form()
        .map(|descriptor| descriptor.to_string());
    let unconsumed_secret_form = error
        .unconsumed_secret_form()
        .map(|descriptor| descriptor.to_string());

    tracing::warn!(
        outcome = "err",
        error_kind,
        duration_millis,
        redirect_disposition,
        redirect_refusal_kind,
        store_disposition,
        store_refusal_kind,
        has_unconsumed_single_use = error.has_unconsumed_single_use(),
        unconsumed_single_use_form = unconsumed_single_use_form.as_deref(),
        unconsumed_secret_form = unconsumed_secret_form.as_deref(),
        "redirect reconciliation failed"
    );
}
