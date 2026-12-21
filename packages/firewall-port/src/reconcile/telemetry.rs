//! Direct workspace `tracing` span construction, lease-reclamation event, completion outcome events, and store-output classification helpers for [`super::reconcile_firewall`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalKind};
use idempotency_store_port::port::IdempotencyStoreOutput;

use crate::declaration::{FirewallIdentifier, FirewallOperationKind, FirewallOutputFormDescriptor};
use crate::error::{FirewallError, FirewallRefusalKind};

use super::interface::{FirewallReconcileError, ReconcileFirewallSuccessReturn};

pub(super) const fn store_output_operation(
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

const fn output_form_label(form: FirewallOutputFormDescriptor) -> &'static str {
    match form {
        FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. } => "provisional_rule_applied",
        FirewallOutputFormDescriptor::CommittedRuleActive { .. } => "committed_rule_active",
        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => "observed_rule_status",
        FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => "compensated_rule_removed",
    }
}

pub(super) struct ReconcileSpanInput<'a> {
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_namespace: &'a str,
    pub(super) stage_operation: FirewallOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) firewall_member: FirewallIdentifier,
    pub(super) store_member: IdempotencyStoreIdentifier,
}

pub(super) fn build_reconcile_span(input: ReconcileSpanInput<'_>) -> tracing::Span {
    tracing::info_span!(
        "firewall_port.reconcile",
        run_key_scope = input.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = input.run_key.issued_at_unix_millis(),
        stage_namespace = input.stage_namespace,
        stage_operation = input.stage_operation.name(),
        stage_key_scope = input.stage_key.scope_kind().name(),
        firewall_member = input.firewall_member.name(),
        store_member = input.store_member.name(),
    )
}

pub(super) fn emit_lease_reclaimed_event(
    lease_duration_millis: u64,
    previous_lapsed_token: FencingToken,
    active_fencing_token: FencingToken,
) {
    tracing::info!(
        governed_setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        previous_lapsed_token = previous_lapsed_token.sequence(),
        active_fencing_token = active_fencing_token.sequence(),
        "timing_policy.lease_duration_millis"
    );
}

pub(super) fn emit_reconcile_success_event(
    success: &ReconcileFirewallSuccessReturn,
    duration_millis: u64,
) {
    let output = success.resolution.output();
    tracing::info!(
        outcome = "ok",
        duration_millis = duration_millis,
        firewall_member = success.identifier.name(),
        resolution_kind = success.resolution.kind().name(),
        output_form = output_form_label(output.output_form()),
        applied_status = output.applied_status().name(),
        port_mapping_status = output.port_mapping_status().name(),
        consent_trace_disposition = output.consent_trace_disposition().name(),
        authoritative_fencing_token = success.resolution.authoritative_fencing_token().sequence(),
        "firewall stage reconciliation completed"
    );
}

pub(super) fn emit_reconcile_error_event(
    firewall_member: FirewallIdentifier,
    store_member: IdempotencyStoreIdentifier,
    error: &FirewallReconcileError,
    duration_millis: u64,
) {
    let firewall_disposition = error
        .firewall_error()
        .map_or("none", |err| err.disposition().name());
    let firewall_refusal_kind = error
        .firewall_error()
        .and_then(FirewallError::refusal_kind)
        .map_or("none", FirewallRefusalKind::name);
    let store_disposition = error
        .idempotency_store_error()
        .map_or("none", |err| err.disposition().name());
    let store_refusal_kind = error
        .idempotency_store_error()
        .and_then(IdempotencyStoreError::refusal_kind)
        .map_or("none", IdempotencyStoreRefusalKind::name);
    tracing::warn!(
        outcome = "err",
        duration_millis = duration_millis,
        firewall_member = firewall_member.name(),
        store_member = store_member.name(),
        escalation_disposition = error.escalation_disposition().name(),
        firewall_disposition = firewall_disposition,
        firewall_refusal_kind = firewall_refusal_kind,
        store_disposition = store_disposition,
        store_refusal_kind = store_refusal_kind,
        "firewall stage reconciliation refused, failed, or escalated"
    );
}
