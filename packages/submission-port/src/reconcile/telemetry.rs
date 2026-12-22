//! Direct workspace `tracing` span construction, setting-named event emission, and secret-free exit outcome telemetry for [`super::reconcile_submission_lapsed_lease`].

use idempotency_store_port::error::IdempotencyStoreRefusalDetail;

use super::interface::{
    SubmissionReconcileError, SubmissionReconcileOutcome, SubmissionReconcileParams,
    SubmissionReconcilePayload,
};

pub(super) fn build_reconcile_span(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
) -> tracing::Span {
    let run_key_scope = payload.execution_context.run_key.scope_kind().name();
    let run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis();
    let stage_key_scope = payload.stage_key.execution_scope_kind().name();
    let stage_key_issued_at_unix_millis = payload.stage_key.issued_at_unix_millis();
    let store_namespace = params.store_call_params.plan_params.namespace().as_str();
    let member_identifier = params.identifier.name();
    let operation_kind = params.submission_plan_params.operation_kind().name();
    let funding_mode = params.submission_plan_params.funding_mode().name();
    let absence_policy = params.absence_policy.name();
    let chain_namespace = params
        .submission_plan_params
        .target_chain_id()
        .namespace()
        .name();
    let action_kind = payload.deduplication_key.action_kind().name();
    let intent_nonce_counter = payload.deduplication_key.intent_nonce().counter();
    tracing::info_span!(
        "submission_reconcile",
        run_key_scope = run_key_scope,
        run_key_issued_at_unix_millis = run_key_issued_at_unix_millis,
        stage_key_scope = stage_key_scope,
        stage_key_issued_at_unix_millis = stage_key_issued_at_unix_millis,
        store_namespace = store_namespace,
        member_identifier = member_identifier,
        operation_kind = operation_kind,
        funding_mode = funding_mode,
        absence_policy = absence_policy,
        chain_namespace = chain_namespace,
        action_kind = action_kind,
        intent_nonce_counter = intent_nonce_counter,
    )
}

pub(super) fn emit_lease_reclaimed_setting_event(
    lease_duration_millis: u64,
    lease_expires_at_unix_millis: u64,
) {
    tracing::info!(
        setting = "store_plan_params.timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        lease_expires_at_unix_millis = lease_expires_at_unix_millis,
        "submission_reconcile_lapsed_lease_reclaimed"
    );
}

pub(super) fn emit_pending_deadline_setting_event(
    deadline_millis: u64,
    observed_at_unix_millis: u64,
) {
    tracing::info!(
        setting = "submission_plan_params.deadline_millis",
        deadline_millis = deadline_millis,
        observed_at_unix_millis = observed_at_unix_millis,
        "submission_reconcile_submission_still_pending"
    );
}

pub(super) fn emit_retention_persisted_setting_event(
    retention_duration_millis: u64,
    retention_expires_at_unix_millis: u64,
) {
    tracing::info!(
        setting = "store_plan_params.timing_policy.retention_duration_millis",
        retention_duration_millis = retention_duration_millis,
        retention_expires_at_unix_millis = retention_expires_at_unix_millis,
        "submission_reconcile_settled_retention_persisted"
    );
}

pub(super) fn outcome_duration_millis(
    outcome: &SubmissionReconcileOutcome,
    call_started_at_unix_millis: u64,
) -> u64 {
    match outcome {
        SubmissionReconcileOutcome::AlreadySettledReceipt(_)
        | SubmissionReconcileOutcome::AlreadySettledObservedRefusal(_) => 0_u64,
        SubmissionReconcileOutcome::SettledFromQueryReceipt(settled)
        | SubmissionReconcileOutcome::SettledAfterRerun(settled) => settled
            .settled_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
        SubmissionReconcileOutcome::SettledObservedRefusal(settled) => settled
            .settled_at_unix_millis
            .saturating_sub(call_started_at_unix_millis),
        SubmissionReconcileOutcome::StillPendingOnChain(pending) => pending
            .pending_status
            .observed_at_unix_millis
            .get()
            .saturating_sub(call_started_at_unix_millis),
    }
}

pub(super) fn error_duration_millis(
    error: &SubmissionReconcileError,
    last_observed_unix_millis: Option<u64>,
    call_started_at_unix_millis: u64,
) -> u64 {
    match error {
        SubmissionReconcileError::IdempotencyStore(store_err) => match store_err.refusal_detail() {
            Some(IdempotencyStoreRefusalDetail::LeaseLapsed(ctx)) => ctx
                .observed_at_unix_millis()
                .saturating_sub(call_started_at_unix_millis),
            Some(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
                | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
                | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
            )
            | None => last_observed_unix_millis
                .map_or(0_u64, |ts| ts.saturating_sub(call_started_at_unix_millis)),
        },
        SubmissionReconcileError::PortTimestampPrecedesKeyIssue {
            observed_at_unix_millis,
            ..
        } => observed_at_unix_millis.saturating_sub(call_started_at_unix_millis),
        SubmissionReconcileError::Submission(_)
        | SubmissionReconcileError::Declaration(_)
        | SubmissionReconcileError::Composition(_)
        | SubmissionReconcileError::IdempotencyPrimitive(_)
        | SubmissionReconcileError::IdempotencyStoreDeclaration(_)
        | SubmissionReconcileError::IntentAndVoucherForms(_)
        | SubmissionReconcileError::UnknownIdentifierName { .. }
        | SubmissionReconcileError::NonIrreversibleOperationDisallowed { .. }
        | SubmissionReconcileError::ZeroCallStartTimestamp
        | SubmissionReconcileError::UnselectedSubmissionMember { .. }
        | SubmissionReconcileError::MemberDeclarationIdentifierMismatch { .. }
        | SubmissionReconcileError::OutcomeRecordVersionNotEmitted { .. }
        | SubmissionReconcileError::StoreHolderAuthorityInsufficient { .. }
        | SubmissionReconcileError::DeduplicationChainMismatch { .. }
        | SubmissionReconcileError::UnexpectedSponsorSlotOnInput { .. }
        | SubmissionReconcileError::MissingRerunSponsorSlot { .. }
        | SubmissionReconcileError::SponsorSlotFormMismatch { .. }
        | SubmissionReconcileError::SponsorSlotDeduplicationMismatch { .. }
        | SubmissionReconcileError::QuotaActionDisallowed { .. }
        | SubmissionReconcileError::StoreOutputOperationMismatch { .. }
        | SubmissionReconcileError::RecordedDeduplicationMismatch
        | SubmissionReconcileError::CustodySlotContractInvalid { .. }
        | SubmissionReconcileError::CustodySignedIntentFormMismatch { .. }
        | SubmissionReconcileError::CustodyDeduplicationMismatch
        | SubmissionReconcileError::UnexpectedReleasedCustody { .. }
        | SubmissionReconcileError::PortResponseIdentityMismatch { .. }
        | SubmissionReconcileError::PortResponseDeduplicationMismatch
        | SubmissionReconcileError::PortReceiptFormDisallowed { .. }
        | SubmissionReconcileError::PortReceiptFundingMismatch { .. }
        | SubmissionReconcileError::PortReceiptTierBelowMinimum { .. }
        | SubmissionReconcileError::RerunReturnedAbsent => last_observed_unix_millis
            .map_or(0_u64, |ts| ts.saturating_sub(call_started_at_unix_millis)),
    }
}

const fn error_kind_label(error: &SubmissionReconcileError) -> &'static str {
    match error {
        SubmissionReconcileError::Submission(_) => "submission",
        SubmissionReconcileError::IdempotencyStore(_) => "idempotency_store",
        SubmissionReconcileError::Declaration(_) => "declaration",
        SubmissionReconcileError::Composition(_) => "composition",
        SubmissionReconcileError::IdempotencyPrimitive(_) => "idempotency_primitive",
        SubmissionReconcileError::IdempotencyStoreDeclaration(_) => "idempotency_store_declaration",
        SubmissionReconcileError::IntentAndVoucherForms(_) => "intent_and_voucher_forms",
        SubmissionReconcileError::UnknownIdentifierName { .. } => "unknown_identifier_name",
        SubmissionReconcileError::NonIrreversibleOperationDisallowed { .. } => {
            "non_irreversible_operation_disallowed"
        }
        SubmissionReconcileError::ZeroCallStartTimestamp => "zero_call_start_timestamp",
        SubmissionReconcileError::UnselectedSubmissionMember { .. } => {
            "unselected_submission_member"
        }
        SubmissionReconcileError::MemberDeclarationIdentifierMismatch { .. } => {
            "member_declaration_identifier_mismatch"
        }
        SubmissionReconcileError::OutcomeRecordVersionNotEmitted { .. } => {
            "outcome_record_version_not_emitted"
        }
        SubmissionReconcileError::StoreHolderAuthorityInsufficient { .. } => {
            "store_holder_authority_insufficient"
        }
        SubmissionReconcileError::DeduplicationChainMismatch { .. } => {
            "deduplication_chain_mismatch"
        }
        SubmissionReconcileError::UnexpectedSponsorSlotOnInput { .. } => {
            "unexpected_sponsor_slot_on_input"
        }
        SubmissionReconcileError::MissingRerunSponsorSlot { .. } => "missing_rerun_sponsor_slot",
        SubmissionReconcileError::SponsorSlotFormMismatch { .. } => "sponsor_slot_form_mismatch",
        SubmissionReconcileError::SponsorSlotDeduplicationMismatch { .. } => {
            "sponsor_slot_deduplication_mismatch"
        }
        SubmissionReconcileError::QuotaActionDisallowed { .. } => "quota_action_disallowed",
        SubmissionReconcileError::StoreOutputOperationMismatch { .. } => {
            "store_output_operation_mismatch"
        }
        SubmissionReconcileError::RecordedDeduplicationMismatch => {
            "recorded_deduplication_mismatch"
        }
        SubmissionReconcileError::CustodySlotContractInvalid { .. } => {
            "custody_slot_contract_invalid"
        }
        SubmissionReconcileError::CustodySignedIntentFormMismatch { .. } => {
            "custody_signed_intent_form_mismatch"
        }
        SubmissionReconcileError::CustodyDeduplicationMismatch => "custody_deduplication_mismatch",
        SubmissionReconcileError::UnexpectedReleasedCustody { .. } => "unexpected_released_custody",
        SubmissionReconcileError::PortResponseIdentityMismatch { .. } => {
            "port_response_identity_mismatch"
        }
        SubmissionReconcileError::PortResponseDeduplicationMismatch => {
            "port_response_deduplication_mismatch"
        }
        SubmissionReconcileError::PortReceiptFormDisallowed { .. } => {
            "port_receipt_form_disallowed"
        }
        SubmissionReconcileError::PortReceiptFundingMismatch { .. } => {
            "port_receipt_funding_mismatch"
        }
        SubmissionReconcileError::PortReceiptTierBelowMinimum { .. } => {
            "port_receipt_tier_below_minimum"
        }
        SubmissionReconcileError::PortTimestampPrecedesKeyIssue { .. } => {
            "port_timestamp_precedes_key_issue"
        }
        SubmissionReconcileError::RerunReturnedAbsent => "rerun_returned_absent",
    }
}

struct ErrorOutcomeLabels {
    disposition: &'static str,
    refusal_detail: &'static str,
}

const fn error_outcome_labels(error: &SubmissionReconcileError) -> ErrorOutcomeLabels {
    match error {
        SubmissionReconcileError::Submission(inner) => ErrorOutcomeLabels {
            disposition: inner.disposition().name(),
            refusal_detail: match inner.refusal_detail() {
                Some(detail) => detail.name(),
                None => "member_source",
            },
        },
        SubmissionReconcileError::IdempotencyStore(inner) => ErrorOutcomeLabels {
            disposition: inner.disposition().name(),
            refusal_detail: match inner.refusal_kind() {
                Some(kind) => kind.name(),
                None => "member_source",
            },
        },
        SubmissionReconcileError::Declaration(_)
        | SubmissionReconcileError::Composition(_)
        | SubmissionReconcileError::IdempotencyPrimitive(_)
        | SubmissionReconcileError::IdempotencyStoreDeclaration(_)
        | SubmissionReconcileError::IntentAndVoucherForms(_)
        | SubmissionReconcileError::UnknownIdentifierName { .. }
        | SubmissionReconcileError::NonIrreversibleOperationDisallowed { .. }
        | SubmissionReconcileError::ZeroCallStartTimestamp
        | SubmissionReconcileError::UnselectedSubmissionMember { .. }
        | SubmissionReconcileError::MemberDeclarationIdentifierMismatch { .. }
        | SubmissionReconcileError::OutcomeRecordVersionNotEmitted { .. }
        | SubmissionReconcileError::StoreHolderAuthorityInsufficient { .. }
        | SubmissionReconcileError::DeduplicationChainMismatch { .. }
        | SubmissionReconcileError::UnexpectedSponsorSlotOnInput { .. }
        | SubmissionReconcileError::MissingRerunSponsorSlot { .. }
        | SubmissionReconcileError::SponsorSlotFormMismatch { .. }
        | SubmissionReconcileError::SponsorSlotDeduplicationMismatch { .. }
        | SubmissionReconcileError::QuotaActionDisallowed { .. }
        | SubmissionReconcileError::StoreOutputOperationMismatch { .. }
        | SubmissionReconcileError::RecordedDeduplicationMismatch
        | SubmissionReconcileError::CustodySlotContractInvalid { .. }
        | SubmissionReconcileError::CustodySignedIntentFormMismatch { .. }
        | SubmissionReconcileError::CustodyDeduplicationMismatch
        | SubmissionReconcileError::UnexpectedReleasedCustody { .. }
        | SubmissionReconcileError::PortResponseIdentityMismatch { .. }
        | SubmissionReconcileError::PortResponseDeduplicationMismatch
        | SubmissionReconcileError::PortReceiptFormDisallowed { .. }
        | SubmissionReconcileError::PortReceiptFundingMismatch { .. }
        | SubmissionReconcileError::PortReceiptTierBelowMinimum { .. }
        | SubmissionReconcileError::PortTimestampPrecedesKeyIssue { .. }
        | SubmissionReconcileError::RerunReturnedAbsent => ErrorOutcomeLabels {
            disposition: "value_refusal",
            refusal_detail: error_kind_label(error),
        },
    }
}

pub(super) fn emit_ok_outcome_event(outcome: &SubmissionReconcileOutcome, duration_millis: u64) {
    tracing::info!(
        outcome = "ok",
        outcome_kind = outcome.outcome_kind().name(),
        duration_millis = duration_millis,
        "submission_reconcile completed"
    );
}

pub(super) fn emit_err_outcome_event(error: &SubmissionReconcileError, duration_millis: u64) {
    let labels = error_outcome_labels(error);
    tracing::warn!(
        outcome = "err",
        disposition = labels.disposition,
        refusal_detail = labels.refusal_detail,
        error_kind = error_kind_label(error),
        duration_millis = duration_millis,
        "submission_reconcile refused or failed"
    );
}
