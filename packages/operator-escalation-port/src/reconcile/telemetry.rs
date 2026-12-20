//! Direct workspace `tracing` structured outcome and setting-named event helpers for [`super::reconcile_operator_escalation`].

use crate::acceptance::{EscalationStageRepetitionPolicy, OperatorEscalationCompositionRefusal};
use crate::declaration::{
    EscalationCrashRepetition, OperatorEscalationAlertFormDescriptor, OperatorEscalationIdentifier,
};
use crate::error::OperatorEscalationRefusalKind;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::IdempotencyStoreRefusalKind;

use super::interface::{
    EscalationReconcileResolutionKind, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileMode, OperatorEscalationReconcileProtocolError,
};

struct ErrorInstrumentationFields {
    error_arm: &'static str,
    disposition: &'static str,
    refusal_detail: &'static str,
    conflict_field: Option<&'static str>,
    receipt_violation: Option<&'static str>,
}

const fn composition_refusal_detail_name(
    refusal: OperatorEscalationCompositionRefusal,
) -> &'static str {
    match refusal {
        OperatorEscalationCompositionRefusal::FinalityModeMismatch { .. } => {
            "finality_mode_mismatch"
        }
        OperatorEscalationCompositionRefusal::ResumableOrderingViolation => {
            "resumable_ordering_violation"
        }
        OperatorEscalationCompositionRefusal::UnadmittedCrashRepetition { .. } => {
            "unadmitted_crash_repetition"
        }
        OperatorEscalationCompositionRefusal::PlanFormUnsupportedByMember { .. } => {
            "plan_form_unsupported_by_member"
        }
        OperatorEscalationCompositionRefusal::SlotFormUnsupportedByMember { .. } => {
            "slot_form_unsupported_by_member"
        }
        OperatorEscalationCompositionRefusal::SlotFormDisagreesWithPlan { .. } => {
            "slot_form_disagrees_with_plan"
        }
        OperatorEscalationCompositionRefusal::IncompatibleIdempotencyScope { .. } => {
            "incompatible_idempotency_scope"
        }
        OperatorEscalationCompositionRefusal::IncompatibleDurableJobState { .. } => {
            "incompatible_durable_job_state"
        }
        OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden { .. } => {
            "memory_only_custody_secret_forbidden"
        }
        OperatorEscalationCompositionRefusal::CustodiedSecretLengthOutOfBounds { .. } => {
            "custodied_secret_length_out_of_bounds"
        }
        OperatorEscalationCompositionRefusal::MemoryOnlySingleUseCustodyForbidden { .. } => {
            "memory_only_single_use_custody_forbidden"
        }
        OperatorEscalationCompositionRefusal::CustodiedSingleUseLengthOutOfBounds { .. } => {
            "custodied_single_use_length_out_of_bounds"
        }
        OperatorEscalationCompositionRefusal::AbsentPlaintextMerkleRootUnsupported { .. } => {
            "absent_plaintext_merkle_root_unsupported"
        }
        OperatorEscalationCompositionRefusal::ProtocolAnchorForbiddenOnHostProfile { .. } => {
            "protocol_anchor_forbidden_on_host_profile"
        }
        OperatorEscalationCompositionRefusal::ChainNamespaceProfileMismatch { .. } => {
            "chain_namespace_profile_mismatch"
        }
        OperatorEscalationCompositionRefusal::PrincipalFormProfileMismatch { .. } => {
            "principal_form_profile_mismatch"
        }
        OperatorEscalationCompositionRefusal::EntitlementFormProfileMismatch { .. } => {
            "entitlement_form_profile_mismatch"
        }
        OperatorEscalationCompositionRefusal::ConflictingReplayWitnessForms { .. } => {
            "conflicting_replay_witness_forms"
        }
        OperatorEscalationCompositionRefusal::SignedIntentFormProfileMismatch { .. } => {
            "signed_intent_form_profile_mismatch"
        }
        OperatorEscalationCompositionRefusal::ClaimVoucherFormProfileMismatch { .. } => {
            "claim_voucher_form_profile_mismatch"
        }
    }
}

const fn protocol_error_detail_name(
    error: &OperatorEscalationReconcileProtocolError,
) -> &'static str {
    match error {
        OperatorEscalationReconcileProtocolError::ZeroStartTimestamp => "zero_start_timestamp",
        OperatorEscalationReconcileProtocolError::AlertStageKeyMismatch { .. } => {
            "alert_stage_key_mismatch"
        }
        OperatorEscalationReconcileProtocolError::AlertDigestCalculation(_) => {
            "alert_digest_calculation"
        }
        OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(_) => {
            "idempotency_primitive"
        }
        OperatorEscalationReconcileProtocolError::StoreDeclaration(_) => "store_declaration",
        OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch { .. } => {
            "alert_digest_fingerprint_mismatch"
        }
        OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors { .. } => {
            "conflicting_upstream_descriptors"
        }
        OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput { .. } => {
            "unexpected_store_output"
        }
        OperatorEscalationReconcileProtocolError::UnexpectedSagaEntryInStageScan { .. } => {
            "unexpected_saga_entry_in_stage_scan"
        }
        OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody { .. } => {
            "unexpected_single_use_custody"
        }
        OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid { .. } => {
            "settled_replay_slot_invalid"
        }
        OperatorEscalationReconcileProtocolError::SettledReceiptDecode(_) => {
            "settled_receipt_decode"
        }
        OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
            ..
        } => "reconciled_receipt_invariant_violation",
        OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry { .. } => {
            "missing_receipt_after_retry"
        }
        OperatorEscalationReconcileProtocolError::CrashRepeatingNoEffectUnprovable { .. } => {
            "crash_repeating_no_effect_unprovable"
        }
    }
}

fn classify_error_instrumentation(
    error: &OperatorEscalationReconcileErrorReturn,
) -> ErrorInstrumentationFields {
    match error {
        OperatorEscalationReconcileErrorReturn::IdempotencyStore(err) => {
            let summary = err.instrumentation_summary();
            let refusal_detail = summary
                .refusal_kind
                .map_or(summary.cause_kind.name(), IdempotencyStoreRefusalKind::name);
            ErrorInstrumentationFields {
                error_arm: "idempotency_store",
                disposition: summary.disposition.name(),
                refusal_detail,
                conflict_field: None,
                receipt_violation: None,
            }
        }
        OperatorEscalationReconcileErrorReturn::OperatorEscalation(err) => {
            let refusal_detail = err
                .refusal_kind()
                .map_or(err.cause_kind().name(), OperatorEscalationRefusalKind::name);
            ErrorInstrumentationFields {
                error_arm: "operator_escalation",
                disposition: err.disposition().name(),
                refusal_detail,
                conflict_field: None,
                receipt_violation: None,
            }
        }
        OperatorEscalationReconcileErrorReturn::Composition(refusal) => {
            ErrorInstrumentationFields {
                error_arm: "composition",
                disposition: "composition_refusal",
                refusal_detail: composition_refusal_detail_name(*refusal),
                conflict_field: None,
                receipt_violation: None,
            }
        }
        OperatorEscalationReconcileErrorReturn::Protocol(protocol_err) => {
            let (conflict_field, receipt_violation) = match protocol_err {
                OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                    field_name,
                } => (Some(field_name.name()), None),
                OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                    reason,
                    ..
                } => (None, Some(reason.name())),
                OperatorEscalationReconcileProtocolError::ZeroStartTimestamp
                | OperatorEscalationReconcileProtocolError::AlertStageKeyMismatch { .. }
                | OperatorEscalationReconcileProtocolError::AlertDigestCalculation(_)
                | OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(_)
                | OperatorEscalationReconcileProtocolError::StoreDeclaration(_)
                | OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch {
                    ..
                }
                | OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput { .. }
                | OperatorEscalationReconcileProtocolError::UnexpectedSagaEntryInStageScan {
                    ..
                }
                | OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody { .. }
                | OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid { .. }
                | OperatorEscalationReconcileProtocolError::SettledReceiptDecode(_)
                | OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry { .. }
                | OperatorEscalationReconcileProtocolError::CrashRepeatingNoEffectUnprovable {
                    ..
                } => (None, None),
            };
            ErrorInstrumentationFields {
                error_arm: "protocol",
                disposition: "protocol_error",
                refusal_detail: protocol_error_detail_name(protocol_err),
                conflict_field,
                receipt_violation,
            }
        }
    }
}

pub(super) fn emit_lease_duration_setting_event(lease_duration_millis: u64, record_count: usize) {
    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        record_count = record_count,
        "operator_escalation_reconcile_lapsed_lease_observed"
    );
}

pub(super) fn emit_repetition_policy_setting_event(
    repetition_policy: EscalationStageRepetitionPolicy,
    crash_repetition: EscalationCrashRepetition,
) {
    tracing::info!(
        setting = "repetition_policy",
        repetition_policy = repetition_policy.name(),
        crash_repetition = crash_repetition.name(),
        "operator_escalation_reconcile_retry_delivery_dispatched"
    );
}

pub(super) fn emit_scan_batch_limit_setting_event(batch_limit: u16, returned_records: usize) {
    tracing::info!(
        setting = "declaration.max_scan_batch_records",
        batch_limit = batch_limit,
        returned_records = returned_records,
        "operator_escalation_reconcile_batch_limit_reached"
    );
}

pub(super) fn emit_reconcile_single_success_event(
    duration_millis: u64,
    mode: OperatorEscalationReconcileMode,
    resolution_kind: EscalationReconcileResolutionKind,
    expected_alert_form: OperatorEscalationAlertFormDescriptor,
    escalation_member: OperatorEscalationIdentifier,
    store_member: IdempotencyStoreIdentifier,
) {
    tracing::info!(
        duration_millis = duration_millis,
        reconcile_mode = mode.name(),
        resolution_kind = resolution_kind.name(),
        expected_alert_form = expected_alert_form.name(),
        escalation_member = escalation_member.name(),
        store_member = store_member.name(),
        "operator_escalation_reconcile_completed"
    );
}

pub(super) fn emit_reconcile_batch_success_event(
    duration_millis: u64,
    reconciled_count: usize,
    has_next_cursor: bool,
    expected_alert_form: OperatorEscalationAlertFormDescriptor,
    escalation_member: OperatorEscalationIdentifier,
    store_member: IdempotencyStoreIdentifier,
) {
    tracing::info!(
        duration_millis = duration_millis,
        reconcile_mode = OperatorEscalationReconcileMode::LapsedBatch.name(),
        reconciled_count = reconciled_count,
        has_next_cursor = has_next_cursor,
        expected_alert_form = expected_alert_form.name(),
        escalation_member = escalation_member.name(),
        store_member = store_member.name(),
        "operator_escalation_reconcile_batch_completed"
    );
}

pub(super) fn emit_reconcile_error_event(
    duration_millis: u64,
    mode: OperatorEscalationReconcileMode,
    expected_alert_form: OperatorEscalationAlertFormDescriptor,
    escalation_member: OperatorEscalationIdentifier,
    store_member: IdempotencyStoreIdentifier,
    error: &OperatorEscalationReconcileErrorReturn,
) {
    let fields = classify_error_instrumentation(error);
    tracing::warn!(
        duration_millis = duration_millis,
        reconcile_mode = mode.name(),
        error_arm = fields.error_arm,
        disposition = fields.disposition,
        refusal_detail = fields.refusal_detail,
        conflict_field = fields.conflict_field,
        receipt_violation = fields.receipt_violation,
        expected_alert_form = expected_alert_form.name(),
        escalation_member = escalation_member.name(),
        store_member = store_member.name(),
        "operator_escalation_reconcile_failed"
    );
}
