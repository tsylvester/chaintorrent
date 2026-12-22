//! Secret-free metadata and form-descriptor-only `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface::{
    SubmissionReconcileError, SubmissionReconcileOutcome, SubmissionReconcileRegisteredMember,
    SubmissionReconcileSettledRefusal,
};

impl Debug for SubmissionReconcileRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubmissionReconcileRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for SubmissionReconcileSettledRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let released_form = self
            .released_unconsumed_signed_intent
            .as_ref()
            .map(SignedIntentProduct::form_descriptor);
        f.debug_struct("SubmissionReconcileSettledRefusal")
            .field("stage_key", &self.stage_key)
            .field("active_fencing_token", &self.active_fencing_token)
            .field("previous_lapsed_token", &self.previous_lapsed_token)
            .field("outcome_record", &self.outcome_record)
            .field("observation", &self.observation)
            .field("settled_at_unix_millis", &self.settled_at_unix_millis)
            .field(
                "retention_expires_at_unix_millis",
                &self.retention_expires_at_unix_millis,
            )
            .field("released_unconsumed_signed_intent", &released_form)
            .finish()
    }
}

impl Debug for SubmissionReconcileOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadySettledReceipt(v) => {
                f.debug_tuple("AlreadySettledReceipt").field(v).finish()
            }
            Self::AlreadySettledObservedRefusal(v) => f
                .debug_tuple("AlreadySettledObservedRefusal")
                .field(v)
                .finish(),
            Self::SettledFromQueryReceipt(v) => {
                f.debug_tuple("SettledFromQueryReceipt").field(v).finish()
            }
            Self::SettledAfterRerun(v) => f.debug_tuple("SettledAfterRerun").field(v).finish(),
            Self::SettledObservedRefusal(v) => {
                f.debug_tuple("SettledObservedRefusal").field(v).finish()
            }
            Self::StillPendingOnChain(v) => f.debug_tuple("StillPendingOnChain").field(v).finish(),
        }
    }
}

impl Display for SubmissionReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Submission(err) => write!(f, "submission port error: {err}"),
            Self::IdempotencyStore(err) => write!(f, "idempotency store error: {err}"),
            Self::Declaration(err) => write!(f, "submission declaration error: {err}"),
            Self::Composition(refusal) => write!(f, "submission composition refusal: {refusal}"),
            Self::IdempotencyPrimitive(err) => write!(f, "idempotency primitive error: {err}"),
            Self::IdempotencyStoreDeclaration(err) => {
                write!(f, "idempotency store declaration error: {err}")
            }
            Self::IntentAndVoucherForms(err) => {
                write!(f, "intent and voucher forms error: {err}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized submission reconcile identifier for {}: {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::NonIrreversibleOperationDisallowed { operation_kind } => write!(
                f,
                "lapsed-lease reconciliation disallows non-irreversible operation {}",
                operation_kind.name()
            ),
            Self::ZeroCallStartTimestamp => {
                f.write_str("reconcile execution context call_started_at_unix_millis must be nonzero")
            }
            Self::UnselectedSubmissionMember { identifier } => write!(
                f,
                "submission member {} is not selected in reconcile dependencies",
                identifier.name()
            ),
            Self::MemberDeclarationIdentifierMismatch {
                expected_identifier,
                actual_identifier,
            } => write!(
                f,
                "submission member declaration identifier mismatch: expected {}, got {}",
                expected_identifier.name(),
                actual_identifier.name()
            ),
            Self::OutcomeRecordVersionNotEmitted { record_version } => write!(
                f,
                "outcome record version {} is not emitted by the bound submission member",
                record_version.name()
            ),
            Self::StoreHolderAuthorityInsufficient {
                missing_table,
                missing_operation,
            } => write!(
                f,
                "idempotency store holder lacks required authority (missing_table={}, missing_operation={})",
                missing_table.map_or("none", IdempotencyRecordTableKind::name),
                missing_operation.map_or("none", IdempotencyStoreOperationKind::name)
            ),
            Self::DeduplicationChainMismatch {
                plan_chain_id,
                dedup_chain_id,
            } => write!(
                f,
                "deduplication chain mismatch: plan targets {}:{}, payload carries {}:{}",
                plan_chain_id.namespace().name(),
                plan_chain_id.chain_id(),
                dedup_chain_id.namespace().name(),
                dedup_chain_id.chain_id()
            ),
            Self::UnexpectedSponsorSlotOnInput { slot } => write!(
                f,
                "unexpected sponsorship or quota slot {} supplied on reconcile payload",
                slot.name()
            ),
            Self::MissingRerunSponsorSlot { slot } => write!(
                f,
                "rerun_under_deduplication_key requires declared slot {} on submit_intent",
                slot.name()
            ),
            Self::SponsorSlotFormMismatch { slot } => write!(
                f,
                "supplied slot {} form descriptor disagrees with submission plan parameters",
                slot.name()
            ),
            Self::SponsorSlotDeduplicationMismatch { slot } => write!(
                f,
                "supplied slot {} disagrees with payload deduplication identity",
                slot.name()
            ),
            Self::QuotaActionDisallowed { action_kind } => write!(
                f,
                "supplied quota allowance does not admit intent action {}",
                action_kind.name()
            ),
            Self::StoreOutputOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "idempotency store returned unexpected output operation: expected {}, got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::RecordedDeduplicationMismatch => f.write_str(
                "store-recorded deduplication identity is missing or disagrees with payload deduplication key",
            ),
            Self::CustodySlotContractInvalid {
                expected_slot_count,
                actual_slot_count,
            } => write!(
                f,
                "reclaimed custody slot contract invalid: expected {expected_slot_count}, got {actual_slot_count}"
            ),
            Self::CustodySignedIntentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "reclaimed signed intent form mismatch: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::CustodyDeduplicationMismatch => f.write_str(
                "reclaimed custodied signed intent derives a deduplication key disagreeing with payload",
            ),
            Self::UnexpectedReleasedCustody {
                expected_signed_intent_count,
                actual_total_slot_count,
            } => write!(
                f,
                "unexpected released custody on SettleStageOutcome: expected {expected_signed_intent_count} signed intent(s), got {actual_total_slot_count} total slot(s)"
            ),
            Self::PortResponseIdentityMismatch {
                expected_identifier,
                actual_identifier,
            } => write!(
                f,
                "submission port response identity mismatch: expected {}, got {}",
                expected_identifier.name(),
                actual_identifier.name()
            ),
            Self::PortResponseDeduplicationMismatch => f.write_str(
                "submission port response deduplication key disagrees with payload deduplication key",
            ),
            Self::PortReceiptFormDisallowed {
                expected_form,
                actual_form,
            } => write!(
                f,
                "submission port receipt form disallowed: expected {}, got {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PortReceiptFundingMismatch {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "submission port receipt funding mode mismatch: expected {}, got {}",
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::PortReceiptTierBelowMinimum {
                minimum_tier,
                actual_tier,
            } => write!(
                f,
                "submission port receipt confirmation tier {} is below minimum {}",
                actual_tier.name(),
                minimum_tier.name()
            ),
            Self::PortTimestampPrecedesKeyIssue {
                issued_at_unix_millis,
                observed_at_unix_millis,
            } => write!(
                f,
                "submission port timestamp {observed_at_unix_millis} precedes stage key issue timestamp {issued_at_unix_millis}"
            ),
            Self::RerunReturnedAbsent => f.write_str(
                "submission port unexpectedly returned Absent while re-executing an irreversible operation",
            ),
        }
    }
}

impl Error for SubmissionReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Submission(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::Declaration(err) => Some(err.as_ref()),
            Self::Composition(refusal) => Some(refusal),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyStoreDeclaration(err) => Some(err.as_ref()),
            Self::IntentAndVoucherForms(err) => Some(err.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::NonIrreversibleOperationDisallowed { .. }
            | Self::ZeroCallStartTimestamp
            | Self::UnselectedSubmissionMember { .. }
            | Self::MemberDeclarationIdentifierMismatch { .. }
            | Self::OutcomeRecordVersionNotEmitted { .. }
            | Self::StoreHolderAuthorityInsufficient { .. }
            | Self::DeduplicationChainMismatch { .. }
            | Self::UnexpectedSponsorSlotOnInput { .. }
            | Self::MissingRerunSponsorSlot { .. }
            | Self::SponsorSlotFormMismatch { .. }
            | Self::SponsorSlotDeduplicationMismatch { .. }
            | Self::QuotaActionDisallowed { .. }
            | Self::StoreOutputOperationMismatch { .. }
            | Self::RecordedDeduplicationMismatch
            | Self::CustodySlotContractInvalid { .. }
            | Self::CustodySignedIntentFormMismatch { .. }
            | Self::CustodyDeduplicationMismatch
            | Self::UnexpectedReleasedCustody { .. }
            | Self::PortResponseIdentityMismatch { .. }
            | Self::PortResponseDeduplicationMismatch
            | Self::PortReceiptFormDisallowed { .. }
            | Self::PortReceiptFundingMismatch { .. }
            | Self::PortReceiptTierBelowMinimum { .. }
            | Self::PortTimestampPrecedesKeyIssue { .. }
            | Self::RerunReturnedAbsent => None,
        }
    }
}
