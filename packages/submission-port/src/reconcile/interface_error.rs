//! Uniquely owned secret-free [`SubmissionReconcileError`] definition for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, IntentActionKind, IntentAndVoucherFormsError, SignedIntentFormDescriptor,
};

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOperationKind, SubmissionReceiptFormDescriptor, SubmissionSlotIdentifier,
};
use crate::error::SubmissionError;

use super::interface::SubmissionReconcileDomain;

/// Uniquely owned secret-free reconciliation error surfacing callee errors unchanged and classifying pre-dispatch, store-custody, and port-conformance refusals (`XA-03`, `LC-13`, `LC07`, `X33`).
#[derive(Debug, PartialEq, Eq)]
pub enum SubmissionReconcileError {
    /// Upstream `submission-port` error preserved unchanged (with any reconstructed single-use input stripped on failed re-run while durable custody persists).
    Submission(Box<SubmissionError>),
    /// Upstream `idempotency-store-port` error preserved unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Upstream `submission-port/declaration` validation or receipt-decode error preserved unchanged.
    Declaration(Box<SubmissionDeclarationError>),
    /// Upstream `submission-port/acceptance` pre-run composition refusal preserved unchanged.
    Composition(SubmissionCompositionRefusal),
    /// Upstream `boundary-wrappers/idempotency-primitives` validation error preserved unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream `idempotency-store-port/declaration` validation error preserved unchanged.
    IdempotencyStoreDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Upstream `protocol-products/intent-and-voucher-forms` validation or receipt-decode error preserved unchanged.
    IntentAndVoucherForms(Box<IntentAndVoucherFormsError>),
    /// Boundary text did not match any declared canonical spelling for `domain`.
    UnknownIdentifierName {
        /// Closed reconciliation domain refusing the spelling.
        domain: SubmissionReconcileDomain,
        /// Unrecognized boundary text value.
        unrecognized_name: String,
    },
    /// Reconciliation was invoked with a non-irreversible operation (`SubmissionOperationKind::QueryReceipt`).
    NonIrreversibleOperationDisallowed {
        /// Refused non-irreversible operation kind.
        operation_kind: SubmissionOperationKind,
    },
    /// Caller execution context supplied a zero call start timestamp (`< MIN_ISSUED_AT_UNIX_MILLIS`).
    ZeroCallStartTimestamp,
    /// Requested [`SubmissionIdentifier`] is absent from `deps.submission_members`.
    UnselectedSubmissionMember {
        /// Unselected submission member identifier.
        identifier: SubmissionIdentifier,
    },
    /// Bound member's declaration identifier disagreed with `params.identifier`.
    MemberDeclarationIdentifierMismatch {
        /// Expected [`SubmissionIdentifier`] from `params.identifier`.
        expected_identifier: SubmissionIdentifier,
        /// Actual [`SubmissionIdentifier`] reported by `member.declaration.identifier()`.
        actual_identifier: SubmissionIdentifier,
    },
    /// Requested durable outcome-record version is not emitted by the bound submission member.
    OutcomeRecordVersionNotEmitted {
        /// Unsupported [`SettlementOutcomeRecordVersion`].
        record_version: SettlementOutcomeRecordVersion,
    },
    /// Holder `store_call_params` lacked `StageLeasesAndOutcomes` table authority or `ResumeStageByKey` / `SettleStageOutcome` operation authority.
    StoreHolderAuthorityInsufficient {
        /// Missing durable table authority, if omitted.
        missing_table: Option<IdempotencyRecordTableKind>,
        /// Missing store operation authority, if omitted.
        missing_operation: Option<IdempotencyStoreOperationKind>,
    },
    /// Payload `deduplication_key.chain_id()` disagreed with `submission_plan_params.target_chain_id()`.
    DeduplicationChainMismatch {
        /// Target `CAIP-2` chain identifier from `submission_plan_params`.
        plan_chain_id: Box<Caip2ChainId>,
        /// `CAIP-2` chain identifier carried by `payload.deduplication_key`.
        dedup_chain_id: Box<Caip2ChainId>,
    },
    /// Sponsorship or quota slot was supplied on `SelfFunded`, non-`SubmitIntent`, or a plan omitting that slot.
    UnexpectedSponsorSlotOnInput {
        /// Unexpectedly populated sponsorship or quota slot identifier.
        slot: SubmissionSlotIdentifier,
    },
    /// `RerunUnderDeduplicationKey` on `SubmitIntent` omitted a sponsorship or quota slot declared by `submission_plan_params`.
    MissingRerunSponsorSlot {
        /// Omitted sponsorship or quota slot identifier.
        slot: SubmissionSlotIdentifier,
    },
    /// Supplied sponsorship or quota slot form descriptor disagreed with `submission_plan_params`.
    SponsorSlotFormMismatch {
        /// Mismatched sponsorship or quota slot identifier.
        slot: SubmissionSlotIdentifier,
    },
    /// Supplied sponsorship or quota receipt disagreed with `payload.deduplication_key` on chain, principal, nonce, or digest.
    SponsorSlotDeduplicationMismatch {
        /// Misaligned sponsorship or quota slot identifier.
        slot: SubmissionSlotIdentifier,
    },
    /// Supplied [`crate::declaration::QuotaAllowance`] did not admit `payload.deduplication_key.action_kind()`.
    QuotaActionDisallowed {
        /// Disallowed signed-intent action kind.
        action_kind: IntentActionKind,
    },
    /// `call_idempotency_store` returned an output envelope belonging to a different store operation.
    StoreOutputOperationMismatch {
        /// Expected [`IdempotencyStoreOperationKind`].
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual [`IdempotencyStoreOperationKind`] returned by the store output.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Store-recorded deduplication identity was absent on reclamation or disagreed with `payload.deduplication_key`.
    RecordedDeduplicationMismatch,
    /// Reclaimed in-flight single-use custody slots violated the operation's custody slot contract.
    CustodySlotContractInvalid {
        /// Expected single-use custody slot count (`1` for `SubmitIntent`, `0` for provisional operations).
        expected_slot_count: usize,
        /// Actual custody slot count reconstructed from the store.
        actual_slot_count: usize,
    },
    /// Reclaimed custodied `SignedIntentProduct` form descriptor disagreed with `submission_plan_params.signed_intent_form()`.
    CustodySignedIntentFormMismatch {
        /// Expected [`SignedIntentFormDescriptor`] from `submission_plan_params`.
        expected_form: SignedIntentFormDescriptor,
        /// Actual [`SignedIntentFormDescriptor`] on the reconstructed custody product.
        actual_form: SignedIntentFormDescriptor,
    },
    /// Decoded custodied `SignedIntentProduct` derived a `SubmissionDeduplicationKey` disagreeing with `payload.deduplication_key`.
    CustodyDeduplicationMismatch,
    /// `SettleStageOutcome` released an unexpected count or partition of single-use inputs.
    UnexpectedReleasedCustody {
        /// Expected released `SignedIntentProduct` count (`1` solely on `SubmitIntent` + `NoEffectObserved`, `0` otherwise).
        expected_signed_intent_count: usize,
        /// Actual total released single-use slot count returned by the store.
        actual_total_slot_count: usize,
    },
    /// Submission port response attributed a different [`SubmissionIdentifier`] than `params.identifier`.
    PortResponseIdentityMismatch {
        /// Expected [`SubmissionIdentifier`] from `params.identifier`.
        expected_identifier: SubmissionIdentifier,
        /// Actual [`SubmissionIdentifier`] returned by the submission port.
        actual_identifier: SubmissionIdentifier,
    },
    /// Submission port response carried a [`crate::declaration::SubmissionDeduplicationKey`] disagreeing with `payload.deduplication_key`.
    PortResponseDeduplicationMismatch,
    /// Submission port returned a [`crate::declaration::SubmissionReceipt`] form disallowed for the accepted submission plan.
    PortReceiptFormDisallowed {
        /// Expected [`SubmissionReceiptFormDescriptor`] from `accepted_submission_forms.receipt_form`.
        expected_form: SubmissionReceiptFormDescriptor,
        /// Actual [`SubmissionReceiptFormDescriptor`] emitted by the submission port.
        actual_form: SubmissionReceiptFormDescriptor,
    },
    /// Submission port returned a receipt whose [`SubmissionFundingMode`] disagreed with `submission_plan_params.funding_mode()`.
    PortReceiptFundingMismatch {
        /// Expected [`SubmissionFundingMode`] from `submission_plan_params`.
        expected_mode: SubmissionFundingMode,
        /// Actual [`SubmissionFundingMode`] decoded from the receipt.
        actual_mode: SubmissionFundingMode,
    },
    /// Submission port returned a receipt whose confirmation tier fell below `submission_plan_params.minimum_confirmation_tier()`.
    PortReceiptTierBelowMinimum {
        /// Minimum required [`SettlementTierIdentifier`] from `submission_plan_params`.
        minimum_tier: SettlementTierIdentifier,
        /// Actual [`SettlementTierIdentifier`] decoded from the receipt.
        actual_tier: SettlementTierIdentifier,
    },
    /// Submission port returned a settlement or observation timestamp preceding `payload.stage_key.issued_at_unix_millis()`.
    PortTimestampPrecedesKeyIssue {
        /// Stage key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Offending port settlement or observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
    },
    /// Re-executing an irreversible operation under `RerunUnderDeduplicationKey` unexpectedly returned `SubmissionOutput::Absent`.
    RerunReturnedAbsent,
}
