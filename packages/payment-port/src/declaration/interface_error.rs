//! Secret-free typed error surface for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::interface::{
    PaymentDeclarationDomain, PaymentFinalityMode, PaymentFundingMode, PaymentIdentifier,
    PaymentLockLifecycleState, PaymentOperationKind,
};
use super::interface_forms::PaymentOutputFormDescriptor;

/// Uniquely owned secret-free typed error returned across `payment-port::declaration` constructors, boundary admissions, and declaration validations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentDeclarationError {
    /// Propagated `protocol_products::deployment_identity` error preserved unchanged for `std::error::Error::source` downcasting.
    DeploymentIdentity(DeploymentIdentityError),
    /// Boundary text did not match any canonical snake-case spelling in `domain`.
    UnknownIdentifierName {
        domain: PaymentDeclarationDomain,
        unrecognized_name: String,
    },
    /// Boundary wire code was `0_u8` or outside the closed nonzero wire-code range of `domain`.
    UnknownWireCode {
        domain: PaymentDeclarationDomain,
        wire_code: u8,
    },
    /// Payment amount or remaining positive difference was zero (below `MIN_PAYMENT_AMOUNT_MINOR_UNITS`).
    ZeroPaymentAmount,
    /// Checked `u128` minor-unit payment addition overflowed.
    AmountArithmeticOverflow,
    /// Checked `u128` minor-unit payment subtraction or balance debit underflowed.
    AmountArithmeticUnderflow,
    /// Payment lock identifier bytes were all zero (`[0_u8; PAYMENT_LOCK_ID_BYTES]`).
    ZeroPaymentLockId,
    /// Lock creation or expiry timestamp was uninitialized (`0`).
    ZeroExpiryTimestamp,
    /// Published lock expiry timestamp was not strictly greater than creation timestamp.
    ExpiryNotAfterCreation {
        created_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
    },
    /// Published lock expiry window duration was below `MIN_LOCK_EXPIRY_WINDOW_SECONDS`.
    ExpiryWindowBelowMinimum {
        duration_seconds: u64,
        min_seconds: u64,
    },
    /// Published lock expiry window duration exceeded `MAX_LOCK_EXPIRY_WINDOW_SECONDS`.
    ExpiryWindowExceedsMaximum {
        duration_seconds: u64,
        max_seconds: u64,
    },
    /// Free-path subsidy sponsorship was requested for a nonzero paid acquisition (`RO-02`).
    SponsoredPaidAcquisitionRefused { funding_mode: PaymentFundingMode },
    /// Payment-asset form descriptor disagreed with the selected `PaymentIdentifier`'s canonical `CAIP-19` form (`BS28`, `LC-10`).
    PaymentAssetFormMismatch {
        payment_identifier: PaymentIdentifier,
        expected_form: PaymentAssetIdFormDescriptor,
        actual_form: PaymentAssetIdFormDescriptor,
    },
    /// Principal, entitlement, or signed-intent form descriptors did not align with the declared `CAIP-2` chain namespace (`LC-05`, `BS28`).
    ChainGeometryMismatch {
        chain_namespace: Caip2ChainNamespace,
        principal_form: PrincipalIdFormDescriptor,
        entitlement_form: EntitlementIdFormDescriptor,
        signed_intent_form: SignedIntentFormDescriptor,
    },
    /// Delivery proof form descriptor disagreed with `statement_form.expected_proof_form()` (`LC-05`).
    DeliveryProofFormMismatch {
        statement_form: DeliveryStatementFormDescriptor,
        expected_proof_form: DeliveryProofFormDescriptor,
        actual_proof_form: DeliveryProofFormDescriptor,
    },
    /// `ExpiryRefundTrigger::FreezeCutover` was declared on a namespace other than `Caip2ChainNamespace::Eip155`.
    FreezeCutoverUnsupportedOnNamespace {
        chain_namespace: Caip2ChainNamespace,
    },
    /// Output form descriptor carried a `PaymentLockLifecycleState` inconsistent with its operation variant.
    OutputLifecycleStateMismatch {
        operation_kind: PaymentOperationKind,
        expected_state: PaymentLockLifecycleState,
        actual_state: PaymentLockLifecycleState,
    },
    /// Declared outside-service process-boundary call deadline lay outside `[MIN_CALL_DEADLINE_MILLIS, MAX_CALL_DEADLINE_MILLIS]`.
    CallDeadlineOutOfBounds {
        deadline_millis: u64,
        min_millis: u64,
        max_millis: u64,
    },
    /// Required member declaration set was empty.
    EmptyDeclarationSet { domain: PaymentDeclarationDomain },
    /// Declared `AdapterRegistry`-admitted payment-asset count exceeded `MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER`.
    AdmittedPaymentAssetCountExceedsMaximum {
        actual_count: usize,
        max_count: usize,
    },
    /// Admitted payment-asset map carried an all-zero `bytes64` key.
    ZeroAdmittedPaymentAssetKey,
    /// Admitted payment-asset map key disagreed with the decoded `CAIP-19` `asset_id` bytes.
    AdmittedPaymentAssetKeyMismatch,
    /// Input or output form descriptor targeted a `CAIP-2` chain namespace absent from `supported_chain_namespaces`.
    UnsupportedChainNamespace {
        chain_namespace: Caip2ChainNamespace,
    },
    /// Input or output form descriptor carried a `PaymentIdentifier` disagreeing with `member_id`.
    MemberIdentifierMismatch {
        expected_member: PaymentIdentifier,
        actual_member: PaymentIdentifier,
    },
    /// `emitted_output_forms` lacked the deterministic output form required for an accepted `(input_form, outcome_record_version)` pair.
    MissingExpectedOutputForm {
        expected_output_form: PaymentOutputFormDescriptor,
    },
    /// Output form descriptor carried an outcome-record version absent from `supported_outcome_record_versions`.
    UnsupportedOutcomeRecordVersion {
        version: SettlementOutcomeRecordVersion,
    },
    /// `finality_by_operation` omitted an operation present in `accepted_input_forms`.
    IncompleteFinalityDeclaration {
        operation_kind: PaymentOperationKind,
    },
    /// Declared finality mode disagreed with `operation_kind.finality_mode()`.
    FinalityModeMismatch {
        operation_kind: PaymentOperationKind,
        expected_mode: PaymentFinalityMode,
        actual_mode: PaymentFinalityMode,
    },
    /// `CreateLock` (`Compensable`) was declared without both `ReleaseOnDelivery` and `RefundOnExpiry` present in `finality_by_operation`.
    MissingCompensableLifecyclePairing,
    /// `crash_repetition_by_operation` omitted an operation present in `accepted_input_forms`.
    IncompleteCrashRepetitionDeclaration {
        operation_kind: PaymentOperationKind,
    },
    /// Member declaration claimed `performs_irreversible_effect == false`, which is invalid for `payment-port`.
    NonIrreversiblePaymentMemberRefused,
    /// Member declaration claimed `can_raise_post_admission_refusal == false`, omitting post-admission balance/expiry refusals.
    MissingPostAdmissionRefusalDeclaration,
    /// Member declaration claimed `refusal_can_follow_own_effect == true`, violating irreversible post-effect settlement finality.
    PostEffectRefusalDisallowed,
}
