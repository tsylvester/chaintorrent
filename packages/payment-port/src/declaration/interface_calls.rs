//! Move-only single-use payment recovery container, settlement call envelopes, output receipts, and read-only reconciliation snapshot types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettlementOutcomeEnvelope,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, IntervalIndex, PaymentAssetId, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use super::interface::{
    CheckedPaymentAmount, ExpiryRefundTrigger, PaymentFundingMode, PaymentLockId,
    PaymentLockLifecycleState, PaymentOperationKind, PublishedLockExpiryWindow,
};
use super::interface_forms::{PaymentInputFormDescriptor, PaymentOutputFormDescriptor};

/// Move-only constructor parameters for [`UnconsumedPaymentInputs::from_signed_intent`].
#[derive(Debug)]
pub struct UnconsumedPaymentInputsConstructorParams {
    pub signed_intent: SignedIntentProduct,
}

/// Move-only single-use recovery container returning an unconsumed [`SignedIntentProduct`] by move on pre-effect refusal (`LC-05`, `RO-02`).
pub struct UnconsumedPaymentInputs {
    pub(super) signed_intent: SignedIntentProduct,
}

/// Move-only request payload for creating a provisional buyer-funded payment lock (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Debug)]
pub struct CreatePaymentLockRequest {
    pub input_form: PaymentInputFormDescriptor,
    pub lock_id: PaymentLockId,
    pub payment_asset_id: PaymentAssetId,
    pub amount: CheckedPaymentAmount,
    pub funding_mode: PaymentFundingMode,
    pub buyer_principal: PrincipalId,
    pub seller_principal: PrincipalId,
    pub entitlement_id: EntitlementId,
    pub deployment_id: DeploymentId,
    pub expiry_window: PublishedLockExpiryWindow,
    pub buyer_signed_intent: SignedIntentProduct,
}

/// Move-only request payload for delivery-gated terminal release of a locked payment (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Debug)]
pub struct ReleasePaymentOnDeliveryRequest {
    pub input_form: PaymentInputFormDescriptor,
    pub lock_id: PaymentLockId,
    pub payment_asset_id: PaymentAssetId,
    pub amount: CheckedPaymentAmount,
    pub buyer_principal: PrincipalId,
    pub seller_principal: PrincipalId,
    pub entitlement_id: EntitlementId,
    pub old_interval: IntervalIndex,
    pub new_interval: IntervalIndex,
    pub delivery_statement: DeliveryStatementProduct,
    pub delivery_proof: DeliveryProofProduct,
    pub release_signed_intent: SignedIntentProduct,
}

/// Move-only request payload for lapsed-deadline or `B_freeze` cutover terminal refund of a locked payment (`LC-05`, `LC-10`, `BS28`).
#[derive(Debug)]
pub struct RefundPaymentOnExpiryRequest {
    pub input_form: PaymentInputFormDescriptor,
    pub lock_id: PaymentLockId,
    pub payment_asset_id: PaymentAssetId,
    pub amount: CheckedPaymentAmount,
    pub buyer_principal: PrincipalId,
    pub seller_principal: PrincipalId,
    pub entitlement_id: EntitlementId,
    pub refund_trigger: ExpiryRefundTrigger,
    pub observed_at_unix_seconds: u64,
    pub refund_signed_intent: SignedIntentProduct,
}

/// Move-only fresh settlement operation input discriminated across lock creation, delivery release, and expiry refund (`LC-05`, `LC-10`).
#[derive(Debug)]
pub enum PaymentFreshInput {
    /// Provisional buyer-funded lock creation input.
    Lock(CreatePaymentLockRequest),
    /// Delivery-gated terminal settlement release input.
    Release(ReleasePaymentOnDeliveryRequest),
    /// Lapsed or `B_freeze` expiry auto-refund input.
    Refund(RefundPaymentOnExpiryRequest),
}

/// Crash-safe execution context carrying stage idempotency key, lease fencing token, payload fingerprint, and observed timestamp (`LC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentExecutionContext {
    pub idempotency_key: ExecutionStageIdempotencyKey,
    pub fencing_token: FencingToken,
    pub input_fingerprint: InputFingerprint,
    pub observed_at_unix_seconds: u64,
}

/// Crash-recovery resume-by-key request carrying no re-supplied single-use inputs (`LC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentResumeByKeyRequest {
    pub operation_kind: PaymentOperationKind,
    pub lock_id: PaymentLockId,
    pub expected_output_form: PaymentOutputFormDescriptor,
}

/// Two-arm settlement call envelope separating `Fresh` move-only inputs from `ResumeByKey` crash-recovery requests (`LC-05`).
#[derive(Debug)]
pub enum PaymentCallEnvelope {
    /// Fresh execution carrying boxed move-only settlement inputs to bound stack enum size.
    Fresh(Box<PaymentFreshInput>),
    /// Crash-recovery resumption by idempotency key after single-use custody commit.
    ResumeByKey(PaymentResumeByKeyRequest),
}

/// Top-level `payment-port` settlement call payload pairing execution context with a `Fresh` or `ResumeByKey` envelope (`LC-05`).
#[derive(Debug)]
pub struct PaymentCallPayload {
    pub context: PaymentExecutionContext,
    pub envelope: PaymentCallEnvelope,
}

/// Committed receipt for a provisional buyer-funded payment lock (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentLockReceipt {
    pub output_form: PaymentOutputFormDescriptor,
    pub lock_id: PaymentLockId,
    pub payment_asset_id: PaymentAssetId,
    pub amount: CheckedPaymentAmount,
    pub buyer_principal: PrincipalId,
    pub seller_principal: PrincipalId,
    pub entitlement_id: EntitlementId,
    pub expiry_window: PublishedLockExpiryWindow,
    pub settled_tier: SettlementTierIdentifier,
    pub single_use_commit_receipt: SingleUseCommitReceipt,
    pub settlement_digest: KeyedDigest,
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Committed receipt for a delivery-gated terminal payment release (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentReleaseReceipt {
    pub output_form: PaymentOutputFormDescriptor,
    pub lock_id: PaymentLockId,
    pub payment_asset_id: PaymentAssetId,
    pub amount: CheckedPaymentAmount,
    pub buyer_principal: PrincipalId,
    pub seller_principal: PrincipalId,
    pub entitlement_id: EntitlementId,
    pub old_interval: IntervalIndex,
    pub new_interval: IntervalIndex,
    pub settled_tier: SettlementTierIdentifier,
    pub single_use_commit_receipt: SingleUseCommitReceipt,
    pub settlement_digest: KeyedDigest,
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Committed receipt for a lapsed-deadline or `B_freeze` expiry terminal auto-refund (`LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRefundReceipt {
    pub output_form: PaymentOutputFormDescriptor,
    pub lock_id: PaymentLockId,
    pub payment_asset_id: PaymentAssetId,
    pub amount: CheckedPaymentAmount,
    pub buyer_principal: PrincipalId,
    pub seller_principal: PrincipalId,
    pub entitlement_id: EntitlementId,
    pub refund_trigger: ExpiryRefundTrigger,
    pub refunded_at_unix_seconds: u64,
    pub settled_tier: SettlementTierIdentifier,
    pub single_use_commit_receipt: SingleUseCommitReceipt,
    pub settlement_digest: KeyedDigest,
    pub outcome_envelope: SettlementOutcomeEnvelope,
}

/// Closed settlement output discriminated across boxed lock, release, and refund receipts (`LC-05`, `LC-10`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentSettlementOutput {
    /// Provisional payment lock receipt.
    Locked(Box<PaymentLockReceipt>),
    /// Terminal delivery-gated release receipt.
    Released(Box<PaymentReleaseReceipt>),
    /// Terminal expiry auto-refund receipt.
    Refunded(Box<PaymentRefundReceipt>),
}

/// Read-only external lock-status query used during lapsed-lease reconciliation (`LC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentLockStatusQuery {
    pub lock_id: PaymentLockId,
    pub observed_at_unix_seconds: u64,
}

/// Read-only external lock-status observation snapshot with explicit optional fields for `PaymentLockLifecycleState::Absent` (`LC-05`, `LC-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentLockStatusSnapshot {
    pub lock_id: PaymentLockId,
    pub lifecycle_state: PaymentLockLifecycleState,
    pub payment_asset_id: Option<PaymentAssetId>,
    pub amount: Option<CheckedPaymentAmount>,
    pub expiry_window: Option<PublishedLockExpiryWindow>,
    pub settled_tier: Option<SettlementTierIdentifier>,
    pub observed_at_unix_seconds: u64,
}
