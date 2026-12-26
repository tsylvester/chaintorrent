//! Stateful in-memory [`PaymentPortSubstitute`], constructor parameters, control/inspection structs, and private mutex-guarded state tables for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, EntitlementId, EntitlementIdFormDescriptor,
    IntervalIndex, PaymentAssetId, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentNonce};

use crate::declaration::{
    CheckedPaymentAmount, ExpiryRefundTrigger, PaymentInputFormDescriptor, PaymentLockId,
    PaymentLockLifecycleState, PaymentLockStatusSnapshot, PaymentMemberDeclaration,
    PaymentOperationKind, PaymentSettlementOutput, PublishedLockExpiryWindow,
};

use super::interface_identifiers_and_errors::{
    PaymentAccountAssetKey, PaymentSubstituteServiceState,
};

pub(super) type IntentReplayKey = (Caip2ChainId, PrincipalId, IntentNonce);
pub(super) type DeliveryIntervalReplayKey =
    (Caip2ChainId, EntitlementIdFormDescriptor, Vec<u8>, u64, u64);

#[derive(Clone)]
pub(super) struct StoredLockRecord {
    pub(super) lock_id: PaymentLockId,
    pub(super) lifecycle_state: PaymentLockLifecycleState,
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) amount: CheckedPaymentAmount,
    pub(super) buyer_principal: PrincipalId,
    pub(super) seller_principal: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) expiry_window: PublishedLockExpiryWindow,
    pub(super) settled_tier: SettlementTierIdentifier,
    pub(super) last_commit_receipt: SingleUseCommitReceipt,
    pub(super) last_intervals: Option<(IntervalIndex, IntervalIndex)>,
    pub(super) last_refund_info: Option<(ExpiryRefundTrigger, u64)>,
}

#[derive(Clone)]
pub(super) struct StoredExecutionRecord {
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) last_fencing_token: FencingToken,
    pub(super) lock_id: PaymentLockId,
    pub(super) operation_kind: PaymentOperationKind,
    pub(super) settled_output: Option<PaymentSettlementOutput>,
    pub(super) pre_recorded_observed_failure: Option<ObservedSettlementOutcome>,
}

#[derive(Clone)]
pub(super) struct StoredResumableTemplate {
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) lock_id: PaymentLockId,
    pub(super) payment_asset_id: PaymentAssetId,
    pub(super) asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) amount: CheckedPaymentAmount,
    pub(super) buyer_principal: PrincipalId,
    pub(super) seller_principal: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) expiry_window: PublishedLockExpiryWindow,
    pub(super) old_interval: Option<IntervalIndex>,
    pub(super) new_interval: Option<IntervalIndex>,
    pub(super) refund_trigger: Option<ExpiryRefundTrigger>,
    pub(super) pre_recorded_observed_failure: Option<ObservedSettlementOutcome>,
}

pub(super) struct PaymentSubstituteState {
    pub(super) active_state: PaymentSubstituteServiceState,
    pub(super) current_unix_seconds: u64,
    pub(super) observed_settlement_tier: SettlementTierIdentifier,
    pub(super) balances: BTreeMap<PaymentAccountAssetKey, u128>,
    pub(super) locks: BTreeMap<PaymentLockId, StoredLockRecord>,
    pub(super) executions: BTreeMap<ExecutionStageIdempotencyKey, StoredExecutionRecord>,
    pub(super) resumable_templates: BTreeMap<ExecutionStageIdempotencyKey, StoredResumableTemplate>,
    pub(super) resumable_by_lock:
        BTreeMap<(PaymentLockId, PaymentOperationKind), ExecutionStageIdempotencyKey>,
    pub(super) spent_intent_replay_keys: BTreeSet<IntentReplayKey>,
    pub(super) spent_delivery_intervals: BTreeSet<DeliveryIntervalReplayKey>,
}

/// Constructor parameters for [`PaymentPortSubstitute::try_new`] validating member declaration, virtual clock, digest key, and initial buyer balances (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentPortSubstituteConstructorParams {
    /// Validated `payment-port` member declaration governing admitted assets, namespaces, forms, and bounds.
    pub declaration: PaymentMemberDeclaration,
    /// Initial explicit outer-edge or healthy service state.
    pub initial_state: PaymentSubstituteServiceState,
    /// Initial virtual chain clock timestamp in Unix seconds (`>= MIN_SUBSTITUTE_UNIX_SECONDS`).
    pub initial_unix_seconds: u64,
    /// Observed settlement confirmation tier (`Soft`, `Hard`, `Settled`, or `Included` for below-tier tests).
    pub observed_settlement_tier: SettlementTierIdentifier,
    /// Fallback buyer balance in minor units for accounts without an explicit entry in `initial_balances`.
    pub default_unseeded_buyer_balance: u128,
    /// Initial per-`(PrincipalId, asset_key)` account balances in minor units.
    pub initial_balances: BTreeMap<PaymentAccountAssetKey, u128>,
    /// Non-all-zero `32`-byte `SecretFormDescriptor::WrappingKey` deriving deterministic `KMAC256` settlement digests.
    pub digest_key: SecretWrapper,
}

/// Stateful in-memory [`crate::port::IPaymentPort`] substitute simulating lock expiry, insufficient balance, delivery-gated release, replay protection, and settled release/refund (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-SETUP-SUBSTITUTE-CREATED, BRANCH-CONTROL-TRANSITION-SERVICE-STATE, BRANCH-CONTROL-CLOCK-ADVANCED, BRANCH-CONTROL-INSPECT-SNAPSHOT
/// // Contract: PaymentPortSubstitute initializes via try_new, transitions service state, advances its virtual clock without wall-clock sleeps, and returns a secret-free snapshot.
/// // Arrange: valid PaymentPortSubstituteConstructorParams at virtual timestamp 1_700_000_000.
/// // Act: construct PaymentPortSubstitute, transition to BackendOffline, advance virtual clock by 120 seconds, and inspect its snapshot.
/// // Assert: snapshot reports BackendOffline, current_unix_seconds 1_700_000_120, and zero tracked locks.
/// use payment_port::port_substitute::{
///     AdvancePaymentClockParams, AdvancePaymentClockPayload, InspectPaymentSubstituteParams,
///     InspectPaymentSubstitutePayload, PaymentPortSubstitute,
///     PaymentPortSubstituteConstructorParamsOverrides, PaymentSubstituteServiceState,
///     TransitionPaymentServiceStateParams, TransitionPaymentServiceStatePayload,
///     build_payment_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let params = build_payment_port_substitute_constructor_params(
///     PaymentPortSubstituteConstructorParamsOverrides {
///         initial_unix_seconds: Some(1_700_000_000),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let substitute = PaymentPortSubstitute::try_new(params)?;
/// let transitioned = substitute.transition_service_state(
///     TransitionPaymentServiceStateParams {
///         target_state: PaymentSubstituteServiceState::BackendOffline,
///     },
///     TransitionPaymentServiceStatePayload {},
/// );
/// let advanced = substitute.advance_virtual_clock(
///     AdvancePaymentClockParams { delta_seconds: 120 },
///     AdvancePaymentClockPayload {},
/// )?;
/// let snapshot = substitute.inspect_substitute_snapshot(
///     InspectPaymentSubstituteParams {
///         account_filter: None,
///         lock_filter: None,
///     },
///     InspectPaymentSubstitutePayload {},
/// );
///
/// // Assert
/// assert_eq!(transitioned.previous_state, PaymentSubstituteServiceState::Healthy);
/// assert_eq!(transitioned.active_state, PaymentSubstituteServiceState::BackendOffline);
/// assert_eq!(advanced.current_unix_seconds, 1_700_000_120);
/// assert_eq!(snapshot.active_state, PaymentSubstituteServiceState::BackendOffline);
/// assert_eq!(snapshot.current_unix_seconds, 1_700_000_120);
/// assert_eq!(snapshot.tracked_lock_count, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct PaymentPortSubstitute {
    pub(super) declaration: PaymentMemberDeclaration,
    pub(super) digest_key: SecretWrapper,
    pub(super) default_unseeded_buyer_balance: u128,
    pub(super) configured_amount_bounds: Option<(CheckedPaymentAmount, CheckedPaymentAmount)>,
    pub(super) state: Arc<Mutex<PaymentSubstituteState>>,
}

/// Control parameters for [`PaymentPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionPaymentServiceStateParams {
    /// Target [`PaymentSubstituteServiceState`] active for subsequent calls.
    pub target_state: PaymentSubstituteServiceState,
}

/// Fieldless invocation payload for [`PaymentPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionPaymentServiceStatePayload {}

/// Outcome returned by [`PaymentPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentServiceStateTransitioned {
    /// Previous active [`PaymentSubstituteServiceState`].
    pub previous_state: PaymentSubstituteServiceState,
    /// Newly active [`PaymentSubstituteServiceState`].
    pub active_state: PaymentSubstituteServiceState,
}

/// Control parameters for [`PaymentPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePaymentClockParams {
    /// Virtual chain clock advance delta in seconds.
    pub delta_seconds: u64,
}

/// Fieldless invocation payload for [`PaymentPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePaymentClockPayload {}

/// Outcome returned by [`PaymentPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentClockAdvanced {
    /// Virtual chain clock timestamp before advancing.
    pub previous_unix_seconds: u64,
    /// Virtual chain clock timestamp after advancing.
    pub current_unix_seconds: u64,
}

/// Control parameters for [`PaymentPortSubstitute::set_account_balance`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetPaymentAccountBalanceParams {
    /// Target `(PrincipalId, asset_key)` account balance key.
    pub account_key: PaymentAccountAssetKey,
    /// New account balance in minor units (including `0_u128` for `RO-02` unfunded refusal tests).
    pub minor_units: u128,
}

/// Fieldless invocation payload for [`PaymentPortSubstitute::set_account_balance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetPaymentAccountBalancePayload {}

/// Outcome returned by [`PaymentPortSubstitute::set_account_balance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentAccountBalanceUpdated {
    /// Previous effective account balance in minor units.
    pub previous_balance_minor_units: u128,
    /// Updated account balance in minor units.
    pub current_balance_minor_units: u128,
}

/// Control parameters for [`PaymentPortSubstitute::set_observed_settlement_tier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetPaymentSettlementTierParams {
    /// New observed [`SettlementTierIdentifier`].
    pub settled_tier: SettlementTierIdentifier,
    /// Optional existing [`PaymentLockId`] whose recorded `settled_tier` is also updated.
    pub target_lock_id: Option<PaymentLockId>,
}

/// Fieldless invocation payload for [`PaymentPortSubstitute::set_observed_settlement_tier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetPaymentSettlementTierPayload {}

/// Outcome returned by [`PaymentPortSubstitute::set_observed_settlement_tier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentSettlementTierUpdated {
    /// Previous observed [`SettlementTierIdentifier`].
    pub previous_tier: SettlementTierIdentifier,
    /// Updated observed [`SettlementTierIdentifier`].
    pub active_tier: SettlementTierIdentifier,
}

/// Control parameters for [`PaymentPortSubstitute::seed_resumable_lock_operation`] registering deterministic `ResumeByKey` crash-reconciliation templates (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedResumablePaymentParams {
    /// Narrowed execution stage idempotency key matched on `ResumeByKey`.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Recorded input fingerprint matched on `ResumeByKey`.
    pub input_fingerprint: InputFingerprint,
    /// Closed bounded input form descriptor governing the seeded operation.
    pub input_form: PaymentInputFormDescriptor,
    /// Target payment lock identifier.
    pub lock_id: PaymentLockId,
    /// Admitted `CAIP-19` `bytes64` payment asset identifier.
    pub payment_asset_id: PaymentAssetId,
    /// Checked positive payment amount.
    pub amount: CheckedPaymentAmount,
    /// Buyer principal identifier.
    pub buyer_principal: PrincipalId,
    /// Seller principal identifier.
    pub seller_principal: PrincipalId,
    /// Target entitlement identifier.
    pub entitlement_id: EntitlementId,
    /// Target deployment identifier.
    pub deployment_id: DeploymentId,
    /// Published lock expiry window.
    pub expiry_window: PublishedLockExpiryWindow,
    /// Required prior interval index for `ReleaseOnDelivery`; `None` for other operations.
    pub old_interval: Option<IntervalIndex>,
    /// Required new interval index for `ReleaseOnDelivery`; `None` for other operations.
    pub new_interval: Option<IntervalIndex>,
    /// Required expiry refund trigger for `RefundOnExpiry`; `None` for other operations.
    pub refund_trigger: Option<ExpiryRefundTrigger>,
    /// Optional pre-recorded data-only failure outcome returned via `ReplayedFailure` on `ResumeByKey`.
    pub pre_recorded_observed_failure: Option<ObservedSettlementOutcome>,
}

/// Fieldless invocation payload for [`PaymentPortSubstitute::seed_resumable_lock_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedResumablePaymentPayload {}

/// Outcome returned by [`PaymentPortSubstitute::seed_resumable_lock_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResumablePaymentSeeded {
    /// Seeded target lock identifier.
    pub lock_id: PaymentLockId,
    /// Seeded operation kind projected from `input_form`.
    pub operation_kind: PaymentOperationKind,
}

/// Control parameters for [`PaymentPortSubstitute::inspect_substitute_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectPaymentSubstituteParams {
    /// Optional `(PrincipalId, asset_key)` account whose effective balance is projected.
    pub account_filter: Option<PaymentAccountAssetKey>,
    /// Optional [`PaymentLockId`] whose read-only status snapshot is projected.
    pub lock_filter: Option<PaymentLockId>,
}

/// Fieldless invocation payload for [`PaymentPortSubstitute::inspect_substitute_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectPaymentSubstitutePayload {}

/// Secret-free diagnostic snapshot returned by [`PaymentPortSubstitute::inspect_substitute_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentSubstituteSnapshot {
    /// Member declaration bound to this substitute.
    pub declaration: PaymentMemberDeclaration,
    /// Current active [`PaymentSubstituteServiceState`].
    pub active_state: PaymentSubstituteServiceState,
    /// Current virtual chain clock timestamp in Unix seconds.
    pub current_unix_seconds: u64,
    /// Current observed [`SettlementTierIdentifier`].
    pub observed_settlement_tier: SettlementTierIdentifier,
    /// Fallback buyer balance in minor units for unseeded buyer accounts.
    pub default_unseeded_buyer_balance: u128,
    /// Number of explicitly tracked account balance entries.
    pub tracked_account_count: usize,
    /// Number of tracked payment locks.
    pub tracked_lock_count: usize,
    /// Number of recorded spent `(chain_id, acting_identity, intent_nonce)` replay tuples.
    pub spent_intent_nonce_count: usize,
    /// Number of recorded spent delivery interval transitions.
    pub spent_delivery_interval_count: usize,
    /// Effective balance for `account_filter`, when requested.
    pub queried_account_balance: Option<u128>,
    /// Read-only status snapshot for `lock_filter`, when requested.
    pub queried_lock_snapshot: Option<PaymentLockStatusSnapshot>,
}
