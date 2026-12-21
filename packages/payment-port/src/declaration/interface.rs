//! Public bounded constants, closed-set identifiers, bounded value objects, constructor parameters, and return aliases for [`super`].

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

pub use super::interface_calls::{
    CreatePaymentLockRequest, PaymentCallEnvelope, PaymentCallPayload, PaymentExecutionContext,
    PaymentFreshInput, PaymentLockReceipt, PaymentLockStatusQuery, PaymentLockStatusSnapshot,
    PaymentRefundReceipt, PaymentReleaseReceipt, PaymentResumeByKeyRequest,
    PaymentSettlementOutput, RefundPaymentOnExpiryRequest, ReleasePaymentOnDeliveryRequest,
    UnconsumedPaymentInputs, UnconsumedPaymentInputsConstructorParams,
};
pub use super::interface_error::PaymentDeclarationError;
pub use super::interface_forms::{
    PaymentInputFormDescriptor, PaymentInputFormValidationReturn, PaymentMemberDeclaration,
    PaymentMemberDeclarationValidationReturn, PaymentOutputFormDescriptor,
    PaymentOutputFormValidationReturn, PaymentPlanParams, PaymentPlanParamsValidationReturn,
};

/// Minimum strictly positive payment amount in minor units (`1`), refusing zero-price locks inside `payment-port` (`RO-02`, `LC-10`).
pub const MIN_PAYMENT_AMOUNT_MINOR_UNITS: u128 = 1;

/// Inclusive minimum published lock expiry duration in seconds (`60`, preventing immediate-lapse locks shorter than a settlement window, `LC-10`).
pub const MIN_LOCK_EXPIRY_WINDOW_SECONDS: u64 = 60;

/// Inclusive maximum published lock expiry duration in seconds (`2_592_000`, `30` days, bounding undelivered buyer fund lockups, `LC-10`).
pub const MAX_LOCK_EXPIRY_WINDOW_SECONDS: u64 = 2_592_000;

/// Inclusive minimum outside-service process-boundary call deadline in milliseconds (`100`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100;

/// Inclusive maximum outside-service process-boundary call deadline in milliseconds (`300_000`).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 300_000;

/// Inclusive maximum count of `AdapterRegistry`-admitted `CAIP-19` `bytes64` payment assets per member (`64`, `BS28`).
pub const MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER: usize = 64;

/// Canonical byte width of a [`PaymentLockId`] (`64`, matching `512`-bit protocol commitments).
pub const PAYMENT_LOCK_ID_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Domain-separation `NIST SP 800-185` `KMAC256` customization tag (`40` bytes) for `payment-port::declaration` keyed settlement digests.
pub const PAYMENT_KEYED_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.payment-port.declaration.v1";

pub(super) type InternalAdmissionReturn<T> = Result<T, PaymentDeclarationError>;

/// Closed identifier naming every identifier and set domain in [`super`] for typed boundary and declaration refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentDeclarationDomain {
    /// Domain of [`PaymentDeclarationDomain`] itself (`"domain"`, `1`).
    Domain,
    /// Domain of [`PaymentIdentifier`] and admitted payment assets (`"payment_identifier"`, `2`).
    PaymentIdentifier,
    /// Domain of [`PaymentOperationKind`] (`"operation_kind"`, `3`).
    OperationKind,
    /// Domain of [`PaymentFinalityMode`] (`"finality_mode"`, `4`).
    FinalityMode,
    /// Domain of [`PaymentFundingMode`] (`"funding_mode"`, `5`).
    FundingMode,
    /// Domain of [`ExpiryRefundTrigger`] (`"expiry_refund_trigger"`, `6`).
    ExpiryRefundTrigger,
    /// Domain of [`PaymentLockLifecycleState`] (`"lock_lifecycle_state"`, `7`).
    LockLifecycleState,
    /// Domain of [`PaymentCrashRepetitionPolicy`] (`"crash_repetition_policy"`, `8`).
    CrashRepetitionPolicy,
    /// Domain of [`PaymentInputFormDescriptor`] sets (`"input_form"`, `9`).
    InputForm,
    /// Domain of [`PaymentOutputFormDescriptor`] sets (`"output_form"`, `10`).
    OutputForm,
    /// Domain of `Caip2ChainNamespace` sets (`"chain_namespace"`, `11`).
    ChainNamespace,
    /// Domain of `SettlementOutcomeRecordVersion` sets (`"outcome_record_version"`, `12`).
    OutcomeRecordVersion,
}

/// Two-arm boundary admission return type for [`PaymentDeclarationDomain`].
pub type PaymentDeclarationDomainAdmissionReturn =
    Result<PaymentDeclarationDomain, PaymentDeclarationError>;

/// Closed identifier naming the two `payment-port` settlement family members (`LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-10, RO-02, BS28, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-PAYMENT-IDENTIFIER-NATIVE-PROJECTION, BRANCH-PAYMENT-IDENTIFIER-CONTRACT-ASSET-PROJECTION
/// // Contract: PaymentIdentifier admits canonical snake-case names and projects each member to its exact CAIP-19 PaymentAssetIdFormDescriptor.
/// // Arrange: canonical boundary names "native" and "contract_asset".
/// // Act: admit both names via try_from_name and project expected_payment_asset_form.
/// // Assert: "native" maps to Caip19Native and "contract_asset" maps to Caip19ContractAsset.
/// use payment_port::declaration::{PaymentDeclarationError, PaymentIdentifier};
/// use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
///
/// // Arrange
/// let native_name = "native";
/// let contract_name = "contract_asset";
///
/// // Act
/// let native = PaymentIdentifier::try_from_name(native_name)?;
/// let contract = PaymentIdentifier::try_from_name(contract_name)?;
///
/// // Assert
/// assert_eq!(native.expected_payment_asset_form(), PaymentAssetIdFormDescriptor::Caip19Native);
/// assert_eq!(contract.expected_payment_asset_form(), PaymentAssetIdFormDescriptor::Caip19ContractAsset);
/// # Ok::<(), PaymentDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentIdentifier {
    /// Native chain currency member (`"native"`, wire code `1`).
    Native,
    /// `AdapterRegistry`-bound fungible token contract member (`"contract_asset"`, wire code `2`).
    ContractAsset,
}

/// Two-arm boundary admission return type for [`PaymentIdentifier`].
pub type PaymentIdentifierAdmissionReturn = Result<PaymentIdentifier, PaymentDeclarationError>;

/// Closed identifier classifying the three irreversible `payment-port` settlement operations (`LC-05`, `LC-10`, `RO-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentOperationKind {
    /// Provisional buyer-funded lock creation (`"create_lock"`, wire code `1`).
    CreateLock,
    /// Delivery-gated terminal settlement release (`"release_on_delivery"`, wire code `2`).
    ReleaseOnDelivery,
    /// Lapsed-deadline or `B_freeze` expiry terminal auto-refund (`"refund_on_expiry"`, wire code `3`).
    RefundOnExpiry,
}

/// Two-arm boundary admission return type for [`PaymentOperationKind`].
pub type PaymentOperationKindAdmissionReturn =
    Result<PaymentOperationKind, PaymentDeclarationError>;

/// Closed finality mode declaring whether a payment settlement operation is compensable or terminal (`LC-05`, `LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentFinalityMode {
    /// Provisional lock requiring both `ReleaseOnDelivery` finalizer and `RefundOnExpiry` compensation (`"compensable"`, wire code `1`).
    Compensable,
    /// Irreversible delivery release or expiry auto-refund past which settlement neither compensates nor refuses (`"terminal"`, wire code `2`).
    Terminal,
}

/// Two-arm boundary admission return type for [`PaymentFinalityMode`].
pub type PaymentFinalityModeAdmissionReturn = Result<PaymentFinalityMode, PaymentDeclarationError>;

/// Closed funding-mode identifier enforcing buyer-funded nonzero paid acquisitions over free-path subsidies (`RO-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentFundingMode {
    /// Real buyer funds in the lock's named `CAIP-19` payment asset (`"buyer_self_funded"`, wire code `1`).
    BuyerSelfFunded,
    /// Free-path sponsored subsidy refused on nonzero paid acquisitions (`"sponsored_subsidy"`, wire code `2`).
    SponsoredSubsidy,
}

/// Two-arm boundary admission return type for [`PaymentFundingMode`].
pub type PaymentFundingModeAdmissionReturn = Result<PaymentFundingMode, PaymentDeclarationError>;

/// Closed trigger classifying published deadline lapse vs `Base` `B_freeze` snapshot cutover auto-refund (`LC-05`, `LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExpiryRefundTrigger {
    /// Published lock expiry deadline elapsed on `Base` or `Chain_PQ` (`"deadline_lapsed"`, wire code `1`).
    DeadlineLapsed,
    /// `Base` `B_freeze` migration cutover auto-refund on `Eip155` alone (`"freeze_cutover"`, wire code `2`).
    FreezeCutover,
}

/// Two-arm boundary admission return type for [`ExpiryRefundTrigger`].
pub type ExpiryRefundTriggerAdmissionReturn = Result<ExpiryRefundTrigger, PaymentDeclarationError>;

/// Closed observable external payment-lock lifecycle state for settlement receipts and lease reconciliation (`LC-05`, `LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentLockLifecycleState {
    /// No lock exists on the external settlement boundary (`"absent"`, wire code `1`).
    Absent,
    /// Buyer funds are provisionally locked awaiting delivery release or expiry refund (`"provisional_locked"`, wire code `2`).
    ProvisionalLocked,
    /// Locked funds were terminally released to the seller upon verified delivery (`"released_to_seller"`, wire code `3`).
    ReleasedToSeller,
    /// Locked funds were terminally refunded to the buyer upon expiry or `B_freeze` cutover (`"refunded_to_buyer"`, wire code `4`).
    RefundedToBuyer,
}

/// Two-arm boundary admission return type for [`PaymentLockLifecycleState`].
pub type PaymentLockLifecycleStateAdmissionReturn =
    Result<PaymentLockLifecycleState, PaymentDeclarationError>;

/// Closed crash-repetition policy declaring how an irreversible payment operation recovers after process crash (`LC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentCrashRepetitionPolicy {
    /// Reconcile external lock state by idempotency key before committing or resuming (`"reconcile_by_key"`, wire code `1`).
    ReconcileByKey,
    /// Replay settled outcome solely from committed idempotency-store custody (`"idempotent_replay_only"`, wire code `2`).
    IdempotentReplayOnly,
}

/// Two-arm boundary admission return type for [`PaymentCrashRepetitionPolicy`].
pub type PaymentCrashRepetitionPolicyAdmissionReturn =
    Result<PaymentCrashRepetitionPolicy, PaymentDeclarationError>;

/// Boundary constructor parameters for [`CheckedPaymentAmount::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckedPaymentAmountConstructorParams {
    pub minor_units: u128,
}

/// Strictly positive minor-unit payment amount (`>= MIN_PAYMENT_AMOUNT_MINOR_UNITS`) enforcing checked overflow/underflow arithmetic (`LC-10`, `RO-02`).
///
/// # Examples
///
/// ```
/// // Covers: LC-10, RO-02, BRANCH-AMOUNT-TRY-NEW-ZERO, BRANCH-AMOUNT-TRY-NEW-VALID, BRANCH-AMOUNT-REMAINING-AFTER-DEBIT-VALID
/// // Contract: CheckedPaymentAmount::try_new refuses 0 minor units, admits positive minor units, and checked_remaining_after_debit returns exact remainder including 0.
/// // Arrange: zero minor_units and positive balance/debit amounts (1000 minor units each).
/// // Act: attempt zero construction, construct balance and debit, and compute checked_remaining_after_debit.
/// // Assert: zero fails with ZeroPaymentAmount and exact-balance debit leaves 0 remainder.
/// use payment_port::declaration::{
///     CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, PaymentDeclarationError,
/// };
///
/// // Arrange
/// let zero_params = CheckedPaymentAmountConstructorParams { minor_units: 0 };
/// let exact_params = CheckedPaymentAmountConstructorParams { minor_units: 1_000 };
///
/// // Act
/// let zero_err = CheckedPaymentAmount::try_new(zero_params);
/// let balance = CheckedPaymentAmount::try_new(exact_params)?;
/// let remaining = balance.checked_remaining_after_debit(balance)?;
///
/// // Assert
/// assert_eq!(zero_err, Err(PaymentDeclarationError::ZeroPaymentAmount));
/// assert_eq!(balance.minor_units(), 1_000);
/// assert_eq!(remaining, 0);
/// # Ok::<(), PaymentDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckedPaymentAmount {
    pub(super) minor_units: u128,
}

/// Two-arm return type for [`CheckedPaymentAmount::try_new`], [`CheckedPaymentAmount::checked_add`], and [`CheckedPaymentAmount::checked_sub`].
pub type CheckedPaymentAmountReturn = Result<CheckedPaymentAmount, PaymentDeclarationError>;

/// Two-arm return type for [`PaymentFundingMode::validate_for_amount`].
pub type PaymentFundingValidationReturn = Result<CheckedPaymentAmount, PaymentDeclarationError>;

/// Two-arm return type for [`CheckedPaymentAmount::checked_remaining_after_debit`].
pub type RemainingPaymentBalanceReturn = Result<u128, PaymentDeclarationError>;

/// Boundary constructor parameters for [`PublishedLockExpiryWindow::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishedLockExpiryWindowConstructorParams {
    pub created_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
}

/// Validated published lock expiry window bounding `[MIN_LOCK_EXPIRY_WINDOW_SECONDS, MAX_LOCK_EXPIRY_WINDOW_SECONDS]` (`LC-05`, `LC-10`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, BRANCH-EXPIRY-TRY-NEW-VALID, BRANCH-EXPIRY-IS-LAPSED-AT
/// // Contract: PublishedLockExpiryWindow::try_new admits durations within [60, 2_592_000] and is_lapsed_at returns true once observed_at_unix_seconds >= expires_at_unix_seconds.
/// // Arrange: creation at 1_700_000_000 and expiry 3_600 seconds later at 1_700_003_600.
/// // Act: construct PublishedLockExpiryWindow and probe is_lapsed_at before and at expiry.
/// // Assert: duration_seconds equals 3_600, pre-expiry is not lapsed, and exact expiry timestamp is lapsed.
/// use payment_port::declaration::{
///     PaymentDeclarationError, PublishedLockExpiryWindow,
///     PublishedLockExpiryWindowConstructorParams,
/// };
///
/// // Arrange
/// let params = PublishedLockExpiryWindowConstructorParams {
///     created_at_unix_seconds: 1_700_000_000,
///     expires_at_unix_seconds: 1_700_003_600,
/// };
///
/// // Act
/// let window = PublishedLockExpiryWindow::try_new(params)?;
/// let before = window.is_lapsed_at(1_700_003_599);
/// let at_expiry = window.is_lapsed_at(1_700_003_600);
///
/// // Assert
/// assert_eq!(window.duration_seconds(), 3_600);
/// assert!(!before);
/// assert!(at_expiry);
/// # Ok::<(), PaymentDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishedLockExpiryWindow {
    pub(super) created_at_unix_seconds: u64,
    pub(super) expires_at_unix_seconds: u64,
}

/// Two-arm return type for [`PublishedLockExpiryWindow::try_new`].
pub type PublishedLockExpiryWindowReturn =
    Result<PublishedLockExpiryWindow, PaymentDeclarationError>;

/// Boundary constructor parameters for [`PaymentLockId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentLockIdConstructorParams {
    pub bytes: [u8; PAYMENT_LOCK_ID_BYTES],
}

/// Validated non-zero `bytes64` payment lock identifier refusing all-zero uninitialized memory (`LC-05`, `LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentLockId {
    pub(super) bytes: [u8; PAYMENT_LOCK_ID_BYTES],
}

/// Two-arm return type for [`PaymentLockId::try_new`].
pub type PaymentLockIdReturn = Result<PaymentLockId, PaymentDeclarationError>;
