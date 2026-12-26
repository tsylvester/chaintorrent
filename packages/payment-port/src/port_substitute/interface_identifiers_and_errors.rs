//! Bounded constants, closed-set identifiers, deterministic account-balance key, uniquely owned error types, and return aliases for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyPrimitiveError};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentNonce};

use crate::acceptance::PaymentCompositionRefusal;
use crate::call::PaymentContractViolation;
use crate::declaration::{
    CheckedPaymentAmount, PaymentDeclarationError, PaymentIdentifier, PaymentLockId,
    PaymentLockLifecycleState, PaymentOperationKind,
};
use crate::error::{PaymentDisposition, PaymentError, PaymentReceiptSlot};
use crate::reconcile::PaymentReconcileError;

use super::interface_contract::PaymentSubstituteSubjectFactory;
use super::interface_substitute::{
    PaymentAccountBalanceUpdated, PaymentClockAdvanced, PaymentPortSubstitute,
    PaymentSettlementTierUpdated, ResumablePaymentSeeded,
};

/// `256`-bit `SecretFormDescriptor::WrappingKey` byte length required for deterministic `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] settlement digests.
pub const SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES: usize = 32;

/// Minimum nonzero virtual chain clock timestamp refusing uninitialized zero timestamps (`LC-10`).
pub const MIN_SUBSTITUTE_UNIX_SECONDS: u64 = 1;

/// Closed domain identifier typing unknown-spelling and unknown-wire-code refusals across [`super`].
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: PaymentSubstituteDomain orders three closed variants with wire codes 1..=3, admits canonical spellings and nonzero wire codes, and refuses unknown names and 0_u8.
/// // Arrange: PaymentSubstituteDomain::ALL plus invalid name "unknown" and wire code 0_u8.
/// // Act: read ALL spellings/wire codes, compare BTreeSet order, admit known name and code, and probe invalid inputs.
/// // Assert: BTreeSet order equals ALL, wire codes are [1, 2, 3], known inputs round-trip, and invalid inputs fail closed with typed setup errors.
/// use std::collections::BTreeSet;
///
/// use payment_port::port_substitute::{PaymentSubstituteDomain, PaymentSubstituteSetupError};
///
/// // Arrange
/// let all = PaymentSubstituteDomain::ALL;
///
/// // Act
/// let ordered: Vec<PaymentSubstituteDomain> = BTreeSet::from(all).into_iter().collect();
/// let codes = all.map(PaymentSubstituteDomain::wire_code);
/// let names = all.map(PaymentSubstituteDomain::name);
/// let by_name = PaymentSubstituteDomain::try_from_name("service_state")?;
/// let by_code = PaymentSubstituteDomain::try_from_wire_code(3_u8)?;
/// let bad_name = PaymentSubstituteDomain::try_from_name("unknown");
/// let bad_code = PaymentSubstituteDomain::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), &all);
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8]);
/// assert_eq!(names, ["domain", "service_state", "contract_check"]);
/// assert_eq!(by_name, PaymentSubstituteDomain::ServiceState);
/// assert_eq!(by_code, PaymentSubstituteDomain::ContractCheck);
/// assert_eq!(
///     bad_name,
///     Err(PaymentSubstituteSetupError::UnknownIdentifierName {
///         domain: PaymentSubstituteDomain::Domain,
///         unrecognized_name: "unknown".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(PaymentSubstituteSetupError::UnknownWireCode {
///         domain: PaymentSubstituteDomain::Domain,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), PaymentSubstituteSetupError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentSubstituteDomain {
    /// Domain of [`PaymentSubstituteDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`PaymentSubstituteServiceState`] (`"service_state"`, wire code `2_u8`).
    ServiceState,
    /// Domain of [`PaymentPortContractCheck`] (`"contract_check"`, wire code `3_u8`).
    ContractCheck,
}

/// Two-arm boundary admission return type for [`PaymentSubstituteDomain`].
pub type PaymentSubstituteDomainAdmissionReturn =
    Result<PaymentSubstituteDomain, PaymentSubstituteSetupError>;

/// Explicit initial and transitionable outer-edge refusal, timeout, post-settlement notification-loss, and `Base` `B_freeze` cutover states for [`PaymentPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentSubstituteServiceState {
    /// Normal operational state serving all admitted settlement and inspection calls (`"healthy"`, wire code `1_u8`).
    Healthy,
    /// Outer-edge backend unavailability refusing calls with `PreEffectFailure` (`"backend_offline"`, wire code `2_u8`).
    BackendOffline,
    /// Outer-edge adapter policy rejection refusing calls with `ValueRefusal` (`"policy_refused"`, wire code `3_u8`).
    PolicyRefused,
    /// Outer-edge in-flight timeout returning `AmbiguousInFlightFailure` with zero unconsumed input recovery (`"in_flight_timed_out"`, wire code `4_u8`).
    InFlightTimedOut,
    /// Post-settlement dropped-response state applying the settlement before returning `SettledPostEffectFailure` (`"notification_dropped"`, wire code `5_u8`).
    NotificationDropped,
    /// `Base` `B_freeze` migration cutover state blocking `Eip155` lock/release while allowing `Eip155` `FreezeCutover` refunds (`"freeze_cutover_active"`, wire code `6_u8`).
    FreezeCutoverActive,
}

/// Two-arm boundary admission return type for [`PaymentSubstituteServiceState`].
pub type PaymentSubstituteServiceStateAdmissionReturn =
    Result<PaymentSubstituteServiceState, PaymentSubstituteSetupError>;

/// Closed identifier naming every behavioral and reconciliation invariant verified by [`super::run_payment_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentPortContractCheck {
    /// Delegated `crate::call` producer and consumer baseline contract suites (`"baseline_producer_and_consumer"`, wire code `1_u8`).
    BaselineProducerAndConsumer,
    /// Unfunded buyer refusal with move recovery and funded buyer lock settlement (`"insufficient_balance_and_funding"`, wire code `2_u8`).
    InsufficientBalanceAndFunding,
    /// Delivery-gated seller credit and malformed, cross-entitlement, replayed-nonce, and replayed-interval refusals (`"delivery_gated_release_and_replay"`, wire code `3_u8`).
    DeliveryGatedReleaseAndReplay,
    /// Premature-refund refusal, post-lapse release refusal, and buyer balance restoration (`"lapsed_deadline_expiry_refund"`, wire code `4_u8`).
    LapsedDeadlineExpiryRefund,
    /// `Base` `Eip155` `B_freeze` refund allowance and `ChainPq` `FreezeCutover` refusal (`"freeze_cutover_refund_policy"`, wire code `5_u8`).
    FreezeCutoverRefundPolicy,
    /// Unbound `CAIP-19` `bytes64` payment-asset refusal (`"unbound_payment_asset_refusal"`, wire code `6_u8`).
    UnboundPaymentAssetRefusal,
    /// `Absent`/`ProvisionalLocked`/`ReleasedToSeller`/`RefundedToBuyer` lock snapshots and key-only resume (`"lock_status_and_key_only_resume"`, wire code `7_u8`).
    LockStatusAndKeyOnlyResume,
    /// Lapsed-lease reconciliation over `idempotency-store-port` and `reconcile_payment_lease` (`"lapsed_lease_reconciliation"`, wire code `8_u8`).
    LapsedLeaseReconciliation,
}

/// Two-arm boundary admission return type for [`PaymentPortContractCheck`].
pub type PaymentPortContractCheckAdmissionReturn =
    Result<PaymentPortContractCheck, PaymentSubstituteSetupError>;

/// Deterministic account-balance key pairing a validated [`PrincipalId`] with a decoded `CAIP-19` `bytes64` `asset_id` (`RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentAccountAssetKey {
    /// Account principal (`EvmBytes20` or `ProtocolBytes64`).
    pub principal: PrincipalId,
    /// Decoded `CAIP-19` `bytes64` `asset_id` matching an admitted payment asset.
    pub asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Uniquely owned secret-free setup validation error returned by [`PaymentPortSubstitute::try_new`], [`PaymentSubstituteSubjectFactory::try_new`], and closed-set boundary admissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentSubstituteSetupError {
    /// Propagated `PaymentDeclarationError` preserved for `std::error::Error::source` downcasting.
    Declaration(PaymentDeclarationError),
    /// Boundary text matched no canonical snake-case spelling in `domain`.
    UnknownIdentifierName {
        domain: PaymentSubstituteDomain,
        unrecognized_name: String,
    },
    /// Boundary wire code was `0_u8` or outside the declared nonzero wire-code range of `domain`.
    UnknownWireCode {
        domain: PaymentSubstituteDomain,
        wire_code: u8,
    },
    /// Initial virtual chain clock timestamp was `0` (`< MIN_SUBSTITUTE_UNIX_SECONDS`).
    ZeroInitialTimestamp,
    /// Supplied digest key did not carry `SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }`.
    InvalidDigestKeyForm { actual_form: SecretFormDescriptor },
    /// Supplied digest key material consisted exclusively of `0_u8` bytes.
    AllZeroDigestKeyMaterial,
    /// Initial balance entry referenced a `CAIP-19` `asset_key` absent from `declaration.admitted_payment_assets`.
    UnadmittedInitialBalanceAsset {
        asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Initial balance entry carried a malformed [`PrincipalId`] preserved for `std::error::Error::source` downcasting.
    InvalidInitialBalancePrincipal(DeploymentIdentityError),
    /// `chain_ids_by_namespace` omitted a declared [`Caip2ChainNamespace`].
    MissingChainIdForNamespace {
        chain_namespace: Caip2ChainNamespace,
    },
    /// `chain_ids_by_namespace` mapped `map_namespace` to a [`protocol_products::intent_and_voucher_forms::Caip2ChainId`] in `chain_namespace`.
    ChainIdNamespaceMismatch {
        map_namespace: Caip2ChainNamespace,
        chain_namespace: Caip2ChainNamespace,
    },
    /// Configured `min_payment_amount` exceeded `max_payment_amount`.
    InvertedAmountBounds {
        min_payment_amount: CheckedPaymentAmount,
        max_payment_amount: CheckedPaymentAmount,
    },
}

/// Two-arm construction return type for [`PaymentPortSubstitute::try_new`].
pub type PaymentPortSubstituteTryNewReturn =
    Result<PaymentPortSubstitute, PaymentSubstituteSetupError>;

/// Two-arm construction return type for [`PaymentSubstituteSubjectFactory::try_new`].
pub type PaymentSubstituteSubjectFactoryTryNewReturn =
    Result<PaymentSubstituteSubjectFactory, PaymentSubstituteSetupError>;

/// Uniquely owned secret-free control-plane error returned by [`PaymentPortSubstitute`] test-control methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentSubstituteControlError {
    /// Virtual chain clock advance overflowed `u64::MAX`.
    VirtualClockOverflow {
        current_unix_seconds: u64,
        delta_seconds: u64,
    },
    /// Target balance or seeded operation referenced a `CAIP-19` `asset_key` absent from `declaration.admitted_payment_assets`.
    UnadmittedBalanceAsset {
        asset_key: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Target balance key carried a malformed [`PrincipalId`] preserved for `std::error::Error::source` downcasting.
    InvalidBalancePrincipal(DeploymentIdentityError),
    /// Requested `target_lock_id` was absent from tracked locks.
    TargetLockNotFound { lock_id: PaymentLockId },
    /// Seeded resumable operation carried an invalid form or declaration mismatch preserved for `std::error::Error::source` downcasting.
    InvalidSeededOperation(PaymentDeclarationError),
    /// Seeded resumable operation lacked required operation-specific parameters or contradicted its input form.
    SeededOperationParametersMismatch {
        operation_kind: PaymentOperationKind,
    },
}

/// Two-arm return type for [`PaymentPortSubstitute::advance_virtual_clock`].
pub type AdvancePaymentClockReturn = Result<PaymentClockAdvanced, PaymentSubstituteControlError>;

/// Two-arm return type for [`PaymentPortSubstitute::set_account_balance`].
pub type SetPaymentAccountBalanceReturn =
    Result<PaymentAccountBalanceUpdated, PaymentSubstituteControlError>;

/// Two-arm return type for [`PaymentPortSubstitute::set_observed_settlement_tier`].
pub type SetPaymentSettlementTierReturn =
    Result<PaymentSettlementTierUpdated, PaymentSubstituteControlError>;

/// Two-arm return type for [`PaymentPortSubstitute::seed_resumable_lock_operation`].
pub type SeedResumablePaymentReturn = Result<ResumablePaymentSeeded, PaymentSubstituteControlError>;

/// Secret-free opaque member error boxed inside [`PaymentError`] by [`PaymentPortSubstitute`] (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentSubstituteMemberError {
    /// Substitute was in [`PaymentSubstituteServiceState::BackendOffline`].
    SettlementBackendUnavailable {
        operation_kind: PaymentOperationKind,
    },
    /// Substitute was in [`PaymentSubstituteServiceState::PolicyRefused`] or refused configured policy bounds.
    AdapterPolicyRefused {
        operation_kind: PaymentOperationKind,
    },
    /// Substitute was in [`PaymentSubstituteServiceState::InFlightTimedOut`].
    InFlightSettlementTimeout {
        operation_kind: PaymentOperationKind,
    },
    /// Substitute was in [`PaymentSubstituteServiceState::NotificationDropped`] after applying settlement.
    PostSettlementNotificationLost {
        operation_kind: PaymentOperationKind,
    },
    /// Substitute was in [`PaymentSubstituteServiceState::FreezeCutoverActive`] blocking `Eip155` lock or release.
    FreezeCutoverBlocksOperation {
        operation_kind: PaymentOperationKind,
    },
    /// Requested `CAIP-19` `bytes64` payment asset was not admitted by the member declaration (`BS28`).
    UnboundPaymentAsset { member_id: PaymentIdentifier },
    /// Observed chain settlement tier failed `minimum_settlement_tier` (`LC-05`).
    SettlementTierBelowMinimum {
        observed_tier: SettlementTierIdentifier,
        minimum_tier: SettlementTierIdentifier,
    },
    /// Presented [`FencingToken`] was superseded by a newer recorded grant (`XA-03`).
    SupersededFencingToken {
        presented: FencingToken,
        current_grant: FencingToken,
    },
    /// Buyer balance was strictly below required payment amount (`RO-02`).
    InsufficientBuyerBalance {
        available_minor_units: u128,
        required_minor_units: u128,
    },
    /// Provisional or terminal lock already existed under `lock_id`.
    LockAlreadyExists { lock_id: PaymentLockId },
    /// Target lock was absent when release or expiry refund was requested.
    LockNotFound { lock_id: PaymentLockId },
    /// Target lock had already transitioned to a terminal lifecycle state.
    LockAlreadyTerminal {
        lock_id: PaymentLockId,
        lifecycle_state: PaymentLockLifecycleState,
    },
    /// Release or expiry refund disagreed with the existing lock's bound attributes.
    LockConstraintMismatch {
        lock_id: PaymentLockId,
        mismatched_slot: PaymentReceiptSlot,
    },
    /// Delivery release arrived at or past the lock's published expiry deadline (`LC-10`).
    LockExpired {
        lock_id: PaymentLockId,
        expires_at_unix_seconds: u64,
        observed_at_unix_seconds: u64,
    },
    /// `DeadlineLapsed` expiry refund arrived strictly ahead of `expires_at_unix_seconds` (`LC-10`).
    LockNotYetLapsed {
        lock_id: PaymentLockId,
        expires_at_unix_seconds: u64,
        observed_at_unix_seconds: u64,
    },
    /// `(chain_id, acting_identity, intent_nonce)` was already spent (`LC-05`).
    IntentNonceReplayed {
        chain_id: u64,
        intent_nonce: IntentNonce,
    },
    /// `(chain_id, entitlement, old_interval, new_interval)` was already spent (`LC-05`).
    DeliveryIntervalReplayed {
        old_interval: u64,
        new_interval: u64,
    },
    /// `ResumeByKey` targeted a lock with neither an existing execution nor a seeded resumable template (`XA-03`).
    UnknownLockForResume {
        lock_id: PaymentLockId,
        operation_kind: PaymentOperationKind,
    },
    /// Crediting seller or buyer balance overflowed `u128::MAX`.
    BalanceOverflow,
    /// `KMAC256` settlement digest derivation failed; preserved for `std::error::Error::source` downcasting.
    DigestDerivationFailed(SecretWrapperError),
    /// `SettlementOutcomeEnvelope` construction failed; preserved for `std::error::Error::source` downcasting.
    OutcomeEnvelopeConstructionFailed(IdempotencyPrimitiveError),
}

/// Move-only secret-free diagnostic violation reported by [`super::run_payment_port_contract`] (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
#[derive(Debug, PartialEq, Eq)]
pub enum PaymentPortContractViolation {
    /// Runner configured `initial_unix_seconds == 0` (`< MIN_SUBSTITUTE_UNIX_SECONDS`).
    ZeroInitialTimestampConfigured,
    /// Runner supplied an idempotency-store wrapping key whose form was not `WrappingKey { declared_byte_length: 32 }`.
    InvalidIdempotencyWrappingKey { actual_form: SecretFormDescriptor },
    /// Runner supplied an all-zero idempotency-store wrapping key.
    AllZeroIdempotencyWrappingKey,
    /// Subject preparation failed during `check`.
    SubjectPreparation {
        check: PaymentPortContractCheck,
        source: Box<PaymentError>,
    },
    /// Contract driver clock or balance control call failed during `check`.
    DriverFailure {
        check: PaymentPortContractCheck,
        source: Box<PaymentError>,
    },
    /// Baseline `run_payment_producer_contract` or `run_payment_consumer_contract` failed.
    BaselineContract(Box<PaymentContractViolation>),
    /// `admit_payment_composition` refused an expected contract check setup.
    Composition {
        check: PaymentPortContractCheck,
        source: Box<PaymentCompositionRefusal>,
    },
    /// `IPaymentPort` or `call_payment` returned an unexpected [`PaymentError`].
    UnexpectedPaymentError {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
        source: Box<PaymentError>,
    },
    /// `reconcile_payment_lease` returned an unexpected [`PaymentReconcileError`].
    ReconcileFailure {
        check: PaymentPortContractCheck,
        source: Box<PaymentReconcileError>,
    },
    /// Constructing `IdempotencyStorePortSubstitute` failed during reconciliation verification.
    IdempotencyStoreSetup {
        check: PaymentPortContractCheck,
        source: IdempotencyStoreSubstituteSetupError,
    },
    /// Calling `call_idempotency_store` failed during reconciliation setup.
    IdempotencyStore {
        check: PaymentPortContractCheck,
        source: Box<IdempotencyStoreError>,
    },
    /// Advancing the idempotency-store substitute clock failed during reconciliation setup.
    IdempotencyStoreControl {
        check: PaymentPortContractCheck,
        source: IdempotencyStoreSubstituteControlError,
    },
    /// Expected refusal succeeded unexpectedly.
    ExpectedRefusalMissing {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
    },
    /// Refusal returned an unexpected [`PaymentDisposition`].
    WrongRefusalDisposition {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
        expected_disposition: PaymentDisposition,
        actual_disposition: PaymentDisposition,
    },
    /// Pre-effect or value refusal failed to return matching move-only [`crate::declaration::UnconsumedPaymentInputs`].
    MissingUnconsumedInputRecovery {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
    },
    /// Key-only `ResumeByKey` refusal unexpectedly returned [`crate::declaration::UnconsumedPaymentInputs`].
    UnexpectedUnconsumedInputsOnResume {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
    },
    /// Observed payment settlement state disagreed with the contract invariant.
    StateInvariantMismatch {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
    },
    /// Observed account balance disagreed with the contract invariant.
    BalanceInvariantMismatch {
        check: PaymentPortContractCheck,
        expected_minor_units: u128,
        actual_minor_units: u128,
    },
    /// Observed lock-status snapshot disagreed with the expected [`PaymentLockLifecycleState`].
    SnapshotInvariantMismatch {
        check: PaymentPortContractCheck,
        expected_state: PaymentLockLifecycleState,
        actual_state: PaymentLockLifecycleState,
    },
    /// `reconcile_payment_lease` returned an unexpected [`crate::reconcile::PaymentReconcileOutcome`] arm or field.
    ReconciliationOutcomeMismatch {
        check: PaymentPortContractCheck,
        operation_kind: PaymentOperationKind,
    },
}
