//! Cohesive `dyn`-compatible port-contract driver and subject-factory traits, [`PaymentSubstituteSubjectFactory`], and four-slot [`super::run_payment_port_contract`] runner types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};

use crate::call::{PaymentConsumerContractReport, PaymentProducerContractReport};
use crate::declaration::{CheckedPaymentAmount, PaymentIdentifier, PaymentMemberDeclaration};
use crate::error::PaymentError;
use crate::reconcile::SharedPaymentPort;

use super::interface_identifiers_and_errors::{
    PaymentAccountAssetKey, PaymentPortContractCheck, PaymentPortContractViolation,
};

/// Control parameters for [`IPaymentPortContractDriver::advance_settlement_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractClockParams {
    /// Deterministic settlement clock advance delta in seconds.
    pub delta_seconds: u64,
}

/// Fieldless invocation payload for [`IPaymentPortContractDriver::advance_settlement_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractClockPayload {}

/// Direct two-arm return type for [`IPaymentPortContractDriver::advance_settlement_clock`].
pub type AdvancePortContractClockReturn = Result<u64, PaymentError>;

/// Control parameters for [`IPaymentPortContractDriver::configure_buyer_balance`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigurePortContractBalanceParams {
    /// Target `(PrincipalId, asset_key)` account balance key.
    pub account_key: PaymentAccountAssetKey,
    /// Target account balance in minor units.
    pub minor_units: u128,
}

/// Fieldless invocation payload for [`IPaymentPortContractDriver::configure_buyer_balance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigurePortContractBalancePayload {}

/// Direct two-arm return type for [`IPaymentPortContractDriver::configure_buyer_balance`].
pub type ConfigurePortContractBalanceReturn = Result<u128, PaymentError>;

/// Control parameters for [`IPaymentPortContractDriver::query_account_balance`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueryPortContractBalanceParams {
    /// Target `(PrincipalId, asset_key)` account balance key.
    pub account_key: PaymentAccountAssetKey,
}

/// Fieldless invocation payload for [`IPaymentPortContractDriver::query_account_balance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueryPortContractBalancePayload {}

/// Direct two-arm return type for [`IPaymentPortContractDriver::query_account_balance`].
pub type QueryPortContractBalanceReturn = Result<u128, PaymentError>;

/// Cohesive dynamically dispatchable environment-control driver paired with a prepared [`crate::port::IPaymentPort`] contract subject (`LC-05`, `LC-10`, `RO-02`, `BS28`).
pub trait IPaymentPortContractDriver: Send + Sync {
    /// Advances the subject's settlement clock by `params.delta_seconds` without wall-clock sleeps.
    fn advance_settlement_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn;

    /// Configures a buyer account balance in minor units for an admitted payment asset.
    fn configure_buyer_balance(
        &self,
        params: ConfigurePortContractBalanceParams,
        payload: ConfigurePortContractBalancePayload,
    ) -> ConfigurePortContractBalanceReturn;

    /// Queries the current balance in minor units for an account and admitted payment asset.
    fn query_account_balance(
        &self,
        params: QueryPortContractBalanceParams,
        payload: QueryPortContractBalancePayload,
    ) -> QueryPortContractBalanceReturn;
}

/// Shared dynamically dispatchable [`IPaymentPortContractDriver`] handle.
pub type SharedPaymentPortContractDriver = Arc<dyn IPaymentPortContractDriver>;

/// Control parameters for [`IPaymentPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreparePaymentPortContractSubjectParams {
    /// Initial virtual settlement clock timestamp in Unix seconds (`>= MIN_SUBSTITUTE_UNIX_SECONDS`).
    pub initial_unix_seconds: u64,
    /// Fallback buyer balance in minor units for unseeded accounts.
    pub default_unseeded_buyer_balance: u128,
}

/// Fieldless invocation payload for [`IPaymentPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreparePaymentPortContractSubjectPayload {}

/// Fresh isolated port-contract subject pairing a member declaration, [`SharedPaymentPort`], chain IDs, checked amount bounds, starting timestamp, and [`SharedPaymentPortContractDriver`].
#[derive(Clone)]
pub struct PreparedPaymentPortContractSubject {
    /// Member declaration under test.
    pub declaration: PaymentMemberDeclaration,
    /// Dynamically dispatchable [`crate::port::IPaymentPort`] handle under test.
    pub port: SharedPaymentPort,
    /// Valid `CAIP-2` chain IDs keyed by every supported [`Caip2ChainNamespace`].
    pub chain_ids_by_namespace: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Inclusive minimum positive minor-unit payment amount bound.
    pub min_payment_amount: CheckedPaymentAmount,
    /// Inclusive maximum positive minor-unit payment amount bound.
    pub max_payment_amount: CheckedPaymentAmount,
    /// Starting settlement clock timestamp in Unix seconds.
    pub current_unix_seconds: u64,
    /// Environment-control driver governing clock and buyer balances for `port`.
    pub driver: SharedPaymentPortContractDriver,
}

/// Direct two-arm return type for [`IPaymentPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PreparePaymentPortContractSubjectReturn =
    Result<PreparedPaymentPortContractSubject, PaymentError>;

/// Cohesive dynamically dispatchable subject factory preparing isolated payment-port subjects for [`super::run_payment_port_contract`].
pub trait IPaymentPortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedPaymentPortContractSubject`].
    fn prepare_port_contract_subject(
        &self,
        params: PreparePaymentPortContractSubjectParams,
        payload: PreparePaymentPortContractSubjectPayload,
    ) -> PreparePaymentPortContractSubjectReturn;
}

/// Shared dynamically dispatchable [`IPaymentPortContractSubjectFactory`] handle.
pub type SharedPaymentPortContractSubjectFactory = Arc<dyn IPaymentPortContractSubjectFactory>;

/// Constructor parameters for [`PaymentSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentSubstituteSubjectFactoryConstructorParams {
    /// Member declaration shared across prepared substitute subjects.
    pub declaration: PaymentMemberDeclaration,
    /// Valid `CAIP-2` chain IDs keyed by every declared [`Caip2ChainNamespace`].
    pub chain_ids_by_namespace: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Inclusive minimum positive minor-unit payment amount bound.
    pub min_payment_amount: CheckedPaymentAmount,
    /// Inclusive maximum positive minor-unit payment amount bound.
    pub max_payment_amount: CheckedPaymentAmount,
    /// Observed confirmation settlement tier configured on prepared substitute instances.
    pub observed_settlement_tier: SettlementTierIdentifier,
    /// Non-all-zero `32`-byte `WrappingKey` deriving deterministic `KMAC256` settlement digests.
    pub digest_key: SecretWrapper,
}

/// Validated subject factory preparing fresh isolated [`super::PaymentPortSubstitute`] instances for [`super::run_payment_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-FACTORY-SETUP-VALID, BRANCH-FACTORY-PREPARE-SUBJECT-READY, BRANCH-PORT-CONTRACT-PASSED
/// // Contract: PaymentSubstituteSubjectFactory prepares isolated PaymentPortSubstitute subjects and passes all eight PaymentPortContractCheck invariants in run_payment_port_contract.
/// // Arrange: default PaymentSubstituteSubjectFactory, PaymentPortContractRunnerDeps, and PaymentPortContractRunnerParams.
/// // Act: construct the factory via try_new, execute run_payment_port_contract, and poll the Send future to Ready.
/// // Assert: returns Ok(PaymentPortContractReport) covering all eight PaymentPortContractCheck variants and at least 6 reconciliation cases.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use payment_port::declaration::PaymentIdentifier;
/// use payment_port::port_substitute::{
///     IPaymentPortContractSubjectFactory, PaymentPortContractCheck,
///     PaymentPortContractRunnerDeps, PaymentPortContractRunnerPayload,
///     PaymentSubstituteSubjectFactory,
///     build_payment_port_contract_runner_params,
///     build_payment_substitute_subject_factory_constructor_params, run_payment_port_contract,
/// };
///
/// // Arrange
/// let factory = PaymentSubstituteSubjectFactory::try_new(
///     build_payment_substitute_subject_factory_constructor_params(Default::default()),
/// )?;
/// let subject_factory: Arc<dyn IPaymentPortContractSubjectFactory> = Arc::new(factory);
/// let deps = PaymentPortContractRunnerDeps { subject_factory };
/// let params = build_payment_port_contract_runner_params(Default::default());
///
/// // Act
/// let mut fut = run_payment_port_contract(&deps, params, PaymentPortContractRunnerPayload {});
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => return Err("port contract future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.member_id, PaymentIdentifier::Native);
/// assert_eq!(report.verified_checks, BTreeSet::from(PaymentPortContractCheck::ALL));
/// assert!(report.reconciliation_cases_verified >= 6);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentSubstituteSubjectFactory {
    pub(super) declaration: PaymentMemberDeclaration,
    pub(super) chain_ids_by_namespace: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    pub(super) min_payment_amount: CheckedPaymentAmount,
    pub(super) max_payment_amount: CheckedPaymentAmount,
    pub(super) observed_settlement_tier: SettlementTierIdentifier,
    pub(super) digest_key: SecretWrapper,
}

/// Collaborator dependencies for [`super::run_payment_port_contract`].
#[derive(Clone)]
pub struct PaymentPortContractRunnerDeps {
    /// Subject factory preparing isolated payment-port subjects per check.
    pub subject_factory: SharedPaymentPortContractSubjectFactory,
}

/// Deterministic seed, initial virtual clock, and idempotency wrapping-key parameters for [`super::run_payment_port_contract`].
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentPortContractRunnerParams {
    /// Deterministic PRNG sample seed avoiding OS entropy.
    pub sample_seed: u64,
    /// Initial virtual settlement clock timestamp in Unix seconds (`>= MIN_SUBSTITUTE_UNIX_SECONDS`).
    pub initial_unix_seconds: u64,
    /// Non-all-zero `32`-byte `WrappingKey` for the paired `IdempotencyStorePortSubstitute` during reconciliation checks.
    pub idempotency_wrapping_key: SecretWrapper,
}

/// Fieldless invocation payload for [`super::run_payment_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentPortContractRunnerPayload {}

/// Summary report returned on the `Ok` arm of [`super::run_payment_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentPortContractReport {
    /// Verified `payment-port` member identifier.
    pub member_id: PaymentIdentifier,
    /// Set of all verified [`PaymentPortContractCheck`] checks.
    pub verified_checks: BTreeSet<PaymentPortContractCheck>,
    /// Delegated baseline producer-contract verification report.
    pub producer_report: PaymentProducerContractReport,
    /// Delegated baseline consumer-contract verification report.
    pub consumer_report: PaymentConsumerContractReport,
    /// Number of lapsed-lease reconciliation scenarios verified in `LapsedLeaseReconciliation`.
    pub reconciliation_cases_verified: usize,
}

/// Direct two-arm return alias for [`super::run_payment_port_contract`].
pub type PaymentPortContractReturn =
    Result<PaymentPortContractReport, PaymentPortContractViolation>;

/// Heap-allocated [`Send`] future returned by [`super::run_payment_port_contract`].
pub type PaymentPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = PaymentPortContractReturn> + Send + 'a>>;

/// Four-slot standalone function-pointer alias implemented by [`super::run_payment_port_contract`].
pub type RunPaymentPortContractFn = for<'a> fn(
    &'a PaymentPortContractRunnerDeps,
    PaymentPortContractRunnerParams,
    PaymentPortContractRunnerPayload,
) -> PaymentPortContractFuture<'a>;
