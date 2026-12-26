//! Reusable `test-support` contract-check identifiers, secret-free [`PaymentContractViolation`], and producer/consumer contract runner parameter, report, and future types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};

use crate::acceptance::PaymentCompositionRefusal;
use crate::declaration::{
    CheckedPaymentAmount, PaymentDeclarationError, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockId, PaymentMemberDeclaration, PaymentOperationKind, PaymentOutputFormDescriptor,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetailKind};
use crate::port::IPaymentPort;

/// Closed identifier classifying every consumer-contract refusal and recovery verification check (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-PROJECTIONS
/// // Contract: PaymentConsumerContractCheckKind::ALL orders all seven variants in strictly ascending Ord and wire_code order (1..=7) with distinct snake-case spellings.
/// // Arrange: PaymentConsumerContractCheckKind::ALL.
/// // Act: project wire_code and name across ALL and collect ALL into a BTreeSet.
/// // Assert: wire codes are [1, 2, 3, 4, 5, 6, 7], spellings are distinct snake-case names, and BTreeSet iteration order matches ALL identically.
/// use std::collections::BTreeSet;
///
/// use payment_port::call::PaymentConsumerContractCheckKind;
///
/// // Arrange
/// let all = PaymentConsumerContractCheckKind::ALL;
///
/// // Act
/// let codes = all.map(PaymentConsumerContractCheckKind::wire_code);
/// let names = all.map(PaymentConsumerContractCheckKind::name);
/// let ordered: Vec<PaymentConsumerContractCheckKind> =
///     BTreeSet::from(all).into_iter().collect();
///
/// // Assert
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8]);
/// assert_eq!(
///     names,
///     [
///         "unaccepted_input_form",
///         "sponsored_subsidy_refusal",
///         "unbound_or_mismatched_payment_asset",
///         "expiry_window_out_of_bounds",
///         "amount_out_of_bounds",
///         "call_deadline_out_of_bounds",
///         "malformed_accepted_input",
///     ]
/// );
/// assert_eq!(ordered.as_slice(), &all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentConsumerContractCheckKind {
    /// Unaccepted closed [`PaymentInputFormDescriptor`] refusal check (`"unaccepted_input_form"`, wire code `1_u8`).
    UnacceptedInputForm,
    /// Free-path [`crate::declaration::PaymentFundingMode::SponsoredSubsidy`] refusal check (`"sponsored_subsidy_refusal"`, wire code `2_u8`).
    SponsoredSubsidyRefusal,
    /// Unbound or mismatched `CAIP-19` `bytes64` payment-asset refusal check (`"unbound_or_mismatched_payment_asset"`, wire code `3_u8`).
    UnboundOrMismatchedPaymentAsset,
    /// Lock expiry window out-of-bounds refusal check (`"expiry_window_out_of_bounds"`, wire code `4_u8`).
    ExpiryWindowOutOfBounds,
    /// Payment amount out-of-bounds refusal check (`"amount_out_of_bounds"`, wire code `5_u8`).
    AmountOutOfBounds,
    /// Outside-service call deadline out-of-bounds refusal check (`"call_deadline_out_of_bounds"`, wire code `6_u8`).
    CallDeadlineOutOfBounds,
    /// Malformed accepted-form input `ValueRefusal` and single-use recovery check (`"malformed_accepted_input"`, wire code `7_u8`).
    MalformedAcceptedInput,
}

/// Secret-free diagnostic violation reported by [`super::run_payment_producer_contract`] and [`super::run_payment_consumer_contract`] (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// // Contract: PaymentContractViolation formats secret-free diagnostics and delegates Error::source solely on Declaration and Composition.
/// // Arrange: a Declaration violation wrapping ZeroPaymentAmount and a MissingChainIdForNamespace violation for ChainPq.
/// // Act: inspect Error::source downcasting and Display strings on both violations.
/// // Assert: Declaration exposes ZeroPaymentAmount via source() while MissingChainIdForNamespace returns None and names "chainpq".
/// use std::error::Error;
///
/// use payment_port::call::PaymentContractViolation;
/// use payment_port::declaration::PaymentDeclarationError;
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
///
/// // Arrange
/// let decl = PaymentContractViolation::Declaration(PaymentDeclarationError::ZeroPaymentAmount);
/// let missing_chain = PaymentContractViolation::MissingChainIdForNamespace {
///     chain_namespace: Caip2ChainNamespace::ChainPq,
/// };
///
/// // Act
/// let decl_source = decl
///     .source()
///     .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());
/// let missing_source = missing_chain.source();
/// let missing_display = missing_chain.to_string();
///
/// // Assert
/// assert_eq!(decl_source, Some(&PaymentDeclarationError::ZeroPaymentAmount));
/// assert!(missing_source.is_none());
/// assert!(missing_display.contains("chainpq"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentContractViolation {
    /// Propagated member declaration validation failure preserved for `std::error::Error::source` downcasting.
    Declaration(PaymentDeclarationError),
    /// Propagated `admit_payment_composition` refusal preserved for `std::error::Error::source` downcasting.
    Composition(PaymentCompositionRefusal),
    /// Declared [`Caip2ChainNamespace`] lacked a matching [`Caip2ChainId`] entry in `chain_ids_by_namespace`.
    MissingChainIdForNamespace {
        chain_namespace: Caip2ChainNamespace,
    },
    /// Valid admitted settlement case failed unexpectedly.
    UnexpectedFailure {
        operation_kind: PaymentOperationKind,
        input_form: PaymentInputFormDescriptor,
        disposition: PaymentDisposition,
        refusal_detail_kind: Option<PaymentRefusalDetailKind>,
    },
    /// Emitted settlement receipt failed output conformance or field checks against the admitted output form.
    NonConformingOutput {
        expected_output_form: PaymentOutputFormDescriptor,
        expected_lock_id: PaymentLockId,
        offending_slot: PaymentReceiptSlot,
    },
    /// Unaccepted, out-of-bounds, sponsored, unbound-asset, or malformed input was unexpectedly accepted.
    UnexpectedAcceptance {
        check_kind: PaymentConsumerContractCheckKind,
        input_form: PaymentInputFormDescriptor,
    },
    /// Refused case returned a failure disposition prohibited for `check_kind`.
    WrongRefusalDisposition {
        check_kind: PaymentConsumerContractCheckKind,
        actual_disposition: PaymentDisposition,
    },
    /// `Fresh` refusal omitted move-only `UnconsumedPaymentInputs` or returned a mismatched `SignedIntentFormDescriptor`.
    MissingUnconsumedInputRecovery {
        check_kind: PaymentConsumerContractCheckKind,
        input_form: PaymentInputFormDescriptor,
    },
    /// Key-only `ResumeByKey` error unexpectedly carried `UnconsumedPaymentInputs`.
    ResumeByKeyReturnedUnconsumedInputs { lock_id: PaymentLockId },
}

/// Input parameters for [`super::run_payment_producer_contract`] verifying every accepted form, admitted `CAIP-19` asset, and outcome-record version emitted by `member` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone)]
pub struct PaymentProducerContractParams {
    /// Candidate member's [`PaymentMemberDeclaration`].
    pub declaration: PaymentMemberDeclaration,
    /// Candidate dynamically dispatchable [`IPaymentPort`] handle under test.
    pub member: Arc<dyn IPaymentPort>,
    /// Inclusive minimum positive minor-unit payment amount bound.
    pub min_payment_amount: CheckedPaymentAmount,
    /// Inclusive maximum positive minor-unit payment amount bound.
    pub max_payment_amount: CheckedPaymentAmount,
    /// Valid `CAIP-2` chain identifiers keyed by every declared [`Caip2ChainNamespace`].
    pub chain_ids_by_namespace: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Deterministic sample seed avoiding OS entropy during contract execution.
    pub sample_seed: u64,
}

/// Summary report returned on the `Ok` arm of [`super::run_payment_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentProducerContractReport {
    /// Verified [`PaymentIdentifier`].
    pub member_id: PaymentIdentifier,
    /// Set of admitted [`PaymentInputFormDescriptor`] values executed cleanly.
    pub checked_input_forms: BTreeSet<PaymentInputFormDescriptor>,
    /// Set of computed [`PaymentOutputFormDescriptor`] values verified cleanly.
    pub verified_output_forms: BTreeSet<PaymentOutputFormDescriptor>,
    /// Total count of executed `Fresh` and `ResumeByKey` settlement cases.
    pub executed_case_count: usize,
}

/// Direct two-arm return alias for [`super::run_payment_producer_contract`].
pub type PaymentProducerContractReturn =
    Result<PaymentProducerContractReport, PaymentContractViolation>;

/// Heap-allocated [`Send`] future returned by [`super::run_payment_producer_contract`].
pub type PaymentProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PaymentProducerContractReturn> + Send + 'a>>;

/// Function-pointer alias for [`super::run_payment_producer_contract`].
pub type RunPaymentProducerContractFn =
    fn(PaymentProducerContractParams) -> PaymentProducerContractFuture<'static>;

/// Input parameters for [`super::run_payment_consumer_contract`] verifying at-bound acceptance, unaccepted-form refusals, declared bounds, malformed `ValueRefusal` handling, and single-use input recovery (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone)]
pub struct PaymentConsumerContractParams {
    /// Candidate member's [`PaymentMemberDeclaration`].
    pub declaration: PaymentMemberDeclaration,
    /// Candidate dynamically dispatchable [`IPaymentPort`] handle under test.
    pub member: Arc<dyn IPaymentPort>,
    /// Inclusive minimum positive minor-unit payment amount bound.
    pub min_payment_amount: CheckedPaymentAmount,
    /// Inclusive maximum positive minor-unit payment amount bound.
    pub max_payment_amount: CheckedPaymentAmount,
    /// Valid `CAIP-2` chain identifiers keyed by every declared [`Caip2ChainNamespace`].
    pub chain_ids_by_namespace: BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
    /// Deterministic sample seed governing malformed-encoding generation without OS entropy.
    pub sample_seed: u64,
}

/// Summary report returned on the `Ok` arm of [`super::run_payment_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentConsumerContractReport {
    /// Verified [`PaymentIdentifier`].
    pub member_id: PaymentIdentifier,
    /// Count of accepted at-bound cases executed cleanly.
    pub accepted_form_cases_passed: usize,
    /// Count of unaccepted closed descriptor refusal checks verified.
    pub unaccepted_form_refusals_verified: usize,
    /// Count of boundary refusal checks verified (sponsored subsidy, unbound/mismatched asset, expiry, amount, deadline).
    pub boundary_checks_verified: usize,
    /// Count of malformed accepted-form `ValueRefusal` checks verified.
    pub malformed_value_refusals_verified: usize,
    /// Count of `Fresh` refusals verified to return intact matching `UnconsumedPaymentInputs`.
    pub single_use_recoveries_verified: usize,
}

/// Direct two-arm return alias for [`super::run_payment_consumer_contract`].
pub type PaymentConsumerContractReturn =
    Result<PaymentConsumerContractReport, PaymentContractViolation>;

/// Heap-allocated [`Send`] future returned by [`super::run_payment_consumer_contract`].
pub type PaymentConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = PaymentConsumerContractReturn> + Send + 'a>>;

/// Function-pointer alias for [`super::run_payment_consumer_contract`].
pub type RunPaymentConsumerContractFn =
    fn(PaymentConsumerContractParams) -> PaymentConsumerContractFuture<'static>;
