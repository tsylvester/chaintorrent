//! Reusable four-slot port-contract runner [`run_payment_port_contract`] for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::contract_checks::{
    check_baseline_producer_and_consumer, check_delivery_gated_release_and_replay,
    check_insufficient_balance_and_funding,
};
use super::contract_checks_expiry::{
    check_freeze_cutover_and_unbound, check_lapsed_deadline_expiry_refund,
};
use super::contract_checks_status::check_lock_status_and_key_only_resume;
use super::contract_helpers::ContractFixtureGen;
use super::contract_reconcile::check_lapsed_lease_reconciliation;
use super::interface::{
    MIN_SUBSTITUTE_UNIX_SECONDS, PaymentPortContractCheck, PaymentPortContractFuture,
    PaymentPortContractReport, PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams,
    PaymentPortContractRunnerPayload, PaymentPortContractViolation,
    SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
};

fn validate_runner_params(
    params: &PaymentPortContractRunnerParams,
) -> Result<(), PaymentPortContractViolation> {
    if params.initial_unix_seconds < MIN_SUBSTITUTE_UNIX_SECONDS {
        return Err(PaymentPortContractViolation::ZeroInitialTimestampConfigured);
    }
    let actual_form = params.idempotency_wrapping_key.form_descriptor();
    if actual_form
        != (SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        })
    {
        return Err(PaymentPortContractViolation::InvalidIdempotencyWrappingKey { actual_form });
    }
    if params
        .idempotency_wrapping_key
        .expose_secret_bytes()
        .iter()
        .all(|b| *b == 0_u8)
    {
        return Err(PaymentPortContractViolation::AllZeroIdempotencyWrappingKey);
    }
    Ok(())
}

/// Reusable `test-support` port-contract runner executing all eight [`PaymentPortContractCheck`] invariants over any [`super::IPaymentPortContractSubjectFactory`] (`LC-05`, `LC-10`, `RO-02`, `XA-03`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, LC-10@v2, BRANCH-PORT-CONTRACT-INVALID-RUNNER-PARAMS
/// // Contract: run_payment_port_contract fails closed ahead of subject preparation with ZeroInitialTimestampConfigured when initial_unix_seconds is 0.
/// // Arrange: default PaymentSubstituteSubjectFactory and PaymentPortContractRunnerParams with initial_unix_seconds == 0.
/// // Act: invoke run_payment_port_contract and poll the returned Send future to Ready.
/// // Assert: returns Err(PaymentPortContractViolation::ZeroInitialTimestampConfigured).
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use payment_port::port_substitute::{
///     IPaymentPortContractSubjectFactory, PaymentPortContractRunnerDeps,
///     PaymentPortContractRunnerParamsOverrides, PaymentPortContractRunnerPayload,
///     PaymentPortContractViolation, build_payment_port_contract_runner_params,
///     build_payment_substitute_subject_factory, run_payment_port_contract,
/// };
///
/// // Arrange
/// let factory: Arc<dyn IPaymentPortContractSubjectFactory> =
///     Arc::new(build_payment_substitute_subject_factory(Default::default()));
/// let deps = PaymentPortContractRunnerDeps {
///     subject_factory: factory,
/// };
/// let params = build_payment_port_contract_runner_params(
///     PaymentPortContractRunnerParamsOverrides {
///         initial_unix_seconds: Some(0),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let mut fut = run_payment_port_contract(&deps, params, PaymentPortContractRunnerPayload {});
/// let mut cx = Context::from_waker(Waker::noop());
/// let res = match Pin::as_mut(&mut fut).poll(&mut cx) {
///     Poll::Ready(out) => out,
///     Poll::Pending => return Err("port contract future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     res,
///     Err(PaymentPortContractViolation::ZeroInitialTimestampConfigured)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_payment_port_contract<'a>(
    deps: &'a PaymentPortContractRunnerDeps,
    params: PaymentPortContractRunnerParams,
    _payload: PaymentPortContractRunnerPayload,
) -> PaymentPortContractFuture<'a> {
    Box::pin(async move {
        validate_runner_params(&params)?;
        let mut fixtures = ContractFixtureGen::new(params.sample_seed);
        let mut verified_checks = BTreeSet::new();

        let (member_id, producer_report, consumer_report) =
            check_baseline_producer_and_consumer(deps, &params).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::BaselineProducerAndConsumer);

        check_insufficient_balance_and_funding(deps, &params, &mut fixtures).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::InsufficientBalanceAndFunding);

        check_delivery_gated_release_and_replay(deps, &params, &mut fixtures).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::DeliveryGatedReleaseAndReplay);

        check_lapsed_deadline_expiry_refund(deps, &params, &mut fixtures).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::LapsedDeadlineExpiryRefund);

        check_freeze_cutover_and_unbound(deps, &params, &mut fixtures).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::FreezeCutoverRefundPolicy);
        let _ = verified_checks.insert(PaymentPortContractCheck::UnboundPaymentAssetRefusal);

        check_lock_status_and_key_only_resume(deps, &params, &mut fixtures).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::LockStatusAndKeyOnlyResume);

        let reconciliation_cases_verified =
            check_lapsed_lease_reconciliation(deps, &params, &mut fixtures).await?;
        let _ = verified_checks.insert(PaymentPortContractCheck::LapsedLeaseReconciliation);

        Ok(PaymentPortContractReport {
            member_id,
            verified_checks,
            producer_report,
            consumer_report,
            reconciliation_cases_verified,
        })
    })
}
