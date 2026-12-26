//! Reusable `test-support` consumer-contract test runner [`run_payment_consumer_contract`] for [`super`].

use std::collections::BTreeMap;

use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};

use crate::declaration::{
    ExpiryRefundTrigger, MIN_CALL_DEADLINE_MILLIS, MIN_LOCK_EXPIRY_WINDOW_SECONDS,
    PaymentFundingMode, PaymentInputFormDescriptor, PaymentOperationKind, PaymentPlanParams,
};

use super::contract_case_factory::{
    CONTRACT_BASE_TIMESTAMP_SECONDS, ContractCaseFactory, FreshCaseRequest,
};
use super::contract_consumer_checks::{assert_refused_with_recovery, run_boundary_refusal_checks};
use super::contract_consumer_malformed::run_malformed_accepted_checks;
use super::contract_fixtures::{
    PlanSpec, admit_case, all_valid_closed_input_forms, build_plan_params_from_spec,
    find_matching_lock_form, validate_declaration_and_chains,
};
use super::dispatch::call_payment;
use super::interface::{PaymentCallDeps, PaymentCallParams};
use super::interface_contract::{
    PaymentConsumerContractCheckKind, PaymentConsumerContractFuture, PaymentConsumerContractParams,
    PaymentConsumerContractReport, PaymentContractViolation,
};

async fn run_accepted_bound_cases(
    deps: &PaymentCallDeps,
    params: &PaymentConsumerContractParams,
    factory: &mut ContractCaseFactory,
) -> Result<usize, PaymentContractViolation> {
    let mut passed: usize = 0;
    let decl = &params.declaration;
    let bound_profiles = [
        (
            params.min_payment_amount,
            MIN_LOCK_EXPIRY_WINDOW_SECONDS.min(decl.max_lock_expiry_window_seconds),
            MIN_CALL_DEADLINE_MILLIS.min(decl.max_call_deadline_millis),
        ),
        (
            params.max_payment_amount,
            decl.max_lock_expiry_window_seconds,
            decl.max_call_deadline_millis,
        ),
    ];

    for &input_form in &decl.accepted_input_forms {
        let ns = input_form.chain_namespace();
        let Some(chain_id) = params.chain_ids_by_namespace.get(&ns).cloned() else {
            return Err(PaymentContractViolation::MissingChainIdForNamespace {
                chain_namespace: ns,
            });
        };
        for asset in decl.admitted_payment_assets.values() {
            for &version in &decl.supported_outcome_record_versions {
                for &(amount, expiry_cap, deadline_ms) in &bound_profiles {
                    let plan_params = build_plan_params_from_spec(&PlanSpec {
                        declaration: decl,
                        input_form,
                        chain_id: chain_id.clone(),
                        payment_asset_id: asset.clone(),
                        max_lock_expiry_window_seconds: expiry_cap,
                        call_deadline_millis: deadline_ms,
                        outcome_record_version: version,
                    });
                    let _ = admit_case(
                        decl,
                        &plan_params,
                        params.min_payment_amount,
                        params.max_payment_amount,
                        input_form,
                        Some(amount),
                    )?;
                    let lock_id = factory.next_lock_id();
                    let entitlement_id = factory.next_entitlement_id(input_form.entitlement_form());
                    if input_form.operation_kind() != PaymentOperationKind::CreateLock
                        && let Some(lock_form) = find_matching_lock_form(decl, input_form)
                    {
                        let seed_plan = build_plan_params_from_spec(&PlanSpec {
                            declaration: decl,
                            input_form: lock_form,
                            chain_id: chain_id.clone(),
                            payment_asset_id: asset.clone(),
                            max_lock_expiry_window_seconds: expiry_cap,
                            call_deadline_millis: deadline_ms,
                            outcome_record_version: version,
                        });
                        let seed = factory.build_fresh_case(FreshCaseRequest {
                            input_form: lock_form,
                            chain_id: chain_id.clone(),
                            payment_asset_id: asset.clone(),
                            amount,
                            outcome_record_version: version,
                            lock_id: Some(lock_id),
                            entitlement_id: Some(entitlement_id.clone()),
                            expiry_duration_seconds: expiry_cap,
                            funding_mode: PaymentFundingMode::BuyerSelfFunded,
                            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
                        });
                        if let Err(err) = call_payment(
                            deps,
                            PaymentCallParams {
                                identifier: decl.member_id,
                                plan_params: seed_plan,
                            },
                            seed.payload,
                        )
                        .await
                        {
                            return Err(PaymentContractViolation::UnexpectedFailure {
                                operation_kind: lock_form.operation_kind(),
                                input_form: lock_form,
                                disposition: err.disposition(),
                                refusal_detail_kind: err.refusal_detail_kind(),
                            });
                        }
                    }
                    let observed_at = match input_form {
                        PaymentInputFormDescriptor::ExpiryRefund {
                            refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
                            ..
                        } => CONTRACT_BASE_TIMESTAMP_SECONDS.saturating_add(expiry_cap),
                        PaymentInputFormDescriptor::LockCreation { .. }
                        | PaymentInputFormDescriptor::DeliveryRelease { .. }
                        | PaymentInputFormDescriptor::ExpiryRefund {
                            refund_trigger: ExpiryRefundTrigger::FreezeCutover,
                            ..
                        } => CONTRACT_BASE_TIMESTAMP_SECONDS,
                    };
                    let built = factory.build_fresh_case(FreshCaseRequest {
                        input_form,
                        chain_id: chain_id.clone(),
                        payment_asset_id: asset.clone(),
                        amount,
                        outcome_record_version: version,
                        lock_id: Some(lock_id),
                        entitlement_id: Some(entitlement_id),
                        expiry_duration_seconds: expiry_cap,
                        funding_mode: PaymentFundingMode::BuyerSelfFunded,
                        observed_at_unix_seconds: observed_at,
                    });
                    if let Err(err) = call_payment(
                        deps,
                        PaymentCallParams {
                            identifier: decl.member_id,
                            plan_params,
                        },
                        built.payload,
                    )
                    .await
                    {
                        return Err(PaymentContractViolation::UnexpectedFailure {
                            operation_kind: input_form.operation_kind(),
                            input_form,
                            disposition: err.disposition(),
                            refusal_detail_kind: err.refusal_detail_kind(),
                        });
                    }
                    passed = passed.saturating_add(1);
                }
            }
        }
    }
    Ok(passed)
}

async fn run_unaccepted_form_checks(
    deps: &PaymentCallDeps,
    params: &PaymentConsumerContractParams,
    factory: &mut ContractCaseFactory,
    first_chain_id: &Caip2ChainId,
) -> Result<usize, PaymentContractViolation> {
    let decl = &params.declaration;
    let Some(admitted_asset) = decl.admitted_payment_assets.values().next() else {
        return Ok(0);
    };
    let Some(&version) = decl.supported_outcome_record_versions.iter().next() else {
        return Ok(0);
    };
    let mut verified: usize = 0;
    for candidate_form in all_valid_closed_input_forms() {
        if decl.accepted_input_forms.contains(&candidate_form) {
            continue;
        }
        let chain_id = params
            .chain_ids_by_namespace
            .get(&candidate_form.chain_namespace())
            .cloned()
            .unwrap_or_else(|| first_chain_id.clone());
        let plan_params = PaymentPlanParams {
            member_id: decl.member_id,
            operation_kind: candidate_form.operation_kind(),
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            chain_id: chain_id.clone(),
            payment_asset_id: admitted_asset.clone(),
            minimum_settlement_tier: candidate_form.minimum_settlement_tier(),
            max_lock_expiry_window_seconds: decl.max_lock_expiry_window_seconds,
            call_deadline_millis: decl.max_call_deadline_millis,
            outcome_record_version: version,
        };
        let built = factory.build_fresh_case(FreshCaseRequest {
            input_form: candidate_form,
            chain_id,
            payment_asset_id: admitted_asset.clone(),
            amount: params.min_payment_amount,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS
                .min(decl.max_lock_expiry_window_seconds),
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params,
            },
            built.payload,
            PaymentConsumerContractCheckKind::UnacceptedInputForm,
            candidate_form,
            false,
        )
        .await?;
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

/// Reusable `test-support` consumer-contract runner verifying at-bound accepted forms, all unaccepted closed descriptors, all declared boundary refusals, malformed accepted-form `ValueRefusal` handling, and move-only single-use input recovery (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONSUMER-CONTRACT-INVALID-DECLARATION-OR-CHAIN
/// // Contract: run_payment_consumer_contract fails immediately with MissingChainIdForNamespace when chain_ids_by_namespace omits a namespace declared in supported_chain_namespaces.
/// // Arrange: a minimal IPaymentPort stub and PaymentConsumerContractParams whose chain_ids_by_namespace omits ChainPq.
/// // Act: invoke run_payment_consumer_contract and poll the returned Send future to Ready.
/// // Assert: returns Err(PaymentContractViolation::MissingChainIdForNamespace { chain_namespace: ChainPq }).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use payment_port::call::{
///     PaymentConsumerContractParamsOverrides, PaymentContractViolation,
///     build_payment_consumer_contract_params, run_payment_consumer_contract,
/// };
/// use payment_port::declaration::{
///     PaymentCallPayload, PaymentLockLifecycleState, PaymentLockStatusQuery,
///     PaymentLockStatusSnapshot, PaymentSettlementOutput, build_payment_lock_receipt,
/// };
/// use payment_port::port::{
///     IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides,
///     build_eip155_caip2_chain_id,
/// };
///
/// struct DocPort;
/// impl IPaymentPort for DocPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         _payload: PaymentCallPayload,
///     ) -> PaymentPortInvokeFuture<'a> {
///         Box::pin(async move {
///             Ok(PaymentSettlementOutput::Locked(Box::new(
///                 build_payment_lock_receipt(Default::default()),
///             )))
///         })
///     }
///     fn inspect_lock_status<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         payload: PaymentLockStatusQuery,
///     ) -> PaymentPortLockStatusFuture<'a> {
///         Box::pin(async move {
///             Ok(PaymentLockStatusSnapshot {
///                 lock_id: payload.lock_id,
///                 lifecycle_state: PaymentLockLifecycleState::Absent,
///                 payment_asset_id: None,
///                 amount: None,
///                 expiry_window: None,
///                 settled_tier: None,
///                 observed_at_unix_seconds: payload.observed_at_unix_seconds,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let only_eip155 = BTreeMap::from([(
///     Caip2ChainNamespace::Eip155,
///     build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default())
///         .into_caip2_chain_id(),
/// )]);
/// let params = build_payment_consumer_contract_params(
///     Arc::new(DocPort),
///     PaymentConsumerContractParamsOverrides {
///         chain_ids_by_namespace: Some(only_eip155),
///         ..PaymentConsumerContractParamsOverrides::default()
///     },
/// );
///
/// // Act
/// let mut fut = run_payment_consumer_contract(params);
/// let mut cx = Context::from_waker(Waker::noop());
/// let poll = Pin::new(&mut fut).poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     poll,
///     Poll::Ready(Err(PaymentContractViolation::MissingChainIdForNamespace {
///         chain_namespace: Caip2ChainNamespace::ChainPq,
///     }))
/// );
/// ```
pub fn run_payment_consumer_contract(
    params: PaymentConsumerContractParams,
) -> PaymentConsumerContractFuture<'static> {
    Box::pin(async move {
        validate_declaration_and_chains(&params.declaration, &params.chain_ids_by_namespace)?;
        let Some(first_chain_id) = params.chain_ids_by_namespace.values().next().cloned() else {
            return Err(PaymentContractViolation::MissingChainIdForNamespace {
                chain_namespace: Caip2ChainNamespace::Eip155,
            });
        };
        let deps = PaymentCallDeps {
            members: BTreeMap::from([(params.declaration.member_id, params.member.clone())]),
        };
        let mut factory = ContractCaseFactory::new(params.sample_seed);

        let accepted_form_cases_passed =
            run_accepted_bound_cases(&deps, &params, &mut factory).await?;
        let unaccepted_form_refusals_verified =
            run_unaccepted_form_checks(&deps, &params, &mut factory, &first_chain_id).await?;
        let boundary_checks_verified =
            run_boundary_refusal_checks(&deps, &params, &mut factory).await?;
        let malformed_value_refusals_verified =
            run_malformed_accepted_checks(&deps, &params, &mut factory).await?;
        let single_use_recoveries_verified = unaccepted_form_refusals_verified
            .saturating_add(boundary_checks_verified)
            .saturating_add(malformed_value_refusals_verified);

        Ok(PaymentConsumerContractReport {
            member_id: params.declaration.member_id,
            accepted_form_cases_passed,
            unaccepted_form_refusals_verified,
            boundary_checks_verified,
            malformed_value_refusals_verified,
            single_use_recoveries_verified,
        })
    })
}
