//! Reusable `test-support` producer-contract test runner [`run_payment_producer_contract`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{
    EntitlementIdReceiptParams, PaymentAssetIdReceiptParams, PrincipalIdReceiptParams,
};

use crate::declaration::{
    ExpiryRefundTrigger, MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentCallEnvelope, PaymentCallPayload,
    PaymentFundingMode, PaymentInputFormDescriptor, PaymentOperationKind,
    PaymentResumeByKeyRequest, PaymentSettlementOutput,
};
use crate::error::{PaymentDisposition, PaymentError, PaymentReceiptSlot, PaymentRefusalDetail};

use super::contract_case_factory::{
    CONTRACT_BASE_TIMESTAMP_SECONDS, ContractCaseFactory, FreshCaseRequest,
    SubmittedCaseExpectation,
};
use super::contract_fixtures::{
    PlanSpec, admit_case, build_plan_params_from_spec, find_matching_lock_form,
    validate_declaration_and_chains,
};
use super::dispatch::call_payment;
use super::interface::{PaymentCallDeps, PaymentCallParams};
use super::interface_contract::{
    PaymentContractViolation, PaymentProducerContractFuture, PaymentProducerContractParams,
    PaymentProducerContractReport,
};

fn classify_call_error(
    error: PaymentError,
    expectation: &SubmittedCaseExpectation,
    is_resume_by_key: bool,
) -> PaymentContractViolation {
    if is_resume_by_key && error.has_unconsumed_inputs() {
        return PaymentContractViolation::ResumeByKeyReturnedUnconsumedInputs {
            lock_id: expectation.lock_id,
        };
    }
    if error.disposition() == PaymentDisposition::SettledPostEffectFailure
        && let Some(PaymentRefusalDetail::ReceiptFormRefusal { expected_slot }) =
            error.refusal_detail()
    {
        return PaymentContractViolation::NonConformingOutput {
            expected_output_form: expectation.expected_output_form,
            expected_lock_id: expectation.lock_id,
            offending_slot: *expected_slot,
        };
    }
    PaymentContractViolation::UnexpectedFailure {
        operation_kind: expectation.input_form.operation_kind(),
        input_form: expectation.input_form,
        disposition: error.disposition(),
        refusal_detail_kind: error.refusal_detail_kind(),
    }
}

fn verify_receipt_against_expectation(
    output: &PaymentSettlementOutput,
    expectation: &SubmittedCaseExpectation,
) -> Option<PaymentReceiptSlot> {
    let (
        buyer_principal,
        seller_principal,
        entitlement_id,
        payment_asset_id,
        amount,
        commit_receipt,
    ) = match output {
        PaymentSettlementOutput::Locked(r) => (
            &r.buyer_principal,
            &r.seller_principal,
            &r.entitlement_id,
            &r.payment_asset_id,
            r.amount,
            r.single_use_commit_receipt,
        ),
        PaymentSettlementOutput::Released(r) => (
            &r.buyer_principal,
            &r.seller_principal,
            &r.entitlement_id,
            &r.payment_asset_id,
            r.amount,
            r.single_use_commit_receipt,
        ),
        PaymentSettlementOutput::Refunded(r) => (
            &r.buyer_principal,
            &r.seller_principal,
            &r.entitlement_id,
            &r.payment_asset_id,
            r.amount,
            r.single_use_commit_receipt,
        ),
    };

    if buyer_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expectation.input_form.principal_form(),
        })
        .is_err()
        || buyer_principal != &expectation.buyer_principal
    {
        return Some(PaymentReceiptSlot::BuyerPrincipal);
    }
    if seller_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expectation.input_form.principal_form(),
        })
        .is_err()
        || seller_principal != &expectation.seller_principal
    {
        return Some(PaymentReceiptSlot::SellerPrincipal);
    }
    if entitlement_id
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: expectation.input_form.entitlement_form(),
        })
        .is_err()
        || entitlement_id != &expectation.entitlement_id
    {
        return Some(PaymentReceiptSlot::Entitlement);
    }
    if payment_asset_id
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: expectation.input_form.payment_asset_form(),
        })
        .is_err()
        || payment_asset_id != &expectation.payment_asset_id
    {
        return Some(PaymentReceiptSlot::PaymentAsset);
    }
    if let PaymentSettlementOutput::Released(r) = output
        && (r.old_interval != expectation.old_interval
            || r.new_interval != expectation.new_interval)
    {
        return Some(PaymentReceiptSlot::IntervalTransition);
    }
    if commit_receipt.form_descriptor.public_material_kind()
        != Some(PublicSingleUseMaterialKind::SignedIntent)
    {
        return Some(PaymentReceiptSlot::SignedIntent);
    }
    if amount != expectation.amount {
        return Some(PaymentReceiptSlot::OutputForm);
    }
    if let PaymentSettlementOutput::Locked(r) = output
        && r.expiry_window != expectation.expiry_window
    {
        return Some(PaymentReceiptSlot::OutputForm);
    }
    if let PaymentSettlementOutput::Refunded(r) = output
        && r.refund_trigger != expectation.refund_trigger
    {
        return Some(PaymentReceiptSlot::OutputForm);
    }
    None
}

async fn execute_and_verify(
    deps: &PaymentCallDeps,
    call_params: PaymentCallParams,
    payload: PaymentCallPayload,
    expectation: &SubmittedCaseExpectation,
    is_resume_by_key: bool,
) -> Result<(), PaymentContractViolation> {
    let output = call_payment(deps, call_params, payload)
        .await
        .map_err(|err| classify_call_error(err, expectation, is_resume_by_key))?;
    if let Some(offending_slot) = verify_receipt_against_expectation(&output, expectation) {
        return Err(PaymentContractViolation::NonConformingOutput {
            expected_output_form: expectation.expected_output_form,
            expected_lock_id: expectation.lock_id,
            offending_slot,
        });
    }
    Ok(())
}

/// Reusable `test-support` producer-contract runner verifying every `(accepted_input_form, admitted_payment_asset, supported_outcome_record_version)` combination through [`crate::acceptance::admit_payment_composition`] and [`call_payment`] (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-PRODUCER-CONTRACT-INVALID-DECLARATION-OR-CHAIN
/// // Contract: run_payment_producer_contract fails immediately with Declaration(NonIrreversiblePaymentMemberRefused) when handed an invalid PaymentMemberDeclaration.
/// // Arrange: a minimal IPaymentPort stub and PaymentProducerContractParams carrying performs_irreversible_effect = false.
/// // Act: invoke run_payment_producer_contract and poll the returned Send future to Ready.
/// // Assert: returns Err(PaymentContractViolation::Declaration(NonIrreversiblePaymentMemberRefused)).
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use payment_port::call::{
///     PaymentContractViolation, PaymentProducerContractParamsOverrides,
///     build_payment_producer_contract_params, run_payment_producer_contract,
/// };
/// use payment_port::declaration::{
///     PaymentCallPayload, PaymentDeclarationError, PaymentLockLifecycleState,
///     PaymentLockStatusQuery, PaymentLockStatusSnapshot, PaymentMemberDeclarationOverrides,
///     PaymentSettlementOutput, build_payment_lock_receipt, build_payment_member_declaration,
/// };
/// use payment_port::port::{
///     IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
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
/// let bad_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
///     performs_irreversible_effect: Some(false),
///     ..PaymentMemberDeclarationOverrides::default()
/// });
/// let params = build_payment_producer_contract_params(
///     Arc::new(DocPort),
///     PaymentProducerContractParamsOverrides {
///         declaration: Some(bad_decl),
///         ..PaymentProducerContractParamsOverrides::default()
///     },
/// );
///
/// // Act
/// let mut fut = run_payment_producer_contract(params);
/// let mut cx = Context::from_waker(Waker::noop());
/// let poll = Pin::new(&mut fut).poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     poll,
///     Poll::Ready(Err(PaymentContractViolation::Declaration(
///         PaymentDeclarationError::NonIrreversiblePaymentMemberRefused,
///     )))
/// );
/// ```
pub fn run_payment_producer_contract(
    params: PaymentProducerContractParams,
) -> PaymentProducerContractFuture<'static> {
    Box::pin(async move {
        validate_declaration_and_chains(&params.declaration, &params.chain_ids_by_namespace)?;
        let deps = PaymentCallDeps {
            members: BTreeMap::from([(params.declaration.member_id, params.member)]),
        };
        let mut factory = ContractCaseFactory::new(params.sample_seed);
        let mut checked_input_forms = BTreeSet::new();
        let mut verified_output_forms = BTreeSet::new();
        let mut executed_case_count: usize = 0;

        for &input_form in &params.declaration.accepted_input_forms {
            let chain_namespace = input_form.chain_namespace();
            let Some(chain_id) = params.chain_ids_by_namespace.get(&chain_namespace).cloned()
            else {
                return Err(PaymentContractViolation::MissingChainIdForNamespace {
                    chain_namespace,
                });
            };
            for payment_asset_id in params.declaration.admitted_payment_assets.values() {
                for &version in &params.declaration.supported_outcome_record_versions {
                    let plan_params = build_plan_params_from_spec(&PlanSpec {
                        declaration: &params.declaration,
                        input_form,
                        chain_id: chain_id.clone(),
                        payment_asset_id: payment_asset_id.clone(),
                        max_lock_expiry_window_seconds: params
                            .declaration
                            .max_lock_expiry_window_seconds,
                        call_deadline_millis: params.declaration.max_call_deadline_millis,
                        outcome_record_version: version,
                    });
                    let accepted = admit_case(
                        &params.declaration,
                        &plan_params,
                        params.min_payment_amount,
                        params.max_payment_amount,
                        input_form,
                        Some(params.min_payment_amount),
                    )?;

                    let lock_id = factory.next_lock_id();
                    let entitlement_id = factory.next_entitlement_id(input_form.entitlement_form());
                    let seed_expiry_duration = MIN_LOCK_EXPIRY_WINDOW_SECONDS
                        .min(params.declaration.max_lock_expiry_window_seconds);

                    if input_form.operation_kind() != PaymentOperationKind::CreateLock
                        && let Some(lock_form) =
                            find_matching_lock_form(&params.declaration, input_form)
                    {
                        let seed_plan = build_plan_params_from_spec(&PlanSpec {
                            declaration: &params.declaration,
                            input_form: lock_form,
                            chain_id: chain_id.clone(),
                            payment_asset_id: payment_asset_id.clone(),
                            max_lock_expiry_window_seconds: params
                                .declaration
                                .max_lock_expiry_window_seconds,
                            call_deadline_millis: params.declaration.max_call_deadline_millis,
                            outcome_record_version: version,
                        });
                        let _ = admit_case(
                            &params.declaration,
                            &seed_plan,
                            params.min_payment_amount,
                            params.max_payment_amount,
                            lock_form,
                            Some(params.min_payment_amount),
                        )?;
                        let seed_case = factory.build_fresh_case(FreshCaseRequest {
                            input_form: lock_form,
                            chain_id: chain_id.clone(),
                            payment_asset_id: payment_asset_id.clone(),
                            amount: params.min_payment_amount,
                            outcome_record_version: version,
                            lock_id: Some(lock_id),
                            entitlement_id: Some(entitlement_id.clone()),
                            expiry_duration_seconds: seed_expiry_duration,
                            funding_mode: PaymentFundingMode::BuyerSelfFunded,
                            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
                        });
                        execute_and_verify(
                            &deps,
                            PaymentCallParams {
                                identifier: params.declaration.member_id,
                                plan_params: seed_plan,
                            },
                            seed_case.payload,
                            &seed_case.expectation,
                            false,
                        )
                        .await?;
                    }

                    let observed_at = match input_form {
                        PaymentInputFormDescriptor::ExpiryRefund {
                            refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
                            ..
                        } => CONTRACT_BASE_TIMESTAMP_SECONDS.saturating_add(seed_expiry_duration),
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
                        payment_asset_id: payment_asset_id.clone(),
                        amount: params.min_payment_amount,
                        outcome_record_version: version,
                        lock_id: Some(lock_id),
                        entitlement_id: Some(entitlement_id),
                        expiry_duration_seconds: seed_expiry_duration,
                        funding_mode: PaymentFundingMode::BuyerSelfFunded,
                        observed_at_unix_seconds: observed_at,
                    });

                    let call_params = PaymentCallParams {
                        identifier: params.declaration.member_id,
                        plan_params,
                    };
                    execute_and_verify(
                        &deps,
                        call_params.clone(),
                        built.payload,
                        &built.expectation,
                        false,
                    )
                    .await?;
                    executed_case_count = executed_case_count.saturating_add(1);

                    let resume_payload = PaymentCallPayload {
                        context: built.expectation.context,
                        envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
                            operation_kind: input_form.operation_kind(),
                            lock_id: built.expectation.lock_id,
                            expected_output_form: accepted.output_form,
                        }),
                    };
                    execute_and_verify(
                        &deps,
                        call_params,
                        resume_payload,
                        &built.expectation,
                        true,
                    )
                    .await?;
                    executed_case_count = executed_case_count.saturating_add(1);

                    let _ = checked_input_forms.insert(input_form);
                    let _ = verified_output_forms.insert(accepted.output_form);
                }
            }
        }

        Ok(PaymentProducerContractReport {
            member_id: params.declaration.member_id,
            checked_input_forms,
            verified_output_forms,
            executed_case_count,
        })
    })
}
