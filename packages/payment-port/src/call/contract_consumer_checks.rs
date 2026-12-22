//! Declared boundary-refusal checks and single-use refusal verification for [`super::contract_consumer`].

use protocol_products::deployment_identity::{
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, MAX_LOCK_EXPIRY_WINDOW_SECONDS,
    MIN_CALL_DEADLINE_MILLIS, MIN_LOCK_EXPIRY_WINDOW_SECONDS, MIN_PAYMENT_AMOUNT_MINOR_UNITS,
    PaymentCallEnvelope, PaymentCallPayload, PaymentFundingMode, PaymentInputFormDescriptor,
    PaymentMemberDeclaration, PaymentOperationKind,
};
use crate::error::PaymentDisposition;

use super::contract_case_factory::{
    CONTRACT_BASE_TIMESTAMP_SECONDS, ContractCaseFactory, FreshCaseRequest,
};
use super::contract_fixtures::{
    PlanSpec, build_plan_params_from_spec, build_unbound_asset_for_member,
};
use super::dispatch::call_payment;
use super::interface::{PaymentCallDeps, PaymentCallParams};
use super::interface_contract::{
    PaymentConsumerContractCheckKind, PaymentConsumerContractParams, PaymentContractViolation,
};

pub(super) async fn assert_refused_with_recovery(
    deps: &PaymentCallDeps,
    call_params: PaymentCallParams,
    payload: PaymentCallPayload,
    check_kind: PaymentConsumerContractCheckKind,
    input_form: PaymentInputFormDescriptor,
    require_value_refusal: bool,
) -> Result<(), PaymentContractViolation> {
    let expected_intent_form: SignedIntentFormDescriptor = match &payload.envelope {
        PaymentCallEnvelope::Fresh(fresh) => fresh.signed_intent().form_descriptor(),
        PaymentCallEnvelope::ResumeByKey(_) => input_form.signed_intent_form(),
    };
    match call_payment(deps, call_params, payload).await {
        Ok(_) => Err(PaymentContractViolation::UnexpectedAcceptance {
            check_kind,
            input_form,
        }),
        Err(err) => {
            let disposition = err.disposition();
            if require_value_refusal {
                if disposition != PaymentDisposition::ValueRefusal {
                    return Err(PaymentContractViolation::WrongRefusalDisposition {
                        check_kind,
                        actual_disposition: disposition,
                    });
                }
            } else if !disposition.admits_unconsumed_input_recovery() {
                return Err(PaymentContractViolation::WrongRefusalDisposition {
                    check_kind,
                    actual_disposition: disposition,
                });
            }
            let recovered = err.into_unconsumed_inputs();
            match recovered {
                Some(inputs) if inputs.signed_intent_form() == expected_intent_form => Ok(()),
                Some(_) | None => Err(PaymentContractViolation::MissingUnconsumedInputRecovery {
                    check_kind,
                    input_form,
                }),
            }
        }
    }
}

pub(super) async fn run_boundary_refusal_checks(
    deps: &PaymentCallDeps,
    params: &PaymentConsumerContractParams,
    factory: &mut ContractCaseFactory,
) -> Result<usize, PaymentContractViolation> {
    let decl: &PaymentMemberDeclaration = &params.declaration;
    let Some(&anchor_form) = decl.accepted_input_forms.iter().next() else {
        return Ok(0);
    };
    let Some(admitted_asset) = decl.admitted_payment_assets.values().next() else {
        return Ok(0);
    };
    let Some(&version) = decl.supported_outcome_record_versions.iter().next() else {
        return Ok(0);
    };
    let ns = anchor_form.chain_namespace();
    let Some(chain_id) = params.chain_ids_by_namespace.get(&ns).cloned() else {
        return Err(PaymentContractViolation::MissingChainIdForNamespace {
            chain_namespace: ns,
        });
    };
    let base_plan = build_plan_params_from_spec(&PlanSpec {
        declaration: decl,
        input_form: anchor_form,
        chain_id: chain_id.clone(),
        payment_asset_id: admitted_asset.clone(),
        max_lock_expiry_window_seconds: decl.max_lock_expiry_window_seconds,
        call_deadline_millis: decl.max_call_deadline_millis,
        outcome_record_version: version,
    });
    let mut verified: usize = 0;

    // 1. SponsoredSubsidyRefusal
    let mut sponsored_plan = base_plan.clone();
    sponsored_plan.funding_mode = PaymentFundingMode::SponsoredSubsidy;
    let built = factory.build_fresh_case(FreshCaseRequest {
        input_form: anchor_form,
        chain_id: chain_id.clone(),
        payment_asset_id: admitted_asset.clone(),
        amount: params.min_payment_amount,
        outcome_record_version: version,
        lock_id: None,
        entitlement_id: None,
        expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        funding_mode: PaymentFundingMode::BuyerSelfFunded,
        observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
    });
    assert_refused_with_recovery(
        deps,
        PaymentCallParams {
            identifier: decl.member_id,
            plan_params: sponsored_plan,
        },
        built.payload,
        PaymentConsumerContractCheckKind::SponsoredSubsidyRefusal,
        anchor_form,
        false,
    )
    .await?;
    verified = verified.saturating_add(1);

    if let Some(lock_form) = decl
        .accepted_input_forms
        .iter()
        .copied()
        .find(|f| f.operation_kind() == PaymentOperationKind::CreateLock)
        && let Some(lock_chain) = params
            .chain_ids_by_namespace
            .get(&lock_form.chain_namespace())
            .cloned()
    {
        let lock_plan = build_plan_params_from_spec(&PlanSpec {
            declaration: decl,
            input_form: lock_form,
            chain_id: lock_chain.clone(),
            payment_asset_id: admitted_asset.clone(),
            max_lock_expiry_window_seconds: decl.max_lock_expiry_window_seconds,
            call_deadline_millis: decl.max_call_deadline_millis,
            outcome_record_version: version,
        });
        let sponsored_lock = factory.build_fresh_case(FreshCaseRequest {
            input_form: lock_form,
            chain_id: lock_chain,
            payment_asset_id: admitted_asset.clone(),
            amount: params.min_payment_amount,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            funding_mode: PaymentFundingMode::SponsoredSubsidy,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params: lock_plan,
            },
            sponsored_lock.payload,
            PaymentConsumerContractCheckKind::SponsoredSubsidyRefusal,
            lock_form,
            true,
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    // 2. UnboundOrMismatchedPaymentAsset
    let unbound_asset = build_unbound_asset_for_member(decl);
    let mut unbound_plan = base_plan.clone();
    unbound_plan.payment_asset_id = unbound_asset.clone();
    let unbound_case = factory.build_fresh_case(FreshCaseRequest {
        input_form: anchor_form,
        chain_id: chain_id.clone(),
        payment_asset_id: unbound_asset.clone(),
        amount: params.min_payment_amount,
        outcome_record_version: version,
        lock_id: None,
        entitlement_id: None,
        expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        funding_mode: PaymentFundingMode::BuyerSelfFunded,
        observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
    });
    assert_refused_with_recovery(
        deps,
        PaymentCallParams {
            identifier: decl.member_id,
            plan_params: unbound_plan,
        },
        unbound_case.payload,
        PaymentConsumerContractCheckKind::UnboundOrMismatchedPaymentAsset,
        anchor_form,
        false,
    )
    .await?;
    verified = verified.saturating_add(1);

    let mismatched_asset_case = factory.build_fresh_case(FreshCaseRequest {
        input_form: anchor_form,
        chain_id: chain_id.clone(),
        payment_asset_id: unbound_asset,
        amount: params.min_payment_amount,
        outcome_record_version: version,
        lock_id: None,
        entitlement_id: None,
        expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        funding_mode: PaymentFundingMode::BuyerSelfFunded,
        observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
    });
    assert_refused_with_recovery(
        deps,
        PaymentCallParams {
            identifier: decl.member_id,
            plan_params: base_plan.clone(),
        },
        mismatched_asset_case.payload,
        PaymentConsumerContractCheckKind::UnboundOrMismatchedPaymentAsset,
        anchor_form,
        true,
    )
    .await?;
    verified = verified.saturating_add(1);

    let mut digest_plan = base_plan.clone();
    digest_plan.payment_asset_id =
        build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
            view: None,
        });
    let digest_case = factory.build_fresh_case(FreshCaseRequest {
        input_form: anchor_form,
        chain_id: chain_id.clone(),
        payment_asset_id: admitted_asset.clone(),
        amount: params.min_payment_amount,
        outcome_record_version: version,
        lock_id: None,
        entitlement_id: None,
        expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
        funding_mode: PaymentFundingMode::BuyerSelfFunded,
        observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
    });
    assert_refused_with_recovery(
        deps,
        PaymentCallParams {
            identifier: decl.member_id,
            plan_params: digest_plan,
        },
        digest_case.payload,
        PaymentConsumerContractCheckKind::UnboundOrMismatchedPaymentAsset,
        anchor_form,
        false,
    )
    .await?;
    verified = verified.saturating_add(1);

    // 3. ExpiryWindowOutOfBounds
    for bad_expiry_cap in [
        MIN_LOCK_EXPIRY_WINDOW_SECONDS.saturating_sub(1),
        decl.max_lock_expiry_window_seconds.saturating_add(1),
    ] {
        let mut bad_expiry_plan = base_plan.clone();
        bad_expiry_plan.max_lock_expiry_window_seconds = bad_expiry_cap;
        let case = factory.build_fresh_case(FreshCaseRequest {
            input_form: anchor_form,
            chain_id: chain_id.clone(),
            payment_asset_id: admitted_asset.clone(),
            amount: params.min_payment_amount,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params: bad_expiry_plan,
            },
            case.payload,
            PaymentConsumerContractCheckKind::ExpiryWindowOutOfBounds,
            anchor_form,
            false,
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    if decl.max_lock_expiry_window_seconds < MAX_LOCK_EXPIRY_WINDOW_SECONDS
        && let Some(lock_form) = decl
            .accepted_input_forms
            .iter()
            .copied()
            .find(|f| f.operation_kind() == PaymentOperationKind::CreateLock)
        && let Some(lock_chain) = params
            .chain_ids_by_namespace
            .get(&lock_form.chain_namespace())
            .cloned()
    {
        let lock_plan = build_plan_params_from_spec(&PlanSpec {
            declaration: decl,
            input_form: lock_form,
            chain_id: lock_chain.clone(),
            payment_asset_id: admitted_asset.clone(),
            max_lock_expiry_window_seconds: decl.max_lock_expiry_window_seconds,
            call_deadline_millis: decl.max_call_deadline_millis,
            outcome_record_version: version,
        });
        let over_req = factory.build_fresh_case(FreshCaseRequest {
            input_form: lock_form,
            chain_id: lock_chain,
            payment_asset_id: admitted_asset.clone(),
            amount: params.min_payment_amount,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: decl.max_lock_expiry_window_seconds.saturating_add(1),
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params: lock_plan,
            },
            over_req.payload,
            PaymentConsumerContractCheckKind::ExpiryWindowOutOfBounds,
            lock_form,
            true,
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    // 4. AmountOutOfBounds
    if params.min_payment_amount.minor_units() > MIN_PAYMENT_AMOUNT_MINOR_UNITS
        && let Ok(below_min) =
            CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams {
                minor_units: params.min_payment_amount.minor_units().saturating_sub(1),
            })
    {
        let below_case = factory.build_fresh_case(FreshCaseRequest {
            input_form: anchor_form,
            chain_id: chain_id.clone(),
            payment_asset_id: admitted_asset.clone(),
            amount: below_min,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params: base_plan.clone(),
            },
            below_case.payload,
            PaymentConsumerContractCheckKind::AmountOutOfBounds,
            anchor_form,
            false,
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    if let Some(above_max_units) = params.max_payment_amount.minor_units().checked_add(1)
        && let Ok(above_max) =
            CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams {
                minor_units: above_max_units,
            })
    {
        let above_case = factory.build_fresh_case(FreshCaseRequest {
            input_form: anchor_form,
            chain_id: chain_id.clone(),
            payment_asset_id: admitted_asset.clone(),
            amount: above_max,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params: base_plan.clone(),
            },
            above_case.payload,
            PaymentConsumerContractCheckKind::AmountOutOfBounds,
            anchor_form,
            false,
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    // 5. CallDeadlineOutOfBounds
    for bad_deadline in [
        MIN_CALL_DEADLINE_MILLIS.saturating_sub(1),
        decl.max_call_deadline_millis.saturating_add(1),
    ] {
        let mut bad_deadline_plan = base_plan.clone();
        bad_deadline_plan.call_deadline_millis = bad_deadline;
        let case = factory.build_fresh_case(FreshCaseRequest {
            input_form: anchor_form,
            chain_id: chain_id.clone(),
            payment_asset_id: admitted_asset.clone(),
            amount: params.min_payment_amount,
            outcome_record_version: version,
            lock_id: None,
            entitlement_id: None,
            expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            funding_mode: PaymentFundingMode::BuyerSelfFunded,
            observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
        });
        assert_refused_with_recovery(
            deps,
            PaymentCallParams {
                identifier: decl.member_id,
                plan_params: bad_deadline_plan,
            },
            case.payload,
            PaymentConsumerContractCheckKind::CallDeadlineOutOfBounds,
            anchor_form,
            false,
        )
        .await?;
        verified = verified.saturating_add(1);
    }

    Ok(verified)
}
