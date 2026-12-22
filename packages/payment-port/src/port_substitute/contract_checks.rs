//! Behavioral port-contract checks (`BaselineProducerAndConsumer`, `InsufficientBalanceAndFunding`, and `DeliveryGatedReleaseAndReplay`) for [`super::contract_runner`].

use crate::call::{
    PaymentCallParams, PaymentConsumerContractParams, PaymentConsumerContractReport,
    PaymentProducerContractParams, PaymentProducerContractReport, call_payment,
    run_payment_consumer_contract, run_payment_producer_contract,
};
use crate::declaration::{
    MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentOperationKind, PaymentSettlementOutput,
};

use super::contract_helpers::{
    BASELINE_MAX_INITIAL_UNIX_SECONDS, ContractFixtureGen, GENEROUS_BUYER_BALANCE, account_key,
    admit_subject_form, build_plan_for_form, call_deps_for_subject, entitlement_for_form,
    expect_fresh_value_refusal, prepare_subject, principal_for_form, select_anchor_forms,
};
use super::contract_payloads::{
    LockPayloadSpec, ReleasePayloadSpec, make_lock_payload, make_release_payload,
};
use super::interface::{
    ConfigurePortContractBalanceParams, ConfigurePortContractBalancePayload,
    PaymentPortContractCheck, PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams,
    PaymentPortContractViolation, QueryPortContractBalanceParams, QueryPortContractBalancePayload,
};

pub(super) async fn check_baseline_producer_and_consumer(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
) -> Result<
    (
        crate::declaration::PaymentIdentifier,
        PaymentProducerContractReport,
        PaymentConsumerContractReport,
    ),
    PaymentPortContractViolation,
> {
    let check = PaymentPortContractCheck::BaselineProducerAndConsumer;
    let baseline_ts = params
        .initial_unix_seconds
        .min(BASELINE_MAX_INITIAL_UNIX_SECONDS);

    let prod_subject = prepare_subject(deps, check, baseline_ts, GENEROUS_BUYER_BALANCE)?;
    let member_id = prod_subject.declaration.member_id;
    let producer_report = run_payment_producer_contract(PaymentProducerContractParams {
        declaration: prod_subject.declaration,
        member: prod_subject.port,
        min_payment_amount: prod_subject.min_payment_amount,
        max_payment_amount: prod_subject.max_payment_amount,
        chain_ids_by_namespace: prod_subject.chain_ids_by_namespace,
        sample_seed: params.sample_seed,
    })
    .await
    .map_err(|v| PaymentPortContractViolation::BaselineContract(Box::new(v)))?;

    let cons_subject = prepare_subject(deps, check, baseline_ts, GENEROUS_BUYER_BALANCE)?;
    let consumer_report = run_payment_consumer_contract(PaymentConsumerContractParams {
        declaration: cons_subject.declaration,
        member: cons_subject.port,
        min_payment_amount: cons_subject.min_payment_amount,
        max_payment_amount: cons_subject.max_payment_amount,
        chain_ids_by_namespace: cons_subject.chain_ids_by_namespace,
        sample_seed: params.sample_seed,
    })
    .await
    .map_err(|v| PaymentPortContractViolation::BaselineContract(Box::new(v)))?;

    Ok((member_id, producer_report, consumer_report))
}

pub(super) async fn check_insufficient_balance_and_funding(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
    fixtures: &mut ContractFixtureGen,
) -> Result<(), PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::InsufficientBalanceAndFunding;
    let subject = prepare_subject(deps, check, params.initial_unix_seconds, 0)?;
    let anchor = select_anchor_forms(&subject, check)?;
    let call_deps = call_deps_for_subject(&subject);
    let amount = subject.min_payment_amount;
    let plan = build_plan_for_form(
        &subject.declaration,
        anchor.lock_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );
    admit_subject_form(&subject, &plan, anchor.lock_form, amount, check)?;

    let buyer = principal_for_form(anchor.lock_form.principal_form(), 0x11);
    let seller = principal_for_form(anchor.lock_form.principal_form(), 0x22);
    let ent = entitlement_for_form(anchor.lock_form.entitlement_form(), 0x33);
    let buyer_key = account_key(buyer.clone(), anchor.asset_key);
    let short_balance = amount.minor_units().saturating_sub(1);

    let _ = subject
        .driver
        .configure_buyer_balance(
            ConfigurePortContractBalanceParams {
                account_key: buyer_key.clone(),
                minor_units: short_balance,
            },
            ConfigurePortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;

    let lock_id = fixtures.next_lock_id();
    let unfunded_payload = make_lock_payload(
        LockPayloadSpec {
            input_form: anchor.lock_form,
            lock_id,
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: ent.clone(),
            created_at: subject.current_unix_seconds,
            duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x61,
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: plan.clone(),
        },
        unfunded_payload,
        check,
        anchor.lock_form.signed_intent_form(),
    )
    .await?;

    let observed_after_refusal = subject
        .driver
        .query_account_balance(
            QueryPortContractBalanceParams {
                account_key: buyer_key.clone(),
            },
            QueryPortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;
    if observed_after_refusal != short_balance {
        return Err(PaymentPortContractViolation::BalanceInvariantMismatch {
            check,
            expected_minor_units: short_balance,
            actual_minor_units: observed_after_refusal,
        });
    }

    let funded_extra: u128 = 5_000;
    let funded_balance = amount.minor_units().saturating_add(funded_extra);
    let _ = subject
        .driver
        .configure_buyer_balance(
            ConfigurePortContractBalanceParams {
                account_key: buyer_key.clone(),
                minor_units: funded_balance,
            },
            ConfigurePortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;

    let funded_payload = make_lock_payload(
        LockPayloadSpec {
            input_form: anchor.lock_form,
            lock_id,
            asset: anchor.asset,
            amount,
            buyer,
            seller,
            entitlement: ent,
            created_at: subject.current_unix_seconds,
            duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x62,
        },
        fixtures,
    );
    let output = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: plan,
        },
        funded_payload,
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::CreateLock,
        source: Box::new(e),
    })?;
    if !matches!(output, PaymentSettlementOutput::Locked(_)) {
        return Err(PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: PaymentOperationKind::CreateLock,
        });
    }
    let observed_after_lock = subject
        .driver
        .query_account_balance(
            QueryPortContractBalanceParams {
                account_key: buyer_key,
            },
            QueryPortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;
    if observed_after_lock != funded_extra {
        return Err(PaymentPortContractViolation::BalanceInvariantMismatch {
            check,
            expected_minor_units: funded_extra,
            actual_minor_units: observed_after_lock,
        });
    }
    Ok(())
}

pub(super) async fn check_delivery_gated_release_and_replay(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
    fixtures: &mut ContractFixtureGen,
) -> Result<(), PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::DeliveryGatedReleaseAndReplay;
    let subject = prepare_subject(
        deps,
        check,
        params.initial_unix_seconds,
        GENEROUS_BUYER_BALANCE,
    )?;
    let anchor = select_anchor_forms(&subject, check)?;
    let call_deps = call_deps_for_subject(&subject);
    let amount = subject.min_payment_amount;
    let lock_plan = build_plan_for_form(
        &subject.declaration,
        anchor.lock_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );
    let release_plan = build_plan_for_form(
        &subject.declaration,
        anchor.release_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );

    let buyer = principal_for_form(anchor.lock_form.principal_form(), 0x11);
    let seller = principal_for_form(anchor.lock_form.principal_form(), 0x22);
    let ent = entitlement_for_form(anchor.lock_form.entitlement_form(), 0x33);
    let wrong_ent = entitlement_for_form(anchor.lock_form.entitlement_form(), 0x44);
    let seller_key = account_key(seller.clone(), anchor.asset_key);
    let _ = subject
        .driver
        .configure_buyer_balance(
            ConfigurePortContractBalanceParams {
                account_key: seller_key.clone(),
                minor_units: 100,
            },
            ConfigurePortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;

    let l1 = fixtures.next_lock_id();
    let l2 = fixtures.next_lock_id();
    let lock1_nonce = fixtures.next_seq();
    for (lid, nonce_opt) in [(l1, Some(lock1_nonce)), (l2, None)] {
        let p = make_lock_payload(
            LockPayloadSpec {
                input_form: anchor.lock_form,
                lock_id: lid,
                asset: anchor.asset.clone(),
                amount,
                buyer: buyer.clone(),
                seller: seller.clone(),
                entitlement: ent.clone(),
                created_at: subject.current_unix_seconds,
                duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
                chain_id: anchor.chain_id.chain_id(),
                context: fixtures.next_context(1, subject.current_unix_seconds),
                nonce_override: nonce_opt,
                sig_fill: 0x61,
            },
            fixtures,
        );
        let _ = call_payment(
            &call_deps,
            PaymentCallParams {
                identifier: subject.declaration.member_id,
                plan_params: lock_plan.clone(),
            },
            p,
        )
        .await
        .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
            check,
            operation_kind: PaymentOperationKind::CreateLock,
            source: Box::new(e),
        })?;
    }

    // Malformed delivery proof -> ValueRefusal + recovery
    let bad_proof_payload = make_release_payload(
        ReleasePayloadSpec {
            input_form: anchor.release_form,
            lock_id: l1,
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: ent.clone(),
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x62,
            corrupt_proof: true,
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: release_plan.clone(),
        },
        bad_proof_payload,
        check,
        anchor.release_form.signed_intent_form(),
    )
    .await?;

    // Cross-entitlement release -> ValueRefusal + recovery
    let cross_ent_payload = make_release_payload(
        ReleasePayloadSpec {
            input_form: anchor.release_form,
            lock_id: l1,
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: wrong_ent,
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x63,
            corrupt_proof: false,
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: release_plan.clone(),
        },
        cross_ent_payload,
        check,
        anchor.release_form.signed_intent_form(),
    )
    .await?;

    // Valid release -> seller credited
    let valid_release = make_release_payload(
        ReleasePayloadSpec {
            input_form: anchor.release_form,
            lock_id: l1,
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: ent.clone(),
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x64,
            corrupt_proof: false,
        },
        fixtures,
    );
    let rel_out = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: release_plan.clone(),
        },
        valid_release,
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::ReleaseOnDelivery,
        source: Box::new(e),
    })?;
    if !matches!(rel_out, PaymentSettlementOutput::Released(_)) {
        return Err(PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: PaymentOperationKind::ReleaseOnDelivery,
        });
    }
    let seller_after = subject
        .driver
        .query_account_balance(
            QueryPortContractBalanceParams {
                account_key: seller_key,
            },
            QueryPortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;
    let expected_seller = 100_u128.saturating_add(amount.minor_units());
    if seller_after != expected_seller {
        return Err(PaymentPortContractViolation::BalanceInvariantMismatch {
            check,
            expected_minor_units: expected_seller,
            actual_minor_units: seller_after,
        });
    }

    // Replayed intent nonce with distinct signature bytes -> ValueRefusal + recovery
    let replay_nonce_payload = make_lock_payload(
        LockPayloadSpec {
            input_form: anchor.lock_form,
            lock_id: fixtures.next_lock_id(),
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: ent.clone(),
            created_at: subject.current_unix_seconds,
            duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: Some(lock1_nonce),
            sig_fill: 0x79,
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: lock_plan,
        },
        replay_nonce_payload,
        check,
        anchor.lock_form.signed_intent_form(),
    )
    .await?;

    // Replayed delivery interval on L2 -> ValueRefusal + recovery
    let replay_iv_payload = make_release_payload(
        ReleasePayloadSpec {
            input_form: anchor.release_form,
            lock_id: l2,
            asset: anchor.asset,
            amount,
            buyer,
            seller,
            entitlement: ent,
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x65,
            corrupt_proof: false,
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: release_plan,
        },
        replay_iv_payload,
        check,
        anchor.release_form.signed_intent_form(),
    )
    .await?;

    Ok(())
}
