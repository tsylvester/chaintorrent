//! Lapsed-deadline refund, `FreezeCutover` policy, and unbound payment-asset refusal checks for [`super::contract_runner`].

use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_chain_pq_caip2_chain_id,
};

use crate::call::{PaymentCallParams, call_payment};
use crate::declaration::{
    ExpiryRefundTrigger, MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentInputFormDescriptor,
    PaymentOperationKind, PaymentSettlementOutput,
};

use super::contract_helpers::{
    ContractFixtureGen, GENEROUS_BUYER_BALANCE, account_key, build_plan_for_form,
    build_unbound_asset, call_deps_for_subject, entitlement_for_form, expect_fresh_value_refusal,
    prepare_subject, principal_for_form, select_anchor_forms,
};
use super::contract_payloads::{
    LockPayloadSpec, RefundPayloadSpec, ReleasePayloadSpec, make_lock_payload, make_refund_payload,
    make_release_payload,
};
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    ConfigurePortContractBalanceParams, ConfigurePortContractBalancePayload,
    PaymentPortContractCheck, PaymentPortContractRunnerDeps, PaymentPortContractRunnerParams,
    PaymentPortContractViolation, QueryPortContractBalanceParams, QueryPortContractBalancePayload,
};

pub(super) async fn check_lapsed_deadline_expiry_refund(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
    fixtures: &mut ContractFixtureGen,
) -> Result<(), PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::LapsedDeadlineExpiryRefund;
    let subject = prepare_subject(
        deps,
        check,
        params.initial_unix_seconds,
        GENEROUS_BUYER_BALANCE,
    )?;
    let anchor = select_anchor_forms(&subject, check)?;
    let call_deps = call_deps_for_subject(&subject);
    let amount = subject.min_payment_amount;
    let buyer = principal_for_form(anchor.lock_form.principal_form(), 0x11);
    let seller = principal_for_form(anchor.lock_form.principal_form(), 0x22);
    let ent = entitlement_for_form(anchor.lock_form.entitlement_form(), 0x33);
    let buyer_key = account_key(buyer.clone(), anchor.asset_key);
    let initial_buyer_bal = amount.minor_units().saturating_add(2_000);
    let _ = subject
        .driver
        .configure_buyer_balance(
            ConfigurePortContractBalanceParams {
                account_key: buyer_key.clone(),
                minor_units: initial_buyer_bal,
            },
            ConfigurePortContractBalancePayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;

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
    let refund_plan = build_plan_for_form(
        &subject.declaration,
        anchor.deadline_refund_form,
        anchor.chain_id.clone(),
        anchor.asset.clone(),
        anchor.version,
    );
    let lock_id = fixtures.next_lock_id();
    let _ = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: lock_plan,
        },
        make_lock_payload(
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
        ),
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::CreateLock,
        source: Box::new(e),
    })?;

    let premature = make_refund_payload(
        RefundPayloadSpec {
            input_form: anchor.deadline_refund_form,
            lock_id,
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: ent.clone(),
            trigger: ExpiryRefundTrigger::DeadlineLapsed,
            observed_at_unix_seconds: subject.current_unix_seconds.saturating_add(10),
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, subject.current_unix_seconds),
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: refund_plan.clone(),
        },
        premature,
        check,
        anchor.deadline_refund_form.signed_intent_form(),
    )
    .await?;

    let lapsed_ts = subject
        .driver
        .advance_settlement_clock(
            AdvancePortContractClockParams {
                delta_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            },
            AdvancePortContractClockPayload {},
        )
        .map_err(|e| PaymentPortContractViolation::DriverFailure {
            check,
            source: Box::new(e),
        })?;

    let post_lapse_release = make_release_payload(
        ReleasePayloadSpec {
            input_form: anchor.release_form,
            lock_id,
            asset: anchor.asset.clone(),
            amount,
            buyer: buyer.clone(),
            seller: seller.clone(),
            entitlement: ent.clone(),
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, lapsed_ts),
            nonce_override: None,
            sig_fill: 0x62,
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
        post_lapse_release,
        check,
        anchor.release_form.signed_intent_form(),
    )
    .await?;

    let lapsed_refund = make_refund_payload(
        RefundPayloadSpec {
            input_form: anchor.deadline_refund_form,
            lock_id,
            asset: anchor.asset,
            amount,
            buyer,
            seller,
            entitlement: ent,
            trigger: ExpiryRefundTrigger::DeadlineLapsed,
            observed_at_unix_seconds: lapsed_ts,
            chain_id: anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, lapsed_ts),
        },
        fixtures,
    );
    let out = call_payment(
        &call_deps,
        PaymentCallParams {
            identifier: subject.declaration.member_id,
            plan_params: refund_plan,
        },
        lapsed_refund,
    )
    .await
    .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
        check,
        operation_kind: PaymentOperationKind::RefundOnExpiry,
        source: Box::new(e),
    })?;
    if !matches!(out, PaymentSettlementOutput::Refunded(_)) {
        return Err(PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: PaymentOperationKind::RefundOnExpiry,
        });
    }
    let restored = subject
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
    if restored != initial_buyer_bal {
        return Err(PaymentPortContractViolation::BalanceInvariantMismatch {
            check,
            expected_minor_units: initial_buyer_bal,
            actual_minor_units: restored,
        });
    }
    Ok(())
}

pub(super) async fn check_freeze_cutover_and_unbound(
    deps: &PaymentPortContractRunnerDeps,
    params: &PaymentPortContractRunnerParams,
    fixtures: &mut ContractFixtureGen,
) -> Result<(), PaymentPortContractViolation> {
    let freeze_check = PaymentPortContractCheck::FreezeCutoverRefundPolicy;
    let freeze_subject = prepare_subject(
        deps,
        freeze_check,
        params.initial_unix_seconds,
        GENEROUS_BUYER_BALANCE,
    )?;
    let anchor = select_anchor_forms(&freeze_subject, freeze_check)?;
    let freeze_deps = call_deps_for_subject(&freeze_subject);
    let amount = freeze_subject.min_payment_amount;

    if let Some(freeze_form) = anchor.freeze_refund_form
        && let Some(eip155_chain) = freeze_subject
            .chain_ids_by_namespace
            .get(&Caip2ChainNamespace::Eip155)
            .cloned()
        && let Some(eip155_lock_form) = freeze_subject
            .declaration
            .accepted_input_forms
            .iter()
            .copied()
            .find(|f| {
                f.operation_kind() == PaymentOperationKind::CreateLock
                    && f.chain_namespace() == Caip2ChainNamespace::Eip155
            })
    {
        let buyer = principal_for_form(eip155_lock_form.principal_form(), 0x11);
        let seller = principal_for_form(eip155_lock_form.principal_form(), 0x22);
        let ent = entitlement_for_form(eip155_lock_form.entitlement_form(), 0x33);
        let lock_id = fixtures.next_lock_id();
        let lock_plan = build_plan_for_form(
            &freeze_subject.declaration,
            eip155_lock_form,
            eip155_chain.clone(),
            anchor.asset.clone(),
            anchor.version,
        );
        let _ = call_payment(
            &freeze_deps,
            PaymentCallParams {
                identifier: freeze_subject.declaration.member_id,
                plan_params: lock_plan,
            },
            make_lock_payload(
                LockPayloadSpec {
                    input_form: eip155_lock_form,
                    lock_id,
                    asset: anchor.asset.clone(),
                    amount,
                    buyer: buyer.clone(),
                    seller: seller.clone(),
                    entitlement: ent.clone(),
                    created_at: freeze_subject.current_unix_seconds,
                    duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
                    chain_id: eip155_chain.chain_id(),
                    context: fixtures.next_context(1, freeze_subject.current_unix_seconds),
                    nonce_override: None,
                    sig_fill: 0x61,
                },
                fixtures,
            ),
        )
        .await
        .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
            check: freeze_check,
            operation_kind: PaymentOperationKind::CreateLock,
            source: Box::new(e),
        })?;
        let freeze_plan = build_plan_for_form(
            &freeze_subject.declaration,
            freeze_form,
            eip155_chain.clone(),
            anchor.asset.clone(),
            anchor.version,
        );
        let out = call_payment(
            &freeze_deps,
            PaymentCallParams {
                identifier: freeze_subject.declaration.member_id,
                plan_params: freeze_plan,
            },
            make_refund_payload(
                RefundPayloadSpec {
                    input_form: freeze_form,
                    lock_id,
                    asset: anchor.asset.clone(),
                    amount,
                    buyer,
                    seller,
                    entitlement: ent,
                    trigger: ExpiryRefundTrigger::FreezeCutover,
                    observed_at_unix_seconds: freeze_subject.current_unix_seconds,
                    chain_id: eip155_chain.chain_id(),
                    context: fixtures.next_context(1, freeze_subject.current_unix_seconds),
                },
                fixtures,
            ),
        )
        .await
        .map_err(|e| PaymentPortContractViolation::UnexpectedPaymentError {
            check: freeze_check,
            operation_kind: PaymentOperationKind::RefundOnExpiry,
            source: Box::new(e),
        })?;
        if !matches!(out, PaymentSettlementOutput::Refunded(_)) {
            return Err(PaymentPortContractViolation::StateInvariantMismatch {
                check: freeze_check,
                operation_kind: PaymentOperationKind::RefundOnExpiry,
            });
        }
    }

    let pq_chain = freeze_subject
        .chain_ids_by_namespace
        .get(&Caip2ChainNamespace::ChainPq)
        .cloned()
        .unwrap_or_else(|| {
            build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
                .into_caip2_chain_id()
        });
    let invalid_pq_freeze_form = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: freeze_subject.declaration.member_id,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: freeze_subject
            .declaration
            .member_id
            .expected_payment_asset_form(),
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: anchor.deadline_refund_form.minimum_settlement_tier(),
    };
    let pq_freeze_plan = build_plan_for_form(
        &freeze_subject.declaration,
        invalid_pq_freeze_form,
        pq_chain.clone(),
        anchor.asset.clone(),
        anchor.version,
    );
    let pq_freeze_payload = make_refund_payload(
        RefundPayloadSpec {
            input_form: invalid_pq_freeze_form,
            lock_id: fixtures.next_lock_id(),
            asset: anchor.asset,
            amount,
            buyer: principal_for_form(PrincipalIdFormDescriptor::ProtocolBytes64, 0x11),
            seller: principal_for_form(PrincipalIdFormDescriptor::ProtocolBytes64, 0x22),
            entitlement: entitlement_for_form(EntitlementIdFormDescriptor::ProtocolBytes64, 0x33),
            trigger: ExpiryRefundTrigger::FreezeCutover,
            observed_at_unix_seconds: freeze_subject.current_unix_seconds,
            chain_id: pq_chain.chain_id(),
            context: fixtures.next_context(1, freeze_subject.current_unix_seconds),
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &freeze_deps,
        PaymentCallParams {
            identifier: freeze_subject.declaration.member_id,
            plan_params: pq_freeze_plan,
        },
        pq_freeze_payload,
        freeze_check,
        SignedIntentFormDescriptor::PqNativeMlDsa87,
    )
    .await?;

    let unbound_check = PaymentPortContractCheck::UnboundPaymentAssetRefusal;
    let unbound_subject = prepare_subject(
        deps,
        unbound_check,
        params.initial_unix_seconds,
        GENEROUS_BUYER_BALANCE,
    )?;
    let u_anchor = select_anchor_forms(&unbound_subject, unbound_check)?;
    let u_deps = call_deps_for_subject(&unbound_subject);
    let unbound_asset = build_unbound_asset(&unbound_subject.declaration);
    let unbound_plan = build_plan_for_form(
        &unbound_subject.declaration,
        u_anchor.lock_form,
        u_anchor.chain_id.clone(),
        unbound_asset.clone(),
        u_anchor.version,
    );
    let unbound_payload = make_lock_payload(
        LockPayloadSpec {
            input_form: u_anchor.lock_form,
            lock_id: fixtures.next_lock_id(),
            asset: unbound_asset,
            amount: unbound_subject.min_payment_amount,
            buyer: principal_for_form(u_anchor.lock_form.principal_form(), 0x11),
            seller: principal_for_form(u_anchor.lock_form.principal_form(), 0x22),
            entitlement: entitlement_for_form(u_anchor.lock_form.entitlement_form(), 0x33),
            created_at: unbound_subject.current_unix_seconds,
            duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            chain_id: u_anchor.chain_id.chain_id(),
            context: fixtures.next_context(1, unbound_subject.current_unix_seconds),
            nonce_override: None,
            sig_fill: 0x61,
        },
        fixtures,
    );
    expect_fresh_value_refusal(
        &u_deps,
        PaymentCallParams {
            identifier: unbound_subject.declaration.member_id,
            plan_params: unbound_plan,
        },
        unbound_payload,
        unbound_check,
        u_anchor.lock_form.signed_intent_form(),
    )
    .await
}
