//! Seeded malformed accepted-form `ValueRefusal` and single-use recovery checks for [`super::contract_consumer`].

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::delivery_statements::{
    arb_malformed_delivery_proof_product, arb_malformed_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, arb_malformed_deployment_id, arb_malformed_entitlement_id,
    arb_malformed_interval_index, arb_malformed_principal_id, build_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, arb_malformed_signed_intent_product,
};

use crate::declaration::{
    MIN_LOCK_EXPIRY_WINDOW_SECONDS, PaymentCallEnvelope, PaymentCallPayload, PaymentFreshInput,
    PaymentFundingMode, PaymentInputFormDescriptor,
};

use super::contract_case_factory::{
    CONTRACT_BASE_TIMESTAMP_SECONDS, ContractCaseFactory, FreshCaseRequest,
};
use super::contract_consumer_checks::assert_refused_with_recovery;
use super::contract_fixtures::{PlanSpec, build_plan_params_from_spec};
use super::interface::{PaymentCallDeps, PaymentCallParams};
use super::interface_contract::{
    PaymentConsumerContractCheckKind, PaymentConsumerContractParams, PaymentContractViolation,
};

fn seeded_test_runner(sample_seed: u64) -> TestRunner {
    let mut seed_bytes = [0_u8; 32];
    let le = sample_seed.to_le_bytes();
    for chunk in seed_bytes.as_chunks_mut::<8>().0 {
        *chunk = le;
    }
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(Config::default(), rng)
}

fn sample_strategy<S: Strategy>(
    runner: &mut TestRunner,
    strategy: S,
    fallback: impl FnOnce() -> S::Value,
) -> S::Value {
    match strategy.new_tree(runner) {
        Ok(tree) => tree.current(),
        Err(_) => fallback(),
    }
}

pub(super) async fn run_malformed_accepted_checks(
    deps: &PaymentCallDeps,
    params: &PaymentConsumerContractParams,
    factory: &mut ContractCaseFactory,
) -> Result<usize, PaymentContractViolation> {
    let decl = &params.declaration;
    let Some(admitted_asset) = decl.admitted_payment_assets.values().next() else {
        return Ok(0);
    };
    let Some(&version) = decl.supported_outcome_record_versions.iter().next() else {
        return Ok(0);
    };
    let mut runner = seeded_test_runner(params.sample_seed);
    let mut verified: usize = 0;

    for &input_form in &decl.accepted_input_forms {
        let ns = input_form.chain_namespace();
        let Some(chain_id) = params.chain_ids_by_namespace.get(&ns).cloned() else {
            return Err(PaymentContractViolation::MissingChainIdForNamespace {
                chain_namespace: ns,
            });
        };
        let plan_params = build_plan_params_from_spec(&PlanSpec {
            declaration: decl,
            input_form,
            chain_id: chain_id.clone(),
            payment_asset_id: admitted_asset.clone(),
            max_lock_expiry_window_seconds: decl.max_lock_expiry_window_seconds,
            call_deadline_millis: decl.max_call_deadline_millis,
            outcome_record_version: version,
        });
        let call_params = PaymentCallParams {
            identifier: decl.member_id,
            plan_params,
        };

        let mut malformed_payloads: Vec<PaymentCallPayload> = Vec::new();
        let make_base = |f: &mut ContractCaseFactory| {
            f.build_fresh_case(FreshCaseRequest {
                input_form,
                chain_id: chain_id.clone(),
                payment_asset_id: admitted_asset.clone(),
                amount: params.min_payment_amount,
                outcome_record_version: version,
                lock_id: None,
                entitlement_id: None,
                expiry_duration_seconds: MIN_LOCK_EXPIRY_WINDOW_SECONDS,
                funding_mode: PaymentFundingMode::BuyerSelfFunded,
                observed_at_unix_seconds: CONTRACT_BASE_TIMESTAMP_SECONDS,
            })
            .payload
        };

        let mut p_buyer = make_base(factory);
        let bad_buyer = sample_strategy(
            &mut runner,
            arb_malformed_principal_id(input_form.principal_form()),
            || ContractCaseFactory::build_principal(input_form.principal_form(), 0x11),
        );
        if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_buyer.envelope {
            match &mut **fresh {
                PaymentFreshInput::Lock(r) => r.buyer_principal = bad_buyer,
                PaymentFreshInput::Release(r) => r.buyer_principal = bad_buyer,
                PaymentFreshInput::Refund(r) => r.buyer_principal = bad_buyer,
            }
        }
        malformed_payloads.push(p_buyer);

        let mut p_seller = make_base(factory);
        let bad_seller = sample_strategy(
            &mut runner,
            arb_malformed_principal_id(input_form.principal_form()),
            || ContractCaseFactory::build_principal(input_form.principal_form(), 0x22),
        );
        if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_seller.envelope {
            match &mut **fresh {
                PaymentFreshInput::Lock(r) => r.seller_principal = bad_seller,
                PaymentFreshInput::Release(r) => r.seller_principal = bad_seller,
                PaymentFreshInput::Refund(r) => r.seller_principal = bad_seller,
            }
        }
        malformed_payloads.push(p_seller);

        let mut p_ent = make_base(factory);
        let bad_ent = sample_strategy(
            &mut runner,
            arb_malformed_entitlement_id(input_form.entitlement_form()),
            || ContractCaseFactory::build_entitlement(input_form.entitlement_form(), 0x33),
        );
        if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_ent.envelope {
            match &mut **fresh {
                PaymentFreshInput::Lock(r) => r.entitlement_id = bad_ent,
                PaymentFreshInput::Release(r) => r.entitlement_id = bad_ent,
                PaymentFreshInput::Refund(r) => r.entitlement_id = bad_ent,
            }
        }
        malformed_payloads.push(p_ent);

        let mut p_intent = make_base(factory);
        let bad_intent = sample_strategy(
            &mut runner,
            arb_malformed_signed_intent_product(input_form.signed_intent_form()),
            || {
                factory.build_signed_intent(
                    input_form.signed_intent_form(),
                    chain_id.chain_id(),
                    IntentActionKind::Lock,
                )
            },
        );
        if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_intent.envelope {
            match &mut **fresh {
                PaymentFreshInput::Lock(r) => r.buyer_signed_intent = bad_intent,
                PaymentFreshInput::Release(r) => r.release_signed_intent = bad_intent,
                PaymentFreshInput::Refund(r) => r.refund_signed_intent = bad_intent,
            }
        }
        malformed_payloads.push(p_intent);

        match input_form {
            PaymentInputFormDescriptor::LockCreation { .. } => {
                let mut p_dep = make_base(factory);
                let bad_dep = sample_strategy(
                    &mut runner,
                    arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
                    || build_deployment_id(Default::default()),
                );
                if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_dep.envelope
                    && let PaymentFreshInput::Lock(r) = &mut **fresh
                {
                    r.deployment_id = bad_dep;
                }
                malformed_payloads.push(p_dep);
            }
            PaymentInputFormDescriptor::DeliveryRelease {
                delivery_statement_form,
                delivery_proof_form,
                ..
            } => {
                let mut p_iv = make_base(factory);
                if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_iv.envelope
                    && let PaymentFreshInput::Release(r) = &mut **fresh
                {
                    let bad_iv = sample_strategy(
                        &mut runner,
                        arb_malformed_interval_index(r.old_interval.form_descriptor()),
                        || r.old_interval.clone(),
                    );
                    r.old_interval = bad_iv;
                }
                malformed_payloads.push(p_iv);

                let mut p_stmt = make_base(factory);
                if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_stmt.envelope
                    && let PaymentFreshInput::Release(r) = &mut **fresh
                {
                    let bad_stmt = sample_strategy(
                        &mut runner,
                        arb_malformed_delivery_statement_product(delivery_statement_form),
                        || r.delivery_statement.clone(),
                    );
                    r.delivery_statement = bad_stmt;
                }
                malformed_payloads.push(p_stmt);

                let mut p_proof = make_base(factory);
                if let PaymentCallEnvelope::Fresh(ref mut fresh) = p_proof.envelope
                    && let PaymentFreshInput::Release(r) = &mut **fresh
                {
                    let bad_proof = sample_strategy(
                        &mut runner,
                        arb_malformed_delivery_proof_product(delivery_proof_form),
                        || r.delivery_proof.clone(),
                    );
                    r.delivery_proof = bad_proof;
                }
                malformed_payloads.push(p_proof);
            }
            PaymentInputFormDescriptor::ExpiryRefund { .. } => {}
        }

        for bad_payload in malformed_payloads {
            assert_refused_with_recovery(
                deps,
                call_params.clone(),
                bad_payload,
                PaymentConsumerContractCheckKind::MalformedAcceptedInput,
                input_form,
                true,
            )
            .await?;
            verified = verified.saturating_add(1);
        }
    }

    Ok(verified)
}
