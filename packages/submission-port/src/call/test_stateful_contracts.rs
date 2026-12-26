//! Unit tests proving `@v2` stateful-port-safe valid-sample alignment across [`run_submission_producer_contract`] and [`run_submission_consumer_contract`] (`LC-13@v3`, `LC07@v3`, `RO-01@v3`, `RO-02@v2`, `XA-11@v2`, `X33@v3`).

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    build_submission_member_declaration, build_submission_plan_parameters,
};
use crate::error::SubmissionDisposition;
use crate::port::ISubmissionPort;

use super::test_harness::poll_ready;
use super::test_stateful_harness::StatefulTestSubmissionAdapter;
use super::{
    SubmissionCallDepsOverrides, SubmissionConsumerContractDepsOverrides,
    SubmissionConsumerContractParamsOverrides, SubmissionConsumerContractPayloadOverrides,
    SubmissionConsumerRegressionCaseOverrides, SubmissionContractCheckKind,
    SubmissionContractError, SubmissionProducerContractDepsOverrides,
    SubmissionProducerContractParamsOverrides, SubmissionProducerContractPayloadOverrides,
    SubmissionProducerRegressionCaseOverrides, build_submission_call_deps,
    build_submission_consumer_contract_deps, build_submission_consumer_contract_params,
    build_submission_consumer_contract_payload, build_submission_consumer_regression_case,
    build_submission_producer_contract_deps, build_submission_producer_contract_params,
    build_submission_producer_contract_payload, build_submission_producer_regression_case,
    run_submission_consumer_contract, run_submission_producer_contract,
};

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-PRODUCER-CONTRACT-PASSED@v2, BRANCH-CONSUMER-CONTRACT-PASSED@v2
/// Contract: run_submission_producer_contract and run_submission_consumer_contract execute sequentially against the same stateful dual-chain Sponsored Paymaster adapter with identical seeds without replay collision, expired timestamp, quota insufficiency, or acting_identity overlap.
/// Arrange: a dual-chain (Eip155 + ChainPq) Sponsored Paymaster declaration covering all three QuotaAllowance forms wired to one StatefulTestSubmissionAdapter enforcing X33@v3 replay rejection, monotonic IntentNonce floors, unexpired timestamps in 4_102_444_800..=253_402_300_799, plan-aligned sponsorship ceilings, and checked cumulative QuotaAllowance grantee-spend debits.
/// Act: execute run_submission_producer_contract (with two regressions) followed by run_submission_consumer_contract (with one malformed regression) on the same adapter instance using identical seed 77.
/// Assert: both runners return Ok, producer and consumer acting_identity sets are disjoint and cover both EvmBytes20 and ProtocolBytes64, producer nonces form 1..=N consecutively, consumer nonces strictly increase starting at 1, and sponsorship, quota, and malformed-sibling checks all ran.
#[test]
fn stateful_dual_chain_sponsored_port_passes_producer_and_consumer_sequentially_with_same_seed() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            accepted_chain_namespaces: Some(BTreeSet::from([
                Caip2ChainNamespace::Eip155,
                Caip2ChainNamespace::ChainPq,
            ])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::from(QuotaAllowanceFormDescriptor::ALL)),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::ZeroPricedFreePath,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
            supported_operations: Some(BTreeSet::from([
                SubmissionOperationKind::SubmitIntent,
                SubmissionOperationKind::QueryReceipt,
            ])),
            supported_confirmation_tiers: Some(BTreeSet::from([
                protocol_products::deployment_identity::SettlementTierIdentifier::Soft,
            ])),
            ..Default::default()
        },
    );
    let adapter = StatefulTestSubmissionAdapter::new(decl.clone(), false);
    let port: &dyn ISubmissionPort = &adapter;
    let call_deps = build_submission_call_deps(
        BTreeMap::from([(decl.identifier(), port)]),
        SubmissionCallDepsOverrides,
    );
    let prod_deps = build_submission_producer_contract_deps(
        &decl,
        &call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let cons_deps = build_submission_consumer_contract_deps(
        &decl,
        &call_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let sponsored_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: Some(Some(
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            )),
            quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions)),
            ..Default::default()
        });
    let prod_payload =
        build_submission_producer_contract_payload(SubmissionProducerContractPayloadOverrides {
            regression_cases: Some(vec![
                build_submission_producer_regression_case(
                    SubmissionProducerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::ValidSubmitFresh),
                        plan_params: Some(sponsored_plan.clone()),
                        intent_action: Some(IntentActionKind::Grant),
                        sample_seed: Some(77),
                    },
                ),
                build_submission_producer_regression_case(
                    SubmissionProducerRegressionCaseOverrides {
                        check: Some(SubmissionContractCheckKind::ValidSubmitResume),
                        plan_params: Some(sponsored_plan.clone()),
                        intent_action: Some(IntentActionKind::Grant),
                        sample_seed: Some(77),
                    },
                ),
            ]),
            ..Default::default()
        });
    let cons_payload =
        build_submission_consumer_contract_payload(SubmissionConsumerContractPayloadOverrides {
            regression_cases: Some(vec![build_submission_consumer_regression_case(
                SubmissionConsumerRegressionCaseOverrides {
                    check: Some(SubmissionContractCheckKind::MalformedTlsProfile),
                    plan_params: Some(sponsored_plan),
                    intent_action: Some(IntentActionKind::Grant),
                    sample_seed: Some(77),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    // Act
    let prod_ok = poll_ready(run_submission_producer_contract(
        &prod_deps,
        build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(77),
        }),
        prod_payload,
    ))
    .expect("stateful Sponsored producer contract must pass");
    let (prod_ids, prod_nonces) = adapter.snapshot_identities_and_reset_nonces();

    let cons_ok = poll_ready(run_submission_consumer_contract(
        &cons_deps,
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(77),
        }),
        cons_payload,
    ))
    .expect("stateful Sponsored consumer contract must pass");
    let (all_ids, cons_nonces) = adapter.snapshot_identities_and_reset_nonces();
    let cons_only_ids: BTreeSet<PrincipalId> = all_ids.difference(&prod_ids).cloned().collect();
    let (malformed_checks, sponsor_checks, quota_checks) = adapter.stats();

    // Assert
    assert_eq!(prod_ok.regressions_replayed, 2);
    assert!(prod_ok.combinations_verified > 0);
    assert_eq!(cons_ok.regressions_replayed, 1);
    assert!(cons_ok.malformed_cases_verified > 0);
    assert!(!prod_ids.is_empty());
    assert!(!cons_only_ids.is_empty());
    assert!(prod_ids.is_disjoint(&cons_only_ids));
    assert_eq!(
        prod_ids.len().saturating_add(cons_only_ids.len()),
        all_ids.len()
    );
    assert!(
        all_ids
            .iter()
            .any(|p| p.form_descriptor() == PrincipalIdFormDescriptor::EvmBytes20)
    );
    assert!(
        all_ids
            .iter()
            .any(|p| p.form_descriptor() == PrincipalIdFormDescriptor::ProtocolBytes64)
    );
    let expected_prod_nonces: Vec<u64> =
        (1_u64..=u64::try_from(prod_nonces.len()).unwrap_or(0)).collect();
    assert_eq!(prod_nonces, expected_prod_nonces);
    assert_eq!(cons_nonces.first().copied(), Some(1));
    assert!(cons_nonces.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(malformed_checks > 0);
    assert!(sponsor_checks > 0);
    assert!(quota_checks > 0);
} // stateful_dual_chain_sponsored_port_passes_producer_and_consumer_sequentially_with_same_seed

/// Covers: LC-13@v3, LC07@v3, RO-01@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-CONSUMER-MALFORMED-REFUSAL-OR-RECOVERY-FAILED@v2, BRANCH-CONSUMER-CONTRACT-PASSED@v2
/// Contract: Stateful adapters validating non-malformed sibling slots reject strictly on the targeted malformed slot with ValueRefusal, and returning PreEffectFailure instead triggers MalformedInputWrongDisposition.
/// Arrange: a compact Sponsored Paymaster declaration paired with a passing StatefulTestSubmissionAdapter and a fault-injected StatefulTestSubmissionAdapter returning PreEffectFailure on malformed checks.
/// Act: execute run_submission_consumer_contract against both adapters.
/// Assert: the conforming stateful adapter returns Ok with positive malformed_sibling_checks_passed, while the PreEffectFailure-injecting adapter fails closed with MalformedInputWrongDisposition { MalformedSignedIntent, PreEffectFailure }.
#[test]
fn stateful_malformed_sibling_slots_stay_unexpired_distinct_and_plan_sufficient() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            accepted_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::from([
                QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::ZeroPricedFreePath,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
            supported_operations: Some(BTreeSet::from([SubmissionOperationKind::SubmitIntent])),
            supported_confirmation_tiers: Some(BTreeSet::from([
                protocol_products::deployment_identity::SettlementTierIdentifier::Soft,
            ])),
            ..Default::default()
        },
    );
    let ok_adapter = StatefulTestSubmissionAdapter::new(decl.clone(), false);
    let ok_port: &dyn ISubmissionPort = &ok_adapter;
    let ok_call_deps = build_submission_call_deps(
        BTreeMap::from([(decl.identifier(), ok_port)]),
        SubmissionCallDepsOverrides,
    );
    let ok_deps = build_submission_consumer_contract_deps(
        &decl,
        &ok_call_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let bad_adapter = StatefulTestSubmissionAdapter::new(decl.clone(), true);
    let bad_port: &dyn ISubmissionPort = &bad_adapter;
    let bad_call_deps = build_submission_call_deps(
        BTreeMap::from([(decl.identifier(), bad_port)]),
        SubmissionCallDepsOverrides,
    );
    let bad_deps = build_submission_consumer_contract_deps(
        &decl,
        &bad_call_deps,
        SubmissionConsumerContractDepsOverrides,
    );
    let params =
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(91),
        });
    let payload = build_submission_consumer_contract_payload(Default::default());

    // Act
    let ok_res = poll_ready(run_submission_consumer_contract(
        &ok_deps,
        params,
        payload.clone(),
    ));
    let bad_res = poll_ready(run_submission_consumer_contract(&bad_deps, params, payload));
    let (malformed_sibling_checks, _, _) = ok_adapter.stats();

    // Assert
    let report = ok_res.expect("stateful malformed sibling check suite must pass");
    assert!(report.malformed_cases_verified >= 4);
    assert!(malformed_sibling_checks >= 4);
    assert_eq!(
        bad_res,
        Err(SubmissionContractError::MalformedInputWrongDisposition {
            check: SubmissionContractCheckKind::MalformedSignedIntent,
            actual_disposition: SubmissionDisposition::PreEffectFailure,
        })
    );
} // stateful_malformed_sibling_slots_stay_unexpired_distinct_and_plan_sufficient

/// Covers: LC-13@v3, RO-02@v2, XA-11@v2, X33@v3, BRANCH-PRODUCER-CONTRACT-PASSED@v2, BRANCH-CONSUMER-CONTRACT-PASSED@v2
/// Contract: run_submission_producer_contract and run_submission_consumer_contract execute sequentially against the same stateful dual-chain SelfFunded Compensable adapter with identical seeds, keeping acting_identity sets disjoint across EvmBytes20 and ProtocolBytes64 and IntentNonce strictly monotonic.
/// Arrange: a dual-chain SelfFunded Compensable declaration wired to one StatefulTestSubmissionAdapter enforcing replay rejection, monotonic nonces, and unexpired timestamps in 4_102_444_800..=253_402_300_799.
/// Act: execute run_submission_producer_contract then run_submission_consumer_contract on the same adapter with seed 123.
/// Assert: both runners return Ok, producer and consumer acting_identity sets are disjoint across both EvmBytes20 and ProtocolBytes64, producer nonces form 1..=N, and consumer nonces strictly increase from 1.
#[test]
fn stateful_dual_chain_self_funded_compensable_port_passes_sequential_runs() {
    // Arrange
    let decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            finality_mode: Some(SubmissionFinalityMode::Compensable),
            accepted_chain_namespaces: Some(BTreeSet::from([
                Caip2ChainNamespace::Eip155,
                Caip2ChainNamespace::ChainPq,
            ])),
            accepted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::EvmEip712,
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ])),
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::NonzeroPaidNative,
            ])),
            accepted_actions: Some(BTreeSet::from([IntentActionKind::Lock])),
            supported_confirmation_tiers: Some(BTreeSet::from([SettlementTierIdentifier::Soft])),
            ..Default::default()
        },
    );
    let adapter = StatefulTestSubmissionAdapter::new(decl.clone(), false);
    let port: &dyn ISubmissionPort = &adapter;
    let call_deps = build_submission_call_deps(
        BTreeMap::from([(decl.identifier(), port)]),
        SubmissionCallDepsOverrides,
    );
    let prod_deps = build_submission_producer_contract_deps(
        &decl,
        &call_deps,
        SubmissionProducerContractDepsOverrides,
    );
    let cons_deps = build_submission_consumer_contract_deps(
        &decl,
        &call_deps,
        SubmissionConsumerContractDepsOverrides,
    );

    // Act
    let prod_ok = poll_ready(run_submission_producer_contract(
        &prod_deps,
        build_submission_producer_contract_params(SubmissionProducerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(123),
        }),
        build_submission_producer_contract_payload(Default::default()),
    ))
    .expect("stateful SelfFunded producer contract must pass");
    let (prod_ids, prod_nonces) = adapter.snapshot_identities_and_reset_nonces();

    let cons_ok = poll_ready(run_submission_consumer_contract(
        &cons_deps,
        build_submission_consumer_contract_params(SubmissionConsumerContractParamsOverrides {
            proptest_cases: Some(1),
            seed: Some(123),
        }),
        build_submission_consumer_contract_payload(Default::default()),
    ))
    .expect("stateful SelfFunded consumer contract must pass");
    let (all_ids, cons_nonces) = adapter.snapshot_identities_and_reset_nonces();
    let cons_only_ids: BTreeSet<PrincipalId> = all_ids.difference(&prod_ids).cloned().collect();

    // Assert
    assert!(prod_ok.combinations_verified > 0);
    assert!(cons_ok.accepted_combinations_verified > 0);
    assert!(cons_ok.boundary_cases_verified > 0);
    assert!(cons_ok.malformed_cases_verified > 0);
    assert!(!prod_ids.is_empty());
    assert!(!cons_only_ids.is_empty());
    assert!(prod_ids.is_disjoint(&cons_only_ids));
    assert!(
        all_ids
            .iter()
            .any(|p| p.form_descriptor() == PrincipalIdFormDescriptor::EvmBytes20)
    );
    assert!(
        all_ids
            .iter()
            .any(|p| p.form_descriptor() == PrincipalIdFormDescriptor::ProtocolBytes64)
    );
    let expected_prod_nonces: Vec<u64> =
        (1_u64..=u64::try_from(prod_nonces.len()).unwrap_or(0)).collect();
    assert_eq!(prod_nonces, expected_prod_nonces);
    assert_eq!(cons_nonces.first().copied(), Some(1));
    assert!(cons_nonces.windows(2).all(|pair| pair[0] < pair[1]));
} // stateful_dual_chain_self_funded_compensable_port_passes_sequential_runs
