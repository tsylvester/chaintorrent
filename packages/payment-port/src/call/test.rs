//! Unit tests for `PaymentCallDeps::fmt`, `PaymentConsumerContractCheckKind`, contract parameter `Debug`, `PaymentContractViolation`, and `test-support` builders and function mock in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::acceptance::PaymentCompositionRefusal;
use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, PaymentCallPayloadOverrides,
    PaymentDeclarationError, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockIdConstructorParamsOverrides, PaymentMemberDeclarationOverrides,
    PaymentOperationKind, PaymentSettlementOutput, build_checked_payment_amount,
    build_payment_call_payload, build_payment_lock_id, build_payment_member_declaration,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetailKind};
use crate::port::IPaymentPort;

use super::test_harness::{HarnessFault, HarnessPaymentPort, poll_ready, v1_version};
use super::{
    PaymentCallDeps, PaymentCallDepsOverrides, PaymentCallFn, PaymentCallParamsOverrides,
    PaymentConsumerContractCheckKind, PaymentConsumerContractParamsOverrides,
    PaymentConsumerContractReportOverrides, PaymentContractViolation,
    PaymentProducerContractParamsOverrides, PaymentProducerContractReportOverrides,
    RunPaymentConsumerContractFn, RunPaymentProducerContractFn, build_payment_call_deps,
    build_payment_call_params, build_payment_consumer_contract_params,
    build_payment_consumer_contract_report, build_payment_producer_contract_params,
    build_payment_producer_contract_report, call_payment, mock_call_payment,
    run_payment_consumer_contract, run_payment_producer_contract,
};

fn build_harness_port(member_id: PaymentIdentifier) -> Arc<dyn IPaymentPort> {
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(member_id),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000_000),
    });
    Arc::new(HarnessPaymentPort::new(
        decl,
        min_amount,
        max_amount,
        HarnessFault::None,
    ))
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-DEPS-DEBUG-METADATA-ONLY
/// Contract: PaymentCallDeps formats via metadata-only Debug listing selected PaymentIdentifier::name keys in deterministic BTreeMap order without exposing port internals or secret material.
/// Arrange: an empty PaymentCallDeps and a populated PaymentCallDeps holding both ContractAsset and Native handles.
/// Act: format both PaymentCallDeps instances using Debug.
/// Assert: empty Debug output renders an empty member list, populated Debug output lists "native" ahead of "contract_asset", and both name PaymentCallDeps without leaking internal fields.
#[test]
fn payment_call_deps_debug_renders_ordered_member_names_only() {
    // Arrange
    let empty = PaymentCallDeps {
        members: BTreeMap::new(),
    };
    let populated = build_payment_call_deps(
        BTreeMap::from([
            (
                PaymentIdentifier::ContractAsset,
                build_harness_port(PaymentIdentifier::ContractAsset),
            ),
            (
                PaymentIdentifier::Native,
                build_harness_port(PaymentIdentifier::Native),
            ),
        ]),
        PaymentCallDepsOverrides::default(),
    );

    // Act
    let empty_debug = format!("{empty:?}");
    let populated_debug = format!("{populated:?}");

    // Assert
    assert!(empty_debug.contains("PaymentCallDeps"));
    assert!(empty_debug.contains("members: []"));
    assert!(populated_debug.contains("PaymentCallDeps"));
    assert!(populated_debug.contains("[\"native\", \"contract_asset\"]"));
    assert!(!populated_debug.contains("HarnessPaymentPort"));
} // payment_call_deps_debug_renders_ordered_member_names_only

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONTRACT-CHECK-KIND-ORDER-AND-PROJECTIONS
/// Contract: PaymentConsumerContractCheckKind::ALL is ordered in strictly ascending derived Ord and nonzero wire_code order (1..=7) with distinct canonical lowercase snake-case spellings matching BTreeSet order.
/// Arrange: PaymentConsumerContractCheckKind::ALL across all seven closed variants.
/// Act: collect wire_code, name, adjacent ordering comparisons, and BTreeSet iteration order.
/// Assert: wire codes equal [1..=7], spellings are distinct canonical snake-case strings, every adjacent pair is strictly ascending, and BTreeSet order equals ALL.
#[test]
fn contract_check_kind_order_names_and_wire_codes_are_canonical() {
    // Arrange
    let all = PaymentConsumerContractCheckKind::ALL;

    // Act
    let wire_codes: Vec<u8> = all
        .into_iter()
        .map(PaymentConsumerContractCheckKind::wire_code)
        .collect();
    let names: Vec<&'static str> = all
        .into_iter()
        .map(PaymentConsumerContractCheckKind::name)
        .collect();
    let ordered_from_set: Vec<PaymentConsumerContractCheckKind> =
        BTreeSet::from(all).into_iter().collect();
    let distinct_names: BTreeSet<&'static str> = names.iter().copied().collect();
    let all_strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);

    // Assert
    assert_eq!(wire_codes, vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8]);
    assert_eq!(
        names,
        vec![
            "unaccepted_input_form",
            "sponsored_subsidy_refusal",
            "unbound_or_mismatched_payment_asset",
            "expiry_window_out_of_bounds",
            "amount_out_of_bounds",
            "call_deadline_out_of_bounds",
            "malformed_accepted_input",
        ]
    );
    assert_eq!(distinct_names.len(), 7);
    assert!(all_strictly_ascending);
    assert_eq!(ordered_from_set.as_slice(), &all);
} // contract_check_kind_order_names_and_wire_codes_are_canonical

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONTRACT-PARAMS-DEBUG-METADATA-ONLY
/// Contract: PaymentProducerContractParams and PaymentConsumerContractParams render metadata-only Debug showing declaration, bounds, chain_ids_by_namespace, and sample_seed without inspecting member handles.
/// Arrange: built PaymentProducerContractParams and PaymentConsumerContractParams wrapping a HarnessPaymentPort with explicit sample_seed 42.
/// Act: format both params structs with Debug.
/// Assert: both Debug strings render their struct name, declaration, min_payment_amount, max_payment_amount, chain_ids_by_namespace, and sample_seed 42 without naming HarnessPaymentPort.
#[test]
fn contract_params_debug_renders_metadata_without_member_internals() {
    // Arrange
    let port = build_harness_port(PaymentIdentifier::Native);
    let producer_params = build_payment_producer_contract_params(
        Arc::clone(&port),
        PaymentProducerContractParamsOverrides {
            sample_seed: Some(42),
            ..PaymentProducerContractParamsOverrides::default()
        },
    );
    let consumer_params = build_payment_consumer_contract_params(
        port,
        PaymentConsumerContractParamsOverrides {
            sample_seed: Some(42),
            ..PaymentConsumerContractParamsOverrides::default()
        },
    );

    // Act
    let producer_debug = format!("{producer_params:?}");
    let consumer_debug = format!("{consumer_params:?}");

    // Assert
    for (struct_name, text) in [
        ("PaymentProducerContractParams", producer_debug),
        ("PaymentConsumerContractParams", consumer_debug),
    ] {
        assert!(text.contains(struct_name));
        assert!(text.contains("declaration"));
        assert!(text.contains("min_payment_amount"));
        assert!(text.contains("max_payment_amount"));
        assert!(text.contains("chain_ids_by_namespace"));
        assert!(text.contains("sample_seed: 42"));
        assert!(!text.contains("HarnessPaymentPort"));
    }
} // contract_params_debug_renders_metadata_without_member_internals

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: PaymentContractViolation formats every closed variant into secret-free diagnostics and delegates Error::source solely on Declaration and Composition.
/// Arrange: one instance of each of the nine PaymentContractViolation variants.
/// Act: render Display and inspect Error::source on every variant.
/// Assert: Declaration downcasts to PaymentDeclarationError, Composition downcasts to PaymentCompositionRefusal, every other variant returns None for source(), and every Display string names its closed diagnostic identifiers.
#[test]
fn contract_violation_display_and_source_cover_all_variants() {
    // Arrange
    let input_form = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let output_form = input_form.expected_output_form(v1_version());
    let lock_id = build_payment_lock_id(PaymentLockIdConstructorParamsOverrides::default());

    let decl_violation =
        PaymentContractViolation::Declaration(PaymentDeclarationError::ZeroPaymentAmount);
    let comp_violation = PaymentContractViolation::Composition(
        PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
            operation_kind: PaymentOperationKind::ReleaseOnDelivery,
        },
    );
    let other_violations: [(PaymentContractViolation, &str); 7] = [
        (
            PaymentContractViolation::MissingChainIdForNamespace {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
            "chainpq",
        ),
        (
            PaymentContractViolation::UnexpectedFailure {
                operation_kind: PaymentOperationKind::CreateLock,
                input_form,
                disposition: PaymentDisposition::PreEffectFailure,
                refusal_detail_kind: Some(PaymentRefusalDetailKind::ReceiptFormRefusal),
            },
            "pre_effect_failure",
        ),
        (
            PaymentContractViolation::NonConformingOutput {
                expected_output_form: output_form,
                expected_lock_id: lock_id,
                offending_slot: PaymentReceiptSlot::PaymentAsset,
            },
            "payment_asset",
        ),
        (
            PaymentContractViolation::UnexpectedAcceptance {
                check_kind: PaymentConsumerContractCheckKind::SponsoredSubsidyRefusal,
                input_form,
            },
            "sponsored_subsidy_refusal",
        ),
        (
            PaymentContractViolation::WrongRefusalDisposition {
                check_kind: PaymentConsumerContractCheckKind::MalformedAcceptedInput,
                actual_disposition: PaymentDisposition::PreEffectFailure,
            },
            "malformed_accepted_input",
        ),
        (
            PaymentContractViolation::MissingUnconsumedInputRecovery {
                check_kind: PaymentConsumerContractCheckKind::AmountOutOfBounds,
                input_form,
            },
            "amount_out_of_bounds",
        ),
        (
            PaymentContractViolation::ResumeByKeyReturnedUnconsumedInputs { lock_id },
            "resume_by_key",
        ),
    ];

    // Act
    let decl_source = decl_violation
        .source()
        .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());
    let comp_source = comp_violation
        .source()
        .and_then(|src| src.downcast_ref::<PaymentCompositionRefusal>());
    let decl_display = decl_violation.to_string();
    let comp_display = comp_violation.to_string();

    // Assert
    assert_eq!(
        decl_source,
        Some(&PaymentDeclarationError::ZeroPaymentAmount)
    );
    assert_eq!(
        comp_source,
        Some(
            &PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            }
        )
    );
    assert!(decl_display.contains("declaration"));
    assert!(comp_display.contains("composition"));
    for (violation, expected_token) in other_violations {
        assert!(violation.source().is_none());
        let text = violation.to_string();
        assert!(
            text.contains(expected_token),
            "expected {expected_token:?} in {text:?}"
        );
    }
} // contract_violation_display_and_source_cover_all_variants

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2
/// Contract: call_payment, mock_call_payment, run_payment_producer_contract, and run_payment_consumer_contract conform to their named function-pointer aliases, and test-support builders construct valid defaults and accept overrides.
/// Arrange: function pointers bound to PaymentCallFn, RunPaymentProducerContractFn, and RunPaymentConsumerContractFn, plus built deps, params, payload, and reports.
/// Act: invoke mock_call_payment and poll its returned Send future to Ready.
/// Assert: mock_call_payment resolves immediately to Ok(PaymentSettlementOutput::Locked(_)) and built reports preserve defaults and overrides.
#[test]
fn function_pointer_aliases_mock_call_and_report_builders_conform() {
    // Arrange
    let real_fn: PaymentCallFn = call_payment;
    let mock_fn: PaymentCallFn = mock_call_payment;
    let producer_fn: RunPaymentProducerContractFn = run_payment_producer_contract;
    let consumer_fn: RunPaymentConsumerContractFn = run_payment_consumer_contract;
    let _ = (real_fn, producer_fn, consumer_fn);
    let deps = build_payment_call_deps(BTreeMap::new(), PaymentCallDepsOverrides::default());
    let params = build_payment_call_params(PaymentCallParamsOverrides::default());
    let payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());
    let producer_report =
        build_payment_producer_contract_report(PaymentProducerContractReportOverrides::default());
    let overridden_producer_report =
        build_payment_producer_contract_report(PaymentProducerContractReportOverrides {
            member_id: Some(PaymentIdentifier::ContractAsset),
            executed_case_count: Some(9),
            ..PaymentProducerContractReportOverrides::default()
        });
    let consumer_report =
        build_payment_consumer_contract_report(PaymentConsumerContractReportOverrides::default());
    let overridden_consumer_report =
        build_payment_consumer_contract_report(PaymentConsumerContractReportOverrides {
            member_id: Some(PaymentIdentifier::ContractAsset),
            accepted_form_cases_passed: Some(7),
            ..PaymentConsumerContractReportOverrides::default()
        });

    // Act
    let polled = poll_ready(mock_fn(&deps, params, payload));

    // Assert
    assert!(matches!(polled, Ok(Ok(PaymentSettlementOutput::Locked(_)))));
    assert_eq!(producer_report.member_id, PaymentIdentifier::Native);
    assert!(!producer_report.checked_input_forms.is_empty());
    assert_eq!(
        overridden_producer_report.member_id,
        PaymentIdentifier::ContractAsset
    );
    assert_eq!(overridden_producer_report.executed_case_count, 9);
    assert_eq!(consumer_report.member_id, PaymentIdentifier::Native);
    assert!(consumer_report.single_use_recoveries_verified > 0);
    assert_eq!(
        overridden_consumer_report.member_id,
        PaymentIdentifier::ContractAsset
    );
    assert_eq!(overridden_consumer_report.accepted_form_cases_passed, 7);
} // function_pointer_aliases_mock_call_and_report_builders_conform
