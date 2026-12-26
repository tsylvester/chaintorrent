//! Unit tests covering all producer-contract and consumer-contract runner branches in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides, build_eip155_caip2_chain_id,
};

use crate::acceptance::PaymentCompositionRefusal;
use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, PaymentDeclarationError, PaymentIdentifier,
    PaymentMemberDeclarationOverrides, build_checked_payment_amount,
    build_payment_member_declaration,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot};
use crate::port::IPaymentPort;

use super::test_harness::{HarnessFault, HarnessPaymentPort, poll_ready};
use super::{
    PaymentConsumerContractCheckKind, PaymentConsumerContractParamsOverrides,
    PaymentContractViolation, PaymentProducerContractParamsOverrides,
    build_payment_consumer_contract_params, build_payment_producer_contract_params,
    run_payment_consumer_contract, run_payment_producer_contract,
};

fn build_harness_for_fault(fault: HarnessFault) -> Arc<dyn IPaymentPort> {
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides::default());
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000_000),
    });
    Arc::new(HarnessPaymentPort::new(decl, min_amount, max_amount, fault))
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-PRODUCER-CONTRACT-INVALID-DECLARATION-OR-CHAIN, BRANCH-CONSUMER-CONTRACT-INVALID-DECLARATION-OR-CHAIN
/// Contract: run_payment_producer_contract and run_payment_consumer_contract fail before case execution on invalid declaration, missing or mismatched chain_ids_by_namespace entry, or inverted amount bounds via admit_payment_composition.
/// Arrange: invalid declaration (performs_irreversible_effect = false), missing ChainPq chain entry, mismatched ChainPq map entry holding Eip155 chain ID, and inverted min > max amounts.
/// Act: invoke both run_payment_producer_contract and run_payment_consumer_contract across all four invalid inputs.
/// Assert: both runners return exact Declaration, MissingChainIdForNamespace, and Composition(InvertedAmountBounds) violations.
#[test]
fn contract_runners_refuse_invalid_declaration_missing_chain_and_composition_refusal() {
    // Arrange
    let port = build_harness_for_fault(HarnessFault::None);
    let bad_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        performs_irreversible_effect: Some(false),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let eip155_chain =
        build_eip155_caip2_chain_id(Eip155Caip2ChainIdConstructorParamsOverrides::default())
            .into_caip2_chain_id();
    let missing_pq_map = BTreeMap::from([(Caip2ChainNamespace::Eip155, eip155_chain.clone())]);
    let mismatched_pq_map = BTreeMap::from([
        (Caip2ChainNamespace::Eip155, eip155_chain.clone()),
        (Caip2ChainNamespace::ChainPq, eip155_chain),
    ]);
    let high_min = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(50_000),
    });
    let low_max = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000),
    });

    // Act
    let prod_bad_decl = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            Arc::clone(&port),
            PaymentProducerContractParamsOverrides {
                declaration: Some(bad_decl.clone()),
                ..PaymentProducerContractParamsOverrides::default()
            },
        ),
    ));
    let cons_bad_decl = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            Arc::clone(&port),
            PaymentConsumerContractParamsOverrides {
                declaration: Some(bad_decl),
                ..PaymentConsumerContractParamsOverrides::default()
            },
        ),
    ));
    let prod_missing = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            Arc::clone(&port),
            PaymentProducerContractParamsOverrides {
                chain_ids_by_namespace: Some(missing_pq_map.clone()),
                ..PaymentProducerContractParamsOverrides::default()
            },
        ),
    ));
    let cons_missing = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            Arc::clone(&port),
            PaymentConsumerContractParamsOverrides {
                chain_ids_by_namespace: Some(missing_pq_map),
                ..PaymentConsumerContractParamsOverrides::default()
            },
        ),
    ));
    let prod_mismatched = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            Arc::clone(&port),
            PaymentProducerContractParamsOverrides {
                chain_ids_by_namespace: Some(mismatched_pq_map.clone()),
                ..PaymentProducerContractParamsOverrides::default()
            },
        ),
    ));
    let cons_mismatched = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            Arc::clone(&port),
            PaymentConsumerContractParamsOverrides {
                chain_ids_by_namespace: Some(mismatched_pq_map),
                ..PaymentConsumerContractParamsOverrides::default()
            },
        ),
    ));
    let prod_inverted = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            Arc::clone(&port),
            PaymentProducerContractParamsOverrides {
                min_payment_amount: Some(high_min),
                max_payment_amount: Some(low_max),
                ..PaymentProducerContractParamsOverrides::default()
            },
        ),
    ));
    let cons_inverted = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            port,
            PaymentConsumerContractParamsOverrides {
                min_payment_amount: Some(high_min),
                max_payment_amount: Some(low_max),
                ..PaymentConsumerContractParamsOverrides::default()
            },
        ),
    ));

    // Assert
    let expected_decl = PaymentContractViolation::Declaration(
        PaymentDeclarationError::NonIrreversiblePaymentMemberRefused,
    );
    let expected_chain = PaymentContractViolation::MissingChainIdForNamespace {
        chain_namespace: Caip2ChainNamespace::ChainPq,
    };
    let expected_comp =
        PaymentContractViolation::Composition(PaymentCompositionRefusal::InvertedAmountBounds {
            min_payment_amount: high_min,
            max_payment_amount: low_max,
        });
    assert_eq!(prod_bad_decl, Ok(Err(expected_decl.clone())));
    assert_eq!(cons_bad_decl, Ok(Err(expected_decl)));
    assert_eq!(prod_missing, Ok(Err(expected_chain.clone())));
    assert_eq!(cons_missing, Ok(Err(expected_chain.clone())));
    assert_eq!(prod_mismatched, Ok(Err(expected_chain.clone())));
    assert_eq!(cons_mismatched, Ok(Err(expected_chain)));
    assert_eq!(prod_inverted, Ok(Err(expected_comp.clone())));
    assert_eq!(cons_inverted, Ok(Err(expected_comp)));
} // contract_runners_refuse_invalid_declaration_missing_chain_and_composition_refusal

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-PRODUCER-CONTRACT-UNEXPECTED-FAILURE
/// Contract: run_payment_producer_contract reports UnexpectedFailure on port failures during Fresh or ResumeByKey cases and reports ResumeByKeyReturnedUnconsumedInputs when a ResumeByKey error attaches unconsumed inputs.
/// Arrange: three faulty HarnessPaymentPort instances injecting FailFreshUnexpectedly, FailResumeUnexpectedly, and FailResumeWithUnconsumedInputs.
/// Act: invoke run_payment_producer_contract on each faulty port.
/// Assert: Fresh and Resume failures yield UnexpectedFailure with PreEffectFailure disposition, and Resume with unconsumed inputs yields ResumeByKeyReturnedUnconsumedInputs.
#[test]
fn producer_contract_reports_unexpected_failures_and_bogus_resume_unconsumed_inputs() {
    // Arrange
    let fresh_fail = build_harness_for_fault(HarnessFault::FailFreshUnexpectedly);
    let resume_fail = build_harness_for_fault(HarnessFault::FailResumeUnexpectedly);
    let resume_unconsumed = build_harness_for_fault(HarnessFault::FailResumeWithUnconsumedInputs);

    // Act
    let fresh_res = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            fresh_fail,
            PaymentProducerContractParamsOverrides::default(),
        ),
    ));
    let resume_res = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            resume_fail,
            PaymentProducerContractParamsOverrides::default(),
        ),
    ));
    let bogus_res = poll_ready(run_payment_producer_contract(
        build_payment_producer_contract_params(
            resume_unconsumed,
            PaymentProducerContractParamsOverrides::default(),
        ),
    ));

    // Assert
    assert!(matches!(
        fresh_res,
        Ok(Err(PaymentContractViolation::UnexpectedFailure {
            disposition: PaymentDisposition::PreEffectFailure,
            refusal_detail_kind: None,
            ..
        }))
    ));
    assert!(matches!(
        resume_res,
        Ok(Err(PaymentContractViolation::UnexpectedFailure {
            disposition: PaymentDisposition::PreEffectFailure,
            refusal_detail_kind: None,
            ..
        }))
    ));
    assert!(matches!(
        bogus_res,
        Ok(Err(
            PaymentContractViolation::ResumeByKeyReturnedUnconsumedInputs { .. }
        ))
    ));
} // producer_contract_reports_unexpected_failures_and_bogus_resume_unconsumed_inputs

/// Covers: LC-05@v2, LC-10@v2, BS28@v2, BRANCH-PRODUCER-CONTRACT-NON-CONFORMING-OUTPUT
/// Contract: run_payment_producer_contract reports NonConformingOutput naming the canonical offending PaymentReceiptSlot for call_payment refusals and runner-detected receipt disagreements, reporting dedicated slots ahead of shared OutputForm.
/// Arrange: faulty HarnessPaymentPort instances corrupting payment_asset_id (via call_payment), buyer_principal, seller_principal, entitlement_id, intervals, commit receipt kind, amount, expiry_window, refund_trigger, and both buyer_principal + amount.
/// Act: invoke run_payment_producer_contract on each faulty port.
/// Assert: every run fails with NonConformingOutput naming its exact canonical offending_slot, and the combined buyer_principal + amount fault reports BuyerPrincipal ahead of OutputForm.
#[test]
fn producer_contract_detects_non_conforming_outputs_in_canonical_slot_order() {
    // Arrange
    let cases = [
        (
            HarnessFault::CorruptOutputAsset,
            PaymentReceiptSlot::PaymentAsset,
        ),
        (
            HarnessFault::CorruptReceiptBuyer,
            PaymentReceiptSlot::BuyerPrincipal,
        ),
        (
            HarnessFault::CorruptReceiptSeller,
            PaymentReceiptSlot::SellerPrincipal,
        ),
        (
            HarnessFault::CorruptReceiptEntitlement,
            PaymentReceiptSlot::Entitlement,
        ),
        (
            HarnessFault::CorruptReceiptIntervals,
            PaymentReceiptSlot::IntervalTransition,
        ),
        (
            HarnessFault::CorruptReceiptCommitKind,
            PaymentReceiptSlot::SignedIntent,
        ),
        (
            HarnessFault::CorruptReceiptAmount,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            HarnessFault::CorruptReceiptExpiryWindow,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            HarnessFault::CorruptReceiptRefundTrigger,
            PaymentReceiptSlot::OutputForm,
        ),
        (
            HarnessFault::CorruptMultiReceiptBuyerAndAmount,
            PaymentReceiptSlot::BuyerPrincipal,
        ),
    ];

    // Act & Assert
    for (fault, expected_slot) in cases {
        let port = build_harness_for_fault(fault);
        let res = poll_ready(run_payment_producer_contract(
            build_payment_producer_contract_params(
                port,
                PaymentProducerContractParamsOverrides::default(),
            ),
        ));
        assert!(
            matches!(
                res,
                Ok(Err(PaymentContractViolation::NonConformingOutput {
                    offending_slot,
                    ..
                })) if offending_slot == expected_slot
            ),
            "fault {fault:?} expected slot {expected_slot:?}, got {res:?}"
        );
    }
} // producer_contract_detects_non_conforming_outputs_in_canonical_slot_order

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-PRODUCER-CONTRACT-PASSED
/// Contract: run_payment_producer_contract admits every (accepted_input_form, admitted_payment_asset, supported_outcome_record_version), seeds provisional locks ahead of ReleaseOnDelivery and RefundOnExpiry, verifies Fresh and ResumeByKey receipts, and returns PaymentProducerContractReport.
/// Arrange: valid strict HarnessPaymentPort matching the default Native declaration across LockCreation, DeliveryRelease, and ExpiryRefund.
/// Act: invoke run_payment_producer_contract and poll to Ready.
/// Assert: returns Ok(report) matching Native member_id, all declared accepted_input_forms, all declared emitted_output_forms, and executed_case_count >= 6.
#[test]
fn producer_contract_passes_strict_member_and_reports_all_forms() {
    // Arrange
    let port = build_harness_for_fault(HarnessFault::None);
    let params = build_payment_producer_contract_params(
        port,
        PaymentProducerContractParamsOverrides::default(),
    );
    let expected_inputs = params.declaration.accepted_input_forms.clone();
    let expected_outputs = params.declaration.emitted_output_forms.clone();

    // Act
    let res = poll_ready(run_payment_producer_contract(params));

    // Assert
    assert!(matches!(res, Ok(Ok(_))));
    if let Ok(Ok(report)) = res {
        assert_eq!(report.member_id, PaymentIdentifier::Native);
        assert_eq!(report.checked_input_forms, expected_inputs);
        assert_eq!(report.verified_output_forms, expected_outputs);
        assert!(report.executed_case_count >= 6);
    }
} // producer_contract_passes_strict_member_and_reports_all_forms

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONSUMER-CONTRACT-REFUSAL-OR-RECOVERY-VIOLATION
/// Contract: run_payment_consumer_contract pinpoints UnexpectedFailure on accepted at-bound failure, UnexpectedAcceptance on every bypassed check kind, WrongRefusalDisposition when malformed input fails without ValueRefusal, and MissingUnconsumedInputRecovery when Fresh refusals drop unconsumed inputs.
/// Arrange: faulty HarnessPaymentPort instances targeting each consumer-contract failure class.
/// Act: invoke run_payment_consumer_contract on each faulty port.
/// Assert: each faulty port triggers the exact PaymentContractViolation variant and PaymentConsumerContractCheckKind.
#[test]
fn consumer_contract_pinpoints_acceptance_disposition_and_recovery_violations() {
    // Arrange & Act & Assert: unexpected failure on valid accepted at-bound case
    let fail_accepted = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            build_harness_for_fault(HarnessFault::FailFreshUnexpectedly),
            PaymentConsumerContractParamsOverrides::default(),
        ),
    ));
    assert!(matches!(
        fail_accepted,
        Ok(Err(PaymentContractViolation::UnexpectedFailure { .. }))
    ));

    // UnexpectedAcceptance cases across check kinds that reach the member
    let acceptance_cases = [
        (
            HarnessFault::AcceptUnacceptedInputForm,
            PaymentConsumerContractCheckKind::UnacceptedInputForm,
        ),
        (
            HarnessFault::AcceptUnboundAsset,
            PaymentConsumerContractCheckKind::UnboundOrMismatchedPaymentAsset,
        ),
        (
            HarnessFault::AcceptOutOfBoundExpiryCap,
            PaymentConsumerContractCheckKind::ExpiryWindowOutOfBounds,
        ),
        (
            HarnessFault::AcceptOutOfBoundAmount,
            PaymentConsumerContractCheckKind::AmountOutOfBounds,
        ),
        (
            HarnessFault::AcceptOutOfBoundDeadline,
            PaymentConsumerContractCheckKind::CallDeadlineOutOfBounds,
        ),
        (
            HarnessFault::AcceptMalformedInput,
            PaymentConsumerContractCheckKind::MalformedAcceptedInput,
        ),
    ];
    for (fault, expected_check) in acceptance_cases {
        let res = poll_ready(run_payment_consumer_contract(
            build_payment_consumer_contract_params(
                build_harness_for_fault(fault),
                PaymentConsumerContractParamsOverrides::default(),
            ),
        ));
        assert!(
            matches!(
                res,
                Ok(Err(PaymentContractViolation::UnexpectedAcceptance {
                    check_kind,
                    ..
                })) if check_kind == expected_check
            ),
            "fault {fault:?} expected UnexpectedAcceptance({expected_check:?}), got {res:?}"
        );
    }

    // WrongRefusalDisposition on malformed accepted input
    let wrong_disp = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            build_harness_for_fault(HarnessFault::WrongDispositionOnMalformed),
            PaymentConsumerContractParamsOverrides::default(),
        ),
    ));
    assert!(matches!(
        wrong_disp,
        Ok(Err(PaymentContractViolation::WrongRefusalDisposition {
            check_kind: PaymentConsumerContractCheckKind::MalformedAcceptedInput,
            actual_disposition: PaymentDisposition::PreEffectFailure,
        }))
    ));

    // MissingUnconsumedInputRecovery when a Fresh refusal drops UnconsumedPaymentInputs
    let dropped_inputs = poll_ready(run_payment_consumer_contract(
        build_payment_consumer_contract_params(
            build_harness_for_fault(HarnessFault::DropUnconsumedOnRefusal),
            PaymentConsumerContractParamsOverrides::default(),
        ),
    ));
    assert!(matches!(
        dropped_inputs,
        Ok(Err(
            PaymentContractViolation::MissingUnconsumedInputRecovery { .. }
        ))
    ));
} // consumer_contract_pinpoints_acceptance_disposition_and_recovery_violations

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CONSUMER-CONTRACT-PASSED
/// Contract: run_payment_consumer_contract passes a strict member across at-bound accepted forms, all unaccepted closed descriptors, all declared bounds, and malformed accepted-form ValueRefusal + single-use recovery checks, returning positive report counts.
/// Arrange: valid strict HarnessPaymentPort matching the default Native declaration across Eip155 and ChainPq namespaces.
/// Act: invoke run_payment_consumer_contract and poll to Ready.
/// Assert: returns Ok(report) with Native member_id and strictly positive counts across accepted forms, unaccepted refusals, boundary checks, malformed ValueRefusal checks, and single-use recoveries.
#[test]
fn consumer_contract_passes_strict_member_and_reports_all_verification_counts() {
    // Arrange
    let port = build_harness_for_fault(HarnessFault::None);
    let params = build_payment_consumer_contract_params(
        port,
        PaymentConsumerContractParamsOverrides::default(),
    );
    let expected_accepted_forms: BTreeSet<_> = params.declaration.accepted_input_forms.clone();

    // Act
    let res = poll_ready(run_payment_consumer_contract(params));

    // Assert
    assert!(matches!(res, Ok(Ok(_))));
    if let Ok(Ok(report)) = res {
        assert_eq!(report.member_id, PaymentIdentifier::Native);
        assert!(report.accepted_form_cases_passed >= expected_accepted_forms.len());
        assert!(report.unaccepted_form_refusals_verified > 0);
        assert!(report.boundary_checks_verified >= 6);
        assert!(report.malformed_value_refusals_verified >= expected_accepted_forms.len());
        assert!(
            report.single_use_recoveries_verified
                >= report
                    .unaccepted_form_refusals_verified
                    .saturating_add(report.boundary_checks_verified)
                    .saturating_add(report.malformed_value_refusals_verified)
        );
    }
} // consumer_contract_passes_strict_member_and_reports_all_verification_counts
