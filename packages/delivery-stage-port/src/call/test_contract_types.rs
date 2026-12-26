//! Unit tests for `DeliveryStageContractSection`, `DeliveryStageOutputDefect`, `DeliveryStageContractDeps::fmt`, `DeliveryStageContractError` `Display`/`Error::source`, and builders/function mocks (`CD-01` to `CD-06`, `CD-08`).

use std::collections::BTreeSet;
use std::error::Error;

use crate::acceptance::{DeliveryStageCompositionRefusal, build_delivery_stage_output_forms};
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    build_delivery_stage_member_declaration, build_mint_delivery_form,
};
use crate::error::{DeliveryStageDisposition, DeliveryStageError, LiveLeaseConflictErrorParams};
use crate::port::{
    DeliveryStageOutput, build_delivery_stage_port_payload, build_mint_delivery_output,
};

use super::interface::{
    DeliveryStageCallFn, DeliveryStageConsumerContractFn, DeliveryStageContractError,
    DeliveryStageContractSection, DeliveryStageOutputDefect, DeliveryStageProducerContractFn,
};
use super::mock::{
    build_delivery_stage_call_params, build_delivery_stage_consumer_contract_params,
    build_delivery_stage_consumer_contract_payload,
    build_delivery_stage_consumer_contract_success_return, build_delivery_stage_contract_deps,
    build_delivery_stage_producer_contract_params, build_delivery_stage_producer_contract_payload,
    build_delivery_stage_producer_contract_success_return, mock_call_delivery_stage,
    mock_run_delivery_stage_consumer_contract, mock_run_delivery_stage_producer_contract,
};
use super::test::{conformant_delivery_port, deps_with_port, poll_to_ready};

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: DeliveryStageContractSection and DeliveryStageOutputDefect order ALL strictly ascending matching BTreeSet iteration, return distinct lowercase snake-case spellings from name(), and DeliveryStageContractDeps::fmt delegates to DeliveryStageCallDeps::fmt listing keys alone.
/// Arrange: ALL arrays for DeliveryStageContractSection and DeliveryStageOutputDefect plus DeliveryStageContractDeps wrapping a populated DeliveryStageCallDeps.
/// Act: check ascending Ord, BTreeSet iteration order, distinct spellings, and Debug formatting on DeliveryStageContractDeps.
/// Assert: ALL matches BTreeSet iteration order, all spellings match the exact specification, and DeliveryStageContractDeps::fmt omits concrete port secret labels.
#[test]
fn contract_closed_sets_order_spellings_and_contract_deps_debug_hold() {
    // Arrange
    let sections = DeliveryStageContractSection::ALL;
    let defects = DeliveryStageOutputDefect::ALL;
    let port = conformant_delivery_port();
    let forbidden = port.secret_label.clone();
    let call_deps = deps_with_port(port);
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());

    // Act
    let section_set: Vec<_> = sections
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let defect_set: Vec<_> = defects
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let section_names: Vec<&str> = sections.iter().map(|s| s.name()).collect();
    let defect_names: Vec<&str> = defects.iter().map(|d| d.name()).collect();
    let rendered = format!("{contract_deps:?}");

    // Assert
    assert_eq!(section_set, sections);
    assert_eq!(
        section_names,
        vec![
            "accepted",
            "bound_admitted",
            "refused_form",
            "value_refusal"
        ]
    );
    assert_eq!(defect_set, defects);
    assert_eq!(
        defect_names,
        vec![
            "output_arm_mismatch",
            "envelope_receipt_invalid",
            "statement_receipt_invalid",
            "proof_receipt_invalid",
            "interval_receipt_invalid",
            "payment_asset_mismatch",
            "settlement_tier_below_minimum",
            "pq_anchor_receipt_invalid",
            "commit_receipts_mismatch",
            "archive_channel_mismatch",
            "sidecar_root_receipt_invalid",
            "handed_over_secret_receipt_invalid",
            "retired_parameter_set_receipt_invalid",
            "outcome_envelope_non_conformant",
            "saga_hook_receipt_mismatch",
            "diagnostic_secret_leak",
        ]
    );
    assert!(rendered.contains("settlement_delivery"));
    assert!(!rendered.contains(&forbidden));
} // contract_closed_sets_order_spellings_and_contract_deps_debug_hold

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: DeliveryStageContractError formats secret-free Display diagnostics from closed identifier names and case indices across all 20 variants and returns Some from Error::source() solely on the 7 wrapped refusal/error variants.
/// Arrange: all 20 DeliveryStageContractError variants paired with expected source presence and expected diagnostic token.
/// Act: format each variant via Display and query Error::source().
/// Assert: every variant renders non-empty secret-free Display text containing its expected closed identifier spelling and returns the exact expected Error::source().is_some() classification.
#[test]
fn contract_error_display_and_source_cover_all_twenty_variants() {
    // Arrange
    let mint_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let make_refusal = || {
        Box::new(DeliveryStageCompositionRefusal::UnacceptedDeliveryForm {
            member_id: DeliveryStageIdentifier::SettlementDelivery,
            form: mint_form,
        })
    };
    let make_err = || {
        Box::new(DeliveryStageError::from_live_lease_conflict(
            LiveLeaseConflictErrorParams {
                operation_kind: DeliveryStageOperationKind::Mint,
                unconsumed_inputs: None,
            },
        ))
    };
    let cases: Vec<(DeliveryStageContractError, bool, &str)> = vec![
        (
            DeliveryStageContractError::EmptySection {
                section: DeliveryStageContractSection::Accepted,
            },
            false,
            "accepted",
        ),
        (
            DeliveryStageContractError::UnregisteredMember {
                identifier: DeliveryStageIdentifier::SettlementDelivery,
            },
            false,
            "settlement_delivery",
        ),
        (
            DeliveryStageContractError::PortPlanParamsMismatch {
                section: DeliveryStageContractSection::BoundAdmitted,
                case_index: 2,
            },
            false,
            "bound_admitted",
        ),
        (
            DeliveryStageContractError::MissingDeclaredFormCoverage {
                missing_form: mint_form,
            },
            false,
            "mint",
        ),
        (
            DeliveryStageContractError::MissingEntitlementScopeGrantRefusalCoverage,
            false,
            "asset_scope_grant",
        ),
        (
            DeliveryStageContractError::ProducerAcceptanceRefused {
                case_index: 0,
                refusal: make_refusal(),
            },
            true,
            "accepted",
        ),
        (
            DeliveryStageContractError::ProducerCallFailed {
                case_index: 1,
                error: make_err(),
            },
            true,
            "pre_effect_failure",
        ),
        (
            DeliveryStageContractError::ProducerOutputDefect {
                case_index: 0,
                defect: DeliveryStageOutputDefect::ProofReceiptInvalid,
            },
            false,
            "proof_receipt_invalid",
        ),
        (
            DeliveryStageContractError::BoundAdmittedAcceptanceRefused {
                case_index: 0,
                refusal: make_refusal(),
            },
            true,
            "bound_admitted",
        ),
        (
            DeliveryStageContractError::BoundAdmittedCallFailed {
                case_index: 0,
                error: make_err(),
            },
            true,
            "bound_admitted",
        ),
        (
            DeliveryStageContractError::BoundAdmittedOutputDefect {
                case_index: 0,
                defect: DeliveryStageOutputDefect::CommitReceiptsMismatch,
            },
            false,
            "commit_receipts_mismatch",
        ),
        (
            DeliveryStageContractError::RefusedFormUnexpectedlyAdmitted {
                case_index: 0,
                output_forms: Box::new(build_delivery_stage_output_forms(Default::default())),
            },
            false,
            "refused_form",
        ),
        (
            DeliveryStageContractError::RefusedFormPayloadMismatch { case_index: 3 },
            false,
            "refused_form",
        ),
        (
            DeliveryStageContractError::RefusedFormCallSucceeded { case_index: 4 },
            false,
            "refused_form",
        ),
        (
            DeliveryStageContractError::ValueRefusalAcceptanceRefused {
                case_index: 0,
                refusal: make_refusal(),
            },
            true,
            "value_refusal",
        ),
        (
            DeliveryStageContractError::ValueRefusalCallSucceeded { case_index: 5 },
            false,
            "value_refusal",
        ),
        (
            DeliveryStageContractError::UnexpectedErrorDisposition {
                section: DeliveryStageContractSection::ValueRefusal,
                case_index: 1,
                expected_disposition: DeliveryStageDisposition::ValueRefusal,
                error: make_err(),
            },
            true,
            "value_refusal",
        ),
        (
            DeliveryStageContractError::UnexpectedRefusalDetail {
                section: DeliveryStageContractSection::RefusedForm,
                case_index: 1,
                error: make_err(),
            },
            true,
            "refused_form",
        ),
        (
            DeliveryStageContractError::SingleUseRecoveryMismatch {
                section: DeliveryStageContractSection::ValueRefusal,
                case_index: 2,
            },
            false,
            "value_refusal",
        ),
        (
            DeliveryStageContractError::ErrorDiagnosticSecretLeak {
                section: DeliveryStageContractSection::RefusedForm,
                case_index: 3,
            },
            false,
            "refused_form",
        ),
    ];

    // Act & Assert
    assert_eq!(cases.len(), 20);
    for (err, expect_source, token) in cases {
        let rendered = err.to_string();
        assert!(
            rendered.contains(token),
            "expected '{token}' in '{rendered}'"
        );
        assert_eq!(err.source().is_some(), expect_source);
    }
} // contract_error_display_and_source_cover_all_twenty_variants

/// Covers: CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, CD-08@v3
/// Contract: function mocks match exact production and contract function-pointer aliases and return default built outputs cleanly.
/// Arrange: call, producer-contract, and consumer-contract builders and function-pointer typed variables.
/// Act: invoke mock_call_delivery_stage, mock_run_delivery_stage_producer_contract, and mock_run_delivery_stage_consumer_contract.
/// Assert: each function mock compiles against its exact alias and resolves to the expected built default Ok output.
#[test]
fn function_mocks_match_exact_signatures_and_return_defaults() {
    // Arrange
    let call_mock: DeliveryStageCallFn = mock_call_delivery_stage;
    let prod_mock: DeliveryStageProducerContractFn = mock_run_delivery_stage_producer_contract;
    let cons_mock: DeliveryStageConsumerContractFn = mock_run_delivery_stage_consumer_contract;
    let call_deps = deps_with_port(conformant_delivery_port());
    let contract_deps = build_delivery_stage_contract_deps(&call_deps, Default::default());
    let declaration = build_delivery_stage_member_declaration(Default::default());

    // Act
    let call_res = poll_to_ready(call_mock(
        &call_deps,
        build_delivery_stage_call_params(Default::default()),
        build_delivery_stage_port_payload(Default::default()),
    ))
    .expect("mock_call_delivery_stage succeeds");
    let prod_res = poll_to_ready(prod_mock(
        &contract_deps,
        build_delivery_stage_producer_contract_params(&declaration, Default::default()),
        build_delivery_stage_producer_contract_payload(Default::default()),
    ))
    .expect("mock_run_delivery_stage_producer_contract succeeds");
    let cons_res = poll_to_ready(cons_mock(
        &contract_deps,
        build_delivery_stage_consumer_contract_params(&declaration, Default::default()),
        build_delivery_stage_consumer_contract_payload(Default::default()),
    ))
    .expect("mock_run_delivery_stage_consumer_contract succeeds");

    // Assert
    assert_eq!(
        call_res,
        DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(Default::default())))
    );
    assert_eq!(
        prod_res,
        build_delivery_stage_producer_contract_success_return(Default::default())
    );
    assert_eq!(
        cons_res,
        build_delivery_stage_consumer_contract_success_return(Default::default())
    );
} // function_mocks_match_exact_signatures_and_return_defaults
