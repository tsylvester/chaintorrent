//! Unit tests for [`super::run_claim_stage_consumer_contract`].

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use crate::declaration::{ClaimStageInputSlot, ClaimStageOperation};
use crate::error::{
    ClaimStageDisposition, ClaimStageRefusalDetail, ClaimStageSlot, ClaimStageUnconsumedInputForm,
};
use crate::port::{
    ClaimStageInvocationEnvelope, ClaimStagePayloadConstructorParamsOverrides,
    build_claim_stage_payload,
};

use super::interface_contract::{
    ClaimStageConsumerContractParams, ClaimStageConsumerContractReport, ClaimStageContractSection,
    ClaimStageContractViolation, MAX_CONTRACT_CASES,
};
use super::mock::{
    ClaimStageConsumerAcceptedCaseOverrides, ClaimStageConsumerContractParamsOverrides,
    ClaimStageConsumerRefusalCaseOverrides, build_claim_stage_consumer_accepted_case,
    build_claim_stage_consumer_contract_params, build_claim_stage_consumer_refusal_case,
};
use super::run_claim_stage_consumer_contract;
use super::test::{StubClaimStagePort, StubPortBehavior, deps_with_stub, poll_ready};

fn resume_payload() -> crate::port::ClaimStagePayload {
    build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
        envelope: Some(ClaimStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    })
}

/// Covers: PC-03@v3, BRANCH-CONSUMER-CONTRACT-CASE-BOUNDS-REFUSED
/// Contract: run_claim_stage_consumer_contract refuses empty or oversized (> MAX_CONTRACT_CASES) lists in any of its three sections fail-closed, naming the earliest offending ClaimStageContractSection.
/// Arrange: six consumer contract parameter fixtures with empty and 257-case sections across AcceptedConsumer, FormAndBoundRefusal, and MalformedValueRefusal.
/// Act: invoke run_claim_stage_consumer_contract on each fixture.
/// Assert: returns exact EmptyCaseList or CaseCountExceedsBound naming each offending section with zero stub invocations.
#[test]
fn consumer_contract_refuses_empty_and_oversized_sections() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let over = MAX_CONTRACT_CASES.saturating_add(1);

    let empty_accepted =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            accepted_cases: Some(Vec::new()),
            ..Default::default()
        });
    let empty_form =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            unaccepted_form_and_bound_refusal_cases: Some(Vec::new()),
            ..Default::default()
        });
    let empty_malformed =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            malformed_value_refusal_cases: Some(Vec::new()),
            ..Default::default()
        });
    let over_accepted =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            accepted_cases: Some(
                (0..over)
                    .map(|_| {
                        build_claim_stage_consumer_accepted_case(
                            ClaimStageConsumerAcceptedCaseOverrides {
                                payload: Some(resume_payload()),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        });
    let over_form =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            unaccepted_form_and_bound_refusal_cases: Some(
                (0..over)
                    .map(|_| {
                        build_claim_stage_consumer_refusal_case(
                            ClaimStageConsumerRefusalCaseOverrides {
                                payload: Some(resume_payload()),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        });
    let over_malformed =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            malformed_value_refusal_cases: Some(
                (0..over)
                    .map(|_| {
                        build_claim_stage_consumer_refusal_case(
                            ClaimStageConsumerRefusalCaseOverrides {
                                payload: Some(resume_payload()),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        });

    // Act & Assert
    assert_eq!(
        poll_ready(run_claim_stage_consumer_contract(&deps, empty_accepted)),
        Err(ClaimStageContractViolation::EmptyCaseList {
            section: ClaimStageContractSection::AcceptedConsumer,
        })
    );
    assert_eq!(
        poll_ready(run_claim_stage_consumer_contract(&deps, empty_form)),
        Err(ClaimStageContractViolation::EmptyCaseList {
            section: ClaimStageContractSection::FormAndBoundRefusal,
        })
    );
    assert_eq!(
        poll_ready(run_claim_stage_consumer_contract(&deps, empty_malformed)),
        Err(ClaimStageContractViolation::EmptyCaseList {
            section: ClaimStageContractSection::MalformedValueRefusal,
        })
    );
    assert_eq!(
        poll_ready(run_claim_stage_consumer_contract(&deps, over_accepted)),
        Err(ClaimStageContractViolation::CaseCountExceedsBound {
            section: ClaimStageContractSection::AcceptedConsumer,
            actual_count: over,
            max_count: MAX_CONTRACT_CASES,
        })
    );
    assert_eq!(
        poll_ready(run_claim_stage_consumer_contract(&deps, over_form)),
        Err(ClaimStageContractViolation::CaseCountExceedsBound {
            section: ClaimStageContractSection::FormAndBoundRefusal,
            actual_count: over,
            max_count: MAX_CONTRACT_CASES,
        })
    );
    assert_eq!(
        poll_ready(run_claim_stage_consumer_contract(&deps, over_malformed)),
        Err(ClaimStageContractViolation::CaseCountExceedsBound {
            section: ClaimStageContractSection::MalformedValueRefusal,
            actual_count: over,
            max_count: MAX_CONTRACT_CASES,
        })
    );
    assert_eq!(stub.invoke_count(), 0);
} // consumer_contract_refuses_empty_and_oversized_sections

/// Covers: PC-03@v3, PC-05@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_claim_stage_consumer_contract halts with exact typed violations on accepted-case failures and refusal-case UnexpectedSuccess, WrongRefusalDisposition, WrongRefusalDetail, and UnconsumedInputsMismatch.
/// Arrange: consumer contract suites isolating UnexpectedSuccess, WrongRefusalDisposition, WrongRefusalDetail, UnconsumedInputsMismatch, and accepted-case OutputOperationMismatch.
/// Act: invoke run_claim_stage_consumer_contract across each violating suite.
/// Assert: each suite returns its exact expected ClaimStageContractViolation variant and case_label.
#[test]
fn consumer_contract_detects_refusal_and_accepted_violations() {
    // Arrange
    let ok_stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let wrong_op_stub = StubClaimStagePort::new(StubPortBehavior::SucceedWrongOperation);
    let wrong_disp_stub =
        StubClaimStagePort::new(StubPortBehavior::SucceedFirstThenPreEffectFailure);
    let bad_unconsumed_stub =
        StubClaimStagePort::new(StubPortBehavior::SucceedFirstThenValueRefusalDroppingUnconsumed);

    let unexpected_success_params =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            malformed_value_refusal_cases: Some(vec![build_claim_stage_consumer_refusal_case(
                ClaimStageConsumerRefusalCaseOverrides {
                    label: Some("refusal_succeeded".to_owned()),
                    payload: Some(build_claim_stage_payload(Default::default())),
                    expected_refusal_detail: Some(None),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    let wrong_detail_params =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            unaccepted_form_and_bound_refusal_cases: Some(vec![
                build_claim_stage_consumer_refusal_case(ClaimStageConsumerRefusalCaseOverrides {
                    label: Some("wrong_detail".to_owned()),
                    expected_refusal_detail: Some(Some(
                        ClaimStageRefusalDetail::KeyPayloadMismatch,
                    )),
                    ..Default::default()
                }),
            ]),
            ..Default::default()
        });

    let wrong_disp_params = ClaimStageConsumerContractParams {
        accepted_cases: vec![build_claim_stage_consumer_accepted_case(
            ClaimStageConsumerAcceptedCaseOverrides {
                payload: Some(resume_payload()),
                ..Default::default()
            },
        )],
        unaccepted_form_and_bound_refusal_cases: vec![build_claim_stage_consumer_refusal_case(
            Default::default(),
        )],
        malformed_value_refusal_cases: vec![build_claim_stage_consumer_refusal_case(
            ClaimStageConsumerRefusalCaseOverrides {
                label: Some("wrong_disp".to_owned()),
                payload: Some(build_claim_stage_payload(Default::default())),
                expected_refusal_detail: Some(None),
                ..Default::default()
            },
        )],
    };

    let bad_unconsumed_params = ClaimStageConsumerContractParams {
        accepted_cases: vec![build_claim_stage_consumer_accepted_case(Default::default())],
        unaccepted_form_and_bound_refusal_cases: vec![build_claim_stage_consumer_refusal_case(
            Default::default(),
        )],
        malformed_value_refusal_cases: vec![build_claim_stage_consumer_refusal_case(
            ClaimStageConsumerRefusalCaseOverrides {
                label: Some("missing_unconsumed".to_owned()),
                payload: Some(build_claim_stage_payload(Default::default())),
                expected_refusal_detail: Some(None),
                ..Default::default()
            },
        )],
    };

    // Act
    let r_succ = poll_ready(run_claim_stage_consumer_contract(
        &deps_with_stub(&ok_stub),
        unexpected_success_params,
    ));
    let r_detail = poll_ready(run_claim_stage_consumer_contract(
        &deps_with_stub(&ok_stub),
        wrong_detail_params,
    ));
    let r_op = poll_ready(run_claim_stage_consumer_contract(
        &deps_with_stub(&wrong_op_stub),
        build_claim_stage_consumer_contract_params(Default::default()),
    ));
    let r_disp = poll_ready(run_claim_stage_consumer_contract(
        &deps_with_stub(&wrong_disp_stub),
        wrong_disp_params,
    ));
    let r_unconsumed = poll_ready(run_claim_stage_consumer_contract(
        &deps_with_stub(&bad_unconsumed_stub),
        bad_unconsumed_params,
    ));

    // Assert
    assert_eq!(
        r_succ,
        Err(ClaimStageContractViolation::UnexpectedSuccess {
            case_label: "refusal_succeeded".to_owned(),
            operation: ClaimStageOperation::ClaimEscrow,
        })
    );
    assert_eq!(
        r_detail,
        Err(ClaimStageContractViolation::WrongRefusalDetail {
            case_label: "wrong_detail".to_owned(),
            expected_detail: ClaimStageRefusalDetail::KeyPayloadMismatch,
            actual_detail: Some(ClaimStageRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
            }),
        })
    );
    assert_eq!(
        r_op,
        Err(ClaimStageContractViolation::OutputOperationMismatch {
            case_label: "default_claim_escrow_consumer_accepted_case".to_owned(),
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::RetireParameterSet,
        })
    );
    assert_eq!(
        r_disp,
        Err(ClaimStageContractViolation::WrongRefusalDisposition {
            case_label: "wrong_disp".to_owned(),
            expected_disposition: ClaimStageDisposition::ValueRefusal,
            actual_disposition: ClaimStageDisposition::PreEffectFailure,
        })
    );
    assert_eq!(
        r_unconsumed,
        Err(ClaimStageContractViolation::UnconsumedInputsMismatch {
            case_label: "missing_unconsumed".to_owned(),
            expected_form: ClaimStageUnconsumedInputForm::ClaimEscrow {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                handover_secret_form: None,
            },
            actual_form: ClaimStageUnconsumedInputForm::None,
        })
    );
} // consumer_contract_detects_refusal_and_accepted_violations

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-CONSUMER-CONTRACT-PASS
/// Contract: run_claim_stage_consumer_contract passes when accepted cases emit conforming outputs and both form/bound refusal and member malformed-value refusal cases return ValueRefusal with intact single-use input recovery, aggregating exact counts and recovered wrapper totals.
/// Arrange: consumer contract params with one accepted ClaimEscrow case, one form-refusal case recovering 1 SignedIntentProduct, and one member malformed-value refusal case recovering 2 ClaimEscrow wrappers (voucher + intent).
/// Act: invoke run_claim_stage_consumer_contract against a stub succeeding on the first call and returning opaque-source ValueRefusal with intact moved inputs on the malformed-value call.
/// Assert: returns Ok with exact ClaimStageConsumerContractReport counts, recovered_single_use_wrapper_count == 3, and verified_operations == {ClaimEscrow}.
#[test]
fn consumer_contract_passes_and_aggregates_recovered_single_use_wrappers() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedFirstThenValueRefusalMember);
    let deps = deps_with_stub(&stub);
    let params =
        build_claim_stage_consumer_contract_params(ClaimStageConsumerContractParamsOverrides {
            malformed_value_refusal_cases: Some(vec![build_claim_stage_consumer_refusal_case(
                ClaimStageConsumerRefusalCaseOverrides {
                    label: Some("malformed_voucher_payload_under_valid_form".to_owned()),
                    payload: Some(build_claim_stage_payload(Default::default())),
                    expected_refusal_detail: Some(None),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    // Act
    let report = poll_ready(run_claim_stage_consumer_contract(&deps, params))
        .expect("conforming consumer contract suite passes");

    // Assert
    assert_eq!(
        report,
        ClaimStageConsumerContractReport {
            accepted_case_count: 1,
            unaccepted_form_and_bound_refusal_count: 1,
            malformed_value_refusal_count: 1,
            recovered_single_use_wrapper_count: 3,
            verified_operations: BTreeSet::from([ClaimStageOperation::ClaimEscrow]),
        }
    );
} // consumer_contract_passes_and_aggregates_recovered_single_use_wrappers
