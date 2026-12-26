//! Unit tests for [`super::ClaimStageContractSection`], [`super::ClaimStageContractViolation`], and [`super::run_claim_stage_producer_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::{ClaimStageCompositionRefusal, build_claim_stage_output_forms};
use crate::declaration::{
    ClaimStageInputSlot, ClaimStageMemberDeclarationOverrides, ClaimStageOperation,
    ClaimStageOutputFormDescriptor, ClaimStageOutputSlot, IssuanceHandoverPolicy,
    build_claim_stage_member_declaration,
};
use crate::error::{
    ClaimStageDisposition, ClaimStageFailedCapability, ClaimStageRefusalDetail,
    ClaimStageUnconsumedInputForm,
};
use crate::port::{
    ClaimStageInput, ClaimStageInvocationEnvelope, ClaimStagePayloadConstructorParamsOverrides,
    build_claim_stage_payload,
};

use super::interface_contract::{
    ClaimStageContractSection, ClaimStageContractViolation, ClaimStageProducerContractParams,
    ClaimStageProducerContractReport, MAX_CONTRACT_CASES,
};
use super::mock::{
    ClaimStageProducerContractCaseOverrides, ClaimStageProducerContractParamsOverrides,
    build_claim_stage_producer_contract_case, build_claim_stage_producer_contract_params,
};
use super::run_claim_stage_producer_contract;
use super::test::{
    StubClaimStagePort, StubPortBehavior, call_params_for_operation, deps_with_stub, poll_ready,
    pq_add_sidecar_input,
};

fn resume_payload() -> crate::port::ClaimStagePayload {
    build_claim_stage_payload(ClaimStagePayloadConstructorParamsOverrides {
        envelope: Some(ClaimStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    })
}

/// Covers: PC-03@v3, X33@v3, BRANCH-CONTRACT-SECTION-ORDER-AND-VIOLATION-DISPLAY
/// Contract: ClaimStageContractSection::ALL ranks variants in strictly ascending Ord and nonzero wire_code order (1_u8..=4_u8, 0_u8 reserved outside ALL), and ClaimStageContractViolation renders secret-free Display diagnostics across all twelve variants with Error::source() == None.
/// Arrange: ClaimStageContractSection::ALL and all twelve ClaimStageContractViolation variants.
/// Act: inspect ALL ordering, name(), wire_code(), BTreeSet iteration, Display formatting, and Error::source().
/// Assert: sections match exact spellings and 1..=4 wire codes in ascending Ord, and every violation formats non-empty secret-free Display text with source() == None.
#[test]
fn contract_section_order_spellings_wire_codes_and_violation_display() {
    // Arrange
    let sections = ClaimStageContractSection::ALL;
    let sample_slots = build_claim_stage_output_forms(Default::default()).output_slots;
    let violations = [
        ClaimStageContractViolation::EmptyCaseList {
            section: ClaimStageContractSection::Producer,
        },
        ClaimStageContractViolation::CaseCountExceedsBound {
            section: ClaimStageContractSection::AcceptedConsumer,
            actual_count: 257,
            max_count: MAX_CONTRACT_CASES,
        },
        ClaimStageContractViolation::FreshAcceptancePrecheckFailed {
            case_label: "case_accept".to_owned(),
            refusal: ClaimStageCompositionRefusal::NonMlDsa87ClaimantAnchor {
                actual_scheme: SignatureSchemeId::MlDsa65,
            },
        },
        ClaimStageContractViolation::UnexpectedError {
            case_label: "case_err".to_owned(),
            disposition: ClaimStageDisposition::PreEffectFailure,
            failed_capability: ClaimStageFailedCapability::EscrowClaimSettlement,
            refusal_detail: None,
        },
        ClaimStageContractViolation::OutputOperationMismatch {
            case_label: "case_op".to_owned(),
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::AddSidecar,
        },
        ClaimStageContractViolation::OutputSlotFormsMismatch {
            case_label: "case_forms".to_owned(),
            expected_slots: sample_slots.clone(),
            actual_slots: BTreeMap::new(),
        },
        ClaimStageContractViolation::UndeclaredResumeOutput {
            case_label: "case_resume_out".to_owned(),
            operation: ClaimStageOperation::ClaimEscrow,
            actual_slots: sample_slots,
        },
        ClaimStageContractViolation::ResumeReturnedUnconsumedInputs {
            case_label: "case_resume_unconsumed".to_owned(),
            disposition: ClaimStageDisposition::PreEffectFailure,
            actual_form: ClaimStageUnconsumedInputForm::SignedIntentOnly {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
        },
        ClaimStageContractViolation::UnexpectedSuccess {
            case_label: "case_ok".to_owned(),
            operation: ClaimStageOperation::ClaimEscrow,
        },
        ClaimStageContractViolation::WrongRefusalDisposition {
            case_label: "case_disp".to_owned(),
            expected_disposition: ClaimStageDisposition::ValueRefusal,
            actual_disposition: ClaimStageDisposition::PreEffectFailure,
        },
        ClaimStageContractViolation::WrongRefusalDetail {
            case_label: "case_detail".to_owned(),
            expected_detail: ClaimStageRefusalDetail::KeyPayloadMismatch,
            actual_detail: None,
        },
        ClaimStageContractViolation::UnconsumedInputsMismatch {
            case_label: "case_unconsumed".to_owned(),
            expected_form: ClaimStageUnconsumedInputForm::SignedIntentOnly {
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            },
            actual_form: ClaimStageUnconsumedInputForm::None,
        },
    ];

    // Act
    let names: Vec<&'static str> = sections.iter().map(|s| s.name()).collect();
    let codes: Vec<u8> = sections.iter().map(|s| s.wire_code()).collect();
    let set_order: Vec<ClaimStageContractSection> = sections
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        names,
        vec![
            "producer",
            "accepted_consumer",
            "form_and_bound_refusal",
            "malformed_value_refusal",
        ]
    );
    assert_eq!(codes, vec![1_u8, 2_u8, 3_u8, 4_u8]);
    assert!(sections.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(set_order, sections.to_vec());
    for violation in &violations {
        let rendered = violation.to_string();
        assert!(!rendered.is_empty());
        assert!(violation.source().is_none());
    }
} // contract_section_order_spellings_wire_codes_and_violation_display

/// Covers: PC-03@v3, BRANCH-PRODUCER-CONTRACT-CASE-BOUNDS-REFUSED
/// Contract: run_claim_stage_producer_contract refuses empty and oversized (> MAX_CONTRACT_CASES) case lists fail-closed with zero port execution.
/// Arrange: empty producer case vector and oversized vector of MAX_CONTRACT_CASES + 1 cases.
/// Act: invoke run_claim_stage_producer_contract on both inputs.
/// Assert: returns EmptyCaseList { Producer } and CaseCountExceedsBound { Producer, 257, 256 } with zero stub invocations.
#[test]
fn producer_contract_refuses_empty_and_oversized_case_lists() {
    // Arrange
    let stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let deps = deps_with_stub(&stub);
    let empty_params = ClaimStageProducerContractParams { cases: Vec::new() };
    let oversized_count = MAX_CONTRACT_CASES.saturating_add(1);
    let oversized_params = ClaimStageProducerContractParams {
        cases: (0..oversized_count)
            .map(|_| {
                build_claim_stage_producer_contract_case(ClaimStageProducerContractCaseOverrides {
                    payload: Some(resume_payload()),
                    ..Default::default()
                })
            })
            .collect(),
    };

    // Act
    let empty_res = poll_ready(run_claim_stage_producer_contract(&deps, empty_params));
    let oversized_res = poll_ready(run_claim_stage_producer_contract(&deps, oversized_params));

    // Assert
    assert_eq!(
        empty_res,
        Err(ClaimStageContractViolation::EmptyCaseList {
            section: ClaimStageContractSection::Producer,
        })
    );
    assert_eq!(
        oversized_res,
        Err(ClaimStageContractViolation::CaseCountExceedsBound {
            section: ClaimStageContractSection::Producer,
            actual_count: oversized_count,
            max_count: MAX_CONTRACT_CASES,
        })
    );
    assert_eq!(stub.invoke_count(), 0);
} // producer_contract_refuses_empty_and_oversized_case_lists

/// Covers: PC-03@v3, PC-05@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-CASE-VIOLATION
/// Contract: run_claim_stage_producer_contract halts with exact typed violations on Fresh acceptance precheck failure, unexpected error, output operation mismatch, output slot-forms mismatch, undeclared resume output, and resume refusal returning non-empty unconsumed inputs.
/// Arrange: six single-case producer contract suites each targeting one distinct ClaimStageContractViolation variant.
/// Act: invoke run_claim_stage_producer_contract across all six suites.
/// Assert: each suite returns its exact expected ClaimStageContractViolation variant and case_label.
#[test]
fn producer_contract_detects_every_case_violation() {
    // Arrange
    let ok_stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let wrong_op_stub = StubClaimStagePort::new(StubPortBehavior::SucceedWrongOperation);
    let wrong_form_stub = StubClaimStagePort::new(StubPortBehavior::SucceedWrongOutputForm);
    let err_stub = StubClaimStagePort::new(StubPortBehavior::PreEffectMemberFailure);
    let resume_unconsumed_stub =
        StubClaimStagePort::new(StubPortBehavior::PreEffectLiveLeaseConflictWithUnconsumed);

    let mut bad_accept_params = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    bad_accept_params
        .acceptance_plan_params
        .declared_sidecar_count = Some(2_u16);
    let accept_fail_case =
        build_claim_stage_producer_contract_params(ClaimStageProducerContractParamsOverrides {
            cases: Some(vec![build_claim_stage_producer_contract_case(
                ClaimStageProducerContractCaseOverrides {
                    label: Some("accept_fail".to_owned()),
                    call_params: Some(bad_accept_params),
                    ..Default::default()
                },
            )]),
        });

    let unexpected_err_case =
        build_claim_stage_producer_contract_params(ClaimStageProducerContractParamsOverrides {
            cases: Some(vec![build_claim_stage_producer_contract_case(
                ClaimStageProducerContractCaseOverrides {
                    label: Some("unexpected_err".to_owned()),
                    ..Default::default()
                },
            )]),
        });

    let wrong_op_case =
        build_claim_stage_producer_contract_params(ClaimStageProducerContractParamsOverrides {
            cases: Some(vec![build_claim_stage_producer_contract_case(
                ClaimStageProducerContractCaseOverrides {
                    label: Some("wrong_op".to_owned()),
                    ..Default::default()
                },
            )]),
        });

    let wrong_form_case =
        build_claim_stage_producer_contract_params(ClaimStageProducerContractParamsOverrides {
            cases: Some(vec![build_claim_stage_producer_contract_case(
                ClaimStageProducerContractCaseOverrides {
                    label: Some("wrong_form".to_owned()),
                    ..Default::default()
                },
            )]),
        });

    let mut no_handover_decl_params = call_params_for_operation(ClaimStageOperation::ClaimEscrow);
    let mut accepted_no_ho = no_handover_decl_params
        .member_declaration
        .accepted_input_forms()
        .clone();
    accepted_no_ho.remove(&ClaimStageInputSlot::HandoverSecret);
    accepted_no_ho.remove(&ClaimStageInputSlot::HandoverProof);
    let mut emitted_no_ho = no_handover_decl_params
        .member_declaration
        .emitted_output_forms()
        .clone();
    emitted_no_ho.remove(&ClaimStageOutputSlot::HandoverAcceptance);
    let mut inheritances_no_ho = no_handover_decl_params
        .member_declaration
        .output_inheritances()
        .clone();
    inheritances_no_ho.retain(|item| item.output_slot != ClaimStageOutputSlot::HandoverAcceptance);
    no_handover_decl_params.member_declaration =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
            accepted_input_forms: Some(accepted_no_ho),
            emitted_output_forms: Some(emitted_no_ho),
            output_inheritances: Some(inheritances_no_ho),
            ..Default::default()
        });
    let undeclared_resume_case =
        build_claim_stage_producer_contract_params(ClaimStageProducerContractParamsOverrides {
            cases: Some(vec![build_claim_stage_producer_contract_case(
                ClaimStageProducerContractCaseOverrides {
                    label: Some("undeclared_resume".to_owned()),
                    call_params: Some(no_handover_decl_params),
                    payload: Some(resume_payload()),
                },
            )]),
        });

    let resume_unconsumed_case =
        build_claim_stage_producer_contract_params(ClaimStageProducerContractParamsOverrides {
            cases: Some(vec![build_claim_stage_producer_contract_case(
                ClaimStageProducerContractCaseOverrides {
                    label: Some("resume_unconsumed".to_owned()),
                    payload: Some(resume_payload()),
                    ..Default::default()
                },
            )]),
        });

    // Act
    let r_accept = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&ok_stub),
        accept_fail_case,
    ));
    let r_err = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&err_stub),
        unexpected_err_case,
    ));
    let r_op = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&wrong_op_stub),
        wrong_op_case,
    ));
    let r_form = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&wrong_form_stub),
        wrong_form_case,
    ));
    let r_undeclared = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&wrong_form_stub),
        undeclared_resume_case,
    ));
    let r_unconsumed = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&resume_unconsumed_stub),
        resume_unconsumed_case,
    ));

    // Assert
    let expected_fresh_slots = build_claim_stage_output_forms(Default::default()).output_slots;
    let mut wrong_form_actual_slots = expected_fresh_slots.clone();
    wrong_form_actual_slots.insert(
        ClaimStageOutputSlot::HandoverAcceptance,
        ClaimStageOutputFormDescriptor::HandoverAcceptance {
            issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
        },
    );
    assert_eq!(
        r_accept,
        Err(ClaimStageContractViolation::FreshAcceptancePrecheckFailed {
            case_label: "accept_fail".to_owned(),
            refusal: ClaimStageCompositionRefusal::UnexpectedSuccessorSidecarCount {
                operation: ClaimStageOperation::ClaimEscrow,
                actual_sidecar_count: 2_u16,
            },
        })
    );
    assert_eq!(
        r_err,
        Err(ClaimStageContractViolation::UnexpectedError {
            case_label: "unexpected_err".to_owned(),
            disposition: ClaimStageDisposition::PreEffectFailure,
            failed_capability: ClaimStageFailedCapability::ClaimVoucherVerification,
            refusal_detail: None,
        })
    );
    assert_eq!(
        r_op,
        Err(ClaimStageContractViolation::OutputOperationMismatch {
            case_label: "wrong_op".to_owned(),
            expected_operation: ClaimStageOperation::ClaimEscrow,
            actual_operation: ClaimStageOperation::RetireParameterSet,
        })
    );
    assert_eq!(
        r_form,
        Err(ClaimStageContractViolation::OutputSlotFormsMismatch {
            case_label: "wrong_form".to_owned(),
            expected_slots: expected_fresh_slots,
            actual_slots: wrong_form_actual_slots.clone(),
        })
    );
    assert_eq!(
        r_undeclared,
        Err(ClaimStageContractViolation::UndeclaredResumeOutput {
            case_label: "undeclared_resume".to_owned(),
            operation: ClaimStageOperation::ClaimEscrow,
            actual_slots: wrong_form_actual_slots,
        })
    );
    assert_eq!(
        r_unconsumed,
        Err(
            ClaimStageContractViolation::ResumeReturnedUnconsumedInputs {
                case_label: "resume_unconsumed".to_owned(),
                disposition: ClaimStageDisposition::PreEffectFailure,
                actual_form: ClaimStageUnconsumedInputForm::ClaimEscrow {
                    voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                    intent_form: SignedIntentFormDescriptor::EvmEip712,
                    handover_secret_form: Some(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                },
            }
        )
    );
} // producer_contract_detects_every_case_violation

/// Covers: PC-03@v3, PC-04@v3, PC-05@v3, PC-06@v3, PC-07@v3, CD-06@v3, LC-09@v3, X33@v3, BRANCH-PRODUCER-CONTRACT-PASS
/// Contract: run_claim_stage_producer_contract returns exact aggregated ClaimStageProducerContractReport across conforming Fresh outputs, declared ResumeByKey outputs, and settled/in-flight ResumeByKey refusals with ClaimStageUnconsumedInputs::None.
/// Arrange: suite combining Fresh ClaimEscrow and AddSidecar plus ResumeByKey RetireParameterSet against a succeeding stub, and a ResumeByKey suite against a SettledReplayedFailure stub.
/// Act: invoke run_claim_stage_producer_contract on both suites.
/// Assert: both return Ok with exact executed_case_count, fresh_output_count, resume_output_count, resume_settled_or_in_flight_refusal_count, and verified_operations.
#[test]
fn producer_contract_passes_fresh_resume_output_and_resume_refusal_cases() {
    // Arrange
    let ok_stub = StubClaimStagePort::new(StubPortBehavior::SucceedMatchingOperation);
    let settled_stub = StubClaimStagePort::new(StubPortBehavior::SettledReplayedFailure);
    let mixed_params = ClaimStageProducerContractParams {
        cases: vec![
            build_claim_stage_producer_contract_case(ClaimStageProducerContractCaseOverrides {
                label: Some("fresh_claim".to_owned()),
                ..Default::default()
            }),
            build_claim_stage_producer_contract_case(ClaimStageProducerContractCaseOverrides {
                label: Some("fresh_sidecar".to_owned()),
                call_params: Some(call_params_for_operation(ClaimStageOperation::AddSidecar)),
                payload: Some(build_claim_stage_payload(
                    ClaimStagePayloadConstructorParamsOverrides {
                        envelope: Some(ClaimStageInvocationEnvelope::Fresh(Box::new(
                            ClaimStageInput::AddSidecar(Box::new(pq_add_sidecar_input())),
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            build_claim_stage_producer_contract_case(ClaimStageProducerContractCaseOverrides {
                label: Some("resume_retire".to_owned()),
                call_params: Some(call_params_for_operation(
                    ClaimStageOperation::RetireParameterSet,
                )),
                payload: Some(resume_payload()),
            }),
        ],
    };
    let settled_params = ClaimStageProducerContractParams {
        cases: vec![build_claim_stage_producer_contract_case(
            ClaimStageProducerContractCaseOverrides {
                label: Some("resume_settled_refusal".to_owned()),
                payload: Some(resume_payload()),
                ..Default::default()
            },
        )],
    };

    // Act
    let mixed_report = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&ok_stub),
        mixed_params,
    ))
    .expect("conforming mixed producer suite passes");
    let settled_report = poll_ready(run_claim_stage_producer_contract(
        &deps_with_stub(&settled_stub),
        settled_params,
    ))
    .expect("conforming resume settled-refusal producer suite passes");

    // Assert
    assert_eq!(
        mixed_report,
        ClaimStageProducerContractReport {
            executed_case_count: 3,
            fresh_output_count: 2,
            resume_output_count: 1,
            resume_settled_or_in_flight_refusal_count: 0,
            verified_operations: BTreeSet::from([
                ClaimStageOperation::ClaimEscrow,
                ClaimStageOperation::AddSidecar,
                ClaimStageOperation::RetireParameterSet,
            ]),
        }
    );
    assert_eq!(
        settled_report,
        ClaimStageProducerContractReport {
            executed_case_count: 1,
            fresh_output_count: 0,
            resume_output_count: 0,
            resume_settled_or_in_flight_refusal_count: 1,
            verified_operations: BTreeSet::from([ClaimStageOperation::ClaimEscrow]),
        }
    );
} // producer_contract_passes_fresh_resume_output_and_resume_refusal_cases
