//! Unit tests covering empty-section checks, accepted-section failure propagation, and refused-form verification of `run_claim_verifier_consumer_contract` in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use crate::acceptance::ClaimVerifierKeyStatusExpectation;
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPlanParamsConstructorParamsOverrides, VerifierKeyStatus,
    build_claim_verifier_output, build_claim_verifier_plan_params,
    build_claim_voucher_request_input, build_issued_voucher_output_form,
    build_verifier_key_query_input_form, build_voucher_request_input_form,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};

use super::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractPayload, ClaimVerifierConsumerContractSection,
    ClaimVerifierConsumerRefusedFormCase, ClaimVerifierProducerContractError,
};
use super::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierConsumerContractDepsOverrides,
    ClaimVerifierConsumerContractParamsOverrides, ClaimVerifierConsumerContractPayloadOverrides,
    ClaimVerifierConsumerRefusedFormCaseOverrides, ClaimVerifierProducerContractCaseOverrides,
    build_claim_verifier_call_deps, build_claim_verifier_consumer_contract_deps,
    build_claim_verifier_consumer_contract_params, build_claim_verifier_consumer_contract_payload,
    build_claim_verifier_consumer_refused_form_case,
    build_claim_verifier_consumer_value_refusal_case, build_claim_verifier_producer_contract_case,
};
use super::run_claim_verifier_consumer_contract;
use super::test_conforming_port::ConformingTestPort;
use super::test_fixtures::build_test_context;
use super::test_harness::{OpaqueTestMemberError, ScriptedPort, extract_unconsumed, poll_ready};

/// Covers: PC-03, PC-06@v2, BRANCH-CONSUMER-EMPTY-SECTION, BRANCH-CONSUMER-ACCEPTED-FAILED
/// Contract: run_claim_verifier_consumer_contract checks empty sections in ClaimVerifierConsumerContractSection::ALL order and propagates accepted-section failures wrapped in ProducerContractFailure.
/// Arrange: payloads with empty Accepted, RefusedForm, or ValueRefusal sections, plus a full-section payload whose accepted case fails dispatch on empty call_deps.
/// Act: invoke run_claim_verifier_consumer_contract for all four payloads.
/// Assert: empty sections return EmptySection for Accepted, RefusedForm, and ValueRefusal in order, and the fourth equals the whole expected ProducerContractFailure(ClaimVerifier { case_index: 0, error }) with None member_source and exact recovered SingleUseWrapper.
#[test]
fn consumer_contract_refuses_empty_sections_and_propagates_accepted_failure()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let deps = build_claim_verifier_consumer_contract_deps(
        ClaimVerifierConsumerContractDepsOverrides::default(),
    );
    let params = build_claim_verifier_consumer_contract_params(
        ClaimVerifierConsumerContractParamsOverrides::default(),
    );
    let empty_accepted = build_claim_verifier_consumer_contract_payload(
        ClaimVerifierConsumerContractPayloadOverrides {
            accepted_cases: Some(Vec::new()),
            ..Default::default()
        },
    );
    let empty_refused = build_claim_verifier_consumer_contract_payload(
        ClaimVerifierConsumerContractPayloadOverrides {
            refused_form_cases: Some(Vec::new()),
            ..Default::default()
        },
    );
    let empty_value = build_claim_verifier_consumer_contract_payload(
        ClaimVerifierConsumerContractPayloadOverrides {
            value_refusal_cases: Some(Vec::new()),
            ..Default::default()
        },
    );
    let failing_accepted = build_claim_verifier_consumer_contract_payload(
        ClaimVerifierConsumerContractPayloadOverrides::default(),
    );

    // Act
    let r1 = poll_ready(run_claim_verifier_consumer_contract(
        &deps,
        params.clone(),
        empty_accepted,
    ))?;
    let r2 = poll_ready(run_claim_verifier_consumer_contract(
        &deps,
        params.clone(),
        empty_refused,
    ))?;
    let r3 = poll_ready(run_claim_verifier_consumer_contract(
        &deps,
        params.clone(),
        empty_value,
    ))?;
    let r4 = poll_ready(run_claim_verifier_consumer_contract(
        &deps,
        params,
        failing_accepted,
    ))?;

    // Assert
    assert_eq!(
        r1,
        Err(ClaimVerifierConsumerContractError::EmptySection {
            section: ClaimVerifierConsumerContractSection::Accepted,
        })
    );
    assert_eq!(
        r2,
        Err(ClaimVerifierConsumerContractError::EmptySection {
            section: ClaimVerifierConsumerContractSection::RefusedForm,
        })
    );
    assert_eq!(
        r3,
        Err(ClaimVerifierConsumerContractError::EmptySection {
            section: ClaimVerifierConsumerContractSection::ValueRefusal,
        })
    );
    let expected_r4_err = ClaimVerifierConsumerContractError::ProducerContractFailure(
        ClaimVerifierProducerContractError::ClaimVerifier {
            case_index: 0,
            error: ClaimVerifierError::family_refusal(ClaimVerifierRefusalConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_claim_voucher_request_input(Default::default())
                        .into_parts()
                        .raw_proof_material,
                )),
                detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
            }),
        },
    );
    assert_eq!(r4, Err(expected_r4_err));
    match r4 {
        Err(ClaimVerifierConsumerContractError::ProducerContractFailure(
            ClaimVerifierProducerContractError::ClaimVerifier { error, .. },
        )) => {
            assert!(error.member_source().is_none());
            assert_eq!(
                error.into_unconsumed(),
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_claim_voucher_request_input(Default::default())
                        .into_parts()
                        .raw_proof_material,
                ))
            );
        }
        Ok(_)
        | Err(
            ClaimVerifierConsumerContractError::EmptySection { .. }
            | ClaimVerifierConsumerContractError::PlanMemberMismatch { .. }
            | ClaimVerifierConsumerContractError::ProducerContractFailure(
                ClaimVerifierProducerContractError::EmptyCases
                | ClaimVerifierProducerContractError::PlanMemberMismatch { .. }
                | ClaimVerifierProducerContractError::AcceptanceRefused { .. }
                | ClaimVerifierProducerContractError::OutputFormMismatch { .. }
                | ClaimVerifierProducerContractError::VoucherDecodeFailed { .. }
                | ClaimVerifierProducerContractError::ProofMaterialCommitReceiptMismatch { .. }
                | ClaimVerifierProducerContractError::VoucherMetadataMismatch { .. }
                | ClaimVerifierProducerContractError::QueriedKeysFilterMismatch { .. },
            )
            | ClaimVerifierConsumerContractError::RefusedFormUnexpectedlyAdmitted { .. }
            | ClaimVerifierConsumerContractError::RefusedFormRuntimePayloadFormMismatch { .. }
            | ClaimVerifierConsumerContractError::RefusedFormUnexpectedSuccess { .. }
            | ClaimVerifierConsumerContractError::ValueRefusalAcceptanceRefused { .. }
            | ClaimVerifierConsumerContractError::ValueRefusalUnexpectedSuccess { .. }
            | ClaimVerifierConsumerContractError::UnexpectedErrorDisposition { .. }
            | ClaimVerifierConsumerContractError::UnconsumedInputNotRecovered { .. },
        ) => return Err("expected ProducerContractFailure(ClaimVerifier)".into()),
    }
    Ok(())
} // consumer_contract_refuses_empty_sections_and_propagates_accepted_failure

/// Covers: PC-03, PC-06@v2, PC-07, XA-11, BRANCH-CONSUMER-REFUSED-FORM-INVALID-OR-ADMITTED, BRANCH-CONSUMER-REFUSED-FORM-RUNTIME-FAILED
/// Contract: refused-form section fails on unexpectedly admitted forms, runtime payload form mismatch, unexpected runtime success, wrong error disposition, and lost single-use input.
/// Arrange: ConformingTestPort for pre-dispatch checks plus scripted ports returning Ok, PreEffectFailure, or ValueRefusal with VoucherRequest(None) on the refused-form runtime call.
/// Act: run_claim_verifier_consumer_contract over each of the five refused-form fault cases.
/// Assert: each of the five fault cases equals its whole expected typed error (RefusedFormUnexpectedlyAdmitted, RefusedFormRuntimePayloadFormMismatch, RefusedFormUnexpectedSuccess, UnexpectedErrorDisposition with downcastable OpaqueTestMemberError source and exact recovered SingleUseWrapper, and UnconsumedInputNotRecovered).
#[test]
fn consumer_contract_enforces_refused_form_acceptance_and_runtime_recovery()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let params = build_claim_verifier_consumer_contract_params(
        ClaimVerifierConsumerContractParamsOverrides::default(),
    );
    let conforming = ConformingTestPort::shared(params.declaration.clone());
    let conforming_deps = ClaimVerifierConsumerContractDeps {
        call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
            members: Some(BTreeMap::from([(
                ClaimVerifierIdentifier::Attestor,
                conforming,
            )])),
        }),
    };
    let make_accepted = || {
        vec![build_claim_verifier_producer_contract_case(
            ClaimVerifierProducerContractCaseOverrides {
                payload: Some(ClaimVerifierPayload {
                    context: build_test_context(),
                    body: ClaimVerifierPayloadBody::VoucherRequest(
                        build_claim_voucher_request_input(Default::default()),
                    ),
                }),
                ..Default::default()
            },
        )]
    };

    let admitted_refused_case = build_claim_verifier_consumer_refused_form_case(
        ClaimVerifierConsumerRefusedFormCaseOverrides {
            input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                build_voucher_request_input_form(Default::default()),
            )),
            key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status: VerifierKeyStatus::Active,
                classical_key_status: VerifierKeyStatus::Active,
            }),
            ..Default::default()
        },
    );
    let mismatched_runtime_case = build_claim_verifier_consumer_refused_form_case(
        ClaimVerifierConsumerRefusedFormCaseOverrides {
            runtime_payload: Some(Some(ClaimVerifierPayload {
                context: build_test_context(),
                body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
                    Default::default(),
                )),
            })),
            ..Default::default()
        },
    );

    let make_runtime_refused_case = || {
        let plan_verify =
            build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                ..Default::default()
            });
        let req_payload = ClaimVerifierPayload {
            context: build_test_context(),
            body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
                Default::default(),
            )),
        };
        ClaimVerifierConsumerRefusedFormCase {
            plan_params: plan_verify,
            input_form: req_payload.input_form_descriptor(),
            key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status: VerifierKeyStatus::Active,
                classical_key_status: VerifierKeyStatus::Active,
            },
            runtime_payload: Some(req_payload),
        }
    };

    let decl_a = params.declaration.clone();
    let ok_on_verify_port = ScriptedPort::shared(move |port_params, payload| {
        if port_params.plan_params.operation_kind() == ClaimVerifierOperationKind::VerifyVoucher {
            return Ok(build_claim_verifier_output(Default::default()));
        }
        let member_id = port_params.plan_params.member_id();
        poll_ready(ConformingTestPort::shared(decl_a.clone()).invoke(port_params, payload))
            .unwrap_or_else(|_| {
                Err(ClaimVerifierError::family_refusal(
                    ClaimVerifierRefusalConstructorParams {
                        member_id,
                        unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                        detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
                    },
                ))
            })
    });
    let decl_b = params.declaration.clone();
    let pre_effect_on_verify_port = ScriptedPort::shared(move |port_params, payload| {
        if port_params.plan_params.operation_kind() == ClaimVerifierOperationKind::VerifyVoucher {
            return Err(ClaimVerifierError::pre_effect_failure(
                ClaimVerifierMemberErrorConstructorParams {
                    member_id: port_params.plan_params.member_id(),
                    unconsumed: extract_unconsumed(payload.body),
                    source: Box::new(OpaqueTestMemberError {
                        code: 503,
                        private_detail: String::from("wrong-disp"),
                    }),
                },
            ));
        }
        let member_id = port_params.plan_params.member_id();
        poll_ready(ConformingTestPort::shared(decl_b.clone()).invoke(port_params, payload))
            .unwrap_or_else(|_| {
                Err(ClaimVerifierError::family_refusal(
                    ClaimVerifierRefusalConstructorParams {
                        member_id,
                        unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                        detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
                    },
                ))
            })
    });
    let decl_c = params.declaration.clone();
    let lost_input_on_verify_port = ScriptedPort::shared(move |port_params, payload| {
        if port_params.plan_params.operation_kind() == ClaimVerifierOperationKind::VerifyVoucher {
            return Err(ClaimVerifierError::family_refusal(
                ClaimVerifierRefusalConstructorParams {
                    member_id: port_params.plan_params.member_id(),
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(None),
                    detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
                },
            ));
        }
        let member_id = port_params.plan_params.member_id();
        poll_ready(ConformingTestPort::shared(decl_c.clone()).invoke(port_params, payload))
            .unwrap_or_else(|_| {
                Err(ClaimVerifierError::family_refusal(
                    ClaimVerifierRefusalConstructorParams {
                        member_id,
                        unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                        detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
                    },
                ))
            })
    });

    // Act
    let r_admitted = poll_ready(run_claim_verifier_consumer_contract(
        &conforming_deps,
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted(),
            refused_form_cases: vec![admitted_refused_case],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;
    let r_mismatch = poll_ready(run_claim_verifier_consumer_contract(
        &conforming_deps,
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted(),
            refused_form_cases: vec![mismatched_runtime_case],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;
    let r_success = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    ok_on_verify_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted(),
            refused_form_cases: vec![make_runtime_refused_case()],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;
    let r_wrong_disp = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    pre_effect_on_verify_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted(),
            refused_form_cases: vec![make_runtime_refused_case()],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;
    let r_lost = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    lost_input_on_verify_port,
                )])),
            }),
        },
        params,
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted(),
            refused_form_cases: vec![make_runtime_refused_case()],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;

    // Assert
    assert_eq!(
        r_admitted,
        Err(
            ClaimVerifierConsumerContractError::RefusedFormUnexpectedlyAdmitted {
                case_index: 0,
                computed_output_form: ClaimVerifierOutputFormDescriptor::IssuedVoucher(
                    build_issued_voucher_output_form(Default::default()),
                ),
            }
        )
    );
    assert_eq!(
        r_mismatch,
        Err(
            ClaimVerifierConsumerContractError::RefusedFormRuntimePayloadFormMismatch {
                case_index: 0,
                expected_input_form: ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(Default::default()),
                ),
                actual_input_form: ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(Default::default()),
                ),
            }
        )
    );
    assert_eq!(
        r_success,
        Err(
            ClaimVerifierConsumerContractError::RefusedFormUnexpectedSuccess {
                case_index: 0,
                output_form: ClaimVerifierOutputFormDescriptor::IssuedVoucher(
                    build_issued_voucher_output_form(Default::default()),
                ),
            }
        )
    );
    let expected_wrong_disp_source = OpaqueTestMemberError {
        code: 503,
        private_detail: String::from("wrong-disp"),
    };
    let expected_wrong_disp_err = ClaimVerifierConsumerContractError::UnexpectedErrorDisposition {
        section: ClaimVerifierConsumerContractSection::RefusedForm,
        case_index: 0,
        expected_disposition: ClaimVerifierDisposition::ValueRefusal,
        error: ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                build_claim_voucher_request_input(Default::default())
                    .into_parts()
                    .raw_proof_material,
            )),
            source: Box::new(expected_wrong_disp_source.clone()),
        }),
    };
    assert_eq!(r_wrong_disp, Err(expected_wrong_disp_err));
    match r_wrong_disp {
        Err(ClaimVerifierConsumerContractError::UnexpectedErrorDisposition { error, .. }) => {
            assert_eq!(
                error
                    .member_source()
                    .and_then(|src| src.downcast_ref::<OpaqueTestMemberError>()),
                Some(&expected_wrong_disp_source)
            );
            assert_eq!(
                error
                    .source()
                    .and_then(|src| src.downcast_ref::<OpaqueTestMemberError>()),
                Some(&expected_wrong_disp_source)
            );
            assert_eq!(
                error.into_unconsumed(),
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_claim_voucher_request_input(Default::default())
                        .into_parts()
                        .raw_proof_material,
                ))
            );
        }
        Ok(_)
        | Err(
            ClaimVerifierConsumerContractError::EmptySection { .. }
            | ClaimVerifierConsumerContractError::PlanMemberMismatch { .. }
            | ClaimVerifierConsumerContractError::ProducerContractFailure(_)
            | ClaimVerifierConsumerContractError::RefusedFormUnexpectedlyAdmitted { .. }
            | ClaimVerifierConsumerContractError::RefusedFormRuntimePayloadFormMismatch { .. }
            | ClaimVerifierConsumerContractError::RefusedFormUnexpectedSuccess { .. }
            | ClaimVerifierConsumerContractError::ValueRefusalAcceptanceRefused { .. }
            | ClaimVerifierConsumerContractError::ValueRefusalUnexpectedSuccess { .. }
            | ClaimVerifierConsumerContractError::UnconsumedInputNotRecovered { .. },
        ) => return Err("expected UnexpectedErrorDisposition".into()),
    }
    assert_eq!(
        r_lost,
        Err(
            ClaimVerifierConsumerContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierConsumerContractSection::RefusedForm,
                case_index: 0,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            }
        )
    );
    Ok(())
} // consumer_contract_enforces_refused_form_acceptance_and_runtime_recovery
