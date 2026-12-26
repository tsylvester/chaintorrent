//! Unit tests covering the value-refusal section and full three-section verification of `run_claim_verifier_consumer_contract` in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, arb_malformed_claim_voucher_product,
};

use crate::acceptance::{ClaimVerifierCompositionRefusal, ClaimVerifierKeyStatusExpectation};
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor,
    ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPlanParamsConstructorParamsOverrides, VerifierKeyStatus,
    build_claim_verifier_plan_params, build_claim_voucher_request_input,
    build_claim_voucher_verification_input, build_verified_voucher_output_form,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};

use super::interface_contract::{
    ClaimVerifierConsumerContractDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractFn, ClaimVerifierConsumerContractPayload,
    ClaimVerifierConsumerContractSection, ClaimVerifierConsumerContractSuccessReturn,
    ClaimVerifierConsumerRefusedFormCase, ClaimVerifierConsumerValueRefusalCase,
    ClaimVerifierProducerContractCase,
};
use super::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierConsumerContractParamsOverrides,
    ClaimVerifierConsumerValueRefusalCaseOverrides, ClaimVerifierProducerContractCaseOverrides,
    build_claim_verifier_call_deps, build_claim_verifier_consumer_contract_params,
    build_claim_verifier_consumer_contract_payload,
    build_claim_verifier_consumer_refused_form_case,
    build_claim_verifier_consumer_value_refusal_case, build_claim_verifier_producer_contract_case,
    mock_run_claim_verifier_consumer_contract,
};
use super::run_claim_verifier_consumer_contract;
use super::test_conforming_port::ConformingTestPort;
use super::test_fixtures::{
    build_matching_base_dual_voucher, build_test_context, build_verify_base_plan_and_payload,
};
use super::test_harness::{OpaqueTestMemberError, ScriptedPort, extract_unconsumed, poll_ready};

fn sample_malformed_voucher(
    form: ClaimVoucherFormDescriptor,
) -> Result<ClaimVoucherProduct, Box<dyn Error>> {
    let mut runner = TestRunner::deterministic();
    let tree = arb_malformed_claim_voucher_product(form)
        .new_tree(&mut runner)
        .map_err(|reason| format!("malformed voucher strategy failed: {reason}"))?;
    Ok(tree.current())
}

/// Covers: PC-03, PC-04, PC-06@v2, PC-07, XA-11, X33, BRANCH-CONSUMER-VALUE-REFUSAL-INVALID-OR-NOT-ADMITTED, BRANCH-CONSUMER-VALUE-REFUSAL-RUNTIME-FAILED, BRANCH-CONSUMER-ALL-SECTIONS-VERIFIED
/// Contract: value-refusal section requires an accepted outer form descriptor, rejects unexpected success / wrong disposition / lost single-use voucher, and succeeds across malformed vouchers (arb_malformed_claim_voucher_product), revoked keys (PC-07), and explicit VoucherNonce replays (X33).
/// Arrange: ConformingTestPort plus scripted fault ports for value-refusal section errors, and a full three-section suite exercising malformed vouchers, revoked keys, and nonce replay.
/// Act: run_claim_verifier_consumer_contract on the four failure paths, the full conforming suite, and mock_run_claim_verifier_consumer_contract.
/// Assert: each failure path equals its whole expected typed error (including downcastable OpaqueTestMemberError source and exact recovered ClaimVoucherProduct on UnexpectedErrorDisposition), the conforming run returns Ok with exact verified section counts (2, 2, 3), and the mock returns (1, 1, 1).
#[test]
fn consumer_contract_enforces_value_refusal_and_verifies_all_sections() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let params = build_claim_verifier_consumer_contract_params(
        ClaimVerifierConsumerContractParamsOverrides::default(),
    );
    let make_accepted_one = || {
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

    let bad_value_case = build_claim_verifier_consumer_value_refusal_case(
        ClaimVerifierConsumerValueRefusalCaseOverrides {
            plan_params: Some(build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let conforming_a = ConformingTestPort::shared(params.declaration.clone());
    let (v_ok_plan, v_ok_payload) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(301),
        VerifierKeyStatus::Active,
    );
    let conforming_b = ConformingTestPort::shared(params.declaration.clone());
    let decl_disp = params.declaration.clone();
    let wrong_disp_port = ScriptedPort::shared(move |port_params, payload| {
        if port_params.plan_params.operation_kind() == ClaimVerifierOperationKind::VerifyVoucher {
            return Err(ClaimVerifierError::pre_effect_failure(
                ClaimVerifierMemberErrorConstructorParams {
                    member_id: port_params.plan_params.member_id(),
                    unconsumed: extract_unconsumed(payload.body),
                    source: Box::new(OpaqueTestMemberError {
                        code: 503,
                        private_detail: String::from("transient"),
                    }),
                },
            ));
        }
        let member_id = port_params.plan_params.member_id();
        poll_ready(ConformingTestPort::shared(decl_disp.clone()).invoke(port_params, payload))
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
    let decl_swap = params.declaration.clone();
    let swapped_voucher_port = ScriptedPort::shared(move |port_params, payload| {
        if port_params.plan_params.operation_kind() == ClaimVerifierOperationKind::VerifyVoucher {
            let different_voucher = build_matching_base_dual_voucher(999);
            return Err(ClaimVerifierError::family_refusal(
                ClaimVerifierRefusalConstructorParams {
                    member_id: port_params.plan_params.member_id(),
                    unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                        different_voucher,
                    ))),
                    detail: ClaimVerifierRefusalDetail::UnselectedIdentifier,
                },
            ));
        }
        let member_id = port_params.plan_params.member_id();
        poll_ready(ConformingTestPort::shared(decl_swap.clone()).invoke(port_params, payload))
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

    let conforming_full = ConformingTestPort::shared(params.declaration.clone());
    let full_deps = ClaimVerifierConsumerContractDeps {
        call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
            members: Some(BTreeMap::from([(
                ClaimVerifierIdentifier::Attestor,
                conforming_full,
            )])),
        }),
    };
    let (accepted_verify_plan, accepted_verify_payload) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(500),
        VerifierKeyStatus::Active,
    );
    let accepted_cases = vec![
        build_claim_verifier_producer_contract_case(ClaimVerifierProducerContractCaseOverrides {
            payload: Some(ClaimVerifierPayload {
                context: build_test_context(),
                body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
                    Default::default(),
                )),
            }),
            ..Default::default()
        }),
        ClaimVerifierProducerContractCase {
            plan_params: accepted_verify_plan,
            key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status: VerifierKeyStatus::Active,
                classical_key_status: VerifierKeyStatus::Active,
            },
            payload: accepted_verify_payload,
        },
    ];
    let runtime_refused_req = ClaimVerifierPayload {
        context: build_test_context(),
        body: ClaimVerifierPayloadBody::VoucherRequest(build_claim_voucher_request_input(
            Default::default(),
        )),
    };
    let refused_form_cases = vec![
        build_claim_verifier_consumer_refused_form_case(Default::default()),
        ClaimVerifierConsumerRefusedFormCase {
            plan_params: build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                    ..Default::default()
                },
            ),
            input_form: runtime_refused_req.input_form_descriptor(),
            key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status: VerifierKeyStatus::Active,
                classical_key_status: VerifierKeyStatus::Active,
            },
            runtime_payload: Some(runtime_refused_req),
        },
    ];
    let (malformed_plan, malformed_payload) = build_verify_base_plan_and_payload(
        sample_malformed_voucher(ClaimVoucherFormDescriptor::BaseDualSigned)?,
        VerifierKeyStatus::Active,
    );
    let (revoked_plan, revoked_payload) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(501),
        VerifierKeyStatus::Revoked,
    );
    let (replay_plan, replay_payload) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(500),
        VerifierKeyStatus::Active,
    );
    let active_dual_status = ClaimVerifierKeyStatusExpectation::BaseDualSigned {
        pq_key_status: VerifierKeyStatus::Active,
        classical_key_status: VerifierKeyStatus::Active,
    };
    let value_refusal_cases = vec![
        ClaimVerifierConsumerValueRefusalCase {
            plan_params: malformed_plan,
            key_status_expectation: active_dual_status,
            payload: malformed_payload,
        },
        ClaimVerifierConsumerValueRefusalCase {
            plan_params: revoked_plan,
            key_status_expectation: active_dual_status,
            payload: revoked_payload,
        },
        ClaimVerifierConsumerValueRefusalCase {
            plan_params: replay_plan,
            key_status_expectation: active_dual_status,
            payload: replay_payload,
        },
    ];
    let mock_fn: ClaimVerifierConsumerContractFn = mock_run_claim_verifier_consumer_contract;

    // Act
    let r_not_admitted = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    conforming_a,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted_one(),
            refused_form_cases: vec![build_claim_verifier_consumer_refused_form_case(
                Default::default(),
            )],
            value_refusal_cases: vec![bad_value_case],
        },
    ))?;
    let r_unexp_success = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    conforming_b,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted_one(),
            refused_form_cases: vec![build_claim_verifier_consumer_refused_form_case(
                Default::default(),
            )],
            value_refusal_cases: vec![ClaimVerifierConsumerValueRefusalCase {
                plan_params: v_ok_plan,
                key_status_expectation: active_dual_status,
                payload: v_ok_payload,
            }],
        },
    ))?;
    let r_wrong_disp = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    wrong_disp_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted_one(),
            refused_form_cases: vec![build_claim_verifier_consumer_refused_form_case(
                Default::default(),
            )],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;
    let r_swapped = poll_ready(run_claim_verifier_consumer_contract(
        &ClaimVerifierConsumerContractDeps {
            call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    swapped_voucher_port,
                )])),
            }),
        },
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases: make_accepted_one(),
            refused_form_cases: vec![build_claim_verifier_consumer_refused_form_case(
                Default::default(),
            )],
            value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                Default::default(),
            )],
        },
    ))?;
    let r_full = poll_ready(run_claim_verifier_consumer_contract(
        &full_deps,
        params.clone(),
        ClaimVerifierConsumerContractPayload {
            accepted_cases,
            refused_form_cases,
            value_refusal_cases,
        },
    ))?;
    let r_mock = poll_ready(mock_fn(
        &full_deps,
        params,
        build_claim_verifier_consumer_contract_payload(Default::default()),
    ))?;

    // Assert
    assert_eq!(
        r_not_admitted,
        Err(
            ClaimVerifierConsumerContractError::ValueRefusalAcceptanceRefused {
                case_index: 0,
                refusal: ClaimVerifierCompositionRefusal::InputOperationMismatch {
                    expected_operation: ClaimVerifierOperationKind::QueryKeys,
                    actual_operation: ClaimVerifierOperationKind::VerifyVoucher,
                },
            }
        )
    );
    assert_eq!(
        r_unexp_success,
        Err(
            ClaimVerifierConsumerContractError::ValueRefusalUnexpectedSuccess {
                case_index: 0,
                output_form: ClaimVerifierOutputFormDescriptor::VerifiedVoucher(
                    build_verified_voucher_output_form(Default::default()),
                ),
            }
        )
    );
    let expected_wrong_disp_source = OpaqueTestMemberError {
        code: 503,
        private_detail: String::from("transient"),
    };
    let expected_wrong_disp_err = ClaimVerifierConsumerContractError::UnexpectedErrorDisposition {
        section: ClaimVerifierConsumerContractSection::ValueRefusal,
        case_index: 0,
        expected_disposition: ClaimVerifierDisposition::ValueRefusal,
        error: ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                build_claim_voucher_verification_input(Default::default())
                    .into_parts()
                    .voucher,
            ))),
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
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    build_claim_voucher_verification_input(Default::default())
                        .into_parts()
                        .voucher,
                )))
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
        r_swapped,
        Err(
            ClaimVerifierConsumerContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierConsumerContractSection::ValueRefusal,
                case_index: 0,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            }
        )
    );
    assert_eq!(
        r_full,
        Ok(ClaimVerifierConsumerContractSuccessReturn {
            accepted_cases_verified: 2,
            refused_form_cases_verified: 2,
            value_refusal_cases_verified: 3,
        })
    );
    assert_eq!(
        r_mock,
        Ok(ClaimVerifierConsumerContractSuccessReturn {
            accepted_cases_verified: 1,
            refused_form_cases_verified: 1,
            value_refusal_cases_verified: 1,
        })
    );
    Ok(())
} // consumer_contract_enforces_value_refusal_and_verifies_all_sections
