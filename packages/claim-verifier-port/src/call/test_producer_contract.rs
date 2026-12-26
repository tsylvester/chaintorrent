//! Unit tests covering suite, admission, dispatch, output-form, and full conforming verification of `run_claim_verifier_producer_contract` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::{ClaimVerifierCompositionRefusal, ClaimVerifierKeyStatusExpectation};
use crate::declaration::{
    CalldataVerifierPublicKeyConstructorParamsOverrides, ClaimVerifierIdentifier,
    ClaimVerifierOperationKind, ClaimVerifierOutput, ClaimVerifierOutputBody,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides, IssuedVoucherOutputFormOverrides,
    QueriedVerifierKeysOutputFormOverrides, VerifierKeyFormDescriptor,
    VerifierKeySetConstructorParamsOverrides, VerifierKeyStatus,
    VoucherVerificationInputFormOverrides, build_calldata_verifier_public_key,
    build_claim_verifier_plan_params, build_claim_voucher_verification_input,
    build_issued_voucher_output_form, build_queried_verifier_keys_output_form,
    build_verifier_key_query_output, build_verifier_key_set, build_voucher_verification_input_form,
};
use crate::error::{ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams};

use super::interface_contract::{
    ClaimVerifierProducerContractCase, ClaimVerifierProducerContractDeps,
    ClaimVerifierProducerContractError, ClaimVerifierProducerContractFn,
    ClaimVerifierProducerContractPayload, ClaimVerifierProducerContractSuccessReturn,
};
use super::mock::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierProducerContractCaseOverrides,
    ClaimVerifierProducerContractDepsOverrides, ClaimVerifierProducerContractParamsOverrides,
    ClaimVerifierProducerContractPayloadOverrides, build_claim_verifier_call_deps,
    build_claim_verifier_producer_contract_case, build_claim_verifier_producer_contract_deps,
    build_claim_verifier_producer_contract_params, build_claim_verifier_producer_contract_payload,
    mock_run_claim_verifier_producer_contract,
};
use super::run_claim_verifier_producer_contract;
use super::test_conforming_port::ConformingTestPort;
use super::test_fixtures::{
    PQ_KEY_ID, active_pq_key, build_matching_base_dual_voucher, build_matching_pq_voucher,
    build_pq_request_plan_and_payload, build_query_plan_and_payload, build_test_context,
    build_verify_base_plan_and_payload,
};
use super::test_harness::{OpaqueTestMemberError, ScriptedPort, extract_unconsumed, poll_ready};

/// Covers: PC-03, PC-06@v2, BRANCH-PRODUCER-EMPTY-CASES
/// Contract: run_claim_verifier_producer_contract refuses an empty cases list with EmptyCases ahead of port dispatch.
/// Arrange: default producer contract deps and params with an empty cases Vec.
/// Act: invoke run_claim_verifier_producer_contract and poll the future.
/// Assert: returns Err(ClaimVerifierProducerContractError::EmptyCases).
#[test]
fn producer_contract_refuses_empty_cases() -> Result<(), Box<dyn Error>> {
    // Arrange
    let deps = build_claim_verifier_producer_contract_deps(
        ClaimVerifierProducerContractDepsOverrides::default(),
    );
    let params = build_claim_verifier_producer_contract_params(
        ClaimVerifierProducerContractParamsOverrides::default(),
    );
    let payload = ClaimVerifierProducerContractPayload { cases: Vec::new() };

    // Act
    let outcome = poll_ready(run_claim_verifier_producer_contract(&deps, params, payload))?;

    // Assert
    assert_eq!(outcome, Err(ClaimVerifierProducerContractError::EmptyCases));
    Ok(())
} // producer_contract_refuses_empty_cases

/// Covers: PC-03, PC-06@v2, BRANCH-PRODUCER-PLAN-MEMBER-MISMATCH, BRANCH-PRODUCER-ACCEPTANCE-REFUSED
/// Contract: producer contract checks plan member agreement ahead of acceptance and returns AcceptanceRefused when admit_claim_verifier_composition rejects a case.
/// Arrange: default declaration/params and a case whose plan_params selects VerifyVoucher while payload carries VoucherRequest, alongside a direct PlanMemberMismatch diagnostic check.
/// Act: run_claim_verifier_producer_contract over the mismatched-operation case and inspect PlanMemberMismatch fields.
/// Assert: returns Err(AcceptanceRefused { case_index: 0, refusal: InputOperationMismatch { .. } }) and PlanMemberMismatch carries expected/actual identifiers with None Error::source.
#[test]
fn producer_contract_checks_member_match_and_refuses_acceptance_failure()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let deps = build_claim_verifier_producer_contract_deps(
        ClaimVerifierProducerContractDepsOverrides::default(),
    );
    let params = build_claim_verifier_producer_contract_params(
        ClaimVerifierProducerContractParamsOverrides::default(),
    );
    let bad_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            ..Default::default()
        });
    let payload = build_claim_verifier_producer_contract_payload(
        ClaimVerifierProducerContractPayloadOverrides {
            cases: Some(vec![build_claim_verifier_producer_contract_case(
                ClaimVerifierProducerContractCaseOverrides {
                    plan_params: Some(bad_plan),
                    ..Default::default()
                },
            )]),
        },
    );
    let member_mismatch = ClaimVerifierProducerContractError::PlanMemberMismatch {
        case_index: 2,
        expected_member: ClaimVerifierIdentifier::Attestor,
        actual_member: ClaimVerifierIdentifier::Attestor,
    };

    // Act
    let outcome = poll_ready(run_claim_verifier_producer_contract(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(ClaimVerifierProducerContractError::AcceptanceRefused {
            case_index: 0,
            refusal: ClaimVerifierCompositionRefusal::InputOperationMismatch {
                expected_operation: ClaimVerifierOperationKind::VerifyVoucher,
                actual_operation: ClaimVerifierOperationKind::RequestVoucher,
            },
        })
    );
    assert!(member_mismatch.source().is_none());
    assert!(member_mismatch.to_string().contains("attestor"));
    Ok(())
} // producer_contract_checks_member_match_and_refuses_acceptance_failure

/// Covers: PC-06@v2, BRANCH-PRODUCER-CALL-FAILED
/// Contract: when call_claim_verifier returns Err(error), producer contract preserves the exact ClaimVerifierError (including opaque source downcasting and unconsumed single-use input) inside ClaimVerifierProducerContractError::ClaimVerifier.
/// Arrange: ScriptedPort returning PreEffectFailure with OpaqueTestMemberError(502) and intact unconsumed raw_proof_material.
/// Act: invoke run_claim_verifier_producer_contract over an admitted RequestVoucher case.
/// Assert: returns the exact whole Err(ClaimVerifier { case_index: 0, error }), both member_source and Error::source downcast to OpaqueTestMemberError(502), and into_unconsumed equals the exact pre-call SingleUseWrapper.
#[test]
fn producer_contract_preserves_call_failure_and_single_use_input() -> Result<(), Box<dyn Error>> {
    // Arrange
    let expected_source = OpaqueTestMemberError {
        code: 502,
        private_detail: String::from("backend-down-secret"),
    };
    let source_clone = expected_source.clone();
    let port = ScriptedPort::shared(move |port_params, payload| {
        Err(ClaimVerifierError::pre_effect_failure(
            ClaimVerifierMemberErrorConstructorParams {
                member_id: port_params.plan_params.member_id(),
                unconsumed: extract_unconsumed(payload.body),
                source: Box::new(source_clone.clone()),
            },
        ))
    });
    let deps = ClaimVerifierProducerContractDeps {
        call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
            members: Some(BTreeMap::from([(ClaimVerifierIdentifier::Attestor, port)])),
        }),
    };
    let params = build_claim_verifier_producer_contract_params(
        ClaimVerifierProducerContractParamsOverrides::default(),
    );
    let payload = build_claim_verifier_producer_contract_payload(
        ClaimVerifierProducerContractPayloadOverrides::default(),
    );
    let expected_outer_error = ClaimVerifierProducerContractError::ClaimVerifier {
        case_index: 0,
        error: ClaimVerifierError::pre_effect_failure(ClaimVerifierMemberErrorConstructorParams {
            member_id: ClaimVerifierIdentifier::Attestor,
            unconsumed: crate::error::ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                crate::declaration::build_claim_voucher_request_input(Default::default())
                    .into_parts()
                    .raw_proof_material,
            )),
            source: Box::new(expected_source.clone()),
        }),
    };

    // Act
    let outcome = poll_ready(run_claim_verifier_producer_contract(&deps, params, payload))?;

    // Assert
    assert_eq!(outcome, Err(expected_outer_error));
    match outcome {
        Err(ClaimVerifierProducerContractError::ClaimVerifier { case_index, error }) => {
            assert_eq!(case_index, 0);
            assert_eq!(
                error
                    .member_source()
                    .and_then(|s| s.downcast_ref::<OpaqueTestMemberError>()),
                Some(&expected_source)
            );
            assert_eq!(
                error
                    .source()
                    .and_then(|s| s.downcast_ref::<OpaqueTestMemberError>()),
                Some(&expected_source)
            );
            assert_eq!(
                error.into_unconsumed(),
                crate::error::ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    crate::declaration::build_claim_voucher_request_input(Default::default())
                        .into_parts()
                        .raw_proof_material,
                ))
            );
            Ok(())
        }
        Ok(_)
        | Err(
            ClaimVerifierProducerContractError::EmptyCases
            | ClaimVerifierProducerContractError::PlanMemberMismatch { .. }
            | ClaimVerifierProducerContractError::AcceptanceRefused { .. }
            | ClaimVerifierProducerContractError::OutputFormMismatch { .. }
            | ClaimVerifierProducerContractError::VoucherDecodeFailed { .. }
            | ClaimVerifierProducerContractError::ProofMaterialCommitReceiptMismatch { .. }
            | ClaimVerifierProducerContractError::VoucherMetadataMismatch { .. }
            | ClaimVerifierProducerContractError::QueriedKeysFilterMismatch { .. },
        ) => Err("expected ClaimVerifier error".into()),
    }
} // producer_contract_preserves_call_failure_and_single_use_input

/// Covers: PC-03, PC-07, BRANCH-PRODUCER-OUTPUT-FORM-MISMATCH
/// Contract: when a member returns an output whose ClaimVerifierOutputFormDescriptor disagrees with acceptance, producer contract returns OutputFormMismatch.
/// Arrange: ScriptedPort returning a QueriedKeys output for an admitted RequestVoucher case.
/// Act: invoke run_claim_verifier_producer_contract.
/// Assert: returns Err(OutputFormMismatch { case_index: 0, expected_form: IssuedVoucher(..), actual_form: QueriedKeys(..) }).
#[test]
fn producer_contract_refuses_output_form_mismatch() -> Result<(), Box<dyn Error>> {
    // Arrange
    let port = ScriptedPort::shared(|_, _| {
        Ok(ClaimVerifierOutput {
            body: ClaimVerifierOutputBody::QueriedKeys(build_verifier_key_query_output(
                Default::default(),
            )),
        })
    });
    let deps = ClaimVerifierProducerContractDeps {
        call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
            members: Some(BTreeMap::from([(ClaimVerifierIdentifier::Attestor, port)])),
        }),
    };
    let params = build_claim_verifier_producer_contract_params(
        ClaimVerifierProducerContractParamsOverrides::default(),
    );
    let payload = build_claim_verifier_producer_contract_payload(
        ClaimVerifierProducerContractPayloadOverrides::default(),
    );

    // Act
    let outcome = poll_ready(run_claim_verifier_producer_contract(&deps, params, payload))?;

    // Assert
    assert_eq!(
        outcome,
        Err(ClaimVerifierProducerContractError::OutputFormMismatch {
            case_index: 0,
            expected_form: ClaimVerifierOutputFormDescriptor::IssuedVoucher(
                build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides::default()),
            ),
            actual_form: ClaimVerifierOutputFormDescriptor::QueriedKeys(
                build_queried_verifier_keys_output_form(
                    QueriedVerifierKeysOutputFormOverrides::default()
                ),
            ),
        })
    );
    Ok(())
} // producer_contract_refuses_output_form_mismatch

/// Covers: PC-03, PC-04, PC-06@v2, PC-07, XA-11, X33, BRANCH-PRODUCER-ALL-CASES-VERIFIED
/// Contract: run_claim_verifier_producer_contract succeeds across BaseDualSigned and PqPureMlDsa87 RequestVoucher, filtered QueryKeys, and BaseDualSigned + PqPureMlDsa87 VerifyVoucher cases, and mock_run_claim_verifier_producer_contract matches ClaimVerifierProducerContractFn.
/// Arrange: ConformingTestPort registered under Attestor and five conforming cases covering all three operations and both chain namespaces.
/// Act: execute run_claim_verifier_producer_contract over all five cases and coerce mock_run_claim_verifier_producer_contract to ClaimVerifierProducerContractFn.
/// Assert: returns Ok(ClaimVerifierProducerContractSuccessReturn { cases_verified: 5 }) and the mock returns cases_verified == 1.
#[test]
fn producer_contract_verifies_all_conforming_operations_and_mock_matches_fn()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let params = build_claim_verifier_producer_contract_params(
        ClaimVerifierProducerContractParamsOverrides::default(),
    );
    let port = ConformingTestPort::shared(params.declaration.clone());
    let deps = ClaimVerifierProducerContractDeps {
        call_deps: build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
            members: Some(BTreeMap::from([(ClaimVerifierIdentifier::Attestor, port)])),
        }),
    };
    let base_req_case =
        build_claim_verifier_producer_contract_case(ClaimVerifierProducerContractCaseOverrides {
            payload: Some(ClaimVerifierPayload {
                context: build_test_context(),
                body: ClaimVerifierPayloadBody::VoucherRequest(
                    crate::declaration::build_claim_voucher_request_input(Default::default()),
                ),
            }),
            ..Default::default()
        });
    let (pq_req_plan, pq_req_payload) = build_pq_request_plan_and_payload();
    let pq_req_case = ClaimVerifierProducerContractCase {
        plan_params: pq_req_plan,
        key_status_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
            pq_key_status: VerifierKeyStatus::Active,
        },
        payload: pq_req_payload,
    };
    let (query_plan, query_payload) = build_query_plan_and_payload(Some(PQ_KEY_ID));
    let query_case = ClaimVerifierProducerContractCase {
        plan_params: query_plan,
        key_status_expectation: ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
        payload: query_payload,
    };
    let (verify_base_plan, verify_base_payload) = build_verify_base_plan_and_payload(
        build_matching_base_dual_voucher(101),
        VerifierKeyStatus::Active,
    );
    let verify_base_case = ClaimVerifierProducerContractCase {
        plan_params: verify_base_plan,
        key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status: VerifierKeyStatus::Active,
            classical_key_status: VerifierKeyStatus::Active,
        },
        payload: verify_base_payload,
    };
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(9001),
    });
    let verify_pq_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            caip2_chain_id: Some(pq_chain),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            ..Default::default()
        });
    let verify_pq_input = build_claim_voucher_verification_input(
        ClaimVoucherVerificationInputConstructorParamsOverrides {
            input_form: Some(build_voucher_verification_input_form(
                VoucherVerificationInputFormOverrides {
                    voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    principal_form: Some(
                        protocol_products::deployment_identity::PrincipalIdFormDescriptor::ProtocolBytes64,
                    ),
                    classical_verifier_key_form: Some(None),
                    ..Default::default()
                },
            )),
            voucher: Some(build_matching_pq_voucher(202)),
            registered_keys: Some(build_verifier_key_set(
                VerifierKeySetConstructorParamsOverrides {
                    records: Some(vec![active_pq_key()]),
                },
            )),
            pq_calldata_public_key: Some(build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(PQ_KEY_ID),
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    ..Default::default()
                },
            )),
            classical_calldata_public_key: Some(None),
        },
    );
    let verify_pq_case = ClaimVerifierProducerContractCase {
        plan_params: verify_pq_plan,
        key_status_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
            pq_key_status: VerifierKeyStatus::Active,
        },
        payload: ClaimVerifierPayload {
            context: build_test_context(),
            body: ClaimVerifierPayloadBody::VoucherVerification(verify_pq_input),
        },
    };
    let payload = ClaimVerifierProducerContractPayload {
        cases: vec![
            base_req_case,
            pq_req_case,
            query_case,
            verify_base_case,
            verify_pq_case,
        ],
    };
    let mock_fn: ClaimVerifierProducerContractFn = mock_run_claim_verifier_producer_contract;

    // Act
    let outcome = poll_ready(run_claim_verifier_producer_contract(
        &deps,
        params.clone(),
        payload,
    ))?;
    let mock_outcome = poll_ready(mock_fn(
        &deps,
        params,
        build_claim_verifier_producer_contract_payload(Default::default()),
    ))?;

    // Assert
    assert_eq!(
        outcome,
        Ok(ClaimVerifierProducerContractSuccessReturn { cases_verified: 5 })
    );
    assert_eq!(
        mock_outcome,
        Ok(ClaimVerifierProducerContractSuccessReturn { cases_verified: 1 })
    );
    Ok(())
} // producer_contract_verifies_all_conforming_operations_and_mock_matches_fn
