//! Unit tests covering key-query, round-trip, replay, key-lifecycle, and outer-edge refusal failure branches of [`super::run_claim_verifier_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::ClaimVerifierKeyRole;
use crate::call::{
    ClaimVerifierCallDeps, ClaimVerifierConsumerContractPayload,
    ClaimVerifierConsumerValueRefusalCaseOverrides,
    build_claim_verifier_consumer_refused_form_case,
    build_claim_verifier_consumer_value_refusal_case, build_claim_verifier_producer_contract_case,
};
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierOutput,
    ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides,
    VerifiedClaimVoucherOutputConstructorParamsOverrides,
    VerifierKeyQueryInputConstructorParamsOverrides, VerifierKeySetConstructorParamsOverrides,
    VerifierKeyStatus, build_claim_verifier_plan_params, build_claim_voucher_verification_input,
    build_verified_claim_voucher_output, build_verifier_key_query_input, build_verifier_key_record,
    build_verifier_key_set,
};
use crate::error::{
    ClaimVerifierError, ClaimVerifierErrorOverrides, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierMemberRefusalCategory, ClaimVerifierMemberValueRefusalConstructorParams,
    ClaimVerifierUnconsumedInput, build_claim_verifier_error,
};
use crate::port::IClaimVerifierPort;

use super::interface::{
    ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierPortContractError,
    ClaimVerifierPortContractSection, ClaimVerifierPortKeyQueryCase,
    ClaimVerifierPortLifecycleOutcome, ClaimVerifierSubstituteError,
    ClaimVerifierSubstituteServiceMode,
};
use super::mock::{
    ClaimVerifierPortContractDepsOverrides, ClaimVerifierPortContractPayloadOverrides,
    ClaimVerifierPortKeyLifecycleCaseOverrides, ClaimVerifierPortKeyQueryCaseOverrides,
    ClaimVerifierPortRoundTripCaseOverrides, ClaimVerifierPortSubstituteConstructorParamsOverrides,
    ClaimVerifierPortSubstituteOverrides, DEFAULT_PQ_KEY_ID, DEFAULT_REPLACEMENT_KEY_ID,
    SubstituteRotateKeyParamsOverrides, build_claim_verifier_port_contract_deps,
    build_claim_verifier_port_contract_params, build_claim_verifier_port_contract_payload,
    build_claim_verifier_port_key_lifecycle_case, build_claim_verifier_port_key_query_case,
    build_claim_verifier_port_round_trip_case, build_claim_verifier_port_substitute,
    build_claim_verifier_port_substitute_constructor_params, build_substitute_rotate_key_params,
};
use super::run_claim_verifier_port_contract;
use super::test_harness::{
    ScriptedPort, TEST_TIMESTAMP, build_proof_material, clone_voucher_with_mutation,
    extract_unconsumed, poll_ready, test_call_context,
};
use super::test_port_contract::{build_full_passing_suite, sample_malformed_voucher};

/// Covers: PC-07@v2, BRANCH-PORT-CONTRACT-KEY-QUERY-FAILED
/// Contract: run_claim_verifier_port_contract returns KeyQueryFailed on dispatch error and KeyQueryOutputMismatch when expected statuses or schemes are absent.
/// Arrange: passing suite modified once with an unmatched key filter (KeyQueryFailed) and once expecting Revoked status when only Active is queried (KeyQueryOutputMismatch).
/// Act: invoke run_claim_verifier_port_contract on both variations.
/// Assert: returns Err(KeyQueryFailed { case_index: 0, .. }) and Err(KeyQueryOutputMismatch { case_index: 0 }).
#[test]
fn port_contract_reports_key_query_failure_and_output_mismatch() -> Result<(), Box<dyn Error>> {
    // Arrange
    let (deps_a, params_a, mut payload_a) = build_full_passing_suite()?;
    payload_a.key_query_cases = vec![build_claim_verifier_port_key_query_case(
        ClaimVerifierPortKeyQueryCaseOverrides {
            query_input: Some(build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    filter_verifier_key_id: Some(Some([0xFA_u8; BYTES64_IDENTIFIER_BYTES])),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    )];
    let (deps_b, params_b, mut payload_b) = build_full_passing_suite()?;
    payload_b.key_query_cases = vec![ClaimVerifierPortKeyQueryCase {
        expected_statuses: BTreeSet::from([VerifierKeyStatus::Revoked]),
        expected_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
        ..build_claim_verifier_port_key_query_case(Default::default())
    }];

    // Act
    let r_fail = poll_ready(run_claim_verifier_port_contract(
        &deps_a, params_a, payload_a,
    ))?;
    let r_mismatch = poll_ready(run_claim_verifier_port_contract(
        &deps_b, params_b, payload_b,
    ))?;

    // Assert
    let expected_kq_err = ClaimVerifierPortContractError::KeyQueryFailed {
        case_index: 0,
        error: ClaimVerifierError::value_refusal(
            ClaimVerifierMemberValueRefusalConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::KeyQuery,
                category: ClaimVerifierMemberRefusalCategory::RequestRefused,
                source: Box::new(ClaimVerifierSubstituteError::NoMatchingVerifierKeys),
            },
        ),
    };
    assert_eq!(r_fail, Err(expected_kq_err));
    let Err(ClaimVerifierPortContractError::KeyQueryFailed { error: kq_err, .. }) = r_fail else {
        return Err("expected KeyQueryFailed".into());
    };
    assert_eq!(
        kq_err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::RequestRefused)
    );
    assert_eq!(
        kq_err
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&ClaimVerifierSubstituteError::NoMatchingVerifierKeys)
    );
    assert_eq!(
        r_mismatch,
        Err(ClaimVerifierPortContractError::KeyQueryOutputMismatch { case_index: 0 })
    );
    Ok(())
} // port_contract_reports_key_query_failure_and_output_mismatch

/// Covers: PC-03, PC-06@v3, PC-07@v2, X33@v2, BRANCH-PORT-CONTRACT-ROUND-TRIP-ISSUE-OR-VERIFY-FAILED, BRANCH-PORT-CONTRACT-ROUND-TRIP-REPLAY-FAILED
/// Contract: run_claim_verifier_port_contract reports round-trip issuance/verification failures and exact/malleated replay unexpected success or unconsumed-input recovery failures.
/// Arrange: passing suite modified to trigger RoundTripVerifyFailed, plus a scripted port that permits exact replay (RoundTripReplayUnexpectedSuccess { malleated: false }) and one that drops the unconsumed voucher on replay (UnconsumedInputNotRecovered { section: RoundTrip }).
/// Act: invoke run_claim_verifier_port_contract across all three failure scenarios.
/// Assert: returns exact whole RoundTripVerifyFailed (with downcasted UnregisteredVerifierKey and exact recovered ClaimVoucherProduct), RoundTripReplayUnexpectedSuccess, and UnconsumedInputNotRecovered variants.
#[test]
fn port_contract_reports_round_trip_verify_and_replay_failures() -> Result<(), Box<dyn Error>> {
    // Arrange 1: wrong calldata key causes RoundTripVerifyFailed
    let (deps_v, params_v, mut payload_v) = build_full_passing_suite()?;
    payload_v.round_trip_cases[0].registered_keys =
        build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
            records: Some(vec![build_verifier_key_record(Default::default())]),
        });
    let expected_ref_sub =
        build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
            constructor_params: Some(build_claim_verifier_port_substitute_constructor_params(
                ClaimVerifierPortSubstituteConstructorParamsOverrides {
                    initial_next_voucher_nonce: Some(2),
                    ..Default::default()
                },
            )),
        });
    expected_ref_sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides::default(),
    ))?;
    let expected_verify_out = poll_ready(expected_ref_sub.invoke(
        crate::port::ClaimVerifierPortParams {
            plan_params: build_claim_verifier_plan_params(Default::default()),
        },
        crate::declaration::build_claim_verifier_payload(Default::default()),
    ))??;
    let ClaimVerifierOutputBody::IssuedVoucher(expected_issued) = expected_verify_out.body else {
        return Err("expected reference IssuedVoucher".into());
    };
    let expected_verify_voucher = expected_issued.into_parts().voucher;

    // Arrange 2: scripted port wrapping a real substitute, overriding exact replay to return Ok(VerifiedVoucher)
    let inner_ok = Arc::new(build_claim_verifier_port_substitute(Default::default()));
    let inner_ok_clone = Arc::clone(&inner_ok);
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let verify_calls_clone = Arc::clone(&verify_calls);
    let replay_admitting_port = ScriptedPort::shared(move |params, payload| {
        if matches!(
            payload.body,
            ClaimVerifierPayloadBody::VoucherVerification(_)
        ) {
            let count = verify_calls_clone.fetch_add(1, Ordering::Relaxed);
            if count == 2 {
                let out = poll_ready(inner_ok_clone.invoke(params, payload)).expect("ready");
                return match out {
                    Err(err) => match err.into_unconsumed() {
                        ClaimVerifierUnconsumedInput::VoucherVerification(Some(v)) => {
                            let fake_verified = build_verified_claim_voucher_output(
                                VerifiedClaimVoucherOutputConstructorParamsOverrides {
                                    voucher: Some(*v),
                                    ..Default::default()
                                },
                            );
                            Ok(ClaimVerifierOutput {
                                body: ClaimVerifierOutputBody::VerifiedVoucher(fake_verified),
                            })
                        }
                        ClaimVerifierUnconsumedInput::VoucherRequest(_)
                        | ClaimVerifierUnconsumedInput::KeyQuery
                        | ClaimVerifierUnconsumedInput::VoucherVerification(None) => {
                            panic!("unexpected unconsumed input variant")
                        }
                    },
                    Ok(ok) => Ok(ok),
                };
            }
        }
        poll_ready(inner_ok_clone.invoke(params, payload)).expect("ready")
    });

    // Arrange 3: scripted port dropping unconsumed voucher on exact replay
    let inner_drop = Arc::new(build_claim_verifier_port_substitute(Default::default()));
    let inner_drop_clone = Arc::clone(&inner_drop);
    let drop_verify_calls = Arc::new(AtomicUsize::new(0));
    let drop_verify_calls_clone = Arc::clone(&drop_verify_calls);
    let replay_dropping_port = ScriptedPort::shared(move |params, payload| {
        if matches!(
            payload.body,
            ClaimVerifierPayloadBody::VoucherVerification(_)
        ) {
            let count = drop_verify_calls_clone.fetch_add(1, Ordering::Relaxed);
            if count == 2 {
                return Err(ClaimVerifierError::value_refusal(
                    ClaimVerifierMemberValueRefusalConstructorParams {
                        member_id: params.plan_params.member_id(),
                        unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(None),
                        category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
                        source: Box::new(ClaimVerifierSubstituteError::ProofVerificationRejected),
                    },
                ));
            }
        }
        poll_ready(inner_drop_clone.invoke(params, payload)).expect("ready")
    });

    let build_simple_payload = || {
        let base_req_plan = build_claim_verifier_plan_params(Default::default());
        let verify_plan =
            build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                ..Default::default()
            });
        let malformed =
            sample_malformed_voucher(ClaimVoucherFormDescriptor::BaseDualSigned).expect("sample");
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            consumer_contract_payload: Some(ClaimVerifierConsumerContractPayload {
                accepted_cases: vec![build_claim_verifier_producer_contract_case(
                    Default::default(),
                )],
                refused_form_cases: vec![build_claim_verifier_consumer_refused_form_case(
                    Default::default(),
                )],
                value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
                    ClaimVerifierConsumerValueRefusalCaseOverrides {
                        plan_params: Some(verify_plan),
                        payload: Some(ClaimVerifierPayload {
                            context: test_call_context(TEST_TIMESTAMP),
                            body: ClaimVerifierPayloadBody::VoucherVerification(
                                build_claim_voucher_verification_input(
                                    ClaimVoucherVerificationInputConstructorParamsOverrides {
                                        voucher: Some(malformed),
                                        ..Default::default()
                                    },
                                ),
                            ),
                        }),
                        ..Default::default()
                    },
                )],
            }),
            round_trip_cases: Some(vec![build_claim_verifier_port_round_trip_case(
                ClaimVerifierPortRoundTripCaseOverrides {
                    request_plan_params: Some(base_req_plan),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        })
    };

    let deps_replay_ok =
        build_claim_verifier_port_contract_deps(ClaimVerifierPortContractDepsOverrides {
            call_deps: Some(ClaimVerifierCallDeps {
                members: BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    replay_admitting_port,
                )]),
            }),
            outer_edge_refusal_deps: None,
        });
    let deps_replay_drop =
        build_claim_verifier_port_contract_deps(ClaimVerifierPortContractDepsOverrides {
            call_deps: Some(ClaimVerifierCallDeps {
                members: BTreeMap::from([(
                    ClaimVerifierIdentifier::Attestor,
                    replay_dropping_port,
                )]),
            }),
            outer_edge_refusal_deps: None,
        });
    let params = build_claim_verifier_port_contract_params(Default::default());

    // Act
    let r_verify_fail = poll_ready(run_claim_verifier_port_contract(
        &deps_v, params_v, payload_v,
    ))?;
    let r_replay_ok = poll_ready(run_claim_verifier_port_contract(
        &deps_replay_ok,
        params.clone(),
        build_simple_payload(),
    ))?;
    let r_replay_drop = poll_ready(run_claim_verifier_port_contract(
        &deps_replay_drop,
        params,
        build_simple_payload(),
    ))?;

    // Assert
    let expected_verify_source = ClaimVerifierSubstituteError::UnregisteredVerifierKey {
        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
        verifier_key_id: DEFAULT_REPLACEMENT_KEY_ID,
    };
    let expected_verify_fail = ClaimVerifierPortContractError::RoundTripVerifyFailed {
        case_index: 0,
        error: ClaimVerifierError::value_refusal(
            ClaimVerifierMemberValueRefusalConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    clone_voucher_with_mutation(&expected_verify_voucher, |_| {})?,
                ))),
                category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
                source: Box::new(expected_verify_source.clone()),
            },
        ),
    };
    assert_eq!(r_verify_fail, Err(expected_verify_fail));
    let Err(ClaimVerifierPortContractError::RoundTripVerifyFailed {
        case_index: 0,
        error: verify_err,
    }) = r_verify_fail
    else {
        return Err("expected RoundTripVerifyFailed { case_index: 0 }".into());
    };
    assert_eq!(
        verify_err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::VoucherRefused)
    );
    assert_eq!(
        verify_err
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&expected_verify_source)
    );
    let ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered_v)) =
        verify_err.into_unconsumed()
    else {
        return Err("expected recovered ClaimVoucherProduct in RoundTripVerifyFailed".into());
    };
    assert_eq!(*recovered_v, expected_verify_voucher);
    assert_eq!(
        r_replay_ok,
        Err(
            ClaimVerifierPortContractError::RoundTripReplayUnexpectedSuccess {
                case_index: 0,
                malleated: false,
            }
        )
    );
    assert_eq!(
        r_replay_drop,
        Err(
            ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierPortContractSection::RoundTrip,
                case_index: 0,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            }
        )
    );
    Ok(())
} // port_contract_reports_round_trip_verify_and_replay_failures

/// Covers: PC-06@v3, PC-07@v2, XA-11@v2, BRANCH-PORT-CONTRACT-KEY-LIFECYCLE-FAILED, BRANCH-PORT-CONTRACT-OUTER-EDGE-REFUSAL-FAILED
/// Contract: run_claim_verifier_port_contract reports KeyLifecycleUnexpectedSuccess/Error and OuterEdgeUnexpectedSuccess/Error/UnconsumedInputNotRecovered when lifecycle or outer-edge collaborators violate the port contract.
/// Arrange: passing suite variants expecting RefusedValue on an admitted lifecycle case, expecting Admitted on a refused lifecycle case, wiring Healthy as TransportTimeout outer-edge dep, wiring ValueRefusal as RateLimited dep, and wiring a PreEffectFailure collaborator returning tampered proof bytes.
/// Act: invoke run_claim_verifier_port_contract across all five variations.
/// Assert: returns exact whole KeyLifecycleUnexpectedSuccess, KeyLifecycleUnexpectedError (with downcasted RotatedKeyDisallowed and exact recovered ClaimVoucherProduct), OuterEdgeUnexpectedSuccess, OuterEdgeUnexpectedError (with None member_source and exact recovered SingleUseWrapper), and UnconsumedInputNotRecovered { section: OuterEdgeRefusal }.
#[test]
fn port_contract_reports_key_lifecycle_and_outer_edge_refusal_failures()
-> Result<(), Box<dyn Error>> {
    // Arrange 1: KeyLifecycleUnexpectedSuccess
    let (deps_kl_ok, params_kl_ok, mut payload_kl_ok) = build_full_passing_suite()?;
    payload_kl_ok.key_lifecycle_cases = vec![build_claim_verifier_port_key_lifecycle_case(
        ClaimVerifierPortKeyLifecycleCaseOverrides {
            expected_outcome: Some(ClaimVerifierPortLifecycleOutcome::RefusedValue),
            ..Default::default()
        },
    )];

    // Arrange 2: KeyLifecycleUnexpectedError (expect Admitted on rotated-disallowed case)
    let (deps_kl_err, params_kl_err, mut payload_kl_err) = build_full_passing_suite()?;
    payload_kl_err.key_lifecycle_cases[0].expected_outcome =
        ClaimVerifierPortLifecycleOutcome::Admitted;
    let expected_kl_voucher = match &payload_kl_err.key_lifecycle_cases[0].payload.body {
        ClaimVerifierPayloadBody::VoucherVerification(verify_input) => {
            clone_voucher_with_mutation(verify_input.voucher(), |_| {})?
        }
        ClaimVerifierPayloadBody::VoucherRequest(_) | ClaimVerifierPayloadBody::KeyQuery(_) => {
            return Err("expected VoucherVerification payload in key_lifecycle_cases[0]".into());
        }
    };

    // Arrange 3: OuterEdgeUnexpectedSuccess (wire Healthy substitute into TransportTimeout slot)
    let (mut deps_oe_ok, params_oe_ok, payload_oe_ok) = build_full_passing_suite()?;
    let healthy_sub = build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
        constructor_params: Some(build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                service_mode: Some(ClaimVerifierSubstituteServiceMode::Healthy),
                ..Default::default()
            },
        )),
    });
    let healthy_port: Arc<dyn IClaimVerifierPort> = Arc::new(healthy_sub);
    deps_oe_ok.outer_edge_refusal_deps.insert(
        ClaimVerifierOuterEdgeRefusalKind::TransportTimeout,
        ClaimVerifierCallDeps {
            members: BTreeMap::from([(ClaimVerifierIdentifier::Attestor, healthy_port)]),
        },
    );

    // Arrange 4: OuterEdgeUnexpectedError (ValueRefusal instead of PreEffectFailure)
    let (mut deps_oe_wrong_err, params_oe_wrong_err, payload_oe_wrong_err) =
        build_full_passing_suite()?;
    let wrong_err_port = ScriptedPort::shared(|params, payload| {
        Err(build_claim_verifier_error(ClaimVerifierErrorOverrides {
            member_id: Some(params.plan_params.member_id()),
            unconsumed: Some(extract_unconsumed(payload)),
            detail: None,
        }))
    });
    deps_oe_wrong_err.outer_edge_refusal_deps.insert(
        ClaimVerifierOuterEdgeRefusalKind::RateLimited,
        ClaimVerifierCallDeps {
            members: BTreeMap::from([(ClaimVerifierIdentifier::Attestor, wrong_err_port)]),
        },
    );

    // Arrange 5: UnconsumedInputNotRecovered (PreEffectFailure returning tampered SingleUseWrapper)
    let (mut deps_oe_tampered, params_oe_tampered, payload_oe_tampered) =
        build_full_passing_suite()?;
    let tampered_pre_effect_port = ScriptedPort::shared(|params, _payload| {
        Err(ClaimVerifierError::pre_effect_failure(
            ClaimVerifierMemberErrorConstructorParams {
                member_id: params.plan_params.member_id(),
                unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(
                    build_proof_material(vec![0xDE_u8; 32]),
                )),
                source: Box::new(ClaimVerifierSubstituteError::EndpointUnavailable),
            },
        ))
    });
    deps_oe_tampered.outer_edge_refusal_deps.insert(
        ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable,
        ClaimVerifierCallDeps {
            members: BTreeMap::from([(
                ClaimVerifierIdentifier::Attestor,
                tampered_pre_effect_port,
            )]),
        },
    );

    // Act
    let r_kl_ok = poll_ready(run_claim_verifier_port_contract(
        &deps_kl_ok,
        params_kl_ok,
        payload_kl_ok,
    ))?;
    let r_kl_err = poll_ready(run_claim_verifier_port_contract(
        &deps_kl_err,
        params_kl_err,
        payload_kl_err,
    ))?;
    let r_oe_ok = poll_ready(run_claim_verifier_port_contract(
        &deps_oe_ok,
        params_oe_ok,
        payload_oe_ok,
    ))?;
    let r_oe_wrong = poll_ready(run_claim_verifier_port_contract(
        &deps_oe_wrong_err,
        params_oe_wrong_err,
        payload_oe_wrong_err,
    ))?;
    let r_oe_tampered = poll_ready(run_claim_verifier_port_contract(
        &deps_oe_tampered,
        params_oe_tampered,
        payload_oe_tampered,
    ))?;

    // Assert
    assert_eq!(
        r_kl_ok,
        Err(ClaimVerifierPortContractError::KeyLifecycleUnexpectedSuccess { case_index: 0 })
    );
    let expected_kl_source = ClaimVerifierSubstituteError::RotatedKeyDisallowed {
        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
        verifier_key_id: DEFAULT_PQ_KEY_ID,
    };
    let expected_kl_err = ClaimVerifierPortContractError::KeyLifecycleUnexpectedError {
        case_index: 0,
        error: ClaimVerifierError::value_refusal(
            ClaimVerifierMemberValueRefusalConstructorParams {
                member_id: ClaimVerifierIdentifier::Attestor,
                unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                    clone_voucher_with_mutation(&expected_kl_voucher, |_| {})?,
                ))),
                category: ClaimVerifierMemberRefusalCategory::VoucherRefused,
                source: Box::new(expected_kl_source.clone()),
            },
        ),
    };
    assert_eq!(r_kl_err, Err(expected_kl_err));
    let Err(ClaimVerifierPortContractError::KeyLifecycleUnexpectedError {
        case_index: 0,
        error: kl_err,
    }) = r_kl_err
    else {
        return Err("expected KeyLifecycleUnexpectedError { case_index: 0 }".into());
    };
    assert_eq!(
        kl_err.member_refusal_category(),
        Some(ClaimVerifierMemberRefusalCategory::VoucherRefused)
    );
    assert_eq!(
        kl_err
            .member_source()
            .and_then(|s| s.downcast_ref::<ClaimVerifierSubstituteError>()),
        Some(&expected_kl_source)
    );
    let ClaimVerifierUnconsumedInput::VoucherVerification(Some(kl_recovered)) =
        kl_err.into_unconsumed()
    else {
        return Err("expected recovered ClaimVoucherProduct in KeyLifecycleUnexpectedError".into());
    };
    assert_eq!(*kl_recovered, expected_kl_voucher);
    assert_eq!(
        r_oe_ok,
        Err(ClaimVerifierPortContractError::OuterEdgeUnexpectedSuccess {
            case_index: 0,
            refusal_kind: ClaimVerifierOuterEdgeRefusalKind::TransportTimeout,
        })
    );
    let expected_oe_wrong = ClaimVerifierPortContractError::OuterEdgeUnexpectedError {
        case_index: 2,
        refusal_kind: ClaimVerifierOuterEdgeRefusalKind::RateLimited,
        error: build_claim_verifier_error(ClaimVerifierErrorOverrides {
            member_id: Some(ClaimVerifierIdentifier::Attestor),
            unconsumed: Some(extract_unconsumed(
                crate::declaration::build_claim_verifier_payload(Default::default()),
            )),
            detail: None,
        }),
    };
    assert_eq!(r_oe_wrong, Err(expected_oe_wrong));
    let Err(ClaimVerifierPortContractError::OuterEdgeUnexpectedError {
        case_index: 2,
        refusal_kind: ClaimVerifierOuterEdgeRefusalKind::RateLimited,
        error: oe_wrong_err,
    }) = r_oe_wrong
    else {
        return Err("expected OuterEdgeUnexpectedError { case_index: 2 }".into());
    };
    assert!(oe_wrong_err.member_source().is_none());
    let ClaimVerifierUnconsumedInput::VoucherRequest(Some(oe_recovered)) =
        oe_wrong_err.into_unconsumed()
    else {
        return Err("expected recovered SingleUseWrapper in OuterEdgeUnexpectedError".into());
    };
    let ClaimVerifierUnconsumedInput::VoucherRequest(Some(expected_oe_proof)) = extract_unconsumed(
        crate::declaration::build_claim_verifier_payload(Default::default()),
    ) else {
        return Err("expected default VoucherRequest proof".into());
    };
    assert_eq!(oe_recovered, expected_oe_proof);
    assert_eq!(
        r_oe_tampered,
        Err(
            ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierPortContractSection::OuterEdgeRefusal,
                case_index: 1,
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            }
        )
    );
    Ok(())
} // port_contract_reports_key_lifecycle_and_outer_edge_refusal_failures
