//! Unit tests covering [`run_claim_verifier_port_contract`] across every negative error branch and full five-section execution over [`ClaimVerifierPortSubstitute`] in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, arb_malformed_claim_voucher_product,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::ClaimVerifierKeyStatusExpectation;
use crate::call::{
    ClaimVerifierCallDepsOverrides, ClaimVerifierConsumerContractPayload,
    ClaimVerifierConsumerRefusedFormCaseOverrides, ClaimVerifierConsumerValueRefusalCaseOverrides,
    ClaimVerifierProducerContractCaseOverrides, build_claim_verifier_call_deps,
    build_claim_verifier_consumer_refused_form_case,
    build_claim_verifier_consumer_value_refusal_case, build_claim_verifier_producer_contract_case,
};
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind,
    ClaimVerifierOutputBody, ClaimVerifierPayload, ClaimVerifierPayloadBody,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVoucherVerificationInputConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeyQueryInputConstructorParamsOverrides, VerifierKeyQueryInputFormOverrides,
    VerifierKeySetConstructorParamsOverrides, VerifierKeyStatus, build_claim_verifier_payload,
    build_claim_verifier_plan_params, build_claim_voucher_verification_input,
    build_verifier_key_query_input, build_verifier_key_query_input_form, build_verifier_key_record,
    build_verifier_key_set,
};
use crate::port::{ClaimVerifierPortParams, IClaimVerifierPort};

use super::interface::{
    ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierPortContractDeps,
    ClaimVerifierPortContractError, ClaimVerifierPortContractPayload,
    ClaimVerifierPortContractSection, ClaimVerifierPortContractSuccessReturn,
    ClaimVerifierPortKeyLifecycleCase, ClaimVerifierPortLifecycleOutcome,
    ClaimVerifierPortOuterEdgeRefusalCase, ClaimVerifierPortRoundTripCase,
};
use super::mock::{
    ClaimVerifierPortContractDepsOverrides, ClaimVerifierPortContractParamsOverrides,
    ClaimVerifierPortContractPayloadOverrides, ClaimVerifierPortKeyQueryCaseOverrides,
    ClaimVerifierPortOuterEdgeRefusalCaseOverrides, DEFAULT_CLASSICAL_KEY_ID,
    SubstituteRegisterKeyParamsOverrides, SubstituteRevokeKeyParamsOverrides,
    SubstituteRotateKeyParamsOverrides, build_claim_verifier_port_contract_deps,
    build_claim_verifier_port_contract_params, build_claim_verifier_port_contract_payload,
    build_claim_verifier_port_key_query_case, build_claim_verifier_port_outer_edge_refusal_case,
    build_claim_verifier_port_substitute, build_substitute_register_key_params,
    build_substitute_revoke_key_params, build_substitute_rotate_key_params,
};
use super::run_claim_verifier_port_contract;
use super::test_harness::{
    TEST_TIMESTAMP, capture_telemetry, chain_pq_id, chain_pq_registered_key,
    chain_pq_request_plan_and_payload, clone_voucher_with_mutation, poll_ready, test_call_context,
};

pub(super) fn sample_malformed_voucher(
    form: ClaimVoucherFormDescriptor,
) -> Result<ClaimVoucherProduct, Box<dyn Error>> {
    let mut runner = TestRunner::deterministic();
    let tree = arb_malformed_claim_voucher_product(form)
        .new_tree(&mut runner)
        .map_err(|reason| format!("malformed voucher strategy failed: {reason}"))?;
    Ok(tree.current())
}

pub(super) fn build_full_passing_suite() -> Result<
    (
        ClaimVerifierPortContractDeps,
        super::interface::ClaimVerifierPortContractParams,
        ClaimVerifierPortContractPayload,
    ),
    Box<dyn Error>,
> {
    let sub = build_claim_verifier_port_substitute(Default::default());
    sub.register_verifier_key(build_substitute_register_key_params(
        SubstituteRegisterKeyParamsOverrides {
            key: Some(chain_pq_registered_key()),
        },
    ))?;

    // Issue a voucher under DEFAULT_PQ_KEY_ID before rotating so we can test rotated-key verification!
    let base_req_plan = build_claim_verifier_plan_params(Default::default());
    let pre_rot_out = poll_ready(sub.invoke(
        ClaimVerifierPortParams {
            plan_params: base_req_plan.clone(),
        },
        build_claim_verifier_payload(Default::default()),
    ))??;
    let ClaimVerifierOutputBody::IssuedVoucher(pre_rot_issued) = pre_rot_out.body else {
        return Err("expected IssuedVoucher".into());
    };
    let pre_rot_voucher_admitted = pre_rot_issued.into_parts().voucher;
    let pre_rot_voucher_refused = clone_voucher_with_mutation(&pre_rot_voucher_admitted, |_| {})?;

    // Rotate DEFAULT_PQ_KEY_ID -> DEFAULT_REPLACEMENT_KEY_ID so DEFAULT_PQ_KEY_ID is Rotated
    // and DEFAULT_REPLACEMENT_KEY_ID is Active.
    sub.rotate_verifier_key(build_substitute_rotate_key_params(
        SubstituteRotateKeyParamsOverrides::default(),
    ))?;
    // Also register a third key and revoke it so Revoked is discoverable via QueryKeys!
    let revoked_key_id = [0x17_u8; BYTES64_IDENTIFIER_BYTES];
    let revoked_reg = super::mock::build_substitute_registered_key(
        super::mock::SubstituteRegisteredKeyOverrides {
            record: Some(build_verifier_key_record(
                crate::declaration::VerifierKeyRecordConstructorParamsOverrides {
                    verifier_key_id: Some(revoked_key_id),
                    key_commitment: Some([0x27_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
            calldata_public_key: Some(crate::declaration::build_calldata_verifier_public_key(
                crate::declaration::CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(revoked_key_id),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    sub.register_verifier_key(build_substitute_register_key_params(
        SubstituteRegisterKeyParamsOverrides {
            key: Some(revoked_reg),
        },
    ))?;
    sub.revoke_verifier_key(build_substitute_revoke_key_params(
        SubstituteRevokeKeyParamsOverrides {
            verifier_key_id: Some(revoked_key_id),
            ..Default::default()
        },
    ))?;

    // Extract active replacement key + classical key for BaseDualSigned round-trip verification
    let replacement_key = build_substitute_register_key_params(Default::default()).key;
    let classical_key = super::mock::build_substitute_registered_key(
        super::mock::SubstituteRegisteredKeyOverrides {
            record: Some(build_verifier_key_record(
                crate::declaration::VerifierKeyRecordConstructorParamsOverrides {
                    verifier_key_id: Some(DEFAULT_CLASSICAL_KEY_ID),
                    key_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    key_commitment: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..Default::default()
                },
            )),
            calldata_public_key: Some(crate::declaration::build_calldata_verifier_public_key(
                crate::declaration::CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(DEFAULT_CLASSICAL_KEY_ID),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    public_key_bytes: Some(
                        vec![0x6B_u8; protocol_products::key_commitment::ED25519_PUBLIC_KEY_BYTES],
                    ),
                },
            )),
            ..Default::default()
        },
    );

    let sub_arc: Arc<dyn IClaimVerifierPort> = Arc::new(sub);
    let call_deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
        members: Some(BTreeMap::from([(
            ClaimVerifierIdentifier::Attestor,
            sub_arc,
        )])),
    });
    let deps = build_claim_verifier_port_contract_deps(ClaimVerifierPortContractDepsOverrides {
        call_deps: Some(call_deps),
        outer_edge_refusal_deps: None,
    });
    let params = build_claim_verifier_port_contract_params(
        ClaimVerifierPortContractParamsOverrides::default(),
    );

    let query_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            admitted_verifier_key_forms: Some(VerifierKeyFormDescriptor::ALL.into_iter().collect()),
            ..Default::default()
        });
    let malformed_voucher = sample_malformed_voucher(ClaimVoucherFormDescriptor::BaseDualSigned)?;
    let verify_plan_allow_rotated =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            allow_rotated_keys_for_verification: Some(true),
            ..Default::default()
        });
    let verify_plan_deny_rotated =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            allow_rotated_keys_for_verification: Some(false),
            ..Default::default()
        });

    let consumer_contract_payload = ClaimVerifierConsumerContractPayload {
        accepted_cases: vec![build_claim_verifier_producer_contract_case(
            ClaimVerifierProducerContractCaseOverrides {
                plan_params: Some(base_req_plan.clone()),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                }),
                payload: Some(build_claim_verifier_payload(Default::default())),
            },
        )],
        refused_form_cases: vec![build_claim_verifier_consumer_refused_form_case(
            ClaimVerifierConsumerRefusedFormCaseOverrides {
                plan_params: Some(base_req_plan.clone()),
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
                runtime_payload: Some(Some(ClaimVerifierPayload {
                    context: test_call_context(TEST_TIMESTAMP),
                    body: ClaimVerifierPayloadBody::KeyQuery(build_verifier_key_query_input(
                        VerifierKeyQueryInputConstructorParamsOverrides::default(),
                    )),
                })),
            },
        )],
        value_refusal_cases: vec![build_claim_verifier_consumer_value_refusal_case(
            ClaimVerifierConsumerValueRefusalCaseOverrides {
                plan_params: Some(verify_plan_allow_rotated.clone()),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                }),
                payload: Some(ClaimVerifierPayload {
                    context: test_call_context(TEST_TIMESTAMP),
                    body: ClaimVerifierPayloadBody::VoucherVerification(
                        build_claim_voucher_verification_input(
                            ClaimVoucherVerificationInputConstructorParamsOverrides {
                                voucher: Some(malformed_voucher),
                                ..Default::default()
                            },
                        ),
                    ),
                }),
            },
        )],
    };

    let key_query_cases = vec![
        build_claim_verifier_port_key_query_case(ClaimVerifierPortKeyQueryCaseOverrides {
            plan_params: Some(query_plan.clone()),
            call_context: Some(test_call_context(TEST_TIMESTAMP)),
            query_input: Some(build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    input_form: Some(build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides {
                            verifier_key_form: Some(VerifierKeyFormDescriptor::MlDsa87Primary),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            expected_statuses: Some(BTreeSet::from([
                VerifierKeyStatus::Active,
                VerifierKeyStatus::Rotated,
                VerifierKeyStatus::Revoked,
            ])),
            expected_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
        }),
        build_claim_verifier_port_key_query_case(ClaimVerifierPortKeyQueryCaseOverrides {
            plan_params: Some(query_plan),
            call_context: Some(test_call_context(TEST_TIMESTAMP)),
            query_input: Some(build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides {
                    input_form: Some(build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides {
                            verifier_key_form: Some(
                                VerifierKeyFormDescriptor::BoundSchemeAlternate,
                            ),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            expected_statuses: Some(BTreeSet::from([VerifierKeyStatus::Active])),
            expected_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa65])),
        }),
    ];

    let (pq_req_plan, pq_req_payload) = chain_pq_request_plan_and_payload();
    let pq_key_reg = chain_pq_registered_key();
    let pq_verify_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            caip2_chain_id: Some(chain_pq_id()),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            ..Default::default()
        });
    let round_trip_cases = vec![
        ClaimVerifierPortRoundTripCase {
            request_plan_params: base_req_plan,
            request_payload: build_claim_verifier_payload(Default::default()),
            verify_plan_params: verify_plan_allow_rotated.clone(),
            verify_call_context: test_call_context(TEST_TIMESTAMP),
            registered_keys: build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
                records: Some(vec![replacement_key.record, classical_key.record]),
            }),
            pq_calldata_public_key: replacement_key.calldata_public_key,
            classical_calldata_public_key: Some(classical_key.calldata_public_key),
        },
        ClaimVerifierPortRoundTripCase {
            request_plan_params: pq_req_plan,
            request_payload: pq_req_payload,
            verify_plan_params: pq_verify_plan,
            verify_call_context: test_call_context(TEST_TIMESTAMP),
            registered_keys: build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
                records: Some(vec![pq_key_reg.record]),
            }),
            pq_calldata_public_key: pq_key_reg.calldata_public_key,
            classical_calldata_public_key: None,
        },
    ];

    let key_lifecycle_cases = vec![
        // Rotated key refused when allow_rotated == false (must not spend!)
        ClaimVerifierPortKeyLifecycleCase {
            expected_outcome: ClaimVerifierPortLifecycleOutcome::RefusedValue,
            plan_params: verify_plan_deny_rotated,
            payload: ClaimVerifierPayload {
                context: test_call_context(TEST_TIMESTAMP),
                body: ClaimVerifierPayloadBody::VoucherVerification(
                    build_claim_voucher_verification_input(
                        ClaimVoucherVerificationInputConstructorParamsOverrides {
                            voucher: Some(pre_rot_voucher_refused),
                            ..Default::default()
                        },
                    ),
                ),
            },
        },
        // Rotated key admitted when allow_rotated == true
        ClaimVerifierPortKeyLifecycleCase {
            expected_outcome: ClaimVerifierPortLifecycleOutcome::Admitted,
            plan_params: verify_plan_allow_rotated,
            payload: ClaimVerifierPayload {
                context: test_call_context(TEST_TIMESTAMP),
                body: ClaimVerifierPayloadBody::VoucherVerification(
                    build_claim_voucher_verification_input(
                        ClaimVoucherVerificationInputConstructorParamsOverrides {
                            voucher: Some(pre_rot_voucher_admitted),
                            ..Default::default()
                        },
                    ),
                ),
            },
        },
    ];

    let outer_edge_refusal_cases: Vec<ClaimVerifierPortOuterEdgeRefusalCase> =
        ClaimVerifierOuterEdgeRefusalKind::ALL
            .into_iter()
            .map(|refusal_kind| {
                build_claim_verifier_port_outer_edge_refusal_case(
                    ClaimVerifierPortOuterEdgeRefusalCaseOverrides {
                        refusal_kind: Some(refusal_kind),
                        ..Default::default()
                    },
                )
            })
            .collect();

    Ok((
        deps,
        params,
        ClaimVerifierPortContractPayload {
            consumer_contract_payload,
            key_query_cases,
            round_trip_cases,
            key_lifecycle_cases,
            outer_edge_refusal_cases,
        },
    ))
}

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-PORT-CONTRACT-ALL-SECTIONS-VERIFIED
/// Contract: run_claim_verifier_port_contract executes all five sections end-to-end over ClaimVerifierPortSubstitute (covering Active/Rotated/Revoked/BoundSchemeAlternate discovery, BaseDualSigned and PqPureMlDsa87 round trips with exact and signature-malleated replays, rotated key lifecycle gating, and all four outer-edge PreEffectFailure modes) and emits tracing telemetry.
/// Arrange: a Healthy ClaimVerifierPortSubstitute with active, rotated, revoked, BoundSchemeAlternate, and ChainPq keys plus all four outer-edge refusal substitutes.
/// Act: invoke run_claim_verifier_port_contract inside capture_telemetry.
/// Assert: returns Ok with exact section verified counts and emits span and completion event.
#[test]
fn port_contract_passes_all_five_sections_over_claim_verifier_port_substitute()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let (deps, params, payload) = build_full_passing_suite()?;

    // Act
    let captured =
        capture_telemetry(|| poll_ready(run_claim_verifier_port_contract(&deps, params, payload)));
    let outcome = captured.value??;

    // Assert
    assert_eq!(
        outcome,
        ClaimVerifierPortContractSuccessReturn {
            consumer_contract: crate::call::ClaimVerifierConsumerContractSuccessReturn {
                accepted_cases_verified: 1,
                refused_form_cases_verified: 1,
                value_refusal_cases_verified: 1,
            },
            key_query_cases_verified: 2,
            round_trip_cases_verified: 2,
            key_lifecycle_cases_verified: 2,
            outer_edge_refusal_cases_verified: 4,
        }
    );
    assert!(!captured.telemetry.spans.is_empty());
    assert!(!captured.telemetry.events.is_empty());
    Ok(())
} // port_contract_passes_all_five_sections_over_claim_verifier_port_substitute

/// Covers: PC-03, PC-07, XA-11, X33, BRANCH-PORT-CONTRACT-EMPTY-OR-INCOMPLETE-COVERAGE, BRANCH-PORT-CONTRACT-CONSUMER-FAILED
/// Contract: run_claim_verifier_port_contract refuses empty sections in ALL order, missing outer-edge coverage/collaborators, and consumer-contract failures wrapped in ConsumerContractFailure.
/// Arrange: payloads emptying each required section, omitting TlsHandshakeRefused coverage, omitting TlsHandshakeRefused collaborator, and triggering empty consumer Accepted section.
/// Act: invoke run_claim_verifier_port_contract for each invalid input.
/// Assert: returns exact EmptySection, MissingOuterEdgeRefusalCoverage, MissingOuterEdgeRefusalCollaborator, and ConsumerContractFailure variants.
#[test]
fn port_contract_refuses_empty_sections_incomplete_outer_edge_and_consumer_failure()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let deps = build_claim_verifier_port_contract_deps(Default::default());
    let params = build_claim_verifier_port_contract_params(Default::default());
    let mut deps_missing_tls = build_claim_verifier_port_contract_deps(Default::default());
    deps_missing_tls
        .outer_edge_refusal_deps
        .remove(&ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused);

    // Act
    let r_empty_kq = poll_ready(run_claim_verifier_port_contract(
        &deps,
        params.clone(),
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            key_query_cases: Some(Vec::new()),
            ..Default::default()
        }),
    ))?;
    let r_empty_rt = poll_ready(run_claim_verifier_port_contract(
        &deps,
        params.clone(),
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            round_trip_cases: Some(Vec::new()),
            ..Default::default()
        }),
    ))?;
    let r_empty_kl = poll_ready(run_claim_verifier_port_contract(
        &deps,
        params.clone(),
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            key_lifecycle_cases: Some(Vec::new()),
            ..Default::default()
        }),
    ))?;
    let r_empty_oe = poll_ready(run_claim_verifier_port_contract(
        &deps,
        params.clone(),
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            outer_edge_refusal_cases: Some(Vec::new()),
            ..Default::default()
        }),
    ))?;
    let r_missing_cov = poll_ready(run_claim_verifier_port_contract(
        &deps,
        params.clone(),
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            outer_edge_refusal_cases: Some(vec![
                build_claim_verifier_port_outer_edge_refusal_case(
                    ClaimVerifierPortOuterEdgeRefusalCaseOverrides {
                        refusal_kind: Some(ClaimVerifierOuterEdgeRefusalKind::TransportTimeout),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        }),
    ))?;
    let r_missing_dep = poll_ready(run_claim_verifier_port_contract(
        &deps_missing_tls,
        params.clone(),
        build_claim_verifier_port_contract_payload(Default::default()),
    ))?;
    let r_consumer_err = poll_ready(run_claim_verifier_port_contract(
        &deps,
        params,
        build_claim_verifier_port_contract_payload(ClaimVerifierPortContractPayloadOverrides {
            consumer_contract_payload: Some(
                crate::call::build_claim_verifier_consumer_contract_payload(
                    crate::call::ClaimVerifierConsumerContractPayloadOverrides {
                        accepted_cases: Some(Vec::new()),
                        ..Default::default()
                    },
                ),
            ),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        r_empty_kq,
        Err(ClaimVerifierPortContractError::EmptySection {
            section: ClaimVerifierPortContractSection::KeyQuery,
        })
    );
    assert_eq!(
        r_empty_rt,
        Err(ClaimVerifierPortContractError::EmptySection {
            section: ClaimVerifierPortContractSection::RoundTrip,
        })
    );
    assert_eq!(
        r_empty_kl,
        Err(ClaimVerifierPortContractError::EmptySection {
            section: ClaimVerifierPortContractSection::KeyLifecycle,
        })
    );
    assert_eq!(
        r_empty_oe,
        Err(ClaimVerifierPortContractError::EmptySection {
            section: ClaimVerifierPortContractSection::OuterEdgeRefusal,
        })
    );
    assert_eq!(
        r_missing_cov,
        Err(
            ClaimVerifierPortContractError::MissingOuterEdgeRefusalCoverage {
                refusal_kind: ClaimVerifierOuterEdgeRefusalKind::EndpointUnavailable,
            }
        )
    );
    assert_eq!(
        r_missing_dep,
        Err(
            ClaimVerifierPortContractError::MissingOuterEdgeRefusalCollaborator {
                refusal_kind: ClaimVerifierOuterEdgeRefusalKind::TlsHandshakeRefused,
            }
        )
    );
    assert_eq!(
        r_consumer_err,
        Err(ClaimVerifierPortContractError::ConsumerContractFailure(
            crate::call::ClaimVerifierConsumerContractError::EmptySection {
                section: crate::call::ClaimVerifierConsumerContractSection::Accepted,
            }
        ))
    );
    Ok(())
} // port_contract_refuses_empty_sections_incomplete_outer_edge_and_consumer_failure
