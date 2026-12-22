//! Unit tests for `QueryKeys` refusal branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationKind, ClaimVerifierOperationalBoundsConstructorParamsOverrides,
    ClaimVerifierPlanParamsConstructorParamsOverrides, MIN_VERIFIER_KEYS_PER_QUERY,
    VerifierKeyFormDescriptor, VerifierKeyQueryInputFormOverrides, VerifierKeyStatus,
    build_claim_verifier_member_declaration, build_claim_verifier_operational_bounds,
    build_claim_verifier_plan_params, build_verifier_key_query_input_form,
};

use super::{
    ClaimVerifierAcceptanceDepsOverrides, ClaimVerifierAcceptanceParamsOverrides,
    ClaimVerifierAcceptancePayloadOverrides, ClaimVerifierCompositionRefusal,
    ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
    build_claim_verifier_acceptance_deps, build_claim_verifier_acceptance_params,
    build_claim_verifier_acceptance_payload,
};

/// Covers: PC-07, XA-11, BRANCH-KEY-QUERY-TLS-PROFILE-MISMATCH, BRANCH-KEY-QUERY-KEY-FORM-REFUSED, BRANCH-KEY-QUERY-LIMIT-OUT-OF-BOUNDS, BRANCH-KEY-QUERY-KEY-STATUS-SHAPE-MISMATCH
/// Contract: QueryKeys checks TLS profile equality, plan key-form admission before declaration key-form acceptance, query key-count bounds, and NotApplicableForKeyQuery expectation shape.
/// Arrange: table covering TLS mismatch, unadmitted BoundSchemeAlternate (preceding unaccepted check), unaccepted BoundSchemeAlternate, zero and oversized max_keys_returned, and PostQuantumOnly expectation on QueryKeys.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact expected refusal variant and fields.
#[test]
fn key_query_refuses_tls_key_form_limit_and_key_status_shape_violations() {
    // Arrange
    let key_query_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
        });
    let key_query_plan_with_alternate =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
                VerifierKeyFormDescriptor::BaseDualClassical,
                VerifierKeyFormDescriptor::BoundSchemeAlternate,
            ])),
            ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
        });
    let bounded_decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides {
            accepted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
                VerifierKeyFormDescriptor::BaseDualClassical,
            ])),
            operational_bounds: Some(build_claim_verifier_operational_bounds(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_verifier_keys_per_query: Some(16),
                    ..ClaimVerifierOperationalBoundsConstructorParamsOverrides::default()
                },
            )),
            ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let cases = vec![
        (
            "BRANCH-KEY-QUERY-TLS-PROFILE-MISMATCH",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(key_query_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides {
                        tls_profile_form: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        ..VerifierKeyQueryInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
            }),
            ClaimVerifierCompositionRefusal::InputTlsProfileFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
        ),
        (
            "BRANCH-KEY-QUERY-KEY-FORM-REFUSED: unadmitted precedes unaccepted",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                plan_params: Some(key_query_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides {
                        verifier_key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                        max_keys_returned: Some(8),
                        ..VerifierKeyQueryInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
            }),
            ClaimVerifierCompositionRefusal::UnadmittedVerifierKeyForm {
                key_form: VerifierKeyFormDescriptor::BoundSchemeAlternate,
            },
        ),
        (
            "BRANCH-KEY-QUERY-KEY-FORM-REFUSED: admitted by plan but unaccepted by declaration",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                plan_params: Some(key_query_plan_with_alternate),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides {
                        verifier_key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                        max_keys_returned: Some(8),
                        ..VerifierKeyQueryInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
            }),
            ClaimVerifierCompositionRefusal::UnacceptedVerifierKeyForm {
                key_form: VerifierKeyFormDescriptor::BoundSchemeAlternate,
            },
        ),
        (
            "BRANCH-KEY-QUERY-LIMIT-OUT-OF-BOUNDS: zero keys refused",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                plan_params: Some(key_query_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides {
                        max_keys_returned: Some(0),
                        ..VerifierKeyQueryInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
            }),
            ClaimVerifierCompositionRefusal::KeyQueryLimitOutOfBounds {
                actual_limit: 0,
                min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                max_limit: 16,
            },
        ),
        (
            "BRANCH-KEY-QUERY-LIMIT-OUT-OF-BOUNDS: above ceiling refused",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl),
                plan_params: Some(key_query_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides {
                        max_keys_returned: Some(17),
                        ..VerifierKeyQueryInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
            }),
            ClaimVerifierCompositionRefusal::KeyQueryLimitOutOfBounds {
                actual_limit: 17,
                min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                max_limit: 16,
            },
        ),
        (
            "BRANCH-KEY-QUERY-KEY-STATUS-SHAPE-MISMATCH: PostQuantumOnly refused on QueryKeys",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(key_query_plan),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::QueryKeys,
                expected_voucher_form: None,
                actual_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                },
            },
        ),
    ];

    // Act
    let deps =
        build_claim_verifier_acceptance_deps(ClaimVerifierAcceptanceDepsOverrides::default());
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, payload, expected)| {
            (
                case_name,
                admit_claim_verifier_composition(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case `{case_name}`");
    }
} // key_query_refuses_tls_key_form_limit_and_key_status_shape_violations
