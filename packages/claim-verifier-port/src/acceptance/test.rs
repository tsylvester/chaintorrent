//! Unit tests for closed-set ordering, key-role spellings, function-pointer parity, and operation/slot-relation acceptance checks in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    build_caip2_chain_id,
};

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor,
    ClaimVerifierPlanParamsConstructorParamsOverrides, ClaimVerifierSlotRelation,
    IssuedVoucherOutputFormOverrides, VerifierKeyQueryInputFormOverrides, VerifierKeyStatus,
    VoucherRequestInputFormOverrides, VoucherVerificationInputFormOverrides,
    build_claim_verifier_member_declaration, build_claim_verifier_plan_params,
    build_issued_voucher_output_form, build_verifier_key_query_input_form,
    build_voucher_request_input_form, build_voucher_verification_input_form,
};

use super::{
    ClaimVerifierAcceptanceDepsOverrides, ClaimVerifierAcceptanceFn,
    ClaimVerifierAcceptanceParamsOverrides, ClaimVerifierAcceptancePayloadOverrides,
    ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole, ClaimVerifierKeyStatusExpectation,
    admit_claim_verifier_composition, build_claim_verifier_acceptance_deps,
    build_claim_verifier_acceptance_params, build_claim_verifier_acceptance_payload,
    mock_admit_claim_verifier_composition,
};

/// Covers: PC-07, BRANCH-CLOSED-SET-ORDER, BRANCH-KEY-ROLE-SPELLING
/// Contract: ClaimVerifierKeyRole::ALL is strictly ascending in Ord and BTreeSet iteration, maps variants to distinct snake-case spellings, and ClaimVerifierKeyStatusExpectation orders deterministically by variant then VerifierKeyStatus field order.
/// Arrange: ClaimVerifierKeyRole::ALL and all nine distinct ClaimVerifierKeyStatusExpectation variants/status combinations in canonical order.
/// Act: compare adjacent pairs, insert in reverse into BTreeSets, and read ClaimVerifierKeyRole::name() on every variant.
/// Assert: adjacent pairs are strictly ascending, BTreeSet iteration matches canonical arrays, and spellings equal ["primary_ml_dsa_87", "dual_classical"].
#[test]
fn closed_set_order_and_key_role_spellings_are_canonical() {
    // Arrange
    let roles = ClaimVerifierKeyRole::ALL;
    let expectations = [
        ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
        ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
            pq_key_status: VerifierKeyStatus::Active,
        },
        ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
            pq_key_status: VerifierKeyStatus::Rotated,
        },
        ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
            pq_key_status: VerifierKeyStatus::Revoked,
        },
        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status: VerifierKeyStatus::Active,
            classical_key_status: VerifierKeyStatus::Active,
        },
        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status: VerifierKeyStatus::Active,
            classical_key_status: VerifierKeyStatus::Rotated,
        },
        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status: VerifierKeyStatus::Active,
            classical_key_status: VerifierKeyStatus::Revoked,
        },
        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status: VerifierKeyStatus::Rotated,
            classical_key_status: VerifierKeyStatus::Active,
        },
        ClaimVerifierKeyStatusExpectation::BaseDualSigned {
            pq_key_status: VerifierKeyStatus::Revoked,
            classical_key_status: VerifierKeyStatus::Revoked,
        },
    ];

    // Act
    let ordered_roles: Vec<ClaimVerifierKeyRole> = roles
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let role_names = roles.map(ClaimVerifierKeyRole::name);
    let ordered_expectations: Vec<ClaimVerifierKeyStatusExpectation> = expectations
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    for pair in roles.windows(2) {
        assert!(pair[0] < pair[1], "roles must be strictly ascending");
    }
    assert_eq!(ordered_roles.as_slice(), roles.as_slice());
    assert_eq!(role_names, ["primary_ml_dsa_87", "dual_classical"]);
    for pair in expectations.windows(2) {
        assert!(
            pair[0] < pair[1],
            "expectations must be strictly ascending: {pair:?}"
        );
    }
    assert_eq!(ordered_expectations.as_slice(), expectations.as_slice());
} // closed_set_order_and_key_role_spellings_are_canonical

/// Covers: IC-05, PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-REQUEST-ADMITTED
/// Contract: admit_claim_verifier_composition and mock_admit_claim_verifier_composition both coerce to ClaimVerifierAcceptanceFn and agree on default builder inputs.
/// Arrange: default built deps, params, and payload alongside function pointers typed as ClaimVerifierAcceptanceFn.
/// Act: invoke both function pointers with identical default inputs.
/// Assert: both return Ok(ClaimVerifierOutputFormDescriptor::IssuedVoucher) matching build_issued_voucher_output_form defaults with exposes_raw_proof_material == false.
#[test]
fn acceptance_and_mock_match_named_function_pointer_signature() {
    // Arrange
    let prod_fn: ClaimVerifierAcceptanceFn = admit_claim_verifier_composition;
    let mock_fn: ClaimVerifierAcceptanceFn = mock_admit_claim_verifier_composition;
    let deps =
        build_claim_verifier_acceptance_deps(ClaimVerifierAcceptanceDepsOverrides::default());
    let params =
        build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides::default());
    let payload =
        build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides::default());
    let expected = ClaimVerifierOutputFormDescriptor::IssuedVoucher(
        build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides::default()),
    );

    // Act
    let prod_result = prod_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(prod_result, Ok(expected));
    assert_eq!(mock_result, Ok(expected));
} // acceptance_and_mock_match_named_function_pointer_signature

/// Covers: IC-05, PC-03, PC-07, X33, BRANCH-UNSUPPORTED-OPERATION, BRANCH-INPUT-OPERATION-MISMATCH, BRANCH-MISSING-SLOT-RELATION
/// Contract: operation support is checked first, then input operation match, then required slot relations per (operation_kind, plan_namespace) in strictly ascending ClaimVerifierSlotRelation::ALL order.
/// Arrange: table of cases omitting supported_operations, mismatching input_form operation, and omitting required slot relations across QueryKeys, RequestVoucher (ChainPq vs Eip155), and VerifyVoucher (ChainPq vs Eip155), including multiple missing relations to prove earliest-in-ALL ordering.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact expected UnsupportedOperation, InputOperationMismatch, or earliest MissingSlotRelation refusal.
#[test]
fn shared_checks_refuse_unsupported_operation_input_mismatch_and_missing_slot_relations() {
    // Arrange
    let cases = vec![
        (
            "BRANCH-UNSUPPORTED-OPERATION: RequestVoucher omitted",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        supported_operations: Some(BTreeSet::from([
                            ClaimVerifierOperationKind::QueryKeys,
                            ClaimVerifierOperationKind::VerifyVoucher,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides::default(),
                    ),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::UnsupportedOperation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            },
        ),
        (
            "BRANCH-INPUT-OPERATION-MISMATCH: plan RequestVoucher vs KeyQuery input",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides::default(),
                    ),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::InputOperationMismatch {
                expected_operation: ClaimVerifierOperationKind::RequestVoucher,
                actual_operation: ClaimVerifierOperationKind::QueryKeys,
            },
        ),
        (
            "BRANCH-MISSING-SLOT-RELATION: QueryKeys missing NamespaceMatchesVoucherAndPrincipal",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        slot_relations: Some(BTreeSet::from([
                            ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                    build_verifier_key_query_input_form(
                        VerifierKeyQueryInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
            }),
            ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind: ClaimVerifierOperationKind::QueryKeys,
                missing_relation: ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
            },
        ),
        (
            "BRANCH-MISSING-SLOT-RELATION: RequestVoucher Eip155 missing DualVoucherDistinctAttestorKeys and ExplicitNonceDeduplication returns earliest in ALL",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        slot_relations: Some(BTreeSet::from([
                            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                            ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                            ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(
                ClaimVerifierAcceptancePayloadOverrides::default(),
            ),
            ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                missing_relation: ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys,
            },
        ),
        (
            "BRANCH-MISSING-SLOT-RELATION: RequestVoucher ChainPq missing ExplicitNonceDeduplication",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        slot_relations: Some(BTreeSet::from([
                            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                            ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                            ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(1),
                            },
                        )),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                missing_relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
            },
        ),
        (
            "BRANCH-MISSING-SLOT-RELATION: VerifyVoucher ChainPq missing VoucherWindowWithinKeyValidity",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        slot_relations: Some(BTreeSet::from([
                            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                            ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                            ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                            ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(1),
                            },
                        )),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
                        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        classical_verifier_key_form: Some(None),
                        ..VoucherVerificationInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                missing_relation: ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity,
            },
        ),
        (
            "BRANCH-MISSING-SLOT-RELATION: VerifyVoucher Eip155 missing DualVoucherDistinctAttestorKeys",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        slot_relations: Some(BTreeSet::from([
                            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                            ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                            ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity,
                            ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                            ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides::default(),
                    ),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                missing_relation: ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys,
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
} // shared_checks_refuse_unsupported_operation_input_mismatch_and_missing_slot_relations
