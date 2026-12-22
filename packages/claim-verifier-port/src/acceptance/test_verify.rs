//! Unit tests for `VerifyVoucher` refusal branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    build_caip2_chain_id,
};

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationKind, ClaimVerifierPlanParamsConstructorParamsOverrides,
    VerifierKeyFormDescriptor, VerifierKeyStatus, VoucherVerificationInputFormOverrides,
    build_claim_verifier_member_declaration, build_claim_verifier_plan_params,
    build_voucher_verification_input_form,
};

use super::{
    ClaimVerifierAcceptanceDepsOverrides, ClaimVerifierAcceptanceParamsOverrides,
    ClaimVerifierAcceptancePayloadOverrides, ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole,
    ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
    build_claim_verifier_acceptance_deps, build_claim_verifier_acceptance_params,
    build_claim_verifier_acceptance_payload,
};

/// Covers: PC-03, PC-07, BRANCH-VERIFY-UNACCEPTED-OR-MISMATCHED-VOUCHER-FORM, BRANCH-VERIFY-KEY-FORM-REFUSED, BRANCH-VERIFY-KEY-STATUS-REFUSED
/// Contract: VerifyVoucher enforces chain-appropriate voucher form, mandatory MlDsa87Primary PQ key form ahead of classical key form, matching key-status expectation shape, unconditional Revoked refusal regardless of allow_rotated, and Rotated refusal whenever allow_rotated is false.
/// Arrange: table covering unaccepted voucher form, mismatched voucher form, non-primary PQ key form, missing/wrong classical key on BaseDualSigned, unexpected classical key on PqPureMlDsa87, shape mismatch, Rotated with allow_rotated=false (PQ and classical), and Revoked with allow_rotated=true (PQ and classical).
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact expected refusal variant and fields.
#[test]
fn verify_voucher_refuses_voucher_form_key_form_and_key_status_violations() {
    // Arrange
    let chain_pq_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let verify_base_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            allow_rotated_keys_for_verification: Some(true),
            ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
        });
    let verify_base_strict_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            allow_rotated_keys_for_verification: Some(false),
            ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
        });
    let verify_pq_plan =
        build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
            operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
            caip2_chain_id: Some(chain_pq_id),
            admitted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            allow_rotated_keys_for_verification: Some(true),
            ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
        });
    let verify_pq_input = ClaimVerifierInputFormDescriptor::VoucherVerification(
        build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
            voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            classical_verifier_key_form: Some(None),
            ..VoucherVerificationInputFormOverrides::default()
        }),
    );
    let cases = vec![
        (
            "BRANCH-VERIFY-UNACCEPTED-OR-MISMATCHED-VOUCHER-FORM: PqPureMlDsa87 unaccepted",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        accepted_voucher_forms: Some(BTreeSet::from([
                            ClaimVoucherFormDescriptor::BaseDualSigned,
                        ])),
                        accepted_caip2_namespaces: Some(BTreeSet::from([
                            Caip2ChainNamespace::Eip155,
                            Caip2ChainNamespace::ChainPq,
                        ])),
                        accepted_principal_forms: Some(BTreeSet::from([
                            PrincipalIdFormDescriptor::EvmBytes20,
                            PrincipalIdFormDescriptor::ProtocolBytes64,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(verify_pq_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(verify_pq_input),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::UnacceptedVoucherForm {
                namespace: Caip2ChainNamespace::ChainPq,
                expected_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
        ),
        (
            "BRANCH-VERIFY-UNACCEPTED-OR-MISMATCHED-VOUCHER-FORM: Eip155 input has PqPureMlDsa87",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
                        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        ..VoucherVerificationInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::InputVoucherFormMismatch {
                expected_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
        ),
        (
            "BRANCH-VERIFY-KEY-FORM-REFUSED: non-primary PQ key form precedes classical check",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
                        pq_verifier_key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                        classical_verifier_key_form: Some(None),
                        ..VoucherVerificationInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::NonPrimaryPqVerifierKeyForm {
                actual_form: VerifierKeyFormDescriptor::BoundSchemeAlternate,
            },
        ),
        (
            "BRANCH-VERIFY-KEY-FORM-REFUSED: BaseDualSigned missing classical key form",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
                        classical_verifier_key_form: Some(None),
                        ..VoucherVerificationInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::InvalidClassicalVerifierKeyForm {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_form: None,
            },
        ),
        (
            "BRANCH-VERIFY-KEY-FORM-REFUSED: PqPureMlDsa87 carrying classical key form",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_pq_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(VoucherVerificationInputFormOverrides {
                        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        classical_verifier_key_form: Some(Some(
                            VerifierKeyFormDescriptor::BaseDualClassical,
                        )),
                        ..VoucherVerificationInputFormOverrides::default()
                    }),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::InvalidClassicalVerifierKeyForm {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                actual_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
            },
        ),
        (
            "BRANCH-VERIFY-KEY-STATUS-REFUSED: shape mismatch on BaseDualSigned",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                expected_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                actual_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                },
            },
        ),
        (
            "BRANCH-VERIFY-KEY-STATUS-REFUSED: Rotated PQ refused when allow_rotated is false",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_strict_plan.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Rotated,
                    classical_key_status: VerifierKeyStatus::Revoked,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                status: VerifierKeyStatus::Rotated,
                allow_rotated: false,
            },
        ),
        (
            "BRANCH-VERIFY-KEY-STATUS-REFUSED: Rotated classical refused when allow_rotated is false",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_strict_plan),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Rotated,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                key_role: ClaimVerifierKeyRole::DualClassical,
                status: VerifierKeyStatus::Rotated,
                allow_rotated: false,
            },
        ),
        (
            "BRANCH-VERIFY-KEY-STATUS-REFUSED: Revoked classical refused even when allow_rotated is true",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_base_plan),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                    build_voucher_verification_input_form(
                        VoucherVerificationInputFormOverrides::default(),
                    ),
                )),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Rotated,
                    classical_key_status: VerifierKeyStatus::Revoked,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                key_role: ClaimVerifierKeyRole::DualClassical,
                status: VerifierKeyStatus::Revoked,
                allow_rotated: true,
            },
        ),
        (
            "BRANCH-VERIFY-KEY-STATUS-REFUSED: Revoked PQ refused on ChainPq even when allow_rotated is true",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                plan_params: Some(verify_pq_plan),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(verify_pq_input),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Revoked,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                status: VerifierKeyStatus::Revoked,
                allow_rotated: true,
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
} // verify_voucher_refuses_voucher_form_key_form_and_key_status_violations
