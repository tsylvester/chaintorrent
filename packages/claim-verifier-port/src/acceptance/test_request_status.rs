//! Unit tests for `RequestVoucher` key-status refusals and valid `Base`/`Chain_PQ` issuance admissions in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ClaimSetEstablishmentPolicy, ClaimVerifierInputFormDescriptor,
    ClaimVerifierMemberDeclarationConstructorParamsOverrides, ClaimVerifierOperationKind,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierPlanParamsConstructorParamsOverrides,
    ClaimVerifierSlotRelation, ClaimVerifierVoucherVersion, IssuedVoucherOutputForm,
    IssuedVoucherOutputFormOverrides, VerifierKeyFormDescriptor, VerifierKeyStatus,
    VoucherReplayKeyingPolicy, VoucherRequestInputFormOverrides,
    build_claim_verifier_member_declaration, build_claim_verifier_plan_params,
    build_issued_voucher_output_form, build_voucher_request_input_form,
};

use super::{
    ClaimVerifierAcceptanceDepsOverrides, ClaimVerifierAcceptanceParamsOverrides,
    ClaimVerifierAcceptancePayloadOverrides, ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole,
    ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
    build_claim_verifier_acceptance_deps, build_claim_verifier_acceptance_params,
    build_claim_verifier_acceptance_payload,
};

/// Covers: PC-07, BRANCH-REQUEST-KEY-STATUS-REFUSED
/// Contract: VoucherRequest refuses mismatched key-status expectation shapes and any Rotated or Revoked participating verifier key, checking primary ML-DSA-87 ahead of classical key on BaseDualSigned.
/// Arrange: table covering shape mismatches on BaseDualSigned and PqPureMlDsa87, Rotated/Revoked PQ keys (including when classical is also Revoked to verify PQ-first precedence), and Rotated/Revoked classical keys.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact KeyStatusExpectationShapeMismatch or KeyStatusRefusedForOperation refusal with allow_rotated == false.
#[test]
fn request_voucher_refuses_key_status_shape_mismatch_and_non_active_keys() {
    // Arrange
    let chain_pq_params =
        build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
            plan_params: Some(build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    caip2_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(1),
                        },
                    )),
                    admitted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::MlDsa87Primary,
                    ])),
                    ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                },
            )),
            ..ClaimVerifierAcceptanceParamsOverrides::default()
        });
    let chain_pq_input = ClaimVerifierInputFormDescriptor::VoucherRequest(
        build_voucher_request_input_form(VoucherRequestInputFormOverrides {
            voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
            caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..VoucherRequestInputFormOverrides::default()
        }),
    );
    let cases = vec![
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: BaseDualSigned rejects PostQuantumOnly shape",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                }),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                expected_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                actual_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                },
            },
        ),
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: BaseDualSigned rejects NotApplicableForKeyQuery shape",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                key_status_expectation: Some(
                    ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
                ),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                expected_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                actual_expectation: ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
            },
        ),
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: PqPureMlDsa87 rejects BaseDualSigned shape",
            chain_pq_params.clone(),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(chain_pq_input),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                expected_voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                actual_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Active,
                },
            },
        ),
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: BaseDualSigned Rotated PQ precedes Revoked classical",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Rotated,
                    classical_key_status: VerifierKeyStatus::Revoked,
                }),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                status: VerifierKeyStatus::Rotated,
                allow_rotated: false,
            },
        ),
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: BaseDualSigned Revoked classical refused",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Revoked,
                }),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                key_role: ClaimVerifierKeyRole::DualClassical,
                status: VerifierKeyStatus::Revoked,
                allow_rotated: false,
            },
        ),
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: BaseDualSigned Rotated classical refused",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Rotated,
                }),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                key_role: ClaimVerifierKeyRole::DualClassical,
                status: VerifierKeyStatus::Rotated,
                allow_rotated: false,
            },
        ),
        (
            "BRANCH-REQUEST-KEY-STATUS-REFUSED: PqPureMlDsa87 Revoked PQ refused",
            chain_pq_params,
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(chain_pq_input),
                key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Revoked,
                }),
            }),
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                status: VerifierKeyStatus::Revoked,
                allow_rotated: false,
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
} // request_voucher_refuses_key_status_shape_mismatch_and_non_active_keys

/// Covers: IC-05, PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-REQUEST-ADMITTED
/// Contract: admit_claim_verifier_composition admits valid RequestVoucher compositions on both Base (Eip155 / BaseDualSigned) and Chain_PQ (ChainPq / PqPureMlDsa87) without requiring DualVoucherDistinctAttestorKeys on Chain_PQ, inheriting all descriptor fields while fixing exposes_raw_proof_material to false.
/// Arrange: valid Eip155 dual-signed voucher request and valid ChainPq pure-PQ voucher request with MaintainerOauth proof class and minimal ChainPq slot relations.
/// Act: invoke admit_claim_verifier_composition on both compositions.
/// Assert: both return Ok(IssuedVoucherOutputForm) inheriting every field and setting exposes_raw_proof_material == false.
#[test]
fn request_voucher_admits_valid_base_dual_and_chain_pq_compositions() {
    // Arrange
    let deps =
        build_claim_verifier_acceptance_deps(ClaimVerifierAcceptanceDepsOverrides::default());
    let base_params =
        build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides::default());
    let base_payload =
        build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides::default());
    let chain_pq_decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides {
            accepted_voucher_forms: Some(BTreeSet::from([
                ClaimVoucherFormDescriptor::PqPureMlDsa87,
            ])),
            accepted_caip2_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            accepted_verifier_key_forms: Some(BTreeSet::from([
                VerifierKeyFormDescriptor::MlDsa87Primary,
            ])),
            slot_relations: Some(BTreeSet::from([
                ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry,
                ClaimVerifierSlotRelation::KeyStatusAdmitsOperation,
                ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
            ])),
            required_signature_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
            ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let chain_pq_params =
        build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
            declaration: Some(chain_pq_decl),
            plan_params: Some(build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    caip2_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(7),
                        },
                    )),
                    admitted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::MlDsa87Primary,
                    ])),
                    ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                },
            )),
            ..ClaimVerifierAcceptanceParamsOverrides::default()
        });
    let chain_pq_payload =
        build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
            input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                    voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                    max_covered_records: Some(12),
                    ..VoucherRequestInputFormOverrides::default()
                }),
            )),
            key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                pq_key_status: VerifierKeyStatus::Active,
            }),
        });

    // Act
    let base_result = admit_claim_verifier_composition(&deps, base_params, base_payload);
    let chain_pq_result =
        admit_claim_verifier_composition(&deps, chain_pq_params, chain_pq_payload);

    // Assert
    assert_eq!(
        base_result,
        Ok(ClaimVerifierOutputFormDescriptor::IssuedVoucher(
            build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides::default())
        ))
    );
    assert_eq!(
        chain_pq_result,
        Ok(ClaimVerifierOutputFormDescriptor::IssuedVoucher(
            IssuedVoucherOutputForm {
                voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                caip2_namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
                claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
                max_covered_records: 12,
                exposes_raw_proof_material: false,
            }
        ))
    );
} // request_voucher_admits_valid_base_dual_and_chain_pq_compositions
