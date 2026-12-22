//! Unit tests for `RequestVoucher` voucher-form, proof-class, TLS-profile, proof-material, and covered-record refusal branches in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationalBoundsConstructorParamsOverrides,
    ClaimVerifierPlanParamsConstructorParamsOverrides, MIN_COVERED_ESCROW_RECORDS,
    MIN_PROOF_MATERIAL_BYTES, VerifierKeyFormDescriptor, VerifierKeyStatus,
    VoucherRequestInputFormOverrides, build_claim_verifier_member_declaration,
    build_claim_verifier_operational_bounds, build_claim_verifier_plan_params,
    build_voucher_request_input_form,
};

use super::{
    ClaimVerifierAcceptanceDepsOverrides, ClaimVerifierAcceptanceParamsOverrides,
    ClaimVerifierAcceptancePayloadOverrides, ClaimVerifierCompositionRefusal,
    ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
    build_claim_verifier_acceptance_deps, build_claim_verifier_acceptance_params,
    build_claim_verifier_acceptance_payload,
};

/// Covers: PC-03, PC-04, XA-11, BRANCH-REQUEST-UNACCEPTED-OR-MISMATCHED-VOUCHER-FORM, BRANCH-REQUEST-PROOF-CLASS-REFUSED, BRANCH-REQUEST-TLS-PROFILE-MISMATCH
/// Contract: VoucherRequest checks declaration voucher-form acceptance before input voucher-form match, plan proof-class admission before declaration proof-class acceptance, and input TLS profile equality against plan_params.required_tls_profile_form().
/// Arrange: table covering unaccepted ChainPq voucher form, mismatched input voucher form, unadmitted proof class (preceding unaccepted check), unaccepted proof class, and mismatched input TLS profile form.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact expected refusal variant and fields.
#[test]
fn request_voucher_refuses_voucher_form_proof_class_and_tls_profile_mismatches() {
    // Arrange
    let chain_pq_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let cases = vec![
        (
            "BRANCH-REQUEST-UNACCEPTED-OR-MISMATCHED-VOUCHER-FORM: PqPureMlDsa87 unaccepted by declaration",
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
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        caip2_chain_id: Some(chain_pq_id),
                        admitted_verifier_key_forms: Some(BTreeSet::from([
                            VerifierKeyFormDescriptor::MlDsa87Primary,
                        ])),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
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
            "BRANCH-REQUEST-UNACCEPTED-OR-MISMATCHED-VOUCHER-FORM: Eip155 input supplies PqPureMlDsa87",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        ..VoucherRequestInputFormOverrides::default()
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
            "BRANCH-REQUEST-PROOF-CLASS-REFUSED: unadmitted by plan precedes unaccepted by declaration",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        accepted_proof_classes: Some(BTreeSet::from([
                            ClaimProofClassIdentifier::Provenance,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        admitted_proof_classes: Some(BTreeSet::from([
                            ClaimProofClassIdentifier::Provenance,
                        ])),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::UnadmittedProofClass {
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
        (
            "BRANCH-REQUEST-PROOF-CLASS-REFUSED: admitted by plan but unaccepted by declaration",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        accepted_proof_classes: Some(BTreeSet::from([
                            ClaimProofClassIdentifier::Provenance,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::UnacceptedProofClass {
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
        (
            "BRANCH-REQUEST-TLS-PROFILE-MISMATCH: input TLS profile disagrees with plan",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        tls_profile_form: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::InputTlsProfileFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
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
} // request_voucher_refuses_voucher_form_proof_class_and_tls_profile_mismatches

/// Covers: PC-06, BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED, BRANCH-REQUEST-COVERED-RECORDS-OUT-OF-BOUNDS
/// Contract: VoucherRequest enforces unscoped memory-only VerificationSecret proof-material custody, declared byte bounds, declaration acceptance, and covered escrow record bounds.
/// Arrange: table covering AssetScoped VerificationSecret, PublicUnscoped, CustodyProtected WrappingKey, zero byte length, byte length exceeding operational_bounds.max_proof_material_bytes, unaccepted proof-material length, zero covered records, and covered records exceeding operational_bounds.max_covered_escrow_records.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact NonMemoryOnlyProofMaterialForm, ProofMaterialLengthOutOfBounds, UnacceptedProofMaterialForm, or CoveredRecordLimitOutOfBounds refusal.
#[test]
fn request_voucher_refuses_invalid_proof_material_forms_and_covered_record_bounds() {
    // Arrange
    let scoped_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 32,
    };
    let custody_protected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
    };
    let zero_bytes_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 0,
        },
    };
    let oversized_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 65,
        },
    };
    let unaccepted_length_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 48,
        },
    };
    let bounded_decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides {
            operational_bounds: Some(build_claim_verifier_operational_bounds(
                ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                    max_proof_material_bytes: Some(64),
                    max_covered_escrow_records: Some(128),
                    ..ClaimVerifierOperationalBoundsConstructorParamsOverrides::default()
                },
            )),
            ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let cases = vec![
        (
            "BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED: AssetScoped rejected",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_material_form: Some(scoped_form),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::NonMemoryOnlyProofMaterialForm {
                form_descriptor: scoped_form,
            },
        ),
        (
            "BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED: PublicUnscoped rejected",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_material_form: Some(public_form),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::NonMemoryOnlyProofMaterialForm {
                form_descriptor: public_form,
            },
        ),
        (
            "BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED: CustodyProtected WrappingKey rejected",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_material_form: Some(custody_protected_form),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::NonMemoryOnlyProofMaterialForm {
                form_descriptor: custody_protected_form,
            },
        ),
        (
            "BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED: zero byte length below minimum",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_material_form: Some(zero_bytes_form),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::ProofMaterialLengthOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_PROOF_MATERIAL_BYTES,
                max_bytes: 64,
            },
        ),
        (
            "BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED: byte length exceeds declaration bound",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_material_form: Some(oversized_form),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::ProofMaterialLengthOutOfBounds {
                actual_bytes: 65,
                min_bytes: MIN_PROOF_MATERIAL_BYTES,
                max_bytes: 64,
            },
        ),
        (
            "BRANCH-REQUEST-PROOF-MATERIAL-FORM-REFUSED: in-bounds form omitted by declaration",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        proof_material_form: Some(unaccepted_length_form),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::UnacceptedProofMaterialForm {
                form_descriptor: unaccepted_length_form,
            },
        ),
        (
            "BRANCH-REQUEST-COVERED-RECORDS-OUT-OF-BOUNDS: zero records refused",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl.clone()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        max_covered_records: Some(0),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::CoveredRecordLimitOutOfBounds {
                actual_limit: 0,
                min_limit: MIN_COVERED_ESCROW_RECORDS,
                max_limit: 128,
            },
        ),
        (
            "BRANCH-REQUEST-COVERED-RECORDS-OUT-OF-BOUNDS: above declaration ceiling refused",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(bounded_decl),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        max_covered_records: Some(129),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::CoveredRecordLimitOutOfBounds {
                actual_limit: 129,
                min_limit: MIN_COVERED_ESCROW_RECORDS,
                max_limit: 128,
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
} // request_voucher_refuses_invalid_proof_material_forms_and_covered_record_bounds
