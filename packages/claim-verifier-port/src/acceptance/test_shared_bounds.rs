//! Unit tests for shared deadline/retry bounds, signature-scheme collaborator parity, namespace, principal-form, and `XA-11` TLS profile acceptance checks in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationalBoundsConstructorParamsOverrides,
    ClaimVerifierPlanParamsConstructorParamsOverrides, VerifierKeyFormDescriptor,
    VerifierKeyStatus, VoucherRequestInputFormOverrides, build_claim_verifier_member_declaration,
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

/// Covers: IC-05, PC-07, BRANCH-DEADLINE-EXCEEDS-DECLARATION-BOUND, BRANCH-RETRY-EXCEEDS-DECLARATION-BOUND, BRANCH-SIGNATURE-SCHEME-COLLABORATOR-MISMATCH
/// Contract: deadline and retry ceilings fail closed when plan_params exceeds declaration.operational_bounds(), and bound_signature_schemes must match declaration.required_signature_schemes() with exact ordered missing and unexpected sets.
/// Arrange: table covering deadline overflow, retry overflow, simultaneous missing + unexpected schemes, and empty bound set.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact CallDeadlineExceedsDeclarationBound, RetryAttemptsExceedDeclarationBound, or SignatureSchemeCollaboratorMismatch refusal.
#[test]
fn shared_checks_refuse_bound_overflows_and_signature_scheme_collaborator_mismatch() {
    // Arrange
    let cases = vec![
        (
            "BRANCH-DEADLINE-EXCEEDS-DECLARATION-BOUND",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        operational_bounds: Some(build_claim_verifier_operational_bounds(
                            ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                                max_call_deadline_millis: Some(5_000),
                                ..ClaimVerifierOperationalBoundsConstructorParamsOverrides::default(
                                )
                            },
                        )),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        call_deadline_millis: Some(5_001),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(
                ClaimVerifierAcceptancePayloadOverrides::default(),
            ),
            ClaimVerifierCompositionRefusal::CallDeadlineExceedsDeclarationBound {
                planned_millis: 5_001,
                declared_max_millis: 5_000,
            },
        ),
        (
            "BRANCH-RETRY-EXCEEDS-DECLARATION-BOUND",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        operational_bounds: Some(build_claim_verifier_operational_bounds(
                            ClaimVerifierOperationalBoundsConstructorParamsOverrides {
                                max_retry_attempts: Some(2),
                                ..ClaimVerifierOperationalBoundsConstructorParamsOverrides::default(
                                )
                            },
                        )),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        max_retry_attempts: Some(3),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(
                ClaimVerifierAcceptancePayloadOverrides::default(),
            ),
            ClaimVerifierCompositionRefusal::RetryAttemptsExceedDeclarationBound {
                planned_attempts: 3,
                declared_max_attempts: 2,
            },
        ),
        (
            "BRANCH-SIGNATURE-SCHEME-COLLABORATOR-MISMATCH: missing and unexpected simultaneously",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                bound_signature_schemes: Some(BTreeSet::from([
                    SignatureSchemeId::MlDsa87,
                    SignatureSchemeId::Secp256k1,
                ])),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(
                ClaimVerifierAcceptancePayloadOverrides::default(),
            ),
            ClaimVerifierCompositionRefusal::SignatureSchemeCollaboratorMismatch {
                missing_schemes: BTreeSet::from([SignatureSchemeId::Ed25519]),
                unexpected_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
            },
        ),
        (
            "BRANCH-SIGNATURE-SCHEME-COLLABORATOR-MISMATCH: empty bound set reports all required missing",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                bound_signature_schemes: Some(BTreeSet::new()),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
            build_claim_verifier_acceptance_payload(
                ClaimVerifierAcceptancePayloadOverrides::default(),
            ),
            ClaimVerifierCompositionRefusal::SignatureSchemeCollaboratorMismatch {
                missing_schemes: BTreeSet::from([
                    SignatureSchemeId::MlDsa87,
                    SignatureSchemeId::Ed25519,
                ]),
                unexpected_schemes: BTreeSet::new(),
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
} // shared_checks_refuse_bound_overflows_and_signature_scheme_collaborator_mismatch

/// Covers: IC-05, PC-03, XA-11, BRANCH-UNACCEPTED-CAIP2-NAMESPACE, BRANCH-UNACCEPTED-PRINCIPAL-FORM, BRANCH-INPUT-NAMESPACE-MISMATCH, BRANCH-INPUT-PRINCIPAL-FORM-MISMATCH, BRANCH-UNACCEPTED-TLS-PROFILE-FORM
/// Contract: shared namespace, principal-width, and XA-11 TLS profile compatibility checks fail closed in declared order ahead of operation-specific checks.
/// Arrange: table covering unaccepted CAIP-2 namespace, unaccepted namespace-mandated principal form, input namespace mismatch, input principal form mismatch, and unaccepted plan TLS profile form.
/// Act: invoke admit_claim_verifier_composition on each case.
/// Assert: each case returns its exact expected shared namespace, principal-form, or TLS-profile refusal.
#[test]
fn shared_checks_refuse_namespace_principal_and_tls_profile_mismatches() {
    // Arrange
    let chain_pq_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(1),
    });
    let base_only_decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides {
            accepted_voucher_forms: Some(BTreeSet::from([
                ClaimVoucherFormDescriptor::BaseDualSigned,
            ])),
            accepted_caip2_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let chain_pq_missing_principal_decl = build_claim_verifier_member_declaration(
        ClaimVerifierMemberDeclarationConstructorParamsOverrides {
            accepted_voucher_forms: Some(BTreeSet::from([
                ClaimVoucherFormDescriptor::BaseDualSigned,
            ])),
            accepted_caip2_namespaces: Some(BTreeSet::from([
                Caip2ChainNamespace::Eip155,
                Caip2ChainNamespace::ChainPq,
            ])),
            accepted_principal_forms: Some(BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])),
            ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let cases = vec![
        (
            "BRANCH-UNACCEPTED-CAIP2-NAMESPACE: ChainPq absent from declaration",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(base_only_decl),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        caip2_chain_id: Some(chain_pq_id.clone()),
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
            ClaimVerifierCompositionRefusal::UnacceptedCaip2Namespace {
                namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "BRANCH-UNACCEPTED-PRINCIPAL-FORM: ChainPq accepted without ProtocolBytes64",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(chain_pq_missing_principal_decl),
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
            ClaimVerifierCompositionRefusal::UnacceptedPrincipalForm {
                namespace: Caip2ChainNamespace::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "BRANCH-INPUT-NAMESPACE-MISMATCH: plan Eip155 vs input ChainPq",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::InputNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "BRANCH-INPUT-PRINCIPAL-FORM-MISMATCH: plan Eip155 vs input ProtocolBytes64",
            build_claim_verifier_acceptance_params(
                ClaimVerifierAcceptanceParamsOverrides::default(),
            ),
            build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
                input_form: Some(ClaimVerifierInputFormDescriptor::VoucherRequest(
                    build_voucher_request_input_form(VoucherRequestInputFormOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..VoucherRequestInputFormOverrides::default()
                    }),
                )),
                ..ClaimVerifierAcceptancePayloadOverrides::default()
            }),
            ClaimVerifierCompositionRefusal::InputPrincipalFormMismatch {
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "BRANCH-UNACCEPTED-TLS-PROFILE-FORM: plan requires WebPkiBrowserEndpoint omitted by declaration",
            build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
                declaration: Some(build_claim_verifier_member_declaration(
                    ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                        accepted_tls_profile_forms: Some(BTreeSet::from([
                            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        ])),
                        ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_claim_verifier_plan_params(
                    ClaimVerifierPlanParamsConstructorParamsOverrides {
                        required_tls_profile_form: Some(
                            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                        ),
                        ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                    },
                )),
                ..ClaimVerifierAcceptanceParamsOverrides::default()
            }),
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
            ClaimVerifierCompositionRefusal::UnacceptedTlsProfileForm {
                required_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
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
} // shared_checks_refuse_namespace_principal_and_tls_profile_mismatches
