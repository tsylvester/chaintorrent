//! Unit tests for `QueryKeys` admission, `VerifyVoucher` admission, and exhaustive secret-free `Display` / `std::error::Error::source` across [`ClaimVerifierCompositionRefusal`] in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor,
    ClaimVerifierPlanParamsConstructorParamsOverrides, ClaimVerifierSlotRelation,
    QueriedVerifierKeysOutputFormOverrides, VerifiedVoucherOutputFormOverrides,
    VerifierKeyFormDescriptor, VerifierKeyQueryInputFormOverrides, VerifierKeyStatus,
    VoucherVerificationInputFormOverrides, build_claim_verifier_member_declaration,
    build_claim_verifier_plan_params, build_queried_verifier_keys_output_form,
    build_verified_voucher_output_form, build_verifier_key_query_input_form,
    build_voucher_verification_input_form,
};

use super::{
    ClaimVerifierAcceptanceDepsOverrides, ClaimVerifierAcceptanceParamsOverrides,
    ClaimVerifierAcceptancePayloadOverrides, ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole,
    ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
    build_claim_verifier_acceptance_deps, build_claim_verifier_acceptance_params,
    build_claim_verifier_acceptance_payload,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, PC-07, XA-11, BRANCH-KEY-QUERY-ADMITTED
/// Contract: admit_claim_verifier_composition admits valid QueryKeys compositions with minimal NamespaceMatchesVoucherAndPrincipal slot relation and NotApplicableForKeyQuery expectation, inheriting all four query descriptor fields.
/// Arrange: valid QueryKeys params with BoundSchemeAlternate admitted and declaration containing only NamespaceMatchesVoucherAndPrincipal.
/// Act: invoke admit_claim_verifier_composition.
/// Assert: returns Ok(ClaimVerifierOutputFormDescriptor::QueriedKeys) inheriting caip2_namespace, principal_form, verifier_key_form, and max_keys_returned.
#[test]
fn key_query_admits_valid_composition_and_inherits_output_form() {
    // Arrange
    let deps =
        build_claim_verifier_acceptance_deps(ClaimVerifierAcceptanceDepsOverrides::default());
    let params = build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
        declaration: Some(build_claim_verifier_member_declaration(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                slot_relations: Some(BTreeSet::from([
                    ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal,
                ])),
                ..ClaimVerifierMemberDeclarationConstructorParamsOverrides::default()
            },
        )),
        plan_params: Some(build_claim_verifier_plan_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
                admitted_verifier_key_forms: Some(BTreeSet::from([
                    VerifierKeyFormDescriptor::MlDsa87Primary,
                    VerifierKeyFormDescriptor::BaseDualClassical,
                    VerifierKeyFormDescriptor::BoundSchemeAlternate,
                ])),
                ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
            },
        )),
        ..ClaimVerifierAcceptanceParamsOverrides::default()
    });
    let payload =
        build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
            input_form: Some(ClaimVerifierInputFormDescriptor::KeyQuery(
                build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides {
                    verifier_key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                    max_keys_returned: Some(24),
                    ..VerifierKeyQueryInputFormOverrides::default()
                }),
            )),
            key_status_expectation: Some(
                ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
            ),
        });

    // Act
    let actual = admit_claim_verifier_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Ok(ClaimVerifierOutputFormDescriptor::QueriedKeys(
            build_queried_verifier_keys_output_form(QueriedVerifierKeysOutputFormOverrides {
                verifier_key_form: Some(VerifierKeyFormDescriptor::BoundSchemeAlternate),
                max_keys_returned: Some(24),
                ..QueriedVerifierKeysOutputFormOverrides::default()
            })
        ))
    );
} // key_query_admits_valid_composition_and_inherits_output_form

/// Covers: IC-05, PC-03, PC-07, X33, BRANCH-VERIFY-ADMITTED
/// Contract: admit_claim_verifier_composition admits valid VerifyVoucher compositions on BaseDualSigned and PqPureMlDsa87 with Active keys and with Rotated keys when allow_rotated_keys_for_verification is true, inheriting all seven VerifiedVoucherOutputForm fields.
/// Arrange: valid BaseDualSigned verification with Rotated PQ and classical keys under allow_rotated=true, and valid PqPureMlDsa87 verification with Active PQ key under allow_rotated=false.
/// Act: invoke admit_claim_verifier_composition on both compositions.
/// Assert: both return Ok(ClaimVerifierOutputFormDescriptor::VerifiedVoucher) matching the expected inherited fields.
#[test]
fn verify_voucher_admits_active_and_allowed_rotated_keys_across_both_chains() {
    // Arrange
    let deps =
        build_claim_verifier_acceptance_deps(ClaimVerifierAcceptanceDepsOverrides::default());
    let base_params =
        build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
            plan_params: Some(build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                    allow_rotated_keys_for_verification: Some(true),
                    ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                },
            )),
            ..ClaimVerifierAcceptanceParamsOverrides::default()
        });
    let base_payload =
        build_claim_verifier_acceptance_payload(ClaimVerifierAcceptancePayloadOverrides {
            input_form: Some(ClaimVerifierInputFormDescriptor::VoucherVerification(
                build_voucher_verification_input_form(
                    VoucherVerificationInputFormOverrides::default(),
                ),
            )),
            key_status_expectation: Some(ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status: VerifierKeyStatus::Rotated,
                classical_key_status: VerifierKeyStatus::Rotated,
            }),
        });
    let pq_params =
        build_claim_verifier_acceptance_params(ClaimVerifierAcceptanceParamsOverrides {
            plan_params: Some(build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                    caip2_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(1),
                        },
                    )),
                    admitted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::MlDsa87Primary,
                    ])),
                    allow_rotated_keys_for_verification: Some(false),
                    ..ClaimVerifierPlanParamsConstructorParamsOverrides::default()
                },
            )),
            ..ClaimVerifierAcceptanceParamsOverrides::default()
        });
    let pq_payload =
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
        });

    // Act
    let base_result = admit_claim_verifier_composition(&deps, base_params, base_payload);
    let pq_result = admit_claim_verifier_composition(&deps, pq_params, pq_payload);

    // Assert
    assert_eq!(
        base_result,
        Ok(ClaimVerifierOutputFormDescriptor::VerifiedVoucher(
            build_verified_voucher_output_form(VerifiedVoucherOutputFormOverrides::default())
        ))
    );
    assert_eq!(
        pq_result,
        Ok(ClaimVerifierOutputFormDescriptor::VerifiedVoucher(
            build_verified_voucher_output_form(VerifiedVoucherOutputFormOverrides {
                voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                classical_verifier_key_form: Some(None),
                ..VerifiedVoucherOutputFormOverrides::default()
            })
        ))
    );
} // verify_voucher_admits_active_and_allowed_rotated_keys_across_both_chains

/// Covers: IC-05, PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: ClaimVerifierCompositionRefusal is Send + Sync + 'static, formats every one of its 27 leaf variants with secret-free canonical identifier spellings and numeric bounds, and returns None from Error::source().
/// Arrange: all 27 ClaimVerifierCompositionRefusal variants paired with expected canonical substrings.
/// Act: format each variant via Display and inspect std::error::Error::source(&variant).
/// Assert: compile-time Send + Sync + 'static holds, every Display string is non-empty and contains its expected identifier spellings/bounds, and every Error::source() returns None.
#[test]
fn refusal_display_and_error_source_cover_all_variants_secret_free() {
    // Arrange
    assert_send_sync_static::<ClaimVerifierCompositionRefusal>();
    let sample_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let variants: Vec<(ClaimVerifierCompositionRefusal, &[&str])> = vec![
        (
            ClaimVerifierCompositionRefusal::UnsupportedOperation {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
            },
            &["request_voucher"],
        ),
        (
            ClaimVerifierCompositionRefusal::InputOperationMismatch {
                expected_operation: ClaimVerifierOperationKind::RequestVoucher,
                actual_operation: ClaimVerifierOperationKind::QueryKeys,
            },
            &["request_voucher", "query_keys"],
        ),
        (
            ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                missing_relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
            },
            &["verify_voucher", "explicit_nonce_deduplication"],
        ),
        (
            ClaimVerifierCompositionRefusal::CallDeadlineExceedsDeclarationBound {
                planned_millis: 9_000,
                declared_max_millis: 5_000,
            },
            &["9000", "5000"],
        ),
        (
            ClaimVerifierCompositionRefusal::RetryAttemptsExceedDeclarationBound {
                planned_attempts: 4,
                declared_max_attempts: 2,
            },
            &["4", "2"],
        ),
        (
            ClaimVerifierCompositionRefusal::SignatureSchemeCollaboratorMismatch {
                missing_schemes: BTreeSet::from([SignatureSchemeId::Ed25519]),
                unexpected_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
            },
            &["ed25519", "secp256k1"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedCaip2Namespace {
                namespace: Caip2ChainNamespace::ChainPq,
            },
            &["chainpq"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedPrincipalForm {
                namespace: Caip2ChainNamespace::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &["chainpq", "principal_id_protocol_bytes64"],
        ),
        (
            ClaimVerifierCompositionRefusal::InputNamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
            &["eip155", "chainpq"],
        ),
        (
            ClaimVerifierCompositionRefusal::InputPrincipalFormMismatch {
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            &["principal_id_evm_bytes20", "principal_id_protocol_bytes64"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedTlsProfileForm {
                required_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            &["tls_profile_webpki_browser_endpoint"],
        ),
        (
            ClaimVerifierCompositionRefusal::InputTlsProfileFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            &[
                "tls_profile_pinned_ml_dsa_87_channel",
                "tls_profile_webpki_browser_endpoint",
            ],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedVoucherForm {
                namespace: Caip2ChainNamespace::ChainPq,
                expected_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
            &["chainpq", "claim_voucher_pq_pure_ml_dsa_87"],
        ),
        (
            ClaimVerifierCompositionRefusal::InputVoucherFormMismatch {
                expected_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
            &[
                "claim_voucher_base_dual_signed",
                "claim_voucher_pq_pure_ml_dsa_87",
            ],
        ),
        (
            ClaimVerifierCompositionRefusal::UnadmittedProofClass {
                proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
            &["maintainer_oauth"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedProofClass {
                proof_class: ClaimProofClassIdentifier::Provenance,
            },
            &["provenance"],
        ),
        (
            ClaimVerifierCompositionRefusal::NonMemoryOnlyProofMaterialForm {
                form_descriptor: sample_form,
            },
            &["unscoped:verification_secret:memory_only:32B"],
        ),
        (
            ClaimVerifierCompositionRefusal::ProofMaterialLengthOutOfBounds {
                actual_bytes: 128,
                min_bytes: 1,
                max_bytes: 64,
            },
            &["128", "1", "64"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedProofMaterialForm {
                form_descriptor: sample_form,
            },
            &["unscoped:verification_secret:memory_only:32B"],
        ),
        (
            ClaimVerifierCompositionRefusal::CoveredRecordLimitOutOfBounds {
                actual_limit: 5_000,
                min_limit: 1,
                max_limit: 4_096,
            },
            &["5000", "1", "4096"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnadmittedVerifierKeyForm {
                key_form: VerifierKeyFormDescriptor::BoundSchemeAlternate,
            },
            &["bound_scheme_alternate"],
        ),
        (
            ClaimVerifierCompositionRefusal::UnacceptedVerifierKeyForm {
                key_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
            &["base_dual_classical"],
        ),
        (
            ClaimVerifierCompositionRefusal::KeyQueryLimitOutOfBounds {
                actual_limit: 500,
                min_limit: 1,
                max_limit: 256,
            },
            &["500", "1", "256"],
        ),
        (
            ClaimVerifierCompositionRefusal::NonPrimaryPqVerifierKeyForm {
                actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
            &["base_dual_classical"],
        ),
        (
            ClaimVerifierCompositionRefusal::InvalidClassicalVerifierKeyForm {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_form: None,
            },
            &["claim_voucher_base_dual_signed", "none"],
        ),
        (
            ClaimVerifierCompositionRefusal::InvalidClassicalVerifierKeyForm {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                actual_form: Some(VerifierKeyFormDescriptor::BaseDualClassical),
            },
            &["claim_voucher_pq_pure_ml_dsa_87", "base_dual_classical"],
        ),
        (
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                expected_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                actual_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
                    pq_key_status: VerifierKeyStatus::Active,
                },
            },
            &["verify_voucher", "claim_voucher_base_dual_signed", "active"],
        ),
        (
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::QueryKeys,
                expected_voucher_form: None,
                actual_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                    pq_key_status: VerifierKeyStatus::Active,
                    classical_key_status: VerifierKeyStatus::Rotated,
                },
            },
            &["query_keys", "none", "active", "rotated"],
        ),
        (
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                expected_voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                actual_expectation: ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
            },
            &[
                "request_voucher",
                "claim_voucher_pq_pure_ml_dsa_87",
                "not_applicable_for_key_query",
            ],
        ),
        (
            ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                key_role: ClaimVerifierKeyRole::DualClassical,
                status: VerifierKeyStatus::Revoked,
                allow_rotated: true,
            },
            &["verify_voucher", "dual_classical", "revoked", "true"],
        ),
    ];

    // Act
    let observations: Vec<_> = variants
        .into_iter()
        .map(|(refusal, expected_tokens)| {
            let rendered = refusal.to_string();
            let has_source = refusal.source().is_some();
            (refusal, rendered, has_source, expected_tokens)
        })
        .collect();

    // Assert
    assert_eq!(observations.len(), 30);
    for (refusal, rendered, has_source, expected_tokens) in observations {
        assert!(!rendered.is_empty(), "empty Display for {refusal:?}");
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected `{token}` in Display `{rendered}` for {refusal:?}"
            );
        }
        assert!(
            !has_source,
            "leaf refusal must return None from Error::source(): {refusal:?}"
        );
    }
} // refusal_display_and_error_source_cover_all_variants_secret_free
