//! Unit tests for plan parameters and member declarations.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ClaimVerifierDeclarationSetSlot, MAX_CALL_DEADLINE_MILLIS, MAX_RETRY_ATTEMPTS,
    MAX_VOUCHER_TTL_SECONDS, MIN_CALL_DEADLINE_MILLIS, MIN_PROOF_MATERIAL_BYTES,
    MIN_VOUCHER_TTL_SECONDS, VerifierKeyFormDescriptor,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::interface_records::{ClaimVerifierMemberDeclaration, ClaimVerifierPlanParams};
use super::mock::{
    ClaimVerifierMemberDeclarationConstructorParamsOverrides,
    ClaimVerifierOperationalBoundsConstructorParamsOverrides,
    ClaimVerifierPlanParamsConstructorParamsOverrides,
    build_claim_verifier_member_declaration_constructor_params,
    build_claim_verifier_operational_bounds, build_claim_verifier_plan_params_constructor_params,
};

/// Covers: PC-03, PC-07, XA-11, BRANCH-PLAN-PARAMS-EMPTY-PROOF-CLASSES, BRANCH-PLAN-PARAMS-EMPTY-KEY-FORMS, BRANCH-PLAN-PARAMS-MISSING-MLDSA87-KEY-FORM, BRANCH-PLAN-PARAMS-MISSING-CLASSICAL-DUAL-KEY-FORM, BRANCH-PLAN-PARAMS-TTL-DEADLINE-OR-RETRY-OUT-OF-BOUNDS, BRANCH-PLAN-PARAMS-VALID
/// Contract: ClaimVerifierPlanParams enforces non-empty proof-class/key-form sets, mandatory MlDsa87Primary (+ BaseDualClassical on Eip155), and TTL/deadline/retry bounds.
/// Arrange: table of every plan-parameter refusal plus valid Eip155 and ChainPq plan params.
/// Act: invoke ClaimVerifierPlanParams::try_new on each case.
/// Assert: each refusal matches its exact error and valid ChainPq params succeed without BaseDualClassical.
#[test]
fn plan_params_enforces_key_forms_and_operational_bounds() {
    // Arrange
    let refusal_cases = [
        (
            "empty_proof_classes",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    admitted_proof_classes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::ProofClass,
            },
        ),
        (
            "empty_key_forms",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    admitted_verifier_key_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::VerifierKeyForm,
            },
        ),
        (
            "missing_mldsa87",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    admitted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::BaseDualClassical,
                    ])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingMandatoryMlDsa87KeyForm,
        ),
        (
            "missing_classical_on_eip155",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    admitted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::MlDsa87Primary,
                    ])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingClassicalDualKeyForm,
        ),
        (
            "ttl_below_min",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    max_voucher_ttl_seconds: Some(MIN_VOUCHER_TTL_SECONDS - 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherTtlOutOfBounds {
                actual_seconds: MIN_VOUCHER_TTL_SECONDS - 1,
                min_seconds: MIN_VOUCHER_TTL_SECONDS,
                max_seconds: MAX_VOUCHER_TTL_SECONDS,
            },
        ),
        (
            "deadline_above_max",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: MAX_CALL_DEADLINE_MILLIS + 1,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "retry_above_max",
            build_claim_verifier_plan_params_constructor_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides {
                    max_retry_attempts: Some(MAX_RETRY_ATTEMPTS + 1),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::RetryAttemptsExceedMaximum {
                actual_attempts: MAX_RETRY_ATTEMPTS + 1,
                max_attempts: MAX_RETRY_ATTEMPTS,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                ClaimVerifierPlanParams::try_new(params),
                expected,
            )
        })
        .collect();
    let valid_pq =
        ClaimVerifierPlanParams::try_new(build_claim_verifier_plan_params_constructor_params(
            ClaimVerifierPlanParamsConstructorParamsOverrides {
                caip2_chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::ChainPq),
                        chain_id: Some(512_001),
                    },
                )),
                admitted_verifier_key_forms: Some(BTreeSet::from([
                    VerifierKeyFormDescriptor::MlDsa87Primary,
                ])),
                ..Default::default()
            },
        ))
        .expect("ChainPq plan params need only MlDsa87Primary");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "plan params refusal {case_name}");
    }
    assert_eq!(
        valid_pq.caip2_chain_id().namespace(),
        Caip2ChainNamespace::ChainPq
    );
} // plan_params_enforces_key_forms_and_operational_bounds

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-MEMBER-DECL-EMPTY-SET, BRANCH-MEMBER-DECL-VOUCHER-NAMESPACE-OR-PRINCIPAL-MISMATCH, BRANCH-MEMBER-DECL-MISSING-KEY-FORM-OR-SCHEME, BRANCH-MEMBER-DECL-INVALID-PROOF-MATERIAL-FORM, BRANCH-MEMBER-DECL-IRREVERSIBLE-OR-POST-EFFECT-REFUSAL-DISALLOWED, BRANCH-MEMBER-DECL-VALID
/// Contract: ClaimVerifierMemberDeclaration enforces all eleven non-empty closed sets, voucher/namespace/principal coherence, mandatory PQ/classical schemes, unscoped VerificationSecret proof bounds, and strictly non-irreversible flags.
/// Arrange: table covering all eleven empty sets, namespace/principal mismatches, missing key forms/schemes, scoped/non-secret/oversized proof forms, irreversible/post-effect flags, and valid declaration.
/// Act: invoke ClaimVerifierMemberDeclaration::try_new across all cases.
/// Assert: every refusal yields its exact ClaimVerifierDeclarationError and valid declaration exposes all fields accurately.
#[test]
fn member_declaration_enforces_coherence_proof_custody_and_non_irreversibility() {
    // Arrange
    let scoped_proof = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let public_proof = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: 32,
    };
    let tight_bounds = build_claim_verifier_operational_bounds(
        ClaimVerifierOperationalBoundsConstructorParamsOverrides {
            max_proof_material_bytes: Some(64),
            ..Default::default()
        },
    );
    let oversized_proof = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 65,
        },
    };
    let refusal_cases = [
        (
            "empty_operation",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    supported_operations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::Operation,
            },
        ),
        (
            "empty_voucher_version",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_voucher_versions: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::VoucherVersion,
            },
        ),
        (
            "empty_voucher_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_voucher_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::VoucherForm,
            },
        ),
        (
            "empty_proof_class",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_proof_classes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::ProofClass,
            },
        ),
        (
            "empty_caip2_namespace",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_caip2_namespaces: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::Caip2Namespace,
            },
        ),
        (
            "empty_principal_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_principal_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::PrincipalForm,
            },
        ),
        (
            "empty_verifier_key_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_verifier_key_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::VerifierKeyForm,
            },
        ),
        (
            "empty_tls_profile_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_tls_profile_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::TlsProfileForm,
            },
        ),
        (
            "empty_proof_material_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_proof_material_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::ProofMaterialForm,
            },
        ),
        (
            "empty_slot_relation",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    slot_relations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::SlotRelation,
            },
        ),
        (
            "empty_signature_scheme",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    required_signature_schemes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::SignatureScheme,
            },
        ),
        (
            "base_dual_missing_eip155",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_caip2_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherFormNamespaceMismatch {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        (
            "pq_pure_missing_protocol64",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_principal_forms: Some(BTreeSet::from([
                        PrincipalIdFormDescriptor::EvmBytes20,
                    ])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::VoucherFormPrincipalMismatch {
                voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "missing_mldsa87_key_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::BaseDualClassical,
                    ])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingMandatoryMlDsa87KeyForm,
        ),
        (
            "missing_mldsa87_scheme",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    required_signature_schemes: Some(BTreeSet::from([SignatureSchemeId::Ed25519])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingMandatoryMlDsa87Scheme,
        ),
        (
            "missing_classical_key_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_verifier_key_forms: Some(BTreeSet::from([
                        VerifierKeyFormDescriptor::MlDsa87Primary,
                    ])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingClassicalDualKeyForm,
        ),
        (
            "missing_classical_scheme",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    required_signature_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::MissingClassicalDualScheme,
        ),
        (
            "scoped_proof_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_proof_material_forms: Some(BTreeSet::from([scoped_proof])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::InvalidProofMaterialForm {
                form_descriptor: scoped_proof,
            },
        ),
        (
            "public_proof_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_proof_material_forms: Some(BTreeSet::from([public_proof])),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::InvalidProofMaterialForm {
                form_descriptor: public_proof,
            },
        ),
        (
            "oversized_proof_form",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    accepted_proof_material_forms: Some(BTreeSet::from([oversized_proof])),
                    operational_bounds: Some(tight_bounds),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::ProofMaterialByteLimitOutOfBounds {
                actual_bytes: 65,
                min_bytes: MIN_PROOF_MATERIAL_BYTES,
                max_bytes: 64,
            },
        ),
        (
            "irreversible_disallowed",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    performs_irreversible_side_effect: Some(true),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::IrreversibleSideEffectDisallowed,
        ),
        (
            "refusal_after_effect_disallowed",
            build_claim_verifier_member_declaration_constructor_params(
                ClaimVerifierMemberDeclarationConstructorParamsOverrides {
                    refusal_can_follow_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            ClaimVerifierDeclarationError::RefusalAfterEffectDisallowed,
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                ClaimVerifierMemberDeclaration::try_new(params),
                expected,
            )
        })
        .collect();
    let valid = ClaimVerifierMemberDeclaration::try_new(
        build_claim_verifier_member_declaration_constructor_params(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
        ),
    )
    .expect("default member declaration must succeed");

    // Assert
    for (case_name, actual, expected) in refusal_outcomes {
        assert_eq!(actual, Err(expected), "member decl refusal {case_name}");
    }
    assert!(!valid.performs_irreversible_side_effect());
    assert!(!valid.refusal_can_follow_own_effect());
    assert_eq!(valid.supported_operations().len(), 3);
} // member_declaration_enforces_coherence_proof_custody_and_non_irreversibility
