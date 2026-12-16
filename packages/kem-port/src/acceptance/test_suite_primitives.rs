//! Unit tests covering `IC-05` cross-family suite KDF, sidecar wrap-suite, chain-forms, and delivery-proof verifier-form checks.

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKdfIdentifier, SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;

use crate::declaration::{
    KemCollaboratorProfile, KemIdentifier, KemInputSlotForms,
    KemMemberDeclarationConstructorParamsOverrides, KemOperation, KemOutputSlotForms,
    KemStagePlanParamsOverrides, build_kem_member_declaration, build_kem_stage_plan_params,
};

use super::accept_kem_forms;
use super::interface::KemCompositionRefusal;
use super::mock::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    KemSuiteExpectationsOverrides, build_kem_acceptance_deps, build_kem_acceptance_params,
    build_kem_acceptance_payload, build_kem_suite_expectations,
};

/// Covers: IC-05, BRANCH-ACCEPT-UNSUPPORTED-SUITE-KDF
/// Contract: accept_kem_forms refuses classical SuiteKdfIdentifier::Blake3Keyed on lattice and Alternative D KEM members while admitting Blake3Keyed on classical pairing members.
/// Arrange: C12MpCat5, C12MpCat3, and DualC12Bls12_381 paired with Blake3Keyed alongside a classical Bb1Bls12_381Arkworks Blake3Keyed counterfactual.
/// Act: invoke accept_kem_forms on all three post-quantum/hybrid members and the classical counterfactual.
/// Assert: all three lattice/hybrid members return Err(KemCompositionRefusal::UnsupportedSuiteKdf) carrying their AlgebraicCapabilityChoice and Blake3Keyed, while Bb1Bls12_381Arkworks returns Ok.
#[test]
fn accept_kem_forms_refuses_unsupported_suite_kdf() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });
    let cases = [
        (
            "c12_mp_cat5",
            KemIdentifier::C12MpCat5,
            IdentityScope::Asset,
            AlgebraicCapabilityChoice::ModuleLweCat5,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorProfile::LatticeXofOnly,
        ),
        (
            "c12_mp_cat3",
            KemIdentifier::C12MpCat3,
            IdentityScope::Asset,
            AlgebraicCapabilityChoice::ModuleLweCat3,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorProfile::LatticeXofOnly,
        ),
        (
            "dual_c12_bls12_381",
            KemIdentifier::DualC12Bls12_381,
            IdentityScope::Entitlement,
            AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            KemCollaboratorProfile::DualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
        ),
    ];
    let classical_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::Bb1Bls12_381Arkworks),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Asset),
            ..Default::default()
        })),
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                statement_form: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
                collaborator_profile: Some(KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                }),
                suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                verifier_form: Some(Some(VerifierForm::SchnorrG2Direct)),
                ..Default::default()
            },
        ))),
    });

    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            identity_scope,
            capability_choice,
            kem_construction,
            statement_form,
            collaborator_profile,
        )| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Setup),
                    identity_scope: Some(identity_scope),
                    ..Default::default()
                })),
                suite_expectations: Some(Some(build_kem_suite_expectations(
                    KemSuiteExpectationsOverrides {
                        kem_construction: Some(kem_construction),
                        statement_form: Some(statement_form),
                        collaborator_profile: Some(collaborator_profile),
                        suite_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
                        verifier_form: Some(None),
                        ..Default::default()
                    },
                ))),
            });
            let expected_refusal = KemCompositionRefusal::UnsupportedSuiteKdf {
                identifier,
                capability_choice,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
            };
            (case_name, params, expected_refusal)
        },
    );

    // Act
    let classical_result = accept_kem_forms(&deps, classical_params, setup_payload);
    let outcomes = built_cases.map(|(case_name, params, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, setup_payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(classical_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_unsupported_suite_kdf

/// Covers: IC-05, BRANCH-ACCEPT-UNSUPPORTED-SIDECAR-WRAP-SUITE
/// Contract: accept_kem_forms refuses SidecarWrapSuiteIdentifier::Blake3KeyedClassical on post-quantum and hybrid credential forms while admitting Blake3KeyedClassical on classical pairing forms.
/// Arrange: C12MpCat5, C12MpCat3, and DualC12Bls12_381 with matching Kmac256 suite_kdf and Blake3KeyedClassical sidecar_wrap_suite alongside a classical Bb1Bn254Arkworks Blake3KeyedClassical counterfactual.
/// Act: invoke accept_kem_forms on all three lattice/hybrid fixtures and the classical counterfactual.
/// Assert: all three lattice/hybrid fixtures return Err(KemCompositionRefusal::UnsupportedSidecarWrapSuite) naming their resolved CredentialForm and Blake3KeyedClassical, while Bb1Bn254Arkworks returns Ok.
#[test]
fn accept_kem_forms_refuses_unsupported_sidecar_wrap_suite() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });
    let cases = [
        (
            "c12_mp_cat5",
            KemIdentifier::C12MpCat5,
            IdentityScope::Asset,
            CredentialForm::C12MpCat5Asset,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorProfile::LatticeXofOnly,
        ),
        (
            "c12_mp_cat3",
            KemIdentifier::C12MpCat3,
            IdentityScope::Asset,
            CredentialForm::C12MpCat3Asset,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorProfile::LatticeXofOnly,
        ),
        (
            "dual_c12_bls12_381",
            KemIdentifier::DualC12Bls12_381,
            IdentityScope::Entitlement,
            CredentialForm::AlternativeDDualEntitlement,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            KemCollaboratorProfile::DualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
        ),
    ];
    let classical_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Asset),
            ..Default::default()
        })),
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                statement_form: Some(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch),
                collaborator_profile: Some(KemCollaboratorProfile::ClassicalPairing {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                }),
                sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                verifier_form: Some(Some(VerifierForm::SchnorrBn254G2FirstMessage)),
                ..Default::default()
            },
        ))),
    });

    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            identity_scope,
            credential_form,
            kem_construction,
            statement_form,
            collaborator_profile,
        )| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Setup),
                    identity_scope: Some(identity_scope),
                    ..Default::default()
                })),
                suite_expectations: Some(Some(build_kem_suite_expectations(
                    KemSuiteExpectationsOverrides {
                        kem_construction: Some(kem_construction),
                        statement_form: Some(statement_form),
                        collaborator_profile: Some(collaborator_profile),
                        sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                        verifier_form: Some(None),
                        ..Default::default()
                    },
                ))),
            });
            let expected_refusal = KemCompositionRefusal::UnsupportedSidecarWrapSuite {
                identifier,
                credential_form,
                sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            };
            (case_name, params, expected_refusal)
        },
    );

    // Act
    let classical_result = accept_kem_forms(&deps, classical_params, setup_payload);
    let outcomes = built_cases.map(|(case_name, params, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, setup_payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(classical_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_unsupported_sidecar_wrap_suite

/// Covers: IC-05, BRANCH-ACCEPT-UNSUPPORTED-CHAIN-FORMS
/// Contract: accept_kem_forms refuses purely classical pairing KEM members on post-quantum SuiteChainFormsIdentifier::ChainPq transcripts while admitting lattice and hybrid members on ChainPq.
/// Arrange: Bb1Bls12_381Arkworks and Bb1Bn254Halo2curves paired with ChainPq alongside a C12MpCat5 ChainPq counterfactual.
/// Act: invoke accept_kem_forms on both classical ChainPq fixtures and the C12MpCat5 ChainPq counterfactual.
/// Assert: both classical pairing fixtures return Err(KemCompositionRefusal::UnsupportedChainForms) carrying Bls12_381/Bn254 and ChainPq, while C12MpCat5 returns Ok.
#[test]
fn accept_kem_forms_refuses_unsupported_chain_forms() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });
    let cases = [
        (
            "bb1_bls12_381_arkworks",
            KemIdentifier::Bb1Bls12_381Arkworks,
            AlgebraicCapabilityChoice::Bls12_381,
            SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        ),
        (
            "bb1_bn254_halo2curves",
            KemIdentifier::Bb1Bn254Halo2curves,
            AlgebraicCapabilityChoice::Bn254,
            SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
        ),
    ];
    let cat5_pq_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            ..Default::default()
        })),
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(case_name, identifier, capability_choice, target_group_encoding)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Setup),
                    identity_scope: Some(IdentityScope::Asset),
                    ..Default::default()
                })),
                suite_expectations: Some(Some(build_kem_suite_expectations(
                    KemSuiteExpectationsOverrides {
                        kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                        statement_form: Some(
                            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                        ),
                        collaborator_profile: Some(KemCollaboratorProfile::ClassicalPairing {
                            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                            target_group_encoding,
                        }),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        verifier_form: Some(None),
                        ..Default::default()
                    },
                ))),
            });
            let expected_refusal = KemCompositionRefusal::UnsupportedChainForms {
                identifier,
                capability_choice,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            };
            (case_name, params, expected_refusal)
        },
    );

    // Act
    let cat5_pq_result = accept_kem_forms(&deps, cat5_pq_params, setup_payload);
    let outcomes = built_cases.map(|(case_name, params, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, setup_payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(cat5_pq_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_unsupported_chain_forms

/// Covers: IC-05, BRANCH-ACCEPT-UNSUPPORTED-VERIFIER-FORM, BRANCH-ACCEPT-ASSET-SCOPE-OUTPUT-FORMS
/// Contract: accept_kem_forms refuses delivery-proof VerifierForm selections whose curve, lattice security category, or hybrid combiner construction disagrees with credential_form while admitting read-only folds carrying verifier_form None.
/// Arrange: C12MpCat5 with Lnp22VeCat3RegimeB, Bb1Bls12_381Arkworks with SchnorrBn254G2FirstMessage, and DualC12Bls12_381 with Lnp22VeCat5RegimeA, plus a read-only Encapsulate fold on C12MpCat5 with verifier_form None.
/// Act: invoke accept_kem_forms on all three verifier-mismatched fixtures and the verifier_form None counterfactual.
/// Assert: all three mismatched fixtures return Err(KemCompositionRefusal::UnsupportedVerifierForm) naming their CredentialForm and VerifierForm, while the verifier_form None Encapsulate fold returns Ok(KemOutputSlotForms::Encapsulate).
#[test]
fn accept_kem_forms_refuses_unsupported_verifier_form_and_admits_none_on_read_only_folds() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });
    let cases = [
        (
            "cat5_with_cat3_verifier",
            KemIdentifier::C12MpCat5,
            IdentityScope::Asset,
            CredentialForm::C12MpCat5Asset,
            SuiteKemConstructionIdentifier::C12Mp,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            KemCollaboratorProfile::LatticeXofOnly,
            VerifierForm::Lnp22VeCat3RegimeB,
        ),
        (
            "bls_with_bn254_verifier",
            KemIdentifier::Bb1Bls12_381Arkworks,
            IdentityScope::Asset,
            CredentialForm::BonehBoyenBls12_381Asset,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            KemCollaboratorProfile::ClassicalPairing {
                hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            VerifierForm::SchnorrBn254G2FirstMessage,
        ),
        (
            "dual_with_pure_lattice_verifier",
            KemIdentifier::DualC12Bls12_381,
            IdentityScope::Entitlement,
            CredentialForm::AlternativeDDualEntitlement,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            KemCollaboratorProfile::DualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            VerifierForm::Lnp22VeCat5RegimeA,
        ),
    ];
    let read_only_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Encapsulate),
            ..Default::default()
        })),
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                verifier_form: Some(None),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let read_only_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Encapsulate {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            identity_scope,
            credential_form,
            kem_construction,
            statement_form,
            collaborator_profile,
            verifier_form,
        )| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Setup),
                    identity_scope: Some(identity_scope),
                    ..Default::default()
                })),
                suite_expectations: Some(Some(build_kem_suite_expectations(
                    KemSuiteExpectationsOverrides {
                        kem_construction: Some(kem_construction),
                        statement_form: Some(statement_form),
                        collaborator_profile: Some(collaborator_profile),
                        verifier_form: Some(Some(verifier_form)),
                        ..Default::default()
                    },
                ))),
            });
            let expected_refusal = KemCompositionRefusal::UnsupportedVerifierForm {
                identifier,
                credential_form,
                verifier_form,
            };
            (case_name, params, expected_refusal)
        },
    );

    // Act
    let read_only_result = accept_kem_forms(&deps, read_only_params, read_only_payload);
    let outcomes = built_cases.map(|(case_name, params, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, setup_payload),
            expected_refusal,
        )
    });

    // Assert
    assert_eq!(
        read_only_result,
        Ok(KemOutputSlotForms::Encapsulate {
            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
    );
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_unsupported_verifier_form_and_admits_none_on_read_only_folds
