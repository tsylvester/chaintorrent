//! Unit tests covering `KemInputSlot::IdentityBinding` scope, algebraic-capability, and `SuiteChainFormsIdentifier` entitlement-width checks.

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
};

use crate::declaration::{
    KemCollaboratorProfile, KemIdentifier, KemIdentityBindingForm, KemInputSlot, KemInputSlotForms,
    KemMemberDeclarationConstructorParamsOverrides, KemOperation, KemStagePlanParamsOverrides,
    build_kem_member_declaration, build_kem_stage_plan_params,
};

use super::accept_kem_forms;
use super::interface::KemCompositionRefusal;
use super::mock::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    KemSuiteExpectationsOverrides, build_kem_acceptance_deps, build_kem_acceptance_params,
    build_kem_acceptance_payload, build_kem_suite_expectations,
};

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-IDENTITY-BINDING-SCOPE-MISMATCH
/// Contract: accept_kem_forms refuses AssetDeployment bindings under IdentityScope::Entitlement and EntitlementToken bindings under IdentityScope::Asset across Issue, Reissue, and Decapsulate.
/// Arrange: C12MpCat5 (Asset) Issue and Decapsulate carrying EntitlementToken bindings, DualC12Bls12_381 (Entitlement) Reissue carrying AssetDeployment binding, and a matching Issue counterfactual.
/// Act: invoke accept_kem_forms on all three binding-scope mismatched fixtures and the matching counterfactual.
/// Assert: all three mismatched fixtures return Err(KemCompositionRefusal::IdentityBindingScopeMismatch) on KemInputSlot::IdentityBinding, while the matching counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_identity_binding_scope_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let cases = [
        (
            "asset_issue_with_entitlement_binding",
            KemIdentifier::C12MpCat5,
            KemOperation::Issue,
            IdentityScope::Asset,
            IdentityScope::Entitlement,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: entitlement_binding,
            },
        ),
        (
            "entitlement_reissue_with_asset_binding",
            KemIdentifier::DualC12Bls12_381,
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            IdentityScope::Asset,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                source_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: asset_binding,
            },
        ),
        (
            "asset_decapsulate_with_entitlement_binding",
            KemIdentifier::C12MpCat5,
            KemOperation::Decapsulate,
            IdentityScope::Asset,
            IdentityScope::Entitlement,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding: entitlement_binding,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    let built_cases = cases.map(
        |(case_name, identifier, operation, expected_scope, actual_scope, input_forms)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(operation),
                    identity_scope: Some(expected_scope),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_input_form: Some(None),
            });
            let expected_refusal = KemCompositionRefusal::IdentityBindingScopeMismatch {
                identifier,
                operation,
                slot: KemInputSlot::IdentityBinding,
                expected_scope,
                actual_scope,
            };
            (case_name, params, payload, expected_refusal)
        },
    );

    // Act
    let valid_result = accept_kem_forms(&deps, valid_params, valid_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(valid_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_identity_binding_scope_mismatch

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-IDENTITY-BINDING-CAPABILITY-MISMATCH
/// Contract: accept_kem_forms refuses capability-incompatible entitlement identifier widths such as EntitlementIdFormDescriptor::ProtocolBytes64 on classical Bls12_381 and Bn254 pairing members across Issue, Reissue, and Decapsulate.
/// Arrange: Bb1Bls12_381Arkworks Issue and Decapsulate and Bb1Bn254Arkworks Reissue under IdentityScope::Entitlement carrying ProtocolBytes64 EntitlementToken bindings alongside an EvmUint256 counterfactual.
/// Act: invoke accept_kem_forms on all three capability-mismatched entitlement bindings and the EvmUint256 counterfactual.
/// Assert: all three ProtocolBytes64 pairing fixtures return Err(KemCompositionRefusal::IdentityBindingCapabilityMismatch) on KemInputSlot::IdentityBinding, while the EvmUint256 counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_identity_binding_capability_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let pq_entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
    };
    let evm_entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let cases = [
        (
            "bls_issue_protocol_bytes64",
            KemIdentifier::Bb1Bls12_381Arkworks,
            AlgebraicCapabilityChoice::Bls12_381,
            KemOperation::Issue,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
                identity_binding: pq_entitlement_binding,
            },
        ),
        (
            "bn254_reissue_protocol_bytes64",
            KemIdentifier::Bb1Bn254Arkworks,
            AlgebraicCapabilityChoice::Bn254,
            KemOperation::Reissue,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
                source_credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: pq_entitlement_binding,
            },
        ),
        (
            "bls_decapsulate_protocol_bytes64",
            KemIdentifier::Bb1Bls12_381Arkworks,
            AlgebraicCapabilityChoice::Bls12_381,
            KemOperation::Decapsulate,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement,
                identity_binding: pq_entitlement_binding,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::Bb1Bls12_381Arkworks),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Entitlement),
            ..Default::default()
        })),
        ..Default::default()
    });
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Issue {
            parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            identity_binding: evm_entitlement_binding,
        }),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(case_name, identifier, capability_choice, operation, input_forms)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(operation),
                    identity_scope: Some(IdentityScope::Entitlement),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_input_form: Some(None),
            });
            let expected_refusal = KemCompositionRefusal::IdentityBindingCapabilityMismatch {
                identifier,
                operation,
                slot: KemInputSlot::IdentityBinding,
                capability_choice,
                identity_binding: pq_entitlement_binding,
            };
            (case_name, params, payload, expected_refusal)
        },
    );

    // Act
    let valid_result = accept_kem_forms(&deps, valid_params, valid_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(valid_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_identity_binding_capability_mismatch

/// Covers: IC-05, BRANCH-ACCEPT-ENTITLEMENT-ID-CHAIN-FORMS-MISMATCH
/// Contract: accept_kem_forms enforces exact EntitlementIdFormDescriptor width agreement (EvmUint256 vs ProtocolBytes64) against expectations.chain_forms across Issue, Reissue, and Decapsulate when suite_expectations is Some, while admitting both widths on receipt checks when suite_expectations is None.
/// Arrange: DualC12Bls12_381 Issue with ProtocolBytes64 under Evm, Reissue and Decapsulate with EvmUint256 under ChainPq, plus a receipt-check (suite_expectations: None) counterfactual with ProtocolBytes64.
/// Act: invoke accept_kem_forms on all three chain-forms mismatched fixtures and the receipt-check counterfactual.
/// Assert: all three mismatched fixtures return Err(KemCompositionRefusal::EntitlementIdChainFormsMismatch) on KemInputSlot::IdentityBinding, while the receipt-check counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_entitlement_id_chain_forms_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let dual_profile = KemCollaboratorProfile::DualCombiner {
        hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let pq_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
    };
    let evm_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let cases = [
        (
            "dual_issue_pq_binding_under_evm_suite",
            KemOperation::Issue,
            SuiteChainFormsIdentifier::Evm,
            EntitlementIdFormDescriptor::EvmUint256,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                identity_binding: pq_binding,
            },
        ),
        (
            "dual_reissue_evm_binding_under_chain_pq_suite",
            KemOperation::Reissue,
            SuiteChainFormsIdentifier::ChainPq,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::EvmUint256,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                source_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: evm_binding,
            },
        ),
        (
            "dual_decapsulate_evm_binding_under_chain_pq_suite",
            KemOperation::Decapsulate,
            SuiteChainFormsIdentifier::ChainPq,
            EntitlementIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::EvmUint256,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                identity_binding: evm_binding,
            },
        ),
    ];
    let receipt_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::DualC12Bls12_381),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Entitlement),
            ..Default::default()
        })),
        suite_expectations: Some(None),
    });
    let receipt_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Issue {
            parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
            identity_binding: pq_binding,
        }),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(case_name, operation, chain_forms, expected_form, actual_form, input_forms)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(KemIdentifier::DualC12Bls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(operation),
                    identity_scope: Some(IdentityScope::Entitlement),
                    ..Default::default()
                })),
                suite_expectations: Some(Some(build_kem_suite_expectations(
                    KemSuiteExpectationsOverrides {
                        kem_construction: Some(
                            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
                        ),
                        statement_form: Some(
                            CompatibilityStatementFormDescriptor::HybridDualCombiner,
                        ),
                        collaborator_profile: Some(dual_profile),
                        chain_forms: Some(chain_forms),
                        verifier_form: Some(Some(VerifierForm::AlternativeDConjunctiveRegimeB)),
                        ..Default::default()
                    },
                ))),
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_input_form: Some(None),
            });
            let expected_refusal = KemCompositionRefusal::EntitlementIdChainFormsMismatch {
                identifier: KemIdentifier::DualC12Bls12_381,
                operation,
                slot: KemInputSlot::IdentityBinding,
                chain_forms,
                expected_form,
                actual_form,
            };
            (case_name, params, payload, expected_refusal)
        },
    );

    // Act
    let receipt_result = accept_kem_forms(&deps, receipt_params, receipt_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(receipt_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_entitlement_id_chain_forms_mismatch
