//! Unit tests covering `Asset` and `Entitlement` `KemOutputSlotForms` computation and `KemAcceptanceFn` conformance across all five operations.

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, ParameterSetDigestFormDescriptor,
};

use crate::declaration::{
    KemCollaboratorProfile, KemIdentifier, KemIdentityBindingForm, KemInheritedProperty,
    KemInputSlotForms, KemMemberDeclarationConstructorParamsOverrides, KemOperation,
    KemOutputSlotForms, KemStagePlanParamsOverrides, build_kem_member_declaration,
    build_kem_stage_plan_params,
};

use super::accept_kem_forms;
use super::interface::KemAcceptanceFn;
use super::mock::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    KemSuiteExpectationsOverrides, build_kem_acceptance_deps, build_kem_acceptance_params,
    build_kem_acceptance_payload, build_kem_suite_expectations, mock_accept_kem_forms,
};

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-ASSET-SCOPE-OUTPUT-FORMS
/// Contract: accept_kem_forms computes exact Asset-scope KemOutputSlotForms with SingleUseScope::AssetScope and asset-only inheritance rules across Setup, Issue (Mint and Replacement), Reissue (Resale and Grant), Encapsulate, and Decapsulate, and matches KemAcceptanceFn alongside mock_accept_kem_forms.
/// Arrange: Asset-scoped fixtures across C12MpCat5, C12MpCat3, and Bb1Bls12_381Arkworks covering all five operations and valid delivery purposes, plus KemAcceptanceFn function pointers to accept_kem_forms and mock_accept_kem_forms.
/// Act: invoke accept_kem_forms via KemAcceptanceFn across every arranged Asset-scope case and invoke mock_accept_kem_forms via KemAcceptanceFn.
/// Assert: each case returns its exact literal KemOutputSlotForms with SingleUseScope::AssetScope and zero EntitlementBinding inheritance rules, and mock_accept_kem_forms returns C12MpCat5Asset Issue outputs.
#[test]
fn accept_kem_forms_computes_asset_scope_output_slot_forms_across_all_five_operations() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let real_fn: KemAcceptanceFn = accept_kem_forms;
    let mock_fn: KemAcceptanceFn = mock_accept_kem_forms;
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        (
            "cat5_setup",
            KemIdentifier::C12MpCat5,
            KemOperation::Setup,
            None,
            KemInputSlotForms::Setup,
            KemOutputSlotForms::Setup {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
        ),
        (
            "cat5_issue_mint",
            KemIdentifier::C12MpCat5,
            KemOperation::Issue,
            Some(DeliveryPurpose::Mint),
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
            KemOutputSlotForms::Issue {
                retained_issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                issued_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            },
        ),
        (
            "cat3_issue_replacement",
            KemIdentifier::C12MpCat3,
            KemOperation::Issue,
            Some(DeliveryPurpose::Replacement),
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat3Asset,
                identity_binding: asset_binding,
            },
            KemOutputSlotForms::Issue {
                retained_issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat3Asset,
                issued_credential_form: CredentialProductFormDescriptor::C12MpCat3Asset,
                reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat3AssetMint,
            },
        ),
        (
            "cat5_reissue_resale",
            KemIdentifier::C12MpCat5,
            KemOperation::Reissue,
            Some(DeliveryPurpose::Resale),
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
            KemOutputSlotForms::Reissue {
                reissued_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
        ),
        (
            "bls_reissue_grant",
            KemIdentifier::Bb1Bls12_381Arkworks,
            KemOperation::Reissue,
            Some(DeliveryPurpose::Grant),
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                source_credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
            KemOutputSlotForms::Reissue {
                reissued_credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                reissue_witness_form:
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
            },
        ),
        (
            "cat3_encapsulate",
            KemIdentifier::C12MpCat3,
            KemOperation::Encapsulate,
            None,
            KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            KemOutputSlotForms::Encapsulate {
                capsule_form: CapsuleFormDescriptor::C12MpCat3Asset,
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat3Asset,
            },
        ),
        (
            "bls_decapsulate",
            KemIdentifier::Bb1Bls12_381Arkworks,
            KemOperation::Decapsulate,
            None,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
                identity_binding: asset_binding,
            },
            KemOutputSlotForms::Decapsulate {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            },
        ),
    ];

    let mock_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let mock_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());
    let built_cases = cases.map(
        |(case_name, identifier, operation, delivery_purpose, input_forms, expected_outputs)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(operation),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(delivery_purpose),
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..Default::default()
            });
            (case_name, params, payload, expected_outputs)
        },
    );

    // Act
    let mock_result = mock_fn(&deps, mock_params, mock_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_outputs)| {
        (case_name, real_fn(&deps, params, payload), expected_outputs)
    });

    // Assert
    assert_eq!(
        mock_result,
        Ok(KemOutputSlotForms::Issue {
            retained_issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            issued_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            reissue_witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
        })
    );
    for (case_name, result, expected_outputs) in outcomes {
        assert_eq!(result, Ok(expected_outputs), "case {case_name}");
        if let Ok(actual_outputs) = result {
            assert_eq!(
                actual_outputs.single_use_scope(),
                SingleUseScope::AssetScope,
                "case {case_name}"
            );
            assert!(
                actual_outputs
                    .inheritance_rules()
                    .iter()
                    .all(|rule| rule.property != KemInheritedProperty::EntitlementBinding),
                "case {case_name}"
            );
        }
    }
} // accept_kem_forms_computes_asset_scope_output_slot_forms_across_all_five_operations

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-ENTITLEMENT-SCOPE-OUTPUT-FORMS
/// Contract: accept_kem_forms computes exact Entitlement-scope KemOutputSlotForms with SingleUseScope::EntitlementScope and EntitlementBinding inheritance provenance across Setup, Issue (Mint and Replacement), Reissue (Resale), Encapsulate, and Decapsulate on classical C11a Bb1* and hybrid Alternative D DualC12Bls12_381 members.
/// Arrange: Entitlement-scoped fixtures across DualC12Bls12_381 (under Evm/EvmUint256 and ChainPq/ProtocolBytes64) and Bb1Bn254Halo2curves (under Evm/EvmUint256) covering all five operations.
/// Act: invoke accept_kem_forms across every arranged Entitlement-scope case.
/// Assert: each case returns its exact literal KemOutputSlotForms with SingleUseScope::EntitlementScope, and Issue, Reissue, and Decapsulate carry EntitlementBinding inheritance provenance.
#[test]
fn accept_kem_forms_computes_entitlement_scope_output_slot_forms_across_classical_and_hybrid_suites()
 {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let evm_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let pq_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
    };
    let dual_profile = KemCollaboratorProfile::DualCombiner {
        hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let bn254_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let cases = [
        (
            "dual_setup_chain_pq",
            KemIdentifier::DualC12Bls12_381,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            dual_profile,
            SuiteChainFormsIdentifier::ChainPq,
            VerifierForm::AlternativeDConjunctiveRegimeB,
            KemOperation::Setup,
            None,
            KemInputSlotForms::Setup,
            false,
            KemOutputSlotForms::Setup {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
        ),
        (
            "dual_issue_mint_chain_pq",
            KemIdentifier::DualC12Bls12_381,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            dual_profile,
            SuiteChainFormsIdentifier::ChainPq,
            VerifierForm::AlternativeDConjunctiveRegimeA,
            KemOperation::Issue,
            Some(DeliveryPurpose::Mint),
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                identity_binding: pq_binding,
            },
            true,
            KemOutputSlotForms::Issue {
                retained_issuance_secret_form:
                    IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                issued_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                reissue_witness_form: ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint,
            },
        ),
        (
            "bn254_issue_replacement_evm",
            KemIdentifier::Bb1Bn254Halo2curves,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            bn254_profile,
            SuiteChainFormsIdentifier::Evm,
            VerifierForm::SchnorrBn254G2FirstMessage,
            KemOperation::Issue,
            Some(DeliveryPurpose::Replacement),
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement,
                identity_binding: evm_binding,
            },
            true,
            KemOutputSlotForms::Issue {
                retained_issuance_secret_form:
                    IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement,
                issued_credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                reissue_witness_form: ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint,
            },
        ),
        (
            "dual_reissue_resale_evm",
            KemIdentifier::DualC12Bls12_381,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            dual_profile,
            SuiteChainFormsIdentifier::Evm,
            VerifierForm::AlternativeDConjunctiveRegimeB,
            KemOperation::Reissue,
            Some(DeliveryPurpose::Resale),
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                source_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: evm_binding,
            },
            true,
            KemOutputSlotForms::Reissue {
                reissued_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                reissue_witness_form:
                    ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
            },
        ),
        (
            "bn254_encapsulate_evm",
            KemIdentifier::Bb1Bn254Halo2curves,
            SuiteKemConstructionIdentifier::Bb1DepthOne,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            bn254_profile,
            SuiteChainFormsIdentifier::Evm,
            VerifierForm::SchnorrBn254G2FirstMessage,
            KemOperation::Encapsulate,
            None,
            KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            false,
            KemOutputSlotForms::Encapsulate {
                capsule_form: CapsuleFormDescriptor::BonehBoyenBn254Entitlement,
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement,
            },
        ),
        (
            "dual_decapsulate_chain_pq",
            KemIdentifier::DualC12Bls12_381,
            SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            dual_profile,
            SuiteChainFormsIdentifier::ChainPq,
            VerifierForm::AlternativeDConjunctiveRegimeB,
            KemOperation::Decapsulate,
            None,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                credential_form: CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
                identity_binding: pq_binding,
            },
            true,
            KemOutputSlotForms::Decapsulate {
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
            },
        ),
    ];

    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            kem_construction,
            statement_form,
            collaborator_profile,
            chain_forms,
            verifier_form,
            operation,
            delivery_purpose,
            input_forms,
            expects_entitlement_rule,
            expected_outputs,
        )| {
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
                    delivery_purpose: Some(delivery_purpose),
                })),
                suite_expectations: Some(Some(build_kem_suite_expectations(
                    KemSuiteExpectationsOverrides {
                        kem_construction: Some(kem_construction),
                        statement_form: Some(statement_form),
                        collaborator_profile: Some(collaborator_profile),
                        chain_forms: Some(chain_forms),
                        verifier_form: Some(Some(verifier_form)),
                        ..Default::default()
                    },
                ))),
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..Default::default()
            });
            (
                case_name,
                params,
                payload,
                expects_entitlement_rule,
                expected_outputs,
            )
        },
    );

    // Act
    let outcomes = built_cases.map(
        |(case_name, params, payload, expects_entitlement_rule, expected_outputs)| {
            (
                case_name,
                accept_kem_forms(&deps, params, payload),
                expects_entitlement_rule,
                expected_outputs,
            )
        },
    );

    // Assert
    for (case_name, result, expects_entitlement_rule, expected_outputs) in outcomes {
        assert_eq!(result, Ok(expected_outputs), "case {case_name}");
        if let Ok(actual_outputs) = result {
            assert_eq!(
                actual_outputs.single_use_scope(),
                SingleUseScope::EntitlementScope,
                "case {case_name}"
            );
            let has_entitlement_rule = actual_outputs
                .inheritance_rules()
                .iter()
                .any(|rule| rule.property == KemInheritedProperty::EntitlementBinding);
            assert_eq!(
                has_entitlement_rule, expects_entitlement_rule,
                "case {case_name}"
            );
        }
    }
} // accept_kem_forms_computes_entitlement_scope_output_slot_forms_across_classical_and_hybrid_suites
