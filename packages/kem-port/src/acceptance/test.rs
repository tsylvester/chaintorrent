//! Unit tests covering plan-parameter validation, operation-slot agreement, member identity-scope resolution, and `CD-08` holder-assisted grant refusal under `IdentityScope::Entitlement`.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
};

use crate::declaration::{
    KemDeclarationError, KemIdentifier, KemIdentityBindingForm, KemInputSlotForms,
    KemMemberDeclarationConstructorParamsOverrides, KemOperation, KemOutputSlotForms,
    KemStagePlanParamsOverrides, KemSupportedScopes, build_kem_member_declaration,
    build_kem_stage_plan_params,
};

use super::accept_kem_forms;
use super::interface::KemCompositionRefusal;
use super::mock::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    build_kem_acceptance_deps, build_kem_acceptance_params, build_kem_acceptance_payload,
};

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-INVALID-OPERATION-PURPOSE
/// Contract: accept_kem_forms refuses incompatible (KemOperation, Option<DeliveryPurpose>) plan parameters ahead of member-scope, suite, and slot checks.
/// Arrange: table of invalid (operation, delivery_purpose) pairings across Setup, Encapsulate, Decapsulate, Issue, and Reissue alongside a valid Setup counterfactual.
/// Act: invoke accept_kem_forms on each invalid plan-parameter fixture and the valid Setup counterfactual.
/// Assert: every invalid pairing returns Err(KemCompositionRefusal::InvalidOperationDeliveryPurpose) with the selected identifier, operation, and attempted_purpose, while Setup with None returns Ok.
#[test]
fn accept_kem_forms_refuses_invalid_operation_delivery_purpose_pairings() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let cases = [
        (
            "setup_with_mint",
            KemOperation::Setup,
            Some(DeliveryPurpose::Mint),
        ),
        (
            "encapsulate_with_resale",
            KemOperation::Encapsulate,
            Some(DeliveryPurpose::Resale),
        ),
        (
            "decapsulate_with_grant",
            KemOperation::Decapsulate,
            Some(DeliveryPurpose::Grant),
        ),
        ("issue_without_purpose", KemOperation::Issue, None),
        (
            "issue_with_resale",
            KemOperation::Issue,
            Some(DeliveryPurpose::Resale),
        ),
        (
            "issue_with_grant",
            KemOperation::Issue,
            Some(DeliveryPurpose::Grant),
        ),
        ("reissue_without_purpose", KemOperation::Reissue, None),
        (
            "reissue_with_mint",
            KemOperation::Reissue,
            Some(DeliveryPurpose::Mint),
        ),
        (
            "reissue_with_replacement",
            KemOperation::Reissue,
            Some(DeliveryPurpose::Replacement),
        ),
    ];
    let valid_setup_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            ..Default::default()
        })),
        ..Default::default()
    });
    let valid_setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });

    let built_cases = cases.map(|(case_name, operation, attempted_purpose)| {
        let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(operation),
                // Purposefully bypass member scope too on Setup to verify plan-purpose precedes scope/slots
                identity_scope: Some(IdentityScope::Entitlement),
                delivery_purpose: Some(attempted_purpose),
            })),
            ..Default::default()
        });
        let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
            input_forms: Some(KemInputSlotForms::Setup),
            ..Default::default()
        });
        let expected_refusal = KemCompositionRefusal::InvalidOperationDeliveryPurpose {
            identifier: KemIdentifier::C12MpCat5,
            operation,
            attempted_purpose,
        };
        (case_name, params, payload, expected_refusal)
    });

    // Act
    let counterfactual = accept_kem_forms(&deps, valid_setup_params, valid_setup_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(counterfactual.is_ok());
    for (case_name, outcome, expected_refusal) in outcomes {
        assert_eq!(outcome, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_invalid_operation_delivery_purpose_pairings

/// Covers: IC-05, BRANCH-ACCEPT-OPERATION-SLOTS-DISAGREEMENT
/// Contract: accept_kem_forms refuses an input-slot descriptor envelope whose KemOperation variant disagrees with params.plan_params.operation.
/// Arrange: table pairing each planned KemOperation with a disagreeing KemInputSlotForms variant alongside a matching Setup counterfactual.
/// Act: invoke accept_kem_forms on each mismatched (plan_params, input_forms) pair and the matching Setup pair.
/// Assert: each mismatched pair returns Err(KemCompositionRefusal::OperationInputSlotsDisagreement) naming planned_operation and provided_slots_operation, while the matching pair returns Ok.
#[test]
fn accept_kem_forms_refuses_operation_and_input_slots_disagreement() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let cases = [
        (
            "setup_planned_issue_slots",
            KemOperation::Setup,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: KemIdentityBindingForm::AssetDeployment {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            },
            KemOperation::Issue,
        ),
        (
            "issue_planned_setup_slots",
            KemOperation::Issue,
            KemInputSlotForms::Setup,
            KemOperation::Setup,
        ),
        (
            "reissue_planned_encapsulate_slots",
            KemOperation::Reissue,
            KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            KemOperation::Encapsulate,
        ),
        (
            "encapsulate_planned_decapsulate_slots",
            KemOperation::Encapsulate,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding: KemIdentityBindingForm::AssetDeployment {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            },
            KemOperation::Decapsulate,
        ),
        (
            "decapsulate_planned_reissue_slots",
            KemOperation::Decapsulate,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: KemIdentityBindingForm::AssetDeployment {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            },
            KemOperation::Reissue,
        ),
    ];
    let matching_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            ..Default::default()
        })),
        ..Default::default()
    });
    let matching_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(case_name, planned_operation, input_forms, provided_slots_operation)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(planned_operation),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..Default::default()
            });
            let expected_refusal = KemCompositionRefusal::OperationInputSlotsDisagreement {
                identifier: KemIdentifier::C12MpCat5,
                planned_operation,
                provided_slots_operation,
            };
            (case_name, params, payload, expected_refusal)
        },
    );

    // Act
    let matching_result = accept_kem_forms(&deps, matching_params, matching_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_refusal,
        )
    });

    // Assert
    assert!(matching_result.is_ok());
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_operation_and_input_slots_disagreement

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-UNSUPPORTED-MEMBER-IDENTITY-SCOPE
/// Contract: accept_kem_forms resolves member scope eligibility before grant-purpose evaluation and surfaces KemDeclarationError::UnsupportedIdentityScopeForMember intact via KemCompositionRefusal::Declaration.
/// Arrange: C12MpCat5 (AssetOnly) under Entitlement Reissue Grant, C12MpCat3 (AssetOnly) under Entitlement Setup, and DualC12Bls12_381 (EntitlementOnly) under Asset Setup, alongside a supported C12MpCat5 Asset Setup counterfactual.
/// Act: invoke accept_kem_forms on the supported counterfactual and all three unsupported member-scope combinations, and downcast Error::source on each refusal.
/// Assert: the supported counterfactual returns Ok, each unsupported call returns Err(KemCompositionRefusal::Declaration(UnsupportedIdentityScopeForMember { .. })), and Error::source downcasts by reference to the exact expected KemDeclarationError.
#[test]
fn accept_kem_forms_refuses_unsupported_member_identity_scope_before_grant_check() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            ..Default::default()
        })),
        suite_expectations: Some(None),
        ..Default::default()
    });
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        single_use_input_form: Some(None),
    });
    let cases = [
        (
            "cat5_entitlement_reissue_grant_precedes_grant_refusal",
            KemIdentifier::C12MpCat5,
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            Some(DeliveryPurpose::Grant),
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: KemIdentityBindingForm::EntitlementToken {
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                },
            },
            KemSupportedScopes::AssetOnly,
        ),
        (
            "cat3_entitlement_setup",
            KemIdentifier::C12MpCat3,
            KemOperation::Setup,
            IdentityScope::Entitlement,
            None,
            KemInputSlotForms::Setup,
            KemSupportedScopes::AssetOnly,
        ),
        (
            "dual_asset_setup",
            KemIdentifier::DualC12Bls12_381,
            KemOperation::Setup,
            IdentityScope::Asset,
            None,
            KemInputSlotForms::Setup,
            KemSupportedScopes::EntitlementOnly,
        ),
    ];
    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            operation,
            attempted_scope,
            delivery_purpose,
            input_forms,
            supported_scopes,
        )| {
            let declaration =
                build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(identifier),
                    ..Default::default()
                });
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(declaration),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(operation),
                    identity_scope: Some(attempted_scope),
                    delivery_purpose: Some(delivery_purpose),
                })),
                suite_expectations: Some(None),
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_input_form: Some(None),
            });
            let expected_inner = KemDeclarationError::UnsupportedIdentityScopeForMember {
                identifier,
                attempted_scope,
                supported_scopes,
            };
            (case_name, params, payload, expected_inner)
        },
    );

    // Act
    let valid_result = accept_kem_forms(&deps, valid_params, valid_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_inner)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_inner,
        )
    });

    // Assert
    assert!(valid_result.is_ok());
    for (case_name, result, expected_inner) in outcomes {
        assert_eq!(
            result,
            Err(KemCompositionRefusal::Declaration(expected_inner.clone())),
            "case {case_name}"
        );
        if let Err(refusal) = result {
            let recovered = refusal
                .source()
                .and_then(|src| src.downcast_ref::<KemDeclarationError>());
            assert_eq!(recovered, Some(&expected_inner), "case {case_name}");
        }
    }
} // accept_kem_forms_refuses_unsupported_member_identity_scope_before_grant_check

/// Covers: CD-08, BRANCH-ACCEPT-REFUSE-HOLDER-GRANT-ENTITLEMENT-SCOPE
/// Contract: accept_kem_forms refuses holder-assisted DeliveryPurpose::Grant authorship under IdentityScope::Entitlement across classical C11a BonehBoyen*Entitlement and hybrid Alternative D AlternativeDDualEntitlement members while admitting Asset-scope grants.
/// Arrange: Reissue + IdentityScope::Entitlement + Some(DeliveryPurpose::Grant) fixtures across DualC12Bls12_381, Bb1Bls12_381Arkworks, Bb1Bls12_381Halo2curves, Bb1Bn254Arkworks, and Bb1Bn254Halo2curves, plus an Asset-scope Reissue Grant counterfactual on Bb1Bls12_381Arkworks.
/// Act: invoke accept_kem_forms on all five entitlement grant fixtures and the asset grant counterfactual.
/// Assert: every entitlement grant returns Err(KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope) naming the resolved entitlement CredentialForm and required_grant_scope IdentityScope::Asset, while the asset counterfactual returns Ok(KemOutputSlotForms::Reissue).
#[test]
fn accept_kem_forms_refuses_holder_assisted_grant_under_entitlement_scope_across_classical_and_hybrid_members()
 {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let cases = [
        (
            "dual_c12_bls12_381",
            KemIdentifier::DualC12Bls12_381,
            CredentialForm::AlternativeDDualEntitlement,
            ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            CredentialProductFormDescriptor::AlternativeDDualEntitlement,
        ),
        (
            "bb1_bls12_381_arkworks",
            KemIdentifier::Bb1Bls12_381Arkworks,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        ),
        (
            "bb1_bls12_381_halo2curves",
            KemIdentifier::Bb1Bls12_381Halo2curves,
            CredentialForm::BonehBoyenBls12_381Entitlement,
            ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        ),
        (
            "bb1_bn254_arkworks",
            KemIdentifier::Bb1Bn254Arkworks,
            CredentialForm::BonehBoyenBn254Entitlement,
            ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
            CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
        ),
        (
            "bb1_bn254_halo2curves",
            KemIdentifier::Bb1Bn254Halo2curves,
            CredentialForm::BonehBoyenBn254Entitlement,
            ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
            CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
        ),
    ];
    let asset_grant_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::Bb1Bls12_381Arkworks),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Reissue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
        })),
        ..Default::default()
    });
    let asset_grant_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Reissue {
            parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            source_credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            source_single_use_scope: SingleUseScope::AssetScope,
            identity_binding: KemIdentityBindingForm::AssetDeployment {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        }),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(case_name, identifier, credential_form, parameter_set_form, source_credential_form)| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Reissue),
                    identity_scope: Some(IdentityScope::Entitlement),
                    delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(KemInputSlotForms::Reissue {
                    parameter_set_form,
                    source_credential_form,
                    source_single_use_scope: SingleUseScope::EntitlementScope,
                    identity_binding: KemIdentityBindingForm::EntitlementToken {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
                    },
                }),
                ..Default::default()
            });
            let expected_refusal =
                KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope {
                    identifier,
                    operation: KemOperation::Reissue,
                    identity_scope: IdentityScope::Entitlement,
                    credential_form,
                    attempted_purpose: DeliveryPurpose::Grant,
                    required_grant_scope: IdentityScope::Asset,
                };
            (case_name, params, payload, expected_refusal)
        },
    );

    // Act
    let asset_grant_result = accept_kem_forms(&deps, asset_grant_params, asset_grant_payload);
    let outcomes = built_cases.map(|(case_name, params, payload, expected_refusal)| {
        (
            case_name,
            accept_kem_forms(&deps, params, payload),
            expected_refusal,
        )
    });

    // Assert
    assert_eq!(
        asset_grant_result,
        Ok(KemOutputSlotForms::Reissue {
            reissued_credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            reissue_witness_form: ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
        })
    );
    for (case_name, result, expected_refusal) in outcomes {
        assert_eq!(result, Err(expected_refusal), "case {case_name}");
    }
} // accept_kem_forms_refuses_holder_assisted_grant_under_entitlement_scope_across_classical_and_hybrid_members
