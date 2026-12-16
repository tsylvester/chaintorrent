//! Unit tests covering input-slot form descriptor mismatches (`ParameterSet`, `IssuanceSecret`, `SourceCredential`/`Credential`, `Capsule`) and `Reissue` source single-use scope checks.

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
};

use crate::declaration::{
    KemIdentifier, KemIdentityBindingForm, KemInputSlot, KemInputSlotForms,
    KemMemberDeclarationConstructorParamsOverrides, KemOperation, KemStagePlanParamsOverrides,
    build_kem_member_declaration, build_kem_stage_plan_params,
};

use super::accept_kem_forms;
use super::interface::KemCompositionRefusal;
use super::mock::{
    KemAcceptanceDepsOverrides, KemAcceptanceParamsOverrides, KemAcceptancePayloadOverrides,
    build_kem_acceptance_deps, build_kem_acceptance_params, build_kem_acceptance_payload,
};

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-PARAMETER-SET-SLOT-MISMATCH
/// Contract: accept_kem_forms refuses KemInputSlot::ParameterSet descriptor disagreement against the member's resolved CredentialForm across Issue, Reissue, Encapsulate, and Decapsulate.
/// Arrange: C12MpCat5 (C12MpCat5Asset) across Issue, Reissue, Encapsulate, and Decapsulate supplying ParameterSetFormDescriptor::C12MpCat3Asset alongside a matching Issue counterfactual.
/// Act: invoke accept_kem_forms on all four mismatched parameter-set fixtures and the matching Issue counterfactual.
/// Assert: all four consuming operations return Err(KemCompositionRefusal::ParameterSetSlotFormMismatch) on KemInputSlot::ParameterSet, while the matching counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_parameter_set_slot_form_mismatch_across_consuming_operations() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        (
            "issue",
            KemOperation::Issue,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
        ),
        (
            "reissue",
            KemOperation::Reissue,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
        ),
        (
            "encapsulate",
            KemOperation::Encapsulate,
            KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
        (
            "decapsulate",
            KemOperation::Decapsulate,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    let built_cases = cases.map(|(case_name, operation, input_forms)| {
        let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(operation),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            ..Default::default()
        });
        let expected_refusal = KemCompositionRefusal::ParameterSetSlotFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            operation,
            slot: KemInputSlot::ParameterSet,
            expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            actual_form: ParameterSetFormDescriptor::C12MpCat3Asset,
        };
        (case_name, params, payload, expected_refusal)
    });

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
} // accept_kem_forms_refuses_parameter_set_slot_form_mismatch_across_consuming_operations

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-ISSUANCE-SECRET-SLOT-MISMATCH
/// Contract: accept_kem_forms refuses KemInputSlot::IssuanceSecret descriptor disagreement against the member's resolved CredentialForm on Issue.
/// Arrange: C12MpCat5 Issue with matching ParameterSetFormDescriptor::C12MpCat5Asset and mismatched IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset alongside a matching Issue counterfactual.
/// Act: invoke accept_kem_forms on the mismatched issuance-secret fixture and the matching counterfactual.
/// Assert: mismatched fixture returns Err(KemCompositionRefusal::IssuanceSecretSlotFormMismatch) on KemInputSlot::IssuanceSecret, while matching fixture returns Ok.
#[test]
fn accept_kem_forms_refuses_issuance_secret_slot_form_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let mismatch_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Issue {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            identity_binding: KemIdentityBindingForm::AssetDeployment {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        }),
        single_use_input_form: Some(None),
    });
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    // Act
    let mismatch_result = accept_kem_forms(&deps, params, mismatch_payload);
    let valid_result = accept_kem_forms(&deps, valid_params, valid_payload);

    // Assert
    assert!(valid_result.is_ok());
    assert_eq!(
        mismatch_result,
        Err(KemCompositionRefusal::IssuanceSecretSlotFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            operation: KemOperation::Issue,
            slot: KemInputSlot::IssuanceSecret,
            expected_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            actual_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        })
    );
} // accept_kem_forms_refuses_issuance_secret_slot_form_mismatch

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-CREDENTIAL-SLOT-MISMATCH
/// Contract: accept_kem_forms refuses credential product descriptor disagreement across Reissue (KemInputSlot::SourceCredential) and Decapsulate (KemInputSlot::Credential) before receipt decode.
/// Arrange: C12MpCat5 Reissue and Decapsulate fixtures with matching ParameterSetFormDescriptor::C12MpCat5Asset and mismatched CredentialProductFormDescriptor::BonehBoyenBn254Asset alongside a matching Decapsulate counterfactual.
/// Act: invoke accept_kem_forms on both mismatched credential-slot fixtures and the matching Decapsulate counterfactual.
/// Assert: Reissue fails on KemInputSlot::SourceCredential and Decapsulate fails on KemInputSlot::Credential with KemCompositionRefusal::CredentialSlotFormMismatch, while the counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_credential_slot_form_mismatch_on_reissue_and_decapsulate() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        (
            "reissue_source_credential",
            KemOperation::Reissue,
            KemInputSlot::SourceCredential,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
        ),
        (
            "decapsulate_credential",
            KemOperation::Decapsulate,
            KemInputSlot::Credential,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            ..Default::default()
        })),
        ..Default::default()
    });
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Decapsulate {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
            identity_binding: asset_binding,
        }),
        ..Default::default()
    });

    let built_cases = cases.map(|(case_name, operation, slot, input_forms)| {
        let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(operation),
                ..Default::default()
            })),
            ..Default::default()
        });
        let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            single_use_input_form: Some(None),
        });
        let expected_refusal = KemCompositionRefusal::CredentialSlotFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            operation,
            slot,
            expected_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            actual_form: CredentialProductFormDescriptor::BonehBoyenBn254Asset,
        };
        (case_name, params, payload, expected_refusal)
    });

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
} // accept_kem_forms_refuses_credential_slot_form_mismatch_on_reissue_and_decapsulate

/// Covers: IC-05, BRANCH-ACCEPT-CAPSULE-SLOT-MISMATCH
/// Contract: accept_kem_forms refuses KemInputSlot::Capsule descriptor disagreement against the member's resolved CredentialForm on Decapsulate.
/// Arrange: C12MpCat5 Decapsulate with matching ParameterSetFormDescriptor::C12MpCat5Asset and CredentialProductFormDescriptor::C12MpCat5Asset and mismatched CapsuleFormDescriptor::AlternativeDDualEntitlement alongside a matching counterfactual.
/// Act: invoke accept_kem_forms on the mismatched capsule-slot fixture and the matching counterfactual.
/// Assert: mismatched fixture returns Err(KemCompositionRefusal::CapsuleSlotFormMismatch) on KemInputSlot::Capsule, while matching fixture returns Ok.
#[test]
fn accept_kem_forms_refuses_capsule_slot_form_mismatch_on_decapsulate() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            ..Default::default()
        })),
        ..Default::default()
    });
    let mismatch_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Decapsulate {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            capsule_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
            identity_binding: asset_binding,
        }),
        ..Default::default()
    });
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            ..Default::default()
        })),
        ..Default::default()
    });
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Decapsulate {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
            identity_binding: asset_binding,
        }),
        ..Default::default()
    });

    // Act
    let mismatch_result = accept_kem_forms(&deps, params, mismatch_payload);
    let valid_result = accept_kem_forms(&deps, valid_params, valid_payload);

    // Assert
    assert!(valid_result.is_ok());
    assert_eq!(
        mismatch_result,
        Err(KemCompositionRefusal::CapsuleSlotFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            operation: KemOperation::Decapsulate,
            slot: KemInputSlot::Capsule,
            expected_form: CapsuleFormDescriptor::C12MpCat5Asset,
            actual_form: CapsuleFormDescriptor::AlternativeDDualEntitlement,
        })
    );
} // accept_kem_forms_refuses_capsule_slot_form_mismatch_on_decapsulate

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-SOURCE-SINGLE-USE-SCOPE-MISMATCH
/// Contract: accept_kem_forms refuses Reissue source_single_use_scope disagreement against params.plan_params.identity_scope.to_single_use_scope() across Unscoped and cross-scope AssetScope vs EntitlementScope mismatches.
/// Arrange: C12MpCat5 (Asset) Reissue with Unscoped and EntitlementScope source_single_use_scope, DualC12Bls12_381 (Entitlement) Reissue with AssetScope source_single_use_scope, and a matching AssetScope counterfactual.
/// Act: invoke accept_kem_forms on all three scope-mismatched Reissue fixtures and the matching counterfactual.
/// Assert: all three mismatched fixtures return Err(KemCompositionRefusal::SourceSingleUseScopeMismatch) on KemInputSlot::SourceCredential, while the matching counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_reissue_source_single_use_scope_mismatch() {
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
            "asset_with_unscoped",
            KemIdentifier::C12MpCat5,
            IdentityScope::Asset,
            ParameterSetFormDescriptor::C12MpCat5Asset,
            CredentialProductFormDescriptor::C12MpCat5Asset,
            asset_binding,
            SingleUseScope::AssetScope,
            SingleUseScope::Unscoped,
        ),
        (
            "asset_with_entitlement_scope",
            KemIdentifier::C12MpCat5,
            IdentityScope::Asset,
            ParameterSetFormDescriptor::C12MpCat5Asset,
            CredentialProductFormDescriptor::C12MpCat5Asset,
            asset_binding,
            SingleUseScope::AssetScope,
            SingleUseScope::EntitlementScope,
        ),
        (
            "entitlement_with_asset_scope",
            KemIdentifier::DualC12Bls12_381,
            IdentityScope::Entitlement,
            ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            CredentialProductFormDescriptor::AlternativeDDualEntitlement,
            entitlement_binding,
            SingleUseScope::EntitlementScope,
            SingleUseScope::AssetScope,
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Reissue),
            ..Default::default()
        })),
        ..Default::default()
    });
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Reissue {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
            source_single_use_scope: SingleUseScope::AssetScope,
            identity_binding: asset_binding,
        }),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            identity_scope,
            parameter_set_form,
            source_credential_form,
            identity_binding,
            expected_scope,
            actual_scope,
        )| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                declaration: Some(build_kem_member_declaration(
                    KemMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(identifier),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Reissue),
                    identity_scope: Some(identity_scope),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(KemInputSlotForms::Reissue {
                    parameter_set_form,
                    source_credential_form,
                    source_single_use_scope: actual_scope,
                    identity_binding,
                }),
                single_use_input_form: Some(None),
            });
            let expected_refusal = KemCompositionRefusal::SourceSingleUseScopeMismatch {
                identifier,
                operation: KemOperation::Reissue,
                slot: KemInputSlot::SourceCredential,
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
} // accept_kem_forms_refuses_reissue_source_single_use_scope_mismatch
