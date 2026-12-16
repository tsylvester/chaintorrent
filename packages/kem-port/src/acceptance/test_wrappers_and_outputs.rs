//! Unit tests covering outer `SingleUseFormDescriptor` wrapper presence (`UnexpectedSingleUseInputForOperation`), payload-kind, and single-use scope validation.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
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

/// Covers: IC-05, BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-INPUT
/// Contract: accept_kem_forms refuses outer single-use wrapper metadata supplied to Setup, Encapsulate, or Decapsulate while admitting None on those non-consuming operations.
/// Arrange: C12MpCat5 Setup, Encapsulate, and Decapsulate payloads carrying Some(SingleUseFormDescriptor::AssetScoped) alongside a Setup counterfactual carrying None.
/// Act: invoke accept_kem_forms on all three non-consuming operations with attached single-use metadata and the None counterfactual.
/// Assert: all three non-consuming operations return Err(KemCompositionRefusal::UnexpectedSingleUseInputForOperation), while the None counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_unexpected_single_use_input_on_non_consuming_operations() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let spurious_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 32,
        },
    };
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        ("setup", KemOperation::Setup, KemInputSlotForms::Setup),
        (
            "encapsulate",
            KemOperation::Encapsulate,
            KemInputSlotForms::Encapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
        (
            "decapsulate",
            KemOperation::Decapsulate,
            KemInputSlotForms::Decapsulate {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            ..Default::default()
        })),
        ..Default::default()
    });
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        single_use_input_form: Some(None),
    });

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
            single_use_input_form: Some(Some(spurious_form)),
        });
        let expected_refusal = KemCompositionRefusal::UnexpectedSingleUseInputForOperation {
            identifier: KemIdentifier::C12MpCat5,
            operation,
            actual_form: spurious_form,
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
} // accept_kem_forms_refuses_unexpected_single_use_input_on_non_consuming_operations

/// Covers: IC-05, BRANCH-ACCEPT-SINGLE-USE-PAYLOAD-KIND-MISMATCH
/// Contract: accept_kem_forms refuses non-secret PublicUnscoped single-use wrapper descriptors on Issue (KemInputSlot::IssuanceSecret) and Reissue (KemInputSlot::SourceCredential).
/// Arrange: C12MpCat5 Issue and Reissue payloads carrying SingleUseFormDescriptor::PublicUnscoped alongside a secret-backed Issue counterfactual.
/// Act: invoke accept_kem_forms on both PublicUnscoped single-use fixtures and the secret-backed counterfactual.
/// Assert: Issue fails on KemInputSlot::IssuanceSecret and Reissue fails on KemInputSlot::SourceCredential with KemCompositionRefusal::SingleUseInputPayloadKindMismatch, while the counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_public_single_use_payload_kind_on_issue_and_reissue() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 64,
    };
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        (
            "issue_public_unscoped",
            KemOperation::Issue,
            KemInputSlot::IssuanceSecret,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
        ),
        (
            "reissue_public_unscoped",
            KemOperation::Reissue,
            KemInputSlot::SourceCredential,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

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
            single_use_input_form: Some(Some(public_form)),
        });
        let expected_refusal = KemCompositionRefusal::SingleUseInputPayloadKindMismatch {
            identifier: KemIdentifier::C12MpCat5,
            operation,
            slot,
            expected_kind: SingleUsePayloadKind::Secret,
            actual_kind: SingleUsePayloadKind::Public,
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
} // accept_kem_forms_refuses_public_single_use_payload_kind_on_issue_and_reissue

/// Covers: CD-08, IC-05, BRANCH-ACCEPT-SINGLE-USE-SCOPE-MISMATCH
/// Contract: accept_kem_forms refuses Unscoped or cross-scope SingleUseFormDescriptor wrappers on Issue and Reissue before receipt inspection or single-use commit.
/// Arrange: C12MpCat5 (Asset) Issue with Unscoped and EntitlementScoped secret wrappers, DualC12Bls12_381 (Entitlement) Reissue with Unscoped and AssetScoped secret wrappers, and a matching AssetScoped counterfactual.
/// Act: invoke accept_kem_forms on all four single-use wrapper scope-mismatched fixtures and the matching counterfactual.
/// Assert: all four mismatched fixtures return Err(KemCompositionRefusal::SingleUseInputScopeMismatch) naming expected_scope and actual_scope, while the matching counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_single_use_wrapper_scope_mismatch_on_issue_and_reissue() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let issue_secret = SecretFormDescriptor::IssuanceSecret {
        declared_byte_length: 128,
    };
    let reissue_secret = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 128,
    };
    let cases = [
        (
            "asset_issue_unscoped_wrapper",
            KemIdentifier::C12MpCat5,
            KemOperation::Issue,
            IdentityScope::Asset,
            KemInputSlot::IssuanceSecret,
            SingleUseScope::AssetScope,
            SingleUseScope::Unscoped,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: issue_secret,
            },
        ),
        (
            "asset_issue_entitlement_scoped_wrapper",
            KemIdentifier::C12MpCat5,
            KemOperation::Issue,
            IdentityScope::Asset,
            KemInputSlot::IssuanceSecret,
            SingleUseScope::AssetScope,
            SingleUseScope::EntitlementScope,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
            SingleUseFormDescriptor::EntitlementScoped {
                secret_form: issue_secret,
            },
        ),
        (
            "entitlement_reissue_unscoped_wrapper",
            KemIdentifier::DualC12Bls12_381,
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            KemInputSlot::SourceCredential,
            SingleUseScope::EntitlementScope,
            SingleUseScope::Unscoped,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                source_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: entitlement_binding,
            },
            SingleUseFormDescriptor::Unscoped {
                secret_form: reissue_secret,
            },
        ),
        (
            "entitlement_reissue_asset_scoped_wrapper",
            KemIdentifier::DualC12Bls12_381,
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            KemInputSlot::SourceCredential,
            SingleUseScope::EntitlementScope,
            SingleUseScope::AssetScope,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                source_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: entitlement_binding,
            },
            SingleUseFormDescriptor::AssetScoped {
                secret_form: reissue_secret,
            },
        ),
    ];
    let valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let valid_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    let built_cases = cases.map(
        |(
            case_name,
            identifier,
            operation,
            identity_scope,
            slot,
            expected_scope,
            actual_scope,
            input_forms,
            wrapper_form,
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
                    identity_scope: Some(identity_scope),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_input_form: Some(Some(wrapper_form)),
            });
            let expected_refusal = KemCompositionRefusal::SingleUseInputScopeMismatch {
                identifier,
                operation,
                slot,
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
} // accept_kem_forms_refuses_single_use_wrapper_scope_mismatch_on_issue_and_reissue
