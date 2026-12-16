//! Unit tests covering outer `SingleUseFormDescriptor` secret material/custody classification and versioned encoded byte-length bounds across `Issue` and `Reissue`.

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::credential_forms::{
    BLS12_381_CREDENTIAL_ENCODED_BYTES, BN254_CREDENTIAL_ENCODED_BYTES,
    BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES, MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
    MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES, ParameterSetFormDescriptor,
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

/// Covers: IC-05, BRANCH-ACCEPT-SINGLE-USE-SECRET-MATERIAL-MISMATCH
/// Contract: accept_kem_forms prevents conflation between custody-protected issuance secrets, memory-only decrypted credentials, and foreign secret kinds on Issue and Reissue before receipt decode.
/// Arrange: C12MpCat5 Issue wrappers carrying DecryptedCredential (MemoryOnly) and WrappingKey (CustodyProtected), plus Reissue wrappers carrying IssuanceSecret (CustodyProtected) and PieceGroupKey (MemoryOnly), alongside a valid Reissue counterfactual.
/// Act: invoke accept_kem_forms on all four secret-material/custody mismatched wrappers and the valid counterfactual.
/// Assert: all four mismatched wrappers return Err(KemCompositionRefusal::SingleUseInputSecretMaterialMismatch) naming expected and actual material and custody classes, while the counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_single_use_secret_material_or_custody_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let issue_inputs = KemInputSlotForms::Issue {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        identity_binding: asset_binding,
    };
    let reissue_inputs = KemInputSlotForms::Reissue {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        source_single_use_scope: SingleUseScope::AssetScope,
        identity_binding: asset_binding,
    };
    let cases = [
        (
            "issue_with_decrypted_credential",
            KemOperation::Issue,
            KemInputSlot::IssuanceSecret,
            issue_inputs,
            SecretMaterialKind::IssuanceSecret,
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::DecryptedCredential,
            SecretCustodyClass::MemoryOnly,
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 64,
            },
        ),
        (
            "issue_with_wrapping_key_same_custody",
            KemOperation::Issue,
            KemInputSlot::IssuanceSecret,
            issue_inputs,
            SecretMaterialKind::IssuanceSecret,
            SecretCustodyClass::CustodyProtected,
            SecretMaterialKind::WrappingKey,
            SecretCustodyClass::CustodyProtected,
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        ),
        (
            "reissue_with_issuance_secret",
            KemOperation::Reissue,
            KemInputSlot::SourceCredential,
            reissue_inputs,
            SecretMaterialKind::DecryptedCredential,
            SecretCustodyClass::MemoryOnly,
            SecretMaterialKind::IssuanceSecret,
            SecretCustodyClass::CustodyProtected,
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 64,
            },
        ),
        (
            "reissue_with_piece_group_key_same_custody",
            KemOperation::Reissue,
            KemInputSlot::SourceCredential,
            reissue_inputs,
            SecretMaterialKind::DecryptedCredential,
            SecretCustodyClass::MemoryOnly,
            SecretMaterialKind::PieceGroupKey,
            SecretCustodyClass::MemoryOnly,
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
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
        input_forms: Some(reissue_inputs),
        ..Default::default()
    });

    let built_cases = cases.map(
        |(
            case_name,
            operation,
            slot,
            input_forms,
            expected_material,
            expected_custody,
            actual_material,
            actual_custody,
            secret_form,
        )| {
            let params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(operation),
                    ..Default::default()
                })),
                ..Default::default()
            });
            let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                single_use_input_form: Some(Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form,
                })),
            });
            let expected_refusal = KemCompositionRefusal::SingleUseInputSecretMaterialMismatch {
                identifier: KemIdentifier::C12MpCat5,
                operation,
                slot,
                expected_material,
                expected_custody,
                actual_material,
                actual_custody,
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
} // accept_kem_forms_refuses_single_use_secret_material_or_custody_mismatch

/// Covers: IC-05, BRANCH-ACCEPT-SINGLE-USE-BYTE-LENGTH-OUT-OF-BOUNDS
/// Contract: accept_kem_forms refuses zero-length or ceiling-exceeding single-use secret wrapper descriptors ahead of receipt decode across all seven versioned issuance-secret and credential encoded ceilings while admitting MIN_SECRET_BYTE_LENGTH and exact ceilings.
/// Arrange: Issue and Reissue fixtures across C12MpCat5, C12MpCat3, Bb1Bls12_381Arkworks, Bb1Bn254Arkworks, and DualC12Bls12_381 tested at declared_byte_length 0, MIN_SECRET_BYTE_LENGTH (1), max_bytes, and max_bytes + 1.
/// Act: invoke accept_kem_forms at 0, 1, max_bytes, and max_bytes + 1 for every suite ceiling profile.
/// Assert: 0 and max_bytes + 1 return Err(KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds) naming MIN_SECRET_BYTE_LENGTH and max_bytes, while 1 and max_bytes return Ok.
#[test]
fn accept_kem_forms_refuses_single_use_byte_length_out_of_bounds_across_suite_ceilings() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let profiles = [
        (
            "cat5_issue_ceiling",
            KemIdentifier::C12MpCat5,
            KemOperation::Issue,
            IdentityScope::Asset,
            KemInputSlot::IssuanceSecret,
            MAX_C12_MP_ISSUANCE_SECRET_ENCODED_BYTES,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                identity_binding: asset_binding,
            },
        ),
        (
            "bb1_bls_issue_ceiling",
            KemIdentifier::Bb1Bls12_381Arkworks,
            KemOperation::Issue,
            IdentityScope::Asset,
            KemInputSlot::IssuanceSecret,
            BONEH_BOYEN_ISSUANCE_SECRET_ENCODED_BYTES,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                identity_binding: asset_binding,
            },
        ),
        (
            "dual_issue_ceiling",
            KemIdentifier::DualC12Bls12_381,
            KemOperation::Issue,
            IdentityScope::Entitlement,
            KemInputSlot::IssuanceSecret,
            MAX_ALTERNATIVE_D_ISSUANCE_SECRET_ENCODED_BYTES,
            KemInputSlotForms::Issue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                issuance_secret_form: IssuanceSecretFormDescriptor::AlternativeDDualEntitlement,
                identity_binding: entitlement_binding,
            },
        ),
        (
            "cat3_reissue_ceiling",
            KemIdentifier::C12MpCat3,
            KemOperation::Reissue,
            IdentityScope::Asset,
            KemInputSlot::SourceCredential,
            MAX_C12_MP_CREDENTIAL_ENCODED_BYTES,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat3Asset,
                source_credential_form: CredentialProductFormDescriptor::C12MpCat3Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
        ),
        (
            "bb1_bls_reissue_ceiling",
            KemIdentifier::Bb1Bls12_381Arkworks,
            KemOperation::Reissue,
            IdentityScope::Asset,
            KemInputSlot::SourceCredential,
            BLS12_381_CREDENTIAL_ENCODED_BYTES,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                source_credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                source_single_use_scope: SingleUseScope::AssetScope,
                identity_binding: asset_binding,
            },
        ),
        (
            "bb1_bn254_reissue_ceiling",
            KemIdentifier::Bb1Bn254Arkworks,
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            KemInputSlot::SourceCredential,
            BN254_CREDENTIAL_ENCODED_BYTES,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
                source_credential_form: CredentialProductFormDescriptor::BonehBoyenBn254Entitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: entitlement_binding,
            },
        ),
        (
            "dual_reissue_ceiling",
            KemIdentifier::DualC12Bls12_381,
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            KemInputSlot::SourceCredential,
            MAX_ALTERNATIVE_D_CREDENTIAL_ENCODED_BYTES,
            KemInputSlotForms::Reissue {
                parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                source_credential_form:
                    CredentialProductFormDescriptor::AlternativeDDualEntitlement,
                source_single_use_scope: SingleUseScope::EntitlementScope,
                identity_binding: entitlement_binding,
            },
        ),
    ];

    let mut arranged_cases = Vec::new();
    for (case_name, identifier, operation, identity_scope, slot, max_bytes, input_forms) in profiles
    {
        for (actual_bytes, should_pass) in [
            (0_usize, false),
            (MIN_SECRET_BYTE_LENGTH, true),
            (max_bytes, true),
            (max_bytes + 1, false),
        ] {
            let secret_form = match operation {
                KemOperation::Issue => SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: actual_bytes,
                },
                KemOperation::Reissue => SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: actual_bytes,
                },
                KemOperation::Setup | KemOperation::Encapsulate | KemOperation::Decapsulate => {
                    SecretFormDescriptor::IssuanceSecret {
                        declared_byte_length: actual_bytes,
                    }
                }
            };
            let wrapper_form = identity_scope.to_single_use_form_descriptor(secret_form);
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
            let expected_refusal = if should_pass {
                None
            } else {
                Some(KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds {
                    identifier,
                    operation,
                    slot,
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes,
                    actual_bytes,
                })
            };
            arranged_cases.push((case_name, actual_bytes, params, payload, expected_refusal));
        }
    }

    // Act
    let outcomes: Vec<_> = arranged_cases
        .into_iter()
        .map(
            |(case_name, actual_bytes, params, payload, expected_refusal)| {
                (
                    case_name,
                    actual_bytes,
                    accept_kem_forms(&deps, params, payload),
                    expected_refusal,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, actual_bytes, result, expected_refusal) in outcomes {
        match expected_refusal {
            None => {
                assert!(
                    result.is_ok(),
                    "case {case_name} at boundary {actual_bytes}"
                );
            }
            Some(refusal) => {
                assert_eq!(
                    result,
                    Err(refusal),
                    "case {case_name} out-of-bounds {actual_bytes}"
                );
            }
        }
    }
} // accept_kem_forms_refuses_single_use_byte_length_out_of_bounds_across_suite_ceilings
