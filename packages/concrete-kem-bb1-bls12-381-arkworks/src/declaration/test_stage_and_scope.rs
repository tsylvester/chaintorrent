//! Unit tests covering compatibility and custody predicates and stage output-form resolution for [`super`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use kem_port::declaration::{
    KemIdentityBindingForm, KemOperation, KemOutputSlot, KemOutputSlotForms, KemStagePlanParams,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, ParameterSetDigestFormDescriptor,
};

use super::{Bb1Bls12_381ArkworksDeclarationError, build_bb1_bls12_381_arkworks_declaration};

/// Covers: CR-08, CD-08, BRANCH-DECLARATION-SCOPE-AND-IDENTITY-ADMITTED
/// Contract: admits_identity_binding admits AssetDeployment and EvmUint256 EntitlementToken, and admits_stage_plan_params / admits_single_use_commit_mode admit all valid non-entitlement-grant stage combinations with exact SingleUseCommitMode projections.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration, admitted identity bindings, and valid KemStagePlanParams across Setup, Issue, Reissue, Encapsulate, and Decapsulate under Asset and Entitlement scopes.
/// Act: evaluate admits_identity_binding, admits_stage_plan_params, and admits_single_use_commit_mode.
/// Assert: every admitted binding and stage plan returns true, Mint/Replacement/Resale yield Some(OutputEmission), Asset Reissue Grant yields Some(HolderAssistedGrantEmission), and Setup/Encapsulate/Decapsulate yield None.
#[test]
fn scope_identity_and_commit_mode_admitted_cases() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let evm_entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let output_emission_cases = [
        (
            KemOperation::Issue,
            IdentityScope::Asset,
            Some(DeliveryPurpose::Mint),
        ),
        (
            KemOperation::Issue,
            IdentityScope::Asset,
            Some(DeliveryPurpose::Replacement),
        ),
        (
            KemOperation::Issue,
            IdentityScope::Entitlement,
            Some(DeliveryPurpose::Mint),
        ),
        (
            KemOperation::Issue,
            IdentityScope::Entitlement,
            Some(DeliveryPurpose::Replacement),
        ),
        (
            KemOperation::Reissue,
            IdentityScope::Asset,
            Some(DeliveryPurpose::Resale),
        ),
        (
            KemOperation::Reissue,
            IdentityScope::Entitlement,
            Some(DeliveryPurpose::Resale),
        ),
    ];
    let asset_grant = KemStagePlanParams {
        operation: KemOperation::Reissue,
        identity_scope: IdentityScope::Asset,
        delivery_purpose: Some(DeliveryPurpose::Grant),
    };
    let non_consuming_cases = [
        (KemOperation::Setup, IdentityScope::Asset),
        (KemOperation::Setup, IdentityScope::Entitlement),
        (KemOperation::Encapsulate, IdentityScope::Asset),
        (KemOperation::Encapsulate, IdentityScope::Entitlement),
        (KemOperation::Decapsulate, IdentityScope::Asset),
        (KemOperation::Decapsulate, IdentityScope::Entitlement),
    ];

    // Act
    let asset_binding_ok = declaration.admits_identity_binding(asset_binding);
    let evm_entitlement_ok = declaration.admits_identity_binding(evm_entitlement_binding);
    let asset_grant_ok = declaration.admits_stage_plan_params(asset_grant);
    let asset_grant_mode = declaration.admits_single_use_commit_mode(asset_grant);

    // Assert
    assert!(asset_binding_ok);
    assert!(evm_entitlement_ok);
    assert!(asset_grant_ok);
    assert_eq!(
        asset_grant_mode,
        Some(SingleUseCommitMode::HolderAssistedGrantEmission)
    );
    for (operation, identity_scope, delivery_purpose) in output_emission_cases {
        let stage = KemStagePlanParams {
            operation,
            identity_scope,
            delivery_purpose,
        };
        assert!(declaration.admits_stage_plan_params(stage));
        assert_eq!(
            declaration.admits_single_use_commit_mode(stage),
            Some(SingleUseCommitMode::OutputEmission)
        );
    }
    for (operation, identity_scope) in non_consuming_cases {
        let stage = KemStagePlanParams {
            operation,
            identity_scope,
            delivery_purpose: None,
        };
        assert!(declaration.admits_stage_plan_params(stage));
        assert_eq!(declaration.admits_single_use_commit_mode(stage), None);
    }
} // scope_identity_and_commit_mode_admitted_cases

/// Covers: CR-08, CD-08, BRANCH-DECLARATION-SCOPE-AND-IDENTITY-REFUSED
/// Contract: admits_identity_binding refuses ProtocolBytes64 EntitlementToken on classical pairing suites, and admits_stage_plan_params / admits_single_use_commit_mode refuse invalid operation-purpose pairs and Entitlement-scoped DeliveryPurpose::Grant.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration, ProtocolBytes64 EntitlementToken binding, invalid operation-purpose KemStagePlanParams, and Entitlement Reissue Grant.
/// Act: evaluate admits_identity_binding, admits_stage_plan_params, and admits_single_use_commit_mode.
/// Assert: every refused binding and stage plan returns false and None.
#[test]
fn scope_identity_and_commit_mode_refused_cases() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let pq_entitlement_binding = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
    };
    let refused_stages = [
        KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope: IdentityScope::Entitlement,
            delivery_purpose: Some(DeliveryPurpose::Grant),
        },
        KemStagePlanParams {
            operation: KemOperation::Setup,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        },
        KemStagePlanParams {
            operation: KemOperation::Encapsulate,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Resale),
        },
        KemStagePlanParams {
            operation: KemOperation::Decapsulate,
            identity_scope: IdentityScope::Entitlement,
            delivery_purpose: Some(DeliveryPurpose::Replacement),
        },
        KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: None,
        },
        KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Resale),
        },
        KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: None,
        },
        KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        },
    ];

    // Act
    let pq_entitlement_admitted = declaration.admits_identity_binding(pq_entitlement_binding);

    // Assert
    assert!(!pq_entitlement_admitted);
    for stage in refused_stages {
        assert!(!declaration.admits_stage_plan_params(stage));
        assert_eq!(declaration.admits_single_use_commit_mode(stage), None);
    }
} // scope_identity_and_commit_mode_refused_cases

/// Covers: CR-08, BRANCH-DECLARATION-OUTPUT-SLOT-CUSTODY
/// Contract: output_slot_custody_class classifies every closed KemOutputSlot variant into CustodyProtected, MemoryOnly, or None.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and every KemOutputSlot variant in KemOutputSlot::ALL.
/// Act: invoke output_slot_custody_class across all nine KemOutputSlot variants.
/// Assert: IssuanceSecret and RetainedIssuanceSecret map to CustodyProtected, IssuedCredential/ReissuedCredential/ReissueWitness/EncapsulatedKey map to MemoryOnly, and ParameterSet/ParameterSetDigest/Capsule map to None.
#[test]
fn output_slot_custody_class_matches_every_closed_slot() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let expected = [
        (KemOutputSlot::ParameterSet, None),
        (
            KemOutputSlot::IssuanceSecret,
            Some(SecretCustodyClass::CustodyProtected),
        ),
        (KemOutputSlot::ParameterSetDigest, None),
        (
            KemOutputSlot::RetainedIssuanceSecret,
            Some(SecretCustodyClass::CustodyProtected),
        ),
        (
            KemOutputSlot::IssuedCredential,
            Some(SecretCustodyClass::MemoryOnly),
        ),
        (
            KemOutputSlot::ReissuedCredential,
            Some(SecretCustodyClass::MemoryOnly),
        ),
        (
            KemOutputSlot::ReissueWitness,
            Some(SecretCustodyClass::MemoryOnly),
        ),
        (KemOutputSlot::Capsule, None),
        (
            KemOutputSlot::EncapsulatedKey,
            Some(SecretCustodyClass::MemoryOnly),
        ),
    ];

    // Act
    let observed: Vec<(KemOutputSlot, Option<SecretCustodyClass>)> = KemOutputSlot::ALL
        .into_iter()
        .map(|slot| (slot, declaration.output_slot_custody_class(slot)))
        .collect();

    // Assert
    assert_eq!(observed.as_slice(), expected.as_slice());
} // output_slot_custody_class_matches_every_closed_slot

/// Covers: CR-08, CD-08, BRANCH-RESOLVE-STAGE-INVALID-OPERATION-PURPOSE
/// Contract: resolve_stage_output_forms refuses invalid (operation, delivery_purpose) combinations ahead of scope and output-form resolution with InvalidOperationPurpose.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and mismatched (operation, delivery_purpose) pairs for Setup, Issue, Reissue, Encapsulate, and Decapsulate.
/// Act: invoke resolve_stage_output_forms on each invalid stage plan.
/// Assert: every call returns Err(InvalidOperationPurpose { operation, delivery_purpose }).
#[test]
fn resolve_stage_output_forms_refuses_invalid_operation_purpose() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let invalid_cases = [
        KemStagePlanParams {
            operation: KemOperation::Setup,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Mint),
        },
        KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: None,
        },
        KemStagePlanParams {
            operation: KemOperation::Issue,
            identity_scope: IdentityScope::Entitlement,
            delivery_purpose: Some(DeliveryPurpose::Grant),
        },
        KemStagePlanParams {
            operation: KemOperation::Reissue,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Replacement),
        },
        KemStagePlanParams {
            operation: KemOperation::Encapsulate,
            identity_scope: IdentityScope::Entitlement,
            delivery_purpose: Some(DeliveryPurpose::Resale),
        },
        KemStagePlanParams {
            operation: KemOperation::Decapsulate,
            identity_scope: IdentityScope::Asset,
            delivery_purpose: Some(DeliveryPurpose::Grant),
        },
    ];

    // Act & Assert
    for stage in invalid_cases {
        // Act
        let result = declaration.resolve_stage_output_forms(stage);

        // Assert
        assert_eq!(
            result,
            Err(
                Bb1Bls12_381ArkworksDeclarationError::InvalidOperationPurpose {
                    operation: stage.operation,
                    delivery_purpose: stage.delivery_purpose,
                }
            )
        );
    }
} // resolve_stage_output_forms_refuses_invalid_operation_purpose

/// Covers: CD-08, BRANCH-RESOLVE-STAGE-HOLDER-GRANT-REFUSED-ENTITLEMENT
/// Contract: resolve_stage_output_forms refuses holder-assisted DeliveryPurpose::Grant under IdentityScope::Entitlement with HolderGrantRefusedUnderEntitlementScope.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and Reissue + Entitlement + Some(DeliveryPurpose::Grant).
/// Act: invoke resolve_stage_output_forms.
/// Assert: returns Err(HolderGrantRefusedUnderEntitlementScope { operation: KemOperation::Reissue, identity_scope: IdentityScope::Entitlement }).
#[test]
fn resolve_stage_output_forms_refuses_holder_grant_under_entitlement_scope() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let stage = KemStagePlanParams {
        operation: KemOperation::Reissue,
        identity_scope: IdentityScope::Entitlement,
        delivery_purpose: Some(DeliveryPurpose::Grant),
    };

    // Act
    let result = declaration.resolve_stage_output_forms(stage);

    // Assert
    assert_eq!(
        result,
        Err(
            Bb1Bls12_381ArkworksDeclarationError::HolderGrantRefusedUnderEntitlementScope {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
} // resolve_stage_output_forms_refuses_holder_grant_under_entitlement_scope

/// Covers: CR-08, CD-08, EC-06, R01, R09, BRANCH-RESOLVE-STAGE-OUTPUT-FORMS-ADMITTED
/// Contract: resolve_stage_output_forms resolves exact BonehBoyenBls12_381Asset and BonehBoyenBls12_381Entitlement KemOutputSlotForms across Setup, Issue, Reissue, Encapsulate, and Decapsulate.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and valid KemStagePlanParams for all five operations across Asset and Entitlement scopes.
/// Act: invoke resolve_stage_output_forms for every admitted combination.
/// Assert: every call returns Ok matching the exact BonehBoyenBls12_381Asset or BonehBoyenBls12_381Entitlement output slot form descriptors.
#[test]
fn resolve_stage_output_forms_admits_all_valid_asset_and_entitlement_stages() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let cases = [
        (
            KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
            KemOutputSlotForms::Setup {
                parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
        ),
        (
            KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
            KemOutputSlotForms::Issue {
                retained_issuance_secret_form:
                    IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
                issued_credential_form:
                    CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                reissue_witness_form:
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint,
            },
        ),
        (
            KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Grant),
            },
            KemOutputSlotForms::Reissue {
                reissued_credential_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                reissue_witness_form:
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
            },
        ),
        (
            KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Resale),
            },
            KemOutputSlotForms::Reissue {
                reissued_credential_form:
                    CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
                reissue_witness_form:
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer,
            },
        ),
        (
            KemStagePlanParams {
                operation: KemOperation::Encapsulate,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
            KemOutputSlotForms::Encapsulate {
                capsule_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
                encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            },
        ),
        (
            KemStagePlanParams {
                operation: KemOperation::Decapsulate,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
            KemOutputSlotForms::Decapsulate {
                encapsulated_key_form:
                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
            },
        ),
    ];

    // Act & Assert
    for (stage, expected) in cases {
        // Act
        let resolved = declaration.resolve_stage_output_forms(stage);

        // Assert
        assert_eq!(resolved, Ok(expected));
    }
} // resolve_stage_output_forms_admits_all_valid_asset_and_entitlement_stages
