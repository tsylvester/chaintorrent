//! Unit tests covering `KemIdentityBindingForm`, `KemStagePlanParams`, and `KemInputSlotForms` projections and cross-slot relation invariants.

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::capsule_and_key_forms::CapsuleFormDescriptor;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialProductFormDescriptor, IdentityScope,
    IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
};

use super::interface::{
    KemCrossSlotRelation, KemIdentityBindingForm, KemInputSlotForms, KemOperation,
};
use super::mock::{KemStagePlanParamsOverrides, build_kem_stage_plan_params};

/// Covers: CD-08, CR-08, S32, BRANCH-IDENTITY-BINDING-SCOPE-AND-SLOT-PROJECTIONS, BRANCH-IDENTITY-BINDING-CAPABILITY-CHOICE-ADMITTED, BRANCH-IDENTITY-BINDING-CAPABILITY-CHOICE-REFUSED
/// Contract: KemIdentityBindingForm projects IdentityScope, DeploymentIdFormDescriptor, and Option<EntitlementIdFormDescriptor>, and gates AlgebraicCapabilityChoice compatibility across AssetDeployment and EvmUint256/ProtocolBytes64 EntitlementToken bindings.
/// Arrange: AssetDeployment, EvmUint256 EntitlementToken, and ProtocolBytes64 EntitlementToken bindings alongside all five AlgebraicCapabilityChoice variants.
/// Act: query identity_scope, deployment_id_form, entitlement_id_form, and admits_capability_choice across all fifteen (binding, capability_choice) combinations.
/// Assert: AssetDeployment projects (Asset, CanonicalBytes64, None) and refuses DualModuleLweBls12_381, while EntitlementToken projects (Entitlement, CanonicalBytes64, Some(form)), refuses pure ModuleLweCat5/Cat3, and refuses ProtocolBytes64 on classical Bls12_381/Bn254 while admitting DualModuleLweBls12_381 across both entitlement widths.
#[test]
fn kem_identity_binding_form_projects_scope_and_slot_descriptors_and_gates_capability_choices() {
    use AlgebraicCapabilityChoice::{
        Bls12_381, Bn254, DualModuleLweBls12_381, ModuleLweCat3, ModuleLweCat5,
    };
    use DeploymentIdFormDescriptor::CanonicalBytes64;
    use EntitlementIdFormDescriptor::{EvmUint256, ProtocolBytes64};

    // Arrange
    let asset_binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: CanonicalBytes64,
    };
    let evm_entitlement = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: CanonicalBytes64,
        entitlement_id_form: EvmUint256,
    };
    let pq_entitlement = KemIdentityBindingForm::EntitlementToken {
        deployment_id_form: CanonicalBytes64,
        entitlement_id_form: ProtocolBytes64,
    };

    // Act
    let asset_admits_dual = asset_binding.admits_capability_choice(DualModuleLweBls12_381);
    let pq_entitlement_admits_dual =
        pq_entitlement.admits_capability_choice(DualModuleLweBls12_381);
    let pq_entitlement_admits_bls = pq_entitlement.admits_capability_choice(Bls12_381);

    // Assert
    assert_eq!(asset_binding.identity_scope(), IdentityScope::Asset);
    assert_eq!(asset_binding.deployment_id_form(), CanonicalBytes64);
    assert_eq!(asset_binding.entitlement_id_form(), None);
    for choice in [ModuleLweCat5, ModuleLweCat3, Bls12_381, Bn254] {
        assert!(asset_binding.admits_capability_choice(choice));
    }
    assert!(!asset_admits_dual);

    assert_eq!(evm_entitlement.identity_scope(), IdentityScope::Entitlement);
    assert_eq!(evm_entitlement.deployment_id_form(), CanonicalBytes64);
    assert_eq!(evm_entitlement.entitlement_id_form(), Some(EvmUint256));
    assert!(!evm_entitlement.admits_capability_choice(ModuleLweCat5));
    assert!(!evm_entitlement.admits_capability_choice(ModuleLweCat3));
    for choice in [Bls12_381, Bn254, DualModuleLweBls12_381] {
        assert!(evm_entitlement.admits_capability_choice(choice));
    }

    assert_eq!(pq_entitlement.identity_scope(), IdentityScope::Entitlement);
    assert_eq!(pq_entitlement.deployment_id_form(), CanonicalBytes64);
    assert_eq!(pq_entitlement.entitlement_id_form(), Some(ProtocolBytes64));
    assert!(!pq_entitlement.admits_capability_choice(ModuleLweCat5));
    assert!(!pq_entitlement.admits_capability_choice(ModuleLweCat3));
    assert!(!pq_entitlement_admits_bls);
    assert!(!pq_entitlement.admits_capability_choice(Bn254));
    assert!(pq_entitlement_admits_dual);
} // kem_identity_binding_form_projects_scope_and_slot_descriptors_and_gates_capability_choices

/// Covers: CD-08, S32, BRANCH-STAGE-PLAN-PARAMS-OPERATION-PURPOSE, BRANCH-STAGE-PLAN-PARAMS-HOLDER-GRANT-ENTITLEMENT-DETECTION
/// Contract: KemStagePlanParams validates (operation, delivery_purpose) pairings, computes expected SingleUseCommitMode, and detects holder-assisted DeliveryPurpose::Grant under IdentityScope::Entitlement.
/// Arrange: KemStagePlanParams built via build_kem_stage_plan_params covering purpose-free operations with None and Some(purpose), Issue/Reissue with None and valid/invalid purposes, and Grant under Asset vs Entitlement scope.
/// Act: invoke admits_operation_purpose, expected_single_use_commit_mode, and is_holder_assisted_grant_under_entitlement_scope across all arranged fixtures.
/// Assert: Setup/Encapsulate/Decapsulate admit None alone with None commit mode, Issue admits Mint/Replacement with OutputEmission, Reissue admits Resale (OutputEmission) and Grant (HolderAssistedGrantEmission), and Grant under Entitlement scope alone returns true for entitlement-grant detection.
#[test]
fn kem_stage_plan_params_evaluates_operation_purpose_commit_mode_and_entitlement_grant_detection() {
    use DeliveryPurpose::{Grant, Mint, Replacement, Resale};
    use IdentityScope::{Asset, Entitlement};
    use KemOperation::{Decapsulate, Encapsulate, Issue, Reissue, Setup};
    use SingleUseCommitMode::{HolderAssistedGrantEmission, OutputEmission};

    // Arrange
    let setup_clean = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Setup),
        ..Default::default()
    });
    let setup_spurious = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Setup),
        delivery_purpose: Some(Some(Mint)),
        ..Default::default()
    });
    let encap_clean = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Encapsulate),
        ..Default::default()
    });
    let encap_spurious = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Encapsulate),
        delivery_purpose: Some(Some(Mint)),
        ..Default::default()
    });
    let decap_clean = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Decapsulate),
        ..Default::default()
    });
    let decap_spurious = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Decapsulate),
        delivery_purpose: Some(Some(Resale)),
        ..Default::default()
    });
    let default_issue = build_kem_stage_plan_params(KemStagePlanParamsOverrides::default());
    let issue_replacement = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Issue),
        delivery_purpose: Some(Some(Replacement)),
        ..Default::default()
    });
    let issue_no_purpose = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        delivery_purpose: Some(None),
        ..Default::default()
    });
    let issue_wrong_purpose = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        delivery_purpose: Some(Some(Resale)),
        ..Default::default()
    });
    let reissue_no_purpose = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Reissue),
        delivery_purpose: Some(None),
        ..Default::default()
    });
    let reissue_wrong_mint = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Reissue),
        delivery_purpose: Some(Some(Mint)),
        ..Default::default()
    });
    let asset_grant = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Reissue),
        identity_scope: Some(Asset),
        delivery_purpose: Some(Some(Grant)),
    });
    let entitlement_grant = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Reissue),
        identity_scope: Some(Entitlement),
        delivery_purpose: Some(Some(Grant)),
    });
    let entitlement_resale = build_kem_stage_plan_params(KemStagePlanParamsOverrides {
        operation: Some(Reissue),
        identity_scope: Some(Entitlement),
        delivery_purpose: Some(Some(Resale)),
    });
    let cases = [
        ("setup_clean", setup_clean, true, None, false),
        ("setup_spurious", setup_spurious, false, None, false),
        ("encap_clean", encap_clean, true, None, false),
        ("encap_spurious", encap_spurious, false, None, false),
        ("decap_clean", decap_clean, true, None, false),
        ("decap_spurious", decap_spurious, false, None, false),
        (
            "default_issue",
            default_issue,
            true,
            Some(OutputEmission),
            false,
        ),
        (
            "issue_replacement",
            issue_replacement,
            true,
            Some(OutputEmission),
            false,
        ),
        ("issue_no_purpose", issue_no_purpose, false, None, false),
        (
            "issue_wrong_purpose",
            issue_wrong_purpose,
            false,
            None,
            false,
        ),
        ("reissue_no_purpose", reissue_no_purpose, false, None, false),
        ("reissue_wrong_mint", reissue_wrong_mint, false, None, false),
        (
            "asset_grant",
            asset_grant,
            true,
            Some(HolderAssistedGrantEmission),
            false,
        ),
        (
            "entitlement_grant",
            entitlement_grant,
            true,
            Some(HolderAssistedGrantEmission),
            true,
        ),
        (
            "entitlement_resale",
            entitlement_resale,
            true,
            Some(OutputEmission),
            false,
        ),
    ];

    // Act
    let evaluated_count = cases.len();

    // Assert
    assert_eq!(evaluated_count, 15);
    for (label, params, expected_admits, expected_commit_mode, expected_grant_flagged) in cases {
        assert_eq!(
            params.admits_operation_purpose(),
            expected_admits,
            "{label}"
        );
        assert_eq!(
            params.expected_single_use_commit_mode(),
            expected_commit_mode,
            "{label}"
        );
        assert_eq!(
            params.is_holder_assisted_grant_under_entitlement_scope(),
            expected_grant_flagged,
            "{label}"
        );
    }
} // kem_stage_plan_params_evaluates_operation_purpose_commit_mode_and_entitlement_grant_detection

/// Covers: CR-08, BRANCH-INPUT-SLOT-FORMS-OPERATION-AND-RELATIONS
/// Contract: KemInputSlotForms maps each of its five operation variants to its corresponding KemOperation and required KemCrossSlotRelation invariant.
/// Arrange: Setup, Issue, Reissue, Encapsulate, and Decapsulate KemInputSlotForms instances.
/// Act: query operation(self) and cross_slot_relation(self) on all five variants.
/// Assert: Setup requires NoneRequired, Encapsulate requires CredentialFormAndDeploymentBinding, and Issue, Reissue, and Decapsulate require MatchingParameterSetDigestAndIdentityScope.
#[test]
fn kem_input_slot_forms_projects_operation_and_cross_slot_relations() {
    use DeploymentIdFormDescriptor::CanonicalBytes64;
    use KemCrossSlotRelation::{
        CredentialFormAndDeploymentBinding, MatchingParameterSetDigestAndIdentityScope,
        NoneRequired,
    };
    use KemOperation::{Decapsulate, Encapsulate, Issue, Reissue, Setup};

    // Arrange
    let binding = KemIdentityBindingForm::AssetDeployment {
        deployment_id_form: CanonicalBytes64,
    };
    let setup = KemInputSlotForms::Setup;
    let issue = KemInputSlotForms::Issue {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        identity_binding: binding,
    };
    let reissue = KemInputSlotForms::Reissue {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        source_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        source_single_use_scope: SingleUseScope::AssetScope,
        identity_binding: binding,
    };
    let encapsulate = KemInputSlotForms::Encapsulate {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        deployment_id_form: CanonicalBytes64,
    };
    let decapsulate = KemInputSlotForms::Decapsulate {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
        identity_binding: binding,
    };

    // Act
    let relations = [
        (setup.operation(), setup.cross_slot_relation()),
        (issue.operation(), issue.cross_slot_relation()),
        (reissue.operation(), reissue.cross_slot_relation()),
        (encapsulate.operation(), encapsulate.cross_slot_relation()),
        (decapsulate.operation(), decapsulate.cross_slot_relation()),
    ];

    // Assert
    assert_eq!(
        relations,
        [
            (Setup, NoneRequired),
            (Issue, MatchingParameterSetDigestAndIdentityScope),
            (Reissue, MatchingParameterSetDigestAndIdentityScope),
            (Encapsulate, CredentialFormAndDeploymentBinding),
            (Decapsulate, MatchingParameterSetDigestAndIdentityScope),
        ]
    );
} // kem_input_slot_forms_projects_operation_and_cross_slot_relations
