//! Unit tests covering `IC-05` compatibility-suite construction, statement-form, collaborator-set, and collaborator-profile checks, plus deterministic `Ord` ordering on owned acceptance data objects.

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::VerifierForm;

use crate::declaration::{
    KemCollaboratorProfile, KemCollaboratorSet, KemIdentifier, KemInputSlotForms,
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

/// Covers: IC-05, BRANCH-ACCEPT-SUITE-KEM-CONSTRUCTION-MISMATCH
/// Contract: accept_kem_forms refuses a selected KEM member whose SuiteKemConstructionIdentifier disagrees with expectations.kem_construction.
/// Arrange: C12MpCat5 (C12Mp) paired with expected Bb1DepthOne and DualC12Bls12_381 (AlternativeDDualC12MpBb1) paired with expected C12Mp alongside a matching C12MpCat5 counterfactual.
/// Act: invoke accept_kem_forms on both construction-mismatched fixtures and the matching counterfactual.
/// Assert: both mismatched cases return Err(KemCompositionRefusal::SuiteKemConstructionMismatch) naming declared_construction and expected_construction, while the matching case returns Ok.
#[test]
fn accept_kem_forms_refuses_suite_kem_construction_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let cat5_mismatch_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let dual_mismatch_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::DualC12Bls12_381),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Entitlement),
            ..Default::default()
        })),
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::C12Mp),
                ..Default::default()
            },
        ))),
    });
    let matching_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let default_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());
    let setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });

    // Act
    let cat5_result = accept_kem_forms(&deps, cat5_mismatch_params, default_payload);
    let dual_result = accept_kem_forms(&deps, dual_mismatch_params, setup_payload);
    let matching_result = accept_kem_forms(&deps, matching_params, default_payload);

    // Assert
    assert!(matching_result.is_ok());
    assert_eq!(
        cat5_result,
        Err(KemCompositionRefusal::SuiteKemConstructionMismatch {
            identifier: KemIdentifier::C12MpCat5,
            declared_construction: SuiteKemConstructionIdentifier::C12Mp,
            expected_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
        })
    );
    assert_eq!(
        dual_result,
        Err(KemCompositionRefusal::SuiteKemConstructionMismatch {
            identifier: KemIdentifier::DualC12Bls12_381,
            declared_construction: SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
            expected_construction: SuiteKemConstructionIdentifier::C12Mp,
        })
    );
} // accept_kem_forms_refuses_suite_kem_construction_mismatch

/// Covers: IC-05, BRANCH-ACCEPT-COMPATIBILITY-STATEMENT-FORM-MISMATCH
/// Contract: accept_kem_forms refuses a selected KEM member with matching kem_construction whose CompatibilityStatementFormDescriptor disagrees with expectations.statement_form.
/// Arrange: C12MpCat5 (PurePostQuantumLattice) with matching C12Mp construction and mismatched statement_form HybridDualCombiner alongside a PurePostQuantumLattice counterfactual.
/// Act: invoke accept_kem_forms on the mismatched statement-form fixture and the matching counterfactual.
/// Assert: mismatched fixture returns Err(KemCompositionRefusal::CompatibilityStatementFormMismatch) naming PurePostQuantumLattice and HybridDualCombiner, while matching fixture returns Ok.
#[test]
fn accept_kem_forms_refuses_compatibility_statement_form_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let mismatch_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                statement_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let matching_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    // Act
    let mismatch_result = accept_kem_forms(&deps, mismatch_params, payload);
    let matching_result = accept_kem_forms(&deps, matching_params, payload);

    // Assert
    assert!(matching_result.is_ok());
    assert_eq!(
        mismatch_result,
        Err(KemCompositionRefusal::CompatibilityStatementFormMismatch {
            identifier: KemIdentifier::C12MpCat5,
            declared_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            expected_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
        })
    );
} // accept_kem_forms_refuses_compatibility_statement_form_mismatch

/// Covers: IC-05, BRANCH-ACCEPT-COLLABORATOR-SET-MISMATCH
/// Contract: accept_kem_forms refuses a selected KEM member with matching construction and statement form whose KemCollaboratorSet disagrees with expectations.collaborator_set.
/// Arrange: C12MpCat5 (LatticeXof) with matching C12Mp construction and PurePostQuantumLattice statement form paired with collaborator_set PairingAndHashToScalar alongside a LatticeXof counterfactual.
/// Act: invoke accept_kem_forms on the mismatched collaborator-set fixture and the matching counterfactual.
/// Assert: mismatched fixture returns Err(KemCompositionRefusal::CollaboratorSetMismatch) naming LatticeXof and PairingAndHashToScalar, while matching fixture returns Ok.
#[test]
fn accept_kem_forms_refuses_collaborator_set_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let mismatch_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                collaborator_set: Some(KemCollaboratorSet::PairingAndHashToScalar),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let matching_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    // Act
    let mismatch_result = accept_kem_forms(&deps, mismatch_params, payload);
    let matching_result = accept_kem_forms(&deps, matching_params, payload);

    // Assert
    assert!(matching_result.is_ok());
    assert_eq!(
        mismatch_result,
        Err(KemCompositionRefusal::CollaboratorSetMismatch {
            identifier: KemIdentifier::C12MpCat5,
            declared_collaborators: KemCollaboratorSet::LatticeXof,
            expected_collaborators: KemCollaboratorSet::PairingAndHashToScalar,
        })
    );
} // accept_kem_forms_refuses_collaborator_set_mismatch

/// Covers: IC-05, BRANCH-ACCEPT-COLLABORATOR-PROFILE-MISMATCH
/// Contract: accept_kem_forms refuses pairing and dual-combiner collaborator mismatches across SuiteHashToScalarIdentifier and SuiteTargetGroupEncodingIdentifier when collaborator_set matches.
/// Arrange: Bb1Bls12_381Arkworks expecting Bn254Eip197 target-group encoding and DualC12Bls12_381 expecting Keccak256 hash-to-scalar alongside a matching DualC12Bls12_381 counterfactual.
/// Act: invoke accept_kem_forms on both collaborator-profile mismatched fixtures and the matching counterfactual.
/// Assert: both mismatched cases return Err(KemCompositionRefusal::CollaboratorProfileMismatch) naming declared_profile and expected_profile, while the matching counterfactual returns Ok.
#[test]
fn accept_kem_forms_refuses_collaborator_profile_mismatch() {
    // Arrange
    let deps = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let setup_payload = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });
    let bls_expected_profile = KemCollaboratorProfile::ClassicalPairing {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
    };
    let bls_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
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
                collaborator_set: Some(KemCollaboratorSet::PairingAndHashToScalar),
                collaborator_profile: Some(bls_expected_profile),
                verifier_form: Some(Some(VerifierForm::SchnorrG2Direct)),
                ..Default::default()
            },
        ))),
    });
    let dual_expected_profile = KemCollaboratorProfile::DualCombiner {
        hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
        target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
    };
    let dual_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::DualC12Bls12_381),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Entitlement),
            ..Default::default()
        })),
        suite_expectations: Some(Some(build_kem_suite_expectations(
            KemSuiteExpectationsOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1),
                statement_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
                collaborator_set: Some(KemCollaboratorSet::DualLatticeAndPairing),
                collaborator_profile: Some(dual_expected_profile),
                verifier_form: Some(Some(VerifierForm::AlternativeDConjunctiveRegimeB)),
                ..Default::default()
            },
        ))),
    });
    let dual_valid_params = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        declaration: Some(build_kem_member_declaration(
            KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(KemIdentifier::DualC12Bls12_381),
                ..Default::default()
            },
        )),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Entitlement),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let bls_result = accept_kem_forms(&deps, bls_params, setup_payload);
    let dual_result = accept_kem_forms(&deps, dual_params, setup_payload);
    let valid_result = accept_kem_forms(&deps, dual_valid_params, setup_payload);

    // Assert
    assert!(valid_result.is_ok());
    assert_eq!(
        bls_result,
        Err(KemCompositionRefusal::CollaboratorProfileMismatch {
            identifier: KemIdentifier::Bb1Bls12_381Arkworks,
            declared_profile: KemCollaboratorProfile::ClassicalPairing {
                hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            expected_profile: bls_expected_profile,
        })
    );
    assert_eq!(
        dual_result,
        Err(KemCompositionRefusal::CollaboratorProfileMismatch {
            identifier: KemIdentifier::DualC12Bls12_381,
            declared_profile: KemCollaboratorProfile::DualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            expected_profile: dual_expected_profile,
        })
    );
} // accept_kem_forms_refuses_collaborator_profile_mismatch

/// Covers: CD-08, IC-05
/// Contract: KemAcceptanceDeps, KemSuiteExpectations, KemAcceptanceParams, and KemAcceptancePayload derive deterministic total Ord ordering by declared field order for BTreeSet membership.
/// Arrange: pairs of KemAcceptanceDeps, KemSuiteExpectations, KemAcceptanceParams, and KemAcceptancePayload differing in single fields, inserted in reverse order into BTreeSet instances.
/// Act: compare adjacent pairs via Ord and collect each BTreeSet into a Vec.
/// Assert: equal KemAcceptanceDeps values deduplicate to one BTreeSet entry, and KemSuiteExpectations, KemAcceptanceParams, and KemAcceptancePayload order strictly in ascending field order.
#[test]
fn acceptance_data_objects_satisfy_derived_ord_and_btreeset_ordering() {
    // Arrange
    let deps_a = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let deps_b = build_kem_acceptance_deps(KemAcceptanceDepsOverrides::default());
    let suite_c12 = build_kem_suite_expectations(KemSuiteExpectationsOverrides {
        kem_construction: Some(SuiteKemConstructionIdentifier::C12Mp),
        ..Default::default()
    });
    let suite_bb1 = build_kem_suite_expectations(KemSuiteExpectationsOverrides {
        kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
        ..Default::default()
    });
    let params_setup = build_kem_acceptance_params(KemAcceptanceParamsOverrides {
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            ..Default::default()
        })),
        ..Default::default()
    });
    let params_issue = build_kem_acceptance_params(KemAcceptanceParamsOverrides::default());
    let payload_setup = build_kem_acceptance_payload(KemAcceptancePayloadOverrides {
        input_forms: Some(KemInputSlotForms::Setup),
        ..Default::default()
    });
    let payload_issue = build_kem_acceptance_payload(KemAcceptancePayloadOverrides::default());

    // Act
    let deps_set: BTreeSet<_> = [deps_b, deps_a].into_iter().collect();
    let suite_set: BTreeSet<_> = [suite_bb1, suite_c12].into_iter().collect();
    let params_set: BTreeSet<_> = [params_issue.clone(), params_setup.clone()]
        .into_iter()
        .collect();
    let payload_set: BTreeSet<_> = [payload_issue, payload_setup].into_iter().collect();

    // Assert
    assert_eq!(deps_set.len(), 1);
    assert!(suite_c12 < suite_bb1);
    assert_eq!(
        suite_set.into_iter().collect::<Vec<_>>(),
        vec![suite_c12, suite_bb1]
    );
    assert!(params_setup < params_issue);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![params_setup, params_issue]
    );
    assert!(payload_setup < payload_issue);
    assert_eq!(
        payload_set.into_iter().collect::<Vec<_>>(),
        vec![payload_setup, payload_issue]
    );
} // acceptance_data_objects_satisfy_derived_ord_and_btreeset_ordering
