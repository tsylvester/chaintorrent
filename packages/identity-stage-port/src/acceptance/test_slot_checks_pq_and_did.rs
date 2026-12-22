//! Unit tests covering `ML-DSA-87` rotation-guard PQ-anchor and DID-anchor slot refusals in [`super`].

use std::collections::BTreeSet;

use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    BindIdentityInputFormsOverrides, IdentityCustodyCapability, IdentityStageInputFormBundle,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationPlanParams,
    IdentityStagePlanParametersConstructorParamsOverrides, RecoverIdentityInputFormsOverrides,
    RecoverIdentityPlanParamsOverrides, RotateAuthorityInputFormsOverrides,
    RotateAuthorityPlanParamsOverrides, RotatePqKeyCommitmentInputFormsOverrides,
    RotatePqKeyCommitmentPlanParamsOverrides, build_bind_identity_input_forms,
    build_identity_stage_member_declaration, build_identity_stage_plan_parameters,
    build_recover_identity_input_forms, build_recover_identity_plan_params,
    build_rotate_authority_input_forms, build_rotate_authority_plan_params,
    build_rotate_pq_key_commitment_input_forms, build_rotate_pq_key_commitment_plan_params,
};

use super::admit_identity_stage_composition;
use super::interface::IdentityStageCompositionRefusal;
use super::mock::{IdentityStageAcceptanceParamsOverrides, build_identity_stage_acceptance_params};

/// Covers: IW-03, IW-06, X33, BRANCH-ACCEPTANCE-PQ-KEY-COMMITMENT-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses wrong PQ anchor forms on BindIdentity, RotatePqKeyCommitment (next_pq_key_commitment_form), and RotateAuthority.
/// Arrange: BindIdentity with RotationGuardedMlDsa87, RotatePqKeyCommitment with next=InitialMlDsa87Anchor, and RotateAuthority expecting RotationGuardedMlDsa87 with InitialMlDsa87Anchor.
/// Act: invoke admit_identity_stage_composition on all three fixtures.
/// Assert: each returns Err(PqKeyCommitmentFormMismatch { expected_form, actual_form }) with exact forms.
#[test]
fn refuses_pq_key_commitment_form_mismatch_across_bind_rotate_and_authority() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let bind_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let rotate_pq_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let rotate_auth_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                build_rotate_authority_plan_params(RotateAuthorityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );

    // Act
    let bind_actual = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &decl,
        &bind_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    pq_key_commitment_form: Some(
                        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    ),
                    ..Default::default()
                }),
            )),
        },
    ));
    let rotate_pq_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &rotate_pq_plan,
            IdentityStageAcceptanceParamsOverrides {
                input_forms: Some(IdentityStageInputFormBundle::RotatePqKeyCommitment(
                    build_rotate_pq_key_commitment_input_forms(
                        RotatePqKeyCommitmentInputFormsOverrides {
                            next_pq_key_commitment_form: Some(
                                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            ),
                            ..Default::default()
                        },
                    ),
                )),
            },
        ));
    let rotate_auth_actual =
        admit_identity_stage_composition(build_identity_stage_acceptance_params(
            &decl,
            &rotate_auth_plan,
            IdentityStageAcceptanceParamsOverrides {
                input_forms: Some(IdentityStageInputFormBundle::RotateAuthority(
                    build_rotate_authority_input_forms(RotateAuthorityInputFormsOverrides {
                        successor_pq_key_commitment_form: Some(
                            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        ),
                        ..Default::default()
                    }),
                )),
            },
        ));

    // Assert
    assert_eq!(
        bind_actual,
        Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            }
        )
    );
    assert_eq!(
        rotate_pq_actual,
        Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        )
    );
    assert_eq!(
        rotate_auth_actual,
        Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        )
    );
} // refuses_pq_key_commitment_form_mismatch_across_bind_rotate_and_authority

/// Covers: IC-05, IW-03, X33, BRANCH-ACCEPTANCE-PQ-KEY-COMMITMENT-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses PQ anchor forms absent from declaration.accepted_pq_commitment_forms(), checking current before next on RotatePqKeyCommitment.
/// Arrange: declaration accepting only RotationGuardedMlDsa87 paired with RotatePqKeyCommitment (current=InitialMlDsa87Anchor, next=RotationGuardedMlDsa87) and RecoverIdentity (InitialMlDsa87Anchor), plus declaration accepting only InitialMlDsa87Anchor paired with RotatePqKeyCommitment.
/// Act: invoke admit_identity_stage_composition on all three fixtures.
/// Assert: current-unaccepted cases return Err(PqKeyCommitmentFormNotAccepted { form: InitialMlDsa87Anchor }); next-unaccepted case returns Err(PqKeyCommitmentFormNotAccepted { form: RotationGuardedMlDsa87 }).
#[test]
fn refuses_pq_key_commitment_form_not_accepted_in_declared_order() {
    // Arrange
    let only_rotation_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_pq_commitment_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ])),
            ..Default::default()
        },
    );
    let only_initial_decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_pq_commitment_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ])),
            ..Default::default()
        },
    );
    let rotate_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let recover_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::from(IdentityCustodyCapability::ALL)),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides::default()),
            )),
            ..Default::default()
        },
    );

    // Act
    let current_refused = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &only_rotation_decl,
        &rotate_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let next_refused = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &only_initial_decl,
        &rotate_plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    ));
    let recover_refused = admit_identity_stage_composition(build_identity_stage_acceptance_params(
        &only_rotation_decl,
        &recover_plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::RecoverIdentity(
                build_recover_identity_input_forms(RecoverIdentityInputFormsOverrides::default()),
            )),
        },
    ));

    // Assert
    assert_eq!(
        current_refused,
        Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormNotAccepted {
                form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        )
    );
    assert_eq!(
        next_refused,
        Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormNotAccepted {
                form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            }
        )
    );
    assert_eq!(
        recover_refused,
        Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormNotAccepted {
                form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            }
        )
    );
} // refuses_pq_key_commitment_form_not_accepted_in_declared_order

/// Covers: IW-03, BRANCH-ACCEPTANCE-DID-ANCHOR-FORM-MISMATCH
/// Contract: admit_identity_stage_composition refuses a BindIdentity DidDocumentAnchor slot disagreeing with bind_params.did_anchor_form.
/// Arrange: BindIdentity plan expecting OnChainJcsDigest paired with W3cCidRfc9964AkpProfile input form.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(DidDocumentAnchorFormMismatch { expected_form: OnChainJcsDigest, actual_form: W3cCidRfc9964AkpProfile }).
#[test]
fn refuses_did_document_anchor_form_mismatch() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides {
            input_forms: Some(IdentityStageInputFormBundle::BindIdentity(
                build_bind_identity_input_forms(BindIdentityInputFormsOverrides {
                    did_anchor_form: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
                    ..Default::default()
                }),
            )),
        },
    );

    // Act
    let actual = admit_identity_stage_composition(params);

    // Assert
    assert_eq!(
        actual,
        Err(
            IdentityStageCompositionRefusal::DidDocumentAnchorFormMismatch {
                expected_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                actual_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            }
        )
    );
} // refuses_did_document_anchor_form_mismatch

/// Covers: IC-05, IW-03, BRANCH-ACCEPTANCE-DID-ANCHOR-FORM-NOT-ACCEPTED
/// Contract: admit_identity_stage_composition refuses an aligned BindIdentity DidDocumentAnchor slot absent from declaration.accepted_did_anchor_forms().
/// Arrange: declaration accepting only W3cCidRfc9964AkpProfile paired with BindIdentity expecting OnChainJcsDigest.
/// Act: invoke admit_identity_stage_composition.
/// Assert: returns Err(DidDocumentAnchorFormNotAccepted { form: OnChainJcsDigest }).
#[test]
fn refuses_did_document_anchor_form_not_accepted_by_declaration() {
    // Arrange
    let decl = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides {
            accepted_did_anchor_forms: Some(BTreeSet::from([
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            ])),
            ..Default::default()
        },
    );
    let plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides::default(),
    );
    let params = build_identity_stage_acceptance_params(
        &decl,
        &plan,
        IdentityStageAcceptanceParamsOverrides::default(),
    );

    // Act
    let actual = admit_identity_stage_composition(params);

    // Assert
    assert_eq!(
        actual,
        Err(
            IdentityStageCompositionRefusal::DidDocumentAnchorFormNotAccepted {
                form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            }
        )
    );
} // refuses_did_document_anchor_form_not_accepted_by_declaration
