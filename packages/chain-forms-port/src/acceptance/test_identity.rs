//! Unit tests proving pre-operation declaration, plan-parameter, and selected-member validation plus `DerivePrincipal` acceptance (`BRANCH-ACCEPT-INVALID-DECLARATION`, `BRANCH-ACCEPT-INVALID-PLAN-PARAMS`, `BRANCH-ACCEPT-SELECTED-MEMBER-DISAGREEMENT`, `BRANCH-ACCEPT-IDENTITY-*`).

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ChainFormsDeclarationError, ChainFormsDeclarationOverrides, ChainFormsIdentifier,
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainFormsPlanParamsOverrides, ChainIdentityFormDescriptor, ChainIdentityInputForms,
    ChainWordLayout, EvmIdentityInputFormsOverrides, PQ_CHAIN_FORMS_DECLARATION,
    PqIdentityInputFormsOverrides, build_chain_forms_declaration, build_chain_forms_plan_params,
    build_evm_identity_input_forms, build_pq_identity_input_forms,
};

use super::{
    ChainFormsAcceptanceDepsOverrides, ChainFormsAcceptanceParamsOverrides,
    ChainFormsAcceptancePayloadOverrides, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection, accept_chain_forms, build_chain_forms_acceptance_deps,
    build_chain_forms_acceptance_params, build_chain_forms_acceptance_payload,
};

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-INVALID-DECLARATION, BRANCH-ACCEPT-INVALID-PLAN-PARAMS, BRANCH-ACCEPT-SELECTED-MEMBER-DISAGREEMENT
/// Contract: accept_chain_forms refuses tampered member declarations, internally inconsistent plan parameters, and mismatched declaration versus expected_chain_forms members ahead of slot evaluation.
/// Arrange: tampered Evm declaration, inconsistent Evm plan parameters with PqWords512, and canonical Evm declaration paired with canonical Pq plan parameters.
/// Act: invoke accept_chain_forms on each of the three params configurations.
/// Assert: returns InvalidDeclaration and InvalidPlanParams with Error::source() downcasting to InconsistentDeclaration and InconsistentPlanParams, and SelectedMemberDisagreement for cross-member wiring.
#[test]
fn accept_chain_forms_refuses_invalid_declaration_invalid_plan_params_and_member_disagreement() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let payload =
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides::default());
    let tampered_decl_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            declaration: Some(build_chain_forms_declaration(
                ChainFormsDeclarationOverrides {
                    identifier: Some(ChainFormsIdentifier::Evm),
                    word_layout: Some(ChainWordLayout::PqWords512),
                    ..ChainFormsDeclarationOverrides::default()
                },
            )),
            ..ChainFormsAcceptanceParamsOverrides::default()
        });
    let invalid_plan_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            plan_params: Some(build_chain_forms_plan_params(
                ChainFormsPlanParamsOverrides {
                    expected_chain_forms: Some(ChainFormsIdentifier::Evm),
                    expected_word_layout: Some(ChainWordLayout::PqWords512),
                    ..ChainFormsPlanParamsOverrides::default()
                },
            )),
            ..ChainFormsAcceptanceParamsOverrides::default()
        });
    let cross_member_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            declaration: Some(build_chain_forms_declaration(
                ChainFormsDeclarationOverrides::default(),
            )),
            plan_params: Some(build_chain_forms_plan_params(
                ChainFormsPlanParamsOverrides {
                    expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                    ..ChainFormsPlanParamsOverrides::default()
                },
            )),
        });

    // Act
    let decl_err = accept_chain_forms(&deps, tampered_decl_params, payload)
        .expect_err("tampered declaration must be refused");
    let plan_err = accept_chain_forms(&deps, invalid_plan_params, payload)
        .expect_err("inconsistent plan params must be refused");
    let cross_err = accept_chain_forms(&deps, cross_member_params, payload);

    // Assert
    let expected_decl_source = ChainFormsDeclarationError::InconsistentDeclaration {
        identifier: ChainFormsIdentifier::Evm,
    };
    assert_eq!(
        decl_err,
        ChainFormsCompositionRefusal::InvalidDeclaration {
            slot: ChainFormsAcceptanceSlot::MemberDeclaration,
            source: expected_decl_source.clone(),
        }
    );
    assert_eq!(
        decl_err
            .source()
            .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&expected_decl_source)
    );

    let expected_plan_source = ChainFormsDeclarationError::InconsistentPlanParams {
        identifier: ChainFormsIdentifier::Evm,
    };
    assert_eq!(
        plan_err,
        ChainFormsCompositionRefusal::InvalidPlanParams {
            slot: ChainFormsAcceptanceSlot::StagePlanParams,
            source: expected_plan_source.clone(),
        }
    );
    assert_eq!(
        plan_err
            .source()
            .and_then(|src| src.downcast_ref::<ChainFormsDeclarationError>()),
        Some(&expected_plan_source)
    );

    assert_eq!(
        cross_err,
        Err(ChainFormsCompositionRefusal::SelectedMemberDisagreement {
            declared_member: ChainFormsIdentifier::Evm,
            expected_member: ChainFormsIdentifier::Pq,
        })
    );
} // accept_chain_forms_refuses_invalid_declaration_invalid_plan_params_and_member_disagreement

/// Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-IDENTITY-UNEXPECTED-SINGLE-USE-WRAPPER, BRANCH-ACCEPT-IDENTITY-LAYOUT-OR-WIDTH-CONFLICT, BRANCH-ACCEPT-IDENTITY-ANCHOR-OR-DID-REFUSAL, BRANCH-ACCEPT-IDENTITY-VALID
/// Contract: DerivePrincipal refuses ReceiptWrapper custody, word-layout and principal-width conflicts, AnySchemeSigner or PostQuantumOnly LaunchStageHandshake commitments, non-initial PQ anchors, and non-on-chain DID anchors, while admitting valid Evm (20B/256-bit) and Pq (64B/512-bit) inputs.
/// Arrange: Evm DualStage, Evm PostQuantumOnly, and Pq params paired with DerivePrincipal payloads varying single_use_inspection, word_layout, identity variant, handshake_commitment_form, pq_anchor_form, and did_anchor_form.
/// Act: invoke accept_chain_forms across every refusal and valid DerivePrincipal case.
/// Assert: returns UnexpectedSingleUseWrapper, WordLayoutConflict, PrincipalWidthConflict, InadmissibleHandshakeCommitmentForm, InadmissiblePqAnchorForm, and UnsupportedDidAnchorForm on refusals, and Ok(DerivedPrincipal) on valid Evm and Pq cases.
#[test]
fn accept_chain_forms_validates_and_refuses_derive_principal_slots() {
    // Arrange
    let deps = build_chain_forms_acceptance_deps(ChainFormsAcceptanceDepsOverrides);
    let evm_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides::default());
    let evm_pq_only_params =
        build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
            plan_params: Some(build_chain_forms_plan_params(
                ChainFormsPlanParamsOverrides {
                    expected_chain_forms: Some(ChainFormsIdentifier::Evm),
                    release_compatibility_form: Some(
                        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    ),
                    ..ChainFormsPlanParamsOverrides::default()
                },
            )),
            ..ChainFormsAcceptanceParamsOverrides::default()
        });
    let pq_params = build_chain_forms_acceptance_params(ChainFormsAcceptanceParamsOverrides {
        declaration: Some(PQ_CHAIN_FORMS_DECLARATION),
        ..ChainFormsAcceptanceParamsOverrides::default()
    });

    // Act
    let wrapper_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            single_use_inspection: Some(ChainFormsSingleUseInspection::ReceiptWrapper(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: 65,
                },
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let layout_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        word_layout: Some(ChainWordLayout::PqWords512),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let width_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        word_layout: Some(ChainWordLayout::PqWords512),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let any_signer_err = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        handshake_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let launch_under_pq_only_err = accept_chain_forms(
        &deps,
        evm_pq_only_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        handshake_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let anchor_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::PqBytes64Native(build_pq_identity_input_forms(
                    PqIdentityInputFormsOverrides {
                        pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                        ..PqIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let did_err = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::PqBytes64Native(build_pq_identity_input_forms(
                    PqIdentityInputFormsOverrides {
                        did_anchor_form: Some(
                            DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                        ),
                        ..PqIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let valid_evm = accept_chain_forms(
        &deps,
        evm_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
                    EvmIdentityInputFormsOverrides {
                        handshake_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                        ..EvmIdentityInputFormsOverrides::default()
                    },
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );
    let valid_pq = accept_chain_forms(
        &deps,
        pq_params,
        build_chain_forms_acceptance_payload(ChainFormsAcceptancePayloadOverrides {
            input_forms: Some(ChainFormsOperationInputForms::DerivePrincipal(
                ChainIdentityInputForms::PqBytes64Native(build_pq_identity_input_forms(
                    PqIdentityInputFormsOverrides::default(),
                )),
            )),
            ..ChainFormsAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        wrapper_err,
        Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper {
            operation: ChainFormsOperationKind::DerivePrincipal,
            slot: ChainFormsAcceptanceSlot::SingleUseCustody,
        })
    );
    assert_eq!(
        layout_err,
        Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::IdentityDerivation,
            expected_layout: ChainWordLayout::EvmWords256,
            actual_layout: ChainWordLayout::PqWords512,
        })
    );
    assert_eq!(
        width_err,
        Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::IdentityDerivation,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        any_signer_err,
        Err(
            ChainFormsCompositionRefusal::InadmissibleHandshakeCommitmentForm {
                slot: ChainFormsAcceptanceSlot::HandshakeCommitment,
                release_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            }
        )
    );
    assert_eq!(
        launch_under_pq_only_err,
        Err(
            ChainFormsCompositionRefusal::InadmissibleHandshakeCommitmentForm {
                slot: ChainFormsAcceptanceSlot::HandshakeCommitment,
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
    assert_eq!(
        anchor_err,
        Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm {
            slot: ChainFormsAcceptanceSlot::PostQuantumAnchor,
            expected_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        did_err,
        Err(ChainFormsCompositionRefusal::UnsupportedDidAnchorForm {
            identity_form: ChainIdentityFormDescriptor::PqBytes64Native,
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        })
    );
    assert_eq!(
        valid_evm,
        Ok(ChainFormsOperationOutputForms::DerivedPrincipal {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            word_layout: ChainWordLayout::EvmWords256,
        })
    );
    assert_eq!(
        valid_pq,
        Ok(ChainFormsOperationOutputForms::DerivedPrincipal {
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            word_layout: ChainWordLayout::PqWords512,
        })
    );
} // accept_chain_forms_validates_and_refuses_derive_principal_slots
