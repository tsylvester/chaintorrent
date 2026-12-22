//! Unit tests for `IdentityOperationKind::ConstructDidAnchor` / `IdentityInputSlotForms::DidConstruction` acceptance and refusal branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    DidAnchorConstructionRequestOverrides, DidAnchorRecordFormDescriptor, IdentityInputSlotForms,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentityOutputFormInheritance, IdentityOutputProperty, IdentityOutputSlotForms,
    IdentityPlanParamsOverrides, IdentityPortInput, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor, build_did_anchor_construction_request,
    build_identity_member_declaration, build_identity_plan_params,
};

use super::{
    IdentityAcceptanceDepsOverrides, IdentityAcceptanceParamsOverrides,
    IdentityAcceptancePayloadOverrides, IdentityCompositionRefusal, admit_identity_composition,
    build_identity_acceptance_deps, build_identity_acceptance_params,
    build_identity_acceptance_payload,
};

/// Covers: IC-05, IW-01, IW-03, S42, BRANCH-DID-CONSTRUCTION-RELATION-OR-FORM-REFUSAL
/// Contract: DidConstruction refuses missing ChainFormsMatchesPrincipalWidth or DidProfileForbidsPrivateKeyAndMixedMethods, record-to-chain/anchor mismatches, principal-width mismatches, and unaccepted DID, PQ-anchor, or envelope-key forms.
/// Arrange: declarations and input slot-form bundles exercising every single refusal path of DidConstruction.
/// Act: invoke admit_identity_composition on all nine refusal cases.
/// Assert: each invocation returns the exact expected IdentityCompositionRefusal variant.
#[test]
fn did_construction_refuses_missing_relations_and_every_form_mismatch() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let plan = build_identity_plan_params(IdentityPlanParamsOverrides {
        operation: Some(IdentityOperationKind::ConstructDidAnchor),
        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
        ..Default::default()
    });
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let missing_chain_rel =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::from([
                IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
            ])),
            ..Default::default()
        });
    let missing_did_rel =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(BTreeSet::from([
                IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
            ])),
            ..Default::default()
        });
    let restricted_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_principal_forms: Some(BTreeSet::from([
                PrincipalIdFormDescriptor::ProtocolBytes64,
            ])),
            accepted_publisher_binding_forms: Some(BTreeSet::from([
                PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            ])),
            accepted_did_anchor_forms: Some(BTreeSet::from([
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            ])),
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ])),
            ..Default::default()
        });
    let valid_input = IdentityInputSlotForms::DidConstruction {
        did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
    };

    // Act
    let err_chain_rel = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_chain_rel,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(valid_input),
        }),
    );
    let err_did_rel = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_did_rel,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(valid_input),
        }),
    );
    let err_record_chain = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::BaseEvmRfc9964Akp,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }),
        }),
    );
    let err_record_anchor = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }),
        }),
    );
    let err_unaccepted_principal = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }),
        }),
    );
    let err_principal_chain = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }),
        }),
    );
    let err_did_anchor = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqMultikey,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }),
        }),
    );
    let err_pq_anchor = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            }),
        }),
    );
    let err_envelope_key = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                envelope_public_key_form:
                    EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            }),
        }),
    );

    // Assert
    assert_eq!(
        err_chain_rel,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
        })
    );
    assert_eq!(
        err_did_rel,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::DidProfileForbidsPrivateKeyAndMixedMethods,
        })
    );
    assert_eq!(
        err_record_chain,
        Err(IdentityCompositionRefusal::DidRecordFormChainMismatch {
            expected_chain: SuiteChainFormsIdentifier::ChainPq,
            did_record_form: DidAnchorRecordFormDescriptor::BaseEvmRfc9964Akp,
        })
    );
    assert_eq!(
        err_record_anchor,
        Err(IdentityCompositionRefusal::DidRecordAnchorFormMismatch {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            actual_did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        })
    );
    assert_eq!(
        err_unaccepted_principal,
        Err(IdentityCompositionRefusal::UnacceptedPrincipalForm {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        err_principal_chain,
        Err(IdentityCompositionRefusal::PrincipalFormChainMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        err_did_anchor,
        Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm {
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        })
    );
    assert_eq!(
        err_pq_anchor,
        Err(IdentityCompositionRefusal::UnacceptedPqAnchorForm {
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        err_envelope_key,
        Err(
            IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm {
                envelope_public_key_form:
                    EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            }
        )
    );
} // did_construction_refuses_missing_relations_and_every_form_mismatch

/// Covers: IC-05, IW-01, IW-03, S42, BRANCH-DID-CONSTRUCTION-ADMITTED
/// Contract: DidConstruction admits all 6 DidAnchorRecordFormDescriptor variants (including receipt-time IdentityPortInput::input_slot_forms()), emitting DidConstructed with the exact 4 deterministic inheritance pairs.
/// Arrange: full publisher declaration iterated over all 6 DidAnchorRecordFormDescriptor variants plus a receipt-projected DidAnchorConstructionRequest.
/// Act: invoke admit_identity_composition for each variant and the receipt input.
/// Assert: every call returns Ok(DidConstructed) preserving did_record_form and exact 4-entry inherited_properties.
#[test]
fn did_construction_admits_all_six_did_record_forms_and_receipt_projection() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let expected_inheritance = BTreeSet::from([
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::BoundPrincipal,
            inherited_from_slot: IdentitySlotIdentifier::Principal,
        },
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::DidProfile,
            inherited_from_slot: IdentitySlotIdentifier::DidDocument,
        },
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::PostQuantumAnchor,
            inherited_from_slot: IdentitySlotIdentifier::PostQuantumAnchor,
        },
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::RecipientEnvelope,
            inherited_from_slot: IdentitySlotIdentifier::EnvelopePublicKey,
        },
    ]);
    let receipt_input = IdentityPortInput::ConstructDid(build_did_anchor_construction_request(
        DidAnchorConstructionRequestOverrides::default(),
    ));

    // Act
    let mut matrix_outcomes = Vec::with_capacity(DidAnchorRecordFormDescriptor::ALL.len());
    for &did_record_form in &DidAnchorRecordFormDescriptor::ALL {
        let plan_params = build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::ConstructDidAnchor),
            chain_forms: Some(did_record_form.chain_forms()),
            ..Default::default()
        });
        let out = admit_identity_composition(
            &deps,
            build_identity_acceptance_params(
                &full_decl,
                IdentityAcceptanceParamsOverrides {
                    plan_params: Some(plan_params),
                },
            ),
            build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
                input_slot_forms: Some(IdentityInputSlotForms::DidConstruction {
                    did_record_form,
                    principal_form: did_record_form.principal_form(),
                    did_anchor_form: did_record_form.did_document_anchor_form(),
                    pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                    envelope_public_key_form:
                        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                }),
            }),
        );
        matrix_outcomes.push(("BRANCH-DID-CONSTRUCTION-ADMITTED", did_record_form, out));
    }
    let receipt_out = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    operation: Some(IdentityOperationKind::ConstructDidAnchor),
                    ..Default::default()
                })),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(receipt_input.input_slot_forms()),
        }),
    );

    // Assert
    for (branch_tag, did_record_form, out) in matrix_outcomes {
        assert_eq!(
            out,
            Ok(IdentityOutputSlotForms::DidConstructed {
                did_record_form,
                inherited_properties: expected_inheritance.clone(),
            }),
            "case {did_record_form:?} ({branch_tag})"
        );
    }
    assert_eq!(
        receipt_out,
        Ok(IdentityOutputSlotForms::DidConstructed {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            inherited_properties: expected_inheritance,
        })
    );
} // did_construction_admits_all_six_did_record_forms_and_receipt_projection
