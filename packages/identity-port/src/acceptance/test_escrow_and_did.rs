//! Unit tests for `CommitZeroMaintainerEscrow` and `VerifyDidAnchor` acceptance and refusal branches in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::DidDocumentAnchorFormDescriptor;

use crate::declaration::{
    DidAnchorRecordFormDescriptor, DidAnchorVerificationRequestOverrides,
    EscrowIdentityCommitmentFormDescriptor, IdentityInputSlotForms,
    IdentityMemberDeclarationConstructorParamsOverrides, IdentityOperationKind,
    IdentityOutputFormInheritance, IdentityOutputProperty, IdentityOutputSlotForms,
    IdentityPlanParamsOverrides, IdentityPortInput, IdentitySlotIdentifier, IdentitySlotRelation,
    PublisherAuthorityBindingFormDescriptor, ZeroMaintainerEscrowRequestOverrides,
    build_did_anchor_verification_request, build_identity_member_declaration,
    build_identity_plan_params, build_zero_maintainer_escrow_request,
};

use super::{
    IdentityAcceptanceDepsOverrides, IdentityAcceptanceParamsOverrides,
    IdentityAcceptancePayloadOverrides, IdentityCompositionRefusal, admit_identity_composition,
    build_identity_acceptance_deps, build_identity_acceptance_params,
    build_identity_acceptance_payload,
};

/// Covers: IC-05, PC-02, S42, BRANCH-ESCROW-COMMITMENT-RELATION-OR-FORM-REFUSAL
/// Contract: EscrowCommitment refuses declarations omitting EscrowForbidsMaintainerCommitmentAndFinderRights, unaccepted escrow forms, and unaccepted upstream attestation presences.
/// Arrange: escrow declarations omitting the mandatory PC-02 relation, excluding AppendOnlyDeadRootReplacement, and excluding SignedSourceStatement.
/// Act: invoke admit_identity_composition across all three refusal cases.
/// Assert: each call returns the exact MissingRequiredSlotRelation, UnacceptedEscrowForm, or UnacceptedUpstreamAttestationPresence error.
#[test]
fn escrow_commitment_refuses_missing_relation_and_unaccepted_forms() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let escrow_plan = build_identity_plan_params(IdentityPlanParamsOverrides {
        operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
        authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
        ..Default::default()
    });
    let missing_rel_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            required_slot_relations: Some(BTreeSet::from([
                IdentitySlotRelation::ChainFormsMatchesPrincipalWidth,
            ])),
            ..Default::default()
        });
    let restricted_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            accepted_escrow_forms: Some(BTreeSet::from([
                EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
            ])),
            accepted_upstream_attestation_presences: Some(BTreeSet::from([
                UpstreamAttestationPresence::RecordedAbsence,
            ])),
            ..Default::default()
        });

    // Act
    let err_missing_rel = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &missing_rel_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(escrow_plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::EscrowCommitment {
                escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
            }),
        }),
    );
    let err_escrow_form = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(escrow_plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::EscrowCommitment {
                escrow_form: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                upstream_attestation_presence: UpstreamAttestationPresence::RecordedAbsence,
            }),
        }),
    );
    let err_attestation = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(escrow_plan),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::EscrowCommitment {
                escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                escrow_parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
            }),
        }),
    );

    // Assert
    assert_eq!(
        err_missing_rel,
        Err(IdentityCompositionRefusal::MissingRequiredSlotRelation {
            relation: IdentitySlotRelation::EscrowForbidsMaintainerCommitmentAndFinderRights,
        })
    );
    assert_eq!(
        err_escrow_form,
        Err(IdentityCompositionRefusal::UnacceptedEscrowForm {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
        })
    );
    assert_eq!(
        err_attestation,
        Err(
            IdentityCompositionRefusal::UnacceptedUpstreamAttestationPresence {
                upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
            }
        )
    );
} // escrow_commitment_refuses_missing_relation_and_unaccepted_forms

/// Covers: IC-05, PC-02, S42, BRANCH-ESCROW-COMMITMENT-ADMITTED
/// Contract: EscrowCommitment admits every declared escrow form and upstream attestation presence on Evm and ChainPq (including receipt-time IdentityPortInput::input_slot_forms()), emitting EscrowCommitted with exactly 3 zero-maintainer inheritance pairs.
/// Arrange: full FirstFinderEscrow declaration paired with all 3 EscrowIdentityCommitmentFormDescriptor variants across both UpstreamAttestationPresence values and a receipt-projected ZeroMaintainerEscrowRequest.
/// Act: invoke admit_identity_composition across the full matrix and receipt input.
/// Assert: every call returns Ok(EscrowCommitted) carrying the input escrow_form and exact 3-entry inherited_properties with zero principal, handshake, or DID provenance.
#[test]
fn escrow_commitment_admits_all_declared_forms_with_zero_maintainer_provenance() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let escrow_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        });
    let expected_inheritance = BTreeSet::from([
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::EscrowDeployment,
            inherited_from_slot: IdentitySlotIdentifier::Deployment,
        },
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::EscrowParameterSet,
            inherited_from_slot: IdentitySlotIdentifier::EscrowParameterSet,
        },
        IdentityOutputFormInheritance {
            output_property: IdentityOutputProperty::UpstreamAttestation,
            inherited_from_slot: IdentitySlotIdentifier::UpstreamAttestation,
        },
    ]);
    let receipt_input = IdentityPortInput::CommitEscrow(build_zero_maintainer_escrow_request(
        ZeroMaintainerEscrowRequestOverrides {
            escrow_form: Some(EscrowIdentityCommitmentFormDescriptor::CoexistingEscrowDeployment),
            ..Default::default()
        },
    ));

    // Act
    let mut matrix_outcomes = Vec::new();
    for &chain_forms in &SuiteChainFormsIdentifier::ALL {
        let plan_params = build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            chain_forms: Some(chain_forms),
            ..Default::default()
        });
        for &escrow_form in &EscrowIdentityCommitmentFormDescriptor::ALL {
            for &upstream_attestation_presence in &UpstreamAttestationPresence::ALL {
                let out = admit_identity_composition(
                    &deps,
                    build_identity_acceptance_params(
                        &escrow_decl,
                        IdentityAcceptanceParamsOverrides {
                            plan_params: Some(plan_params),
                        },
                    ),
                    build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
                        input_slot_forms: Some(IdentityInputSlotForms::EscrowCommitment {
                            escrow_form,
                            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            escrow_parameter_set_form:
                                ParameterSetDigestFormDescriptor::CanonicalBytes64,
                            upstream_attestation_presence,
                        }),
                    }),
                );
                matrix_outcomes.push((
                    "BRANCH-ESCROW-COMMITMENT-ADMITTED",
                    chain_forms,
                    escrow_form,
                    upstream_attestation_presence,
                    out,
                ));
            }
        }
    }
    let receipt_out = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &escrow_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    operation: Some(IdentityOperationKind::CommitZeroMaintainerEscrow),
                    authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
                    ..Default::default()
                })),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(receipt_input.input_slot_forms()),
        }),
    );

    // Assert
    for (branch_tag, chain_forms, escrow_form, upstream_attestation_presence, out) in
        matrix_outcomes
    {
        assert_eq!(
            out,
            Ok(IdentityOutputSlotForms::EscrowCommitted {
                escrow_form,
                inherited_properties: expected_inheritance.clone(),
            }),
            "case {chain_forms:?} {escrow_form:?} {upstream_attestation_presence:?} ({branch_tag})"
        );
    }
    assert_eq!(
        receipt_out,
        Ok(IdentityOutputSlotForms::EscrowCommitted {
            escrow_form: EscrowIdentityCommitmentFormDescriptor::CoexistingEscrowDeployment,
            inherited_properties: expected_inheritance,
        })
    );
} // escrow_commitment_admits_all_declared_forms_with_zero_maintainer_provenance

/// Covers: IC-05, IW-03, S42, BRANCH-DID-VERIFICATION-RELATION-OR-FORM-REFUSAL
/// Contract: DidVerification refuses missing ChainFormsMatchesPrincipalWidth or DidProfileForbidsPrivateKeyAndMixedMethods, record-to-chain mismatches, unaccepted embedded DID anchor forms, unaccepted expected principal forms, and expected principal-width mismatches.
/// Arrange: declarations and DidVerification input slot-form bundles exercising all six refusal paths.
/// Act: invoke admit_identity_composition across all six cases.
/// Assert: each call returns the exact expected IdentityCompositionRefusal variant.
#[test]
fn did_verification_refuses_missing_relations_and_every_form_mismatch() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let plan = build_identity_plan_params(IdentityPlanParamsOverrides {
        operation: Some(IdentityOperationKind::VerifyDidAnchor),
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
            ..Default::default()
        });
    let valid_input = IdentityInputSlotForms::DidVerification {
        did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
        expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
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
            input_slot_forms: Some(IdentityInputSlotForms::DidVerification {
                did_record_form: DidAnchorRecordFormDescriptor::BaseEvmMultikey,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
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
            input_slot_forms: Some(IdentityInputSlotForms::DidVerification {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqMultikey,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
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
            input_slot_forms: Some(IdentityInputSlotForms::DidVerification {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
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
            input_slot_forms: Some(IdentityInputSlotForms::DidVerification {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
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
            did_record_form: DidAnchorRecordFormDescriptor::BaseEvmMultikey,
        })
    );
    assert_eq!(
        err_did_anchor,
        Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm {
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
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
} // did_verification_refuses_missing_relations_and_every_form_mismatch

/// Covers: IC-05, IW-03, S42, BRANCH-DID-VERIFICATION-ADMITTED
/// Contract: DidVerification admits all 6 DidAnchorRecordFormDescriptor variants (including receipt-time IdentityPortInput::input_slot_forms()), emitting DidVerified with the exact 2 deterministic inheritance pairs.
/// Arrange: full publisher declaration iterated over all 6 DidAnchorRecordFormDescriptor variants plus a receipt-projected DidAnchorVerificationRequest.
/// Act: invoke admit_identity_composition across all 6 variants and the receipt input.
/// Assert: every call returns Ok(DidVerified) preserving did_record_form and exact 2-entry inherited_properties.
#[test]
fn did_verification_admits_all_six_did_record_forms_and_receipt_projection() {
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
    ]);
    let receipt_input = IdentityPortInput::VerifyDid(build_did_anchor_verification_request(
        DidAnchorVerificationRequestOverrides::default(),
    ));

    // Act
    let mut matrix_outcomes = Vec::with_capacity(DidAnchorRecordFormDescriptor::ALL.len());
    for &did_record_form in &DidAnchorRecordFormDescriptor::ALL {
        let plan_params = build_identity_plan_params(IdentityPlanParamsOverrides {
            operation: Some(IdentityOperationKind::VerifyDidAnchor),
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
                input_slot_forms: Some(IdentityInputSlotForms::DidVerification {
                    did_record_form,
                    expected_principal_form: did_record_form.principal_form(),
                }),
            }),
        );
        matrix_outcomes.push(("BRANCH-DID-VERIFICATION-ADMITTED", did_record_form, out));
    }
    let receipt_out = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    operation: Some(IdentityOperationKind::VerifyDidAnchor),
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
            Ok(IdentityOutputSlotForms::DidVerified {
                did_record_form,
                inherited_properties: expected_inheritance.clone(),
            }),
            "case {did_record_form:?} ({branch_tag})"
        );
    }
    assert_eq!(
        receipt_out,
        Ok(IdentityOutputSlotForms::DidVerified {
            did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
            inherited_properties: expected_inheritance,
        })
    );
} // did_verification_admits_all_six_did_record_forms_and_receipt_projection
