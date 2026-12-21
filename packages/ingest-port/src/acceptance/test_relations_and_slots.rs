//! Unit tests for declaration relation/inner-selection/inheritance checks and operation-slot/input-arm gating in [`super`].

use std::collections::BTreeSet;

use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
    IngestCrossSlotRelation, IngestIdentifier, IngestInheritedProperty, IngestInnerSelection,
    IngestInputFormBundleOverrides, IngestInputSlot,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind,
    IngestOutputInheritance, IngestOutputInheritanceOverrides, IngestOutputSlot,
    IngestStagePlanParamsOverrides, ReleaseAttestationFormDescriptor, TarballMutabilityPosture,
    UpstreamTarballFormDescriptor, UpstreamTarballSizeCeilingConstructorParamsOverrides,
    build_ingest_input_form_bundle, build_ingest_member_declaration,
    build_ingest_output_inheritance, build_ingest_stage_plan_params,
    build_upstream_tarball_size_ceiling,
};

use super::{
    IngestAcceptanceDepsOverrides, IngestAcceptanceInputForms, IngestAcceptanceParamsOverrides,
    IngestAcceptancePayloadOverrides, IngestCompositionRefusal, IngestReceivedSlotForm,
    admit_ingest_composition, build_ingest_acceptance_deps, build_ingest_acceptance_params,
    build_ingest_acceptance_payload,
};

/// Covers: IC-05, FF-01, PC-02, BRANCH-DECLARATION-RELATIONS-INHERITANCES-OR-INNER-SELECTIONS-REFUSAL
/// Contract: omitting any operation-required cross-slot relation or inner family selection returns MissingRequiredCrossSlotRelation or MissingRequiredInnerSelection, while BindEscrowProvenance requires zero inner families.
/// Arrange: declarations omitting one required relation per operation and omitting Hashing or Signature, plus a BindEscrowProvenance declaration with empty fixed_inner_selections.
/// Act: invoke admit_ingest_composition across all five configurations.
/// Assert: missing relations and inner selections return exact refusals while BindEscrowProvenance with empty fixed_inner_selections succeeds.
#[test]
fn declaration_checks_enforce_operation_relations_and_inner_selections() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides::default());

    let missing_tls_relation_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                IngestCrossSlotRelation::SourceAndNamespaceAlignment,
                IngestCrossSlotRelation::PlaintextCtMerkle512CommitmentAlignment,
            ])),
            ..Default::default()
        });
    let missing_binding_relation_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                IngestCrossSlotRelation::SourceAndNamespaceAlignment,
                IngestCrossSlotRelation::AttestationSchemePolicyAlignment,
                IngestCrossSlotRelation::PlaintextCtMerkle512CommitmentAlignment,
            ])),
            ..Default::default()
        });
    let missing_escrow_posture_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                IngestCrossSlotRelation::SourceAndNamespaceAlignment,
                IngestCrossSlotRelation::AttestationSchemePolicyAlignment,
                IngestCrossSlotRelation::PlaintextCtMerkle512CommitmentAlignment,
                IngestCrossSlotRelation::TarballDigestToAttestationBinding,
                IngestCrossSlotRelation::CanonicalDeploymentAndParameterSetForms,
            ])),
            ..Default::default()
        });
    let missing_hashing_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            fixed_inner_selections: Some(BTreeSet::from([IngestInnerSelection::Signature])),
            ..Default::default()
        });
    let missing_signature_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            fixed_inner_selections: Some(BTreeSet::from([IngestInnerSelection::Hashing])),
            ..Default::default()
        });
    let empty_inner_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            fixed_inner_selections: Some(BTreeSet::new()),
            ..Default::default()
        });

    // Act
    let res_fetch_rel = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(missing_tls_relation_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_attest_rel = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(missing_binding_relation_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_escrow_rel = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(missing_escrow_posture_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_fetch_inner = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(missing_hashing_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_attest_inner = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(missing_signature_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
                    ..Default::default()
                },
            )),
        }),
        payload.clone(),
    );
    let res_escrow_empty_inner = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(empty_inner_decl),
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
                    ..Default::default()
                },
            )),
        }),
        payload,
    );

    // Assert
    assert_eq!(
        res_fetch_rel,
        Err(IngestCompositionRefusal::MissingRequiredCrossSlotRelation {
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            missing_relation: IngestCrossSlotRelation::WebPkiZeroRttRejectingTlsBinding,
        })
    );
    assert_eq!(
        res_attest_rel,
        Err(IngestCompositionRefusal::MissingRequiredCrossSlotRelation {
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
            missing_relation: IngestCrossSlotRelation::TarballDigestToAttestationBinding,
        })
    );
    assert_eq!(
        res_escrow_rel,
        Err(IngestCompositionRefusal::MissingRequiredCrossSlotRelation {
            operation_kind: IngestOperationKind::BindEscrowProvenance,
            missing_relation: IngestCrossSlotRelation::ZeroMaintainerCommitmentEscrowPosture,
        })
    );
    assert_eq!(
        res_fetch_inner,
        Err(IngestCompositionRefusal::MissingRequiredInnerSelection {
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            missing_selection: IngestInnerSelection::Hashing,
        })
    );
    assert_eq!(
        res_attest_inner,
        Err(IngestCompositionRefusal::MissingRequiredInnerSelection {
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
            missing_selection: IngestInnerSelection::Signature,
        })
    );
    assert!(res_escrow_empty_inner.is_ok());
} // declaration_checks_enforce_operation_relations_and_inner_selections

/// Covers: IC-05, FF-01, PC-02, BRANCH-DECLARATION-RELATIONS-INHERITANCES-OR-INNER-SELECTIONS-REFUSAL
/// Contract: output_inheritances must cover the active output slot and carry only valid (source_input_slot, property, output_slot) pairings.
/// Arrange: declarations omitting VerifiedUpstreamTarball coverage, containing invalid pairings across each property category, and containing valid multi-slot inheritances (SourceIdentifier, Namespace, CommitmentScheme across VerifiedUpstreamTarball).
/// Act: invoke admit_ingest_composition across invalid and valid inheritance sets.
/// Assert: missing coverage and invalid pairings return exact InvalidOutputInheritance while valid pairings succeed.
#[test]
fn declaration_checks_enforce_output_inheritance_coverage_and_compatibility() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides::default());

    let missing_active_slot_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(BTreeSet::from([build_ingest_output_inheritance(
                IngestOutputInheritanceOverrides {
                    output_slot: Some(IngestOutputSlot::ValidatedReleaseAttestation),
                    property: Some(IngestInheritedProperty::AttestationSchemePolicy),
                    source_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
                },
            )])),
            ..Default::default()
        });

    let invalid_inheritances = [
        build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
            source_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
            ..Default::default()
        }),
        build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
            output_slot: Some(IngestOutputSlot::ValidatedReleaseAttestation),
            property: Some(IngestInheritedProperty::TlsTransportProfile),
            ..Default::default()
        }),
        build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
            property: Some(IngestInheritedProperty::AttestationSchemePolicy),
            source_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
            ..Default::default()
        }),
        build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
            property: Some(IngestInheritedProperty::CommitmentScheme),
            ..Default::default()
        }),
        build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
            output_slot: Some(IngestOutputSlot::ValidatedReleaseAttestation),
            property: Some(IngestInheritedProperty::DeploymentIdForm),
            source_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
        }),
    ];

    // Act
    let res_missing_slot = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(missing_active_slot_decl),
            ..Default::default()
        }),
        payload.clone(),
    );

    // Assert
    assert_eq!(
        res_missing_slot,
        Err(IngestCompositionRefusal::InvalidOutputInheritance {
            inheritance: IngestOutputInheritance {
                output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
                property: IngestInheritedProperty::SourceIdentifier,
                source_input_slot: IngestInputSlot::TarballFetchRequest,
            },
        })
    );

    for bad in invalid_inheritances {
        let bad_decl =
            build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
                output_inheritances: Some(BTreeSet::from([
                    build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                        property: Some(IngestInheritedProperty::SourceIdentifier),
                        ..Default::default()
                    }),
                    bad,
                ])),
                ..Default::default()
            });

        // Act
        let result = admit_ingest_composition(
            &deps,
            build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
                declaration: Some(bad_decl),
                ..Default::default()
            }),
            payload.clone(),
        );

        // Assert
        assert_eq!(
            result,
            Err(IngestCompositionRefusal::InvalidOutputInheritance { inheritance: bad })
        );
    }

    // Arrange (valid comprehensive inheritances)
    let valid_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            output_inheritances: Some(BTreeSet::from([
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    property: Some(IngestInheritedProperty::SourceIdentifier),
                    source_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
                    ..Default::default()
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    property: Some(IngestInheritedProperty::Namespace),
                    source_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
                    ..Default::default()
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    property: Some(IngestInheritedProperty::CommitmentScheme),
                    source_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
                    ..Default::default()
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    property: Some(IngestInheritedProperty::DeadlineBudget),
                    ..Default::default()
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    property: Some(IngestInheritedProperty::MutabilityPosture),
                    ..Default::default()
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    property: Some(IngestInheritedProperty::TlsTransportProfile),
                    ..Default::default()
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    output_slot: Some(IngestOutputSlot::EscrowProvenanceRecord),
                    property: Some(IngestInheritedProperty::DeploymentIdForm),
                    source_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    output_slot: Some(IngestOutputSlot::EscrowProvenanceRecord),
                    property: Some(IngestInheritedProperty::ParameterSetForm),
                    source_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
                }),
            ])),
            ..Default::default()
        });

    // Act
    let valid_res = admit_ingest_composition(
        &deps,
        build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            declaration: Some(valid_decl),
            ..Default::default()
        }),
        payload,
    );

    // Assert
    assert!(valid_res.is_ok());
} // declaration_checks_enforce_output_inheritance_coverage_and_compatibility

/// Covers: IC-05, FF-01, PC-02, BRANCH-OPERATION-SLOT-OR-INPUT-FORM-ARM-REFUSAL
/// Contract: ActiveSlot routing mismatches return OperationSlotMismatch and output-side form descriptors on input slots (FullBundle or ActiveSlot) return UnexpectedOutputFormOnInputSlot.
/// Arrange: ActiveSlot payloads with mismatched operation_kind across all three operations, plus output-arm forms on all three slots in both FullBundle and ActiveSlot.
/// Act: invoke admit_ingest_composition on each invalid routing or output-arm case.
/// Assert: each invocation returns the exact OperationSlotMismatch or UnexpectedOutputFormOnInputSlot refusal.
#[test]
fn operation_slot_mismatch_and_output_arm_on_input_slot_are_refused() {
    // Arrange
    let deps = build_ingest_acceptance_deps(IngestAcceptanceDepsOverrides::default());
    let bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());

    let mismatch_cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestInputSlot::TarballFetchRequest,
            IngestReceivedSlotForm::AttestationQuery(bundle.attestation_query),
            IngestInputSlot::AttestationVerificationQuery,
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestInputSlot::AttestationVerificationQuery,
            IngestReceivedSlotForm::EscrowBinding(bundle.escrow_binding),
            IngestInputSlot::EscrowProvenanceBindingInput,
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestInputSlot::EscrowProvenanceBindingInput,
            IngestReceivedSlotForm::TarballFetch(bundle.tarball_fetch),
            IngestInputSlot::TarballFetchRequest,
        ),
    ];

    for (operation_kind, expected_slot, received, received_slot) in mismatch_cases {
        let params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(operation_kind),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::ActiveSlot(received)),
            ..Default::default()
        });

        // Act
        let result = admit_ingest_composition(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(IngestCompositionRefusal::OperationSlotMismatch {
                operation_kind,
                expected_slot,
                received_slot,
            })
        );
    }

    // Arrange (output-side arms on input slots)
    let verified_tarball = UpstreamTarballFormDescriptor::VerifiedTarball {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        tarball_ceiling: build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
        ),
        mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let validated_attestation = ReleaseAttestationFormDescriptor::ValidatedAttestation {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let escrow_record = EscrowProvenanceFormDescriptor::EscrowRecord {
        source_id: IngestIdentifier::Npm,
        namespace: PackageNamespaceIdentifier::Npm,
        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
    };

    let full_cases = [
        (
            build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                tarball_fetch: Some(verified_tarball),
                ..Default::default()
            }),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                attestation_query: Some(validated_attestation),
                ..Default::default()
            }),
            IngestInputSlot::AttestationVerificationQuery,
        ),
        (
            build_ingest_input_form_bundle(IngestInputFormBundleOverrides {
                escrow_binding: Some(escrow_record),
                ..Default::default()
            }),
            IngestInputSlot::EscrowProvenanceBindingInput,
        ),
    ];

    let default_params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides::default());
    for (bad_bundle, expected_slot) in full_cases {
        let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::FullBundle(bad_bundle)),
            ..Default::default()
        });

        // Act
        let result = admit_ingest_composition(&deps, default_params.clone(), payload);

        // Assert
        assert_eq!(
            result,
            Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                slot: expected_slot,
            })
        );
    }

    let active_output_cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestReceivedSlotForm::TarballFetch(verified_tarball),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestReceivedSlotForm::AttestationQuery(validated_attestation),
            IngestInputSlot::AttestationVerificationQuery,
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestReceivedSlotForm::EscrowBinding(escrow_record),
            IngestInputSlot::EscrowProvenanceBindingInput,
        ),
    ];
    for (operation_kind, received, expected_slot) in active_output_cases {
        let params = build_ingest_acceptance_params(IngestAcceptanceParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(operation_kind),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_ingest_acceptance_payload(IngestAcceptancePayloadOverrides {
            input_forms: Some(IngestAcceptanceInputForms::ActiveSlot(received)),
            ..Default::default()
        });

        // Act
        let result = admit_ingest_composition(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                slot: expected_slot,
            })
        );
    }
} // operation_slot_mismatch_and_output_arm_on_input_slot_are_refused
