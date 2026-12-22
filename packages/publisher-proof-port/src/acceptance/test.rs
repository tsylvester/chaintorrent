//! Unit tests for admitted provenance and maintainer-OAuth compositions, canonical form-bundle ordering, and `test-support` builders/mock in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, PackageProvenanceAvailability,
    PublisherProofCrashRepetitionPolicy, PublisherProofEvidenceFormDescriptor,
    PublisherProofFieldInheritance, PublisherProofFinalityMode, PublisherProofIdentifier,
    PublisherProofInheritedField, PublisherProofInputSlot,
    PublisherProofMemberDeclarationConstructorParamsOverrides,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
    build_publisher_proof_member_declaration, build_publisher_proof_plan_params,
};

use super::{
    AdmitPublisherProofCompositionFn, PublisherProofAcceptanceDepsOverrides,
    PublisherProofAcceptanceParamsOverrides, PublisherProofAcceptancePayload,
    PublisherProofAcceptancePayloadOverrides, PublisherProofAcceptedForms,
    PublisherProofAcceptedFormsOverrides, admit_publisher_proof_composition,
    build_publisher_proof_acceptance_deps, build_publisher_proof_acceptance_params,
    build_publisher_proof_acceptance_payload, build_publisher_proof_accepted_forms,
    mock_admit_publisher_proof_composition,
};

const EXPECTED_INHERITED_FIELDS: [PublisherProofFieldInheritance; 4] = [
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::PrincipalForm,
        source_slot: PublisherProofInputSlot::Evidence,
    },
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::ProofPurpose,
        source_slot: PublisherProofInputSlot::Evidence,
    },
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::ProofClass,
        source_slot: PublisherProofInputSlot::Evidence,
    },
    PublisherProofFieldInheritance {
        output_field: PublisherProofInheritedField::UpstreamAttestationPresence,
        source_slot: PublisherProofInputSlot::Evidence,
    },
];

/// Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-ADMIT-PROVENANCE
/// Contract: admit_publisher_proof_composition admits Provenance under both Available and Absent provenance availability, across ExplicitPublishing and EscrowClaim purposes, EvmBytes20 and ProtocolBytes64 principals, Provenance and MaintainerOauth minimum proof classes, and validity windows up to the member limit without clamping.
/// Arrange: Provenance member declaration with 3600s max validity window paired with plan parameters and SigstoreProvenance evidence across all availability, purpose, principal-form, minimum-class, and boundary validity-window combinations.
/// Act: invoke admit_publisher_proof_composition for each valid provenance combination.
/// Assert: every call returns Ok(PublisherProofAcceptedForms) carrying Provenance identifier, matching evidence and Provenance verdict forms with inherited fields bound to Evidence, NonIrreversible finality, SafeIdempotentRetry policy, and exact plan validity window.
#[test]
fn admit_provenance_across_availability_purpose_principal_and_minimum_class() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let declaration = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            max_supported_validity_window_seconds: Some(3_600),
            ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let windows = [1_800_u64, 3_600_u64];
    let mut cases = Vec::new();
    for availability in PackageProvenanceAvailability::ALL {
        for purpose in PublisherProofPurpose::ALL {
            for principal_form in PrincipalIdFormDescriptor::ALL {
                for minimum_proof_class in ClaimProofClassIdentifier::ALL {
                    for window_seconds in windows {
                        let evidence_form =
                            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                                purpose,
                                principal_form,
                                transparency_policy:
                                    SigstoreTransparencyPolicy::FulcioAndRekorVerified,
                            };
                        let plan_params = build_publisher_proof_plan_params(
                            PublisherProofPlanParamsConstructorParamsOverrides {
                                proof_purpose: Some(purpose),
                                authority_posture: Some(purpose.required_authority_posture()),
                                principal_form: Some(principal_form),
                                provenance_availability: Some(availability),
                                minimum_proof_class: Some(minimum_proof_class),
                                max_proof_validity_window_seconds: Some(window_seconds),
                            },
                        );
                        cases.push((
                            plan_params,
                            evidence_form,
                            PublisherProofVerdictFormDescriptor::Provenance {
                                purpose,
                                principal_form,
                                transparency_policy:
                                    SigstoreTransparencyPolicy::FulcioAndRekorVerified,
                            },
                            window_seconds,
                        ));
                    }
                }
            }
        }
    }

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|&(plan_params, evidence_form, _, _)| {
            let params =
                build_publisher_proof_acceptance_params(PublisherProofAcceptanceParamsOverrides {
                    declaration: Some(declaration.clone()),
                    plan_params: Some(plan_params),
                });
            let payload = build_publisher_proof_acceptance_payload(
                PublisherProofAcceptancePayloadOverrides {
                    evidence_form: Some(evidence_form),
                },
            );
            admit_publisher_proof_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    assert_eq!(results.len(), 32);
    for ((_, evidence_form, expected_verdict, window_seconds), outcome) in
        cases.into_iter().zip(results)
    {
        let expected = build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            evidence_form: Some(evidence_form),
            verdict_form: Some(expected_verdict),
            finality_mode: Some(PublisherProofFinalityMode::NonIrreversible),
            crash_repetition_policy: Some(PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry),
            effective_max_proof_validity_window_seconds: Some(window_seconds),
        });
        assert_eq!(outcome, Ok(expected));
        assert_eq!(
            expected.verdict_form.inherited_fields(),
            &EXPECTED_INHERITED_FIELDS
        );
    }
} // admit_provenance_across_availability_purpose_principal_and_minimum_class

/// Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-ADMIT-MAINTAINER-OAUTH
/// Contract: admit_publisher_proof_composition admits MaintainerOauth solely when minimum_proof_class is MaintainerOauth and provenance_availability is Absent, across ExplicitPublishing and EscrowClaim purposes, EvmBytes20 and ProtocolBytes64 principals, and validity windows up to the member limit without clamping.
/// Arrange: MaintainerOauth member declaration with 3600s max validity window paired with Absent-provenance MaintainerOauth-minimum plan parameters and NpmMaintainerOauth evidence across all purpose, principal-form, and boundary validity-window combinations.
/// Act: invoke admit_publisher_proof_composition for each valid maintainer-OAuth combination.
/// Assert: every call returns Ok(PublisherProofAcceptedForms) carrying MaintainerOauth identifier, matching evidence and MaintainerOauth verdict forms with inherited fields bound to Evidence, NonIrreversible finality, SafeIdempotentRetry policy, and exact plan validity window.
#[test]
fn admit_maintainer_oauth_when_provenance_absent_and_minimum_allows() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let declaration = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            max_supported_validity_window_seconds: Some(3_600),
            ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let windows = [900_u64, 3_600_u64];
    let mut cases = Vec::new();
    for purpose in PublisherProofPurpose::ALL {
        for principal_form in PrincipalIdFormDescriptor::ALL {
            for window_seconds in windows {
                let evidence_form = PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                    purpose,
                    principal_form,
                };
                let plan_params = build_publisher_proof_plan_params(
                    PublisherProofPlanParamsConstructorParamsOverrides {
                        proof_purpose: Some(purpose),
                        authority_posture: Some(purpose.required_authority_posture()),
                        principal_form: Some(principal_form),
                        provenance_availability: Some(PackageProvenanceAvailability::Absent),
                        minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
                        max_proof_validity_window_seconds: Some(window_seconds),
                    },
                );
                cases.push((
                    plan_params,
                    evidence_form,
                    PublisherProofVerdictFormDescriptor::MaintainerOauth {
                        purpose,
                        principal_form,
                    },
                    window_seconds,
                ));
            }
        }
    }

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|&(plan_params, evidence_form, _, _)| {
            let params =
                build_publisher_proof_acceptance_params(PublisherProofAcceptanceParamsOverrides {
                    declaration: Some(declaration.clone()),
                    plan_params: Some(plan_params),
                });
            let payload = build_publisher_proof_acceptance_payload(
                PublisherProofAcceptancePayloadOverrides {
                    evidence_form: Some(evidence_form),
                },
            );
            admit_publisher_proof_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    assert_eq!(results.len(), 8);
    for ((_, evidence_form, expected_verdict, window_seconds), outcome) in
        cases.into_iter().zip(results)
    {
        let expected = build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            evidence_form: Some(evidence_form),
            verdict_form: Some(expected_verdict),
            finality_mode: Some(PublisherProofFinalityMode::NonIrreversible),
            crash_repetition_policy: Some(PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry),
            effective_max_proof_validity_window_seconds: Some(window_seconds),
        });
        assert_eq!(outcome, Ok(expected));
        assert_eq!(
            expected.verdict_form.inherited_fields(),
            &EXPECTED_INHERITED_FIELDS
        );
    }
} // admit_maintainer_oauth_when_provenance_absent_and_minimum_allows

/// Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-FORM-BUNDLE-ORDER
/// Contract: PublisherProofAcceptancePayload and PublisherProofAcceptedForms compare via derived Ord lexicographically by declared field order and match BTreeSet iteration order.
/// Arrange: all eight PublisherProofAcceptancePayload values from ALL_EVIDENCE_FORM_DESCRIPTORS in reversed order, and four PublisherProofAcceptedForms values differing by identifier, evidence/verdict form, and validity window in scrambled order.
/// Act: collect both sequences into BTreeSet instances and inspect adjacent comparisons.
/// Assert: BTreeSet iteration reproduces strictly ascending declared-field order for both payload and accepted-forms bundles.
#[test]
fn form_bundle_canonical_order_payload_and_accepted_forms() {
    // Arrange
    let expected_payloads: Vec<PublisherProofAcceptancePayload> = ALL_EVIDENCE_FORM_DESCRIPTORS
        .into_iter()
        .map(|evidence_form| {
            build_publisher_proof_acceptance_payload(PublisherProofAcceptancePayloadOverrides {
                evidence_form: Some(evidence_form),
            })
        })
        .collect();
    let provenance_evm_short =
        build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            evidence_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[0]),
            verdict_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[0].emitted_verdict_form()),
            effective_max_proof_validity_window_seconds: Some(600),
            ..PublisherProofAcceptedFormsOverrides::default()
        });
    let provenance_evm_long =
        build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            evidence_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[0]),
            verdict_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[0].emitted_verdict_form()),
            effective_max_proof_validity_window_seconds: Some(3_600),
            ..PublisherProofAcceptedFormsOverrides::default()
        });
    let provenance_pq =
        build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            evidence_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[1]),
            verdict_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[1].emitted_verdict_form()),
            effective_max_proof_validity_window_seconds: Some(600),
            ..PublisherProofAcceptedFormsOverrides::default()
        });
    let oauth_evm = build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides {
        identifier: Some(PublisherProofIdentifier::MaintainerOauth),
        evidence_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[4]),
        verdict_form: Some(ALL_EVIDENCE_FORM_DESCRIPTORS[4].emitted_verdict_form()),
        effective_max_proof_validity_window_seconds: Some(600),
        ..PublisherProofAcceptedFormsOverrides::default()
    });
    let expected_accepted: Vec<PublisherProofAcceptedForms> = vec![
        provenance_evm_short,
        provenance_evm_long,
        provenance_pq,
        oauth_evm,
    ];

    // Act
    let ordered_payloads: Vec<PublisherProofAcceptancePayload> = expected_payloads
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_accepted: Vec<PublisherProofAcceptedForms> = [
        oauth_evm,
        provenance_evm_long,
        provenance_pq,
        provenance_evm_short,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();

    // Assert
    assert_eq!(ordered_payloads, expected_payloads);
    assert!(ordered_payloads.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_accepted, expected_accepted);
    assert!(ordered_accepted.windows(2).all(|pair| pair[0] < pair[1]));
} // form_bundle_canonical_order_payload_and_accepted_forms

/// Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-ADMIT-PROVENANCE
/// Contract: admit_publisher_proof_composition and mock_admit_publisher_proof_composition both satisfy AdmitPublisherProofCompositionFn and agree on zero-override test-support builders.
/// Arrange: function pointers bound to AdmitPublisherProofCompositionFn alongside zero-override deps, params, payload, and expected accepted-forms builders.
/// Act: invoke both function pointers with identical zero-override fixtures.
/// Assert: both calls return Ok(build_publisher_proof_accepted_forms(Default::default())).
#[test]
fn builders_and_function_mock_conform_to_acceptance_signature() {
    // Arrange
    let prod_fn: AdmitPublisherProofCompositionFn = admit_publisher_proof_composition;
    let mock_fn: AdmitPublisherProofCompositionFn = mock_admit_publisher_proof_composition;
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let params =
        build_publisher_proof_acceptance_params(PublisherProofAcceptanceParamsOverrides::default());
    let payload = build_publisher_proof_acceptance_payload(
        PublisherProofAcceptancePayloadOverrides::default(),
    );
    let expected =
        build_publisher_proof_accepted_forms(PublisherProofAcceptedFormsOverrides::default());

    // Act
    let prod_result = prod_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(prod_result, Ok(expected));
    assert_eq!(mock_result, Ok(expected));
} // builders_and_function_mock_conform_to_acceptance_signature
