//! Unit tests for `Evidence`-slot composition refusal branches (proof class, purpose/posture, principal form, and undeclared form) in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    PackageProvenanceAvailability, PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofInputSlot, PublisherProofMemberDeclarationConstructorParamsOverrides,
    PublisherProofPlanParamsConstructorParamsOverrides, PublisherProofPurpose,
    SigstoreTransparencyPolicy, build_publisher_proof_member_declaration,
    build_publisher_proof_plan_params,
};

use super::{
    PublisherProofAcceptanceDepsOverrides, PublisherProofAcceptanceParamsOverrides,
    PublisherProofAcceptancePayloadOverrides, PublisherProofCompositionRefusal,
    admit_publisher_proof_composition, build_publisher_proof_acceptance_deps,
    build_publisher_proof_acceptance_params, build_publisher_proof_acceptance_payload,
};

/// Covers: IC-05, PC-01, PC-03, BRANCH-REFUSE-EVIDENCE-PROOF-CLASS-MISMATCH
/// Contract: admit_publisher_proof_composition refuses cross-proof-class evidence descriptors routed to the wrong member ahead of purpose and principal-form checks.
/// Arrange: NpmMaintainerOauth evidence routed to Provenance and SigstoreProvenance evidence routed to MaintainerOauth (also varying purpose and principal form to confirm precedence).
/// Act: invoke admit_publisher_proof_composition for both cross-class pairs.
/// Assert: each call returns Err(EvidenceProofClassMismatch) on slot Evidence with exact member, expected_proof_class, and actual_proof_class.
#[test]
fn refuses_evidence_proof_class_mismatch() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let cases = [
        (
            PublisherProofIdentifier::Provenance,
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            ClaimProofClassIdentifier::Provenance,
            ClaimProofClassIdentifier::MaintainerOauth,
        ),
        (
            PublisherProofIdentifier::MaintainerOauth,
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            ClaimProofClassIdentifier::MaintainerOauth,
            ClaimProofClassIdentifier::Provenance,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(
            |&(member, availability, minimum_proof_class, evidence_form, _, _)| {
                let declaration = build_publisher_proof_member_declaration(
                    PublisherProofMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(member),
                        ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
                    },
                );
                let plan_params = build_publisher_proof_plan_params(
                    PublisherProofPlanParamsConstructorParamsOverrides {
                        proof_purpose: Some(PublisherProofPurpose::ExplicitPublishing),
                        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        provenance_availability: Some(availability),
                        minimum_proof_class: Some(minimum_proof_class),
                        ..PublisherProofPlanParamsConstructorParamsOverrides::default()
                    },
                );
                let params = build_publisher_proof_acceptance_params(
                    PublisherProofAcceptanceParamsOverrides {
                        declaration: Some(declaration),
                        plan_params: Some(plan_params),
                    },
                );
                let payload = build_publisher_proof_acceptance_payload(
                    PublisherProofAcceptancePayloadOverrides {
                        evidence_form: Some(evidence_form),
                    },
                );
                admit_publisher_proof_composition(&deps, params, payload)
            },
        )
        .collect();

    // Assert
    for ((member, _, _, _, expected_proof_class, actual_proof_class), outcome) in
        cases.into_iter().zip(results)
    {
        assert_eq!(
            outcome,
            Err(
                PublisherProofCompositionRefusal::EvidenceProofClassMismatch {
                    slot: PublisherProofInputSlot::Evidence,
                    member,
                    expected_proof_class,
                    actual_proof_class,
                }
            )
        );
    }
} // refuses_evidence_proof_class_mismatch

/// Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-REFUSE-EVIDENCE-PURPOSE-MISMATCH
/// Contract: admit_publisher_proof_composition refuses disagreement between ExplicitPublishing/ExplicitPublisher and EscrowClaim/FirstFinderEscrow ahead of principal-form checks.
/// Arrange: both purpose-inversion directions across both Provenance and MaintainerOauth with mismatched principal forms to confirm precedence.
/// Act: invoke admit_publisher_proof_composition across all four inverted purpose pairs.
/// Assert: each call returns Err(EvidencePurposeMismatch) on slot Evidence with exact expected and actual purposes and authority postures.
#[test]
fn refuses_evidence_purpose_and_authority_posture_mismatch() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let cases = [
        (
            PublisherProofIdentifier::Provenance,
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
            PublisherProofPurpose::ExplicitPublishing,
            PublisherProofPurpose::EscrowClaim,
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
        ),
        (
            PublisherProofIdentifier::Provenance,
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
            PublisherProofPurpose::EscrowClaim,
            PublisherProofPurpose::ExplicitPublishing,
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
        ),
        (
            PublisherProofIdentifier::MaintainerOauth,
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
            PublisherProofPurpose::ExplicitPublishing,
            PublisherProofPurpose::EscrowClaim,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            PublisherProofIdentifier::MaintainerOauth,
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
            PublisherProofPurpose::EscrowClaim,
            PublisherProofPurpose::ExplicitPublishing,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(
            |&(member, availability, minimum_proof_class, expected_purpose, _, evidence_form)| {
                let declaration = build_publisher_proof_member_declaration(
                    PublisherProofMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(member),
                        ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
                    },
                );
                let plan_params = build_publisher_proof_plan_params(
                    PublisherProofPlanParamsConstructorParamsOverrides {
                        proof_purpose: Some(expected_purpose),
                        authority_posture: Some(expected_purpose.required_authority_posture()),
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        provenance_availability: Some(availability),
                        minimum_proof_class: Some(minimum_proof_class),
                        ..PublisherProofPlanParamsConstructorParamsOverrides::default()
                    },
                );
                let params = build_publisher_proof_acceptance_params(
                    PublisherProofAcceptanceParamsOverrides {
                        declaration: Some(declaration),
                        plan_params: Some(plan_params),
                    },
                );
                let payload = build_publisher_proof_acceptance_payload(
                    PublisherProofAcceptancePayloadOverrides {
                        evidence_form: Some(evidence_form),
                    },
                );
                admit_publisher_proof_composition(&deps, params, payload)
            },
        )
        .collect();

    // Assert
    for ((_, _, _, expected_purpose, actual_purpose, _), outcome) in cases.into_iter().zip(results)
    {
        assert_eq!(
            outcome,
            Err(PublisherProofCompositionRefusal::EvidencePurposeMismatch {
                slot: PublisherProofInputSlot::Evidence,
                expected_purpose,
                actual_purpose,
                expected_authority_posture: expected_purpose.required_authority_posture(),
                actual_authority_posture: actual_purpose.required_authority_posture(),
            })
        );
    }
} // refuses_evidence_purpose_and_authority_posture_mismatch

/// Covers: IC-05, PC-01, PC-03, BRANCH-REFUSE-EVIDENCE-PRINCIPAL-FORM-MISMATCH
/// Contract: admit_publisher_proof_composition refuses cross-chain principal-width disagreement between EvmBytes20 and ProtocolBytes64 ahead of member form-set lookup.
/// Arrange: both principal-form mismatch directions across both Provenance and MaintainerOauth using a declaration that omits the incoming evidence form to confirm precedence.
/// Act: invoke admit_publisher_proof_composition for all four principal-mismatch pairs.
/// Assert: each call returns Err(EvidencePrincipalFormMismatch) on slot Evidence with exact expected and actual principal forms.
#[test]
fn refuses_evidence_principal_form_mismatch() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let cases = [
        (
            PublisherProofIdentifier::Provenance,
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PrincipalIdFormDescriptor::EvmBytes20,
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
        ),
        (
            PublisherProofIdentifier::Provenance,
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
        ),
        (
            PublisherProofIdentifier::MaintainerOauth,
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PrincipalIdFormDescriptor::EvmBytes20,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            PublisherProofIdentifier::MaintainerOauth,
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(
            |&(
                member,
                availability,
                minimum_proof_class,
                expected_principal_form,
                _,
                declared_only_form,
                incoming_form,
            )| {
                let mut accepted_set = BTreeSet::new();
                accepted_set.insert(declared_only_form);
                let declaration = build_publisher_proof_member_declaration(
                    PublisherProofMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(member),
                        accepted_evidence_forms: Some(accepted_set),
                        ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
                    },
                );
                let plan_params = build_publisher_proof_plan_params(
                    PublisherProofPlanParamsConstructorParamsOverrides {
                        proof_purpose: Some(incoming_form.purpose()),
                        authority_posture: Some(incoming_form.required_authority_posture()),
                        principal_form: Some(expected_principal_form),
                        provenance_availability: Some(availability),
                        minimum_proof_class: Some(minimum_proof_class),
                        ..PublisherProofPlanParamsConstructorParamsOverrides::default()
                    },
                );
                let params = build_publisher_proof_acceptance_params(
                    PublisherProofAcceptanceParamsOverrides {
                        declaration: Some(declaration),
                        plan_params: Some(plan_params),
                    },
                );
                let payload = build_publisher_proof_acceptance_payload(
                    PublisherProofAcceptancePayloadOverrides {
                        evidence_form: Some(incoming_form),
                    },
                );
                admit_publisher_proof_composition(&deps, params, payload)
            },
        )
        .collect();

    // Assert
    for ((_, _, _, expected_principal_form, actual_principal_form, _, _), outcome) in
        cases.into_iter().zip(results)
    {
        assert_eq!(
            outcome,
            Err(
                PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch {
                    slot: PublisherProofInputSlot::Evidence,
                    expected_principal_form,
                    actual_principal_form,
                }
            )
        );
    }
} // refuses_evidence_principal_form_mismatch

/// Covers: IC-05, BRANCH-REFUSE-UNDECLARED-EVIDENCE-FORM
/// Contract: admit_publisher_proof_composition fails closed with UndeclaredEvidenceForm when member, window, proof-class, purpose, and principal-form checks pass but the declaration omits the evidence form.
/// Arrange: Provenance and MaintainerOauth declarations supporting only EvmBytes20 paired with aligned ProtocolBytes64 plan parameters and evidence descriptors.
/// Act: invoke admit_publisher_proof_composition for both members.
/// Assert: each call returns Err(UndeclaredEvidenceForm) on slot Evidence with exact member and evidence_form.
#[test]
fn refuses_undeclared_evidence_form() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let cases = [
        (
            PublisherProofIdentifier::Provenance,
            PackageProvenanceAvailability::Available,
            ClaimProofClassIdentifier::Provenance,
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose: PublisherProofPurpose::ExplicitPublishing,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
            },
        ),
        (
            PublisherProofIdentifier::MaintainerOauth,
            PackageProvenanceAvailability::Absent,
            ClaimProofClassIdentifier::MaintainerOauth,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose: PublisherProofPurpose::EscrowClaim,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(
            |&(member, availability, minimum_proof_class, declared_form, undeclared_form)| {
                let mut accepted_set = BTreeSet::new();
                accepted_set.insert(declared_form);
                let declaration = build_publisher_proof_member_declaration(
                    PublisherProofMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(member),
                        accepted_evidence_forms: Some(accepted_set),
                        ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
                    },
                );
                let plan_params = build_publisher_proof_plan_params(
                    PublisherProofPlanParamsConstructorParamsOverrides {
                        proof_purpose: Some(undeclared_form.purpose()),
                        authority_posture: Some(undeclared_form.required_authority_posture()),
                        principal_form: Some(undeclared_form.principal_form()),
                        provenance_availability: Some(availability),
                        minimum_proof_class: Some(minimum_proof_class),
                        ..PublisherProofPlanParamsConstructorParamsOverrides::default()
                    },
                );
                let params = build_publisher_proof_acceptance_params(
                    PublisherProofAcceptanceParamsOverrides {
                        declaration: Some(declaration),
                        plan_params: Some(plan_params),
                    },
                );
                let payload = build_publisher_proof_acceptance_payload(
                    PublisherProofAcceptancePayloadOverrides {
                        evidence_form: Some(undeclared_form),
                    },
                );
                admit_publisher_proof_composition(&deps, params, payload)
            },
        )
        .collect();

    // Assert
    for ((member, _, _, _, undeclared_form), outcome) in cases.into_iter().zip(results) {
        assert_eq!(
            outcome,
            Err(PublisherProofCompositionRefusal::UndeclaredEvidenceForm {
                slot: PublisherProofInputSlot::Evidence,
                member,
                evidence_form: undeclared_form,
            })
        );
    }
} // refuses_undeclared_evidence_form
