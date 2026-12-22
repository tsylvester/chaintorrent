//! Unit tests for member-level composition refusals (minimum strength, provenance availability, validity window) and secret-free `Display`/`Error` behavior in [`super`].

use std::error::Error;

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

fn assert_error_thread_safety<T: Error + Send + Sync + 'static>() {}

/// Covers: IC-05, PC-01, PC-03, BRANCH-REFUSE-BELOW-MINIMUM-STRENGTH
/// Contract: admit_publisher_proof_composition refuses a member whose proof class falls below minimum_proof_class ahead of provenance-availability, validity-window, and evidence-slot checks.
/// Arrange: MaintainerOauth member declaration paired with Provenance minimum_proof_class across both Absent and Available provenance availability, including an oversized validity window and cross-class evidence form.
/// Act: invoke admit_publisher_proof_composition for both availability postures.
/// Assert: both calls return Err(MemberBelowMinimumStrength) naming MaintainerOauth and Provenance.
#[test]
fn refuses_member_below_minimum_strength() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let declaration = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            max_supported_validity_window_seconds: Some(1_800),
            ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let payload = build_publisher_proof_acceptance_payload(
        PublisherProofAcceptancePayloadOverrides::default(),
    );
    let availabilities = PackageProvenanceAvailability::ALL;

    // Act
    let results: Vec<_> = availabilities
        .into_iter()
        .map(|availability| {
            let plan_params = build_publisher_proof_plan_params(
                PublisherProofPlanParamsConstructorParamsOverrides {
                    provenance_availability: Some(availability),
                    minimum_proof_class: Some(ClaimProofClassIdentifier::Provenance),
                    max_proof_validity_window_seconds: Some(3_600),
                    ..PublisherProofPlanParamsConstructorParamsOverrides::default()
                },
            );
            let params =
                build_publisher_proof_acceptance_params(PublisherProofAcceptanceParamsOverrides {
                    declaration: Some(declaration.clone()),
                    plan_params: Some(plan_params),
                });
            admit_publisher_proof_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    let expected = Err(
        PublisherProofCompositionRefusal::MemberBelowMinimumStrength {
            member: PublisherProofIdentifier::MaintainerOauth,
            member_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            minimum_proof_class: ClaimProofClassIdentifier::Provenance,
        },
    );
    for outcome in results {
        assert_eq!(outcome, expected);
    }
} // refuses_member_below_minimum_strength

/// Covers: IC-05, PC-01, PC-03, BRANCH-REFUSE-WEAKER-FALLBACK-WHEN-PROVENANCE-AVAILABLE
/// Contract: admit_publisher_proof_composition refuses MaintainerOauth whenever provenance_availability is Available even if minimum_proof_class is MaintainerOauth, running ahead of validity-window and evidence-slot checks.
/// Arrange: MaintainerOauth member declaration with 1800s ceiling paired with MaintainerOauth minimum_proof_class, Available provenance_availability, 3600s requested window, and cross-class evidence form.
/// Act: invoke admit_publisher_proof_composition.
/// Assert: returns Err(WeakerFallbackWhileProvenanceAvailable) naming MaintainerOauth and Available.
#[test]
fn refuses_weaker_fallback_while_provenance_available() {
    // Arrange
    let deps = build_publisher_proof_acceptance_deps(PublisherProofAcceptanceDepsOverrides {});
    let declaration = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            max_supported_validity_window_seconds: Some(1_800),
            ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let plan_params =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            provenance_availability: Some(PackageProvenanceAvailability::Available),
            minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            max_proof_validity_window_seconds: Some(3_600),
            ..PublisherProofPlanParamsConstructorParamsOverrides::default()
        });
    let params = build_publisher_proof_acceptance_params(PublisherProofAcceptanceParamsOverrides {
        declaration: Some(declaration),
        plan_params: Some(plan_params),
    });
    let payload = build_publisher_proof_acceptance_payload(
        PublisherProofAcceptancePayloadOverrides::default(),
    );

    // Act
    let result = admit_publisher_proof_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
                member: PublisherProofIdentifier::MaintainerOauth,
                provenance_availability: PackageProvenanceAvailability::Available,
            }
        )
    );
} // refuses_weaker_fallback_while_provenance_available

/// Covers: IC-05, PC-03, BRANCH-REFUSE-VALIDITY-WINDOW-EXCEEDS-MEMBER-LIMIT
/// Contract: admit_publisher_proof_composition fails closed without clamping when plan_params.max_proof_validity_window_seconds() exceeds declaration.max_supported_validity_window_seconds(), running ahead of evidence-slot checks.
/// Arrange: admitted Provenance and MaintainerOauth declarations capped at 3600s paired with 3601s plan validity windows and cross-class evidence payloads.
/// Act: invoke admit_publisher_proof_composition for both members.
/// Assert: each call returns Err(ValidityWindowExceedsMemberLimit) with requested_seconds = 3601 and member_max_seconds = 3600.
#[test]
fn refuses_validity_window_exceeding_member_limit() {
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
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(
            |&(member, availability, minimum_proof_class, evidence_form)| {
                let declaration = build_publisher_proof_member_declaration(
                    PublisherProofMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(member),
                        max_supported_validity_window_seconds: Some(3_600),
                        ..PublisherProofMemberDeclarationConstructorParamsOverrides::default()
                    },
                );
                let plan_params = build_publisher_proof_plan_params(
                    PublisherProofPlanParamsConstructorParamsOverrides {
                        provenance_availability: Some(availability),
                        minimum_proof_class: Some(minimum_proof_class),
                        max_proof_validity_window_seconds: Some(3_601),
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
    for ((member, _, _, _), outcome) in cases.into_iter().zip(results) {
        assert_eq!(
            outcome,
            Err(
                PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit {
                    member,
                    requested_seconds: 3_601,
                    member_max_seconds: 3_600,
                }
            )
        );
    }
} // refuses_validity_window_exceeding_member_limit

/// Covers: IC-05, PC-01, PC-02, PC-03, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-NONE
/// Contract: every PublisherProofCompositionRefusal variant formats a secret-free Display diagnostic citing canonical .name()/.variant_name() spellings and numeric bounds, satisfies Send + Sync + 'static, and returns None from Error::source.
/// Arrange: all seven PublisherProofCompositionRefusal variants paired with their expected canonical identifier and numeric substrings.
/// Act: assert Error + Send + Sync + 'static bounds, format every variant via Display, and query Error::source on every variant.
/// Assert: every Display string contains every expected canonical token and every Error::source call returns None.
#[test]
fn composition_refusal_display_is_secret_free_and_source_is_none() {
    // Arrange
    assert_error_thread_safety::<PublisherProofCompositionRefusal>();
    let undeclared_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let cases: [(PublisherProofCompositionRefusal, &[&str]); 7] = [
        (
            PublisherProofCompositionRefusal::MemberBelowMinimumStrength {
                member: PublisherProofIdentifier::MaintainerOauth,
                member_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                minimum_proof_class: ClaimProofClassIdentifier::Provenance,
            },
            &["maintainer_oauth", "provenance"],
        ),
        (
            PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable {
                member: PublisherProofIdentifier::MaintainerOauth,
                provenance_availability: PackageProvenanceAvailability::Available,
            },
            &["maintainer_oauth", "provenance_available"],
        ),
        (
            PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit {
                member: PublisherProofIdentifier::Provenance,
                requested_seconds: 7_200,
                member_max_seconds: 3_600,
            },
            &["provenance", "7200", "3600"],
        ),
        (
            PublisherProofCompositionRefusal::EvidenceProofClassMismatch {
                slot: PublisherProofInputSlot::Evidence,
                member: PublisherProofIdentifier::Provenance,
                expected_proof_class: ClaimProofClassIdentifier::Provenance,
                actual_proof_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
            &["evidence", "provenance", "maintainer_oauth"],
        ),
        (
            PublisherProofCompositionRefusal::EvidencePurposeMismatch {
                slot: PublisherProofInputSlot::Evidence,
                expected_purpose: PublisherProofPurpose::ExplicitPublishing,
                actual_purpose: PublisherProofPurpose::EscrowClaim,
                expected_authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                actual_authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            },
            &[
                "evidence",
                "explicit_publishing",
                "escrow_claim",
                "explicit_publisher",
                "first_finder_escrow",
            ],
        ),
        (
            PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch {
                slot: PublisherProofInputSlot::Evidence,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            &[
                "evidence",
                "principal_id_protocol_bytes64",
                "principal_id_evm_bytes20",
            ],
        ),
        (
            PublisherProofCompositionRefusal::UndeclaredEvidenceForm {
                slot: PublisherProofInputSlot::Evidence,
                member: PublisherProofIdentifier::Provenance,
                evidence_form: undeclared_form,
            },
            &[
                "evidence",
                "provenance",
                "sigstore_provenance",
                "explicit_publishing",
                "principal_id_protocol_bytes64",
            ],
        ),
    ];

    // Act
    let rendered: Vec<(String, bool)> = cases
        .iter()
        .map(|(refusal, _)| (refusal.to_string(), refusal.source().is_none()))
        .collect();

    // Assert
    for ((_, expected_tokens), (display_text, source_is_none)) in cases.into_iter().zip(rendered) {
        assert!(source_is_none);
        for token in expected_tokens {
            assert!(
                display_text.contains(token),
                "expected `{display_text}` to contain `{token}`"
            );
        }
    }
} // composition_refusal_display_is_secret_free_and_source_is_none
