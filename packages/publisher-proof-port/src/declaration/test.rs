//! Unit tests for closed-set ordering, identifier boundary admissions, strength ordering, authority-posture mapping, and form descriptor projections in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use super::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, ALL_VERDICT_FORM_DESCRIPTORS,
    MAX_MAINTAINER_OAUTH_EVIDENCE_ENCODED_BYTES, MAX_MAINTAINER_OAUTH_VERDICT_ENCODED_BYTES,
    MAX_PROVENANCE_EVIDENCE_ENCODED_BYTES, MAX_PROVENANCE_VERDICT_ENCODED_BYTES,
    OAuthProviderScope, PackageProvenanceAvailability, PublisherProofConformanceCheck,
    PublisherProofCrashRepetitionPolicy, PublisherProofDeclarationError, PublisherProofDomain,
    PublisherProofEncodingVersion, PublisherProofEvidenceFormDescriptor,
    PublisherProofFieldInheritanceOverrides, PublisherProofFinalityMode, PublisherProofIdentifier,
    PublisherProofInheritedField, PublisherProofInputSlot, PublisherProofPurpose,
    PublisherProofUtf8Field, PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
    build_publisher_proof_field_inheritance,
};

fn assert_closed_set_order<T: Copy + Ord + std::fmt::Debug>(all: &[T], wire_code: fn(T) -> u8) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code(pair[0]) < wire_code(pair[1]));
    }
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_identifier_round_trip<T>(
    all: &[T],
    domain: PublisherProofDomain,
    name_of: fn(T) -> &'static str,
    wire_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, PublisherProofDeclarationError>,
    from_wire: fn(u8) -> Result<T, PublisherProofDeclarationError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = PublisherProofDeclarationError>
        + TryFrom<u8, Error = PublisherProofDeclarationError>,
{
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let name = name_of(variant);
        let code = wire_of(variant);
        assert!(!name.is_empty());
        assert_eq!(usize::from(code), idx + 1);
        assert!(seen_names.insert(name));
        assert!(seen_codes.insert(code));
        assert_eq!(from_name(name), Ok(variant));
        assert_eq!(T::try_from(name), Ok(variant));
        assert_eq!(from_wire(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    assert_eq!(
        from_name("unrecognized_variant"),
        Err(PublisherProofDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_variant".to_owned(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(PublisherProofDeclarationError::UnknownU8WireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    let out_of_range = u8::try_from(all.len() + 1).expect("closed set fits in u8");
    assert_eq!(
        from_wire(out_of_range),
        Err(PublisherProofDeclarationError::UnknownU8WireCode {
            domain,
            wire_code: out_of_range,
        })
    );
}

/// Covers: PC-01, PC-02, PC-03, BRANCH-CLOSED-SET-ORDER
/// Contract: Every parameterless closed set and both parameterized form descriptors derive strictly ascending Ord matching ALL and wire_code order, and deduplicate deterministically in BTreeSet.
/// Arrange: ALL slices of all 13 closed parameterless identifiers plus ALL_EVIDENCE_FORM_DESCRIPTORS and ALL_VERDICT_FORM_DESCRIPTORS.
/// Act: compare adjacent pairs via Ord and wire_code, and insert reversed arrays into BTreeSet.
/// Assert: every adjacent pair satisfies a < b and wire_code(a) < wire_code(b), and BTreeSet iteration equals ALL identically.
#[test]
fn closed_sets_and_form_descriptors_follow_strict_canonical_order() {
    // Arrange
    let evidence_forms = ALL_EVIDENCE_FORM_DESCRIPTORS;
    let verdict_forms = ALL_VERDICT_FORM_DESCRIPTORS;

    // Act
    let ev_set: BTreeSet<PublisherProofEvidenceFormDescriptor> =
        evidence_forms.iter().rev().copied().collect();
    let vd_set: BTreeSet<PublisherProofVerdictFormDescriptor> =
        verdict_forms.iter().rev().copied().collect();

    // Assert
    assert_closed_set_order(&PublisherProofDomain::ALL, PublisherProofDomain::wire_code);
    assert_closed_set_order(
        &PublisherProofUtf8Field::ALL,
        PublisherProofUtf8Field::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofEncodingVersion::ALL,
        PublisherProofEncodingVersion::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofIdentifier::ALL,
        PublisherProofIdentifier::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofPurpose::ALL,
        PublisherProofPurpose::wire_code,
    );
    assert_closed_set_order(
        &PackageProvenanceAvailability::ALL,
        PackageProvenanceAvailability::wire_code,
    );
    assert_closed_set_order(
        &SigstoreTransparencyPolicy::ALL,
        SigstoreTransparencyPolicy::wire_code,
    );
    assert_closed_set_order(&OAuthProviderScope::ALL, OAuthProviderScope::wire_code);
    assert_closed_set_order(
        &PublisherProofInputSlot::ALL,
        PublisherProofInputSlot::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofInheritedField::ALL,
        PublisherProofInheritedField::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofFinalityMode::ALL,
        PublisherProofFinalityMode::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofCrashRepetitionPolicy::ALL,
        PublisherProofCrashRepetitionPolicy::wire_code,
    );
    assert_closed_set_order(
        &PublisherProofConformanceCheck::ALL,
        PublisherProofConformanceCheck::wire_code,
    );
    for pair in evidence_forms.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        ev_set.into_iter().collect::<Vec<_>>(),
        evidence_forms.to_vec()
    );
    for pair in verdict_forms.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        vd_set.into_iter().collect::<Vec<_>>(),
        verdict_forms.to_vec()
    );
} // closed_sets_and_form_descriptors_follow_strict_canonical_order

/// Covers: PC-01, PC-02, PC-03, BRANCH-IDENTIFIER-SPELLING-AND-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-NAME-UNKNOWN, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: Every parameterless closed identifier maps each variant to distinct snake-case name and nonzero wire code, admits exact names and wire codes, and fails closed on unknown names, 0_u8, and out-of-range wire codes.
/// Arrange: ALL slices of all 12 production closed parameterless identifiers plus unknown name and 0_u8/out-of-range wire probes.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every valid variant round-trips identically and every invalid input returns the exact UnknownIdentifierName or UnknownU8WireCode error for its domain.
#[test]
fn closed_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let provenance_name = PublisherProofIdentifier::Provenance.name();
    let oauth_name = PublisherProofIdentifier::MaintainerOauth.name();
    let available_name = PackageProvenanceAvailability::Available.name();
    let absent_name = PackageProvenanceAvailability::Absent.name();

    // Act
    assert_identifier_round_trip(
        &PublisherProofDomain::ALL,
        PublisherProofDomain::Domain,
        PublisherProofDomain::name,
        PublisherProofDomain::wire_code,
        PublisherProofDomain::try_from_name,
        PublisherProofDomain::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofUtf8Field::ALL,
        PublisherProofDomain::Utf8Field,
        PublisherProofUtf8Field::name,
        PublisherProofUtf8Field::wire_code,
        PublisherProofUtf8Field::try_from_name,
        PublisherProofUtf8Field::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofEncodingVersion::ALL,
        PublisherProofDomain::EncodingVersion,
        PublisherProofEncodingVersion::name,
        PublisherProofEncodingVersion::wire_code,
        PublisherProofEncodingVersion::try_from_name,
        PublisherProofEncodingVersion::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofIdentifier::ALL,
        PublisherProofDomain::MemberIdentifier,
        PublisherProofIdentifier::name,
        PublisherProofIdentifier::wire_code,
        PublisherProofIdentifier::try_from_name,
        PublisherProofIdentifier::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofPurpose::ALL,
        PublisherProofDomain::ProofPurpose,
        PublisherProofPurpose::name,
        PublisherProofPurpose::wire_code,
        PublisherProofPurpose::try_from_name,
        PublisherProofPurpose::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PackageProvenanceAvailability::ALL,
        PublisherProofDomain::ProvenanceAvailability,
        PackageProvenanceAvailability::name,
        PackageProvenanceAvailability::wire_code,
        PackageProvenanceAvailability::try_from_name,
        PackageProvenanceAvailability::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &SigstoreTransparencyPolicy::ALL,
        PublisherProofDomain::SigstoreTransparencyPolicy,
        SigstoreTransparencyPolicy::name,
        SigstoreTransparencyPolicy::wire_code,
        SigstoreTransparencyPolicy::try_from_name,
        SigstoreTransparencyPolicy::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &OAuthProviderScope::ALL,
        PublisherProofDomain::OAuthProviderScope,
        OAuthProviderScope::name,
        OAuthProviderScope::wire_code,
        OAuthProviderScope::try_from_name,
        OAuthProviderScope::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofInputSlot::ALL,
        PublisherProofDomain::InputSlot,
        PublisherProofInputSlot::name,
        PublisherProofInputSlot::wire_code,
        PublisherProofInputSlot::try_from_name,
        PublisherProofInputSlot::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofInheritedField::ALL,
        PublisherProofDomain::InheritedField,
        PublisherProofInheritedField::name,
        PublisherProofInheritedField::wire_code,
        PublisherProofInheritedField::try_from_name,
        PublisherProofInheritedField::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofFinalityMode::ALL,
        PublisherProofDomain::FinalityMode,
        PublisherProofFinalityMode::name,
        PublisherProofFinalityMode::wire_code,
        PublisherProofFinalityMode::try_from_name,
        PublisherProofFinalityMode::try_from_wire_code,
    );
    assert_identifier_round_trip(
        &PublisherProofCrashRepetitionPolicy::ALL,
        PublisherProofDomain::CrashRepetitionPolicy,
        PublisherProofCrashRepetitionPolicy::name,
        PublisherProofCrashRepetitionPolicy::wire_code,
        PublisherProofCrashRepetitionPolicy::try_from_name,
        PublisherProofCrashRepetitionPolicy::try_from_wire_code,
    );

    // Assert
    assert_eq!(provenance_name, "provenance");
    assert_eq!(oauth_name, "maintainer_oauth");
    assert_eq!(available_name, "provenance_available");
    assert_eq!(absent_name, "provenance_absent");
} // closed_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns

/// Covers: PC-01, PC-03, BRANCH-PROOF-CLASS-MAPPING, BRANCH-STRENGTH-RANK-AND-MINIMUM, BRANCH-AVAILABILITY-PROVENANCE-ADMITTED, BRANCH-AVAILABILITY-OAUTH-FALLBACK-ADMITTED, BRANCH-AVAILABILITY-OAUTH-LAUNDERING-REFUSED
/// Contract: Provenance maps to ClaimProofClassIdentifier::Provenance (rank 2) and is admitted under both Available and Absent postures, while MaintainerOauth maps to MaintainerOauth (rank 1), fails minimum Provenance, passes Absent posture, and is refused under Available posture.
/// Arrange: both PublisherProofIdentifier variants, both ClaimProofClassIdentifier minimums, and both PackageProvenanceAvailability postures.
/// Act: invoke proof_class, strength_rank, is_at_least_as_strong_as, and satisfies_availability across all combinations.
/// Assert: exact proof class, exact strength rank (2 vs 1), exact minimum-strength booleans, and exact anti-laundering availability booleans.
#[test]
fn identifier_strength_ordering_and_availability_prevent_oauth_laundering() {
    // Arrange
    let prov = PublisherProofIdentifier::Provenance;
    let oauth = PublisherProofIdentifier::MaintainerOauth;

    // Act
    let prov_class = prov.proof_class();
    let oauth_class = oauth.proof_class();
    let prov_rank = prov.strength_rank();
    let oauth_rank = oauth.strength_rank();

    // Assert
    assert_eq!(prov_class, ClaimProofClassIdentifier::Provenance);
    assert_eq!(oauth_class, ClaimProofClassIdentifier::MaintainerOauth);
    assert_eq!(prov_rank, 2);
    assert_eq!(oauth_rank, 1);
    assert!(prov.is_at_least_as_strong_as(ClaimProofClassIdentifier::Provenance));
    assert!(prov.is_at_least_as_strong_as(ClaimProofClassIdentifier::MaintainerOauth));
    assert!(!oauth.is_at_least_as_strong_as(ClaimProofClassIdentifier::Provenance));
    assert!(oauth.is_at_least_as_strong_as(ClaimProofClassIdentifier::MaintainerOauth));
    assert!(prov.satisfies_availability(PackageProvenanceAvailability::Available));
    assert!(prov.satisfies_availability(PackageProvenanceAvailability::Absent));
    assert!(oauth.satisfies_availability(PackageProvenanceAvailability::Absent));
    assert!(!oauth.satisfies_availability(PackageProvenanceAvailability::Available));
} // identifier_strength_ordering_and_availability_prevent_oauth_laundering

/// Covers: PC-01, PC-02, PC-03, BRANCH-PURPOSE-AUTHORITY-POSTURE-EXPLICIT, BRANCH-PURPOSE-AUTHORITY-POSTURE-ESCROW
/// Contract: PublisherProofPurpose::ExplicitPublishing binds strictly to ExplicitPublisher while EscrowClaim binds strictly to FirstFinderEscrow.
/// Arrange: ExplicitPublishing and EscrowClaim variants.
/// Act: invoke required_authority_posture on both variants.
/// Assert: ExplicitPublishing returns ExplicitPublisher and EscrowClaim returns FirstFinderEscrow.
#[test]
fn proof_purpose_binds_exact_deployment_authority_posture() {
    // Arrange
    let explicit = PublisherProofPurpose::ExplicitPublishing;
    let escrow = PublisherProofPurpose::EscrowClaim;

    // Act
    let explicit_posture = explicit.required_authority_posture();
    let escrow_posture = escrow.required_authority_posture();

    // Assert
    assert_eq!(
        explicit_posture,
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(
        escrow_posture,
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
} // proof_purpose_binds_exact_deployment_authority_posture

/// Covers: PC-01, PC-02, PC-03, BRANCH-EVIDENCE-FORM-PROJECTIONS, BRANCH-VERDICT-FORM-PROJECTIONS-AND-INHERITANCE
/// Contract: Every evidence and verdict form descriptor projects exact static names, wire codes, proof classes, strength ranks, purposes, postures, principal forms, OAuth scopes, encoded byte ceilings, paired verdict forms, and inherited field bindings.
/// Arrange: ALL_EVIDENCE_FORM_DESCRIPTORS and ALL_VERDICT_FORM_DESCRIPTORS.
/// Act: query every projection method on all 8 evidence forms and all 8 verdict forms.
/// Assert: every projection matches its exact specification and emitted_verdict_form forms a 1-to-1 bijection onto ALL_VERDICT_FORM_DESCRIPTORS.
#[test]
fn evidence_and_verdict_form_descriptors_project_exact_metadata_and_inheritance() {
    // Arrange
    let expected_inherited = [
        build_publisher_proof_field_inheritance(PublisherProofFieldInheritanceOverrides {
            output_field: Some(PublisherProofInheritedField::PrincipalForm),
            source_slot: Some(PublisherProofInputSlot::Evidence),
        }),
        build_publisher_proof_field_inheritance(PublisherProofFieldInheritanceOverrides {
            output_field: Some(PublisherProofInheritedField::ProofPurpose),
            source_slot: Some(PublisherProofInputSlot::Evidence),
        }),
        build_publisher_proof_field_inheritance(PublisherProofFieldInheritanceOverrides {
            output_field: Some(PublisherProofInheritedField::ProofClass),
            source_slot: Some(PublisherProofInputSlot::Evidence),
        }),
        build_publisher_proof_field_inheritance(PublisherProofFieldInheritanceOverrides {
            output_field: Some(PublisherProofInheritedField::UpstreamAttestationPresence),
            source_slot: Some(PublisherProofInputSlot::Evidence),
        }),
    ];

    // Act
    let paired_verdicts: Vec<PublisherProofVerdictFormDescriptor> = ALL_EVIDENCE_FORM_DESCRIPTORS
        .iter()
        .copied()
        .map(PublisherProofEvidenceFormDescriptor::emitted_verdict_form)
        .collect();

    // Assert
    for (idx, ev_form) in ALL_EVIDENCE_FORM_DESCRIPTORS.iter().copied().enumerate() {
        let vd_form = paired_verdicts[idx];
        assert_eq!(vd_form, ALL_VERDICT_FORM_DESCRIPTORS[idx]);
        assert_eq!(vd_form.purpose(), ev_form.purpose());
        assert_eq!(vd_form.principal_form(), ev_form.principal_form());
        assert_eq!(vd_form.proof_class(), ev_form.proof_class());
        assert_eq!(vd_form.strength_rank(), ev_form.strength_rank());
        assert_eq!(
            vd_form.required_authority_posture(),
            ev_form.required_authority_posture()
        );
        assert_eq!(vd_form.inherited_fields(), &expected_inherited);
        match ev_form {
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose,
                principal_form,
                transparency_policy: _,
            } => {
                assert_eq!(ev_form.variant_name(), "sigstore_provenance");
                assert_eq!(ev_form.variant_wire_code(), 1);
                assert_eq!(ev_form.proof_class(), ClaimProofClassIdentifier::Provenance);
                assert_eq!(ev_form.strength_rank(), 2);
                assert_eq!(ev_form.purpose(), purpose);
                assert_eq!(ev_form.principal_form(), principal_form);
                assert_eq!(
                    ev_form.oauth_provider_scope(),
                    OAuthProviderScope::GithubRepositoryControl
                );
                assert_eq!(
                    ev_form.max_encoded_bytes(),
                    MAX_PROVENANCE_EVIDENCE_ENCODED_BYTES
                );
                assert_eq!(vd_form.variant_name(), "verified_provenance");
                assert_eq!(vd_form.variant_wire_code(), 1);
                assert_eq!(
                    vd_form.max_encoded_bytes(),
                    MAX_PROVENANCE_VERDICT_ENCODED_BYTES
                );
            }
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose,
                principal_form,
            } => {
                assert_eq!(ev_form.variant_name(), "npm_maintainer_oauth");
                assert_eq!(ev_form.variant_wire_code(), 2);
                assert_eq!(
                    ev_form.proof_class(),
                    ClaimProofClassIdentifier::MaintainerOauth
                );
                assert_eq!(ev_form.strength_rank(), 1);
                assert_eq!(ev_form.purpose(), purpose);
                assert_eq!(ev_form.principal_form(), principal_form);
                assert_eq!(
                    ev_form.oauth_provider_scope(),
                    OAuthProviderScope::NpmMaintainerListing
                );
                assert_eq!(
                    ev_form.max_encoded_bytes(),
                    MAX_MAINTAINER_OAUTH_EVIDENCE_ENCODED_BYTES
                );
                assert_eq!(vd_form.variant_name(), "verified_maintainer_oauth");
                assert_eq!(vd_form.variant_wire_code(), 2);
                assert_eq!(
                    vd_form.max_encoded_bytes(),
                    MAX_MAINTAINER_OAUTH_VERDICT_ENCODED_BYTES
                );
            }
        }
    }
    assert_eq!(
        ALL_EVIDENCE_FORM_DESCRIPTORS[0].principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
} // evidence_and_verdict_form_descriptors_project_exact_metadata_and_inheritance
