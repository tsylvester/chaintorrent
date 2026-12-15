//! Unit tests for [`PayloadCipherIv`], auxiliary hash-card presence/wire-root views, and closed bounded `*FormDescriptor` spellings, projections, resolutions, and schemas.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use crate::credential_forms::{AlgebraicCapabilityChoice, IdentityScope};
use crate::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, ENCODING_VERSION_TAG_BYTES,
};
use crate::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use crate::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use crate::piece_geometry::CounterLayout;

use super::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, AdvisoryBacklinkPresence,
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementReceiptParamsOverrides, CompatibilitySuiteDomain,
    CompatibilitySuiteError, DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    HashCardAdvisoryBacklinkView, HashCardUpstreamAttestationView,
    MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES, MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES,
    MAX_RELEASE_COMPATIBILITY_SET_ABI_BYTES, MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES,
    PAIRING_COMPATIBILITY_STATEMENT_ABI_BYTES, PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PURE_PQ_COMPATIBILITY_STATEMENT_ABI_BYTES, PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
    PayloadCipherIv, PayloadCipherIvConstructorParamsOverrides,
    ReleaseCompatibilitySetFormDescriptor, SignedUpstreamAttestationViewOverrides,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
    UpstreamAttestationPresence, build_compatibility_statement_product,
    build_compatibility_statement_receipt_params, build_payload_cipher_iv_constructor_params,
    build_signed_upstream_attestation_view,
};

/// Covers: CR-06@v2, XA-01@v2, BRANCH-CIPHER-IV-LENGTH-MISMATCH@v2, BRANCH-CIPHER-IV-ALL-ZERO-REFUSED@v2, BRANCH-CIPHER-IV-AND-AUXILIARY-VIEW-PROJECTIONS@v2
/// Contract: PayloadCipherIv::try_new enforces exact 8B (64/64) and 12B (96/32) non-zero IV slices and projects counter_layout and as_bytes, while HashCardUpstreamAttestationView and HashCardAdvisoryBacklinkView project presence tags and 64-byte wire roots.
/// Arrange: 8B/12B valid non-zero IVs, mismatched 7B slice, all-zero 12B slice, RecordedAbsence and SignedSourceStatement attestation views, and Unanchored and Anchored advisory backlink views.
/// Act: construct PayloadCipherIv candidates and query presence() and wire_root_bytes() on auxiliary views.
/// Assert: valid IVs preserve layout and slice bytes, wrong widths return InvalidInitializationVectorLength, all-zero returns ZeroInitializationVector, and auxiliary views return exact presence tags and [0; 64] vs anchored root bytes.
#[test]
fn payload_cipher_iv_and_hash_card_auxiliary_views_enforce_bounds_and_project_presence() {
    // Arrange
    let raw_64 = [0x19_u8; AES_CTR_64_IV_BYTES];
    let raw_96 = [0x2A_u8; AES_CTR_96_IV_BYTES];
    let short_64 = [0x19_u8; 7];
    let zero_96 = [0_u8; AES_CTR_96_IV_BYTES];
    let signed_att = HashCardUpstreamAttestationView::SignedSourceStatement(
        build_signed_upstream_attestation_view(SignedUpstreamAttestationViewOverrides::default()),
    );
    let anchored_adv = HashCardAdvisoryBacklinkView::Anchored {
        advisory_root: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
    };

    // Act
    let iv_64 = PayloadCipherIv::try_new(build_payload_cipher_iv_constructor_params(
        &raw_64,
        PayloadCipherIvConstructorParamsOverrides::default(),
    ))
    .expect("8B non-zero IV succeeds");
    let iv_96 = PayloadCipherIv::try_new(build_payload_cipher_iv_constructor_params(
        &raw_96,
        PayloadCipherIvConstructorParamsOverrides {
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        },
    ))
    .expect("12B non-zero IV succeeds");
    let len_err = PayloadCipherIv::try_new(build_payload_cipher_iv_constructor_params(
        &short_64,
        PayloadCipherIvConstructorParamsOverrides {
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
        },
    ));
    let zero_err = PayloadCipherIv::try_new(build_payload_cipher_iv_constructor_params(
        &zero_96,
        PayloadCipherIvConstructorParamsOverrides {
            counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        },
    ));

    // Assert
    assert_eq!(iv_64.counter_layout(), CounterLayout::SixtyFourIvSixtyFour);
    assert_eq!(iv_64.as_bytes(), &raw_64);
    assert_eq!(iv_96.counter_layout(), CounterLayout::NinetySixIvThirtyTwo);
    assert_eq!(iv_96.as_bytes(), &raw_96);
    assert_eq!(
        len_err,
        Err(CompatibilitySuiteError::InvalidInitializationVectorLength {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            expected_bytes: AES_CTR_64_IV_BYTES,
            actual_bytes: 7,
        })
    );
    assert_eq!(
        zero_err,
        Err(CompatibilitySuiteError::ZeroInitializationVector)
    );

    assert_eq!(
        HashCardUpstreamAttestationView::RecordedAbsence.presence(),
        UpstreamAttestationPresence::RecordedAbsence
    );
    assert_eq!(
        signed_att.presence(),
        UpstreamAttestationPresence::SignedSourceStatement
    );
    assert_eq!(
        HashCardAdvisoryBacklinkView::Unanchored.presence(),
        AdvisoryBacklinkPresence::Unanchored
    );
    assert_eq!(
        HashCardAdvisoryBacklinkView::Unanchored.wire_root_bytes(),
        [0_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(anchored_adv.presence(), AdvisoryBacklinkPresence::Anchored);
    assert_eq!(
        anchored_adv.wire_root_bytes(),
        [0xEE_u8; BYTES64_IDENTIFIER_BYTES]
    );
} // payload_cipher_iv_and_hash_card_auxiliary_views_enforce_bounds_and_project_presence

/// Covers: CR-06@v2, IC-05@v2, IC-09@v2, LI-01@v2, XA-01@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN@v2, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN@v2, BRANCH-HASH-CARD-FORM-RESOLVE-ADMITTED@v2, BRANCH-HASH-CARD-FORM-RESOLVE-REFUSED@v2, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: all three closed *FormDescriptor types round-trip distinct spellings and wire codes, refuse unknown inputs, project algebra/stage/posture/disclosure/terms properties and CompatibilityStatementView fields, resolve valid DeploymentHashCardFormDescriptor triples while refusing invalid escrow triples, and construct exact FieldFrameSchema layouts with *ABI_BYTES ceilings distinct from versioned *ENCODED_BYTES ceilings.
/// Arrange: ALL variants of CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor, and DeploymentHashCardFormDescriptor plus decoded pure-PQ and pairing CompatibilityStatementView instances.
/// Act: inspect spellings, wire codes, boundary admissions/refusals, projections, DeploymentHashCardFormDescriptor::resolve outcomes, and schema() field counts and ceilings.
/// Assert: all descriptors round-trip and reject unknown names/codes, projections match spec, resolve admits all 4 forms and refuses confidential/ProjectPackage FirstFinderEscrow, and schemas have (16/18, 4, 24) fields and (544/608, 51_392, 1_245_184) ABI byte ceilings.
#[test]
fn form_descriptors_and_statement_views_project_properties_resolve_forms_and_build_schemas() {
    // Arrange
    let pq_stmt =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: None,
        })
        .decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides {
                accepted_form: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            },
        ))
        .expect("pure PQ statement decodes");
    let hybrid_stmt =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
            view: None,
        })
        .decode_receipt(build_compatibility_statement_receipt_params(
            CompatibilityStatementReceiptParamsOverrides {
                accepted_form: Some(CompatibilityStatementFormDescriptor::HybridDualCombiner),
            },
        ))
        .expect("hybrid statement decodes");

    // Act
    let pq_schema = CompatibilityStatementFormDescriptor::PurePostQuantumLattice
        .schema()
        .expect("pure PQ schema");
    let pair_schema = CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
        .schema()
        .expect("pairing schema");
    let rel_schema = ReleaseCompatibilitySetFormDescriptor::DualStage
        .schema()
        .expect("release schema");
    let hc_schema = DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
        .schema()
        .expect("hash card schema");

    // Assert
    for form in CompatibilityStatementFormDescriptor::ALL {
        assert_eq!(
            CompatibilityStatementFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            CompatibilityStatementFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    assert_eq!(
        CompatibilityStatementFormDescriptor::try_from_name("bad"),
        Err(CompatibilitySuiteError::UnknownIdentifierName {
            domain: CompatibilitySuiteDomain::CompatibilityStatementForm,
            unrecognized_name: "bad".to_owned(),
        })
    );
    assert_eq!(
        CompatibilityStatementFormDescriptor::try_from_wire_code(0),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::CompatibilityStatementForm,
            wire_code: 0,
        })
    );
    assert!(CompatibilityStatementFormDescriptor::PurePostQuantumLattice.uses_lattice_algebra());
    assert!(
        !CompatibilityStatementFormDescriptor::PurePostQuantumLattice.uses_pairing_collaborators()
    );
    assert!(CompatibilityStatementFormDescriptor::HybridDualCombiner.uses_lattice_algebra());
    assert!(CompatibilityStatementFormDescriptor::HybridDualCombiner.uses_pairing_collaborators());
    assert!(!CompatibilityStatementFormDescriptor::ClassicalPairingLaunch.uses_lattice_algebra());
    assert!(
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch.uses_pairing_collaborators()
    );
    assert_eq!(
        CompatibilityStatementFormDescriptor::from_capability_choice(
            AlgebraicCapabilityChoice::ModuleLweCat3
        ),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(
        CompatibilityStatementFormDescriptor::from_capability_choice(
            AlgebraicCapabilityChoice::Bn254
        ),
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );

    assert_eq!(pq_stmt.common().credential_form, pq_stmt.credential_form());
    assert_eq!(pq_stmt.suite_id(), &pq_stmt.common().suite_id);
    assert_eq!(pq_stmt.identity_scope(), IdentityScope::Asset);
    assert_eq!(
        pq_stmt.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat5
    );
    assert_eq!(
        pq_stmt.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ModuleLweCat5
    );
    assert_eq!(
        pq_stmt.statement_version(),
        DeliveryStatementVersion::UnchainedLnp22
    );
    assert_eq!(pq_stmt.verifier_form(), VerifierForm::Lnp22VeCat5RegimeB);
    assert_eq!(pq_stmt.kdf(), SuiteKdfIdentifier::Kmac256);
    assert_eq!(
        pq_stmt.commitment_scheme(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        pq_stmt.canonical_codec(),
        SuiteCanonicalCodecIdentifier::EvmAbi
    );
    assert_eq!(pq_stmt.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(pq_stmt.pairing_collaborators(), None);
    assert!(hybrid_stmt.pairing_collaborators().is_some());

    for form in ReleaseCompatibilitySetFormDescriptor::ALL {
        assert_eq!(
            ReleaseCompatibilitySetFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            ReleaseCompatibilitySetFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    assert_eq!(
        ReleaseCompatibilitySetFormDescriptor::try_from_wire_code(7),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::ReleaseCompatibilitySetForm,
            wire_code: 7,
        })
    );
    assert!(
        ReleaseCompatibilitySetFormDescriptor::DualStage.requires_classical_and_pq_stage_coverage()
    );
    assert!(
        !ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
            .requires_classical_and_pq_stage_coverage()
    );
    assert!(
        !ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
            .admits_statement_form(CompatibilityStatementFormDescriptor::ClassicalPairingLaunch)
    );

    for form in DeploymentHashCardFormDescriptor::ALL {
        assert_eq!(
            DeploymentHashCardFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            DeploymentHashCardFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    assert_eq!(
        DeploymentHashCardFormDescriptor::try_from_wire_code(9),
        Err(CompatibilitySuiteError::UnknownU8WireCode {
            domain: CompatibilitySuiteDomain::DeploymentHashCardForm,
            wire_code: 9,
        })
    );
    assert_eq!(
        DeploymentHashCardFormDescriptor::resolve(
            DeploymentAuthorityPosture::FirstFinderEscrow,
            PlaintextRootDisclosureMode::Public,
            ContentTermsFormDescriptor::RightsHolder,
        ),
        Ok(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic)
    );
    assert_eq!(
        DeploymentHashCardFormDescriptor::resolve(
            DeploymentAuthorityPosture::ExplicitPublisher,
            PlaintextRootDisclosureMode::Public,
            ContentTermsFormDescriptor::RightsHolder,
        ),
        Ok(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder)
    );
    assert_eq!(
        DeploymentHashCardFormDescriptor::resolve(
            DeploymentAuthorityPosture::ExplicitPublisher,
            PlaintextRootDisclosureMode::Public,
            ContentTermsFormDescriptor::ProjectPackage,
        ),
        Ok(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage)
    );
    assert_eq!(
        DeploymentHashCardFormDescriptor::resolve(
            DeploymentAuthorityPosture::ExplicitPublisher,
            PlaintextRootDisclosureMode::Absent,
            ContentTermsFormDescriptor::ProjectPackage,
        ),
        Ok(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential)
    );
    assert_eq!(
        DeploymentHashCardFormDescriptor::resolve(
            DeploymentAuthorityPosture::FirstFinderEscrow,
            PlaintextRootDisclosureMode::Absent,
            ContentTermsFormDescriptor::RightsHolder,
        ),
        Err(
            CompatibilitySuiteError::DisclosureModeDisallowedForHashCardForm {
                form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                actual_mode: PlaintextRootDisclosureMode::Absent,
            }
        )
    );
    assert_eq!(
        DeploymentHashCardFormDescriptor::resolve(
            DeploymentAuthorityPosture::FirstFinderEscrow,
            PlaintextRootDisclosureMode::Public,
            ContentTermsFormDescriptor::ProjectPackage,
        ),
        Err(
            CompatibilitySuiteError::ContentTermsFormDisallowedForHashCardForm {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        )
    );

    assert_eq!(pq_schema.field_count(), 16);
    assert_eq!(
        pq_schema.max_encoded_bytes(),
        PURE_PQ_COMPATIBILITY_STATEMENT_ABI_BYTES
    );
    assert_eq!(
        PURE_PQ_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
        ENCODING_VERSION_TAG_BYTES + PURE_PQ_COMPATIBILITY_STATEMENT_ABI_BYTES
    );
    assert_eq!(pair_schema.field_count(), 18);
    assert_eq!(
        pair_schema.max_encoded_bytes(),
        PAIRING_COMPATIBILITY_STATEMENT_ABI_BYTES
    );
    assert_eq!(
        PAIRING_COMPATIBILITY_STATEMENT_ENCODED_BYTES,
        ENCODING_VERSION_TAG_BYTES + PAIRING_COMPATIBILITY_STATEMENT_ABI_BYTES
    );
    assert_eq!(rel_schema.field_count(), 4);
    assert_eq!(
        rel_schema.max_encoded_bytes(),
        MAX_RELEASE_COMPATIBILITY_SET_ABI_BYTES
    );
    assert_eq!(
        MAX_RELEASE_COMPATIBILITY_SET_ENCODED_BYTES,
        ENCODING_VERSION_TAG_BYTES + MAX_RELEASE_COMPATIBILITY_SET_ABI_BYTES
    );
    assert_eq!(hc_schema.field_count(), 24);
    assert_eq!(
        hc_schema.max_encoded_bytes(),
        MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES
    );
    assert_eq!(
        MAX_DEPLOYMENT_HASH_CARD_ENCODED_BYTES,
        ENCODING_VERSION_TAG_BYTES + MAX_DEPLOYMENT_HASH_CARD_ABI_BYTES
    );
} // form_descriptors_and_statement_views_project_properties_resolve_forms_and_build_schemas

/// Covers: CR-06@v2, IC-05@v2, IC-09@v2, LI-01@v2, XA-01@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in compatibility_suite derives total Ord matching its ALL slice and ascending wire_code order.
/// Arrange: ALL slices of all fifteen identifiers, all three form descriptors, and CompatibilitySuiteConformanceCheck.
/// Act: verify strict ascending Ord and wire_code windows and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and wire_code(w[0]) < wire_code(w[1]) and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use std::collections::BTreeSet;

    use super::{
        CompatibilitySuiteConformanceCheck, CompatibilitySuiteEncodingVersion,
        SuiteEnvelopeConstructionIdentifier, SuiteExtentWireWidthIdentifier,
        SuiteHashToScalarIdentifier, SuiteKemConstructionIdentifier, SuitePayloadCipherIdentifier,
        SuiteProofConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
    };

    fn assert_coded_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_coded_ord(
        &CompatibilitySuiteDomain::ALL,
        CompatibilitySuiteDomain::wire_code,
    );
    assert_coded_ord(
        &CompatibilitySuiteEncodingVersion::ALL,
        CompatibilitySuiteEncodingVersion::wire_code,
    );
    assert_coded_ord(
        &SuiteKemConstructionIdentifier::ALL,
        SuiteKemConstructionIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuiteEnvelopeConstructionIdentifier::ALL,
        SuiteEnvelopeConstructionIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuiteProofConstructionIdentifier::ALL,
        SuiteProofConstructionIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuitePayloadCipherIdentifier::ALL,
        SuitePayloadCipherIdentifier::wire_code,
    );
    assert_coded_ord(&SuiteKdfIdentifier::ALL, SuiteKdfIdentifier::wire_code);
    assert_coded_ord(
        &SuiteCanonicalCodecIdentifier::ALL,
        SuiteCanonicalCodecIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuiteExtentWireWidthIdentifier::ALL,
        SuiteExtentWireWidthIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuiteChainFormsIdentifier::ALL,
        SuiteChainFormsIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuiteHashToScalarIdentifier::ALL,
        SuiteHashToScalarIdentifier::wire_code,
    );
    assert_coded_ord(
        &SuiteTargetGroupEncodingIdentifier::ALL,
        SuiteTargetGroupEncodingIdentifier::wire_code,
    );
    assert_coded_ord(
        &DeploymentAuthorityPosture::ALL,
        DeploymentAuthorityPosture::wire_code,
    );
    assert_coded_ord(
        &UpstreamAttestationPresence::ALL,
        UpstreamAttestationPresence::wire_code,
    );
    assert_coded_ord(
        &AdvisoryBacklinkPresence::ALL,
        AdvisoryBacklinkPresence::wire_code,
    );
    assert_coded_ord(
        &CompatibilityStatementFormDescriptor::ALL,
        CompatibilityStatementFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &ReleaseCompatibilitySetFormDescriptor::ALL,
        ReleaseCompatibilitySetFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &DeploymentHashCardFormDescriptor::ALL,
        DeploymentHashCardFormDescriptor::wire_code,
    );
    assert!(
        CompatibilitySuiteConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    let checks: BTreeSet<CompatibilitySuiteConformanceCheck> =
        CompatibilitySuiteConformanceCheck::ALL
            .iter()
            .rev()
            .copied()
            .collect();
    assert_eq!(
        checks.into_iter().collect::<Vec<_>>(),
        CompatibilitySuiteConformanceCheck::ALL
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
