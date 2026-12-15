//! Unit tests proving closed identifier spelling, nonzero framing tags, boundary `from_name` admission/refusal, and curve geometry contracts for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

use super::interface::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, PairingCapabilityError,
    PairingCurveIdentifier, PairingIdentifierDomain, PairingVerifierFormIdentifier,
    SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat, TargetGroupEncodingIdentifier,
};

struct DomainSpellingTagCase {
    case_name: &'static str,
    branch_tag: &'static str,
    domain: PairingIdentifierDomain,
    expected_name: &'static str,
    expected_tag: u8,
}

/// Covers: CR-10, BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG
/// Contract: PairingIdentifierDomain::name and tag map all 7 closed variants to distinct canonical snake-case spellings and distinct nonzero tags 1_u8..=7_u8.
/// Arrange: table of all 7 PairingIdentifierDomain variants with independent canonical spelling and nonzero u8 tag expectations.
/// Act: evaluate name() and tag() across all 7 rows.
/// Assert: every row matches its exact canonical spelling and tag, and all 7 spellings and nonzero tags are pairwise distinct.
#[test]
fn pairing_identifier_domain_maps_every_variant_to_distinct_spelling_and_nonzero_tag() {
    // Arrange
    let cases = [
        DomainSpellingTagCase {
            case_name: "domain_curve",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::Curve,
            expected_name: "curve",
            expected_tag: 1_u8,
        },
        DomainSpellingTagCase {
            case_name: "domain_verifier_form",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::VerifierForm,
            expected_name: "verifier_form",
            expected_tag: 2_u8,
        },
        DomainSpellingTagCase {
            case_name: "domain_target_group_encoding",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::TargetGroupEncoding,
            expected_name: "target_group_encoding",
            expected_tag: 3_u8,
        },
        DomainSpellingTagCase {
            case_name: "domain_source_group_encoding_format",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::SourceGroupEncodingFormat,
            expected_name: "source_group_encoding_format",
            expected_tag: 4_u8,
        },
        DomainSpellingTagCase {
            case_name: "domain_group",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::Group,
            expected_name: "group",
            expected_tag: 5_u8,
        },
        DomainSpellingTagCase {
            case_name: "domain_scalar_zero_policy",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::ScalarZeroPolicy,
            expected_name: "scalar_zero_policy",
            expected_tag: 6_u8,
        },
        DomainSpellingTagCase {
            case_name: "domain_identity_point_policy",
            branch_tag: "BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG",
            domain: PairingIdentifierDomain::IdentityPointPolicy,
            expected_name: "identity_point_policy",
            expected_tag: 7_u8,
        },
    ];
    let mut seen_names = BTreeSet::new();
    let mut seen_tags = BTreeSet::new();

    // Act & Assert
    for case in cases {
        // Act
        let actual_name = case.domain.name();
        let actual_tag = case.domain.tag();

        // Assert
        let case_name = case.case_name;
        assert_eq!(
            actual_name, case.expected_name,
            "{case_name} ({})",
            case.branch_tag
        );
        assert_eq!(
            actual_tag, case.expected_tag,
            "{case_name} ({})",
            case.branch_tag
        );
        assert_ne!(actual_tag, 0_u8, "{case_name} ({})", case.branch_tag);
        seen_names.insert(actual_name);
        seen_tags.insert(actual_tag);
    }
    assert_eq!(seen_names.len(), 7);
    assert_eq!(seen_tags.len(), 7);
} // pairing_identifier_domain_maps_every_variant_to_distinct_spelling_and_nonzero_tag

struct CurveSpellingAndFromNameCase {
    case_name: &'static str,
    branch_tag: &'static str,
    raw_name: &'static str,
    expected: Result<PairingCurveIdentifier, PairingCapabilityError>,
}

/// Covers: CR-10, BRANCH-CURVE-SPELLING-AND-TAG, BRANCH-CURVE-FROM-NAME-ADMITTED, BRANCH-CURVE-FROM-NAME-REFUSED
/// Contract: PairingCurveIdentifier::name, tag, and from_name map Bn254/Bls12_381 to ("bn254", 1_u8) and ("bls12_381", 2_u8) and refuse unknown curve text.
/// Arrange: closed PairingCurveIdentifier variants and table of admitted and refused boundary strings.
/// Act: evaluate name(), tag(), and from_name() across all rows.
/// Assert: Bn254/Bls12_381 return exact spellings/tags and admit cleanly while unknown/case-altered strings return UnrecognizedIdentifier for Curve.
#[test]
fn pairing_curve_identifier_spelling_tag_and_from_name_enforce_closed_set() {
    // Arrange
    let bn254 = PairingCurveIdentifier::Bn254;
    let bls = PairingCurveIdentifier::Bls12_381;
    let from_name_cases = [
        CurveSpellingAndFromNameCase {
            case_name: "admit_bn254",
            branch_tag: "BRANCH-CURVE-FROM-NAME-ADMITTED",
            raw_name: "bn254",
            expected: Ok(PairingCurveIdentifier::Bn254),
        },
        CurveSpellingAndFromNameCase {
            case_name: "admit_bls12_381",
            branch_tag: "BRANCH-CURVE-FROM-NAME-ADMITTED",
            raw_name: "bls12_381",
            expected: Ok(PairingCurveIdentifier::Bls12_381),
        },
        CurveSpellingAndFromNameCase {
            case_name: "refuse_uppercase_bn254",
            branch_tag: "BRANCH-CURVE-FROM-NAME-REFUSED",
            raw_name: "BN254",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::Curve,
            }),
        },
        CurveSpellingAndFromNameCase {
            case_name: "refuse_unknown_curve_secp256k1",
            branch_tag: "BRANCH-CURVE-FROM-NAME-REFUSED",
            raw_name: "secp256k1",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::Curve,
            }),
        },
    ];

    // Act
    let bn254_name = bn254.name();
    let bn254_tag = bn254.tag();
    let bls_name = bls.name();
    let bls_tag = bls.tag();

    // Assert
    assert_eq!(bn254_name, "bn254");
    assert_eq!(bn254_tag, 1_u8);
    assert_eq!(bls_name, "bls12_381");
    assert_eq!(bls_tag, 2_u8);
    for case in from_name_cases {
        let case_name = case.case_name;
        let actual = PairingCurveIdentifier::from_name(case.raw_name);
        assert_eq!(actual, case.expected, "{case_name} ({})", case.branch_tag);
    }
} // pairing_curve_identifier_spelling_tag_and_from_name_enforce_closed_set

struct CurveGeometryCase {
    case_name: &'static str,
    branch_tag: &'static str,
    curve: PairingCurveIdentifier,
    expected_modulus: [u8; SCALAR_CANONICAL_BYTES],
    expected_verifier_form: PairingVerifierFormIdentifier,
    expected_target_encoding: TargetGroupEncodingIdentifier,
    expected_g1_evm_bytes: usize,
    expected_g1_compressed_bytes: usize,
    expected_g2_evm_bytes: usize,
    expected_g2_compressed_bytes: usize,
    expected_gt_bytes: usize,
}

/// Covers: CR-10, BRANCH-CURVE-GEOMETRY-AND-SECRET-DESCRIPTORS
/// Contract: PairingCurveIdentifier resolves exact prime modulus, verifier form, GT encoding, word-aligned EVM and compressed widths, and EphemeralPairingSecret descriptors.
/// Arrange: table covering PairingCurveIdentifier::Bn254 and PairingCurveIdentifier::Bls12_381 with independent geometry literals.
/// Act: query scalar_modulus_be, verifier_form, canonical_target_group_encoding, g1/g2/target byte lengths, and ephemeral secret descriptors.
/// Assert: every property matches its independent literal, EVM precompile lengths are exact multiples of EVM_ABI_WORD_BYTES (32), and secret descriptors declare 32B and 384B/576B.
#[test]
fn pairing_curve_identifier_resolves_geometry_and_ephemeral_secret_descriptors() {
    // Arrange
    let cases = [
        CurveGeometryCase {
            case_name: "bn254_geometry",
            branch_tag: "BRANCH-CURVE-GEOMETRY-AND-SECRET-DESCRIPTORS",
            curve: PairingCurveIdentifier::Bn254,
            expected_modulus: BN254_SCALAR_MODULUS_BE,
            expected_verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
            expected_target_encoding: TargetGroupEncodingIdentifier::Bn254Eip197,
            expected_g1_evm_bytes: 64,
            expected_g1_compressed_bytes: 32,
            expected_g2_evm_bytes: 128,
            expected_g2_compressed_bytes: 64,
            expected_gt_bytes: 384,
        },
        CurveGeometryCase {
            case_name: "bls12_381_geometry",
            branch_tag: "BRANCH-CURVE-GEOMETRY-AND-SECRET-DESCRIPTORS",
            curve: PairingCurveIdentifier::Bls12_381,
            expected_modulus: BLS12_381_SCALAR_MODULUS_BE,
            expected_verifier_form: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
            expected_target_encoding: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
            expected_g1_evm_bytes: 128,
            expected_g1_compressed_bytes: 48,
            expected_g2_evm_bytes: 256,
            expected_g2_compressed_bytes: 96,
            expected_gt_bytes: 576,
        },
    ];

    // Act & Assert
    for case in cases {
        // Act
        let modulus = case.curve.scalar_modulus_be();
        let verifier_form = case.curve.verifier_form();
        let target_encoding = case.curve.canonical_target_group_encoding();
        let g1_evm = case
            .curve
            .g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile);
        let g1_comp = case
            .curve
            .g1_encoded_byte_length(SourceGroupEncodingFormat::Compressed);
        let g2_evm = case
            .curve
            .g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile);
        let g2_comp = case
            .curve
            .g2_encoded_byte_length(SourceGroupEncodingFormat::Compressed);
        let gt_len = case.curve.target_group_byte_length();
        let scalar_secret_form = case.curve.ephemeral_scalar_secret_form();
        let gt_secret_form = case.curve.ephemeral_target_group_secret_form();

        // Assert
        let case_name = case.case_name;
        assert_eq!(
            modulus, case.expected_modulus,
            "{case_name} ({})",
            case.branch_tag
        );
        assert_eq!(
            verifier_form, case.expected_verifier_form,
            "{case_name} ({})",
            case.branch_tag
        );
        assert_eq!(
            target_encoding, case.expected_target_encoding,
            "{case_name} ({})",
            case.branch_tag
        );
        assert_eq!(g1_evm, case.expected_g1_evm_bytes, "{case_name}");
        assert_eq!(g1_comp, case.expected_g1_compressed_bytes, "{case_name}");
        assert_eq!(g2_evm, case.expected_g2_evm_bytes, "{case_name}");
        assert_eq!(g2_comp, case.expected_g2_compressed_bytes, "{case_name}");
        assert_eq!(gt_len, case.expected_gt_bytes, "{case_name}");
        assert_eq!(
            g1_evm.checked_rem(EVM_ABI_WORD_BYTES),
            Some(0),
            "{case_name}"
        );
        assert_eq!(
            g2_evm.checked_rem(EVM_ABI_WORD_BYTES),
            Some(0),
            "{case_name}"
        );
        assert_eq!(
            scalar_secret_form,
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            },
            "{case_name}"
        );
        assert_eq!(
            gt_secret_form,
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: case.expected_gt_bytes,
            },
            "{case_name}"
        );
    }
} // pairing_curve_identifier_resolves_geometry_and_ephemeral_secret_descriptors

struct VerifierFormFromNameCase {
    case_name: &'static str,
    branch_tag: &'static str,
    raw_name: &'static str,
    expected: Result<PairingVerifierFormIdentifier, PairingCapabilityError>,
}

/// Covers: CR-10, BRANCH-VERIFIER-FORM-SPELLING-TAG-AND-G2-SUPPORT, BRANCH-VERIFIER-FORM-FROM-NAME-ADMITTED, BRANCH-VERIFIER-FORM-FROM-NAME-REFUSED
/// Contract: PairingVerifierFormIdentifier maps G1ArithmeticOnly/BothSourceGroupsMsm to canonical spellings, tags, and G2 support booleans, and refuses unknown text.
/// Arrange: both closed PairingVerifierFormIdentifier variants and table of admitted and refused boundary strings.
/// Act: evaluate name(), tag(), supports_verifier_g2_arithmetic(), and from_name().
/// Assert: G1ArithmeticOnly yields ("g1_arithmetic_and_pairing_product", 1, false), BothSourceGroupsMsm yields ("g1_and_g2_msm_with_pairing_product", 2, true), and unknown text returns UnrecognizedIdentifier for VerifierForm.
#[test]
fn pairing_verifier_form_identifier_enforces_spelling_tag_g2_support_and_from_name() {
    // Arrange
    let g1_only = PairingVerifierFormIdentifier::G1ArithmeticOnly;
    let both_msm = PairingVerifierFormIdentifier::BothSourceGroupsMsm;
    let cases = [
        VerifierFormFromNameCase {
            case_name: "admit_g1_arithmetic_only",
            branch_tag: "BRANCH-VERIFIER-FORM-FROM-NAME-ADMITTED",
            raw_name: "g1_arithmetic_and_pairing_product",
            expected: Ok(PairingVerifierFormIdentifier::G1ArithmeticOnly),
        },
        VerifierFormFromNameCase {
            case_name: "admit_both_source_groups_msm",
            branch_tag: "BRANCH-VERIFIER-FORM-FROM-NAME-ADMITTED",
            raw_name: "g1_and_g2_msm_with_pairing_product",
            expected: Ok(PairingVerifierFormIdentifier::BothSourceGroupsMsm),
        },
        VerifierFormFromNameCase {
            case_name: "refuse_unknown_verifier_form",
            branch_tag: "BRANCH-VERIFIER-FORM-FROM-NAME-REFUSED",
            raw_name: "g2_only_pairing",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::VerifierForm,
            }),
        },
    ];

    // Act
    let g1_name = g1_only.name();
    let g1_tag = g1_only.tag();
    let g1_g2_support = g1_only.supports_verifier_g2_arithmetic();
    let both_name = both_msm.name();
    let both_tag = both_msm.tag();
    let both_g2_support = both_msm.supports_verifier_g2_arithmetic();

    // Assert
    assert_eq!(g1_name, "g1_arithmetic_and_pairing_product");
    assert_eq!(g1_tag, 1_u8);
    assert!(!g1_g2_support);
    assert_eq!(both_name, "g1_and_g2_msm_with_pairing_product");
    assert_eq!(both_tag, 2_u8);
    assert!(both_g2_support);
    for case in cases {
        let case_name = case.case_name;
        let actual = PairingVerifierFormIdentifier::from_name(case.raw_name);
        assert_eq!(actual, case.expected, "{case_name} ({})", case.branch_tag);
    }
} // pairing_verifier_form_identifier_enforces_spelling_tag_g2_support_and_from_name

struct TargetEncodingFromNameCase {
    case_name: &'static str,
    branch_tag: &'static str,
    raw_name: &'static str,
    expected: Result<TargetGroupEncodingIdentifier, PairingCapabilityError>,
}

/// Covers: CR-10, BRANCH-TARGET-ENCODING-SPELLING-TAG-CURVE-AND-WIDTH, BRANCH-TARGET-ENCODING-FROM-NAME-ADMITTED, BRANCH-TARGET-ENCODING-FROM-NAME-REFUSED
/// Contract: TargetGroupEncodingIdentifier maps Bn254Eip197 and Bls12_381Cfrg to canonical spellings, tags, owning curves, and 384/576 widths, and refuses unknown text.
/// Arrange: both closed TargetGroupEncodingIdentifier variants and table of admitted and refused boundary strings.
/// Act: evaluate name(), tag(), curve(), encoded_byte_length(), and from_name().
/// Assert: Bn254Eip197 yields ("bn254_eip197_optimal_ate_exact", 1, Bn254, 384), Bls12_381Cfrg yields ("bls12_381_cfrg_optimal_ate_exact", 2, Bls12_381, 576), and unknown text returns UnrecognizedIdentifier for TargetGroupEncoding.
#[test]
fn target_group_encoding_identifier_enforces_spelling_tag_curve_width_and_from_name() {
    // Arrange
    let bn254_gt = TargetGroupEncodingIdentifier::Bn254Eip197;
    let bls_gt = TargetGroupEncodingIdentifier::Bls12_381Cfrg;
    let cases = [
        TargetEncodingFromNameCase {
            case_name: "admit_bn254_eip197",
            branch_tag: "BRANCH-TARGET-ENCODING-FROM-NAME-ADMITTED",
            raw_name: "bn254_eip197_optimal_ate_exact",
            expected: Ok(TargetGroupEncodingIdentifier::Bn254Eip197),
        },
        TargetEncodingFromNameCase {
            case_name: "admit_bls12_381_cfrg",
            branch_tag: "BRANCH-TARGET-ENCODING-FROM-NAME-ADMITTED",
            raw_name: "bls12_381_cfrg_optimal_ate_exact",
            expected: Ok(TargetGroupEncodingIdentifier::Bls12_381Cfrg),
        },
        TargetEncodingFromNameCase {
            case_name: "refuse_unknown_target_encoding",
            branch_tag: "BRANCH-TARGET-ENCODING-FROM-NAME-REFUSED",
            raw_name: "bn254_reduced_multiple",
            expected: Err(PairingCapabilityError::UnrecognizedIdentifier {
                domain: PairingIdentifierDomain::TargetGroupEncoding,
            }),
        },
    ];

    // Act
    let bn254_name = bn254_gt.name();
    let bn254_tag = bn254_gt.tag();
    let bn254_curve = bn254_gt.curve();
    let bn254_len = bn254_gt.encoded_byte_length();
    let bls_name = bls_gt.name();
    let bls_tag = bls_gt.tag();
    let bls_curve = bls_gt.curve();
    let bls_len = bls_gt.encoded_byte_length();

    // Assert
    assert_eq!(bn254_name, "bn254_eip197_optimal_ate_exact");
    assert_eq!(bn254_tag, 1_u8);
    assert_eq!(bn254_curve, PairingCurveIdentifier::Bn254);
    assert_eq!(bn254_len, 384_usize);
    assert_eq!(bls_name, "bls12_381_cfrg_optimal_ate_exact");
    assert_eq!(bls_tag, 2_u8);
    assert_eq!(bls_curve, PairingCurveIdentifier::Bls12_381);
    assert_eq!(bls_len, 576_usize);
    for case in cases {
        let case_name = case.case_name;
        let actual = TargetGroupEncodingIdentifier::from_name(case.raw_name);
        assert_eq!(actual, case.expected, "{case_name} ({})", case.branch_tag);
    }
} // target_group_encoding_identifier_enforces_spelling_tag_curve_width_and_from_name

/// Covers: CR-10, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier and conformance check in pairing_trait derives total Ord matching its ALL slice and ascending u8 tag order.
/// Arrange: ALL slices of all eight closed identifiers and PairingConformanceCheck.
/// Act: verify strict ascending Ord and tag windows across each ALL slice and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] (and tag(w[0]) < tag(w[1]) on identifiers) and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use super::interface::{IdentityPointPolicy, PairingGroupIdentifier, ScalarZeroPolicy};
    use super::mock_conformance::PairingConformanceCheck;

    fn assert_tagged_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], tag: fn(T) -> u8) {
        assert!(all.windows(2).all(|w| w[0] < w[1] && tag(w[0]) < tag(w[1])));
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_tagged_ord(&PairingIdentifierDomain::ALL, PairingIdentifierDomain::tag);
    assert_tagged_ord(&PairingCurveIdentifier::ALL, PairingCurveIdentifier::tag);
    assert_tagged_ord(
        &PairingVerifierFormIdentifier::ALL,
        PairingVerifierFormIdentifier::tag,
    );
    assert_tagged_ord(
        &TargetGroupEncodingIdentifier::ALL,
        TargetGroupEncodingIdentifier::tag,
    );
    assert_tagged_ord(
        &SourceGroupEncodingFormat::ALL,
        SourceGroupEncodingFormat::tag,
    );
    assert_tagged_ord(&PairingGroupIdentifier::ALL, PairingGroupIdentifier::tag);
    assert_tagged_ord(&ScalarZeroPolicy::ALL, ScalarZeroPolicy::tag);
    assert_tagged_ord(&IdentityPointPolicy::ALL, IdentityPointPolicy::tag);
    assert!(PairingConformanceCheck::ALL.windows(2).all(|w| w[0] < w[1]));
    let checks: BTreeSet<PairingConformanceCheck> =
        PairingConformanceCheck::ALL.iter().rev().copied().collect();
    assert_eq!(
        checks.into_iter().collect::<Vec<_>>(),
        PairingConformanceCheck::ALL
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
