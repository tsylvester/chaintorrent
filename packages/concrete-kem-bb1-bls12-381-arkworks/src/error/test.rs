//! Unit tests for closed error-classification identifiers, canonical `Ord` order, and pre-effect disposition projection.

use std::collections::BTreeSet;

use kem_port::error::KemDisposition;

use super::{
    Bb1Bls12_381ArkworksBindingMismatch, Bb1Bls12_381ArkworksCodecFailure,
    Bb1Bls12_381ArkworksErrorKind, Bb1Bls12_381ArkworksPairingCheckFailure,
    Bb1Bls12_381ArkworksPreEffectDisposition, Bb1Bls12_381ArkworksScalarFailure,
};

struct ClosedEnumAudit<T> {
    spellings: Vec<&'static str>,
    unique_spelling_count: usize,
    display_strings: Vec<String>,
    strictly_ascending: bool,
    round_tripped: Vec<T>,
}

fn inspect_closed_enum<T>(all: &[T], name_fn: fn(T) -> &'static str) -> ClosedEnumAudit<T>
where
    T: Copy + Ord + std::fmt::Display,
{
    let spellings: Vec<&'static str> = all.iter().copied().map(name_fn).collect();
    let unique_spelling_count = spellings.iter().copied().collect::<BTreeSet<_>>().len();
    let display_strings: Vec<String> = all.iter().map(ToString::to_string).collect();
    let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let round_tripped: Vec<T> = all
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    ClosedEnumAudit {
        spellings,
        unique_spelling_count,
        display_strings,
        strictly_ascending,
        round_tripped,
    }
}

fn assert_closed_enum_audit<T>(
    audit: &ClosedEnumAudit<T>,
    all: &[T],
    expected_spellings: &[&'static str],
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert_eq!(audit.spellings.as_slice(), expected_spellings);
    assert_eq!(audit.unique_spelling_count, all.len());
    let expected_displays: Vec<String> =
        expected_spellings.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(audit.display_strings, expected_displays);
    assert!(audit.strictly_ascending);
    assert_eq!(audit.round_tripped.as_slice(), all);
}

/// Covers: CR-08, CD-08, BRANCH-CLASSIFICATION-IDENTIFIER-NAME-AND-DISPLAY, BRANCH-CLOSED-SET-ORDER
/// Contract: all six closed error classification enums expose strictly ascending ALL slices and distinct canonical snake-case name() and Display spellings.
/// Arrange: canonical expected snake-case spelling tables for all six closed error classification enums.
/// Act:     inspect name(), Display formatting, pairwise Ord ordering, and reversed BTreeSet round-trip over every enum's ALL slice.
/// Assert:  every enum matches its expected spellings with unique names, identical Display output, strictly ascending Ord order, and lossless BTreeSet round-trip.
#[test]
fn classification_identifiers_name_display_and_canonical_order() {
    // Arrange
    let expected_error_kinds = [
        "entropy",
        "hashing",
        "kdf",
        "declaration",
        "kem_declaration",
        "holder_grant_forbidden",
        "input_encoding",
        "pairing_verification",
        "scalar_arithmetic",
        "cross_slot_binding",
        "output_encoding",
    ];
    let expected_pre_effect_dispositions = ["value_refusal", "pre_effect_failure"];
    let expected_pairing_failures = [
        "malformed_group_point",
        "identity_element",
        "credential_equation",
        "capsule_well_formedness",
        "target_group_encoding",
    ];
    let expected_scalar_failures = [
        "non_invertible_denominator",
        "zero_blinding_scalar",
        "hash_to_scalar_reduction",
    ];
    let expected_codec_failures = [
        "truncated_payload",
        "oversized_payload",
        "unsupported_version_tag",
        "malformed_header",
        "unexpected_byte_width",
    ];
    let expected_binding_mismatches = [
        "parameter_set_digest",
        "deployment_identity",
        "entitlement_identity",
        "scope_boundary",
    ];

    // Act
    let error_kind_audit = inspect_closed_enum(
        &Bb1Bls12_381ArkworksErrorKind::ALL,
        Bb1Bls12_381ArkworksErrorKind::name,
    );
    let pre_effect_audit = inspect_closed_enum(
        &Bb1Bls12_381ArkworksPreEffectDisposition::ALL,
        Bb1Bls12_381ArkworksPreEffectDisposition::name,
    );
    let pairing_audit = inspect_closed_enum(
        &Bb1Bls12_381ArkworksPairingCheckFailure::ALL,
        Bb1Bls12_381ArkworksPairingCheckFailure::name,
    );
    let scalar_audit = inspect_closed_enum(
        &Bb1Bls12_381ArkworksScalarFailure::ALL,
        Bb1Bls12_381ArkworksScalarFailure::name,
    );
    let codec_audit = inspect_closed_enum(
        &Bb1Bls12_381ArkworksCodecFailure::ALL,
        Bb1Bls12_381ArkworksCodecFailure::name,
    );
    let binding_audit = inspect_closed_enum(
        &Bb1Bls12_381ArkworksBindingMismatch::ALL,
        Bb1Bls12_381ArkworksBindingMismatch::name,
    );

    // Assert
    assert_closed_enum_audit(
        &error_kind_audit,
        &Bb1Bls12_381ArkworksErrorKind::ALL,
        &expected_error_kinds,
    );
    assert_closed_enum_audit(
        &pre_effect_audit,
        &Bb1Bls12_381ArkworksPreEffectDisposition::ALL,
        &expected_pre_effect_dispositions,
    );
    assert_closed_enum_audit(
        &pairing_audit,
        &Bb1Bls12_381ArkworksPairingCheckFailure::ALL,
        &expected_pairing_failures,
    );
    assert_closed_enum_audit(
        &scalar_audit,
        &Bb1Bls12_381ArkworksScalarFailure::ALL,
        &expected_scalar_failures,
    );
    assert_closed_enum_audit(
        &codec_audit,
        &Bb1Bls12_381ArkworksCodecFailure::ALL,
        &expected_codec_failures,
    );
    assert_closed_enum_audit(
        &binding_audit,
        &Bb1Bls12_381ArkworksBindingMismatch::ALL,
        &expected_binding_mismatches,
    );
} // classification_identifiers_name_display_and_canonical_order

/// Covers: CR-08, BRANCH-PRE-EFFECT-DISPOSITION-TO-KEM-VALUE-REFUSAL, BRANCH-PRE-EFFECT-DISPOSITION-TO-KEM-PRE-EFFECT
/// Contract: Bb1Bls12_381ArkworksPreEffectDisposition::to_kem_disposition maps ValueRefusal and PreEffectFailure onto their matching pre-effect KemDisposition variants.
/// Arrange: both closed Bb1Bls12_381ArkworksPreEffectDisposition variants from ALL.
/// Act:     project each variant via to_kem_disposition().
/// Assert:  ValueRefusal projects to KemDisposition::ValueRefusal and PreEffectFailure projects to KemDisposition::PreEffectFailure.
#[test]
fn pre_effect_disposition_projects_onto_kem_disposition() {
    // Arrange
    let [value_refusal, pre_effect] = Bb1Bls12_381ArkworksPreEffectDisposition::ALL;

    // Act
    let value_refusal_kem = value_refusal.to_kem_disposition();
    let pre_effect_kem = pre_effect.to_kem_disposition();

    // Assert
    assert_eq!(value_refusal_kem, KemDisposition::ValueRefusal);
    assert_eq!(pre_effect_kem, KemDisposition::PreEffectFailure);
} // pre_effect_disposition_projects_onto_kem_disposition
