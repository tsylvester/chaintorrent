//! Unit tests proving closed `CT-MERKLE-512-4K-V1` error identifier sets, failure categories, and custody-challenge
//! fields (`name`, `ALL` and `Ord` ordering, `try_from_name`, and `TryFrom<&str>`) for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::{
    CtMerkleChallengeField, CtMerkleError, CtMerkleErrorIdentifierSet, CtMerkleFailureCategory,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-CLOSED-SET-SPELLING-AND-ORDER
/// Contract: CtMerkleErrorIdentifierSet, CtMerkleFailureCategory, and CtMerkleChallengeField map every closed variant to a distinct canonical snake-case spelling and order strictly ascending across ALL and BTreeSet iteration.
/// Arrange: ALL slices and reversed variant arrays for CtMerkleErrorIdentifierSet, CtMerkleFailureCategory, and CtMerkleChallengeField.
/// Act: project canonical spellings via name, compare adjacent pairs via PartialOrd and Ord, and collect reversed slices into BTreeSet.
/// Assert: spellings are distinct and match independent snake-case literals, every adjacent pair compares Ordering::Less, and BTreeSet iteration order equals ALL.
#[test]
fn closed_error_descriptors_expose_distinct_canonical_spellings_and_strict_ascending_order() {
    // Arrange
    let identifier_sets = CtMerkleErrorIdentifierSet::ALL;
    let failure_categories = CtMerkleFailureCategory::ALL;
    let challenge_fields = CtMerkleChallengeField::ALL;
    let reversed_sets = [
        CtMerkleErrorIdentifierSet::ChallengeField,
        CtMerkleErrorIdentifierSet::FailureCategory,
    ];
    let reversed_categories = [
        CtMerkleFailureCategory::SpongeOrXof,
        CtMerkleFailureCategory::CustodyChallenge,
        CtMerkleFailureCategory::VerifiedSlice,
        CtMerkleFailureCategory::Outboard,
        CtMerkleFailureCategory::InputOrDisclosure,
        CtMerkleFailureCategory::Declaration,
    ];
    let reversed_fields = [
        CtMerkleChallengeField::ChallengedLeafIndex,
        CtMerkleChallengeField::TotalByteLength,
        CtMerkleChallengeField::TargetRoot,
        CtMerkleChallengeField::ChallengeNonce,
        CtMerkleChallengeField::CommitmentScheme,
        CtMerkleChallengeField::PacketKind,
    ];

    // Act
    let set_spellings = identifier_sets.map(CtMerkleErrorIdentifierSet::name);
    let category_spellings = failure_categories.map(CtMerkleFailureCategory::name);
    let field_spellings = challenge_fields.map(CtMerkleChallengeField::name);
    let ordered_sets: Vec<CtMerkleErrorIdentifierSet> = reversed_sets
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_categories: Vec<CtMerkleFailureCategory> = reversed_categories
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_fields: Vec<CtMerkleChallengeField> = reversed_fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(set_spellings, ["failure_category", "challenge_field"]);
    assert_eq!(
        set_spellings.into_iter().collect::<BTreeSet<_>>().len(),
        identifier_sets.len()
    );
    assert_eq!(
        category_spellings,
        [
            "declaration",
            "input_or_disclosure",
            "outboard",
            "verified_slice",
            "custody_challenge",
            "sponge_or_xof",
        ]
    );
    assert_eq!(
        category_spellings
            .into_iter()
            .collect::<BTreeSet<_>>()
            .len(),
        failure_categories.len()
    );
    assert_eq!(
        field_spellings,
        [
            "packet_kind",
            "commitment_scheme",
            "challenge_nonce",
            "target_root",
            "total_byte_length",
            "challenged_leaf_index",
        ]
    );
    assert_eq!(
        field_spellings.into_iter().collect::<BTreeSet<_>>().len(),
        challenge_fields.len()
    );
    assert_eq!(identifier_sets[0].cmp(&identifier_sets[1]), Ordering::Less);
    assert_eq!(
        identifier_sets[0].partial_cmp(&identifier_sets[1]),
        Some(Ordering::Less)
    );
    for pair in failure_categories.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    for pair in challenge_fields.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    assert_eq!(ordered_sets, identifier_sets);
    assert_eq!(ordered_categories, failure_categories);
    assert_eq!(ordered_fields, challenge_fields);
} // closed_error_descriptors_expose_distinct_canonical_spellings_and_strict_ascending_order

/// Covers: CR-02@v3, EC-02@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: CtMerkleFailureCategory and CtMerkleChallengeField admit every canonical snake-case spelling through try_from_name and TryFrom<&str>.
/// Arrange: independent tables of (canonical spelling, expected closed variant) pairs for CtMerkleFailureCategory and CtMerkleChallengeField.
/// Act: evaluate try_from_name and TryFrom<&str> on each spelling.
/// Assert: every call returns Ok(expected_variant).
#[test]
fn closed_error_identifiers_admit_every_known_canonical_name_via_method_and_try_from() {
    // Arrange
    let category_cases = [
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:failure_category_declaration",
            "declaration",
            CtMerkleFailureCategory::Declaration,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:failure_category_input_or_disclosure",
            "input_or_disclosure",
            CtMerkleFailureCategory::InputOrDisclosure,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:failure_category_outboard",
            "outboard",
            CtMerkleFailureCategory::Outboard,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:failure_category_verified_slice",
            "verified_slice",
            CtMerkleFailureCategory::VerifiedSlice,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:failure_category_custody_challenge",
            "custody_challenge",
            CtMerkleFailureCategory::CustodyChallenge,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:failure_category_sponge_or_xof",
            "sponge_or_xof",
            CtMerkleFailureCategory::SpongeOrXof,
        ),
    ];
    let field_cases = [
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:challenge_field_packet_kind",
            "packet_kind",
            CtMerkleChallengeField::PacketKind,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:challenge_field_commitment_scheme",
            "commitment_scheme",
            CtMerkleChallengeField::CommitmentScheme,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:challenge_field_challenge_nonce",
            "challenge_nonce",
            CtMerkleChallengeField::ChallengeNonce,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:challenge_field_target_root",
            "target_root",
            CtMerkleChallengeField::TargetRoot,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:challenge_field_total_byte_length",
            "total_byte_length",
            CtMerkleChallengeField::TotalByteLength,
        ),
        (
            "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME:challenge_field_challenged_leaf_index",
            "challenged_leaf_index",
            CtMerkleChallengeField::ChallengedLeafIndex,
        ),
    ];

    for (case_name, spelling, expected_category) in category_cases {
        // Act
        let via_method = CtMerkleFailureCategory::try_from_name(spelling);
        let via_trait = CtMerkleFailureCategory::try_from(spelling);

        // Assert
        assert_eq!(
            via_method,
            Ok(expected_category),
            "{case_name} via try_from_name"
        );
        assert_eq!(via_trait, Ok(expected_category), "{case_name} via TryFrom");
    }

    for (case_name, spelling, expected_field) in field_cases {
        // Act
        let via_method = CtMerkleChallengeField::try_from_name(spelling);
        let via_trait = CtMerkleChallengeField::try_from(spelling);

        // Assert
        assert_eq!(
            via_method,
            Ok(expected_field),
            "{case_name} via try_from_name"
        );
        assert_eq!(via_trait, Ok(expected_field), "{case_name} via TryFrom");
    }
} // closed_error_identifiers_admit_every_known_canonical_name_via_method_and_try_from

/// Covers: CR-02@v3, EC-02@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: CtMerkleFailureCategory and CtMerkleChallengeField fail closed on unrecognized boundary text with CtMerkleError::UnrecognizedIdentifierName carrying the target CtMerkleErrorIdentifierSet.
/// Arrange: unrecognized boundary strings (empty, uppercase, cross-set spellings, and unknown labels) for CtMerkleFailureCategory and CtMerkleChallengeField.
/// Act: evaluate try_from_name and TryFrom<&str> on each unrecognized string.
/// Assert: every call returns Err(CtMerkleError::UnrecognizedIdentifierName) with FailureCategory or ChallengeField and the exact unrecognized_name.
#[test]
fn closed_error_identifiers_refuse_unknown_names_with_target_identifier_set() {
    // Arrange
    let category_unknown_cases = [
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:failure_category_empty",
            "",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
                unrecognized_name: String::new(),
            }),
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:failure_category_uppercase",
            "DECLARATION",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
                unrecognized_name: String::from("DECLARATION"),
            }),
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:failure_category_cross_set_packet_kind",
            "packet_kind",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
                unrecognized_name: String::from("packet_kind"),
            }),
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:failure_category_unknown_label",
            "network_failure",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::FailureCategory,
                unrecognized_name: String::from("network_failure"),
            }),
        ),
    ];
    let field_unknown_cases = [
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:challenge_field_empty",
            "",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
                unrecognized_name: String::new(),
            }),
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:challenge_field_uppercase",
            "TARGET_ROOT",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
                unrecognized_name: String::from("TARGET_ROOT"),
            }),
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:challenge_field_cross_set_verified_slice",
            "verified_slice",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
                unrecognized_name: String::from("verified_slice"),
            }),
        ),
        (
            "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME:challenge_field_unknown_label",
            "sibling_hashes",
            Err(CtMerkleError::UnrecognizedIdentifierName {
                identifier_set: CtMerkleErrorIdentifierSet::ChallengeField,
                unrecognized_name: String::from("sibling_hashes"),
            }),
        ),
    ];

    for (case_name, spelling, expected) in category_unknown_cases {
        // Act
        let via_method = CtMerkleFailureCategory::try_from_name(spelling);
        let via_trait = CtMerkleFailureCategory::try_from(spelling);

        // Assert
        assert_eq!(via_method, expected, "{case_name} via try_from_name");
        assert_eq!(via_trait, expected, "{case_name} via TryFrom");
    }

    for (case_name, spelling, expected) in field_unknown_cases {
        // Act
        let via_method = CtMerkleChallengeField::try_from_name(spelling);
        let via_trait = CtMerkleChallengeField::try_from(spelling);

        // Assert
        assert_eq!(via_method, expected, "{case_name} via try_from_name");
        assert_eq!(via_trait, expected, "{case_name} via TryFrom");
    }
} // closed_error_identifiers_refuse_unknown_names_with_target_identifier_set
