//! Unit tests proving closed `CT-MERKLE-512-4K-V1` declaration constants, identifier spellings and total ordering,
//! and boundary spelling admissions for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use hashing_port::declaration::{BYTES64_DIGEST_BYTE_LENGTH, HashingCustomizationMode};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use super::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_CHALLENGE_NONCE_BYTES,
    CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_CSHAKE_FUNCTION_NAME,
    CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES, CT_MERKLE_LEAF_NODE_DOMAIN_BYTE,
    CT_MERKLE_MAX_CHALLENGE_LEAF_BYTES, CT_MERKLE_MAX_CHALLENGE_PATH_BYTES,
    CT_MERKLE_MAX_DOMAIN_TAG_BYTES, CT_MERKLE_MAX_OUTBOARD_BYTES, CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
    CT_MERKLE_MAX_SECRET_INPUT_BYTES, CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
    CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES, CT_MERKLE_MAX_SLICE_PROOF_BYTES,
    CT_MERKLE_MAX_VERIFIED_SLICE_BYTES, CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
    CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_NODE_BYTES, CT_MERKLE_PARENT_NODE_DOMAIN_BYTE,
    CT_MERKLE_SECURITY_TIER, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
    CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleAdmittedSingleUseForm,
    CtMerkleAdmittedSingleUseFormOverrides, CtMerkleDeclaration,
    CtMerkleDeclarationConstructorParamsOverrides, CtMerkleDeclarationError,
    CtMerkleDeclarationIdentifierCategory, CtMerkleSpongeMode, CtMerkleTreeCompressionMode,
    build_ct_merkle_admitted_single_use_form, build_ct_merkle_declaration,
};

/// Covers: CR-02@v2, CR-11, BRANCH-CLOSED-SET-SPELLING-AND-ORDER
/// Contract: closed declaration identifiers, protocol constants, secret-requirement and sponge-mode projections, and ordered declaration records expose distinct canonical spellings and strictly ascending Ord and BTreeSet ordering.
/// Arrange: ALL slices for CtMerkleDeclarationIdentifierCategory, CtMerkleTreeCompressionMode, and CtMerkleSpongeMode, reversed single-use form and declaration pairs, and protocol-fixed constants.
/// Act: evaluate name, requires_verification_secret, from_customization_mode, PartialOrd/Ord comparisons, and BTreeSet collection across every closed type.
/// Assert: spellings, projections, constant widths/ceilings, and ascending BTreeSet orders match independent protocol literals.
#[test]
fn closed_set_identifiers_and_ordered_values_expose_canonical_spellings_projections_and_strict_order()
 {
    // Arrange
    let categories = CtMerkleDeclarationIdentifierCategory::ALL;
    let compression_modes = CtMerkleTreeCompressionMode::ALL;
    let sponge_modes = CtMerkleSpongeMode::ALL;
    let single_use_first =
        build_ct_merkle_admitted_single_use_form(CtMerkleAdmittedSingleUseFormOverrides {
            single_use_form: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 16,
                },
            }),
            scope: None,
            payload_kind: None,
        });
    let single_use_second =
        build_ct_merkle_admitted_single_use_form(CtMerkleAdmittedSingleUseFormOverrides {
            single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            }),
            scope: None,
            payload_kind: None,
        });
    let declaration_unbound =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides {
            member_declaration_params: None,
            admitted_settings: Some(None),
        });
    let declaration_bound =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());

    // Act
    let category_spellings = categories.map(CtMerkleDeclarationIdentifierCategory::name);
    let compression_spellings = compression_modes.map(CtMerkleTreeCompressionMode::name);
    let secret_requirements =
        compression_modes.map(CtMerkleTreeCompressionMode::requires_verification_secret);
    let sponge_spellings = sponge_modes.map(CtMerkleSpongeMode::name);
    let mapped_sponges = [
        CtMerkleSpongeMode::from_customization_mode(HashingCustomizationMode::Uncustomized),
        CtMerkleSpongeMode::from_customization_mode(HashingCustomizationMode::DomainSeparated),
    ];
    let ordered_categories: Vec<CtMerkleDeclarationIdentifierCategory> = [
        CtMerkleDeclarationIdentifierCategory::SpongeMode,
        CtMerkleDeclarationIdentifierCategory::TreeCompressionMode,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    let ordered_compressions: Vec<CtMerkleTreeCompressionMode> = [
        CtMerkleTreeCompressionMode::AbsentSentinel,
        CtMerkleTreeCompressionMode::KeyedKmac256_512,
        CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    let ordered_sponges: Vec<CtMerkleSpongeMode> = [
        CtMerkleSpongeMode::DomainSeparatedCshake256,
        CtMerkleSpongeMode::UncustomizedShake256,
    ]
    .into_iter()
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    let ordered_single_use: Vec<CtMerkleAdmittedSingleUseForm> =
        [single_use_second, single_use_first]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
    let ordered_declarations: Vec<CtMerkleDeclaration> =
        [declaration_bound.clone(), declaration_unbound.clone()]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

    // Assert
    assert_eq!(category_spellings, ["tree_compression_mode", "sponge_mode"]);
    assert_eq!(
        compression_spellings,
        [
            "unkeyed_cshake256_512",
            "keyed_kmac256_512",
            "absent_sentinel"
        ]
    );
    assert_eq!(secret_requirements, [false, true, false]);
    assert_eq!(
        sponge_spellings,
        ["uncustomized_shake256", "domain_separated_cshake256"]
    );
    assert_eq!(mapped_sponges, sponge_modes);
    assert_eq!(categories[0].cmp(&categories[1]), Ordering::Less);
    assert_eq!(
        categories[0].partial_cmp(&categories[1]),
        Some(Ordering::Less)
    );
    for pair in compression_modes.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
    }
    assert_eq!(sponge_modes[0].cmp(&sponge_modes[1]), Ordering::Less);
    assert_eq!(ordered_categories, categories);
    assert_eq!(ordered_compressions, compression_modes);
    assert_eq!(ordered_sponges, sponge_modes);
    assert_eq!(
        ordered_single_use,
        vec![single_use_first, single_use_second]
    );
    assert_eq!(
        ordered_declarations,
        vec![declaration_unbound, declaration_bound]
    );
    assert_eq!(
        (
            CT_MERKLE_COMMITMENT_SCHEME_ID.name(),
            CT_MERKLE_COMMITMENT_SCHEME_ID.wire_code()
        ),
        ("ct_merkle_512_4k_v1", 1_u8)
    );
    assert_eq!(
        (
            CT_MERKLE_SECURITY_TIER.name(),
            CT_MERKLE_SECURITY_TIER.wire_code()
        ),
        ("post_quantum_category_5", 1_u8)
    );
    assert_eq!(CT_MERKLE_LEAF_BYTES, 4_096);
    assert_eq!(CT_MERKLE_CHAINING_VALUE_BYTES, 64);
    assert_eq!(CT_MERKLE_CHAINING_VALUE_BYTES, MERKLE_ROOT_BYTE_LENGTH);
    assert_eq!(CT_MERKLE_CHAINING_VALUE_BYTES, BYTES64_DIGEST_BYTE_LENGTH);
    assert_eq!(CT_MERKLE_PARENT_NODE_BYTES, 128);
    assert_eq!(CT_MERKLE_VERIFICATION_SECRET_BYTES, 32);
    assert_eq!(CT_MERKLE_DERIVED_TREE_KEY_BYTES, 64);
    assert_eq!(CT_MERKLE_CHALLENGE_NONCE_BYTES, 32);
    assert_eq!(CT_MERKLE_LEAF_NODE_DOMAIN_BYTE, 0x00_u8);
    assert_eq!(CT_MERKLE_PARENT_NODE_DOMAIN_BYTE, 0x01_u8);
    assert_eq!(CT_MERKLE_NON_ROOT_FLAG_BYTE, 0x00_u8);
    assert_eq!(CT_MERKLE_IS_ROOT_FLAG_BYTE, 0x01_u8);
    assert_eq!(CT_MERKLE_CSHAKE_FUNCTION_NAME, b"");
    assert_eq!(CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION, b"CT-MERKLE-512-4K-V1");
    assert_eq!(
        CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION,
        b"plaintext-root-v1"
    );
    assert_eq!(CT_MERKLE_MAX_PUBLIC_INPUT_BYTES, 16_777_216);
    assert_eq!(CT_MERKLE_MAX_SECRET_INPUT_BYTES, 65_536);
    assert_eq!(CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES, 65_536);
    assert_eq!(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES, 1_048_576);
    assert_eq!(CT_MERKLE_MAX_OUTBOARD_BYTES, 2_096_128);
    assert_eq!(CT_MERKLE_MAX_SLICE_PROOF_BYTES, 524_288);
    assert_eq!(CT_MERKLE_MAX_CHALLENGE_LEAF_BYTES, 4_096);
    assert_eq!(CT_MERKLE_MAX_CHALLENGE_PATH_BYTES, 16_384);
    assert_eq!(CT_MERKLE_MAX_DOMAIN_TAG_BYTES, 256);
    assert_eq!(CT_MERKLE_MAX_XOF_OUTPUT_BYTES, 262_144);
    assert_eq!(CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES, 262_144);
} // closed_set_identifiers_and_ordered_values_expose_canonical_spellings_projections_and_strict_order

/// Covers: CR-02@v2, CR-11, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME
/// Contract: CtMerkleTreeCompressionMode and CtMerkleSpongeMode admit every canonical spelling through try_from_name and TryFrom<&str>.
/// Arrange: tables of independent (spelling, expected variant) pairs for CtMerkleTreeCompressionMode and CtMerkleSpongeMode.
/// Act: invoke try_from_name and TryFrom<&str> on every canonical spelling.
/// Assert: every call returns Ok(expected_variant).
#[test]
fn closed_identifiers_admit_every_known_canonical_name_via_method_and_try_from() {
    // Arrange
    let compression_cases = [
        (
            "unkeyed_cshake256_512",
            CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
        ),
        (
            "keyed_kmac256_512",
            CtMerkleTreeCompressionMode::KeyedKmac256_512,
        ),
        (
            "absent_sentinel",
            CtMerkleTreeCompressionMode::AbsentSentinel,
        ),
    ];
    let sponge_cases = [
        (
            "uncustomized_shake256",
            CtMerkleSpongeMode::UncustomizedShake256,
        ),
        (
            "domain_separated_cshake256",
            CtMerkleSpongeMode::DomainSeparatedCshake256,
        ),
    ];

    for (spelling, expected_mode) in compression_cases {
        // Act
        let via_method = CtMerkleTreeCompressionMode::try_from_name(spelling);
        let via_trait = CtMerkleTreeCompressionMode::try_from(spelling);

        // Assert
        assert_eq!(
            via_method,
            Ok(expected_mode),
            "tree compression `{spelling}` via try_from_name"
        );
        assert_eq!(
            via_trait,
            Ok(expected_mode),
            "tree compression `{spelling}` via TryFrom"
        );
    }

    for (spelling, expected_mode) in sponge_cases {
        // Act
        let via_method = CtMerkleSpongeMode::try_from_name(spelling);
        let via_trait = CtMerkleSpongeMode::try_from(spelling);

        // Assert
        assert_eq!(
            via_method,
            Ok(expected_mode),
            "sponge mode `{spelling}` via try_from_name"
        );
        assert_eq!(
            via_trait,
            Ok(expected_mode),
            "sponge mode `{spelling}` via TryFrom"
        );
    }
} // closed_identifiers_admit_every_known_canonical_name_via_method_and_try_from

/// Covers: CR-02@v2, CR-11, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: CtMerkleTreeCompressionMode and CtMerkleSpongeMode fail closed on unknown spellings with UnrecognizedIdentifierName carrying their owning CtMerkleDeclarationIdentifierCategory.
/// Arrange: tables of unrecognized spellings (empty, uppercase, cross-category, and Classical aliases) for both closed identifiers.
/// Act: invoke try_from_name and TryFrom<&str> on each unrecognized spelling.
/// Assert: every call returns Err(CtMerkleDeclarationError::UnrecognizedIdentifierName) with the target category and exact unrecognized_name.
#[test]
fn closed_identifiers_refuse_unknown_spellings_with_typed_category_error() {
    // Arrange
    let tree_unknowns = [
        "",
        "UNKEYED_CSHAKE256_512",
        "uncustomized_shake256",
        "blake3_keyed",
    ];
    let sponge_unknowns = [
        "",
        "UNCUSTOMIZED_SHAKE256",
        "unkeyed_cshake256_512",
        "shake128",
    ];

    for spelling in tree_unknowns {
        // Act
        let via_method = CtMerkleTreeCompressionMode::try_from_name(spelling);
        let via_trait = CtMerkleTreeCompressionMode::try_from(spelling);
        let expected = Err(CtMerkleDeclarationError::UnrecognizedIdentifierName {
            category: CtMerkleDeclarationIdentifierCategory::TreeCompressionMode,
            unrecognized_name: spelling.to_owned(),
        });

        // Assert
        assert_eq!(
            via_method, expected,
            "tree compression unknown `{spelling}` via try_from_name"
        );
        assert_eq!(
            via_trait, expected,
            "tree compression unknown `{spelling}` via TryFrom"
        );
    }

    for spelling in sponge_unknowns {
        // Act
        let via_method = CtMerkleSpongeMode::try_from_name(spelling);
        let via_trait = CtMerkleSpongeMode::try_from(spelling);
        let expected = Err(CtMerkleDeclarationError::UnrecognizedIdentifierName {
            category: CtMerkleDeclarationIdentifierCategory::SpongeMode,
            unrecognized_name: spelling.to_owned(),
        });

        // Assert
        assert_eq!(
            via_method, expected,
            "sponge mode unknown `{spelling}` via try_from_name"
        );
        assert_eq!(
            via_trait, expected,
            "sponge mode unknown `{spelling}` via TryFrom"
        );
    }
} // closed_identifiers_refuse_unknown_spellings_with_typed_category_error
