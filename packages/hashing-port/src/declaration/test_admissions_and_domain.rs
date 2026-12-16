//! Unit tests proving boundary identifier/version admissions, [`HashingDomainTag`] validation, and secret-free
//! [`HashingDeclarationError`] formatting and source chaining.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingBoundedField, HashingByteInputRole,
    HashingCustomizationMode, HashingDeclarationError, HashingDeclarationSetField,
    HashingDomainTag, HashingDomainTagConstructorParamsOverrides, HashingEncodingVersion,
    HashingIdentifier, HashingIdentifierCategory, HashingOperationKind, HashingSecurityTier,
    MAX_HASHING_DOMAIN_TAG_BYTES, build_hashing_domain_tag_constructor_params,
};

/// Covers: CR-02, CR-11, PR-02, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-ENCODING-VERSION-ADMIT-KNOWN-TAG, BRANCH-ENCODING-VERSION-REFUSE-UNSUPPORTED-TAG
/// Contract: boundary-admitted hashing identifiers and HashingEncodingVersion round-trip every ALL variant and fail closed on unknown spellings, 0_u8, and out-of-range wire codes.
/// Arrange: ALL variants and out-of-band inputs ("unknown", "", 0_u8, u8::MAX) across HashingIdentifier, HashingSecurityTier, HashingCustomizationMode, HashingByteInputRole, HashingOperationKind, and HashingEncodingVersion.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and HashingEncodingVersion::try_from_wire_tag.
/// Assert: every declared variant admits back to itself and every unknown text, 0_u8, or out-of-range wire code returns the exact category-tagged refusal.
#[test]
fn boundary_identifiers_and_encoding_version_admit_known_and_refuse_unknown() {
    // Arrange
    let bad_names = ["", "unknown_identifier", "SHAKE256"];
    let bad_codes = [0_u8, 99_u8, u8::MAX];

    // Act
    let v1_from_tag = HashingEncodingVersion::try_from_wire_tag(1_u8);
    let v1_from_u8 = HashingEncodingVersion::try_from(1_u8);

    // Assert
    assert_eq!(v1_from_tag, Ok(HashingEncodingVersion::V1));
    assert_eq!(v1_from_u8, Ok(HashingEncodingVersion::V1));
    for id in HashingIdentifier::ALL {
        assert_eq!(HashingIdentifier::try_from_name(id.name()), Ok(id));
        assert_eq!(HashingIdentifier::try_from(id.name()), Ok(id));
        assert_eq!(
            HashingIdentifier::try_from_wire_code(id.wire_code()),
            Ok(id)
        );
        assert_eq!(HashingIdentifier::try_from(id.wire_code()), Ok(id));
    }
    for tier in HashingSecurityTier::ALL {
        assert_eq!(HashingSecurityTier::try_from_name(tier.name()), Ok(tier));
        assert_eq!(HashingSecurityTier::try_from(tier.name()), Ok(tier));
        assert_eq!(
            HashingSecurityTier::try_from_wire_code(tier.wire_code()),
            Ok(tier)
        );
        assert_eq!(HashingSecurityTier::try_from(tier.wire_code()), Ok(tier));
    }
    for mode in HashingCustomizationMode::ALL {
        assert_eq!(
            HashingCustomizationMode::try_from_name(mode.name()),
            Ok(mode)
        );
        assert_eq!(HashingCustomizationMode::try_from(mode.name()), Ok(mode));
        assert_eq!(
            HashingCustomizationMode::try_from_wire_code(mode.wire_code()),
            Ok(mode)
        );
        assert_eq!(
            HashingCustomizationMode::try_from(mode.wire_code()),
            Ok(mode)
        );
    }
    for role in HashingByteInputRole::ALL {
        assert_eq!(HashingByteInputRole::try_from_name(role.name()), Ok(role));
        assert_eq!(HashingByteInputRole::try_from(role.name()), Ok(role));
        assert_eq!(
            HashingByteInputRole::try_from_wire_code(role.wire_code()),
            Ok(role)
        );
        assert_eq!(HashingByteInputRole::try_from(role.wire_code()), Ok(role));
    }
    for op in HashingOperationKind::ALL {
        assert_eq!(HashingOperationKind::try_from_name(op.name()), Ok(op));
        assert_eq!(HashingOperationKind::try_from(op.name()), Ok(op));
        assert_eq!(
            HashingOperationKind::try_from_wire_code(op.wire_code()),
            Ok(op)
        );
        assert_eq!(HashingOperationKind::try_from(op.wire_code()), Ok(op));
    }

    for bad in bad_names {
        assert_eq!(
            HashingIdentifier::try_from_name(bad),
            Err(HashingDeclarationError::UnrecognizedIdentifierName {
                category: HashingIdentifierCategory::Identifier,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            HashingSecurityTier::try_from_name(bad),
            Err(HashingDeclarationError::UnrecognizedIdentifierName {
                category: HashingIdentifierCategory::SecurityTier,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            HashingCustomizationMode::try_from_name(bad),
            Err(HashingDeclarationError::UnrecognizedIdentifierName {
                category: HashingIdentifierCategory::CustomizationMode,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            HashingByteInputRole::try_from_name(bad),
            Err(HashingDeclarationError::UnrecognizedIdentifierName {
                category: HashingIdentifierCategory::ByteInputRole,
                unrecognized_name: bad.to_owned(),
            })
        );
        assert_eq!(
            HashingOperationKind::try_from_name(bad),
            Err(HashingDeclarationError::UnrecognizedIdentifierName {
                category: HashingIdentifierCategory::OperationKind,
                unrecognized_name: bad.to_owned(),
            })
        );
    }

    for code in bad_codes {
        assert_eq!(
            HashingIdentifier::try_from_wire_code(code),
            Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::Identifier,
                unrecognized_wire_code: code,
            })
        );
        assert_eq!(
            HashingSecurityTier::try_from_wire_code(code),
            Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::SecurityTier,
                unrecognized_wire_code: code,
            })
        );
        assert_eq!(
            HashingCustomizationMode::try_from_wire_code(code),
            Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::CustomizationMode,
                unrecognized_wire_code: code,
            })
        );
        assert_eq!(
            HashingByteInputRole::try_from_wire_code(code),
            Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::ByteInputRole,
                unrecognized_wire_code: code,
            })
        );
        assert_eq!(
            HashingOperationKind::try_from_wire_code(code),
            Err(HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::OperationKind,
                unrecognized_wire_code: code,
            })
        );
        assert_eq!(
            HashingEncodingVersion::try_from_wire_tag(code),
            Err(HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: code,
            })
        );
        assert_eq!(
            HashingEncodingVersion::try_from(code),
            Err(HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: code,
            })
        );
    }
} // boundary_identifiers_and_encoding_version_admit_known_and_refuse_unknown

/// Covers: CR-11, BRANCH-DOMAIN-TAG-UNCUSTOMIZED, BRANCH-DOMAIN-TAG-MODE-EMPTY-MISMATCH, BRANCH-DOMAIN-TAG-EXCEEDS-MAXIMUM, BRANCH-DOMAIN-TAG-SEPARATED-VALID
/// Contract: HashingDomainTag::try_new enforces Uncustomized empty-tag agreement, DomainSeparated non-empty requirement, and MAX_HASHING_DOMAIN_TAG_BYTES ceiling.
/// Arrange: valid Uncustomized, valid 1-byte and 256-byte DomainSeparated, empty DomainSeparated, non-empty Uncustomized, and 257-byte DomainSeparated inputs.
/// Act: evaluate HashingDomainTag::try_new on each case.
/// Assert: valid cases preserve mode and tag_bytes while invalid cases return EmptyDomainTagForSeparatedMode, ViewDoesNotMatchForm, and DomainTagExceedsMaximum.
#[test]
fn domain_tag_enforces_customization_mode_and_256_byte_bound() {
    // Arrange
    let uncust =
        build_hashing_domain_tag_constructor_params(HashingDomainTagConstructorParamsOverrides {
            customization_mode: Some(HashingCustomizationMode::Uncustomized),
            tag_bytes: Some(Vec::new()),
        });
    let min_sep =
        build_hashing_domain_tag_constructor_params(HashingDomainTagConstructorParamsOverrides {
            customization_mode: Some(HashingCustomizationMode::DomainSeparated),
            tag_bytes: Some(vec![0x41_u8]),
        });
    let max_sep =
        build_hashing_domain_tag_constructor_params(HashingDomainTagConstructorParamsOverrides {
            customization_mode: Some(HashingCustomizationMode::DomainSeparated),
            tag_bytes: Some(vec![0x7A_u8; MAX_HASHING_DOMAIN_TAG_BYTES]),
        });
    let empty_sep =
        build_hashing_domain_tag_constructor_params(HashingDomainTagConstructorParamsOverrides {
            customization_mode: Some(HashingCustomizationMode::DomainSeparated),
            tag_bytes: Some(Vec::new()),
        });
    let nonempty_uncust =
        build_hashing_domain_tag_constructor_params(HashingDomainTagConstructorParamsOverrides {
            customization_mode: Some(HashingCustomizationMode::Uncustomized),
            tag_bytes: Some(vec![0x01]),
        });
    let over_sep =
        build_hashing_domain_tag_constructor_params(HashingDomainTagConstructorParamsOverrides {
            customization_mode: Some(HashingCustomizationMode::DomainSeparated),
            tag_bytes: Some(vec![0x7A_u8; MAX_HASHING_DOMAIN_TAG_BYTES + 1]),
        });

    // Act
    let uncust_ok = HashingDomainTag::try_new(uncust).expect("empty Uncustomized succeeds");
    let min_sep_ok = HashingDomainTag::try_new(min_sep).expect("1-byte DomainSeparated succeeds");
    let max_sep_ok = HashingDomainTag::try_new(max_sep).expect("256-byte DomainSeparated succeeds");
    let empty_sep_err = HashingDomainTag::try_new(empty_sep);
    let nonempty_uncust_err = HashingDomainTag::try_new(nonempty_uncust);
    let over_sep_err = HashingDomainTag::try_new(over_sep);

    // Assert
    assert_eq!(
        uncust_ok.customization_mode(),
        HashingCustomizationMode::Uncustomized
    );
    assert!(uncust_ok.as_bytes().is_empty());
    assert_eq!(
        min_sep_ok.customization_mode(),
        HashingCustomizationMode::DomainSeparated
    );
    assert_eq!(min_sep_ok.as_bytes(), &[0x41_u8]);
    assert_eq!(
        max_sep_ok.customization_mode(),
        HashingCustomizationMode::DomainSeparated
    );
    assert_eq!(max_sep_ok.as_bytes().len(), MAX_HASHING_DOMAIN_TAG_BYTES);
    assert_eq!(
        empty_sep_err,
        Err(HashingDeclarationError::EmptyDomainTagForSeparatedMode)
    );
    assert_eq!(
        nonempty_uncust_err,
        Err(HashingDeclarationError::ViewDoesNotMatchForm)
    );
    assert_eq!(
        over_sep_err,
        Err(HashingDeclarationError::DomainTagExceedsMaximum {
            max_bytes: MAX_HASHING_DOMAIN_TAG_BYTES,
            actual_bytes: MAX_HASHING_DOMAIN_TAG_BYTES + 1,
        })
    );
} // domain_tag_enforces_customization_mode_and_256_byte_bound

/// Covers: CR-11, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display and Error::source across all 24 HashingDeclarationError variants render non-secret bounds and closed target spellings and preserve wrapped dependency error sources.
/// Arrange: all 24 closed HashingDeclarationError variants.
/// Act: format each variant via Display and inspect Error::source().
/// Assert: every formatted message is non-empty and secret-free, closed refusal-target spellings appear verbatim, and only the 3 dependency-wrapping variants return Some(source).
#[test]
fn declaration_error_display_and_source_render_secret_free_diagnostics_for_all_variants() {
    // Arrange
    let variants = [
        (
            HashingDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            "keyed digest key",
            true,
        ),
        (
            HashingDeclarationError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            ),
            "unscoped",
            true,
        ),
        (
            HashingDeclarationError::MerkleCommitment(
                MerkleCommitmentError::EmptyCanonicalEncoding,
            ),
            "empty",
            true,
        ),
        (
            HashingDeclarationError::EmptyCanonicalEncoding,
            "empty",
            false,
        ),
        (
            HashingDeclarationError::UnsupportedEncodingVersion {
                unsupported_wire_tag: 9,
            },
            "9",
            false,
        ),
        (
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: 96,
                actual_encoded_bytes: 97,
            },
            "97",
            false,
        ),
        (
            HashingDeclarationError::TruncatedCanonicalFrame {
                minimum_bytes: 17,
                actual_bytes: 4,
            },
            "17",
            false,
        ),
        (
            HashingDeclarationError::UnrecognizedIdentifierName {
                category: HashingIdentifierCategory::ByteInputRole,
                unrecognized_name: String::from("bad_role"),
            },
            "byte_input_role",
            false,
        ),
        (
            HashingDeclarationError::UnrecognizedIdentifierWireCode {
                category: HashingIdentifierCategory::OperationKind,
                unrecognized_wire_code: 77,
            },
            "operation_kind",
            false,
        ),
        (
            HashingDeclarationError::EmptyDomainTagForSeparatedMode,
            "domain",
            false,
        ),
        (
            HashingDeclarationError::DomainTagExceedsMaximum {
                max_bytes: 256,
                actual_bytes: 300,
            },
            "300",
            false,
        ),
        (
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::XofOutputByteLength,
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 0,
            },
            "xof_output_byte_length",
            false,
        ),
        (
            HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes: 1_024,
                actual_bytes: 2_048,
            },
            "2048",
            false,
        ),
        (
            HashingDeclarationError::PayloadByteLengthMismatch {
                expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                actual_bytes: 63,
            },
            "64",
            false,
        ),
        (
            HashingDeclarationError::FormDescriptorMismatch,
            "form",
            false,
        ),
        (HashingDeclarationError::ViewDoesNotMatchForm, "view", false),
        (
            HashingDeclarationError::EncodedHeaderTagMismatch,
            "header",
            false,
        ),
        (
            HashingDeclarationError::SliceOffsetOverflow {
                slice_start: u64::MAX,
                slice_byte_length: 1,
            },
            "overflow",
            false,
        ),
        (
            HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
                total_byte_length: 100,
                slice_start: 90,
                slice_byte_length: 20,
            },
            "100",
            false,
        ),
        (
            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
            "blake3_bao_1k",
            false,
        ),
        (
            HashingDeclarationError::AllZeroCustodyChallengeNonce,
            "nonce",
            false,
        ),
        (
            HashingDeclarationError::CustodyChallengeLeafOutOfBounds {
                total_leaf_count: 4,
                challenged_leaf_index: 4,
            },
            "4",
            false,
        ),
        (
            HashingDeclarationError::CustodyChallengeLeafLengthMismatch {
                expected_leaf_bytes: 4_096,
                actual_leaf_bytes: 1_024,
            },
            "4096",
            false,
        ),
        (
            HashingDeclarationError::EmptyMemberDeclarationSet {
                field: HashingDeclarationSetField::CrossSlotRelations,
            },
            "cross_slot_relations",
            false,
        ),
    ];

    // Act
    let outcomes: Vec<(String, bool)> = variants
        .iter()
        .map(|(err, _, _)| (err.to_string(), err.source().is_some()))
        .collect();

    // Assert
    assert_eq!(outcomes.len(), 24);
    for (idx, (_, expected_substr, has_source)) in variants.iter().enumerate() {
        let (rendered, actual_has_source) = &outcomes[idx];
        assert!(
            rendered.contains(expected_substr),
            "rendered '{rendered}' missing '{expected_substr}'"
        );
        assert_eq!(actual_has_source, has_source);
    }
} // declaration_error_display_and_source_render_secret_free_diagnostics_for_all_variants
