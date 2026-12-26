//! Unit tests proving Option C1 tree-compression mode resolution and verification-secret, secret-input, and
//! single-use-input boundary-wrapper slot-form admissions for [`super::CtMerkleDeclaration`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use hashing_port::declaration::{
    HashingSecretInputFormOverrides, HashingSingleUseInputFormOverrides,
    build_hashing_secret_input_form, build_hashing_single_use_input_form,
};
use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};

use super::{
    AdmitCtMerkleSecretInputFormParamsOverrides, AdmitCtMerkleSingleUseInputFormParamsOverrides,
    AdmitCtMerkleVerificationSecretFormParamsOverrides, CtMerkleAdmittedSingleUseForm,
    CtMerkleDeclarationConstructorParamsOverrides, CtMerkleDeclarationError,
    CtMerkleTreeCompressionMode, ResolveCtMerkleTreeCompressionParamsOverrides,
    build_admit_ct_merkle_secret_input_form_params,
    build_admit_ct_merkle_single_use_input_form_params,
    build_admit_ct_merkle_verification_secret_form_params, build_ct_merkle_declaration,
    build_resolve_ct_merkle_tree_compression_params,
};

/// Covers: CR-02@v2, BRANCH-RESOLVE-TREE-COMPRESSION-PLAINTEXT-DISCLOSURE, BRANCH-RESOLVE-TREE-COMPRESSION-NON-PLAINTEXT-UNKEYED
/// Contract: resolve_tree_compression_mode maps Option C1 Plaintext disclosures onto UnkeyedCshake256_512, KeyedKmac256_512, and AbsentSentinel, and maps non-plaintext roles with None disclosure onto UnkeyedCshake256_512.
/// Arrange: valid CtMerkleDeclaration and table of all six valid (MerkleObjectRole, Option<PlaintextRootDisclosureMode>) combinations.
/// Act: invoke resolve_tree_compression_mode on every row.
/// Assert: returns Ok(expected_compression_mode) for every valid role and disclosure pairing.
#[test]
fn resolve_tree_compression_mode_maps_plaintext_disclosure_modes_and_non_plaintext_roles() {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let cases = [
        (
            "plaintext_public",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Plaintext),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                },
            ),
            CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
        ),
        (
            "plaintext_keyed",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Plaintext),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Keyed)),
                },
            ),
            CtMerkleTreeCompressionMode::KeyedKmac256_512,
        ),
        (
            "plaintext_absent",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Plaintext),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Absent)),
                },
            ),
            CtMerkleTreeCompressionMode::AbsentSentinel,
        ),
        (
            "ciphertext_unkeyed",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Ciphertext),
                    disclosure_mode: Some(None),
                },
            ),
            CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
        ),
        (
            "sidecar_unkeyed",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Sidecar),
                    disclosure_mode: Some(None),
                },
            ),
            CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
        ),
        (
            "claim_set_unkeyed",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::ClaimSet),
                    disclosure_mode: Some(None),
                },
            ),
            CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
        ),
    ];

    for (label, params, expected_mode) in cases {
        // Act
        let outcome = declaration.resolve_tree_compression_mode(params);

        // Assert
        assert_eq!(
            outcome,
            Ok(expected_mode),
            "valid tree compression `{label}`"
        );
    }
} // resolve_tree_compression_mode_maps_plaintext_disclosure_modes_and_non_plaintext_roles

/// Covers: CR-02@v2, BRANCH-RESOLVE-TREE-COMPRESSION-ROLE-DISCLOSURE-MISMATCH
/// Contract: resolve_tree_compression_mode refuses Plaintext with None disclosure mode and refuses Ciphertext, Sidecar, and ClaimSet carrying any Some(PlaintextRootDisclosureMode).
/// Arrange: valid CtMerkleDeclaration and table covering Plaintext with None plus every non-plaintext role paired with unexpected disclosure modes.
/// Act: invoke resolve_tree_compression_mode on each invalid pairing.
/// Assert: returns PlaintextRoleMissingDisclosureMode on Plaintext+None and NonPlaintextRoleCarriesDisclosureMode on every non-plaintext role with Some(mode).
#[test]
fn resolve_tree_compression_mode_refuses_missing_plaintext_and_unexpected_non_plaintext_disclosures()
 {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let cases = [
        (
            "plaintext_missing_disclosure",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Plaintext),
                    disclosure_mode: Some(None),
                },
            ),
            CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode,
        ),
        (
            "ciphertext_with_public",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Ciphertext),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                },
            ),
            CtMerkleDeclarationError::NonPlaintextRoleCarriesDisclosureMode {
                object_role: MerkleObjectRole::Ciphertext,
                unexpected_disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
        ),
        (
            "sidecar_with_keyed",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::Sidecar),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Keyed)),
                },
            ),
            CtMerkleDeclarationError::NonPlaintextRoleCarriesDisclosureMode {
                object_role: MerkleObjectRole::Sidecar,
                unexpected_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
        ),
        (
            "claim_set_with_absent",
            build_resolve_ct_merkle_tree_compression_params(
                ResolveCtMerkleTreeCompressionParamsOverrides {
                    object_role: Some(MerkleObjectRole::ClaimSet),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Absent)),
                },
            ),
            CtMerkleDeclarationError::NonPlaintextRoleCarriesDisclosureMode {
                object_role: MerkleObjectRole::ClaimSet,
                unexpected_disclosure_mode: PlaintextRootDisclosureMode::Absent,
            },
        ),
    ];

    for (label, params, expected_error) in cases {
        // Act
        let outcome = declaration.resolve_tree_compression_mode(params);

        // Assert
        assert_eq!(
            outcome,
            Err(expected_error),
            "role/disclosure refusal `{label}`"
        );
    }
} // resolve_tree_compression_mode_refuses_missing_plaintext_and_unexpected_non_plaintext_disclosures

/// Covers: CR-02@v2, BRANCH-ADMIT-VERIFICATION-SECRET-FORM-VALID, BRANCH-ADMIT-VERIFICATION-SECRET-FORM-REFUSED
/// Contract: admit_verification_secret_form admits strictly VerificationSecret { declared_byte_length: 32 } and refuses wrong byte lengths or other MemoryOnly/CustodyProtected material kinds.
/// Arrange: valid CtMerkleDeclaration, default 32-byte VerificationSecret params, and table of wrong-width and wrong-kind SecretFormDescriptor cases.
/// Act: invoke admit_verification_secret_form on the valid fixture and every invalid row.
/// Assert: valid fixture returns Ok(VerificationSecret { declared_byte_length: 32 }) and every invalid row returns Err(InvalidVerificationSecretForm).
#[test]
fn admit_verification_secret_form_admits_32_byte_memory_only_verification_secret_and_refuses_other_forms()
 {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let valid_params = build_admit_ct_merkle_verification_secret_form_params(
        AdmitCtMerkleVerificationSecretFormParamsOverrides::default(),
    );
    let expected_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let refused_cases = [
        (
            "zero_bytes",
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 0,
            },
        ),
        (
            "short_31_bytes",
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 31,
            },
        ),
        (
            "long_33_bytes",
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 33,
            },
        ),
        (
            "memory_only_piece_group_key_32_bytes",
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        ),
        (
            "custody_protected_wrapping_key_32_bytes",
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        ),
    ];

    // Act
    let admitted = declaration.admit_verification_secret_form(valid_params);

    // Assert
    assert_eq!(admitted, Ok(expected_form));
    for (label, bad_form) in refused_cases {
        let params = build_admit_ct_merkle_verification_secret_form_params(
            AdmitCtMerkleVerificationSecretFormParamsOverrides {
                secret_form: Some(bad_form),
            },
        );
        let outcome = declaration.admit_verification_secret_form(params);
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::InvalidVerificationSecretForm {
                expected: expected_form,
                actual: bad_form,
            }),
            "verification secret refusal `{label}`"
        );
    }
} // admit_verification_secret_form_admits_32_byte_memory_only_verification_secret_and_refuses_other_forms

/// Covers: CR-11, BRANCH-ADMIT-SECRET-INPUT-FORM-VALID, BRANCH-ADMIT-SECRET-INPUT-FORM-OUT-OF-RANGE
/// Contract: admit_secret_input_form admits SecretFormDescriptor widths in 1..=65_536 and refuses 0 and > 65_536 with SecretInputBytesOutOfRange.
/// Arrange: valid CtMerkleDeclaration, valid boundary cases at 1, 32, and 65_536 bytes, and out-of-range cases at 0 and 65_537 bytes.
/// Act: invoke admit_secret_input_form across all valid and out-of-range fixtures.
/// Assert: valid widths return Ok(secret_form) and out-of-range widths return Err(SecretInputBytesOutOfRange { min_bytes: 1, max_bytes: 65_536, actual_bytes }).
#[test]
fn admit_secret_input_form_enforces_1_to_65536_byte_bounds_and_refuses_outside_bounds() {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let valid_forms = [
        SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 1,
        },
        SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 65_536,
        },
    ];
    let invalid_lengths = [0_usize, 65_537_usize];

    for secret_form in valid_forms {
        // Act
        let params = build_admit_ct_merkle_secret_input_form_params(
            AdmitCtMerkleSecretInputFormParamsOverrides {
                input_form: Some(build_hashing_secret_input_form(
                    HashingSecretInputFormOverrides {
                        secret_form: Some(secret_form),
                    },
                )),
            },
        );
        let outcome = declaration.admit_secret_input_form(params);

        // Assert
        assert_eq!(outcome, Ok(secret_form));
    }

    for actual_bytes in invalid_lengths {
        // Act
        let params = build_admit_ct_merkle_secret_input_form_params(
            AdmitCtMerkleSecretInputFormParamsOverrides {
                input_form: Some(build_hashing_secret_input_form(
                    HashingSecretInputFormOverrides {
                        secret_form: Some(SecretFormDescriptor::EntropyDraw {
                            declared_byte_length: actual_bytes,
                        }),
                    },
                )),
            },
        );
        let outcome = declaration.admit_secret_input_form(params);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::SecretInputBytesOutOfRange {
                min_bytes: 1,
                max_bytes: 65_536,
                actual_bytes,
            }),
            "secret input out of range `{actual_bytes}`"
        );
    }
} // admit_secret_input_form_enforces_1_to_65536_byte_bounds_and_refuses_outside_bounds

/// Covers: CR-11, BRANCH-ADMIT-SINGLE-USE-INPUT-FORM-VALID, BRANCH-ADMIT-SINGLE-USE-INPUT-FORM-OUT-OF-RANGE
/// Contract: admit_single_use_input_form admits SingleUseFormDescriptor widths in 1..=65_536 projecting scope and payload_kind and refuses 0 and > 65_536 with SingleUseInputBytesOutOfRange.
/// Arrange: valid CtMerkleDeclaration, table of secret-backed and public single-use descriptors across 1..=65_536 bytes, and out-of-range cases at 0 and 65_537 bytes.
/// Act: invoke admit_single_use_input_form across all valid and out-of-range fixtures.
/// Assert: valid forms return Ok(CtMerkleAdmittedSingleUseForm) with exact scope and payload_kind projections, and out-of-range widths return Err(SingleUseInputBytesOutOfRange).
#[test]
fn admit_single_use_input_form_projects_scope_and_payload_kind_within_bounds_and_refuses_outside_bounds()
 {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let valid_cases = [
        (
            "unscoped_secret_lower_bound",
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 1,
                },
            },
            SingleUseScope::Unscoped,
            SingleUsePayloadKind::Secret,
        ),
        (
            "asset_scoped_secret_interior",
            SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 32,
                },
            },
            SingleUseScope::AssetScope,
            SingleUsePayloadKind::Secret,
        ),
        (
            "entitlement_scoped_secret_upper_bound",
            SingleUseFormDescriptor::EntitlementScoped {
                secret_form: SecretFormDescriptor::DecryptedCredential {
                    declared_byte_length: 65_536,
                },
            },
            SingleUseScope::EntitlementScope,
            SingleUsePayloadKind::Secret,
        ),
        (
            "public_unscoped_signed_intent",
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 64,
            },
            SingleUseScope::Unscoped,
            SingleUsePayloadKind::Public,
        ),
    ];
    let invalid_cases = [
        (
            "zero_bytes_secret",
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 0,
                },
            },
            0_usize,
        ),
        (
            "over_ceiling_public",
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                declared_byte_length: 65_537,
            },
            65_537_usize,
        ),
    ];

    for (label, single_use_form, expected_scope, expected_payload_kind) in valid_cases {
        // Act
        let params = build_admit_ct_merkle_single_use_input_form_params(
            AdmitCtMerkleSingleUseInputFormParamsOverrides {
                input_form: Some(build_hashing_single_use_input_form(
                    HashingSingleUseInputFormOverrides {
                        single_use_form: Some(single_use_form),
                    },
                )),
            },
        );
        let outcome = declaration.admit_single_use_input_form(params);

        // Assert
        assert_eq!(
            outcome,
            Ok(CtMerkleAdmittedSingleUseForm {
                single_use_form,
                scope: expected_scope,
                payload_kind: expected_payload_kind,
            }),
            "valid single-use input `{label}`"
        );
    }

    for (label, single_use_form, actual_bytes) in invalid_cases {
        // Act
        let params = build_admit_ct_merkle_single_use_input_form_params(
            AdmitCtMerkleSingleUseInputFormParamsOverrides {
                input_form: Some(build_hashing_single_use_input_form(
                    HashingSingleUseInputFormOverrides {
                        single_use_form: Some(single_use_form),
                    },
                )),
            },
        );
        let outcome = declaration.admit_single_use_input_form(params);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::SingleUseInputBytesOutOfRange {
                min_bytes: 1,
                max_bytes: 65_536,
                actual_bytes,
            }),
            "invalid single-use input `{label}`"
        );
    }
} // admit_single_use_input_form_projects_scope_and_payload_kind_within_bounds_and_refuses_outside_bounds
