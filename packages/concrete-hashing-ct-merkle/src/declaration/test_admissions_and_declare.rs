//! Unit tests proving secret digest and XOF output slot-form admissions, [`super::declare_ct_merkle_member`], and
//! secret-free [`super::CtMerkleDeclarationError`] formatting and source recovery for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{
    HashingBoundedField, HashingCustomizationMode, HashingDeclarationError,
    HashingDeclarationSetField, HashingIdentifier, HashingOperationKind,
    HashingSecretXofOutputFormOverrides, HashingSecurityTier, build_hashing_secret_xof_output_form,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::settings::{
    CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleSettingsConstructorParamsOverrides,
    build_ct_merkle_settings,
};

use super::{
    AdmitCtMerkleSecretOutputFormParamsOverrides, CtMerkleDeclarationConstructorParamsOverrides,
    CtMerkleDeclarationError, CtMerkleDeclarationIdentifierCategory,
    DeclareCtMerkleMemberDepsOverrides, DeclareCtMerkleMemberFn,
    DeclareCtMerkleMemberParamsOverrides, DeclareCtMerkleMemberPayloadOverrides,
    build_admit_ct_merkle_secret_output_form_params, build_ct_merkle_declaration,
    build_declare_ct_merkle_member_deps, build_declare_ct_merkle_member_params,
    build_declare_ct_merkle_member_payload, declare_ct_merkle_member,
    mock_declare_ct_merkle_member,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

/// Covers: CR-02@v2, CR-11, BRANCH-ADMIT-SECRET-OUTPUT-FORM-TIER-OR-OPERATION-REFUSED
/// Contract: admit_secret_output_form checks PostQuantumCategory5 ahead of operation_kind and refuses Classical128 output forms and all five Merkle tree operation kinds.
/// Arrange: valid CtMerkleDeclaration, Classical128 output forms (under DigestBytes64 and CommitMerkle), and all five Merkle tree HashingOperationKind variants under PostQuantumCategory5.
/// Act: invoke admit_secret_output_form across all refusal cases.
/// Assert: Classical128 returns SecurityTierMismatch ahead of operation checks and every Merkle tree operation returns UnsupportedSecretOutputOperation.
#[test]
fn admit_secret_output_form_refuses_non_category5_tiers_and_all_five_merkle_tree_operations() {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let classical_form =
        build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
            security_tier: Some(HashingSecurityTier::Classical128),
            customization_mode: None,
            output_secret_form: None,
        });
    let tree_operations = [
        HashingOperationKind::CommitMerkle,
        HashingOperationKind::ExtractVerifiedSlice,
        HashingOperationKind::VerifySliceProof,
        HashingOperationKind::AnswerCustodyChallenge,
        HashingOperationKind::AuditCustodyResponse,
    ];

    // Act
    let tier_on_digest =
        declaration.admit_secret_output_form(build_admit_ct_merkle_secret_output_form_params(
            AdmitCtMerkleSecretOutputFormParamsOverrides {
                operation_kind: Some(HashingOperationKind::DigestBytes64),
                output_form: Some(classical_form),
            },
        ));
    let tier_precedes_tree_op =
        declaration.admit_secret_output_form(build_admit_ct_merkle_secret_output_form_params(
            AdmitCtMerkleSecretOutputFormParamsOverrides {
                operation_kind: Some(HashingOperationKind::CommitMerkle),
                output_form: Some(classical_form),
            },
        ));

    // Assert
    let expected_tier_mismatch = Err(CtMerkleDeclarationError::SecurityTierMismatch {
        expected: HashingSecurityTier::PostQuantumCategory5,
        actual: HashingSecurityTier::Classical128,
    });
    assert_eq!(tier_on_digest, expected_tier_mismatch);
    assert_eq!(tier_precedes_tree_op, expected_tier_mismatch);

    for operation_kind in tree_operations {
        let params = build_admit_ct_merkle_secret_output_form_params(
            AdmitCtMerkleSecretOutputFormParamsOverrides {
                operation_kind: Some(operation_kind),
                output_form: None,
            },
        );
        let outcome = declaration.admit_secret_output_form(params);
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::UnsupportedSecretOutputOperation { operation_kind }),
            "unsupported tree operation `{}`",
            operation_kind.name()
        );
    }
} // admit_secret_output_form_refuses_non_category5_tiers_and_all_five_merkle_tree_operations

/// Covers: CR-11, BRANCH-ADMIT-SECRET-OUTPUT-FORM-VALID, BRANCH-ADMIT-SECRET-OUTPUT-FORM-BYTES-OUT-OF-RANGE
/// Contract: admit_secret_output_form enforces exact 64-byte width on DigestBytes64 and 1..=262_144-byte width on ExpandXof under PostQuantumCategory5.
/// Arrange: valid CtMerkleDeclaration, valid DigestBytes64 (64B) and ExpandXof (1B, 64B, 262_144B) cases, and out-of-range DigestBytes64 (0B, 63B, 65B) and ExpandXof (0B, 262_145B) cases.
/// Act: invoke admit_secret_output_form across every valid and out-of-range fixture.
/// Assert: valid cases return Ok(output_secret_form) and out-of-range cases return Err(SecretOutputBytesOutOfRange) with exact min_bytes and max_bytes for the target operation.
#[test]
fn admit_secret_output_form_enforces_exact_64_byte_digest_and_1_to_262144_byte_xof_bounds() {
    // Arrange
    let declaration =
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default());
    let valid_cases = [
        (
            "digest_exact_64",
            HashingOperationKind::DigestBytes64,
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 64,
            },
        ),
        (
            "xof_lower_bound_1",
            HashingOperationKind::ExpandXof,
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 1,
            },
        ),
        (
            "xof_interior_64",
            HashingOperationKind::ExpandXof,
            SecretFormDescriptor::CipherState {
                declared_byte_length: 64,
            },
        ),
        (
            "xof_upper_bound_262144",
            HashingOperationKind::ExpandXof,
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 262_144,
            },
        ),
    ];
    let invalid_cases = [
        (
            "digest_zero_bytes",
            HashingOperationKind::DigestBytes64,
            0_usize,
            64_usize,
            64_usize,
        ),
        (
            "digest_63_bytes",
            HashingOperationKind::DigestBytes64,
            63_usize,
            64_usize,
            64_usize,
        ),
        (
            "digest_65_bytes",
            HashingOperationKind::DigestBytes64,
            65_usize,
            64_usize,
            64_usize,
        ),
        (
            "xof_zero_bytes",
            HashingOperationKind::ExpandXof,
            0_usize,
            1_usize,
            262_144_usize,
        ),
        (
            "xof_262145_bytes",
            HashingOperationKind::ExpandXof,
            262_145_usize,
            1_usize,
            262_144_usize,
        ),
    ];

    for (label, operation_kind, output_secret_form) in valid_cases {
        // Act
        let params = build_admit_ct_merkle_secret_output_form_params(
            AdmitCtMerkleSecretOutputFormParamsOverrides {
                operation_kind: Some(operation_kind),
                output_form: Some(build_hashing_secret_xof_output_form(
                    HashingSecretXofOutputFormOverrides {
                        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                        customization_mode: Some(HashingCustomizationMode::Uncustomized),
                        output_secret_form: Some(output_secret_form),
                    },
                )),
            },
        );
        let outcome = declaration.admit_secret_output_form(params);

        // Assert
        assert_eq!(
            outcome,
            Ok(output_secret_form),
            "valid secret output `{label}`"
        );
    }

    for (label, operation_kind, actual_bytes, min_bytes, max_bytes) in invalid_cases {
        // Act
        let params = build_admit_ct_merkle_secret_output_form_params(
            AdmitCtMerkleSecretOutputFormParamsOverrides {
                operation_kind: Some(operation_kind),
                output_form: Some(build_hashing_secret_xof_output_form(
                    HashingSecretXofOutputFormOverrides {
                        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                        output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: actual_bytes,
                        }),
                    },
                )),
            },
        );
        let outcome = declaration.admit_secret_output_form(params);

        // Assert
        assert_eq!(
            outcome,
            Err(CtMerkleDeclarationError::SecretOutputBytesOutOfRange {
                operation_kind,
                min_bytes,
                max_bytes,
                actual_bytes,
            }),
            "out-of-range secret output `{label}`"
        );
    }
} // admit_secret_output_form_enforces_exact_64_byte_digest_and_1_to_262144_byte_xof_bounds

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARE-MEMBER-IDENTIFIER-MISMATCH@v2
/// Contract: declare_ct_merkle_member refuses HashingIdentifier::Blake3Bao ahead of constructing CtMerkleDeclaration.
/// Arrange: built DeclareCtMerkleMemberDeps, Blake3Bao params, and unbound and settings-bound payloads.
/// Act: invoke declare_ct_merkle_member with both payloads.
/// Assert: both calls return Err(CtMerkleDeclarationError::MemberIdentifierMismatch { expected: CtMerkle, actual: Blake3Bao }).
#[test]
fn declare_ct_merkle_member_refuses_mismatched_member_identifier() {
    // Arrange
    let deps = build_declare_ct_merkle_member_deps(DeclareCtMerkleMemberDepsOverrides::default());
    let wrong_params =
        build_declare_ct_merkle_member_params(DeclareCtMerkleMemberParamsOverrides {
            member_identifier: Some(HashingIdentifier::Blake3Bao),
        });
    let unbound_payload =
        build_declare_ct_merkle_member_payload(DeclareCtMerkleMemberPayloadOverrides {
            admitted_settings: Some(None),
        });
    let bound_payload =
        build_declare_ct_merkle_member_payload(DeclareCtMerkleMemberPayloadOverrides::default());

    // Act
    let unbound_refusal = declare_ct_merkle_member(&deps, wrong_params, unbound_payload);
    let bound_refusal = declare_ct_merkle_member(&deps, wrong_params, bound_payload);

    // Assert
    let expected = Err(CtMerkleDeclarationError::MemberIdentifierMismatch {
        expected: HashingIdentifier::CtMerkle,
        actual: HashingIdentifier::Blake3Bao,
    });
    assert_eq!(unbound_refusal, expected);
    assert_eq!(bound_refusal, expected);
} // declare_ct_merkle_member_refuses_mismatched_member_identifier

/// Covers: CR-02@v2, CR-11, BRANCH-DECLARE-MEMBER-SUCCESS@v2
/// Contract: declare_ct_merkle_member seals canonical CT-MERKLE-512-4K-V1 declarations for HashingIdentifier::CtMerkle with None or Some(CtMerkleSettings), and mock_declare_ct_merkle_member conforms to DeclareCtMerkleMemberFn.
/// Arrange: built DeclareCtMerkleMemberDeps, CtMerkle params, None and Some(CtMerkleSettings) payloads, and DeclareCtMerkleMemberFn function-pointer bindings.
/// Act: invoke declare_ct_merkle_member across both payloads and invoke mock_declare_ct_merkle_member through DeclareCtMerkleMemberFn.
/// Assert: real calls return canonical CtMerkle512_4kV1 declarations preserving admitted_settings, and mock_declare_ct_merkle_member returns a valid settings-bound declaration.
#[test]
fn declare_ct_merkle_member_and_function_mock_seal_canonical_declaration_with_or_without_settings()
{
    // Arrange
    let deps = build_declare_ct_merkle_member_deps(DeclareCtMerkleMemberDepsOverrides::default());
    let params =
        build_declare_ct_merkle_member_params(DeclareCtMerkleMemberParamsOverrides::default());
    let settings = build_ct_merkle_settings(CtMerkleSettingsConstructorParamsOverrides::default());
    let unbound_payload =
        build_declare_ct_merkle_member_payload(DeclareCtMerkleMemberPayloadOverrides {
            admitted_settings: Some(None),
        });
    let bound_payload =
        build_declare_ct_merkle_member_payload(DeclareCtMerkleMemberPayloadOverrides {
            admitted_settings: Some(Some(settings)),
        });
    let real_fn: DeclareCtMerkleMemberFn = declare_ct_merkle_member;
    let mock_fn: DeclareCtMerkleMemberFn = mock_declare_ct_merkle_member;

    // Act
    let unbound = real_fn(&deps, params, unbound_payload).expect("unbound declare succeeds");
    let bound = real_fn(&deps, params, bound_payload).expect("bound declare succeeds");
    let mocked = mock_fn(&deps, params, unbound_payload).expect("mock declare succeeds");

    // Assert
    assert_eq!(
        unbound.declaration.member_declaration().identifier(),
        CT_MERKLE_MEMBER_IDENTIFIER
    );
    assert_eq!(
        unbound
            .declaration
            .member_declaration()
            .commitment_scheme_id(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(unbound.declaration.admitted_settings(), None);
    assert_eq!(bound.declaration.admitted_settings(), Some(settings));
    assert_eq!(bound.declaration, mocked.declaration);
} // declare_ct_merkle_member_and_function_mock_seal_canonical_declaration_with_or_without_settings

/// Covers: CR-02@v2, CR-11, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: CtMerkleDeclarationError satisfies Send + Sync + 'static + Error, renders canonical identifier spellings and form-descriptor summaries without raw secrets across all 14 variants, and returns Some(inner) from Error::source() strictly on HashingDeclaration.
/// Arrange: inner HashingDeclarationError and table of all 14 CtMerkleDeclarationError variants paired with expected substring tokens.
/// Act: format Display and inspect Error::source() across all 14 variants, downcasting the HashingDeclaration source by reference.
/// Assert: every Display message contains its canonical identifier/descriptor tokens, HashingDeclaration downcasts to &expected_inner, and all 13 local variants return source() == None.
#[test]
fn ct_merkle_declaration_error_formats_secret_free_diagnostics_and_exposes_source_strictly_on_family_error()
 {
    // Arrange
    assert_send_sync_static_error::<CtMerkleDeclarationError>();
    let family_inner = HashingDeclarationError::EmptyMemberDeclarationSet {
        field: HashingDeclarationSetField::ObjectRoles,
    };
    let family_variant = CtMerkleDeclarationError::HashingDeclaration(family_inner.clone());
    let local_cases: [(&str, CtMerkleDeclarationError, &[&str]); 13] = [
        (
            "unrecognized_identifier_name",
            CtMerkleDeclarationError::UnrecognizedIdentifierName {
                category: CtMerkleDeclarationIdentifierCategory::SpongeMode,
                unrecognized_name: String::from("shake128"),
            },
            &["sponge_mode", "shake128"],
        ),
        (
            "member_identifier_mismatch",
            CtMerkleDeclarationError::MemberIdentifierMismatch {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            },
            &["ct_merkle", "blake3_bao"],
        ),
        (
            "commitment_scheme_mismatch",
            CtMerkleDeclarationError::CommitmentSchemeMismatch {
                expected: CommitmentSchemeId::CtMerkle512_4kV1,
                actual: CommitmentSchemeId::Blake3Bao1k,
            },
            &["ct_merkle_512_4k_v1", "blake3_bao_1k"],
        ),
        (
            "security_tier_mismatch",
            CtMerkleDeclarationError::SecurityTierMismatch {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            },
            &["post_quantum_category_5", "classical_128"],
        ),
        (
            "incomplete_capability_set",
            CtMerkleDeclarationError::IncompleteCapabilitySet {
                field: HashingDeclarationSetField::DisclosureModes,
                expected_count: 3,
                actual_count: 2,
            },
            &["disclosure_modes", "3", "2"],
        ),
        (
            "capacity_ceiling_mismatch",
            CtMerkleDeclarationError::CapacityCeilingMismatch {
                field: HashingBoundedField::MaxDomainTagBytes,
                expected_bytes: 256,
                actual_bytes: 128,
            },
            &["max_domain_tag_bytes", "256", "128"],
        ),
        (
            "plaintext_missing_disclosure",
            CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode,
            &["plaintext"],
        ),
        (
            "non_plaintext_carries_disclosure",
            CtMerkleDeclarationError::NonPlaintextRoleCarriesDisclosureMode {
                object_role: MerkleObjectRole::Sidecar,
                unexpected_disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            },
            &["sidecar", "keyed"],
        ),
        (
            "invalid_verification_secret_form",
            CtMerkleDeclarationError::InvalidVerificationSecretForm {
                expected: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
                actual: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 16,
                },
            },
            &[
                "verification_secret:memory_only:32B",
                "piece_group_key:memory_only:16B",
            ],
        ),
        (
            "secret_input_bytes_out_of_range",
            CtMerkleDeclarationError::SecretInputBytesOutOfRange {
                min_bytes: 1,
                max_bytes: 65_536,
                actual_bytes: 70_000,
            },
            &["1", "65536", "70000"],
        ),
        (
            "single_use_input_bytes_out_of_range",
            CtMerkleDeclarationError::SingleUseInputBytesOutOfRange {
                min_bytes: 1,
                max_bytes: 65_536,
                actual_bytes: 0,
            },
            &["1", "65536", "0"],
        ),
        (
            "unsupported_secret_output_operation",
            CtMerkleDeclarationError::UnsupportedSecretOutputOperation {
                operation_kind: HashingOperationKind::CommitMerkle,
            },
            &["commit_merkle"],
        ),
        (
            "secret_output_bytes_out_of_range",
            CtMerkleDeclarationError::SecretOutputBytesOutOfRange {
                operation_kind: HashingOperationKind::DigestBytes64,
                min_bytes: 64,
                max_bytes: 64,
                actual_bytes: 32,
            },
            &["digest_bytes64", "64", "32"],
        ),
    ];

    // Act
    let family_rendered = family_variant.to_string();
    let recovered_family_source = family_variant
        .source()
        .and_then(|source| source.downcast_ref::<HashingDeclarationError>());

    // Assert
    assert!(family_rendered.contains("object_roles"));
    assert_eq!(recovered_family_source, Some(&family_inner));

    for (label, variant, expected_tokens) in local_cases {
        let rendered = variant.to_string();
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "variant `{label}` Display `{rendered}` missing `{token}`"
            );
        }
        assert!(
            variant.source().is_none(),
            "local variant `{label}` must return source() == None"
        );
    }
} // ct_merkle_declaration_error_formats_secret_free_diagnostics_and_exposes_source_strictly_on_family_error
