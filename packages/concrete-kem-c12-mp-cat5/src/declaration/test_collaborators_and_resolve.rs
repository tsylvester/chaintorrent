//! Unit tests for pre-fold inner collaborator declaration admissions and [`super::resolve_c12_mp_cat5_declaration`].

use std::collections::BTreeSet;
use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
    build_entropy_draw_bounds,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier,
    HashingMemberDeclarationConstructorParamsOverrides, HashingSecurityTier,
    MAX_HASHING_SECRET_XOF_OUTPUT_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
    build_hashing_member_declaration,
};
use kdf_port::declaration::{
    KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier,
    KdfMemberDeclarationConstructorParamsOverrides, KdfOperationMode, build_kdf_member_declaration,
};
use kem_port::declaration::KemIdentifier;
use protocol_products::capsule_and_key_forms::C12_MP_ENCAPSULATED_KEY_BYTES;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::{
    C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
    C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES, C12MpCat5DeclarationConstructorParamsOverrides,
    C12MpCat5DeclarationError, ResolveC12MpCat5DeclarationDepsOverrides,
    ResolveC12MpCat5DeclarationFn, ResolveC12MpCat5DeclarationParamsOverrides,
    ResolveC12MpCat5DeclarationPayloadOverrides, build_c12_mp_cat5_declaration,
    build_resolve_c12_mp_cat5_declaration_deps, build_resolve_c12_mp_cat5_declaration_params,
    build_resolve_c12_mp_cat5_declaration_payload, mock_resolve_c12_mp_cat5_declaration,
    resolve_c12_mp_cat5_declaration,
};

/// Covers: CR-08, BRANCH-INNER-ENTROPY-DECLARATION-SCOPED-ADMITTED, BRANCH-INNER-ENTROPY-DECLARATION-NARROWING-REFUSED
/// Contract: admit_inner_entropy_declaration narrows enclosing EntropyIdentifier::Os declarations to 32..=512 bytes and surfaces EntropyDeclarationError::HandleScopeExceedsBounds intact when the declaration's draw_bounds fail to enclose 32..=512.
/// Arrange: validated C12MpCat5Declaration, enclosing 1..=4096 and exact 32..=512 EntropyDeclarations, and non-enclosing 64..=4096 and 1..=256 EntropyDeclarations.
/// Act: invoke admit_inner_entropy_declaration on all four declarations and inspect Error::source on both refusals.
/// Assert: enclosing declarations return Ok scoped to 32..=512 bytes, while non-enclosing declarations return Err(EntropyDeclaration(HandleScopeExceedsBounds)) recoverable by reference via source().
#[test]
fn admit_inner_entropy_declaration_narrows_enclosing_os_bounds_and_refuses_insufficient_bounds() {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let expected_narrowed_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES),
            max_draw_byte_length: Some(C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES),
        });
    let wide_os_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let exact_os_decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(512),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let high_floor_decl = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(64),
        max_draw_byte_length: Some(4_096),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let low_ceiling_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(1),
            max_draw_byte_length: Some(256),
            ..EntropyDeclarationConstructorParamsOverrides::default()
        });

    // Act
    let narrowed_from_wide = declaration
        .admit_inner_entropy_declaration(&wide_os_decl)
        .expect("1..=4096 Os declaration must admit narrowing to 32..=512");
    let narrowed_from_exact = declaration
        .admit_inner_entropy_declaration(&exact_os_decl)
        .expect("32..=512 Os declaration must admit 32..=512 scope");
    let high_floor_err = declaration
        .admit_inner_entropy_declaration(&high_floor_decl)
        .expect_err("64..=4096 Os declaration must refuse widening to 32..=512");
    let low_ceiling_err = declaration
        .admit_inner_entropy_declaration(&low_ceiling_decl)
        .expect_err("1..=256 Os declaration must refuse widening to 32..=512");

    // Assert
    assert_eq!(narrowed_from_wide.identifier(), EntropyIdentifier::Os);
    assert_eq!(narrowed_from_wide.draw_bounds(), expected_narrowed_bounds);
    assert_eq!(narrowed_from_exact.draw_bounds(), expected_narrowed_bounds);

    let expected_high_floor_upstream = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: high_floor_decl.draw_bounds(),
        requested_bounds: expected_narrowed_bounds,
    };
    assert_eq!(
        high_floor_err,
        C12MpCat5DeclarationError::EntropyDeclaration(expected_high_floor_upstream)
    );
    assert_eq!(
        high_floor_err
            .source()
            .expect("EntropyDeclaration must expose source")
            .downcast_ref::<EntropyDeclarationError>(),
        Some(&expected_high_floor_upstream)
    );

    let expected_low_ceiling_upstream = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds: low_ceiling_decl.draw_bounds(),
        requested_bounds: expected_narrowed_bounds,
    };
    assert_eq!(
        low_ceiling_err,
        C12MpCat5DeclarationError::EntropyDeclaration(expected_low_ceiling_upstream)
    );
    assert_eq!(
        low_ceiling_err
            .source()
            .expect("EntropyDeclaration must expose source")
            .downcast_ref::<EntropyDeclarationError>(),
        Some(&expected_low_ceiling_upstream)
    );
} // admit_inner_entropy_declaration_narrows_enclosing_os_bounds_and_refuses_insufficient_bounds

/// Covers: CR-08, BRANCH-INNER-HASHING-DECLARATION-ADMITTED, BRANCH-INNER-HASHING-DECLARATION-REFUSED
/// Contract: admit_inner_hashing_declaration admits CtMerkle declarations meeting PostQuantumCategory5, DomainSeparated, DomainMessage, and >= 131_072-byte public and secret XOF ceilings, and refuses classical, sub-Category-5, uncustomized, role-restricted, or under-capacity declarations in declared check order.
/// Arrange: validated C12MpCat5Declaration, canonical and exact-131_072-ceiling CtMerkle declarations, and six deficient HashingMemberDeclaration fixtures built via build_hashing_member_declaration.
/// Act: evaluate admit_inner_hashing_declaration across both admitted fixtures and all six refusal fixtures.
/// Assert: admitted fixtures return Ok(HashingIdentifier::CtMerkle) and each deficient fixture returns its exact C12MpCat5DeclarationError variant.
#[test]
fn admit_inner_hashing_declaration_admits_ct_merkle_cat5_and_refuses_deficient_declarations_in_check_order()
 {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let canonical_ct_merkle = build_hashing_member_declaration(
        HashingMemberDeclarationConstructorParamsOverrides::default(),
    );
    let exact_floor_ct_merkle =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_xof_output_bytes: Some(C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES),
            max_secret_xof_output_bytes: Some(C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        });
    let refusal_cases = [
        (
            "blake3_bao_member",
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::UnexpectedHashingMember {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            },
        ),
        (
            "classical_128_security_tier",
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                security_tier: Some(HashingSecurityTier::Classical128),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::InsufficientHashingSecurityTier {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            },
        ),
        (
            "missing_domain_separated_customization",
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                accepted_customization_modes: Some(BTreeSet::from([
                    HashingCustomizationMode::Uncustomized,
                ])),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::UnsupportedHashingCustomization {
                required_mode: HashingCustomizationMode::DomainSeparated,
            },
        ),
        (
            "missing_domain_message_input_role",
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                accepted_byte_input_roles: Some(BTreeSet::from([
                    HashingByteInputRole::AsServedPlaintext,
                ])),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::UnsupportedHashingInputRole {
                required_role: HashingByteInputRole::DomainMessage,
            },
        ),
        (
            "public_xof_below_131072",
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                max_xof_output_bytes: Some(131_071),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::InsufficientHashingXofCeiling {
                required_min_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
                actual_public_xof_bytes: 131_071,
                actual_secret_xof_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
            },
        ),
        (
            "secret_xof_below_131072",
            build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
                max_secret_xof_output_bytes: Some(65_536),
                ..HashingMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::InsufficientHashingXofCeiling {
                required_min_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
                actual_public_xof_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                actual_secret_xof_bytes: 65_536,
            },
        ),
    ];

    // Act & Assert
    assert_eq!(
        declaration.admit_inner_hashing_declaration(&canonical_ct_merkle),
        Ok(HashingIdentifier::CtMerkle)
    );
    assert_eq!(
        declaration.admit_inner_hashing_declaration(&exact_floor_ct_merkle),
        Ok(HashingIdentifier::CtMerkle)
    );

    for (case_name, candidate_decl, expected_error) in refusal_cases {
        assert_eq!(
            declaration.admit_inner_hashing_declaration(&candidate_decl),
            Err(expected_error),
            "hashing admission case {case_name} failed"
        );
    }
} // admit_inner_hashing_declaration_admits_ct_merkle_cat5_and_refuses_deficient_declarations_in_check_order

/// Covers: CR-08, BRANCH-INNER-KDF-DECLARATION-ADMITTED, BRANCH-INNER-KDF-DECLARATION-REFUSED
/// Contract: admit_inner_kdf_declaration admits Kmac256 declarations supporting DomainSeparatedDerivation, KemEncapsulatedKey, 64-byte outputs, and KemEncapsulatedLatticeWidthAndForm, and refuses classical Blake3Keyed or capability-deficient KDF declarations in declared check order.
/// Arrange: validated C12MpCat5Declaration, canonical and exact-64-byte Kmac256 declarations, and six deficient KdfMemberDeclaration fixtures built via build_kdf_member_declaration.
/// Act: evaluate admit_inner_kdf_declaration across both admitted fixtures and all six refusal fixtures.
/// Assert: admitted fixtures return Ok(KdfIdentifier::Kmac256) and each deficient fixture returns its exact C12MpCat5DeclarationError variant.
#[test]
fn admit_inner_kdf_declaration_admits_kmac256_and_refuses_deficient_declarations_in_check_order() {
    // Arrange
    let declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    let canonical_kmac =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides::default());
    let exact_64_kmac =
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
            min_output_bytes: Some(C12_MP_ENCAPSULATED_KEY_BYTES),
            max_output_bytes: Some(C12_MP_ENCAPSULATED_KEY_BYTES),
            ..KdfMemberDeclarationConstructorParamsOverrides::default()
        });
    let refusal_cases = [
        (
            "blake3_keyed_member",
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(KdfIdentifier::Blake3Keyed),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::UnexpectedKdfMember {
                expected: KdfIdentifier::Kmac256,
                actual: KdfIdentifier::Blake3Keyed,
            },
        ),
        (
            "missing_domain_separated_derivation_mode",
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                accepted_operation_modes: Some(BTreeSet::from([KdfOperationMode::DualPrfCombine])),
                accepted_domain_profiles: Some(BTreeSet::from([
                    KdfDomainProfile::AlternativeDDualKem,
                ])),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::UnsupportedKdfOperationMode {
                required_mode: KdfOperationMode::DomainSeparatedDerivation,
            },
        ),
        (
            "missing_kem_encapsulated_key_profile",
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                accepted_domain_profiles: Some(BTreeSet::from([KdfDomainProfile::PublisherRoot])),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::UnsupportedKdfDomainProfile {
                required_profile: KdfDomainProfile::KemEncapsulatedKey,
            },
        ),
        (
            "min_output_above_64",
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                min_output_bytes: Some(65),
                max_output_bytes: Some(128),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::IncompatibleKdfOutputBounds {
                required_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                min_output_bytes: 65,
                max_output_bytes: 128,
            },
        ),
        (
            "max_output_below_64",
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                min_output_bytes: Some(32),
                max_output_bytes: Some(48),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::IncompatibleKdfOutputBounds {
                required_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                min_output_bytes: 32,
                max_output_bytes: 48,
            },
        ),
        (
            "missing_kem_encapsulated_lattice_relation",
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                required_cross_slot_relations: Some(BTreeSet::from([
                    KdfCrossSlotRelation::PieceGroupDeploymentAndLayoutBinding,
                ])),
                ..KdfMemberDeclarationConstructorParamsOverrides::default()
            }),
            C12MpCat5DeclarationError::MissingKdfCrossSlotRelation {
                required_relation: KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm,
            },
        ),
    ];

    // Act & Assert
    assert_eq!(
        declaration.admit_inner_kdf_declaration(&canonical_kmac),
        Ok(KdfIdentifier::Kmac256)
    );
    assert_eq!(
        declaration.admit_inner_kdf_declaration(&exact_64_kmac),
        Ok(KdfIdentifier::Kmac256)
    );

    for (case_name, candidate_decl, expected_error) in refusal_cases {
        assert_eq!(
            declaration.admit_inner_kdf_declaration(&candidate_decl),
            Err(expected_error),
            "kdf admission case {case_name} failed"
        );
    }
} // admit_inner_kdf_declaration_admits_kmac256_and_refuses_deficient_declarations_in_check_order

/// Covers: CD-08, CR-08, BRANCH-RESOLVE-STATIC-DECLARATION-ADMITTED, BRANCH-RESOLVE-REFUSE-MEMBER-SELECTION-MISMATCH
/// Contract: resolve_c12_mp_cat5_declaration resolves the canonical C12MpCat5Declaration when expected_member == KemIdentifier::C12MpCat5 (matching mock_resolve_c12_mp_cat5_declaration) and refuses all six foreign KemIdentifier variants with MemberSelectionMismatch.
/// Arrange: four-slot deps, C12MpCat5 params, all six foreign member params, and zero-setting payload built from test-support builders.
/// Act: invoke resolve_c12_mp_cat5_declaration and mock_resolve_c12_mp_cat5_declaration on C12MpCat5, and invoke resolve_c12_mp_cat5_declaration across all six foreign KemIdentifier variants.
/// Assert: C12MpCat5 returns Ok matching build_c12_mp_cat5_declaration and mock_resolve_c12_mp_cat5_declaration, and every foreign KemIdentifier returns Err(MemberSelectionMismatch { expected: C12MpCat5, actual }).
#[test]
fn resolve_c12_mp_cat5_declaration_admits_c12_mp_cat5_and_refuses_mismatched_members() {
    // Arrange
    let deps =
        build_resolve_c12_mp_cat5_declaration_deps(ResolveC12MpCat5DeclarationDepsOverrides {});
    let cat5_params = build_resolve_c12_mp_cat5_declaration_params(
        ResolveC12MpCat5DeclarationParamsOverrides::default(),
    );
    let payload = build_resolve_c12_mp_cat5_declaration_payload(
        ResolveC12MpCat5DeclarationPayloadOverrides::default(),
    );
    let mock_fn: ResolveC12MpCat5DeclarationFn = mock_resolve_c12_mp_cat5_declaration;
    let foreign_identifiers = [
        KemIdentifier::C12MpCat3,
        KemIdentifier::DualC12Bls12_381,
        KemIdentifier::Bb1Bls12_381Arkworks,
        KemIdentifier::Bb1Bls12_381Halo2curves,
        KemIdentifier::Bb1Bn254Arkworks,
        KemIdentifier::Bb1Bn254Halo2curves,
    ];

    // Act
    let resolved = resolve_c12_mp_cat5_declaration(&deps, cat5_params, payload)
        .expect("KemIdentifier::C12MpCat5 must resolve static declaration");
    let mocked = mock_fn(&deps, cat5_params, payload)
        .expect("mock_resolve_c12_mp_cat5_declaration must return built default declaration");

    // Assert
    let expected_declaration =
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default());
    assert_eq!(resolved.declaration, expected_declaration);
    assert_eq!(mocked.declaration, expected_declaration);

    for foreign in foreign_identifiers {
        let foreign_params = build_resolve_c12_mp_cat5_declaration_params(
            ResolveC12MpCat5DeclarationParamsOverrides {
                expected_member: Some(foreign),
            },
        );
        assert_eq!(
            resolve_c12_mp_cat5_declaration(&deps, foreign_params, payload),
            Err(C12MpCat5DeclarationError::MemberSelectionMismatch {
                expected: KemIdentifier::C12MpCat5,
                actual: foreign,
            }),
            "foreign member {} must fail pre-fold resolution",
            foreign.name()
        );
    }
} // resolve_c12_mp_cat5_declaration_admits_c12_mp_cat5_and_refuses_mismatched_members
