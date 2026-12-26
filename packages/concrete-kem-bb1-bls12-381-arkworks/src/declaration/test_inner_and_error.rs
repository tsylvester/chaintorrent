//! Unit tests covering pre-fold inner `entropy-port`, `hashing-port`, and `kdf-port` declaration checks and secret-free error `Display`, `Error::source`, and thread-safety traits for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
    build_entropy_draw_bounds,
};
use hashing_port::declaration::{
    HashingCustomizationMode, HashingIdentifier,
    HashingMemberDeclarationConstructorParamsOverrides, HashingSecurityTier,
    build_hashing_member_declaration,
};
use kdf_port::declaration::{
    KdfDomainProfile, KdfIdentifier, KdfMemberDeclarationConstructorParamsOverrides,
    build_kdf_member_declaration,
};
use kem_port::declaration::{KemDeclarationError, KemOperation, KemSupportedScopes};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use super::{
    BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES, BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES,
    BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, Bb1Bls12_381ArkworksDeclarationError,
    build_bb1_bls12_381_arkworks_declaration,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, BRANCH-NARROW-ENTROPY-DECLARATION-SCOPE-REFUSED
/// Contract: narrow_entropy_declaration refuses an EntropyDeclaration whose draw_bounds do not enclose [32, 64] and surfaces EntropyDeclarationError::HandleScopeExceedsBounds intact.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and an Os EntropyDeclaration bounded to [1, 48].
/// Act: invoke narrow_entropy_declaration.
/// Assert: returns Err(EntropyScope(HandleScopeExceedsBounds { allowed_bounds: [1, 48], requested_bounds: [32, 64] })).
#[test]
fn narrow_entropy_declaration_refuses_non_enclosing_bounds() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let narrow_entropy = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(48),
        ..Default::default()
    });
    let expected_holder = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES),
    });

    // Act
    let result = declaration.narrow_entropy_declaration(&narrow_entropy);

    // Assert
    assert_eq!(
        result,
        Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: narrow_entropy.draw_bounds(),
                requested_bounds: expected_holder,
            }
        ))
    );
} // narrow_entropy_declaration_refuses_non_enclosing_bounds

/// Covers: CR-08, BRANCH-NARROW-ENTROPY-DECLARATION-ADMITTED
/// Contract: narrow_entropy_declaration narrows an enclosing Os EntropyDeclaration strictly to [32, 64].
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and an Os EntropyDeclaration over [1, 4096].
/// Act: invoke narrow_entropy_declaration.
/// Assert: returns Ok(EntropyDeclaration) with identifier Os and draw_bounds equal to [32, 64].
#[test]
fn narrow_entropy_declaration_admits_and_narrows_to_holder_scope() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let wide_entropy =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES),
    });

    // Act
    let narrowed = declaration.narrow_entropy_declaration(&wide_entropy);

    // Assert
    let Ok(scoped) = narrowed else {
        panic!("enclosing [1, 4096] Os entropy declaration must narrow cleanly to [32, 64]");
    };
    assert_eq!(scoped.identifier(), EntropyIdentifier::Os);
    assert_eq!(scoped.draw_bounds(), expected_bounds);
} // narrow_entropy_declaration_admits_and_narrows_to_holder_scope

/// Covers: CR-08, BRANCH-VERIFY-INNER-HASHING-UNEXPECTED-MEMBER
/// Contract: verify_inner_hashing_declaration refuses any inner HashingMemberDeclaration whose identifier is not HashingIdentifier::CtMerkle.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and a HashingMemberDeclaration for HashingIdentifier::Blake3Bao.
/// Act: invoke verify_inner_hashing_declaration.
/// Assert: returns Err(UnexpectedInnerHashingMember { expected: CtMerkle, actual: Blake3Bao }).
#[test]
fn verify_inner_hashing_refuses_unexpected_member() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let blake3_hashing =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::Blake3Bao),
            ..Default::default()
        });

    // Act
    let result = declaration.verify_inner_hashing_declaration(&blake3_hashing);

    // Assert
    assert_eq!(
        result,
        Err(
            Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerHashingMember {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            }
        )
    );
} // verify_inner_hashing_refuses_unexpected_member

/// Covers: CR-08, BRANCH-VERIFY-INNER-HASHING-INSUFFICIENT-TIER
/// Contract: verify_inner_hashing_declaration refuses a CtMerkle HashingMemberDeclaration lacking HashingSecurityTier::PostQuantumCategory5.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and a CtMerkle HashingMemberDeclaration with HashingSecurityTier::Classical128.
/// Act: invoke verify_inner_hashing_declaration.
/// Assert: returns Err(InsufficientInnerHashingSecurityTier { expected: PostQuantumCategory5, actual: Classical128 }).
#[test]
fn verify_inner_hashing_refuses_insufficient_security_tier() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let classical_ct =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::CtMerkle),
            security_tier: Some(HashingSecurityTier::Classical128),
            ..Default::default()
        });

    // Act
    let result = declaration.verify_inner_hashing_declaration(&classical_ct);

    // Assert
    assert_eq!(
        result,
        Err(
            Bb1Bls12_381ArkworksDeclarationError::InsufficientInnerHashingSecurityTier {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            }
        )
    );
} // verify_inner_hashing_refuses_insufficient_security_tier

/// Covers: CR-08, BRANCH-VERIFY-INNER-HASHING-MISSING-DOMAIN-SEPARATION
/// Contract: verify_inner_hashing_declaration refuses a Category 5 CtMerkle HashingMemberDeclaration that omits HashingCustomizationMode::DomainSeparated.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and a PostQuantumCategory5 CtMerkle HashingMemberDeclaration admitting only HashingCustomizationMode::Uncustomized.
/// Act: invoke verify_inner_hashing_declaration.
/// Assert: returns Err(MissingDomainSeparatedHashingMode { member: HashingIdentifier::CtMerkle }).
#[test]
fn verify_inner_hashing_refuses_missing_domain_separation() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let uncustomized_only =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::CtMerkle),
            security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
            accepted_customization_modes: Some(BTreeSet::from([
                HashingCustomizationMode::Uncustomized,
            ])),
            ..Default::default()
        });

    // Act
    let result = declaration.verify_inner_hashing_declaration(&uncustomized_only);

    // Assert
    assert_eq!(
        result,
        Err(
            Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
                member: HashingIdentifier::CtMerkle,
            }
        )
    );
} // verify_inner_hashing_refuses_missing_domain_separation

/// Covers: CR-08, BRANCH-VERIFY-INNER-HASHING-ADMITTED
/// Contract: verify_inner_hashing_declaration admits a CtMerkle PostQuantumCategory5 HashingMemberDeclaration supporting DomainSeparated.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and a default CtMerkle PostQuantumCategory5 HashingMemberDeclaration.
/// Act: invoke verify_inner_hashing_declaration.
/// Assert: returns Ok(HashingIdentifier::CtMerkle).
#[test]
fn verify_inner_hashing_admits_compatible_ct_merkle_declaration() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let ct_merkle =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::CtMerkle),
            security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
            accepted_customization_modes: Some(BTreeSet::from([
                HashingCustomizationMode::DomainSeparated,
            ])),
            ..Default::default()
        });

    // Act
    let result = declaration.verify_inner_hashing_declaration(&ct_merkle);

    // Assert
    assert_eq!(result, Ok(HashingIdentifier::CtMerkle));
} // verify_inner_hashing_admits_compatible_ct_merkle_declaration

/// Covers: CR-08, BRANCH-VERIFY-INNER-KDF-UNEXPECTED-MEMBER
/// Contract: verify_inner_kdf_declaration refuses any inner KdfMemberDeclaration whose member is not KdfIdentifier::Kmac256.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and a KdfMemberDeclaration for KdfIdentifier::Blake3Keyed.
/// Act: invoke verify_inner_kdf_declaration.
/// Assert: returns Err(UnexpectedInnerKdfMember { expected: Kmac256, actual: Blake3Keyed }).
#[test]
fn verify_inner_kdf_refuses_unexpected_member() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let blake3_kdf = build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
        ..Default::default()
    });

    // Act
    let result = declaration.verify_inner_kdf_declaration(&blake3_kdf);

    // Assert
    assert_eq!(
        result,
        Err(
            Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerKdfMember {
                expected: KdfIdentifier::Kmac256,
                actual: KdfIdentifier::Blake3Keyed,
            }
        )
    );
} // verify_inner_kdf_refuses_unexpected_member

/// Covers: CR-08, BRANCH-VERIFY-INNER-KDF-MISSING-PROFILE
/// Contract: verify_inner_kdf_declaration scans BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES in ascending order and refuses at the first missing required profile.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and Kmac256 KdfMemberDeclarations each omitting one of the three required profiles (plus one omitting the last two).
/// Act: invoke verify_inner_kdf_declaration on each incomplete KdfMemberDeclaration.
/// Assert: each returns Err(MissingInnerKdfDomainProfile { member: Kmac256, missing_profile }) naming the first missing profile in canonical order.
#[test]
fn verify_inner_kdf_refuses_missing_required_domain_profile() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let full_required = BTreeSet::from(BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES);

    // Act & Assert
    for omitted in BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES {
        let mut profiles = full_required.clone();
        profiles.remove(&omitted);
        let incomplete_kdf =
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
                member: Some(KdfIdentifier::Kmac256),
                accepted_domain_profiles: Some(profiles),
                ..Default::default()
            });

        // Act
        let result = declaration.verify_inner_kdf_declaration(&incomplete_kdf);

        // Assert
        assert_eq!(
            result,
            Err(
                Bb1Bls12_381ArkworksDeclarationError::MissingInnerKdfDomainProfile {
                    member: KdfIdentifier::Kmac256,
                    missing_profile: omitted,
                }
            )
        );
    }

    // Arrange (missing both second and third profiles: must report second first)
    let only_first = build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        accepted_domain_profiles: Some(BTreeSet::from([
            KdfDomainProfile::ParameterSetIssuanceSeed,
        ])),
        ..Default::default()
    });

    // Act
    let first_missing = declaration.verify_inner_kdf_declaration(&only_first);

    // Assert
    assert_eq!(
        first_missing,
        Err(
            Bb1Bls12_381ArkworksDeclarationError::MissingInnerKdfDomainProfile {
                member: KdfIdentifier::Kmac256,
                missing_profile: KdfDomainProfile::ParameterSetPublicCoins,
            }
        )
    );
} // verify_inner_kdf_refuses_missing_required_domain_profile

/// Covers: CR-08, BRANCH-VERIFY-INNER-KDF-ADMITTED
/// Contract: verify_inner_kdf_declaration admits a Kmac256 KdfMemberDeclaration whose accepted_domain_profiles encloses all three BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES.
/// Arrange: built Bb1Bls12_381ArkworksDeclaration and a canonical Kmac256 KdfMemberDeclaration.
/// Act: invoke verify_inner_kdf_declaration.
/// Assert: returns Ok(KdfIdentifier::Kmac256).
#[test]
fn verify_inner_kdf_admits_compatible_kmac256_declaration() {
    // Arrange
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let kmac = build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides {
        member: Some(KdfIdentifier::Kmac256),
        ..Default::default()
    });

    // Act
    let result = declaration.verify_inner_kdf_declaration(&kmac);

    // Assert
    assert_eq!(result, Ok(KdfIdentifier::Kmac256));
} // verify_inner_kdf_admits_compatible_kmac256_declaration

/// Covers: CR-08, CD-08, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-DELEGATE
/// Contract: Bb1Bls12_381ArkworksDeclarationError is Send + Sync + 'static, formats secret-free Display diagnostics naming typed identifiers across all nine variants, and delegates Error::source to Some(inner) on EntropyScope and KemDeclaration and None on locally originated variants.
/// Arrange: one instance of every Bb1Bls12_381ArkworksDeclarationError variant (including InvalidOperationPurpose with both Some and None delivery_purpose).
/// Act: check Send + Sync + 'static, format each variant via Display, and inspect Error::source with concrete downcast_ref checks.
/// Assert: every Display string is non-empty and cites its typed identifier spellings, EntropyScope downcasts to EntropyDeclarationError, KemDeclaration downcasts to KemDeclarationError, and all seven local variants return None from Error::source.
#[test]
fn declaration_error_display_and_source_cover_every_variant() {
    // Arrange
    assert_send_sync_static::<Bb1Bls12_381ArkworksDeclarationError>();
    let allowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(16),
    });
    let requested_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(64),
    });
    let entropy_inner = EntropyDeclarationError::HandleScopeExceedsBounds {
        allowed_bounds,
        requested_bounds,
    };
    let kem_inner = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: kem_port::declaration::KemIdentifier::C12MpCat5,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let entropy_err = Bb1Bls12_381ArkworksDeclarationError::EntropyScope(entropy_inner);
    let kem_err = Bb1Bls12_381ArkworksDeclarationError::KemDeclaration(kem_inner.clone());
    let local_errors: [(Bb1Bls12_381ArkworksDeclarationError, &[&str]); 8] = [
        (
            Bb1Bls12_381ArkworksDeclarationError::InvalidOperationPurpose {
                operation: KemOperation::Issue,
                delivery_purpose: Some(DeliveryPurpose::Grant),
            },
            &[KemOperation::Issue.name(), DeliveryPurpose::Grant.name()],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::InvalidOperationPurpose {
                operation: KemOperation::Reissue,
                delivery_purpose: None,
            },
            &[KemOperation::Reissue.name(), "none"],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::HolderGrantRefusedUnderEntitlementScope {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
            },
            &[
                KemOperation::Reissue.name(),
                IdentityScope::Entitlement.name(),
            ],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerHashingMember {
                expected: HashingIdentifier::CtMerkle,
                actual: HashingIdentifier::Blake3Bao,
            },
            &[
                HashingIdentifier::CtMerkle.name(),
                HashingIdentifier::Blake3Bao.name(),
            ],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::InsufficientInnerHashingSecurityTier {
                expected: HashingSecurityTier::PostQuantumCategory5,
                actual: HashingSecurityTier::Classical128,
            },
            &[
                HashingSecurityTier::PostQuantumCategory5.name(),
                HashingSecurityTier::Classical128.name(),
            ],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
                member: HashingIdentifier::CtMerkle,
            },
            &[
                HashingIdentifier::CtMerkle.name(),
                HashingCustomizationMode::DomainSeparated.name(),
            ],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::UnexpectedInnerKdfMember {
                expected: KdfIdentifier::Kmac256,
                actual: KdfIdentifier::Blake3Keyed,
            },
            &[
                KdfIdentifier::Kmac256.name(),
                KdfIdentifier::Blake3Keyed.name(),
            ],
        ),
        (
            Bb1Bls12_381ArkworksDeclarationError::MissingInnerKdfDomainProfile {
                member: KdfIdentifier::Kmac256,
                missing_profile: KdfDomainProfile::PieceGroupCapsuleCoins,
            },
            &[
                KdfIdentifier::Kmac256.name(),
                KdfDomainProfile::PieceGroupCapsuleCoins.name(),
            ],
        ),
    ];

    // Act
    let entropy_text = entropy_err.to_string();
    let entropy_source = entropy_err
        .source()
        .and_then(|src| src.downcast_ref::<EntropyDeclarationError>());
    let kem_text = kem_err.to_string();
    let kem_source = kem_err
        .source()
        .and_then(|src| src.downcast_ref::<KemDeclarationError>());

    // Assert
    assert!(entropy_text.contains(&entropy_inner.to_string()));
    assert_eq!(entropy_source, Some(&entropy_inner));
    assert!(kem_text.contains(&kem_inner.to_string()));
    assert_eq!(kem_source, Some(&kem_inner));
    for (error, expected_tokens) in local_errors {
        let rendered = error.to_string();
        assert!(error.source().is_none());
        for token in expected_tokens {
            assert!(
                rendered.contains(token),
                "expected '{token}' in rendered diagnostic '{rendered}'"
            );
        }
    }
} // declaration_error_display_and_source_cover_every_variant
