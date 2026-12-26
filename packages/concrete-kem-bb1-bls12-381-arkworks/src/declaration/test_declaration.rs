//! Unit tests covering verification posture, member declaration assembly, read-only accessors, and canonical closed-set ordering for [`super`].

use std::cmp::Ordering;
use std::collections::BTreeSet;

use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_draw_bounds,
};
use hashing_port::declaration::{
    HashingCustomizationMode, HashingIdentifier, HashingOperationKind, HashingSecurityTier,
};
use kdf_port::declaration::{KdfIdentifier, KdfOperationMode};
use kem_port::declaration::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCollaboratorSet, KemCrashRepetition,
    KemEffectPosture, KemIdentifier, KemReissueHopBound, KemRuntimeFailurePosture,
    KemSupportedScopes,
};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_CAPSULE_ENCODED_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, PAIRING_SCALAR_BYTES,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::{
    BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES, BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES,
    BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, Bb1Bls12_381ArkworksDeclaration,
    Bb1Bls12_381ArkworksDeclarationDeps, Bb1Bls12_381ArkworksDeclarationError,
    Bb1Bls12_381ArkworksDeclarationFn, Bb1Bls12_381ArkworksDeclarationParamsOverrides,
    Bb1Bls12_381ArkworksVerificationPosture, build_bb1_bls12_381_arkworks_declaration,
    build_bb1_bls12_381_arkworks_declaration_deps, build_bb1_bls12_381_arkworks_declaration_params,
    build_bb1_bls12_381_arkworks_inner_selections, declare_bb1_bls12_381_arkworks_member,
    mock_declare_bb1_bls12_381_arkworks_member,
};
use crate::settings::{
    Bb1Bls12_381ArkworksSettingsOverrides, build_bb1_bls12_381_arkworks_settings,
};

/// Covers: EC-06, BRANCH-VERIFICATION-POSTURE-NAME
/// Contract: Bb1Bls12_381ArkworksVerificationPosture::ALL enumerates PublicPairingCredentialAndCapsuleCheck and name(self) returns its canonical lowercase snake-case spelling.
/// Arrange: Bb1Bls12_381ArkworksVerificationPosture::ALL.
/// Act: map Bb1Bls12_381ArkworksVerificationPosture::name across ALL.
/// Assert: ALL has length 1 containing PublicPairingCredentialAndCapsuleCheck with spelling "public_pairing_credential_and_capsule_check".
#[test]
fn verification_posture_name_returns_canonical_spelling() {
    // Arrange
    let all = Bb1Bls12_381ArkworksVerificationPosture::ALL;

    // Act
    let spellings = all.map(Bb1Bls12_381ArkworksVerificationPosture::name);

    // Assert
    assert_eq!(
        all,
        [Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck]
    );
    assert_eq!(spellings, ["public_pairing_credential_and_capsule_check"]);
} // verification_posture_name_returns_canonical_spelling

/// Covers: CR-08, BRANCH-DECLARE-ENTROPY-SCOPE-REFUSED
/// Contract: declare_bb1_bls12_381_arkworks_member refuses member entropy draw bounds that do not enclose [32, 64] by surfacing EntropyDeclarationError::HandleScopeExceedsBounds intact.
/// Arrange: member draw bounds [33, 64] (lower bound too high) and [32, 63] (upper bound too low), fieldless deps, and admitted zero settings.
/// Act: invoke declare_bb1_bls12_381_arkworks_member via Bb1Bls12_381ArkworksDeclarationFn for both non-enclosing bounds.
/// Assert: both calls return Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds, requested_bounds })) with requested_bounds equal to [32, 64].
#[test]
fn declare_member_refuses_non_enclosing_entropy_draw_bounds() {
    // Arrange
    let declare_fn: Bb1Bls12_381ArkworksDeclarationFn = declare_bb1_bls12_381_arkworks_member;
    let deps = build_bb1_bls12_381_arkworks_declaration_deps();
    let settings =
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default());
    let expected_holder = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES),
        max_draw_byte_length: Some(BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES),
    });
    let high_min_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(33),
        max_draw_byte_length: Some(64),
    });
    let low_max_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(63),
    });
    let high_min_params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides {
            entropy_member_draw_bounds: Some(high_min_bounds),
        },
    );
    let low_max_params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides {
            entropy_member_draw_bounds: Some(low_max_bounds),
        },
    );

    // Act
    let high_min_result = declare_fn(&deps, high_min_params, settings);
    let low_max_result = declare_fn(&deps, low_max_params, settings);

    // Assert
    assert_eq!(
        high_min_result,
        Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: high_min_bounds,
                requested_bounds: expected_holder,
            }
        ))
    );
    assert_eq!(
        low_max_result,
        Err(Bb1Bls12_381ArkworksDeclarationError::EntropyScope(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: low_max_bounds,
                requested_bounds: expected_holder,
            }
        ))
    );
} // declare_member_refuses_non_enclosing_entropy_draw_bounds

/// Covers: CR-08, CD-08, EC-06, R01, R09, BRANCH-DECLARE-MEMBER-VALID, BRANCH-DECLARATION-READ-ONLY-ACCESSORS
/// Contract: declare_bb1_bls12_381_arkworks_member succeeds for enclosing bounds (both exact [32, 64] and full [1, 4096]) and binds all static member, settings, inner-selection, posture, and byte-width accessors.
/// Arrange: exact [32, 64] and full [1, 4096] member entropy draw bounds, fieldless deps, and admitted zero settings.
/// Act: invoke declare_bb1_bls12_381_arkworks_member and query every read-only accessor on Bb1Bls12_381ArkworksDeclaration and Bb1Bls12_381ArkworksInnerSelections.
/// Assert: both declarations are equal and bind KemIdentifier::Bb1Bls12_381Arkworks, AssetAndEntitlement, ClassicalPairing(Keccak256, Bls12_381CfrgEip2537), SupplyIndependentConstant, Unbounded, pure stateless postures, fixed inner selections over [32, 64], PublicPairingCredentialAndCapsuleCheck, 576-byte key, and 833-byte capsule.
#[test]
fn declare_member_valid_and_read_only_accessors_match_specification() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_declaration_deps();
    let settings =
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default());
    let exact_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(PAIRING_SCALAR_BYTES),
        max_draw_byte_length: Some(BYTES64_IDENTIFIER_BYTES),
    });
    let full_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(MIN_ENTROPY_DRAW_BYTE_LENGTH),
        max_draw_byte_length: Some(MAX_ENTROPY_DRAW_BYTE_LENGTH),
    });
    let exact_params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides {
            entropy_member_draw_bounds: Some(exact_bounds),
        },
    );
    let full_params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides {
            entropy_member_draw_bounds: Some(full_bounds),
        },
    );

    // Act
    let from_exact = declare_bb1_bls12_381_arkworks_member(&deps, exact_params, settings);
    let from_full = declare_bb1_bls12_381_arkworks_member(&deps, full_params, settings);

    // Assert
    assert_eq!(BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES, 32);
    assert_eq!(BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES, 64);
    const {
        assert!(BB1_BLS12_381_ARKWORKS_MIN_ENTROPY_DRAW_BYTES > MIN_ENTROPY_DRAW_BYTE_LENGTH);
        assert!(BB1_BLS12_381_ARKWORKS_MAX_ENTROPY_DRAW_BYTES < MAX_ENTROPY_DRAW_BYTE_LENGTH);
    }
    assert!(
        BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code())
    );
    let Ok(declaration) = from_exact else {
        panic!("exact [32, 64] bounds must construct a valid declaration");
    };
    assert_eq!(from_full, Ok(declaration.clone()));
    let member = declaration.member_declaration();
    assert_eq!(member.identifier(), KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(
        member.capability_choice(),
        AlgebraicCapabilityChoice::Bls12_381
    );
    assert_eq!(
        member.kem_construction(),
        SuiteKemConstructionIdentifier::Bb1DepthOne
    );
    assert_eq!(
        member.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_eq!(
        member.collaborator_set(),
        KemCollaboratorSet::PairingAndHashToScalar
    );
    assert_eq!(
        member.collaborator_profile(),
        KemCollaboratorProfile::ClassicalPairing {
            hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
            target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
        }
    );
    assert_eq!(
        member.supported_scopes(),
        KemSupportedScopes::AssetAndEntitlement
    );
    assert_eq!(
        member.capsule_geometry(),
        KemCapsuleGeometry::SupplyIndependentConstant
    );
    assert_eq!(member.reissue_hop_bound(), KemReissueHopBound::Unbounded);
    assert_eq!(
        member.effect_posture(),
        KemEffectPosture::PureInProcessZeroIrreversibleEffects
    );
    assert_eq!(
        member.crash_repetition(),
        KemCrashRepetition::StatelessSafeRerun
    );
    assert_eq!(
        member.runtime_failure_posture(),
        KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery
    );
    assert_eq!(
        member.admitted_credential_forms(),
        &BTreeSet::from([
            CredentialForm::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement,
        ])
    );
    assert_eq!(declaration.settings(), settings);
    assert_eq!(
        declaration.verification_posture(),
        Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck
    );
    assert_eq!(
        declaration.expected_encapsulated_key_bytes(),
        BLS12_381_GT_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(
        declaration.expected_capsule_encoded_bytes(),
        BLS12_381_CAPSULE_ENCODED_BYTES
    );
    let inner = declaration.inner_selections();
    assert_eq!(inner.entropy_member(), EntropyIdentifier::Os);
    assert_eq!(
        inner.entropy_handle_scope().allowed_draw_bounds(),
        exact_bounds
    );
    assert_eq!(
        declaration.entropy_handle_scope(),
        inner.entropy_handle_scope()
    );
    assert_eq!(inner.hashing_member(), HashingIdentifier::CtMerkle);
    assert_eq!(
        inner.hashing_security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(
        inner.hashing_operation_kind(),
        HashingOperationKind::DigestBytes64
    );
    assert_eq!(
        inner.hashing_customization_mode(),
        HashingCustomizationMode::DomainSeparated
    );
    assert_eq!(inner.kdf_member(), KdfIdentifier::Kmac256);
    assert_eq!(
        inner.kdf_operation_mode(),
        KdfOperationMode::DomainSeparatedDerivation
    );
    assert_eq!(
        inner.kdf_domain_profiles(),
        &BTreeSet::from(BB1_BLS12_381_ARKWORKS_INNER_KDF_PROFILES)
    );
    assert_eq!(inner, &build_bb1_bls12_381_arkworks_inner_selections());
    let mock_fn: Bb1Bls12_381ArkworksDeclarationFn = mock_declare_bb1_bls12_381_arkworks_member;
    assert_eq!(mock_fn(&deps, exact_params, settings), Ok(declaration));
} // declare_member_valid_and_read_only_accessors_match_specification

/// Covers: CR-08, EC-06, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks Bb1Bls12_381ArkworksVerificationPosture::ALL deterministically and orders declaration deps, params, inner selections, and declarations consistently in BTreeSet.
/// Arrange: two Bb1Bls12_381ArkworksDeclarationParams with distinct ordered bounds plus built deps, inner selections, declaration, and verification posture.
/// Act: compare values via cmp and collect into BTreeSet instances.
/// Assert: narrower-min params compare Less than wider-min params, equal values compare Equal, and BTreeSet collections deduplicate canonically.
#[test]
fn closed_set_and_declaration_ordering_is_deterministic() {
    // Arrange
    let deps = build_bb1_bls12_381_arkworks_declaration_deps();
    let lower_params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides {
            entropy_member_draw_bounds: Some(build_entropy_draw_bounds(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(1),
                    max_draw_byte_length: Some(64),
                },
            )),
        },
    );
    let higher_params = build_bb1_bls12_381_arkworks_declaration_params(
        Bb1Bls12_381ArkworksDeclarationParamsOverrides {
            entropy_member_draw_bounds: Some(build_entropy_draw_bounds(
                EntropyDrawBoundsConstructorParamsOverrides {
                    min_draw_byte_length: Some(32),
                    max_draw_byte_length: Some(64),
                },
            )),
        },
    );
    let inner = build_bb1_bls12_381_arkworks_inner_selections();
    let declaration = build_bb1_bls12_381_arkworks_declaration();
    let posture = Bb1Bls12_381ArkworksVerificationPosture::PublicPairingCredentialAndCapsuleCheck;

    // Act
    let params_cmp = lower_params.cmp(&higher_params);
    let deps_set = BTreeSet::from([deps, Bb1Bls12_381ArkworksDeclarationDeps {}]);
    let params_set = BTreeSet::from([higher_params, lower_params]);
    let inner_set = BTreeSet::from([inner.clone(), inner]);
    let decl_set: BTreeSet<Bb1Bls12_381ArkworksDeclaration> =
        BTreeSet::from([declaration.clone(), declaration]);
    let posture_set = BTreeSet::from([posture, posture]);

    // Assert
    assert_eq!(params_cmp, Ordering::Less);
    assert_eq!(deps_set.len(), 1);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![lower_params, higher_params]
    );
    assert_eq!(inner_set.len(), 1);
    assert_eq!(decl_set.len(), 1);
    assert_eq!(posture_set.len(), 1);
} // closed_set_and_declaration_ordering_is_deterministic
