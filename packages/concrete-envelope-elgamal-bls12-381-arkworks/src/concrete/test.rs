//! Unit tests covering concrete initialization, read-only accessors, secret-free `Debug`, and `InitError` diagnostics for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
};
use entropy_port::call::{EntropyCallDepsOverrides, build_entropy_call_deps};
use entropy_port::declaration::EntropyIdentifier;
use envelope_port::declaration::EnvelopeIdentifier;
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier,
    HashingMemberDeclarationConstructorParamsOverrides, HashingSecurityTier,
    build_hashing_member_declaration,
};
use pairing_capability::pairing_trait::PairingCurveIdentifier;

use crate::declaration::{
    ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES, ElgamalBls12_381ArkworksDeclarationOverrides,
    build_elgamal_bls12_381_arkworks_declaration,
};

use super::test_harness::{wire_healthy_entropy_deps, wire_real_hashing_deps};
use super::{
    ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME, ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG,
    ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG, ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG,
    ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES, ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES,
    ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteConstructorParams,
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    ElgamalBls12_381ArkworksConcreteInitError, build_elgamal_bls12_381_arkworks_concrete,
    build_elgamal_bls12_381_arkworks_concrete_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

// Covers: CR-04, CR-07, BRANCH-CONCRETE-INIT-VALID, BRANCH-CONCRETE-ACCESSORS-AND-DEBUG-SECRET-FREE
// Contract: ElgamalBls12_381ArkworksConcrete constructs cleanly over EntropyIdentifier::Os and compatible HashingIdentifier::CtMerkle, satisfies Send + Sync + 'static, exposes declaration/member_declaration/settings/identifier accessors, and formats secret-free Debug without private capability names.
// Arrange: healthy EntropyCallDeps and real CtMerkle HashingCallDeps alongside built ElgamalBls12_381ArkworksDeclaration.
// Act: construct ElgamalBls12_381ArkworksConcrete via build_elgamal_bls12_381_arkworks_concrete, query accessors, and format Debug.
// Assert: static Send + Sync + 'static holds, all constants and accessors match expected values, and Debug lists member/declaration/deps while omitting private algebraic-capability type names.
#[test]
fn concrete_try_new_valid_accessors_and_secret_free_debug() {
    // Arrange
    assert_send_sync_static::<ElgamalBls12_381ArkworksConcrete>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksConcreteConstructorParams>();
    assert_send_sync_static::<ElgamalBls12_381ArkworksConcreteInitError>();
    let declaration = build_elgamal_bls12_381_arkworks_declaration(
        ElgamalBls12_381ArkworksDeclarationOverrides::default(),
    );
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(11);
    let hashing_deps = wire_real_hashing_deps();

    // Act
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        hashing_deps,
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
        },
    );
    let debug_text = format!("{concrete:?}");

    // Assert
    assert_eq!(
        ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME,
        "concrete_envelope_elgamal_bls12_381_arkworks.envelope"
    );
    assert_eq!(ELGAMAL_BLS12_381_KEYGEN_SCALAR_X_DOMAIN_TAG.len(), 49);
    assert_eq!(ELGAMAL_BLS12_381_KEYGEN_SCALAR_Y_DOMAIN_TAG.len(), 49);
    assert_eq!(ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG.len(), 51);
    assert_eq!(ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES, 64);
    assert_eq!(ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES, 448);
    assert_eq!(
        concrete.identifier(),
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(concrete.declaration(), &declaration);
    assert_eq!(
        concrete.member_declaration(),
        declaration.member_declaration()
    );
    assert_eq!(concrete.settings(), declaration.settings());
    assert!(debug_text.contains("ElgamalBls12_381ArkworksConcrete"));
    assert!(debug_text.contains("ElgamalBls12_381Arkworks"));
    assert!(debug_text.contains("declaration"));
    assert!(debug_text.contains("entropy_deps"));
    assert!(debug_text.contains("hashing_deps"));
    assert!(!debug_text.contains("ElGamalEnvelopeCapability"));
    assert!(!debug_text.contains("Bls12_381ArkworksCapability"));
    assert!(!debug_text.contains("Keccak256ScalarHasher"));
} // concrete_try_new_valid_accessors_and_secret_free_debug

// Covers: CR-04, CR-07, BRANCH-CONCRETE-INIT-MISSING-ENTROPY, BRANCH-CONCRETE-INIT-ABSENT-HASHING, BRANCH-CONCRETE-INIT-BACKEND-CAPABILITY-FAILURE, BRANCH-INIT-ERROR-DISPLAY-AND-SOURCE
// Contract: try_new refuses missing EntropyIdentifier::Os, absent HashingIdentifier::CtMerkle, and backend capability init failures, formatting canonical secret-free Display text with Error::source() == None across all InitError variants.
// Arrange: empty EntropyCallDeps, empty HashingCallDeps, and mismatched expected curve/hash-algorithm parameters for private try_init_with_expected_suite.
// Act: invoke try_new on missing-entropy and absent-hashing params, invoke try_init_with_expected_suite with BN254 curve, and format Display and source() across all four InitError variants.
// Assert: each refusal matches whole ElgamalBls12_381ArkworksConcreteInitError equality, Display renders member.name() and canonical inner names without Debug formatting, and source() is None.
#[test]
fn concrete_try_new_refuses_missing_deps_and_backend_init_failure() {
    // Arrange
    let empty_entropy =
        build_entropy_call_deps(BTreeMap::new(), EntropyCallDepsOverrides::default());
    let (healthy_entropy, _sub) = wire_healthy_entropy_deps(12);
    let real_hashing = wire_real_hashing_deps();
    let empty_hashing = HashingCallDeps {
        members: BTreeMap::new(),
    };

    // Act
    let missing_entropy = ElgamalBls12_381ArkworksConcrete::try_new(
        build_elgamal_bls12_381_arkworks_concrete_constructor_params(
            empty_entropy,
            real_hashing.clone(),
            ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
        ),
    )
    .expect_err("missing entropy must fail");
    let absent_hashing = ElgamalBls12_381ArkworksConcrete::try_new(
        build_elgamal_bls12_381_arkworks_concrete_constructor_params(
            healthy_entropy.clone(),
            empty_hashing,
            ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
        ),
    )
    .expect_err("absent hashing must fail");
    let backend_failure = ElgamalBls12_381ArkworksConcrete::try_init_with_expected_suite(
        build_elgamal_bls12_381_arkworks_concrete_constructor_params(
            healthy_entropy,
            real_hashing,
            ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
        ),
        PairingCurveIdentifier::Bn254,
        HashToScalarAlgorithmId::Keccak256,
    )
    .expect_err("mismatched curve must trigger BackendCapabilityInit");
    let incompatible = ElgamalBls12_381ArkworksConcreteInitError::IncompatibleHashingDeclaration {
        member: HashingIdentifier::CtMerkle,
    };

    // Assert
    assert_eq!(
        missing_entropy,
        ElgamalBls12_381ArkworksConcreteInitError::MissingEntropy {
            expected: EntropyIdentifier::Os,
        }
    );
    assert_eq!(
        absent_hashing,
        ElgamalBls12_381ArkworksConcreteInitError::AbsentHashing {
            expected: HashingIdentifier::CtMerkle,
        }
    );
    assert_eq!(
        backend_failure,
        ElgamalBls12_381ArkworksConcreteInitError::BackendCapabilityInit
    );
    for (err, expected_token) in [
        (&missing_entropy, EntropyIdentifier::Os.name()),
        (&absent_hashing, HashingIdentifier::CtMerkle.name()),
        (&incompatible, HashingIdentifier::CtMerkle.name()),
        (&backend_failure, "capability"),
    ] {
        let rendered = err.to_string();
        assert!(rendered.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
        assert!(!rendered.contains("ElgamalBls12_381Arkworks"));
        assert!(rendered.contains(expected_token));
        assert!(err.source().is_none());
    }
} // concrete_try_new_refuses_missing_deps_and_backend_init_failure

// Covers: CR-04, BRANCH-CONCRETE-INIT-INCOMPATIBLE-HASHING-DECLARATION
// Contract: try_new refuses every incompatible or under-bounded HashingMemberDeclaration registered under HashingIdentifier::CtMerkle across identifier, security tier, customization mode, byte-input role, and all four capacity ceilings.
// Arrange: eight HashingMemberDeclaration overrides each violating exactly one compatibility or capacity requirement.
// Act: invoke ElgamalBls12_381ArkworksConcrete::try_new for each incompatible hashing registration.
// Assert: every case returns Err(IncompatibleHashingDeclaration { member: HashingIdentifier::CtMerkle }).
#[test]
fn concrete_try_new_refuses_incompatible_hashing_declarations() {
    // Arrange
    let (healthy_entropy, _sub) = wire_healthy_entropy_deps(13);
    let ct_concrete = Arc::new(build_ct_merkle_hashing_concrete(
        CtMerkleHashingConcreteConstructorParamsOverrides::default(),
    ));
    let incompatible_decls = [
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            identifier: Some(HashingIdentifier::Blake3Bao),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            security_tier: Some(HashingSecurityTier::Classical128),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_customization_modes: Some(BTreeSet::from([
                HashingCustomizationMode::Uncustomized,
            ])),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_byte_input_roles: Some(BTreeSet::from([
                HashingByteInputRole::AsServedPlaintext,
            ])),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_public_input_bytes: Some(
                ELGAMAL_BLS12_381_PUBLIC_KEY_PREIMAGE_BYTES.saturating_sub(1),
            ),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_secret_input_bytes: Some(
                ELGAMAL_BLS12_381_MAX_ENTROPY_DRAW_BYTES.saturating_sub(1),
            ),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_domain_tag_bytes: Some(
                ELGAMAL_BLS12_381_PUBLIC_KEY_DIGEST_DOMAIN_TAG
                    .len()
                    .saturating_sub(1),
            ),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            max_secret_xof_output_bytes: Some(
                ELGAMAL_BLS12_381_WIDE_SCALAR_BYTES.saturating_sub(1),
            ),
            ..HashingMemberDeclarationConstructorParamsOverrides::default()
        }),
    ];

    // Act
    let errors: Vec<ElgamalBls12_381ArkworksConcreteInitError> = incompatible_decls
        .into_iter()
        .map(|decl| {
            let hashing_deps = HashingCallDeps {
                members: BTreeMap::from([(
                    HashingIdentifier::CtMerkle,
                    HashingCallMember {
                        declaration: decl,
                        port: ct_concrete.clone(),
                    },
                )]),
            };
            ElgamalBls12_381ArkworksConcrete::try_new(
                build_elgamal_bls12_381_arkworks_concrete_constructor_params(
                    healthy_entropy.clone(),
                    hashing_deps,
                    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
                ),
            )
            .expect_err("incompatible hashing member declaration must fail closed")
        })
        .collect();

    // Assert
    for err in errors {
        assert_eq!(
            err,
            ElgamalBls12_381ArkworksConcreteInitError::IncompatibleHashingDeclaration {
                member: HashingIdentifier::CtMerkle,
            }
        );
    }
} // concrete_try_new_refuses_incompatible_hashing_declarations
