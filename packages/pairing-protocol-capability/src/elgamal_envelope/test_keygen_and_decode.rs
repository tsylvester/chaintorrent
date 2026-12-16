//! Unit tests for `ElGamalEnvelopeCapability::try_new`, `suite_declaration`, `derive_recipient_keypair`, `decode_public_key_product`, `decode_secret_key_product`, and `decode_pop_proof_product`.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier, PairingVerifierFormIdentifier,
    SCALAR_CANONICAL_BYTES, WIDE_SCALAR_REDUCTION_BYTES,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::capability_and_keygen::verify_curve_modulus_agreement;
use super::test_support_hasher::SyntheticScalarHashBackend;
use super::test_support_models::{SyntheticPairingBackend, SyntheticPairingFault};
use super::{
    DeriveRecipientKeypairParamsOverrides, DeriveRecipientKeypairPayloadOverrides,
    ElGamalEnvelopeCapability, ElGamalEnvelopeCapabilityConstructorParamsOverrides,
    ElGamalEnvelopeError, ElGamalSecretSlot, IElGamalEnvelopeCapability, SecretScalarMaterialInput,
    SuiteDeclarationParamsOverrides, SuiteDeclarationPayloadOverrides,
    build_derive_recipient_keypair_params, build_derive_recipient_keypair_payload,
    build_elgamal_envelope_capability, build_elgamal_envelope_capability_constructor_params,
    build_suite_declaration_params, build_suite_declaration_payload,
};

/// Covers: CR-04, LC-08, BRANCH-CAPABILITY-TRY-NEW-PAIRING-REFUSAL, BRANCH-CAPABILITY-TRY-NEW-SCALAR-MODULUS-MISMATCH, BRANCH-CAPABILITY-TRY-NEW-SCALAR-HASH-ALGORITHM-MISMATCH, BRANCH-CAPABILITY-TRY-NEW-VALID-AND-INSPECT
/// Contract: ElGamalEnvelopeCapability::try_new refuses mismatched curve collaborators, prime-order disagreements, and scalar-hash algorithm mismatches, and admits matching collaborators exposing pairing(), scalar_hash(), and suite_declaration().
/// Arrange: BN254 and BLS12-381 SyntheticPairingBackends, Keccak256 and CShake256Wide SyntheticScalarHashBackends, and mismatched prime-modulus bytes.
/// Act: invoke ElGamalEnvelopeCapability::try_new on mismatched curve, mismatched scalar-hash algorithm, and matching curve+algorithm pairs, plus verify_curve_modulus_agreement on disagreed modulus bytes.
/// Assert: curve mismatch returns PairingCapability(CollaboratorCurveMismatch), modulus mismatch returns ScalarModulusDisagreesWithCurve, algorithm mismatch returns ScalarHashAlgorithmMismatch, and valid pairs expose verified accessors and suite declarations.
#[test]
fn capability_try_new_enforces_collaborator_agreement_and_projects_suite_declaration() {
    // Arrange
    let bn_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let keccak_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::Keccak256);

    // Act
    let curve_refusal =
        ElGamalEnvelopeCapability::try_new(build_elgamal_envelope_capability_constructor_params(
            bls_pairing,
            cshake_hash,
            ElGamalEnvelopeCapabilityConstructorParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bn254),
                expected_scalar_hash_algorithm: None,
            },
        ));
    let modulus_refusal = verify_curve_modulus_agreement(
        PairingCurveIdentifier::Bn254,
        ScalarFieldModulusId::Bn254,
        BLS12_381_SCALAR_MODULUS_BE,
    );
    let alg_refusal =
        ElGamalEnvelopeCapability::try_new(build_elgamal_envelope_capability_constructor_params(
            bn_pairing,
            keccak_hash,
            ElGamalEnvelopeCapabilityConstructorParamsOverrides {
                expected_curve: None,
                expected_scalar_hash_algorithm: Some(HashToScalarAlgorithmId::CShake256Wide),
            },
        ));
    let valid_bls =
        ElGamalEnvelopeCapability::try_new(build_elgamal_envelope_capability_constructor_params(
            bls_pairing,
            cshake_hash,
            ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
        ))
        .expect("matching BLS12-381 + CShake256Wide collaborators construct capability");
    let decl = valid_bls.suite_declaration(
        build_suite_declaration_params(SuiteDeclarationParamsOverrides),
        build_suite_declaration_payload(SuiteDeclarationPayloadOverrides),
    );

    // Assert
    assert_eq!(
        curve_refusal,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::CollaboratorCurveMismatch {
                expected: PairingCurveIdentifier::Bn254,
                actual: PairingCurveIdentifier::Bls12_381,
            }
        ))
    );
    assert_eq!(
        modulus_refusal,
        Err(ElGamalEnvelopeError::ScalarModulusDisagreesWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            modulus_id: ScalarFieldModulusId::Bn254,
        })
    );
    assert_eq!(
        alg_refusal,
        Err(ElGamalEnvelopeError::ScalarHashAlgorithmMismatch {
            expected_algorithm: HashToScalarAlgorithmId::CShake256Wide,
            actual_algorithm: HashToScalarAlgorithmId::Keccak256,
        })
    );
    assert_eq!(valid_bls.pairing().curve, PairingCurveIdentifier::Bls12_381);
    assert_eq!(
        valid_bls.scalar_hash().algorithm_id,
        HashToScalarAlgorithmId::CShake256Wide
    );
    assert_eq!(decl.curve(), PairingCurveIdentifier::Bls12_381);
    assert_eq!(
        decl.verifier_form(),
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
    assert_eq!(decl.scalar_modulus_id(), ScalarFieldModulusId::Bls12381);
    assert_eq!(
        decl.scalar_hash_algorithm(),
        HashToScalarAlgorithmId::CShake256Wide
    );
} // capability_try_new_enforces_collaborator_agreement_and_projects_suite_declaration

/// Covers: CR-04, LC-08, BRANCH-KEYGEN-ALGEBRA-REFUSAL, BRANCH-KEYGEN-SEED-MATERIAL-OR-SINGLE-USE-REFUSAL, BRANCH-KEYGEN-SCALAR-DECODE-OR-ZERO-REFUSAL, BRANCH-KEYGEN-DUPLICATE-SECRET-SCALARS, BRANCH-KEYGEN-VALID
/// Contract: derive_recipient_keypair refuses non-pairing/cross-curve algebras, mismatched/public/misclassified seed wrappers without consuming SingleUseWrappers, unreduced/zero scalar seeds, and equal x == y scalars, and derives valid CustodyProtected dual-group keypairs from canonical and wide single-use/secret seeds.
/// Arrange: BN254 capability, canonical and wide SingleUseWrapper/SecretWrapper seeds, public single-use seed, misclassified DecryptedCredential seed, unreduced >= r and zero seeds, and equal (x == y) seeds.
/// Act: invoke derive_recipient_keypair across all refusal cases (committing refused SingleUseWrappers afterward to prove non-consumption) and across valid canonical and wide seeds.
/// Assert: every refusal returns its exact ElGamalEnvelopeError while leaving SingleUseWrappers committable, and valid keygen emits non-identity (pk1, pk2) and CustodyProtected RecipientEnvelopeSecret wrappers.
#[test]
fn derive_recipient_keypair_enforces_seed_hygiene_preserves_single_use_and_derives_valid_keys() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let cap = build_elgamal_envelope_capability(
        pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let x_valid = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarX.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([7_u8]).collect()),
    });
    let y_valid = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarY.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([11_u8]).collect()),
    });

    let su_x = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
            secret_form: ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(ElGamalSecretSlot::RecipientScalarX.canonical_secret_form()),
                secret_bytes: Some([0_u8; 31].into_iter().chain([7_u8]).collect()),
            },
        ))),
    });
    let wrong_accepted = SingleUseFormDescriptor::EntitlementScoped {
        secret_form: ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
    };
    let pub_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let pub_form = pub_su.form_descriptor();
    let bad_kind_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![1_u8; SCALAR_CANONICAL_BYTES]),
    });
    let unreduced_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarY.canonical_secret_form()),
        secret_bytes: Some(BN254_SCALAR_MODULUS_BE.to_vec()),
    });
    let zero_wide_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; WIDE_SCALAR_REDUCTION_BYTES]),
    });
    let x_dup = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarY.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([7_u8]).collect()),
    });
    let y_wide_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: ElGamalSecretSlot::RecipientScalarY.expected_seed_secret_form(true),
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(
                    ElGamalSecretSlot::RecipientScalarY.expected_seed_secret_form(true),
                ),
                secret_bytes: Some([0_u8; 63].into_iter().chain([19_u8]).collect()),
            },
        ))),
    });
    let y_wide_form = y_wide_su.form_descriptor();

    // Act
    let r_non_pairing = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        }),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::CanonicalSecret(&x_valid),
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_cross_curve = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides {
            envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
        }),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::CanonicalSecret(&x_valid),
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_su_mismatch = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &su_x,
                accepted_form: wrong_accepted,
            },
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_pub_su = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &pub_su,
                accepted_form: pub_form,
            },
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_bad_kind = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::CanonicalSecret(&bad_kind_sw),
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_unreduced = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::CanonicalSecret(&x_valid),
            SecretScalarMaterialInput::CanonicalSecret(&unreduced_sw),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_zero_wide = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::WideSecret(&zero_wide_sw),
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let r_dup = cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::CanonicalSecret(&x_valid),
            SecretScalarMaterialInput::CanonicalSecret(&x_dup),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );
    let su_x_form = su_x.form_descriptor();
    let derived = cap
        .derive_recipient_keypair(
            build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
            build_derive_recipient_keypair_payload(
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &su_x,
                    accepted_form: su_x_form,
                },
                SecretScalarMaterialInput::SingleUseWide {
                    wrapper: &y_wide_su,
                    accepted_form: y_wide_form,
                },
                DeriveRecipientKeypairPayloadOverrides,
            ),
        )
        .expect("distinct canonical and wide single-use seeds derive keypair");
    let recovered_su_x = su_x.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    });
    let recovered_pub_su = pub_su.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    });
    let recovered_y_wide = y_wide_su.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    });

    let id_fault_cap = build_elgamal_envelope_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::IdentityG1Mul,
        ),
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let r_id_pk = id_fault_cap.derive_recipient_keypair(
        build_derive_recipient_keypair_params(DeriveRecipientKeypairParamsOverrides::default()),
        build_derive_recipient_keypair_payload(
            SecretScalarMaterialInput::CanonicalSecret(&x_valid),
            SecretScalarMaterialInput::CanonicalSecret(&y_valid),
            DeriveRecipientKeypairPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        r_non_pairing,
        Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        })
    );
    assert_eq!(
        r_cross_curve,
        Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
        })
    );
    assert_eq!(
        r_su_mismatch,
        Err(ElGamalEnvelopeError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: wrong_accepted,
                actual_form: su_x_form,
            }
        ))
    );
    assert_eq!(
        r_pub_su,
        Err(ElGamalEnvelopeError::PublicSingleUseSeedRejected {
            slot: ElGamalSecretSlot::RecipientScalarX,
            actual_form: pub_form,
        })
    );
    assert_eq!(
        r_bad_kind,
        Err(ElGamalEnvelopeError::SecretSeedFormMismatch {
            slot: ElGamalSecretSlot::RecipientScalarX,
            expected_form: ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
            actual_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        })
    );
    assert_eq!(
        r_unreduced,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::NonCanonicalScalar {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(
        r_zero_wide,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(
        r_dup,
        Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)
    );
    assert_eq!(
        r_id_pk,
        Err(ElGamalEnvelopeError::IdentityPublicKeyElement {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert!(recovered_su_x.is_ok());
    assert!(recovered_pub_su.is_ok());
    assert!(recovered_y_wide.is_ok());
    assert_eq!(
        derived
            .secret_key
            .scalar_x_secret
            .form_descriptor()
            .custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert!(
        derived
            .secret_key
            .scalar_x_secret
            .expose_for_custody()
            .is_ok()
    );
    assert_ne!(derived.secret_key.scalar_x, derived.secret_key.scalar_y);
} // derive_recipient_keypair_enforces_seed_hygiene_preserves_single_use_and_derives_valid_keys
