//! Unit tests for [`super`] public parameter/capsule bundles, zeroize-on-drop secret credential/witness/key value
//! objects, diagnostic redaction, `Drop` zeroization, and constant-time equality.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsError, CapsuleFormDescriptor,
    EncapsulatedKeyFormDescriptor, MIN_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_U_BYTES,
};
use protocol_products::credential_forms::{
    CredentialForm, MIN_C12_MP_MATRIX_A_BYTES, WitnessOrigin,
};
use subtle::ConstantTimeEq;

use crate::mp12_trapdoor::{
    Mp12HintColumnKind, Mp12PlantedBezoutHintBundleConstructorParamsOverrides,
    build_mp12_planted_bezout_hint_bundle,
};
use crate::ntt_ring::{
    CyclotomicDegree, LatticeRingError, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_prime_ring_descriptor, build_ring_polynomial, build_signed_polynomial,
};

use super::test::scrubbed_secret_drop_count;
use super::{
    C12_MP_PP_BINDING_DIGEST_BYTES, C12MpCapsule, C12MpCapsuleConstructorParamsOverrides,
    C12MpComponentKind, C12MpCredential, C12MpCredentialConstructorParamsOverrides,
    C12MpEncapsulatedKey, C12MpEncapsulatedKeyConstructorParamsOverrides, C12MpEvaluatedInvariants,
    C12MpIssuanceSecret, C12MpIssuanceSecretConstructorParamsOverrides, C12MpKemError,
    C12MpMintWitness, C12MpMintWitnessConstructorParamsOverrides,
    C12MpMintWitnessFromCredentialParamsOverrides, C12MpPresetProfile, C12MpPublicHint,
    C12MpPublicParameters, C12MpPublicParametersConstructorParamsOverrides,
    C12MpReconstructedCredential, C12MpReconstructedCredentialConstructorParamsOverrides,
    C12MpTransferWitness, C12MpTransferWitnessConstructorParamsOverrides,
    PackedC12MpCapsuleOverrides, PackedC12MpPublicParametersOverrides, build_c12_mp_capsule,
    build_c12_mp_capsule_constructor_params, build_c12_mp_credential,
    build_c12_mp_credential_constructor_params, build_c12_mp_encapsulated_key,
    build_c12_mp_encapsulated_key_constructor_params, build_c12_mp_issuance_secret,
    build_c12_mp_issuance_secret_constructor_params, build_c12_mp_mint_witness,
    build_c12_mp_mint_witness_constructor_params, build_c12_mp_public_parameters,
    build_c12_mp_public_parameters_constructor_params, build_c12_mp_reconstructed_credential,
    build_c12_mp_reconstructed_credential_constructor_params, build_c12_mp_transfer_witness,
    build_c12_mp_transfer_witness_constructor_params, build_packed_c12_mp_capsule,
    build_packed_c12_mp_public_parameters,
};

/// Covers: CR-08, E93, E94, BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID, BRANCH-PUBLIC-PARAMS-AND-CAPSULE-VALID
/// Contract: C12MpPublicParameters::try_new and C12MpCapsule::try_new admit aligned non-zero bundles (computing a 64-byte SHAKE256 pp_binding_digest) and reject mismatched descriptors, hint kinds, polynomial counts, rings, or zero/out-of-bounds byte slices.
/// Arrange: valid built public-parameter and capsule params plus targeted overrides breaking hint kind, syndrome length, zero packed matrix_a, capsule c_a count, wrong ring, and short c_u_bytes.
/// Act: invoke C12MpPublicParameters::try_new and C12MpCapsule::try_new across valid and invalid arrangements.
/// Assert: valid bundles succeed with non-zero 64-byte digest, CapsuleFormDescriptor::C12MpCat3Asset, and c_a_bytes within product bounds, and each invalid case returns its exact typed C12MpKemError.
#[test]
fn public_parameters_and_capsule_constructors_enforce_structural_and_byte_bounds() {
    // Arrange
    let valid_pp_params = build_c12_mp_public_parameters_constructor_params(
        C12MpPublicParametersConstructorParamsOverrides::default(),
    );
    let valid_cap_params =
        build_c12_mp_capsule_constructor_params(C12MpCapsuleConstructorParamsOverrides::default());
    let sample_pp =
        build_c12_mp_public_parameters(C12MpPublicParametersConstructorParamsOverrides::default());
    let sample_cap = build_c12_mp_capsule(C12MpCapsuleConstructorParamsOverrides::default());
    let bezout_desc = C12MpPresetProfile::Cat3NttPlantedBezoutZeroError
        .to_parameter_descriptor()
        .expect("E94 Cat3 preset valid");
    let bezout_bundle = build_mp12_planted_bezout_hint_bundle(
        Mp12PlantedBezoutHintBundleConstructorParamsOverrides {
            descriptor: Some(bezout_desc.gadget_descriptor().clone()),
            ..Mp12PlantedBezoutHintBundleConstructorParamsOverrides::default()
        },
    );
    let zero_matrix_bytes = vec![
        0_u8;
        sample_pp
            .packed_components()
            .matrix_a_bytes
            .len()
            .max(MIN_C12_MP_MATRIX_A_BYTES)
    ];
    let pp_refusal_cases = [
        (
            "BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID: public_parameters wrong_hint_kind",
            build_c12_mp_public_parameters_constructor_params(
                C12MpPublicParametersConstructorParamsOverrides {
                    public_hint: Some(C12MpPublicHint::PlantedBezout(bezout_bundle)),
                    ..C12MpPublicParametersConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::HintKindMismatch {
                expected_kind: Mp12HintColumnKind::ErasedRzLinearHint,
                actual_kind: Mp12HintColumnKind::PlantedBezoutHint,
            },
        ),
        (
            "BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID: public_parameters short_syndrome_u",
            build_c12_mp_public_parameters_constructor_params(
                C12MpPublicParametersConstructorParamsOverrides {
                    target_syndrome_u: Some(vec![sample_pp.target_syndrome_u()[0].clone()]),
                    ..C12MpPublicParametersConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::TargetSyndromeU,
                expected_count: sample_pp.descriptor().gadget_descriptor().module_rank(),
                actual_count: 1,
            },
        ),
        (
            "BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID: public_parameters zero_matrix_a",
            build_c12_mp_public_parameters_constructor_params(
                C12MpPublicParametersConstructorParamsOverrides {
                    packed_components: Some(build_packed_c12_mp_public_parameters(
                        PackedC12MpPublicParametersOverrides {
                            matrix_a_bytes: Some(zero_matrix_bytes),
                            ..PackedC12MpPublicParametersOverrides::default()
                        },
                    )),
                    ..C12MpPublicParametersConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::MatrixA,
            },
        ),
    ];
    let other_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(bezout_desc.gadget_descriptor().ring().modulus()),
    });
    let wrong_cu = build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
        ring: Some(other_ring.clone()),
        coefficients: Some(vec![1_u64; 256]),
    });
    let expected_cu_bytes = sample_cap
        .descriptor()
        .capsule_compression()
        .packed_c_u_byte_length();
    let cap_refusal_cases = [
        (
            "BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID: capsule short_c_a",
            build_c12_mp_capsule_constructor_params(C12MpCapsuleConstructorParamsOverrides {
                c_a: Some(vec![sample_cap.c_a()[0].clone()]),
                ..C12MpCapsuleConstructorParamsOverrides::default()
            }),
            C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::CapsuleCA,
                expected_count: sample_cap
                    .descriptor()
                    .gadget_descriptor()
                    .extended_columns(),
                actual_count: 1,
            },
        ),
        (
            "BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID: capsule wrong_ring_c_u",
            build_c12_mp_capsule_constructor_params(C12MpCapsuleConstructorParamsOverrides {
                c_u: Some(wrong_cu),
                ..C12MpCapsuleConstructorParamsOverrides::default()
            }),
            C12MpKemError::LatticeRing(LatticeRingError::RingDescriptorMismatch {
                expected_degree: CyclotomicDegree::Primary256,
                expected_modulus: sample_cap.descriptor().gadget_descriptor().ring().modulus(),
                actual_degree: CyclotomicDegree::Primary256,
                actual_modulus: other_ring.modulus(),
            }),
        ),
        (
            "BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID: capsule short_c_u_bytes",
            build_c12_mp_capsule_constructor_params(C12MpCapsuleConstructorParamsOverrides {
                packed_components: Some(build_packed_c12_mp_capsule(PackedC12MpCapsuleOverrides {
                    c_u_bytes: Some(vec![1_u8; MIN_C12_MP_CAPSULE_C_U_BYTES - 1]),
                    ..PackedC12MpCapsuleOverrides::default()
                })),
                ..C12MpCapsuleConstructorParamsOverrides::default()
            }),
            C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::CapsuleCU,
                min_bytes: expected_cu_bytes,
                max_bytes: expected_cu_bytes,
                actual_bytes: MIN_C12_MP_CAPSULE_C_U_BYTES - 1,
            },
        ),
    ];

    // Act
    let valid_pp =
        C12MpPublicParameters::try_new(valid_pp_params).expect("valid public parameters succeed");
    let valid_cap = C12MpCapsule::try_new(valid_cap_params).expect("valid capsule succeeds");
    let pp_refusal_outcomes = pp_refusal_cases.map(|(case_name, params, expected)| {
        (case_name, C12MpPublicParameters::try_new(params), expected)
    });
    let cap_refusal_outcomes = cap_refusal_cases
        .map(|(case_name, params, expected)| (case_name, C12MpCapsule::try_new(params), expected));

    // Assert
    assert_eq!(
        valid_pp.pp_binding_digest().len(),
        C12_MP_PP_BINDING_DIGEST_BYTES
    );
    assert!(valid_pp.pp_binding_digest().iter().any(|&b| b != 0));
    assert_eq!(
        valid_cap.capsule_form(),
        CapsuleFormDescriptor::C12MpCat3Asset
    );
    assert!(valid_cap.c_a_bytes().len() >= MIN_C12_MP_CAPSULE_C_A_BYTES);
    for (case_name, actual, expected) in pp_refusal_outcomes {
        assert_eq!(actual, Err(expected), "{case_name}");
    }
    for (case_name, actual, expected) in cap_refusal_outcomes {
        assert_eq!(actual, Err(expected), "{case_name}");
    }
} // public_parameters_and_capsule_constructors_enforce_structural_and_byte_bounds

/// Covers: CD-08, CR-08, BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID, BRANCH-SECRET-VALUE-CONSTRUCTORS-AND-SINGLE-USE-KEY-VALID
/// Contract: secret constructors admit valid issuance secrets, compact/reconstructed credentials, mint/transfer witnesses, and 64-byte DerivedKeyMaterial keys (transitioning into scoped SingleUseWrapper) while zeroizing and refusing mismatched, wrong-degree, zero, or over-bound inputs.
/// Arrange: built secret value objects plus mismatched Cat5 descriptor, Subring128 SignedPolynomial, all-zero e_rest/coset_r/key, over-bound coset_r, and wrong-kind key SecretWrapper.
/// Act: invoke try_new across all secret value types and into_single_use_wrapper on C12MpEncapsulatedKey.
/// Assert: valid instances expose expected metadata and scoped SingleUseWrapper, and every invalid call returns its exact typed C12MpKemError.
#[test]
fn secret_value_constructors_and_single_use_key_transition_enforce_custody_invariants() {
    // Arrange
    let iss =
        build_c12_mp_issuance_secret(C12MpIssuanceSecretConstructorParamsOverrides::default());
    let cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides::default());
    let recon = build_c12_mp_reconstructed_credential(
        C12MpReconstructedCredentialConstructorParamsOverrides::default(),
    );
    let mw = build_c12_mp_mint_witness(C12MpMintWitnessFromCredentialParamsOverrides::default());
    let tw =
        build_c12_mp_transfer_witness(C12MpTransferWitnessConstructorParamsOverrides::default());
    let key =
        build_c12_mp_encapsulated_key(C12MpEncapsulatedKeyConstructorParamsOverrides::default());

    let cat5_desc = C12MpPresetProfile::Cat5SubgaussianFo
        .to_parameter_descriptor()
        .expect("Cat5 preset valid");
    let valid_mw_params = build_c12_mp_mint_witness_constructor_params(
        C12MpMintWitnessConstructorParamsOverrides::default(),
    );
    let bad_iss = build_c12_mp_issuance_secret_constructor_params(
        C12MpIssuanceSecretConstructorParamsOverrides {
            descriptor: Some(cat5_desc.clone()),
            trapdoor: Some(iss.trapdoor().clone()),
        },
    );
    let sub128_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        coefficients: Some(vec![1_i64; 128]),
    });
    let mut wrong_deg_erest = cred.e_rest().to_vec();
    wrong_deg_erest[0] = sub128_poly;
    let zero_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![0_i64; 256]),
    });
    let cred_refusal_cases = [
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: credential short_e_rest",
            build_c12_mp_credential_constructor_params(C12MpCredentialConstructorParamsOverrides {
                e_rest: Some(vec![cred.e_rest()[0].clone()]),
                ..C12MpCredentialConstructorParamsOverrides::default()
            }),
            C12MpKemError::PolynomialCountMismatch {
                component: C12MpComponentKind::CredentialERest,
                expected_count: cred.e_rest().len(),
                actual_count: 1,
            },
        ),
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: credential subring128_degree",
            build_c12_mp_credential_constructor_params(C12MpCredentialConstructorParamsOverrides {
                e_rest: Some(wrong_deg_erest),
                ..C12MpCredentialConstructorParamsOverrides::default()
            }),
            C12MpKemError::Primary256DegreeRequired {
                actual_degree: CyclotomicDegree::Subring128,
            },
        ),
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: credential zero_e_rest",
            build_c12_mp_credential_constructor_params(C12MpCredentialConstructorParamsOverrides {
                e_rest: Some(vec![zero_poly.clone(); cred.e_rest().len()]),
                ..C12MpCredentialConstructorParamsOverrides::default()
            }),
            C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CredentialERest,
            },
        ),
    ];
    let bad_mw =
        build_c12_mp_mint_witness_constructor_params(C12MpMintWitnessConstructorParamsOverrides {
            descriptor: Some(cat5_desc),
            credential: Some(cred.clone()),
        });
    let over_r_val = i64::try_from(
        tw.descriptor()
            .invariant_bounds()
            .max_coset_r_linf()
            .saturating_add(1),
    )
    .expect("over-bound r fits in i64");
    let over_r_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![over_r_val; 256]),
    });
    let tw_refusal_cases = [
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: transfer_witness zero_coset_r",
            build_c12_mp_transfer_witness_constructor_params(
                C12MpTransferWitnessConstructorParamsOverrides {
                    coset_perturbation_r: Some(zero_poly),
                    ..C12MpTransferWitnessConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CosetPerturbationR,
            },
        ),
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: transfer_witness over_bound_coset_r",
            build_c12_mp_transfer_witness_constructor_params(
                C12MpTransferWitnessConstructorParamsOverrides {
                    coset_perturbation_r: Some(over_r_poly),
                    ..C12MpTransferWitnessConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::CredentialNormBoundExceeded {
                max_linf: tw.descriptor().invariant_bounds().max_coset_r_linf(),
                max_l2_squared: 0,
            },
        ),
    ];
    let wrong_kind_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x11_u8; C12_MP_ENCAPSULATED_KEY_BYTES]),
    });
    let zero_key_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; C12_MP_ENCAPSULATED_KEY_BYTES]),
    });
    let key_refusal_cases = [
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: encapsulated_key wrong_material_kind",
            build_c12_mp_encapsulated_key_constructor_params(
                C12MpEncapsulatedKeyConstructorParamsOverrides {
                    key_material: Some(wrong_kind_sw),
                    ..C12MpEncapsulatedKeyConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::CapsuleAndKeyForms(
                CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
                    expected_kind: SecretMaterialKind::DerivedKeyMaterial,
                    actual_kind: SecretMaterialKind::WrappingKey,
                },
            ),
        ),
        (
            "BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID: encapsulated_key zero_bytes",
            build_c12_mp_encapsulated_key_constructor_params(
                C12MpEncapsulatedKeyConstructorParamsOverrides {
                    key_material: Some(zero_key_sw),
                    ..C12MpEncapsulatedKeyConstructorParamsOverrides::default()
                },
            ),
            C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::EncapsulatedKey,
            },
        ),
    ];
    let bad_recon = build_c12_mp_reconstructed_credential_constructor_params(
        C12MpReconstructedCredentialConstructorParamsOverrides {
            full_e: Some(vec![cred.e_rest()[0].clone()]),
            ..C12MpReconstructedCredentialConstructorParamsOverrides::default()
        },
    );

    // Act
    let valid_mw_boundary = C12MpMintWitness::try_new(valid_mw_params)
        .expect("aligned mint witness boundary constructor valid");
    let su_key = key
        .clone()
        .into_single_use_wrapper()
        .expect("single-use key transition valid");
    let raw_sw = key.clone().into_secret_wrapper();
    let res_bad_iss = C12MpIssuanceSecret::try_new(bad_iss);
    let cred_refusal_outcomes = cred_refusal_cases.map(|(case_name, params, expected)| {
        (case_name, C12MpCredential::try_new(params), expected)
    });
    let res_bad_recon = C12MpReconstructedCredential::try_new(bad_recon);
    let res_bad_mw = C12MpMintWitness::try_new(bad_mw);
    let tw_refusal_outcomes = tw_refusal_cases.map(|(case_name, params, expected)| {
        (case_name, C12MpTransferWitness::try_new(params), expected)
    });
    let key_refusal_outcomes = key_refusal_cases.map(|(case_name, params, expected)| {
        (case_name, C12MpEncapsulatedKey::try_new(params), expected)
    });

    // Assert
    assert_eq!(mw, valid_mw_boundary);
    assert_eq!(mw.origin(), WitnessOrigin::MintIssuance);
    assert_eq!(tw.origin(), WitnessOrigin::TransferReissue);
    assert_eq!(
        recon.full_e().len(),
        recon.descriptor().gadget_descriptor().extended_columns()
    );
    assert_eq!(
        key.form_descriptor(),
        EncapsulatedKeyFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(
        su_key.form_descriptor(),
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
            },
        }
    );
    assert_eq!(
        raw_sw.form_descriptor().declared_byte_length(),
        C12_MP_ENCAPSULATED_KEY_BYTES
    );
    assert_eq!(res_bad_iss, Err(C12MpKemError::ParameterDescriptorMismatch));
    for (case_name, actual, expected) in cred_refusal_outcomes {
        assert_eq!(actual, Err(expected), "{case_name}");
    }
    assert_eq!(
        res_bad_recon,
        Err(C12MpKemError::PolynomialCountMismatch {
            component: C12MpComponentKind::CredentialERest,
            expected_count: recon.full_e().len(),
            actual_count: 1,
        })
    );
    assert_eq!(res_bad_mw, Err(C12MpKemError::ParameterDescriptorMismatch));
    for (case_name, actual, expected) in tw_refusal_outcomes {
        assert_eq!(actual, Err(expected), "{case_name}");
    }
    for (case_name, actual, expected) in key_refusal_outcomes {
        assert_eq!(actual, Err(expected), "{case_name}");
    }
} // secret_value_constructors_and_single_use_key_transition_enforce_custody_invariants

/// Covers: CR-08, BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ
/// Contract: Debug and Display on all 7 secret containers emit only non-secret form/origin/arity metadata, Drop scrubs private polynomial and invariant buffers, and test-support ConstantTimeEq compares metadata and secret contents in constant time.
/// Arrange: secret issuance secret, credential, evaluated invariants, reconstructed credential, mint witness, transfer witness, and encapsulated key carrying sentinel values 777_777 and ASCII "TOP_SECRET_C12_KEY_MATERIAL_64B!!TOP_SECRET_C12_KEY_MATERIAL_64!".
/// Act: format each container with Debug and Display, compare equal and modified clones via ct_eq and PartialEq, and drop them while observing scrubbed drop counter.
/// Assert: formatted text contains CredentialForm/WitnessOrigin/EncapsulatedKeyFormDescriptor metadata and omits "777777" and "TOP_SECRET", ct_eq and PartialEq distinguish single-coefficient/byte differences, and scrubbed drop counter increments on drop.
#[test]
fn secret_containers_redact_diagnostics_zeroize_on_drop_and_compare_in_constant_time() {
    // Arrange
    let sentinel_poly = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        coefficients: Some(vec![777_777_i64; 256]),
    });
    let base_cred = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides::default());
    let mut custom_erest = base_cred.e_rest().to_vec();
    custom_erest[0] = sentinel_poly.clone();
    let cred_a = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides {
        e_rest: Some(custom_erest),
        ..C12MpCredentialConstructorParamsOverrides::default()
    });
    let cred_b = build_c12_mp_credential(C12MpCredentialConstructorParamsOverrides::default());
    let inv_a = C12MpEvaluatedInvariants::PlantedBezout {
        w_perp: vec![sentinel_poly; cred_a.descriptor().gadget_descriptor().extended_columns()],
        w_perp_l2_squared: 777_777,
    };
    let recon = build_c12_mp_reconstructed_credential(
        C12MpReconstructedCredentialConstructorParamsOverrides::default(),
    );
    let iss =
        build_c12_mp_issuance_secret(C12MpIssuanceSecretConstructorParamsOverrides::default());
    let mw = build_c12_mp_mint_witness(C12MpMintWitnessFromCredentialParamsOverrides {
        credential: Some(cred_a.clone()),
    });
    let tw = build_c12_mp_transfer_witness(C12MpTransferWitnessConstructorParamsOverrides {
        credential: Some(cred_a.clone()),
        ..C12MpTransferWitnessConstructorParamsOverrides::default()
    });
    let ascii_secret = b"TOP_SECRET_C12_KEY_MATERIAL_64B!!TOP_SECRET_C12_KEY_MATERIAL_64!".to_vec();
    let key_a = build_c12_mp_encapsulated_key(C12MpEncapsulatedKeyConstructorParamsOverrides {
        key_material: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
                }),
                secret_bytes: Some(ascii_secret),
            },
        )),
        ..C12MpEncapsulatedKeyConstructorParamsOverrides::default()
    });
    let key_b =
        build_c12_mp_encapsulated_key(C12MpEncapsulatedKeyConstructorParamsOverrides::default());

    // Act
    let rendered = [
        format!("{iss:?} {iss}"),
        format!("{cred_a:?} {cred_a}"),
        format!("{inv_a:?} {inv_a}"),
        format!("{recon:?} {recon}"),
        format!("{mw:?} {mw}"),
        format!("{tw:?} {tw}"),
        format!("{key_a:?} {key_a}"),
    ];
    let cred_same = bool::from(cred_a.ct_eq(&cred_a.clone())) && cred_a == cred_a.clone();
    let cred_diff = bool::from(cred_a.ct_eq(&cred_b)) || cred_a == cred_b;
    let key_same = bool::from(key_a.ct_eq(&key_a.clone())) && key_a == key_a.clone();
    let key_diff = bool::from(key_a.ct_eq(&key_b)) || key_a == key_b;
    let drops_before = scrubbed_secret_drop_count();
    drop(cred_a);
    drop(inv_a);
    drop(recon);
    drop(mw);
    drop(tw);
    let drops_after = scrubbed_secret_drop_count();

    // Assert
    for text in &rendered {
        assert!(!text.contains("777777"));
        assert!(!text.contains("TOP_SECRET"));
    }
    assert!(rendered[0].contains(CredentialForm::C12MpCat3Asset.name()));
    assert!(rendered[4].contains(WitnessOrigin::MintIssuance.name()));
    assert!(rendered[5].contains(WitnessOrigin::TransferReissue.name()));
    assert!(rendered[6].contains(EncapsulatedKeyFormDescriptor::C12MpCat3Asset.name()));
    assert!(cred_same && !cred_diff);
    assert!(key_same && !key_diff);
    assert!(drops_after > drops_before);
} // secret_containers_redact_diagnostics_zeroize_on_drop_and_compare_in_constant_time
