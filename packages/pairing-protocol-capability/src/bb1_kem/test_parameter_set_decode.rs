//! Unit tests for `IBb1KemCapability::decode_parameter_set`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use pairing_capability::pairing_trait::{
    BN254_G1_EVM_BYTES, BN254_G2_EVM_BYTES, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
};
use protocol_products::credential_forms::{
    AlternativeDParameterSetMaterialViewOverrides,
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialForm, CredentialFormsError,
    IdentityScope, ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    ParameterSetView, build_alternative_d_parameter_set_material_view,
    build_boneh_boyen_bn254_parameter_set_material_view, build_parameter_set_product,
};

use super::test_collaborators::{TestCyclicPairingCapability, off_curve_evm_bytes};
use super::test_scalar_hasher::TestPolynomialScalarHasher;
use super::{
    Bb1DecodeParameterSetParamsOverrides, Bb1DecodeParameterSetPayloadOverrides,
    Bb1KemCapabilityConstructorParamsOverrides, Bb1KemError, Bb1PublicGeneratorsPayload,
    Bb1SetupParamsOverrides, Bb1SetupPayloadOverrides, IBb1KemCapability,
    build_bb1_decode_parameter_set_params, build_bb1_decode_parameter_set_payload,
    build_bb1_kem_capability, build_bb1_setup_params, build_bb1_setup_payload,
};

/// Covers: CR-08, BRANCH-DECODE-PARAM-SET-UNSUPPORTED-FORM, BRANCH-DECODE-PARAM-SET-CURVE-MISMATCH, BRANCH-DECODE-PARAM-SET-RECEIPT-REFUSAL
/// Contract: decode_parameter_set refuses pure-lattice forms ahead of receipt decoding, refuses cross-curve forms, and propagates ParameterSetProduct::decode_receipt refusals unchanged.
/// Arrange: BN254 capability, a BN254 ParameterSetProduct, and form requests for C12MpCat5Asset, C12MpCat3Asset, BonehBoyenBls12_381Asset, and mismatched BonehBoyenBn254Entitlement.
/// Act: invoke decode_parameter_set across all four mismatched or unsupported forms.
/// Assert: pure-lattice forms fail with UnsupportedCredentialForm, BLS12-381 form fails with CredentialFormCurveMismatch, and entitlement receipt mismatch propagates CredentialForms(ParameterSetFormMismatch).
#[test]
fn decode_parameter_set_refuses_unsupported_cross_curve_and_mismatched_receipt_forms() {
    // Arrange
    let cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let bn_param_set = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: None,
    });
    let refusal_cases = [
        (
            "pure-lattice C12MpCat5Asset refused",
            ParameterSetFormDescriptor::C12MpCat5Asset,
            Bb1KemError::UnsupportedCredentialForm {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "pure-lattice C12MpCat3Asset refused",
            ParameterSetFormDescriptor::C12MpCat3Asset,
            Bb1KemError::UnsupportedCredentialForm {
                credential_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "cross-curve BonehBoyenBls12_381Asset refused",
            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            Bb1KemError::CredentialFormCurveMismatch {
                expected_curve: PairingCurveIdentifier::Bn254,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            },
        ),
        (
            "mismatched BonehBoyenBn254Entitlement receipt refused",
            ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
            Bb1KemError::CredentialForms(CredentialFormsError::ParameterSetFormMismatch {
                expected_form: ParameterSetFormDescriptor::BonehBoyenBn254Entitlement,
                actual_form: ParameterSetFormDescriptor::BonehBoyenBn254Asset,
            }),
        ),
    ];

    // Act
    let outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(case_name, accepted_form, expected_err)| {
            let actual = cap.decode_parameter_set(
                build_bb1_decode_parameter_set_params(Bb1DecodeParameterSetParamsOverrides {
                    accepted_form: Some(accepted_form),
                }),
                build_bb1_decode_parameter_set_payload(
                    &bn_param_set,
                    Bb1DecodeParameterSetPayloadOverrides,
                ),
            );
            (case_name, actual, expected_err)
        })
        .collect();

    // Assert
    for (case_name, actual, expected_err) in outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
} // decode_parameter_set_refuses_unsupported_cross_curve_and_mismatched_receipt_forms

/// Covers: CR-08, BRANCH-DECODE-PARAM-SET-POINT-DECODE-REFUSAL, BRANCH-DECODE-PARAM-SET-GENERATOR-MISMATCH, BRANCH-DECODE-PARAM-SET-VALID
/// Contract: decode_parameter_set rejects off-curve public points and non-canonical g1/g2 generators, and decodes valid standalone BonehBoyen and AlternativeDDualEntitlement parameter sets.
/// Arrange: valid BN254 and BLS12-381 setup outputs alongside off-curve u0, wrong-g1, and wrong-g2 BN254 parameter sets and a valid AlternativeDDualEntitlement BLS12-381 parameter set.
/// Act: invoke decode_parameter_set on off-curve, wrong-g1, wrong-g2, valid BN254, and valid AlternativeDDualEntitlement parameter sets.
/// Assert: off-curve u0 fails with PairingCapability(PointNotOnCurve), wrong generators fail with ParameterSetGeneratorMismatch(G1/G2), and valid parameter sets return matching Bb1DecodedParameterSet values.
#[test]
fn decode_parameter_set_validates_subgroup_points_and_canonical_generators() {
    // Arrange
    let bn_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let bls_cap = build_bb1_kem_capability(
        TestCyclicPairingCapability::healthy_bls12_381(),
        TestPolynomialScalarHasher::healthy_cshake(),
        Bb1KemCapabilityConstructorParamsOverrides::default(),
    );
    let coin_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x07; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u0 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x0B; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x0D; SCALAR_CANONICAL_BYTES]),
    });
    let bn_setup = bn_cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &coin_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("valid BN254 setup succeeds");
    let g1_arr: [u8; BN254_G1_EVM_BYTES] = bn_setup.g1_evm_bytes.clone().try_into().expect("64B");
    let u0_arr: [u8; BN254_G1_EVM_BYTES] = bn_setup.u0_evm_bytes.clone().try_into().expect("64B");
    let u1_arr: [u8; BN254_G1_EVM_BYTES] = bn_setup.u1_evm_bytes.clone().try_into().expect("64B");
    let g2_arr: [u8; BN254_G2_EVM_BYTES] = bn_setup.g2_evm_bytes.clone().try_into().expect("128B");
    let hpub_arr: [u8; BN254_G2_EVM_BYTES] =
        bn_setup.hpub_evm_bytes.clone().try_into().expect("128B");
    let bad_g1_bytes: [u8; BN254_G1_EVM_BYTES] =
        off_curve_evm_bytes(PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G1)
            .try_into()
            .expect("64B");

    let off_curve_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(g1_arr),
                    u0: Some(bad_g1_bytes),
                    u1: Some(u1_arr),
                    g2: Some(g2_arr),
                    hpub: Some(hpub_arr),
                    ..Default::default()
                },
            ),
        )),
    });
    let wrong_g1_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(u0_arr),
                    u0: Some(u0_arr),
                    u1: Some(u1_arr),
                    g2: Some(g2_arr),
                    hpub: Some(hpub_arr),
                    ..Default::default()
                },
            ),
        )),
    });
    let wrong_g2_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(g1_arr),
                    u0: Some(u0_arr),
                    u1: Some(u1_arr),
                    g2: Some(hpub_arr),
                    hpub: Some(hpub_arr),
                    ..Default::default()
                },
            ),
        )),
    });
    let valid_bn_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(g1_arr),
                    u0: Some(u0_arr),
                    u1: Some(u1_arr),
                    g2: Some(g2_arr),
                    hpub: Some(hpub_arr),
                    ..Default::default()
                },
            ),
        )),
    });

    let bls_setup = bls_cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides {
                credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            }),
            build_bb1_setup_payload(
                &coin_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("valid Alternative D BLS12-381 setup succeeds");
    let valid_alt_d_ps =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            view: Some(ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        g1: Some(
                            bls_setup
                                .g1_evm_bytes
                                .try_into()
                                .expect("128B BLS12-381 G1"),
                        ),
                        u0: Some(
                            bls_setup
                                .u0_evm_bytes
                                .try_into()
                                .expect("128B BLS12-381 G1"),
                        ),
                        u1: Some(
                            bls_setup
                                .u1_evm_bytes
                                .try_into()
                                .expect("128B BLS12-381 G1"),
                        ),
                        g2: Some(
                            bls_setup
                                .g2_evm_bytes
                                .try_into()
                                .expect("256B BLS12-381 G2"),
                        ),
                        hpub: Some(
                            bls_setup
                                .hpub_evm_bytes
                                .try_into()
                                .expect("256B BLS12-381 G2"),
                        ),
                        ..Default::default()
                    },
                ),
            )),
        });

    // Act
    let point_and_generator_refusals = [
        (
            "off-curve u0 refused",
            &off_curve_ps,
            Bb1KemError::PairingCapability(PairingCapabilityError::PointNotOnCurve {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            }),
        ),
        (
            "non-canonical g1 refused",
            &wrong_g1_ps,
            Bb1KemError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G1,
            },
        ),
        (
            "non-canonical g2 refused",
            &wrong_g2_ps,
            Bb1KemError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G2,
            },
        ),
    ];
    let refusal_outcomes: Vec<_> = point_and_generator_refusals
        .into_iter()
        .map(|(case_name, ps, expected_err)| {
            let actual = bn_cap.decode_parameter_set(
                build_bb1_decode_parameter_set_params(
                    Bb1DecodeParameterSetParamsOverrides::default(),
                ),
                build_bb1_decode_parameter_set_payload(ps, Bb1DecodeParameterSetPayloadOverrides),
            );
            (case_name, actual, expected_err)
        })
        .collect();
    let decoded_bn = bn_cap
        .decode_parameter_set(
            build_bb1_decode_parameter_set_params(Bb1DecodeParameterSetParamsOverrides::default()),
            build_bb1_decode_parameter_set_payload(
                &valid_bn_ps,
                Bb1DecodeParameterSetPayloadOverrides,
            ),
        )
        .expect("valid BN254 parameter set decodes");
    let decoded_alt_d = bls_cap
        .decode_parameter_set(
            build_bb1_decode_parameter_set_params(Bb1DecodeParameterSetParamsOverrides {
                accepted_form: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            }),
            build_bb1_decode_parameter_set_payload(
                &valid_alt_d_ps,
                Bb1DecodeParameterSetPayloadOverrides,
            ),
        )
        .expect("valid AlternativeDDualEntitlement parameter set decodes");

    // Assert
    for (case_name, actual, expected_err) in refusal_outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert_eq!(
        decoded_bn.credential_form,
        CredentialForm::BonehBoyenBn254Asset
    );
    assert_eq!(decoded_bn.hpub, bn_setup.hpub);
    assert_eq!(
        decoded_alt_d.credential_form,
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(decoded_alt_d.identity_scope, IdentityScope::Entitlement);
    assert_eq!(decoded_alt_d.curve, PairingCurveIdentifier::Bls12_381);
} // decode_parameter_set_validates_subgroup_points_and_canonical_generators
