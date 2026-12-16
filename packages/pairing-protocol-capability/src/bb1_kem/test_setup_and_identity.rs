//! Unit tests for `IBb1KemCapability::setup` and `seal_issuance_secret`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier, SCALAR_CANONICAL_BYTES,
    WIDE_SCALAR_REDUCTION_BYTES,
};
use protocol_products::credential_forms::{
    BonehBoyenBn254ParameterSetMaterialViewOverrides, CredentialForm, IssuanceSecretFormDescriptor,
    IssuanceSecretProductReceiptParamsOverrides, IssuanceSecretView, ParameterSetFormDescriptor,
    ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    build_boneh_boyen_bn254_parameter_set_material_view,
    build_issuance_secret_product_receipt_params, build_parameter_set_product,
};

use super::test_collaborators::{TestCyclicPairingCapability, off_curve_evm_bytes};
use super::test_scalar_hasher::TestPolynomialScalarHasher;
use super::{
    Bb1CoinRole, Bb1KemCapabilityConstructorParamsOverrides, Bb1KemError,
    Bb1PublicGeneratorsPayload, Bb1SealIssuanceSecretParamsOverrides,
    Bb1SealIssuanceSecretPayloadOverrides, Bb1SetupParamsOverrides, Bb1SetupPayloadOverrides,
    IBb1KemCapability, build_bb1_kem_capability, build_bb1_seal_issuance_secret_params,
    build_bb1_seal_issuance_secret_payload, build_bb1_setup_params, build_bb1_setup_payload,
};

/// Covers: CR-08, BRANCH-SETUP-FORM-OR-CURVE-REFUSAL, BRANCH-SETUP-COIN-LENGTH-OR-SCALAR-REFUSAL, BRANCH-SETUP-PRECOMPUTED-POINT-REFUSAL, BRANCH-SETUP-VALID, BRANCH-SEAL-ISSUANCE-SECRET-STANDALONE-FORM-OR-PARAM-SET-REFUSAL, BRANCH-SEAL-ISSUANCE-SECRET-MATERIAL-OR-SCALAR-REFUSAL, BRANCH-SEAL-ISSUANCE-SECRET-PUBLIC-KEY-MISMATCH, BRANCH-SEAL-ISSUANCE-SECRET-VALID
/// Contract: setup enforces form/curve, coin-width/non-zero, and precomputed-point guards and derives public parameters + CustodyProtected alpha; seal_issuance_secret restricts sealing to standalone BonehBoyen forms matching g2^alpha == hpub.
/// Arrange: BN254 and BLS12-381 capabilities, 16-byte/0-byte/32-byte/64-byte coins, off-curve precomputed u0, wrong-form/wrong-alpha wrappers, and matching parameter sets.
/// Act: invoke setup across refusal and valid branches and invoke seal_issuance_secret across Alternative D refusal, wrong-secret-form refusal, public-key mismatch, and valid sealing.
/// Assert: every refusal returns its exact Bb1KemError variant and valid setup + seal_issuance_secret round-trip master_scalar_alpha through IssuanceSecretProduct::decode_receipt.
#[test]
fn setup_and_seal_issuance_secret_enforce_all_coin_point_form_and_public_key_guards() {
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
    let short_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x11; 16]),
    });
    let zero_coin = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x00; SCALAR_CANONICAL_BYTES]),
    });
    let wide_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(vec![0x13; WIDE_SCALAR_REDUCTION_BYTES]),
    });
    let coin_u0 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x15; SCALAR_CANONICAL_BYTES]),
    });
    let coin_u1 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(vec![0x17; WIDE_SCALAR_REDUCTION_BYTES]),
    });
    let bad_precomputed =
        off_curve_evm_bytes(PairingCurveIdentifier::Bn254, PairingGroupIdentifier::G1);

    // Act
    let valid_coins_setup = bn_cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &wide_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &coin_u0,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("64B/32B coin setup succeeds");
    let coin_generators = Bb1PublicGeneratorsPayload::FromSecretCoins {
        u0_coin: &coin_u0,
        u1_coin: &coin_u1,
    };
    let setup_refusal_cases = [
        (
            "pure-lattice setup form refused",
            build_bb1_setup_params(Bb1SetupParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
            }),
            build_bb1_setup_payload(&wide_alpha, coin_generators, Bb1SetupPayloadOverrides),
            Bb1KemError::UnsupportedCredentialForm {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "cross-curve setup form refused",
            build_bb1_setup_params(Bb1SetupParamsOverrides {
                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            }),
            build_bb1_setup_payload(&wide_alpha, coin_generators, Bb1SetupPayloadOverrides),
            Bb1KemError::CredentialFormCurveMismatch {
                expected_curve: PairingCurveIdentifier::Bn254,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            },
        ),
        (
            "16B coin width refused",
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(&short_coin, coin_generators, Bb1SetupPayloadOverrides),
            Bb1KemError::InvalidSecretCoinByteLength {
                role: Bb1CoinRole::MasterScalarAlpha,
                actual_bytes: 16,
            },
        ),
        (
            "zero u0 coin refused",
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &wide_alpha,
                Bb1PublicGeneratorsPayload::FromSecretCoins {
                    u0_coin: &zero_coin,
                    u1_coin: &coin_u1,
                },
                Bb1SetupPayloadOverrides,
            ),
            Bb1KemError::PairingCapability(PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }),
        ),
        (
            "off-curve precomputed u0 refused",
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &wide_alpha,
                Bb1PublicGeneratorsPayload::PrecomputedPoints {
                    u0_evm_bytes: &bad_precomputed,
                    u1_evm_bytes: &valid_coins_setup.u1_evm_bytes,
                },
                Bb1SetupPayloadOverrides,
            ),
            Bb1KemError::PairingCapability(PairingCapabilityError::PointNotOnCurve {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G1,
            }),
        ),
    ];
    let setup_refusal_outcomes: Vec<_> = setup_refusal_cases
        .into_iter()
        .map(|(case_name, params, payload, expected_err)| {
            (case_name, bn_cap.setup(params, payload), expected_err)
        })
        .collect();
    let valid_precomp_setup = bn_cap
        .setup(
            build_bb1_setup_params(Bb1SetupParamsOverrides::default()),
            build_bb1_setup_payload(
                &wide_alpha,
                Bb1PublicGeneratorsPayload::PrecomputedPoints {
                    u0_evm_bytes: &valid_coins_setup.u0_evm_bytes,
                    u1_evm_bytes: &valid_coins_setup.u1_evm_bytes,
                },
                Bb1SetupPayloadOverrides,
            ),
        )
        .expect("precomputed generator setup succeeds");

    let bn_ps = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        view: Some(ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    g1: Some(
                        valid_coins_setup
                            .g1_evm_bytes
                            .clone()
                            .try_into()
                            .expect("64B"),
                    ),
                    u0: Some(
                        valid_coins_setup
                            .u0_evm_bytes
                            .clone()
                            .try_into()
                            .expect("64B"),
                    ),
                    u1: Some(
                        valid_coins_setup
                            .u1_evm_bytes
                            .clone()
                            .try_into()
                            .expect("64B"),
                    ),
                    g2: Some(
                        valid_coins_setup
                            .g2_evm_bytes
                            .clone()
                            .try_into()
                            .expect("128B"),
                    ),
                    hpub: Some(
                        valid_coins_setup
                            .hpub_evm_bytes
                            .clone()
                            .try_into()
                            .expect("128B"),
                    ),
                    ..Default::default()
                },
            ),
        )),
    });
    let alt_d_refusal = bls_cap.seal_issuance_secret(
        build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides {
            parameter_set_form: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
        }),
        build_bb1_seal_issuance_secret_payload(
            &bn_ps,
            &valid_coins_setup.master_scalar_alpha,
            Bb1SealIssuanceSecretPayloadOverrides,
        ),
    );
    let secret_form_refusal = bn_cap.seal_issuance_secret(
        build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides::default()),
        build_bb1_seal_issuance_secret_payload(
            &bn_ps,
            &coin_u0,
            Bb1SealIssuanceSecretPayloadOverrides,
        ),
    );
    let wrong_alpha = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: SCALAR_CANONICAL_BYTES,
        }),
        secret_bytes: Some(vec![0x01; SCALAR_CANONICAL_BYTES]),
    });
    let pubkey_refusal = bn_cap.seal_issuance_secret(
        build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides::default()),
        build_bb1_seal_issuance_secret_payload(
            &bn_ps,
            &wrong_alpha,
            Bb1SealIssuanceSecretPayloadOverrides,
        ),
    );
    let sealed = bn_cap
        .seal_issuance_secret(
            build_bb1_seal_issuance_secret_params(Bb1SealIssuanceSecretParamsOverrides::default()),
            build_bb1_seal_issuance_secret_payload(
                &bn_ps,
                &valid_coins_setup.master_scalar_alpha,
                Bb1SealIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("matching master_scalar_alpha seals cleanly");
    let decoded_sealed = sealed
        .decode_receipt(build_issuance_secret_product_receipt_params(
            IssuanceSecretProductReceiptParamsOverrides {
                accepted_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBn254Asset),
            },
        ))
        .expect("sealed issuance secret decodes");

    // Assert
    for (case_name, actual, expected_err) in setup_refusal_outcomes {
        assert_eq!(actual, Err(expected_err), "{case_name}");
    }
    assert_eq!(valid_precomp_setup, valid_coins_setup);
    assert_eq!(
        alt_d_refusal,
        Err(Bb1KemError::UnsupportedCredentialForm {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
        })
    );
    assert_eq!(
        secret_form_refusal,
        Err(Bb1KemError::SecretFormMismatch {
            expected_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
            actual_form: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: SCALAR_CANONICAL_BYTES,
            },
        })
    );
    assert_eq!(
        pubkey_refusal,
        Err(Bb1KemError::IssuanceSecretPublicKeyMismatch)
    );
    assert_eq!(
        decoded_sealed.form_descriptor(),
        IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
    );
    assert!(matches!(
        decoded_sealed,
        IssuanceSecretView::BonehBoyenBn254Asset(ref material)
            if material.master_scalar_alpha == valid_coins_setup.master_scalar_alpha
    ));
} // setup_and_seal_issuance_secret_enforce_all_coin_point_form_and_public_key_guards
