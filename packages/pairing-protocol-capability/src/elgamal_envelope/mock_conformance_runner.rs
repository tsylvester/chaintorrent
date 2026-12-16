//! Reusable four-slot `test-support` conformance runner [`run_elgamal_envelope_conformance`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    IPairingCapability, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES,
};
use proptest::prelude::{Strategy, any};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    BYTES64_DIGEST_LENGTH, ElGamalCredentialSource, ElGamalSecretSlot, SecretScalarMaterialInput,
};
use super::interface_capability::{
    DecodeCredentialMaterialParams, DecodeCredentialMaterialPayload, DecodeEnvelopeProductParams,
    DecodeEnvelopeProductPayload, DecodeWrapCoinsProductParams, DecodeWrapCoinsProductPayload,
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, IElGamalEnvelopeCapability,
    UnwrapClassicalEnvelopeParams, UnwrapClassicalEnvelopePayload, UnwrapEnvelopeMaterialParams,
    UnwrapEnvelopeMaterialPayload, WrapClassicalCredentialParams, WrapClassicalCredentialPayload,
    WrapCredentialMaterialParams, WrapCredentialMaterialPayload,
};
use super::interface_error::{
    ElGamalEnvelopeConformanceCheck, ElGamalEnvelopeConformanceDeps,
    ElGamalEnvelopeConformanceParams, ElGamalEnvelopeConformancePayload,
    ElGamalEnvelopeConformanceReturn, ElGamalEnvelopeConformanceSuccessReturn,
    ElGamalEnvelopeRegressionCase, InternalConformanceUnitReturn,
};
use super::interface_material::ElGamalEnvelopeCapability;
use super::mock::{default_algebra_for_curve, default_credential_form_for_curve};
use super::mock_conformance_checks::{
    build_credential_from_seeds, fail_conformance, verify_keygen_and_pop_case,
    verify_suite_and_isolation, wrap_seed_for_slot,
};
use super::mock_product_helpers::{
    encode_public_key_product_from_material, encode_secret_key_product_from_material,
    encode_single_use_credential_product_from_material,
};

fn verify_single_conformance_case<P: IPairingCapability, H: IHashToScalarCapability + 'static>(
    capability: &ElGamalEnvelopeCapability<P, H>,
    curve: PairingCurveIdentifier,
    case: &ElGamalEnvelopeRegressionCase,
) -> InternalConformanceUnitReturn {
    let envelope_algebra = default_algebra_for_curve(curve);
    let credential_form = default_credential_form_for_curve(curve);
    let keypair = verify_keygen_and_pop_case(capability, curve, case)?;
    let pk_product = encode_public_key_product_from_material(&keypair.public_key);
    let x_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarX, case.scalar_x_seed);
    let y_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarY, case.scalar_y_seed);

    let credential = build_credential_from_seeds(
        capability.pairing(),
        curve,
        credential_form,
        case.credential_a_seed,
        case.credential_b_seed,
    )
    .map_err(|err| {
        fail_conformance(
            ElGamalEnvelopeConformanceCheck::IndependentWrapCoinsAndMaterialRoundTrip,
            format!("credential seed construction failed: {err}"),
            Some(case),
        )
    })?;

    let rho_sw = wrap_seed_for_slot(ElGamalSecretSlot::WrapCoinRho, case.coin_rho_seed);
    let sigma_sw = wrap_seed_for_slot(ElGamalSecretSlot::WrapCoinSigma, case.coin_sigma_seed);
    let rho_dup_sw = wrap_seed_for_slot(ElGamalSecretSlot::WrapCoinSigma, case.coin_rho_seed);

    if capability
        .wrap_credential_material(
            WrapCredentialMaterialParams {
                envelope_algebra,
                credential_form,
            },
            WrapCredentialMaterialPayload {
                recipient_public_key: &keypair.public_key,
                credential: &credential,
                coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_dup_sw),
            },
        )
        .is_ok()
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::IndependentWrapCoinsAndMaterialRoundTrip,
            "wrap_credential_material accepted duplicate rho == sigma coins",
            Some(case),
        ));
    }

    let wrapped_mat = capability
        .wrap_credential_material(
            WrapCredentialMaterialParams {
                envelope_algebra,
                credential_form,
            },
            WrapCredentialMaterialPayload {
                recipient_public_key: &keypair.public_key,
                credential: &credential,
                coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&sigma_sw),
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::IndependentWrapCoinsAndMaterialRoundTrip,
                format!("wrap_credential_material failed: {err}"),
                Some(case),
            )
        })?;

    let recovered_mat = capability
        .unwrap_envelope_material(
            UnwrapEnvelopeMaterialParams {
                envelope_algebra,
                credential_form,
            },
            UnwrapEnvelopeMaterialPayload {
                recipient_secret_key: &keypair.secret_key,
                ciphertext: &wrapped_mat.ciphertext,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::IndependentWrapCoinsAndMaterialRoundTrip,
                format!("unwrap_envelope_material failed: {err}"),
                Some(case),
            )
        })?;
    if recovered_mat != credential {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::IndependentWrapCoinsAndMaterialRoundTrip,
            "unwrap_envelope_material recovered mismatched credential (A, B)",
            Some(case),
        ));
    }

    let su_cred = encode_single_use_credential_product_from_material(&credential);
    let classical_wrapped = capability
        .wrap_classical_credential(
            WrapClassicalCredentialParams {
                envelope_algebra,
                credential_form,
            },
            WrapClassicalCredentialPayload {
                recipient_public_key_product: &pk_product,
                credential_source: ElGamalCredentialSource::SingleUseCredential(&su_cred),
                recipient_public_key_digest: case.public_key_digest,
                transcript_digest: [0x64_u8; BYTES64_DIGEST_LENGTH],
                coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&sigma_sw),
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
                format!("wrap_classical_credential failed: {err}"),
                Some(case),
            )
        })?;
    if su_cred
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .is_err()
    {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
            "borrowed SingleUseCredentialProduct was prematurely consumed",
            Some(case),
        ));
    }

    let _ = capability
        .decode_wrap_coins_product(
            DecodeWrapCoinsProductParams {
                envelope_algebra,
                expected_credential_form: credential_form,
            },
            DecodeWrapCoinsProductPayload {
                wrap_coins_product: &classical_wrapped.wrap_coins_product,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
                format!("decode_wrap_coins_product failed: {err}"),
                Some(case),
            )
        })?;
    let _ = capability
        .decode_envelope_product(
            DecodeEnvelopeProductParams {
                envelope_algebra,
                expected_credential_form: credential_form,
            },
            DecodeEnvelopeProductPayload {
                envelope_product: &classical_wrapped.envelope_product,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
                format!("decode_envelope_product failed: {err}"),
                Some(case),
            )
        })?;

    let sk_product = encode_secret_key_product_from_material(&keypair.secret_key);
    let classical_unwrapped = capability
        .unwrap_classical_envelope(
            UnwrapClassicalEnvelopeParams {
                envelope_algebra,
                credential_form,
            },
            UnwrapClassicalEnvelopePayload {
                recipient_secret_key_product: &sk_product,
                envelope_product: &classical_wrapped.envelope_product,
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
                format!("unwrap_classical_envelope failed: {err}"),
                Some(case),
            )
        })?;
    let redecoded_cred = capability
        .decode_credential_material(
            DecodeCredentialMaterialParams {
                envelope_algebra,
                expected_credential_form: credential_form,
            },
            DecodeCredentialMaterialPayload {
                credential_source: ElGamalCredentialSource::Credential(
                    &classical_unwrapped.credential_product,
                ),
            },
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
                format!("decode_credential_material failed: {err}"),
                Some(case),
            )
        })?;
    if redecoded_cred != credential {
        return Err(fail_conformance(
            ElGamalEnvelopeConformanceCheck::ClassicalProductRoundTripAndSingleUsePreservation,
            "classical product wrap/unwrap failed to preserve credential (A, B)",
            Some(case),
        ));
    }

    if curve == PairingCurveIdentifier::Bls12_381 {
        let dual_alg = EnvelopeAlgebraIdentifier::DualModuleLweBls12_381;
        let dual_form = CredentialForm::AlternativeDDualEntitlement;
        let dual_kp = capability
            .derive_recipient_keypair(
                DeriveRecipientKeypairParams {
                    envelope_algebra: dual_alg,
                },
                DeriveRecipientKeypairPayload {
                    scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_sw),
                    scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&y_sw),
                },
            )
            .map_err(|err| {
                fail_conformance(
                    ElGamalEnvelopeConformanceCheck::AlternativeDDualPairingHalfParity,
                    format!("Alternative D keygen failed: {err}"),
                    Some(case),
                )
            })?;
        let dual_cred = build_credential_from_seeds(
            capability.pairing(),
            curve,
            dual_form,
            case.credential_a_seed,
            case.credential_b_seed,
        )
        .map_err(|err| {
            fail_conformance(
                ElGamalEnvelopeConformanceCheck::AlternativeDDualPairingHalfParity,
                format!("Alternative D cred failed: {err}"),
                Some(case),
            )
        })?;
        let dual_wrapped = capability
            .wrap_credential_material(
                WrapCredentialMaterialParams {
                    envelope_algebra: dual_alg,
                    credential_form: dual_form,
                },
                WrapCredentialMaterialPayload {
                    recipient_public_key: &dual_kp.public_key,
                    credential: &dual_cred,
                    coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                    coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&sigma_sw),
                },
            )
            .map_err(|err| {
                fail_conformance(
                    ElGamalEnvelopeConformanceCheck::AlternativeDDualPairingHalfParity,
                    format!("Alternative D wrap_credential_material failed: {err}"),
                    Some(case),
                )
            })?;
        let dual_recovered = capability
            .unwrap_envelope_material(
                UnwrapEnvelopeMaterialParams {
                    envelope_algebra: dual_alg,
                    credential_form: dual_form,
                },
                UnwrapEnvelopeMaterialPayload {
                    recipient_secret_key: &dual_kp.secret_key,
                    ciphertext: &dual_wrapped.ciphertext,
                },
            )
            .map_err(|err| {
                fail_conformance(
                    ElGamalEnvelopeConformanceCheck::AlternativeDDualPairingHalfParity,
                    format!("Alternative D unwrap_envelope_material failed: {err}"),
                    Some(case),
                )
            })?;
        if dual_recovered != dual_cred {
            return Err(fail_conformance(
                ElGamalEnvelopeConformanceCheck::AlternativeDDualPairingHalfParity,
                "Alternative D pairing-half wrap/unwrap mismatched",
                Some(case),
            ));
        }
    }

    Ok(())
}

fn seed32_from_u8(val: u8) -> [u8; SCALAR_CANONICAL_BYTES] {
    let mut out = [0_u8; SCALAR_CANONICAL_BYTES];
    out[SCALAR_CANONICAL_BYTES.saturating_sub(1)] = val;
    out
}

/// Executes the `CR-04` and `LC-08` single-backend algebraic conformance suite over persisted regressions and seeded `proptest` samples.
pub fn run_elgamal_envelope_conformance<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    deps: &ElGamalEnvelopeConformanceDeps<P, H>,
    params: ElGamalEnvelopeConformanceParams,
    payload: ElGamalEnvelopeConformancePayload,
) -> ElGamalEnvelopeConformanceReturn {
    verify_suite_and_isolation(&deps.capability, params)?;
    let mut cases_verified: usize = 1;

    for regression in &payload.regression_cases {
        verify_single_conformance_case(&deps.capability, params.expected_curve, regression)?;
        cases_verified = cases_verified
            .checked_add(1)
            .expect("conformance case count fits in usize");
    }

    if params.proptest_cases > 0 {
        let mut runner = TestRunner::new_with_rng(
            Config::with_cases(params.proptest_cases),
            TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
        );
        let strategy = (
            1_u8..=120_u8,
            1_u8..=120_u8,
            1_u8..=120_u8,
            1_u8..=120_u8,
            1_u8..=120_u8,
            1_u8..=120_u8,
            1_u8..=250_u8,
            1_u8..=250_u8,
            any::<u8>(),
        )
            .prop_map(|(x, y_off, k1, k2_off, rho, sig_off, a, b, tag)| {
                let y = if x == y_off {
                    x.saturating_add(1)
                } else {
                    y_off
                };
                let k2 = if k1 == k2_off {
                    k1.saturating_add(1)
                } else {
                    k2_off
                };
                let sigma = if rho == sig_off {
                    rho.saturating_add(1)
                } else {
                    sig_off
                };
                let nz_tag = if tag == 0 { 1_u8 } else { tag };
                ElGamalEnvelopeRegressionCase {
                    label: format!("proptest_sample_{x}_{y}"),
                    scalar_x_seed: seed32_from_u8(x),
                    scalar_y_seed: seed32_from_u8(y),
                    nonce_k1_seed: seed32_from_u8(k1),
                    nonce_k2_seed: seed32_from_u8(k2),
                    coin_rho_seed: seed32_from_u8(rho),
                    coin_sigma_seed: seed32_from_u8(sigma),
                    credential_a_seed: seed32_from_u8(a),
                    credential_b_seed: seed32_from_u8(b),
                    suite_id_bytes: [nz_tag; BYTES64_DIGEST_LENGTH],
                    public_key_digest: [nz_tag.wrapping_add(1).max(1); BYTES64_DIGEST_LENGTH],
                }
            });

        let run_outcome = runner.run(&strategy, |sample| {
            verify_single_conformance_case(&deps.capability, params.expected_curve, &sample)
                .map_err(|err| TestCaseError::fail(err.detail))
        });
        if let Err(test_err) = run_outcome {
            return match test_err {
                TestError::Abort(reason) => Err(fail_conformance(
                    ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
                    format!("proptest aborted: {reason}"),
                    None,
                )),
                TestError::Fail(reason, minimal_case) => {
                    match verify_single_conformance_case(
                        &deps.capability,
                        params.expected_curve,
                        &minimal_case,
                    ) {
                        Err(typed_err) => Err(typed_err),
                        Ok(()) => Err(fail_conformance(
                            ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
                            format!("proptest failed: {reason}"),
                            Some(&minimal_case),
                        )),
                    }
                }
            };
        }
        let added = usize::try_from(params.proptest_cases).expect("u32 fits in usize");
        cases_verified = cases_verified
            .checked_add(added)
            .expect("conformance case count fits in usize");
    }

    Ok(ElGamalEnvelopeConformanceSuccessReturn { cases_verified })
}
