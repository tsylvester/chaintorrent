//! Reusable `test-support` four-slot conformance runner [`run_wallet_declaration_conformance`] verifying all `9` [`WalletDeclarationConformanceCheck`] invariants across persisted regressions and seeded `proptest` samples.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::conformance_checks::{check_sample, fail};
use super::interface::{
    WalletIdentifier, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
};
use super::interface_error::{
    WalletDeclarationConformanceCheck, WalletDeclarationConformanceDeps,
    WalletDeclarationConformanceError, WalletDeclarationConformanceParams,
    WalletDeclarationConformancePayload, WalletDeclarationConformanceReturn,
    WalletDeclarationConformanceSuccessReturn, WalletDeclarationSample,
};
use super::mock_malformed::{
    arb_malformed_caip10_account_text, arb_malformed_wallet_session_binding_bytes,
    arb_malformed_wallet_signing_request_bytes,
};
use super::mock_proptest::{
    arb_caip10_account_id, arb_wallet_session_binding_for_form, arb_wallet_signing_request_for_form,
};

fn add_verified_cases(
    cases_verified: &mut u64,
    count: u64,
    check: WalletDeclarationConformanceCheck,
    sample: &WalletDeclarationSample,
) -> Result<(), WalletDeclarationConformanceError> {
    *cases_verified = cases_verified
        .checked_add(count)
        .ok_or_else(|| fail(check, sample.clone(), "cases_verified counter overflowed"))?;
    Ok(())
}

const fn secret_form_for_kind(kind: SecretMaterialKind) -> SecretFormDescriptor {
    match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 32,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 32,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 32,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length: 32,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 32,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 32,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 32,
        },
    }
}

fn run_shrinking_strategy<T: std::fmt::Debug + 'static>(
    cases_verified: &mut u64,
    params: WalletDeclarationConformanceParams,
    seed_salt: u8,
    check: WalletDeclarationConformanceCheck,
    strategy: BoxedStrategy<T>,
    to_sample: impl Fn(&T) -> WalletDeclarationSample,
) -> Result<(), WalletDeclarationConformanceError> {
    let mut salted_seed = params.seed;
    salted_seed[0] ^= seed_salt;
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(MapFailurePersistence::default())),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &salted_seed),
    );
    let run_result = runner.run(&strategy, |item| {
        let sample = to_sample(&item);
        check_sample(check, &sample).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => add_verified_cases(
            cases_verified,
            u64::from(params.proptest_cases),
            check,
            &WalletDeclarationSample::Caip10Text(String::new()),
        ),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_sample = to_sample(&shrunk_item);
            check_sample(check, &shrunk_sample)?;
            Err(fail(
                check,
                shrunk_sample,
                "shrunk sample violated conformance check",
            ))
        }
        Err(TestError::Abort(reason)) => Err(fail(
            check,
            WalletDeclarationSample::Caip10Text(String::new()),
            format!("proptest strategy aborted: {reason}"),
        )),
    }
}

/// Reusable four-slot conformance runner replaying persisted regressions ahead of deterministic seeded `proptest` samples with automatic shrinking across all `9` invariants (`IW-07`, `BS32`).
pub fn run_wallet_declaration_conformance(
    _deps: &WalletDeclarationConformanceDeps,
    params: WalletDeclarationConformanceParams,
    payload: WalletDeclarationConformancePayload,
) -> WalletDeclarationConformanceReturn {
    let mut cases_verified: u64 = 0;

    for regression in &payload.regression_cases {
        check_sample(regression.check, &regression.sample)?;
        add_verified_cases(&mut cases_verified, 1, regression.check, &regression.sample)?;
    }

    if params.proptest_cases == 0 {
        return Ok(WalletDeclarationConformanceSuccessReturn { cases_verified });
    }

    run_shrinking_strategy(
        &mut cases_verified,
        params,
        0x01,
        WalletDeclarationConformanceCheck::Caip10ValidRoundTrip,
        arb_caip10_account_id(),
        |acct| WalletDeclarationSample::Caip10Text(acct.as_caip10_text().to_owned()),
    )?;
    run_shrinking_strategy(
        &mut cases_verified,
        params,
        0x02,
        WalletDeclarationConformanceCheck::Caip10MalformedRejected,
        arb_malformed_caip10_account_text(),
        |bad_text| WalletDeclarationSample::Caip10Text(bad_text.clone()),
    )?;

    for form in WalletSessionFormDescriptor::ALL {
        let salt_base = form.wire_code().wrapping_mul(0x11);
        run_shrinking_strategy(
            &mut cases_verified,
            params,
            salt_base,
            WalletDeclarationConformanceCheck::SessionBindingValidRoundTrip,
            arb_wallet_session_binding_for_form(form),
            move |valid_session| WalletDeclarationSample::SessionBindingFrame {
                form_descriptor: form,
                raw_bytes: valid_session.raw_encoding_for_test().to_vec(),
            },
        )?;
        run_shrinking_strategy(
            &mut cases_verified,
            params,
            salt_base ^ 0x05,
            WalletDeclarationConformanceCheck::SessionBindingMalformedRejected,
            arb_malformed_wallet_session_binding_bytes(form),
            move |bad_bytes| WalletDeclarationSample::SessionBindingFrame {
                form_descriptor: form,
                raw_bytes: bad_bytes.clone(),
            },
        )?;
    }

    for form in WalletSigningRequestFormDescriptor::ALL {
        let salt_base = form.wire_code().wrapping_mul(0x37);
        for (salt_xor, check) in [
            (
                0x00_u8,
                WalletDeclarationConformanceCheck::SigningRequestValidRoundTrip,
            ),
            (
                0x09_u8,
                WalletDeclarationConformanceCheck::SigningRequestSignedIntentPreservation,
            ),
        ] {
            run_shrinking_strategy(
                &mut cases_verified,
                params,
                salt_base ^ salt_xor,
                check,
                arb_wallet_signing_request_for_form(form),
                move |valid_req| WalletDeclarationSample::SigningRequestFrame {
                    form_descriptor: form,
                    raw_bytes: valid_req.raw_encoding_for_test().to_vec(),
                },
            )?;
        }
        run_shrinking_strategy(
            &mut cases_verified,
            params,
            salt_base ^ 0x0F,
            WalletDeclarationConformanceCheck::SigningRequestMalformedRejected,
            arb_malformed_wallet_signing_request_bytes(form),
            move |bad_bytes| WalletDeclarationSample::SigningRequestFrame {
                form_descriptor: form,
                raw_bytes: bad_bytes.clone(),
            },
        )?;
    }

    for kind in SecretMaterialKind::ALL {
        if kind == SecretMaterialKind::VerificationSecret {
            continue;
        }
        let sample = WalletDeclarationSample::SecretForm(secret_form_for_kind(kind));
        check_sample(
            WalletDeclarationConformanceCheck::SigningOnlySecretIsolation,
            &sample,
        )?;
        add_verified_cases(
            &mut cases_verified,
            1,
            WalletDeclarationConformanceCheck::SigningOnlySecretIsolation,
            &sample,
        )?;
    }

    let unsupported_pair = WalletDeclarationSample::MemberNamespacePair {
        wallet_identifier: WalletIdentifier::Eip1193,
        namespace: Caip2ChainNamespace::ChainPq,
    };
    check_sample(
        WalletDeclarationConformanceCheck::Eip1193BaseOnlyNamespaceScoping,
        &unsupported_pair,
    )?;
    add_verified_cases(
        &mut cases_verified,
        1,
        WalletDeclarationConformanceCheck::Eip1193BaseOnlyNamespaceScoping,
        &unsupported_pair,
    )?;

    Ok(WalletDeclarationConformanceSuccessReturn { cases_verified })
}
