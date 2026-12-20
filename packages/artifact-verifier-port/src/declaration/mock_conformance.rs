//! Reusable four-slot product-form conformance runner `run_artifact_verifier_declaration_conformance` with persisted regression replay.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::deployment_identity::{
    ProductKeyedDigestParamsOverrides, build_product_keyed_digest_params,
};

use super::interface::{
    ArtifactProvenanceFormDescriptor, InternalAdmissionReturn, InternalBytesReturn,
    SignedArtifactBundleFormDescriptor, VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_error::{
    ArtifactVerifierConformanceCheck, ArtifactVerifierDeclarationConformanceDeps,
    ArtifactVerifierDeclarationConformanceError, ArtifactVerifierDeclarationConformanceParams,
    ArtifactVerifierDeclarationConformancePayload, ArtifactVerifierDeclarationConformanceReturn,
    ArtifactVerifierDeclarationConformanceSuccessReturn, ArtifactVerifierDeclarationRegressionCase,
    ArtifactVerifierProductSample,
};
use super::interface_products::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleReceiptParams, SignedArtifactBundle,
    SignedArtifactBundleConstructorParams, SignedArtifactBundleReceiptParams,
    VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
    VerifiedArtifactAttestationReceiptParams,
};
use super::mock_conformance_fixtures::in_folder_boundary_cases;
use super::mock_malformed::{
    arb_malformed_artifact_provenance_bundle, arb_malformed_signed_artifact_bundle,
    arb_malformed_verified_artifact_attestation,
};
use super::mock_products::{
    SignedArtifactBundleConstructorParamsOverrides, build_signed_artifact_bundle,
};
use super::mock_proptest::{
    arb_artifact_provenance_bundle_for_form, arb_signed_artifact_bundle_for_form,
    arb_verified_artifact_attestation_for_form,
};

const CONFORMANCE_DIGEST_KEY: &[u8] = b"artifact-verifier-conformance-key-01";
const CONFORMANCE_CTX_A: &[u8] = b"artifact-verifier-conformance-ctx-a";
const CONFORMANCE_CTX_B: &[u8] = b"artifact-verifier-conformance-ctx-b";

impl ArtifactVerifierConformanceCheck {
    /// Complete ordered array of all four closed [`ArtifactVerifierConformanceCheck`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValidRoundTrip,
        Self::DeterministicReencode,
        Self::DomainSeparatedKeyedDigest,
        Self::MalformedRejected,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidRoundTrip => "valid_round_trip",
            Self::DeterministicReencode => "deterministic_reencode",
            Self::DomainSeparatedKeyedDigest => "domain_separated_keyed_digest",
            Self::MalformedRejected => "malformed_rejected",
        }
    }
}

impl Display for ArtifactVerifierDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(f, "conformance check {} failed: {error}", check.name())
            }
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::KeyedDigestDomainCollision { check, .. } => {
                write!(
                    f,
                    "conformance check {} detected keyed_digest domain collision",
                    check.name()
                )
            }
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} accepted malformed sample",
                    check.name()
                )
            }
            Self::SampleCounterOverflow { check } => {
                write!(
                    f,
                    "conformance check {} sample counter overflowed usize",
                    check.name()
                )
            }
        }
    }
}

impl Error for ArtifactVerifierDeclarationConformanceError {}

fn checked_add_verified(
    total: &mut usize,
    increment: usize,
    check: ArtifactVerifierConformanceCheck,
) -> Result<(), ArtifactVerifierDeclarationConformanceError> {
    *total = total
        .checked_add(increment)
        .ok_or(ArtifactVerifierDeclarationConformanceError::SampleCounterOverflow { check })?;
    Ok(())
}

fn round_trip_signed_bundle(product: &SignedArtifactBundle) -> InternalBytesReturn {
    let view = product.decode_receipt(SignedArtifactBundleReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

fn round_trip_provenance_bundle(product: &ArtifactProvenanceBundle) -> InternalBytesReturn {
    let view = product.decode_receipt(ArtifactProvenanceBundleReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

fn round_trip_verified_attestation(product: &VerifiedArtifactAttestation) -> InternalBytesReturn {
    let view = product.decode_receipt(VerifiedArtifactAttestationReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

fn verify_round_trip(
    regression: &ArtifactVerifierDeclarationRegressionCase,
    first_bytes: &[u8],
    reencoded: InternalBytesReturn,
) -> ArtifactVerifierDeclarationConformanceReturn {
    let second_bytes = reencoded.map_err(|error| {
        ArtifactVerifierDeclarationConformanceError::ValidSampleDecodeFailed {
            check: regression.check,
            minimized_regression: regression.clone(),
            error,
        }
    })?;
    if first_bytes != second_bytes.as_slice() {
        return Err(
            ArtifactVerifierDeclarationConformanceError::NonDeterministicReencode {
                check: ArtifactVerifierConformanceCheck::DeterministicReencode,
                minimized_regression: regression.clone(),
                first_byte_length: first_bytes.len(),
                second_byte_length: second_bytes.len(),
            },
        );
    }
    Ok(ArtifactVerifierDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_keyed_digest_uniqueness(
    regression: &ArtifactVerifierDeclarationRegressionCase,
    secret: &SecretWrapper,
) -> ArtifactVerifierDeclarationConformanceReturn {
    let params_a = build_product_keyed_digest_params(
        secret,
        CONFORMANCE_DIGEST_KEY,
        CONFORMANCE_CTX_A,
        ProductKeyedDigestParamsOverrides,
    );
    let params_b = build_product_keyed_digest_params(
        secret,
        CONFORMANCE_DIGEST_KEY,
        CONFORMANCE_CTX_B,
        ProductKeyedDigestParamsOverrides,
    );
    let (d_a, d_a_repeat, d_b) = match &regression.sample {
        ArtifactVerifierProductSample::SignedBundle(p) => (
            p.keyed_digest(params_a),
            p.keyed_digest(params_a),
            p.keyed_digest(params_b),
        ),
        ArtifactVerifierProductSample::ProvenanceBundle(p) => (
            p.keyed_digest(params_a),
            p.keyed_digest(params_a),
            p.keyed_digest(params_b),
        ),
        ArtifactVerifierProductSample::VerifiedAttestation(p) => (
            p.keyed_digest(params_a),
            p.keyed_digest(params_a),
            p.keyed_digest(params_b),
        ),
    };
    let map_err = |error| ArtifactVerifierDeclarationConformanceError::ValidSampleDecodeFailed {
        check: regression.check,
        minimized_regression: regression.clone(),
        error,
    };
    let digest_a = d_a.map_err(map_err)?;
    let digest_a_repeat = d_a_repeat.map_err(map_err)?;
    let digest_b = d_b.map_err(map_err)?;
    if digest_a != digest_a_repeat || digest_a == digest_b {
        return Err(
            ArtifactVerifierDeclarationConformanceError::KeyedDigestDomainCollision {
                check: regression.check,
                minimized_regression: regression.clone(),
            },
        );
    }
    Ok(ArtifactVerifierDeclarationConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_refusal<V>(
    regression: &ArtifactVerifierDeclarationRegressionCase,
    decoded: InternalAdmissionReturn<V>,
) -> ArtifactVerifierDeclarationConformanceReturn {
    match decoded {
        Err(_) => Ok(ArtifactVerifierDeclarationConformanceSuccessReturn { cases_verified: 1 }),
        Ok(_) => Err(
            ArtifactVerifierDeclarationConformanceError::MalformedSampleAccepted {
                check: regression.check,
                minimized_regression: regression.clone(),
            },
        ),
    }
}

fn verify_regression_case(
    regression: &ArtifactVerifierDeclarationRegressionCase,
    secret: &SecretWrapper,
) -> ArtifactVerifierDeclarationConformanceReturn {
    match regression.check {
        ArtifactVerifierConformanceCheck::ValidRoundTrip
        | ArtifactVerifierConformanceCheck::DeterministicReencode => match &regression.sample {
            ArtifactVerifierProductSample::SignedBundle(p) => {
                verify_round_trip(regression, &p.encoding, round_trip_signed_bundle(p))
            }
            ArtifactVerifierProductSample::ProvenanceBundle(p) => {
                verify_round_trip(regression, &p.encoding, round_trip_provenance_bundle(p))
            }
            ArtifactVerifierProductSample::VerifiedAttestation(p) => {
                verify_round_trip(regression, &p.encoding, round_trip_verified_attestation(p))
            }
        },
        ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest => {
            verify_keyed_digest_uniqueness(regression, secret)
        }
        ArtifactVerifierConformanceCheck::MalformedRejected => match &regression.sample {
            ArtifactVerifierProductSample::SignedBundle(p) => {
                verify_refusal(regression, round_trip_signed_bundle(p))
            }
            ArtifactVerifierProductSample::ProvenanceBundle(p) => {
                verify_refusal(regression, round_trip_provenance_bundle(p))
            }
            ArtifactVerifierProductSample::VerifiedAttestation(p) => {
                verify_refusal(regression, round_trip_verified_attestation(p))
            }
        },
    }
}

fn run_seeded_strategy<T: std::fmt::Debug + 'static>(
    params: &ArtifactVerifierDeclarationConformanceParams,
    check: ArtifactVerifierConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> ArtifactVerifierProductSample,
    secret: &SecretWrapper,
) -> ArtifactVerifierDeclarationConformanceReturn {
    let cases_count = usize::try_from(params.proptest_cases).map_err(|_| {
        ArtifactVerifierDeclarationConformanceError::SampleCounterOverflow { check }
    })?;
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(MapFailurePersistence::default())),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    let run_result = runner.run(&strategy, |item| {
        let candidate = ArtifactVerifierDeclarationRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate, secret)
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(ArtifactVerifierDeclarationConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = ArtifactVerifierDeclarationRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_regression, secret)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = ArtifactVerifierDeclarationRegressionCase {
                check,
                sample: ArtifactVerifierProductSample::SignedBundle(build_signed_artifact_bundle(
                    SignedArtifactBundleConstructorParamsOverrides::default(),
                )),
            };
            Err(
                ArtifactVerifierDeclarationConformanceError::MalformedSampleAccepted {
                    check,
                    minimized_regression: fallback,
                },
            )
        }
    }
}

fn run_check_across_all_forms(
    params: &ArtifactVerifierDeclarationConformanceParams,
    check: ArtifactVerifierConformanceCheck,
    secret: &SecretWrapper,
) -> ArtifactVerifierDeclarationConformanceReturn {
    let mut cases_verified: usize = 0;
    for form in SignedArtifactBundleFormDescriptor::ALL {
        let strategy = match check {
            ArtifactVerifierConformanceCheck::ValidRoundTrip
            | ArtifactVerifierConformanceCheck::DeterministicReencode
            | ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest => {
                arb_signed_artifact_bundle_for_form(form)
            }
            ArtifactVerifierConformanceCheck::MalformedRejected => {
                arb_malformed_signed_artifact_bundle(form)
            }
        };
        let count = run_seeded_strategy(
            params,
            check,
            strategy,
            ArtifactVerifierProductSample::SignedBundle,
            secret,
        )?
        .cases_verified;
        checked_add_verified(&mut cases_verified, count, check)?;
    }
    for form in ArtifactProvenanceFormDescriptor::ALL {
        let strategy = match check {
            ArtifactVerifierConformanceCheck::ValidRoundTrip
            | ArtifactVerifierConformanceCheck::DeterministicReencode
            | ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest => {
                arb_artifact_provenance_bundle_for_form(form)
            }
            ArtifactVerifierConformanceCheck::MalformedRejected => {
                arb_malformed_artifact_provenance_bundle(form)
            }
        };
        let count = run_seeded_strategy(
            params,
            check,
            strategy,
            ArtifactVerifierProductSample::ProvenanceBundle,
            secret,
        )?
        .cases_verified;
        checked_add_verified(&mut cases_verified, count, check)?;
    }
    for form in VerifiedArtifactAttestationFormDescriptor::ALL {
        let strategy = match check {
            ArtifactVerifierConformanceCheck::ValidRoundTrip
            | ArtifactVerifierConformanceCheck::DeterministicReencode
            | ArtifactVerifierConformanceCheck::DomainSeparatedKeyedDigest => {
                arb_verified_artifact_attestation_for_form(form)
            }
            ArtifactVerifierConformanceCheck::MalformedRejected => {
                arb_malformed_verified_artifact_attestation(form)
            }
        };
        let count = run_seeded_strategy(
            params,
            check,
            strategy,
            ArtifactVerifierProductSample::VerifiedAttestation,
            secret,
        )?
        .cases_verified;
        checked_add_verified(&mut cases_verified, count, check)?;
    }
    Ok(ArtifactVerifierDeclarationConformanceSuccessReturn { cases_verified })
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions and deterministic boundary fixtures ahead of seeded `proptest` valid round-trip, deterministic re-encode, `keyed_digest` uniqueness, and malformed-encoding refusal checks.
pub fn run_artifact_verifier_declaration_conformance(
    _deps: &ArtifactVerifierDeclarationConformanceDeps,
    params: ArtifactVerifierDeclarationConformanceParams,
    payload: ArtifactVerifierDeclarationConformancePayload,
) -> ArtifactVerifierDeclarationConformanceReturn {
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        if params.checks.contains(&regression.check) {
            let count = verify_regression_case(regression, &secret)?.cases_verified;
            checked_add_verified(&mut cases_verified, count, regression.check)?;
        }
    }
    for boundary_case in &in_folder_boundary_cases() {
        if params.checks.contains(&boundary_case.check) {
            let count = verify_regression_case(boundary_case, &secret)?.cases_verified;
            checked_add_verified(&mut cases_verified, count, boundary_case.check)?;
        }
    }
    for &check in &params.checks {
        let count = run_check_across_all_forms(&params, check, &secret)?.cases_verified;
        checked_add_verified(&mut cases_verified, count, check)?;
    }
    Ok(ArtifactVerifierDeclarationConformanceSuccessReturn { cases_verified })
}
