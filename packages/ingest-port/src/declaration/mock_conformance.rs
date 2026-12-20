//! Four-slot product-form conformance runner [`run_ingest_declaration_form_conformance`] and persisted regression fixtures for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use package_host_port::declaration::PackageNamespaceIdentifier;
use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, EscrowProvenanceProduct,
    EscrowProvenanceProductConstructorParams, IngestAttestationSchemePolicy,
    IngestDeclarationError, IngestDomain, IngestEncodingVersion, IngestIdentifier,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    ReleaseAttestationProductConstructorParams, TarballMutabilityPosture,
    UpstreamTarballFormDescriptor, UpstreamTarballProduct, UpstreamTarballProductConstructorParams,
};
use super::mock_malformed::{
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product,
};
use super::mock_products::{
    EscrowProvenanceProductConstructorParamsOverrides, IngestFormConformanceCheck,
    IngestFormConformanceDeps, IngestFormConformanceError, IngestFormConformanceParams,
    IngestFormConformancePayload, IngestFormConformanceReturn, IngestFormConformanceSuccessReturn,
    IngestFormProductSample, IngestFormRegressionCase,
    ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides, build_escrow_provenance_product,
    build_release_attestation_product, build_upstream_tarball_product,
};
use super::mock_proptest::{
    arb_escrow_provenance_product, arb_release_attestation_product, arb_upstream_tarball_product,
};
use super::mock_values::{
    IngestCallBudgetConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling,
};

/// Persisted in-package regression fixtures replayed ahead of new seeded `proptest` generation.
#[must_use]
pub fn persisted_ingest_form_regression_cases() -> Vec<IngestFormRegressionCase> {
    let tarball_valid =
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides::default());
    let tarball_form = tarball_valid.form_descriptor();
    let attestation_valid = build_release_attestation_product(
        ReleaseAttestationProductConstructorParamsOverrides::default(),
    );
    let attestation_form = attestation_valid.form_descriptor();
    let escrow_valid = build_escrow_provenance_product(
        EscrowProvenanceProductConstructorParamsOverrides::default(),
    );
    let escrow_form = escrow_valid.form_descriptor();

    vec![
        IngestFormRegressionCase {
            check: IngestFormConformanceCheck::RegressionFixtureReplay,
            sample: IngestFormProductSample::UpstreamTarball(tarball_valid),
        },
        IngestFormRegressionCase {
            check: IngestFormConformanceCheck::RegressionFixtureReplay,
            sample: IngestFormProductSample::ReleaseAttestation(attestation_valid),
        },
        IngestFormRegressionCase {
            check: IngestFormConformanceCheck::RegressionFixtureReplay,
            sample: IngestFormProductSample::EscrowProvenance(escrow_valid),
        },
        IngestFormRegressionCase {
            check: IngestFormConformanceCheck::MalformedEncodingRefusal,
            sample: IngestFormProductSample::UpstreamTarball(UpstreamTarballProduct {
                form_descriptor: tarball_form,
                canonical_bytes: Vec::new(),
            }),
        },
        IngestFormRegressionCase {
            check: IngestFormConformanceCheck::MalformedEncodingRefusal,
            sample: IngestFormProductSample::ReleaseAttestation(ReleaseAttestationProduct {
                form_descriptor: attestation_form,
                canonical_bytes: vec![0_u8, 1_u8],
            }),
        },
        IngestFormRegressionCase {
            check: IngestFormConformanceCheck::MalformedEncodingRefusal,
            sample: IngestFormProductSample::EscrowProvenance(EscrowProvenanceProduct {
                form_descriptor: escrow_form,
                canonical_bytes: vec![IngestEncodingVersion::V1.wire_code(), 0xFF_u8],
            }),
        },
    ]
}

fn verify_valid_sample(
    check: IngestFormConformanceCheck,
    sample: &IngestFormProductSample,
) -> IngestFormConformanceReturn {
    let regression = IngestFormRegressionCase {
        check,
        sample: sample.clone(),
    };
    match sample {
        IngestFormProductSample::UpstreamTarball(product) => {
            let form_descriptor = product.form_descriptor();
            let view = product
                .decode_receipt(DecodeUpstreamTarballParams {
                    accepted_form: form_descriptor,
                })
                .map_err(
                    |error| IngestFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            let reencoded =
                UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .map_err(|error| {
                    IngestFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    }
                })?;
            if product.canonical_bytes != reencoded.canonical_bytes {
                return Err(IngestFormConformanceError::NonDeterministicReencode {
                    check: IngestFormConformanceCheck::CanonicalReencodingDeterminism,
                    minimized_regression: Box::new(regression),
                    first_byte_length: product.canonical_bytes.len(),
                    second_byte_length: reencoded.canonical_bytes.len(),
                });
            }
        }
        IngestFormProductSample::ReleaseAttestation(product) => {
            let form_descriptor = product.form_descriptor();
            let view = product
                .decode_receipt(DecodeReleaseAttestationParams {
                    accepted_form: form_descriptor,
                })
                .map_err(
                    |error| IngestFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            let reencoded =
                ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .map_err(|error| {
                    IngestFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    }
                })?;
            if product.canonical_bytes != reencoded.canonical_bytes {
                return Err(IngestFormConformanceError::NonDeterministicReencode {
                    check: IngestFormConformanceCheck::CanonicalReencodingDeterminism,
                    minimized_regression: Box::new(regression),
                    first_byte_length: product.canonical_bytes.len(),
                    second_byte_length: reencoded.canonical_bytes.len(),
                });
            }
        }
        IngestFormProductSample::EscrowProvenance(product) => {
            let form_descriptor = product.form_descriptor();
            let view = product
                .decode_receipt(DecodeEscrowProvenanceParams {
                    accepted_form: form_descriptor,
                })
                .map_err(
                    |error| IngestFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            let reencoded =
                EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .map_err(|error| {
                    IngestFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    }
                })?;
            if product.canonical_bytes != reencoded.canonical_bytes {
                return Err(IngestFormConformanceError::NonDeterministicReencode {
                    check: IngestFormConformanceCheck::CanonicalReencodingDeterminism,
                    minimized_regression: Box::new(regression),
                    first_byte_length: product.canonical_bytes.len(),
                    second_byte_length: reencoded.canonical_bytes.len(),
                });
            }
        }
    }
    Ok(IngestFormConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_malformed_sample(
    check: IngestFormConformanceCheck,
    sample: &IngestFormProductSample,
) -> IngestFormConformanceReturn {
    let regression = IngestFormRegressionCase {
        check,
        sample: sample.clone(),
    };
    let accepted = match sample {
        IngestFormProductSample::UpstreamTarball(product) => product
            .decode_receipt(DecodeUpstreamTarballParams {
                accepted_form: product.form_descriptor(),
            })
            .is_ok(),
        IngestFormProductSample::ReleaseAttestation(product) => product
            .decode_receipt(DecodeReleaseAttestationParams {
                accepted_form: product.form_descriptor(),
            })
            .is_ok(),
        IngestFormProductSample::EscrowProvenance(product) => product
            .decode_receipt(DecodeEscrowProvenanceParams {
                accepted_form: product.form_descriptor(),
            })
            .is_ok(),
    };
    if accepted {
        return Err(IngestFormConformanceError::MalformedSampleAccepted {
            check,
            minimized_regression: Box::new(regression),
        });
    }
    Ok(IngestFormConformanceSuccessReturn { cases_verified: 1 })
}

fn run_strategy<T, F>(
    strategy: BoxedStrategy<T>,
    check: IngestFormConformanceCheck,
    cases: u32,
    seed: [u8; 32],
    to_sample: fn(T) -> IngestFormProductSample,
    verify: F,
) -> IngestFormConformanceReturn
where
    T: std::fmt::Debug + Clone + 'static,
    F: Fn(IngestFormConformanceCheck, &IngestFormProductSample) -> IngestFormConformanceReturn,
{
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    let verified_count = std::cell::Cell::new(0_usize);
    let outcome = runner.run(&strategy, |item| {
        let sample = to_sample(item);
        verify(check, &sample)
            .map(|res| {
                verified_count.set(verified_count.get() + res.cases_verified);
            })
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });
    match outcome {
        Ok(()) => Ok(IngestFormConformanceSuccessReturn {
            cases_verified: verified_count.get(),
        }),
        Err(TestError::Fail(_, minimal)) => {
            let sample = to_sample(minimal);
            verify(check, &sample)
        }
        Err(TestError::Abort(reason)) => {
            let fallback = IngestFormRegressionCase {
                check,
                sample: IngestFormProductSample::UpstreamTarball(build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides::default(),
                )),
            };
            Err(IngestFormConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: Box::new(fallback),
                error: IngestDeclarationError::UnknownIdentifierName {
                    domain: IngestDomain::Domain,
                    unrecognized_name: reason.to_string(),
                },
            })
        }
    }
}

/// Four-slot conformance runner replaying persisted [`IngestFormRegressionCase`] fixtures ahead of seeded `proptest` valid and malformed strategies across all three boundary product wrappers.
pub fn run_ingest_declaration_form_conformance(
    _deps: &IngestFormConformanceDeps,
    params: IngestFormConformanceParams,
    payload: IngestFormConformancePayload,
) -> IngestFormConformanceReturn {
    let mut total_verified = 0_usize;

    for regression in &payload.regression_cases {
        let step = match regression.check {
            IngestFormConformanceCheck::RegressionFixtureReplay
            | IngestFormConformanceCheck::ValidFormRoundTrip
            | IngestFormConformanceCheck::CanonicalReencodingDeterminism => {
                verify_valid_sample(regression.check, &regression.sample)
            }
            IngestFormConformanceCheck::MalformedEncodingRefusal => {
                verify_malformed_sample(regression.check, &regression.sample)
            }
        }?;
        total_verified += step.cases_verified;
    }

    let ceiling = build_upstream_tarball_size_ceiling(
        UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
    );
    let budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides::default());
    let tarball_forms = [
        UpstreamTarballFormDescriptor::FetchRequest {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: ceiling,
            call_budget: budget,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: IngestIdentifier::Npm,
            namespace: PackageNamespaceIdentifier::Npm,
            tarball_ceiling: ceiling,
            mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
    ];
    let mut seed_counter = 1_u8;
    for form in tarball_forms {
        let mut s = params.seed;
        s[0] ^= seed_counter;
        seed_counter = seed_counter.wrapping_add(1);
        total_verified += run_strategy(
            arb_upstream_tarball_product(form),
            IngestFormConformanceCheck::ValidFormRoundTrip,
            params.proptest_cases,
            s,
            IngestFormProductSample::UpstreamTarball,
            verify_valid_sample,
        )?
        .cases_verified;

        s[1] ^= seed_counter;
        seed_counter = seed_counter.wrapping_add(1);
        total_verified += run_strategy(
            arb_malformed_upstream_tarball_product(form),
            IngestFormConformanceCheck::MalformedEncodingRefusal,
            params.proptest_cases,
            s,
            IngestFormProductSample::UpstreamTarball,
            verify_malformed_sample,
        )?
        .cases_verified;
    }

    for scheme_policy in IngestAttestationSchemePolicy::ALL {
        let attestation_forms = [
            ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ];
        for form in attestation_forms {
            let mut s = params.seed;
            s[0] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_release_attestation_product(form),
                IngestFormConformanceCheck::ValidFormRoundTrip,
                params.proptest_cases,
                s,
                IngestFormProductSample::ReleaseAttestation,
                verify_valid_sample,
            )?
            .cases_verified;

            s[1] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_malformed_release_attestation_product(form),
                IngestFormConformanceCheck::MalformedEncodingRefusal,
                params.proptest_cases,
                s,
                IngestFormProductSample::ReleaseAttestation,
                verify_malformed_sample,
            )?
            .cases_verified;
        }

        let escrow_forms = [
            EscrowProvenanceFormDescriptor::BindingInput {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
            EscrowProvenanceFormDescriptor::EscrowRecord {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
        ];
        for form in escrow_forms {
            let mut s = params.seed;
            s[0] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_escrow_provenance_product(form),
                IngestFormConformanceCheck::ValidFormRoundTrip,
                params.proptest_cases,
                s,
                IngestFormProductSample::EscrowProvenance,
                verify_valid_sample,
            )?
            .cases_verified;

            s[1] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_malformed_escrow_provenance_product(form),
                IngestFormConformanceCheck::MalformedEncodingRefusal,
                params.proptest_cases,
                s,
                IngestFormProductSample::EscrowProvenance,
                verify_malformed_sample,
            )?
            .cases_verified;
        }
    }

    Ok(IngestFormConformanceSuccessReturn {
        cases_verified: total_verified,
    })
}
