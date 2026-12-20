//! Four-slot product-form conformance runner [`run_package_host_declaration_form_conformance`] and persisted regression fixtures for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasProduct,
    ClientEvidenceAliasProductConstructorParams, DecodeClientEvidenceAliasParams,
    DecodeLoopbackRegistryParams, DecodePortablePackumentParams, DistTagsTrustClass,
    LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostEncodingVersion, PackageNamespaceIdentifier, PortablePackumentFormDescriptor,
    PortablePackumentProduct, PortablePackumentProductConstructorParams,
    UpstreamRegistryAvailability,
};
use super::mock_malformed::{
    arb_malformed_client_evidence_alias_product, arb_malformed_loopback_registry_product,
    arb_malformed_portable_packument_product,
};
use super::mock_products::{
    ClientEvidenceAliasProductConstructorParamsOverrides,
    LoopbackRegistryProductConstructorParamsOverrides, PackageHostFormConformanceCheck,
    PackageHostFormConformanceDeps, PackageHostFormConformanceError,
    PackageHostFormConformanceParams, PackageHostFormConformancePayload,
    PackageHostFormConformanceReturn, PackageHostFormConformanceSuccessReturn,
    PackageHostFormProductSample, PackageHostFormRegressionCase,
    PortablePackumentProductConstructorParamsOverrides, build_client_evidence_alias_product,
    build_loopback_registry_product, build_portable_packument_product,
};
use super::mock_proptest::{
    arb_client_evidence_alias_product, arb_loopback_registry_product,
    arb_portable_packument_product,
};
use super::mock_values::{
    PreParseRequestCeilingConstructorParamsOverrides, build_pre_parse_request_ceiling,
};

/// Persisted in-package regression fixtures replayed ahead of new seeded `proptest` generation.
#[must_use]
pub fn persisted_package_host_form_regression_cases() -> Vec<PackageHostFormRegressionCase> {
    let loopback_valid = build_loopback_registry_product(
        LoopbackRegistryProductConstructorParamsOverrides::default(),
    );
    let loopback_form = loopback_valid.form_descriptor();
    let alias_valid = build_client_evidence_alias_product(
        ClientEvidenceAliasProductConstructorParamsOverrides::default(),
    );
    let alias_form = alias_valid.form_descriptor();
    let packument_valid = build_portable_packument_product(
        PortablePackumentProductConstructorParamsOverrides::default(),
    );
    let packument_form = packument_valid.form_descriptor();

    vec![
        PackageHostFormRegressionCase {
            check: PackageHostFormConformanceCheck::RegressionFixtureReplay,
            sample: PackageHostFormProductSample::LoopbackRegistry(loopback_valid),
        },
        PackageHostFormRegressionCase {
            check: PackageHostFormConformanceCheck::RegressionFixtureReplay,
            sample: PackageHostFormProductSample::ClientEvidenceAlias(alias_valid),
        },
        PackageHostFormRegressionCase {
            check: PackageHostFormConformanceCheck::RegressionFixtureReplay,
            sample: PackageHostFormProductSample::PortablePackument(packument_valid),
        },
        PackageHostFormRegressionCase {
            check: PackageHostFormConformanceCheck::MalformedEncodingRefusal,
            sample: PackageHostFormProductSample::LoopbackRegistry(LoopbackRegistryProduct {
                form_descriptor: loopback_form,
                canonical_bytes: Vec::new(),
            }),
        },
        PackageHostFormRegressionCase {
            check: PackageHostFormConformanceCheck::MalformedEncodingRefusal,
            sample: PackageHostFormProductSample::ClientEvidenceAlias(ClientEvidenceAliasProduct {
                form_descriptor: alias_form,
                canonical_bytes: vec![0_u8, 1_u8],
            }),
        },
        PackageHostFormRegressionCase {
            check: PackageHostFormConformanceCheck::MalformedEncodingRefusal,
            sample: PackageHostFormProductSample::PortablePackument(PortablePackumentProduct {
                form_descriptor: packument_form,
                canonical_bytes: vec![PackageHostEncodingVersion::V1.wire_code(), 0xFF_u8],
            }),
        },
    ]
}

fn verify_valid_sample(
    check: PackageHostFormConformanceCheck,
    sample: &PackageHostFormProductSample,
) -> PackageHostFormConformanceReturn {
    let regression = PackageHostFormRegressionCase {
        check,
        sample: sample.clone(),
    };
    match sample {
        PackageHostFormProductSample::LoopbackRegistry(product) => {
            let form_descriptor = product.form_descriptor();
            let view = product
                .decode_receipt(DecodeLoopbackRegistryParams {
                    accepted_form: form_descriptor,
                })
                .map_err(
                    |error| PackageHostFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: regression.clone(),
                        error,
                    },
                )?;
            let reencoded =
                LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .map_err(|error| {
                    PackageHostFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: regression.clone(),
                        error,
                    }
                })?;
            if product.canonical_bytes != reencoded.canonical_bytes {
                return Err(PackageHostFormConformanceError::NonDeterministicReencode {
                    check: PackageHostFormConformanceCheck::CanonicalReencodingDeterminism,
                    minimized_regression: regression,
                    first_byte_length: product.canonical_bytes.len(),
                    second_byte_length: reencoded.canonical_bytes.len(),
                });
            }
        }
        PackageHostFormProductSample::ClientEvidenceAlias(product) => {
            let form_descriptor = product.form_descriptor();
            let view = product
                .decode_receipt(DecodeClientEvidenceAliasParams {
                    accepted_form: form_descriptor,
                })
                .map_err(
                    |error| PackageHostFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: regression.clone(),
                        error,
                    },
                )?;
            let reencoded =
                ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .map_err(|error| {
                    PackageHostFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: regression.clone(),
                        error,
                    }
                })?;
            if product.canonical_bytes != reencoded.canonical_bytes {
                return Err(PackageHostFormConformanceError::NonDeterministicReencode {
                    check: PackageHostFormConformanceCheck::CanonicalReencodingDeterminism,
                    minimized_regression: regression,
                    first_byte_length: product.canonical_bytes.len(),
                    second_byte_length: reencoded.canonical_bytes.len(),
                });
            }
        }
        PackageHostFormProductSample::PortablePackument(product) => {
            let form_descriptor = product.form_descriptor();
            let view = product
                .decode_receipt(DecodePortablePackumentParams {
                    accepted_form: form_descriptor,
                })
                .map_err(
                    |error| PackageHostFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: regression.clone(),
                        error,
                    },
                )?;
            let reencoded =
                PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .map_err(|error| {
                    PackageHostFormConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: regression.clone(),
                        error,
                    }
                })?;
            if product.canonical_bytes != reencoded.canonical_bytes {
                return Err(PackageHostFormConformanceError::NonDeterministicReencode {
                    check: PackageHostFormConformanceCheck::CanonicalReencodingDeterminism,
                    minimized_regression: regression,
                    first_byte_length: product.canonical_bytes.len(),
                    second_byte_length: reencoded.canonical_bytes.len(),
                });
            }
        }
    }
    Ok(PackageHostFormConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_malformed_sample(
    check: PackageHostFormConformanceCheck,
    sample: &PackageHostFormProductSample,
) -> PackageHostFormConformanceReturn {
    let regression = PackageHostFormRegressionCase {
        check,
        sample: sample.clone(),
    };
    let accepted = match sample {
        PackageHostFormProductSample::LoopbackRegistry(product) => product
            .decode_receipt(DecodeLoopbackRegistryParams {
                accepted_form: product.form_descriptor(),
            })
            .is_ok(),
        PackageHostFormProductSample::ClientEvidenceAlias(product) => product
            .decode_receipt(DecodeClientEvidenceAliasParams {
                accepted_form: product.form_descriptor(),
            })
            .is_ok(),
        PackageHostFormProductSample::PortablePackument(product) => product
            .decode_receipt(DecodePortablePackumentParams {
                accepted_form: product.form_descriptor(),
            })
            .is_ok(),
    };
    if accepted {
        return Err(PackageHostFormConformanceError::MalformedSampleAccepted {
            check,
            minimized_regression: regression,
        });
    }
    Ok(PackageHostFormConformanceSuccessReturn { cases_verified: 1 })
}

fn run_strategy<T, F>(
    strategy: BoxedStrategy<T>,
    check: PackageHostFormConformanceCheck,
    cases: u32,
    seed: [u8; 32],
    to_sample: fn(T) -> PackageHostFormProductSample,
    verify: F,
) -> PackageHostFormConformanceReturn
where
    T: std::fmt::Debug + Clone + 'static,
    F: Fn(
        PackageHostFormConformanceCheck,
        &PackageHostFormProductSample,
    ) -> PackageHostFormConformanceReturn,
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
        Ok(()) => Ok(PackageHostFormConformanceSuccessReturn {
            cases_verified: verified_count.get(),
        }),
        Err(TestError::Fail(_, minimal)) => {
            let sample = to_sample(minimal);
            verify(check, &sample)
        }
        Err(TestError::Abort(reason)) => {
            let fallback = PackageHostFormRegressionCase {
                check,
                sample: PackageHostFormProductSample::LoopbackRegistry(
                    build_loopback_registry_product(
                        LoopbackRegistryProductConstructorParamsOverrides::default(),
                    ),
                ),
            };
            Err(PackageHostFormConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: fallback,
                error: super::interface::PackageHostDeclarationError::UnknownIdentifierName {
                    domain: super::interface::PackageHostDomain::Domain,
                    unrecognized_name: reason.to_string(),
                },
            })
        }
    }
}

/// Four-slot conformance runner replaying persisted [`PackageHostFormRegressionCase`] fixtures ahead of seeded `proptest` valid and malformed strategies across all three boundary product wrappers.
pub fn run_package_host_declaration_form_conformance(
    _deps: &PackageHostFormConformanceDeps,
    params: PackageHostFormConformanceParams,
    payload: PackageHostFormConformancePayload,
) -> PackageHostFormConformanceReturn {
    let mut total_verified = 0_usize;

    for regression in &payload.regression_cases {
        let step = match regression.check {
            PackageHostFormConformanceCheck::RegressionFixtureReplay
            | PackageHostFormConformanceCheck::ValidFormRoundTrip
            | PackageHostFormConformanceCheck::CanonicalReencodingDeterminism => {
                verify_valid_sample(regression.check, &regression.sample)
            }
            PackageHostFormConformanceCheck::MalformedEncodingRefusal => {
                verify_malformed_sample(regression.check, &regression.sample)
            }
        }?;
        total_verified += step.cases_verified;
    }

    let ceiling = build_pre_parse_request_ceiling(
        PreParseRequestCeilingConstructorParamsOverrides::default(),
    );
    let loopback_forms = [
        LoopbackRegistryFormDescriptor::InboundRequest {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            pre_parse_ceiling: ceiling,
        },
        LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        },
    ];
    let mut seed_counter = 1_u8;
    for form in loopback_forms {
        let mut s = params.seed;
        s[0] ^= seed_counter;
        seed_counter = seed_counter.wrapping_add(1);
        total_verified += run_strategy(
            arb_loopback_registry_product(form),
            PackageHostFormConformanceCheck::ValidFormRoundTrip,
            params.proptest_cases,
            s,
            PackageHostFormProductSample::LoopbackRegistry,
            verify_valid_sample,
        )?
        .cases_verified;

        s[1] ^= seed_counter;
        seed_counter = seed_counter.wrapping_add(1);
        total_verified += run_strategy(
            arb_malformed_loopback_registry_product(form),
            PackageHostFormConformanceCheck::MalformedEncodingRefusal,
            params.proptest_cases,
            s,
            PackageHostFormProductSample::LoopbackRegistry,
            verify_malformed_sample,
        )?
        .cases_verified;
    }

    for policy in AliasEvidencePolicy::ALL {
        let alias_forms = [
            ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ];
        for form in alias_forms {
            let mut s = params.seed;
            s[0] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_client_evidence_alias_product(form),
                PackageHostFormConformanceCheck::ValidFormRoundTrip,
                params.proptest_cases,
                s,
                PackageHostFormProductSample::ClientEvidenceAlias,
                verify_valid_sample,
            )?
            .cases_verified;

            s[1] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_malformed_client_evidence_alias_product(form),
                PackageHostFormConformanceCheck::MalformedEncodingRefusal,
                params.proptest_cases,
                s,
                PackageHostFormProductSample::ClientEvidenceAlias,
                verify_malformed_sample,
            )?
            .cases_verified;
        }
    }

    for availability in UpstreamRegistryAvailability::ALL {
        let packument_forms = [
            PortablePackumentFormDescriptor::SynthesisInput {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: availability,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: availability,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ];
        for form in packument_forms {
            let mut s = params.seed;
            s[0] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_portable_packument_product(form),
                PackageHostFormConformanceCheck::ValidFormRoundTrip,
                params.proptest_cases,
                s,
                PackageHostFormProductSample::PortablePackument,
                verify_valid_sample,
            )?
            .cases_verified;

            s[1] ^= seed_counter;
            seed_counter = seed_counter.wrapping_add(1);
            total_verified += run_strategy(
                arb_malformed_portable_packument_product(form),
                PackageHostFormConformanceCheck::MalformedEncodingRefusal,
                params.proptest_cases,
                s,
                PackageHostFormProductSample::PortablePackument,
                verify_malformed_sample,
            )?
            .cases_verified;
        }
    }

    Ok(PackageHostFormConformanceSuccessReturn {
        cases_verified: total_verified,
    })
}
