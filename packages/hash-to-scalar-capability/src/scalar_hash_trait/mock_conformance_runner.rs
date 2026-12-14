//! Conformance runner implementation for `IHashToScalarCapability` (`run_hash_to_scalar_conformance`).

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, MAX_FIELD_FRAME_BYTES,
    arb_field_frame_for_schema, build_field_frame, build_field_frame_schema,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Strategy, any};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};

use super::interface::{
    AlgorithmIdParams, AlgorithmIdPayload, HashBytesToScalarParams, HashBytesToScalarPayload,
    HashFrameToScalarParams, HashFrameToScalarPayload, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarFieldModulusId, ScalarHashDomainTag, ScalarHashError,
};
use super::mock::{ScalarHashDomainTagConstructorParamsOverrides, build_scalar_hash_domain_tag};
use super::mock_conformance::{
    ScalarHashConformanceCheck, ScalarHashConformanceDeps, ScalarHashConformanceError,
    ScalarHashConformanceParams, ScalarHashConformancePayload, ScalarHashConformanceReturn,
    ScalarHashConformanceSuccessReturn, ScalarHashKnownAnswerVector,
};
use super::mock_conformance_checks::{
    verify_admitted_bytes_scalar, verify_admitted_frame_scalar, verify_boundary_fixtures,
    verify_case_properties,
};
use super::mock_proptest::{arb_scalar_hash_domain_tag, sample_min_frame_for_schema};

const MODULUS_SENSITIVITY_SWEEP_COUNT: u32 = 32;

#[derive(Clone, Debug)]
struct ProptestDomainAndFrameSample {
    domain_tag: ScalarHashDomainTag,
    raw_bytes: Vec<u8>,
    frame: FieldFrame,
}

/// Reusable four-slot conformance runner verifying any `H: IHashToScalarCapability` over persisted regressions,
/// boundary fixtures, refusal contracts, modulus sensitivity sweeps, known-answer vectors, and seeded `proptest` runs.
pub fn run_hash_to_scalar_conformance<H: IHashToScalarCapability>(
    deps: &ScalarHashConformanceDeps<H>,
    params: ScalarHashConformanceParams,
    payload: ScalarHashConformancePayload,
) -> ScalarHashConformanceReturn {
    let mut cases_verified: usize = 0;

    let actual_algorithm_id = deps
        .capability
        .algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
    if actual_algorithm_id != params.expected_algorithm_id {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::AlgorithmIdMatch,
            modulus_id: ScalarFieldModulusId::Bn254,
            detail: format!(
                "expected algorithm {}, got {}",
                params.expected_algorithm_id.name(),
                actual_algorithm_id.name()
            ),
        });
    }
    cases_verified = cases_verified
        .checked_add(1)
        .expect("conformance case count fits in usize");

    for regression in &payload.regression_cases {
        let step = verify_case_properties(
            &deps.capability,
            regression.modulus_id,
            &regression.domain_tag,
            &regression.raw_bytes,
            &regression.schema,
            &regression.frame,
        )?;
        cases_verified = cases_verified
            .checked_add(step.cases_verified)
            .expect("conformance case count fits in usize");
    }

    let boundary_step = verify_boundary_fixtures(&deps.capability, &payload.schemas)?;
    cases_verified = cases_verified
        .checked_add(boundary_step.cases_verified)
        .expect("conformance case count fits in usize");

    let modulus_step = verify_modulus_parameter_sensitivity(&deps.capability)?;
    cases_verified = cases_verified
        .checked_add(modulus_step.cases_verified)
        .expect("conformance case count fits in usize");

    let refusal_step = verify_refusal_contracts(&deps.capability)?;
    cases_verified = cases_verified
        .checked_add(refusal_step.cases_verified)
        .expect("conformance case count fits in usize");

    let kat_step = verify_known_answer_vectors(&deps.capability, &payload.known_answer_vectors)?;
    cases_verified = cases_verified
        .checked_add(kat_step.cases_verified)
        .expect("conformance case count fits in usize");

    let proptest_step = verify_seeded_proptest_samples(&deps.capability, params, &payload.schemas)?;
    cases_verified = cases_verified
        .checked_add(proptest_step.cases_verified)
        .expect("conformance case count fits in usize");

    Ok(ScalarHashConformanceSuccessReturn { cases_verified })
}

fn verify_modulus_parameter_sensitivity<H: IHashToScalarCapability>(
    capability: &H,
) -> ScalarHashConformanceReturn {
    let domain_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from(
            "chaintorrent/conformance/modulus-sensitivity/v1",
        )),
    });
    let counter_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Uint32]),
        max_encoded_bytes: Some(64),
    });

    let mut saw_distinct_bytes = false;
    let mut saw_distinct_frames = false;
    let mut verified: usize = 0;

    for counter in 0..MODULUS_SENSITIVITY_SWEEP_COUNT {
        let mut raw = Vec::with_capacity(24);
        raw.extend_from_slice(b"modulus-counter-sweep:");
        raw.extend_from_slice(&counter.to_be_bytes());

        let bn254_bytes = verify_admitted_bytes_scalar(
            capability.hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id: ScalarFieldModulusId::Bn254,
                    domain_tag: domain_tag.clone(),
                },
                HashBytesToScalarPayload { bytes: &raw },
            ),
            ScalarFieldModulusId::Bn254,
            "modulus sweep bytes Bn254",
        )?;
        let bls_bytes = verify_admitted_bytes_scalar(
            capability.hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id: ScalarFieldModulusId::Bls12381,
                    domain_tag: domain_tag.clone(),
                },
                HashBytesToScalarPayload { bytes: &raw },
            ),
            ScalarFieldModulusId::Bls12381,
            "modulus sweep bytes Bls12381",
        )?;
        if bn254_bytes.as_be_bytes() != bls_bytes.as_be_bytes() {
            saw_distinct_bytes = true;
        }

        let counter_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
            fields: Some(vec![FieldValue::Uint32(counter)]),
        });
        let bn254_frame = verify_admitted_frame_scalar(
            capability.hash_frame_to_scalar(
                HashFrameToScalarParams {
                    modulus_id: ScalarFieldModulusId::Bn254,
                    domain_tag: domain_tag.clone(),
                },
                HashFrameToScalarPayload {
                    schema: &counter_schema,
                    frame: &counter_frame,
                },
            ),
            ScalarFieldModulusId::Bn254,
            "modulus sweep frame Bn254",
        )?;
        let bls_frame = verify_admitted_frame_scalar(
            capability.hash_frame_to_scalar(
                HashFrameToScalarParams {
                    modulus_id: ScalarFieldModulusId::Bls12381,
                    domain_tag: domain_tag.clone(),
                },
                HashFrameToScalarPayload {
                    schema: &counter_schema,
                    frame: &counter_frame,
                },
            ),
            ScalarFieldModulusId::Bls12381,
            "modulus sweep frame Bls12381",
        )?;
        if bn254_frame.as_be_bytes() != bls_frame.as_be_bytes() {
            saw_distinct_frames = true;
        }

        verified = verified
            .checked_add(1)
            .expect("conformance case count fits in usize");
    }

    if !saw_distinct_bytes || !saw_distinct_frames {
        return Err(ScalarHashConformanceError {
            failed_check: ScalarHashConformanceCheck::ModulusParameterSensitivity,
            modulus_id: ScalarFieldModulusId::Bls12381,
            detail: String::from(
                "deterministic counter sweep produced identical canonical_be_bytes across Bn254 and Bls12381",
            ),
        });
    }

    Ok(ScalarHashConformanceSuccessReturn {
        cases_verified: verified,
    })
}

fn verify_refusal_contracts<H: IHashToScalarCapability>(
    capability: &H,
) -> ScalarHashConformanceReturn {
    let domain_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("chaintorrent/conformance/refusal-checks/v1")),
    });
    let oversized_len = MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_add(1);
    let oversized_raw = vec![0x5A_u8; oversized_len];
    let oversized_frame_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
            descriptors: Some(vec![FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            })]),
            max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES),
        });
    let oversized_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![
            0x5A_u8;
            MAX_SCALAR_HASH_PAYLOAD_BYTES
        ])]),
    });
    let expected_oversized_inner_bytes = MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_add(7);

    let two_field_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint64]),
        max_encoded_bytes: Some(256),
    });
    let one_field_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true)]),
    });
    let three_field_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bool,
        ]),
        max_encoded_bytes: Some(256),
    });
    let kind_mismatch_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Bool(false),
            FieldValue::Uint64(9),
        ]),
    });

    let mut verified: usize = 0;

    for modulus_id in ScalarFieldModulusId::ALL {
        if capability.hash_bytes_to_scalar(
            HashBytesToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashBytesToScalarPayload {
                bytes: &oversized_raw,
            },
        ) != Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            actual_bytes: oversized_len,
        }) {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::OversizedPayloadRefusal,
                modulus_id,
                detail: String::from("oversized raw payload did not return PayloadBytesExceedMax"),
            });
        }

        if capability.hash_frame_to_scalar(
            HashFrameToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashFrameToScalarPayload {
                schema: &oversized_frame_schema,
                frame: &oversized_frame,
            },
        ) != Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            actual_bytes: expected_oversized_inner_bytes,
        }) {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::OversizedPayloadRefusal,
                modulus_id,
                detail: String::from(
                    "oversized serialized inner frame did not return PayloadBytesExceedMax",
                ),
            });
        }

        if capability.hash_frame_to_scalar(
            HashFrameToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashFrameToScalarPayload {
                schema: &two_field_schema,
                frame: &one_field_frame,
            },
        ) != Err(ScalarHashError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 2,
                actual_fields: 1,
            },
        )) {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::FrameSchemaMismatchRefusal,
                modulus_id,
                detail: String::from(
                    "field-count mismatch did not return CanonicalCodec(FieldCountMismatch)",
                ),
            });
        }

        if capability.hash_frame_to_scalar(
            HashFrameToScalarParams {
                modulus_id,
                domain_tag: domain_tag.clone(),
            },
            HashFrameToScalarPayload {
                schema: &three_field_schema,
                frame: &kind_mismatch_frame,
            },
        ) != Err(ScalarHashError::CanonicalCodec(
            CanonicalCodecError::FieldKindMismatch {
                index: 1,
                expected_kind: FieldKind::Uint64,
                actual_kind: FieldKind::Bool,
            },
        )) {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::FrameSchemaMismatchRefusal,
                modulus_id,
                detail: String::from(
                    "kind mismatch did not return CanonicalCodec(FieldKindMismatch at index 1)",
                ),
            });
        }

        verified = verified
            .checked_add(4)
            .expect("conformance case count fits in usize");
    }

    Ok(ScalarHashConformanceSuccessReturn {
        cases_verified: verified,
    })
}

fn verify_known_answer_vectors<H: IHashToScalarCapability>(
    capability: &H,
    vectors: &[ScalarHashKnownAnswerVector],
) -> ScalarHashConformanceReturn {
    let mut verified: usize = 0;

    for (index, vector) in vectors.iter().enumerate() {
        if vector.expected_scalar.modulus_id() != vector.modulus_id {
            return Err(ScalarHashConformanceError {
                failed_check: ScalarHashConformanceCheck::KnownAnswerVectorParity,
                modulus_id: vector.modulus_id,
                detail: format!(
                    "known-answer vector {index} expected_scalar modulus disagrees with vector modulus"
                ),
            });
        }
        let outcome = capability.hash_bytes_to_scalar(
            HashBytesToScalarParams {
                modulus_id: vector.modulus_id,
                domain_tag: vector.domain_tag.clone(),
            },
            HashBytesToScalarPayload {
                bytes: &vector.bytes,
            },
        );
        match outcome {
            Ok(ok) if ok.scalar == vector.expected_scalar => {
                verified = verified
                    .checked_add(1)
                    .expect("conformance case count fits in usize");
            }
            Ok(_) => {
                return Err(ScalarHashConformanceError {
                    failed_check: ScalarHashConformanceCheck::KnownAnswerVectorParity,
                    modulus_id: vector.modulus_id,
                    detail: format!(
                        "known-answer vector {index} produced scalar differing from expected_scalar"
                    ),
                });
            }
            Err(err) => {
                return Err(ScalarHashConformanceError {
                    failed_check: ScalarHashConformanceCheck::KnownAnswerVectorParity,
                    modulus_id: vector.modulus_id,
                    detail: format!("known-answer vector {index} returned unexpected error: {err}"),
                });
            }
        }
    }

    Ok(ScalarHashConformanceSuccessReturn {
        cases_verified: verified,
    })
}

fn arb_conformance_sample(
    schema: &FieldFrameSchema,
) -> BoxedStrategy<ProptestDomainAndFrameSample> {
    let frame_strategy = arb_field_frame_for_schema(schema);
    arb_scalar_hash_domain_tag()
        .prop_flat_map(move |domain_tag| {
            let frames_for_tag = frame_strategy.clone();
            collection::vec(any::<u8>(), 0..=96).prop_flat_map(move |raw_bytes| {
                let tag_clone = domain_tag.clone();
                frames_for_tag
                    .clone()
                    .prop_map(move |frame| ProptestDomainAndFrameSample {
                        domain_tag: tag_clone.clone(),
                        raw_bytes: raw_bytes.clone(),
                        frame,
                    })
            })
        })
        .boxed()
}

fn verify_seeded_proptest_samples<H: IHashToScalarCapability>(
    capability: &H,
    params: ScalarHashConformanceParams,
    schemas: &[FieldFrameSchema],
) -> ScalarHashConformanceReturn {
    if params.proptest_cases == 0 {
        return Ok(ScalarHashConformanceSuccessReturn { cases_verified: 0 });
    }
    let cases_per_pair =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let mut verified: usize = 0;

    for modulus_id in ScalarFieldModulusId::ALL {
        for schema in schemas {
            let config = Config {
                cases: params.proptest_cases,
                failure_persistence: None,
                ..Config::default()
            };
            let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
            let mut runner = TestRunner::new_with_rng(config, rng);
            let strategy = arb_conformance_sample(schema);
            let run_result = runner.run(&strategy, |sample| {
                verify_case_properties(
                    capability,
                    modulus_id,
                    &sample.domain_tag,
                    &sample.raw_bytes,
                    schema,
                    &sample.frame,
                )
                .map(|_| ())
                .map_err(|err| TestCaseError::fail(err.to_string()))
            });
            match run_result {
                Ok(()) => {
                    verified = verified
                        .checked_add(cases_per_pair)
                        .expect("conformance case count fits in usize");
                }
                Err(TestError::Fail(_reason, shrunk)) => {
                    verify_case_properties(
                        capability,
                        modulus_id,
                        &shrunk.domain_tag,
                        &shrunk.raw_bytes,
                        schema,
                        &shrunk.frame,
                    )?;
                }
                Err(TestError::Abort(_reason)) => {
                    let fallback_tag = build_scalar_hash_domain_tag(
                        ScalarHashDomainTagConstructorParamsOverrides::default(),
                    );
                    let fallback_frame = sample_min_frame_for_schema(schema);
                    verify_case_properties(
                        capability,
                        modulus_id,
                        &fallback_tag,
                        &[],
                        schema,
                        &fallback_frame,
                    )?;
                }
            }
        }
    }

    Ok(ScalarHashConformanceSuccessReturn {
        cases_verified: verified,
    })
}
