//! Unit tests for `run_hash_to_scalar_conformance` (`BRANCH-CONFORMANCE-VIOLATION` and
//! `BRANCH-CONFORMANCE-SUCCESS`).

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU8, Ordering};

use canonical_codec::field_frame::{
    EncodeFrameParamsOverrides, EncodeFramePayloadOverrides,
    FieldFrameCodecConstructorParamsOverrides, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, ICanonicalWordCodec,
    build_encode_frame_params, build_encode_frame_payload, build_field_frame,
    build_field_frame_codec, build_field_frame_schema,
};

use super::mock_proptest::reduce_be_mod_prime;
use super::{
    AlgorithmIdParams, AlgorithmIdParamsOverrides, AlgorithmIdPayload, AlgorithmIdPayloadOverrides,
    BN254_SCALAR_MODULUS_BE, EncodeDomainTaggedPayload, EncodeDomainTaggedPayloadDepsOverrides,
    EncodeDomainTaggedPayloadParamsOverrides, HashBytesToScalarParams,
    HashBytesToScalarParamsOverrides, HashBytesToScalarPayload, HashBytesToScalarPayloadOverrides,
    HashBytesToScalarReturn, HashBytesToScalarSuccessReturnOverrides, HashFrameToScalarParams,
    HashFrameToScalarParamsOverrides, HashFrameToScalarPayload, HashFrameToScalarPayloadOverrides,
    HashFrameToScalarReturn, HashFrameToScalarSuccessReturnOverrides, HashToScalarAlgorithmId,
    IHashToScalarCapability, MAX_SCALAR_HASH_PAYLOAD_BYTES, RawBytesDomainPayloadOverrides,
    SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement, ScalarFieldElementConstructorParamsOverrides,
    ScalarFieldModulusId, ScalarHashConformanceCheck, ScalarHashConformanceDeps,
    ScalarHashConformanceDepsOverrides, ScalarHashConformanceError,
    ScalarHashConformanceParamsOverrides, ScalarHashConformancePayload,
    ScalarHashConformancePayloadOverrides, ScalarHashConformanceReturn,
    ScalarHashConformanceSuccessReturn, ScalarHashDomainTagConstructorParamsOverrides,
    ScalarHashError, ScalarHashKnownAnswerVectorOverrides, StructuredFrameDomainPayloadOverrides,
    build_algorithm_id_params, build_algorithm_id_payload, build_encode_domain_tagged_payload_deps,
    build_encode_domain_tagged_payload_params, build_hash_bytes_to_scalar_params,
    build_hash_bytes_to_scalar_payload, build_hash_bytes_to_scalar_success_return,
    build_hash_frame_to_scalar_params, build_hash_frame_to_scalar_payload,
    build_hash_frame_to_scalar_success_return, build_raw_bytes_domain_payload,
    build_scalar_field_element, build_scalar_hash_conformance_deps,
    build_scalar_hash_conformance_params, build_scalar_hash_conformance_payload,
    build_scalar_hash_domain_tag, build_scalar_hash_known_answer_vector,
    build_structured_frame_domain_payload, encode_domain_tagged_payload,
    run_hash_to_scalar_conformance,
};

fn add_be_bytes(
    lhs: [u8; SCALAR_FIELD_BYTE_LENGTH],
    rhs: [u8; SCALAR_FIELD_BYTE_LENGTH],
) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    let mut out = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    let mut carry: u16 = 0;
    for rev_offset in 0..SCALAR_FIELD_BYTE_LENGTH {
        let idx = (SCALAR_FIELD_BYTE_LENGTH.saturating_sub(1)).saturating_sub(rev_offset);
        let sum = u16::from(lhs[idx])
            .saturating_add(u16::from(rhs[idx]))
            .saturating_add(carry);
        let low_byte = sum & 0x00FF_u16;
        out[idx] = u8::try_from(low_byte).expect("masked low byte fits in u8");
        carry = sum >> 8_u16;
    }
    out
}

fn polynomial_fold_mod_prime(
    framed_bytes: &[u8],
    modulus_be: [u8; SCALAR_FIELD_BYTE_LENGTH],
) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    let mut acc = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    for chunk in framed_bytes.chunks(30) {
        let doubled = reduce_be_mod_prime(add_be_bytes(acc, acc), modulus_be);
        let tripled = reduce_be_mod_prime(add_be_bytes(doubled, acc), modulus_be);
        let mut block = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
        block[1] = u8::try_from(chunk.len()).expect("chunk length <= 30 fits in u8");
        let start = SCALAR_FIELD_BYTE_LENGTH.saturating_sub(chunk.len());
        block[start..SCALAR_FIELD_BYTE_LENGTH].copy_from_slice(chunk);
        let reduced_block = reduce_be_mod_prime(block, modulus_be);
        acc = reduce_be_mod_prime(add_be_bytes(tripled, reduced_block), modulus_be);
    }
    reduce_be_mod_prime(add_be_bytes(acc, BN254_SCALAR_MODULUS_BE), modulus_be)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestDefectKind {
    ValidReference,
    WrongAlgorithm,
    UnreducedForRequestedModulus,
    NonDeterministicCounter,
    IgnoresDomainTag,
    ConstantPayloadDigest,
    CollidesRawWithStructured,
    MismatchedReturnedModulusId,
    SameBytesAcrossModuli,
    TruncatesOversizedPayload,
    IgnoresFrameSchemaMismatch,
}

struct ConfigurableTestHasher {
    defect: TestDefectKind,
    counter: AtomicU8,
}

impl ConfigurableTestHasher {
    fn new(defect: TestDefectKind) -> Self {
        Self {
            defect,
            counter: AtomicU8::new(0),
        }
    }

    fn digest_framed_bytes(
        &self,
        requested_modulus: ScalarFieldModulusId,
        framed_bytes: &[u8],
    ) -> ScalarFieldElement {
        if self.defect == TestDefectKind::UnreducedForRequestedModulus
            && requested_modulus == ScalarFieldModulusId::Bn254
        {
            return build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                canonical_be_bytes: Some([0x50_u8; SCALAR_FIELD_BYTE_LENGTH]),
            });
        }
        let output_modulus = if self.defect == TestDefectKind::MismatchedReturnedModulusId {
            ScalarFieldModulusId::Bn254
        } else {
            requested_modulus
        };
        let arithmetic_modulus = if self.defect == TestDefectKind::MismatchedReturnedModulusId
            || self.defect == TestDefectKind::SameBytesAcrossModuli
        {
            BN254_SCALAR_MODULUS_BE
        } else {
            requested_modulus.modulus_be_bytes()
        };
        let reduced = if self.defect == TestDefectKind::NonDeterministicCounter {
            let tick = self.counter.fetch_add(1, Ordering::SeqCst);
            let mut tagged = framed_bytes.to_vec();
            tagged.push(tick);
            polynomial_fold_mod_prime(&tagged, arithmetic_modulus)
        } else {
            polynomial_fold_mod_prime(framed_bytes, arithmetic_modulus)
        };
        build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
            modulus_id: Some(output_modulus),
            canonical_be_bytes: Some(reduced),
        })
    }
}

impl IHashToScalarCapability for ConfigurableTestHasher {
    fn algorithm_id(
        &self,
        _params: AlgorithmIdParams,
        _payload: AlgorithmIdPayload,
    ) -> HashToScalarAlgorithmId {
        if self.defect == TestDefectKind::WrongAlgorithm {
            HashToScalarAlgorithmId::Keccak256
        } else {
            HashToScalarAlgorithmId::CShake256Wide
        }
    }

    fn hash_bytes_to_scalar(
        &self,
        params: HashBytesToScalarParams,
        payload: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn {
        let effective_tag = if self.defect == TestDefectKind::IgnoresDomainTag {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
                tag: Some(String::from("fixed-tag")),
            })
        } else {
            params.domain_tag
        };
        let effective_slice: &[u8] = if self.defect == TestDefectKind::ConstantPayloadDigest {
            b"constant"
        } else if self.defect == TestDefectKind::TruncatesOversizedPayload
            && payload.bytes.len() > MAX_SCALAR_HASH_PAYLOAD_BYTES
        {
            &payload.bytes[..64]
        } else {
            payload.bytes
        };
        let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
        let framed = encode_domain_tagged_payload(
            &deps,
            build_encode_domain_tagged_payload_params(EncodeDomainTaggedPayloadParamsOverrides {
                domain_tag: Some(effective_tag),
            }),
            EncodeDomainTaggedPayload::RawBytes(build_raw_bytes_domain_payload(
                effective_slice,
                RawBytesDomainPayloadOverrides,
            )),
        )?;
        let scalar = self.digest_framed_bytes(params.modulus_id, &framed.framed_bytes);
        Ok(build_hash_bytes_to_scalar_success_return(
            HashBytesToScalarSuccessReturnOverrides {
                scalar: Some(scalar),
            },
        ))
    }

    fn hash_frame_to_scalar(
        &self,
        params: HashFrameToScalarParams,
        payload: HashFrameToScalarPayload<'_>,
    ) -> HashFrameToScalarReturn {
        if self.defect == TestDefectKind::CollidesRawWithStructured {
            let codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
            let inner = codec.encode_frame(
                build_encode_frame_params(EncodeFrameParamsOverrides {
                    schema: Some(payload.schema.clone()),
                }),
                build_encode_frame_payload(payload.frame, EncodeFramePayloadOverrides),
            )?;
            let raw_out = self.hash_bytes_to_scalar(
                build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                    modulus_id: Some(params.modulus_id),
                    domain_tag: Some(params.domain_tag),
                }),
                build_hash_bytes_to_scalar_payload(&inner.bytes, HashBytesToScalarPayloadOverrides),
            )?;
            return Ok(build_hash_frame_to_scalar_success_return(
                HashFrameToScalarSuccessReturnOverrides {
                    scalar: Some(raw_out.scalar),
                },
            ));
        }
        let effective_tag = if self.defect == TestDefectKind::IgnoresDomainTag {
            build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
                tag: Some(String::from("fixed-tag")),
            })
        } else {
            params.domain_tag
        };
        let deps = build_encode_domain_tagged_payload_deps(EncodeDomainTaggedPayloadDepsOverrides);
        let framed_outcome = encode_domain_tagged_payload(
            &deps,
            build_encode_domain_tagged_payload_params(EncodeDomainTaggedPayloadParamsOverrides {
                domain_tag: Some(effective_tag),
            }),
            EncodeDomainTaggedPayload::StructuredFrame(build_structured_frame_domain_payload(
                payload.schema,
                payload.frame,
                StructuredFrameDomainPayloadOverrides,
            )),
        );
        let framed = match framed_outcome {
            Ok(ok) => ok,
            Err(ScalarHashError::CanonicalCodec(_))
                if self.defect == TestDefectKind::IgnoresFrameSchemaMismatch =>
            {
                let scalar =
                    self.digest_framed_bytes(params.modulus_id, b"ignored-schema-mismatch");
                return Ok(build_hash_frame_to_scalar_success_return(
                    HashFrameToScalarSuccessReturnOverrides {
                        scalar: Some(scalar),
                    },
                ));
            }
            Err(err) => return Err(err),
        };
        let scalar = self.digest_framed_bytes(params.modulus_id, &framed.framed_bytes);
        Ok(build_hash_frame_to_scalar_success_return(
            HashFrameToScalarSuccessReturnOverrides {
                scalar: Some(scalar),
            },
        ))
    }
}

/// Covers: CR-08, CR-10, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_hash_to_scalar_conformance halts with Err(ScalarHashConformanceError) recording exact failed_check, modulus_id, and detail across all ten ScalarHashConformanceCheck variants.
/// Arrange: table of eleven built ScalarHashConformanceDeps and ScalarHashConformancePayload setups covering all ten ScalarHashConformanceCheck::ALL checks (including both modulus-id binding and counter-sweep sensitivity).
/// Act: invoke run_hash_to_scalar_conformance on each row's built deps, params, and payload.
/// Assert: every row returns Err(ScalarHashConformanceError) matching the exact independent expected check, modulus, and diagnostic detail string, and Display contains the check's canonical name.
#[test]
fn run_hash_to_scalar_conformance_halts_at_each_of_all_ten_contract_violations() {
    // Arrange
    struct ViolationCase {
        case_name: &'static str,
        branch_tag: &'static str,
        deps: ScalarHashConformanceDeps<ConfigurableTestHasher>,
        payload: ScalarHashConformancePayload,
        expected_check: ScalarHashConformanceCheck,
        expected_modulus: ScalarFieldModulusId,
        expected_detail: &'static str,
    }
    let params = build_scalar_hash_conformance_params(ScalarHashConformanceParamsOverrides {
        expected_algorithm_id: Some(HashToScalarAlgorithmId::CShake256Wide),
        proptest_cases: Some(2),
        seed: None,
    });
    let mismatch_kat =
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: None,
            bytes: Some(vec![0x01, 0x02, 0x03]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([0_u8; SCALAR_FIELD_BYTE_LENGTH]),
                },
            )),
        });
    let cases = [
        ViolationCase {
            case_name: "violation_algorithm_id_match",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::WrongAlgorithm),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::AlgorithmIdMatch,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "expected algorithm cshake256_wide_mod_order, got keccak256_mod_order",
        },
        ViolationCase {
            case_name: "violation_canonical_modulus_bounds",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::UnreducedForRequestedModulus),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::CanonicalModulusBounds,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "hash_bytes_to_scalar primary: returned scalar bytes are not reduced below bn254_scalar_field",
        },
        ViolationCase {
            case_name: "violation_deterministic_repeatability",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::NonDeterministicCounter),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::DeterministicRepeatability,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "hash_bytes_to_scalar produced divergent outputs on identical inputs",
        },
        ViolationCase {
            case_name: "violation_domain_tag_separation",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::IgnoresDomainTag),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::DomainTagSeparation,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "hash_bytes_to_scalar collided across distinct ScalarHashDomainTag values",
        },
        ViolationCase {
            case_name: "violation_payload_sensitivity",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::ConstantPayloadDigest),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::PayloadSensitivity,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "hash_bytes_to_scalar collided across distinct raw byte slices",
        },
        ViolationCase {
            case_name: "violation_raw_bytes_vs_structured_frame_separation",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::CollidesRawWithStructured),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::RawBytesVsStructuredFrameSeparation,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "raw bytes identical to serialized FieldFrame collided with hash_frame_to_scalar",
        },
        ViolationCase {
            case_name: "violation_modulus_parameter_binding",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::MismatchedReturnedModulusId),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::ModulusParameterSensitivity,
            expected_modulus: ScalarFieldModulusId::Bls12381,
            expected_detail: "hash_bytes_to_scalar primary: expected scalar modulus bls12_381_scalar_field, got bn254_scalar_field",
        },
        ViolationCase {
            case_name: "violation_modulus_parameter_counter_sweep",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::SameBytesAcrossModuli),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::ModulusParameterSensitivity,
            expected_modulus: ScalarFieldModulusId::Bls12381,
            expected_detail: "deterministic counter sweep produced identical canonical_be_bytes across Bn254 and Bls12381",
        },
        ViolationCase {
            case_name: "violation_oversized_payload_refusal",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::TruncatesOversizedPayload),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::OversizedPayloadRefusal,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "oversized raw payload did not return PayloadBytesExceedMax",
        },
        ViolationCase {
            case_name: "violation_frame_schema_mismatch_refusal",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::IgnoresFrameSchemaMismatch),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(
                ScalarHashConformancePayloadOverrides::default(),
            ),
            expected_check: ScalarHashConformanceCheck::FrameSchemaMismatchRefusal,
            expected_modulus: ScalarFieldModulusId::Bn254,
            expected_detail: "field-count mismatch did not return CanonicalCodec(FieldCountMismatch)",
        },
        ViolationCase {
            case_name: "violation_known_answer_vector_parity",
            branch_tag: "BRANCH-CONFORMANCE-VIOLATION",
            deps: build_scalar_hash_conformance_deps(
                ConfigurableTestHasher::new(TestDefectKind::ValidReference),
                ScalarHashConformanceDepsOverrides,
            ),
            payload: build_scalar_hash_conformance_payload(ScalarHashConformancePayloadOverrides {
                known_answer_vectors: Some(vec![mismatch_kat]),
                ..ScalarHashConformancePayloadOverrides::default()
            }),
            expected_check: ScalarHashConformanceCheck::KnownAnswerVectorParity,
            expected_modulus: ScalarFieldModulusId::Bls12381,
            expected_detail: "known-answer vector 0 produced scalar differing from expected_scalar",
        },
    ];

    // Act
    let outcomes: Vec<(
        &'static str,
        &'static str,
        ScalarHashConformanceReturn,
        ScalarHashConformanceCheck,
        ScalarFieldModulusId,
        &'static str,
    )> = cases
        .into_iter()
        .map(|case| {
            let outcome = run_hash_to_scalar_conformance(&case.deps, params, case.payload);
            (
                case.case_name,
                case.branch_tag,
                outcome,
                case.expected_check,
                case.expected_modulus,
                case.expected_detail,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected_check, expected_modulus, expected_detail) in
        outcomes
    {
        let err = outcome.expect_err("defective capability must fail conformance");
        assert_eq!(
            err,
            ScalarHashConformanceError {
                failed_check: expected_check,
                modulus_id: expected_modulus,
                detail: String::from(expected_detail),
            },
            "{case_name} ({branch_tag})"
        );
        assert!(
            err.to_string().contains(expected_check.name()),
            "{case_name} ({branch_tag})"
        );
    }
} // run_hash_to_scalar_conformance_halts_at_each_of_all_ten_contract_violations

/// Covers: CR-08, CR-10, BRANCH-CONFORMANCE-SUCCESS
/// Contract: run_hash_to_scalar_conformance returns Ok(ScalarHashConformanceSuccessReturn { cases_verified }) when an IHashToScalarCapability satisfies all ten checks across persisted regressions, boundary fixtures, refusal checks, modulus sweeps, independent known-answer vectors, and proptest samples.
/// Arrange: built ScalarHashConformanceDeps with ConfigurableTestHasher(ValidReference), built ScalarHashConformanceParams (proptest_cases 6), built ScalarHashConformancePayload with two independent literal known-answer vectors (Bn254 on ("!", &[0xAB]) and Bls12381 on ("!", &[])), and built hash_frame_to_scalar and algorithm_id params and payloads.
/// Act: invoke hash_frame_to_scalar, algorithm_id, and run_hash_to_scalar_conformance.
/// Assert: frame_probe binds Bn254, reported_alg equals CShake256Wide, and conformance returns Ok(ScalarHashConformanceSuccessReturn { cases_verified: 79 }).
#[test]
fn run_hash_to_scalar_conformance_succeeds_on_valid_capability_with_regressions_and_kats() {
    // Arrange
    let independent_bn254_kat_bytes: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
        0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x03, 0x02, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x01, 0x21, 0x0A, 0x00, 0x00, 0x00,
        0x01, 0xAB,
    ];
    let independent_bls12_381_kat_bytes: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
        0x30, 0x73, 0x4E, 0x72, 0xE1, 0x31, 0xA0, 0x29, 0xB8, 0x50, 0x45, 0xB6, 0x81, 0x81, 0x58,
        0x5D, 0x28, 0x33, 0xEB, 0x4A, 0x79, 0xC3, 0x70, 0x91, 0x43, 0xE3, 0x16, 0x9D, 0xF0, 0x00,
        0x00, 0x01,
    ];
    let deps = build_scalar_hash_conformance_deps(
        ConfigurableTestHasher::new(TestDefectKind::ValidReference),
        ScalarHashConformanceDepsOverrides,
    );
    let params = build_scalar_hash_conformance_params(ScalarHashConformanceParamsOverrides {
        expected_algorithm_id: Some(HashToScalarAlgorithmId::CShake256Wide),
        proptest_cases: Some(6),
        seed: None,
    });
    let bang_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("!")),
    });
    let bn254_kat = build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bn254),
        domain_tag: Some(bang_tag.clone()),
        bytes: Some(vec![0xAB_u8]),
        expected_scalar: Some(build_scalar_field_element(
            ScalarFieldElementConstructorParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                canonical_be_bytes: Some(independent_bn254_kat_bytes),
            },
        )),
    });
    let bls12_381_kat =
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(bang_tag),
            bytes: Some(Vec::new()),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(independent_bls12_381_kat_bytes),
                },
            )),
        });
    let payload = build_scalar_hash_conformance_payload(ScalarHashConformancePayloadOverrides {
        known_answer_vectors: Some(vec![bn254_kat, bls12_381_kat]),
        ..ScalarHashConformancePayloadOverrides::default()
    });
    let sample_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default());
    let sample_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint64(7),
            FieldValue::Bytes(vec![0x11_u8]),
        ]),
    });
    let frame_probe_params =
        build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides::default());
    let frame_probe_payload = build_hash_frame_to_scalar_payload(
        &sample_schema,
        &sample_frame,
        HashFrameToScalarPayloadOverrides,
    );
    let alg_params = build_algorithm_id_params(AlgorithmIdParamsOverrides);
    let alg_payload = build_algorithm_id_payload(AlgorithmIdPayloadOverrides);

    // Act
    let frame_probe_outcome = deps
        .capability
        .hash_frame_to_scalar(frame_probe_params, frame_probe_payload);
    let reported_alg = deps.capability.algorithm_id(alg_params, alg_payload);
    let outcome = run_hash_to_scalar_conformance(&deps, params, payload);

    // Assert
    let frame_probe =
        frame_probe_outcome.expect("valid built hash_frame_to_scalar params and payload succeed");
    assert_eq!(frame_probe.scalar.modulus_id(), ScalarFieldModulusId::Bn254);
    assert_eq!(reported_alg, HashToScalarAlgorithmId::CShake256Wide);
    assert_eq!(
        outcome,
        Ok(ScalarHashConformanceSuccessReturn { cases_verified: 79 })
    );
} // run_hash_to_scalar_conformance_succeeds_on_valid_capability_with_regressions_and_kats
