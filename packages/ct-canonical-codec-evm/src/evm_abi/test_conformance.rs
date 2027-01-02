//! Conformance-runner and persisted regression-replay `proptest` tests for `EvmAbiCodec` and
//! `arb_malformed_evm_abi_bytes`.

#![allow(clippy::expect_used, clippy::panic)]

use ct_canonical_frame::field_frame::{
    ByteLengthBoundsOverrides, CodecConformanceDepsOverrides, CodecConformanceParamsOverrides,
    CodecConformancePayloadOverrides, CodecConformanceRegressionCaseOverrides,
    CodecConformanceSuccessReturn, DecodeFrameParamsOverrides, DecodeFramePayloadOverrides,
    EncodeFrameParamsOverrides, EncodeFramePayloadOverrides, FieldDescriptor,
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides, FieldValue,
    ICanonicalWordCodec, arb_field_frame_for_schema, build_byte_length_bounds,
    build_codec_conformance_deps, build_codec_conformance_params, build_codec_conformance_payload,
    build_codec_conformance_regression_case, build_decode_frame_params, build_decode_frame_payload,
    build_encode_frame_params, build_encode_frame_payload, build_field_frame,
    build_field_frame_schema, run_canonical_word_codec_conformance,
};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    EVM_ABI_WORD_BYTES, EvmAbiCodecConstructorParamsOverrides,
    MalformedEvmAbiStrategyParamsOverrides, arb_malformed_evm_abi_bytes, build_evm_abi_codec,
    build_malformed_evm_abi_strategy_params,
};

const EVM_ABI_PROPTEST_SEED: [u8; 32] = [0x5E_u8; 32];

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-EVM-ABI-ENCODE-SUCCESS, BRANCH-EVM-ABI-DECODE-SUCCESS
/// Contract: run_canonical_word_codec_conformance and arb_field_frame_for_schema verify EvmAbiCodec round-trip, word-alignment, determinism, and universal refusals across persisted regressions and seeded samples.
/// Arrange: EvmAbiCodec, default CodecConformancePayload augmented with an interleaved [Bytes20, Bytes64, Bytes(0..=65), Bytes(0..=33)] schema and EVM ABI boundary regression cases (0B, 31B, 32B, 33B, 64B dynamic payloads).
/// Act: invoke run_canonical_word_codec_conformance with proptest_cases 24 and verify 32-byte word alignment over arb_field_frame_for_schema samples.
/// Assert: conformance runner returns Ok(CodecConformanceSuccessReturn { cases_verified: 96 }) and every generated encoding is an exact multiple of EVM_ABI_WORD_BYTES.
#[test]
fn run_canonical_word_codec_conformance_verifies_evm_abi_codec_with_persisted_regressions() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let b0_65 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(65),
    });
    let b0_33 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(33),
    });
    let interleaved_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(b0_65),
            FieldDescriptor::Bytes(b0_33),
        ]),
        max_encoded_bytes: Some(4096),
    });
    let mut base_payload =
        build_codec_conformance_payload(CodecConformancePayloadOverrides::default());
    base_payload.schemas.push(interleaved_schema.clone());
    for (first_len, second_len) in [(0_usize, 0_usize), (31, 1), (32, 32), (33, 33), (64, 15)] {
        base_payload
            .regression_cases
            .push(build_codec_conformance_regression_case(
                CodecConformanceRegressionCaseOverrides {
                    schema: Some(interleaved_schema.clone()),
                    frame: Some(build_field_frame(FieldFrameConstructorParamsOverrides {
                        fields: Some(vec![
                            FieldValue::Bytes20([0xA5_u8; 20]),
                            FieldValue::Bytes64([0x5A_u8; 64]),
                            FieldValue::Bytes(vec![0xC3_u8; first_len]),
                            FieldValue::Bytes(vec![0x3C_u8; second_len]),
                        ]),
                    })),
                },
            ));
    }
    let deps = build_codec_conformance_deps(&codec, CodecConformanceDepsOverrides);
    let params = build_codec_conformance_params(CodecConformanceParamsOverrides {
        proptest_cases: Some(24),
        seed: Some(EVM_ABI_PROPTEST_SEED),
    });

    // Act
    let conformance_outcome = run_canonical_word_codec_conformance(&deps, params, base_payload);
    let frame_strategy = arb_field_frame_for_schema(&interleaved_schema);
    let mut alignment_runner = TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &EVM_ABI_PROPTEST_SEED),
    );
    let alignment_outcome = alignment_runner.run(&frame_strategy, |frame| {
        let encoded = codec
            .encode_frame(
                build_encode_frame_params(EncodeFrameParamsOverrides {
                    schema: Some(interleaved_schema.clone()),
                }),
                build_encode_frame_payload(&frame, EncodeFramePayloadOverrides),
            )
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if !encoded.bytes.len().is_multiple_of(EVM_ABI_WORD_BYTES) {
            return Err(TestCaseError::fail(
                "encoded EVM ABI frame length was not a multiple of 32 bytes",
            ));
        }
        Ok(())
    });

    // Assert
    // 9 regressions (4 base + 5 EVM ABI boundary) + 6 min/max boundary frames (3 schemas * 2) + 9 universal refusals + 72 proptest samples (3 * 24) = 96.
    assert_eq!(
        conformance_outcome,
        Ok(CodecConformanceSuccessReturn { cases_verified: 96 })
    );
    assert_eq!(alignment_outcome, Ok(()));
} // run_canonical_word_codec_conformance_verifies_evm_abi_codec_with_persisted_regressions

/// Covers: XA-01@v2, CR-09, LC-13, BRANCH-PROPTEST-MALFORMED-EVM-ABI-BYTES-STRATEGY
/// Contract: arb_malformed_evm_abi_bytes replays persisted malformed EVM ABI regressions first and emits shrinking corrupt vectors always refused by EvmAbiCodec::decode_frame.
/// Arrange: built EvmAbiCodec and a 2-case table ("default_schema" and "all_kinds_exact_32b_dynamic" with an exact 32-byte dynamic payload seed) pairing persisted malformed EVM ABI regression vectors across all corruption classes with MalformedEvmAbiStrategyParams.
/// Act: for each case, replay every persisted malformed regression vector through EvmAbiCodec::decode_frame ahead of a seeded proptest TestRunner run (128 cases) over arb_malformed_evm_abi_bytes, collecting (case_name, replay_outcomes, run_outcome).
/// Assert: for every case, every replay_outcome is Err and run_outcome equals Ok(()).
#[test]
fn arb_malformed_evm_abi_bytes_replays_persisted_regressions_and_refuses_all_generated_vectors() {
    // Arrange
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let default_params =
        build_malformed_evm_abi_strategy_params(MalformedEvmAbiStrategyParamsOverrides::default());
    let default_schema = default_params.schema.clone();
    let canonical_default = default_params.canonical_bytes.clone();

    let mut bad_bool = canonical_default.clone();
    bad_bool[31] = 2;
    let mut bad_uint64_pad = canonical_default.clone();
    bad_uint64_pad[32] = 1;
    let mut bad_dyn_offset = canonical_default.clone();
    bad_dyn_offset[95] = 128;
    let mut bad_dyn_upper_len = canonical_default.clone();
    bad_dyn_upper_len[96] = 1;
    let mut bad_dyn_oob_len = canonical_default.clone();
    bad_dyn_oob_len[127] = 65;
    let mut bad_dyn_tail_pad = canonical_default.clone();
    if let Some(last) = bad_dyn_tail_pad.last_mut() {
        *last = 0x7F;
    }
    let mut trailing_word = canonical_default.clone();
    trailing_word.extend_from_slice(&[0_u8; 32]);

    let default_persisted_regressions = vec![
        vec![0_u8; default_schema.max_encoded_bytes().saturating_add(1)],
        Vec::new(),
        canonical_default[..48].to_vec(),
        canonical_default[..canonical_default.len().saturating_sub(1)].to_vec(),
        trailing_word,
        bad_bool,
        bad_uint64_pad,
        bad_dyn_offset,
        bad_dyn_upper_len,
        bad_dyn_oob_len,
        canonical_default[..112].to_vec(),
        bad_dyn_tail_pad,
    ];

    let exact_32_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(32),
    });
    let all_kinds_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint256,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(exact_32_bounds),
        ]),
        max_encoded_bytes: Some(1024),
    });
    let exact_32_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Uint8(1),
            FieldValue::Uint16(2),
            FieldValue::Uint32(3),
            FieldValue::Uint64(4),
            FieldValue::Uint256([5_u8; 32]),
            FieldValue::Bytes20([6_u8; 20]),
            FieldValue::Bytes32([7_u8; 32]),
            FieldValue::Bytes64([8_u8; 64]),
            FieldValue::Bytes(vec![9_u8; 32]),
        ]),
    });
    let exact_32_canonical = codec
        .encode_frame(
            build_encode_frame_params(EncodeFrameParamsOverrides {
                schema: Some(all_kinds_schema.clone()),
            }),
            build_encode_frame_payload(&exact_32_frame, EncodeFramePayloadOverrides),
        )
        .expect("all-kinds exact-32-byte dynamic frame encodes canonically")
        .bytes;
    let mut bad_bytes20_right_pad = exact_32_canonical.clone();
    bad_bytes20_right_pad[192 + 20] = 0x01;
    let all_kinds_params =
        build_malformed_evm_abi_strategy_params(MalformedEvmAbiStrategyParamsOverrides {
            schema: Some(all_kinds_schema),
            canonical_bytes: Some(exact_32_canonical),
        });
    let cases = [
        // BRANCH-PROPTEST-MALFORMED-EVM-ABI-BYTES-STRATEGY
        (
            "default_schema",
            default_persisted_regressions,
            default_params,
        ),
        // BRANCH-PROPTEST-MALFORMED-EVM-ABI-BYTES-STRATEGY
        (
            "all_kinds_exact_32b_dynamic",
            vec![bad_bytes20_right_pad],
            all_kinds_params,
        ),
    ];

    // Act
    let mut case_outcomes = Vec::with_capacity(cases.len());
    for (case_name, persisted_regressions, strategy_params) in cases {
        let schema = strategy_params.schema.clone();
        let mut replay_outcomes = Vec::with_capacity(persisted_regressions.len());
        for regression_bytes in &persisted_regressions {
            replay_outcomes.push(codec.decode_frame(
                build_decode_frame_params(DecodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_decode_frame_payload(regression_bytes, DecodeFramePayloadOverrides),
            ));
        }

        let strategy = arb_malformed_evm_abi_bytes(strategy_params);
        let mut runner = TestRunner::new_with_rng(
            Config {
                cases: 128,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &EVM_ABI_PROPTEST_SEED),
        );
        let run_outcome = runner.run(&strategy, |corrupt_bytes| {
            let decoded = codec.decode_frame(
                build_decode_frame_params(DecodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_decode_frame_payload(&corrupt_bytes, DecodeFramePayloadOverrides),
            );
            if decoded.is_ok() {
                return Err(TestCaseError::fail(
                    "malformed EVM ABI wire bytes unexpectedly decoded Ok",
                ));
            }
            Ok(())
        });
        case_outcomes.push((case_name, replay_outcomes, run_outcome));
    }

    // Assert
    for (case_name, replay_outcomes, run_outcome) in case_outcomes {
        for (idx, replay_outcome) in replay_outcomes.iter().enumerate() {
            assert!(
                replay_outcome.is_err(),
                "case {case_name}: persisted malformed EVM ABI regression fixture {idx} unexpectedly decoded Ok",
            );
        }
        assert_eq!(run_outcome, Ok(()), "case failed: {case_name}");
    }
} // arb_malformed_evm_abi_bytes_replays_persisted_regressions_and_refuses_all_generated_vectors
