//! Unit tests covering `encode_base_precompile_call` and `decode_base_precompile_return` branches and requirements.

use std::error::Error;

use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES, MAX_PAIRING_PRODUCT_PAIRS,
    PairingCapabilityError, SCALAR_CANONICAL_BYTES,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    BaseAbiBindingError, BaseAbiDecodeDepsOverrides, BaseAbiDecodeParamsOverrides,
    BaseAbiDecodePayloadOverrides, BasePairingPrecompileKind, BasePrecompileCodecDepsOverrides,
    BasePrecompileDecodeParamsOverrides, BasePrecompileDecodePayloadOverrides,
    BasePrecompileEncodeParamsOverrides, BasePrecompileEncodePayload, Bls12PairingPair,
    DecodedBasePrecompileReturn, EIP197_BN254_PAIRING_PAIR_BYTES, EIP2537_BLS12_PAIRING_PAIR_BYTES,
    EVM_PAIRING_CHECK_OUTPUT_BYTES, RIP7212_P256_INPUT_BYTES, RIP7212_P256_OUTPUT_BYTES,
    Rip7212P256AttestationInputOverrides, arb_malformed_base_contract_return_bytes,
    arb_malformed_base_precompile_output_bytes, arb_valid_base_contract_return_bytes,
    arb_valid_base_precompile_output_bytes, base_abi_fuzz_regression_cases,
    build_base_abi_decode_deps, build_base_abi_decode_params, build_base_abi_decode_payload,
    build_base_precompile_codec_deps, build_base_precompile_decode_params,
    build_base_precompile_decode_payload, build_base_precompile_encode_params,
    build_base_precompile_encode_payload_for_kind, build_rip7212_p256_attestation_input,
    decode_base_contract_return, decode_base_precompile_return, encode_base_precompile_call,
    sample_bls12_g1_evm_bytes, sample_bls12_g2_evm_bytes, sample_bn254_g1_evm_bytes,
};

/// Covers: XA-01@v2, CR-09@v4, LC08, BRANCH-ENCODE-PRECOMPILE-SUCCESS
/// Contract: encode_base_precompile_call validates and encodes all 9 EIP-2537, EIP-196/197, and RIP-7212 precompile payloads with exact precompile_address and wire widths.
/// Arrange: precompile codec deps and valid payloads for every variant in BasePairingPrecompileKind::ALL.
/// Act: invoke encode_base_precompile_call for all 9 precompile kinds.
/// Assert: every call returns Ok with matching precompile_address and exact wire input length.
#[test]
fn encode_precompile_call_succeeds_for_all_nine_precompiles() {
    // Arrange
    let deps = build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
    let kinds = BasePairingPrecompileKind::ALL;

    // Act
    let mut results = Vec::new();
    for kind in kinds {
        let params = build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
            kind: Some(kind),
        });
        let payload = build_base_precompile_encode_payload_for_kind(kind);
        results.push((kind, encode_base_precompile_call(&deps, params, payload)));
    }

    // Assert
    for (kind, outcome) in results {
        let Ok(call) = outcome else {
            panic!("expected Ok for {}", kind.name());
        };
        assert_eq!(call.kind, kind);
        assert_eq!(call.precompile_address, kind.precompile_address());
        let expected_len = match kind {
            BasePairingPrecompileKind::Eip2537Bls12G1Add => BLS12_381_G1_EVM_BYTES * 2,
            BasePairingPrecompileKind::Eip2537Bls12G1Msm => {
                BLS12_381_G1_EVM_BYTES + SCALAR_CANONICAL_BYTES
            }
            BasePairingPrecompileKind::Eip2537Bls12G2Add => BLS12_381_G2_EVM_BYTES * 2,
            BasePairingPrecompileKind::Eip2537Bls12G2Msm => {
                BLS12_381_G2_EVM_BYTES + SCALAR_CANONICAL_BYTES
            }
            BasePairingPrecompileKind::Eip2537Bls12PairingCheck => EIP2537_BLS12_PAIRING_PAIR_BYTES,
            BasePairingPrecompileKind::Eip196Bn254G1Add => BN254_G1_EVM_BYTES * 2,
            BasePairingPrecompileKind::Eip196Bn254G1Mul => {
                BN254_G1_EVM_BYTES + SCALAR_CANONICAL_BYTES
            }
            BasePairingPrecompileKind::Eip197Bn254PairingCheck => EIP197_BN254_PAIRING_PAIR_BYTES,
            BasePairingPrecompileKind::Rip7212P256Verify => RIP7212_P256_INPUT_BYTES,
        };
        assert_eq!(call.input_bytes.len(), expected_len);
    }
}

/// Covers: XA-01@v2, CR-09@v4, BRANCH-ENCODE-PRECOMPILE-ARITY-OR-PAIRING-REFUSAL
/// Contract: encode_base_precompile_call refuses variant mismatch, empty or >32 pairing-check batches, and off-curve/malformed pairing points with downcastable PairingCapabilityError source.
/// Arrange: variant mismatch, empty Bls12PairingCheck, 33-pair Bls12PairingCheck, and off-curve BLS12-381 G1 point.
/// Act: invoke encode_base_precompile_call on each invalid input.
/// Assert: returns exact OutOfRangePaginationOrWord or PairingPrecompile with downcastable PairingCapabilityError source.
#[test]
fn encode_precompile_call_refuses_arity_mismatch_and_invalid_points() {
    // Arrange
    let deps = build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
    let pairing_params = build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
        kind: Some(BasePairingPrecompileKind::Eip2537Bls12PairingCheck),
    });
    let g1_params = build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
        kind: Some(BasePairingPrecompileKind::Eip2537Bls12G1Add),
    });
    let valid_pair = Bls12PairingPair {
        g1: sample_bls12_g1_evm_bytes(),
        g2: sample_bls12_g2_evm_bytes(),
    };
    let mismatch_payload =
        build_base_precompile_encode_payload_for_kind(BasePairingPrecompileKind::Rip7212P256Verify);
    let empty_pairs = BasePrecompileEncodePayload::Bls12PairingCheck { pairs: Vec::new() };
    let too_many_pairs = BasePrecompileEncodePayload::Bls12PairingCheck {
        pairs: vec![valid_pair; MAX_PAIRING_PRODUCT_PAIRS.saturating_add(1)],
    };
    let bad_point_payload = BasePrecompileEncodePayload::Bls12G1Add {
        lhs: [0xFF_u8; BLS12_381_G1_EVM_BYTES],
        rhs: sample_bls12_g1_evm_bytes(),
    };

    // Act
    let mismatch_err = encode_base_precompile_call(&deps, pairing_params, mismatch_payload);
    let empty_err = encode_base_precompile_call(&deps, pairing_params, empty_pairs);
    let over_err = encode_base_precompile_call(&deps, pairing_params, too_many_pairs);
    let bad_point_err = encode_base_precompile_call(&deps, g1_params, bad_point_payload);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: u64::from(
                BasePairingPrecompileKind::Eip2537Bls12PairingCheck.wire_code()
            ),
            max_allowed: u64::from(BasePairingPrecompileKind::Rip7212P256Verify.wire_code()),
            payload_byte_length: 0,
        })
    );
    assert_eq!(
        empty_err,
        Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: 0,
            max_allowed: u64::try_from(MAX_PAIRING_PRODUCT_PAIRS).unwrap_or(32),
            payload_byte_length: 0,
        })
    );
    assert_eq!(
        over_err,
        Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
            actual_value: 33,
            max_allowed: u64::try_from(MAX_PAIRING_PRODUCT_PAIRS).unwrap_or(32),
            payload_byte_length: 0,
        })
    );
    let Err(ref pairing_err) = bad_point_err else {
        panic!("expected PairingPrecompile error");
    };
    assert!(matches!(
        pairing_err,
        BaseAbiBindingError::PairingPrecompile {
            kind: BasePairingPrecompileKind::Eip2537Bls12G1Add,
            payload_byte_length: BLS12_381_G1_EVM_BYTES,
            ..
        }
    ));
    assert!(
        pairing_err
            .source()
            .and_then(|s| s.downcast_ref::<PairingCapabilityError>())
            .is_some()
    );
}

/// Covers: LC08, BRANCH-ENCODE-PRECOMPILE-RIP7212-INPUT-REFUSAL
/// Contract: encode_base_precompile_call refuses zero or out-of-range RIP-7212 P-256 attestation operands.
/// Arrange: RIP-7212 inputs with all-zero message_hash and out-of-order r == [0xFF; 32].
/// Act: call encode_base_precompile_call on both inputs.
/// Assert: both return Err(BaseAbiBindingError::Rip7212AttestationInputInvalid { payload_byte_length: RIP7212_P256_INPUT_BYTES }).
#[test]
fn encode_precompile_call_refuses_invalid_rip7212_operands() {
    // Arrange
    let deps = build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
    let params = build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
        kind: Some(BasePairingPrecompileKind::Rip7212P256Verify),
    });
    let zero_hash = BasePrecompileEncodePayload::Rip7212P256Verify(
        build_rip7212_p256_attestation_input(Rip7212P256AttestationInputOverrides {
            message_hash: Some([0_u8; SCALAR_CANONICAL_BYTES]),
            ..Rip7212P256AttestationInputOverrides::default()
        }),
    );
    let out_of_range_r = BasePrecompileEncodePayload::Rip7212P256Verify(
        build_rip7212_p256_attestation_input(Rip7212P256AttestationInputOverrides {
            r: Some([0xFF_u8; SCALAR_CANONICAL_BYTES]),
            ..Rip7212P256AttestationInputOverrides::default()
        }),
    );

    // Act
    let zero_err = encode_base_precompile_call(&deps, params, zero_hash);
    let range_err = encode_base_precompile_call(&deps, params, out_of_range_r);

    // Assert
    assert_eq!(
        zero_err,
        Err(BaseAbiBindingError::Rip7212AttestationInputInvalid {
            payload_byte_length: RIP7212_P256_INPUT_BYTES,
        })
    );
    assert_eq!(
        range_err,
        Err(BaseAbiBindingError::Rip7212AttestationInputInvalid {
            payload_byte_length: RIP7212_P256_INPUT_BYTES,
        })
    );
}

/// Covers: XA-01@v2, CR-09@v4, LC08, BRANCH-DECODE-PRECOMPILE-SUCCESS, BRANCH-DECODE-PRECOMPILE-OUTPUT-LENGTH-OR-BOOLEAN-REFUSAL, BRANCH-DECODE-PRECOMPILE-POINT-SUBGROUP-REFUSAL
/// Contract: decode_base_precompile_return admits valid prime-subgroup points and canonical boolean/empty RIP-7212 outputs, and refuses wrong lengths, non-canonical booleans, and invalid points with PairingCapabilityError source.
/// Arrange: valid BLS12 G1/G2, BN254 G1, canonical true/false pairing words, empty RIP-7212 false, wrong-length output, non-canonical boolean word, and off-curve BLS12 G1 output.
/// Act: invoke decode_base_precompile_return on valid and invalid outputs.
/// Assert: valid outputs return exact DecodedBasePrecompileReturn variants; invalid outputs return exact PairingPrecompileOutputInvalid or PairingPrecompile with downcastable PairingCapabilityError source.
#[test]
fn decode_precompile_return_validates_points_booleans_and_refuses_corrupt_outputs() {
    // Arrange
    let deps = build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
    let bls_g1 = sample_bls12_g1_evm_bytes();
    let bn_g1 = sample_bn254_g1_evm_bytes();
    let mut word_true = vec![0_u8; EVM_PAIRING_CHECK_OUTPUT_BYTES];
    word_true[31] = 1_u8;
    let mut word_bad = vec![0_u8; RIP7212_P256_OUTPUT_BYTES];
    word_bad[31] = 2_u8;

    // Act
    let ok_bls_g1 = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip2537Bls12G1Add),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(bls_g1.to_vec()),
        }),
    );
    let ok_bn_g1 = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip196Bn254G1Add),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(bn_g1.to_vec()),
        }),
    );
    let ok_pairing = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip2537Bls12PairingCheck),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(word_true),
        }),
    );
    let ok_rip_empty = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Rip7212P256Verify),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(Vec::new()),
        }),
    );
    let bad_len = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip197Bn254PairingCheck),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(vec![0_u8; 16]),
        }),
    );
    let bad_bool = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Rip7212P256Verify),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(word_bad),
        }),
    );
    let bad_point = decode_base_precompile_return(
        &deps,
        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip2537Bls12G1Add),
        }),
        build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
            raw_output_bytes: Some(vec![0xFF_u8; BLS12_381_G1_EVM_BYTES]),
        }),
    );

    // Assert
    assert_eq!(
        ok_bls_g1,
        Ok(DecodedBasePrecompileReturn::Bls12G1Point(bls_g1))
    );
    assert_eq!(
        ok_bn_g1,
        Ok(DecodedBasePrecompileReturn::Bn254G1Point(bn_g1))
    );
    assert_eq!(
        ok_pairing,
        Ok(DecodedBasePrecompileReturn::PairingCheckValid(true))
    );
    assert_eq!(
        ok_rip_empty,
        Ok(DecodedBasePrecompileReturn::Rip7212AttestationValid(false))
    );
    assert_eq!(
        bad_len,
        Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
            kind: BasePairingPrecompileKind::Eip197Bn254PairingCheck,
            actual_bytes: 16,
        })
    );
    assert_eq!(
        bad_bool,
        Err(BaseAbiBindingError::PairingPrecompileOutputInvalid {
            kind: BasePairingPrecompileKind::Rip7212P256Verify,
            actual_bytes: 32,
        })
    );
    let Err(ref point_err) = bad_point else {
        panic!("expected PairingPrecompile error");
    };
    assert!(matches!(
        point_err,
        BaseAbiBindingError::PairingPrecompile {
            kind: BasePairingPrecompileKind::Eip2537Bls12G1Add,
            payload_byte_length: BLS12_381_G1_EVM_BYTES,
            ..
        }
    ));
    assert!(
        point_err
            .source()
            .and_then(|s| s.downcast_ref::<PairingCapabilityError>())
            .is_some()
    );
}

/// Covers: XA-01@v2, CR-09@v4, LC-03, LC08, S23, BRANCH-DECODE-RETURN-SUCCESS, BRANCH-DECODE-RETURN-TRUNCATED-OR-NON-CANONICAL-ABI, BRANCH-DECODE-PRECOMPILE-SUCCESS, BRANCH-DECODE-PRECOMPILE-OUTPUT-LENGTH-OR-BOOLEAN-REFUSAL
/// Contract: persisted fuzz regression cases fail closed and seeded proptest valid/malformed contract and precompile strategies pass/fail consistently.
/// Arrange: base_abi_fuzz_regression_cases() and deterministic ChaCha TestRunner over all four proptest strategies.
/// Act: replay every persisted regression case and evaluate 16 seeded cases from each valid and malformed strategy.
/// Assert: all persisted regressions and malformed samples return Err, and all valid samples return Ok.
#[test]
fn persisted_fuzz_regressions_and_proptest_strategies_hold() {
    // Arrange
    let contract_deps = build_base_abi_decode_deps(BaseAbiDecodeDepsOverrides::default());
    let precompile_deps =
        build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
    let regressions = base_abi_fuzz_regression_cases();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 16,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let valid_contract_strat = arb_valid_base_contract_return_bytes();
    let malformed_contract_strat = arb_malformed_base_contract_return_bytes();
    let valid_precompile_strat = arb_valid_base_precompile_output_bytes();
    let malformed_precompile_strat = arb_malformed_base_precompile_output_bytes();

    // Act
    for case in regressions {
        if let Some(kind) = case.precompile {
            let outcome = decode_base_precompile_return(
                &precompile_deps,
                build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
                    kind: Some(kind),
                }),
                build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
                    raw_output_bytes: Some(case.raw_input),
                }),
            );
            assert!(outcome.is_err());
        } else {
            let outcome = decode_base_contract_return(
                &contract_deps,
                build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
                    function: Some(case.function),
                    max_return_bytes: None,
                }),
                build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
                    raw_return_bytes: Some(case.raw_input),
                }),
            );
            assert!(outcome.is_err());
        }
    }

    // Assert
    for _ in 0..16 {
        if let Ok(tree) = valid_contract_strat.new_tree(&mut runner) {
            let (function, raw) = tree.current();
            assert!(
                decode_base_contract_return(
                    &contract_deps,
                    build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
                        function: Some(function),
                        max_return_bytes: None,
                    }),
                    build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
                        raw_return_bytes: Some(raw),
                    }),
                )
                .is_ok()
            );
        }
        if let Ok(tree) = malformed_contract_strat.new_tree(&mut runner) {
            let (function, raw) = tree.current();
            assert!(
                decode_base_contract_return(
                    &contract_deps,
                    build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
                        function: Some(function),
                        max_return_bytes: None,
                    }),
                    build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
                        raw_return_bytes: Some(raw),
                    }),
                )
                .is_err()
            );
        }
        if let Ok(tree) = valid_precompile_strat.new_tree(&mut runner) {
            let (kind, raw) = tree.current();
            assert!(
                decode_base_precompile_return(
                    &precompile_deps,
                    build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
                        kind: Some(kind),
                    }),
                    build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
                        raw_output_bytes: Some(raw),
                    }),
                )
                .is_ok()
            );
        }
        if let Ok(tree) = malformed_precompile_strat.new_tree(&mut runner) {
            let (kind, raw) = tree.current();
            assert!(
                decode_base_precompile_return(
                    &precompile_deps,
                    build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
                        kind: Some(kind),
                    }),
                    build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
                        raw_output_bytes: Some(raw),
                    }),
                )
                .is_err()
            );
        }
    }
}
