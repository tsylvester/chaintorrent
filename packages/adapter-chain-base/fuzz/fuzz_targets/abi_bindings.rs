//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_chain_base::abi_bindings` untrusted EVM ABI encode/decode, pairing/RIP-7212 precompile encode/decode, and closed-set `try_from_name`/`try_from_wire_code` admissions (`XA-01@v2`, `CR-09@v4`, `LC-03`, `LC08`, `S23`).
//!
//! Configuration: `-max_len=524288 -max_total_time=60 -runs=10000` (bounded per-input length `MAX_ABI_RETURN_BYTES` and run/duration budget; seeded from `arb_malformed_base_contract_return_bytes` and `arb_malformed_base_precompile_output_bytes`, with reduced failing inputs persisted as `BaseAbiFuzzRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::sync::Once;

use adapter_chain_base::abi_bindings::{
    BaseAbiDecodeDepsOverrides, BaseAbiDecodeParamsOverrides, BaseAbiDecodePayloadOverrides,
    BaseAbiDomain, BaseAbiEncodeDepsOverrides, BaseAbiEncodeParamsOverrides, BaseAbiFunctionKind,
    BaseAbiProductErrorKind, BaseContractKind, BasePairingPrecompileKind,
    BasePrecompileCodecDepsOverrides, BasePrecompileDecodeParamsOverrides,
    BasePrecompileDecodePayloadOverrides, BasePrecompileEncodeParamsOverrides,
    BasePrecompileEncodePayload, BaseStageOnePricingCode, MAX_ABI_RETURN_BYTES,
    Rip7212P256AttestationInput, arb_malformed_base_contract_return_bytes,
    arb_malformed_base_precompile_output_bytes, arb_valid_base_contract_return_bytes,
    arb_valid_base_precompile_output_bytes, base_abi_fuzz_regression_cases,
    build_base_abi_decode_deps, build_base_abi_decode_params, build_base_abi_decode_payload,
    build_base_abi_encode_deps, build_base_abi_encode_params,
    build_base_abi_encode_payload_for_function, build_base_precompile_codec_deps,
    build_base_precompile_decode_params, build_base_precompile_decode_payload,
    build_base_precompile_encode_params, decode_base_contract_return,
    decode_base_precompile_return, encode_base_contract_call, encode_base_precompile_call,
    sample_bls12_g1_evm_bytes, sample_bn254_g1_evm_bytes,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6A_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let contract_deps = build_base_abi_decode_deps(BaseAbiDecodeDepsOverrides::default());
        let precompile_deps =
            build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
        for case in base_abi_fuzz_regression_cases() {
            if let Some(kind) = case.precompile {
                assert!(
                    decode_base_precompile_return(
                        &precompile_deps,
                        build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
                            kind: Some(kind),
                        }),
                        build_base_precompile_decode_payload(
                            BasePrecompileDecodePayloadOverrides {
                                raw_output_bytes: Some(case.raw_input),
                            }
                        ),
                    )
                    .is_err()
                );
            } else {
                assert!(
                    decode_base_contract_return(
                        &contract_deps,
                        build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
                            function: Some(case.function),
                            max_return_bytes: None,
                        }),
                        build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
                            raw_return_bytes: Some(case.raw_input),
                        }),
                    )
                    .is_err()
                );
            }
        }
    });
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let contract_deps = build_base_abi_decode_deps(BaseAbiDecodeDepsOverrides::default());
    let precompile_deps =
        build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());

    if let Ok(tree) = arb_malformed_base_contract_return_bytes().new_tree(&mut runner) {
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
    if let Ok(tree) = arb_valid_base_contract_return_bytes().new_tree(&mut runner) {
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
    if let Ok(tree) = arb_malformed_base_precompile_output_bytes().new_tree(&mut runner) {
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
    if let Ok(tree) = arb_valid_base_precompile_output_bytes().new_tree(&mut runner) {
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
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            BaseAbiDomain::try_from_name(text),
            BaseAbiDomain::try_from(text),
        );
        assert_eq!(
            BaseContractKind::try_from_name(text),
            BaseContractKind::try_from(text),
        );
        assert_eq!(
            BaseAbiFunctionKind::try_from_name(text),
            BaseAbiFunctionKind::try_from(text),
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from_name(text),
            BaseStageOnePricingCode::try_from(text),
        );
        assert_eq!(
            BasePairingPrecompileKind::try_from_name(text),
            BasePairingPrecompileKind::try_from(text),
        );
        assert_eq!(
            BaseAbiProductErrorKind::try_from_name(text),
            BaseAbiProductErrorKind::try_from(text),
        );
    }
    if let Some(&first_byte) = raw.first() {
        assert_eq!(
            BaseAbiDomain::try_from_wire_code(first_byte),
            BaseAbiDomain::try_from(first_byte),
        );
        assert_eq!(
            BaseContractKind::try_from_wire_code(first_byte),
            BaseContractKind::try_from(first_byte),
        );
        assert_eq!(
            BaseAbiFunctionKind::try_from_wire_code(first_byte),
            BaseAbiFunctionKind::try_from(first_byte),
        );
        assert_eq!(
            BaseStageOnePricingCode::try_from_wire_code(first_byte),
            BaseStageOnePricingCode::try_from(first_byte),
        );
        assert_eq!(
            BasePairingPrecompileKind::try_from_wire_code(first_byte),
            BasePairingPrecompileKind::try_from(first_byte),
        );
        assert_eq!(
            BaseAbiProductErrorKind::try_from_wire_code(first_byte),
            BaseAbiProductErrorKind::try_from(first_byte),
        );
    }
}

fn fill_fixed_bytes<const N: usize>(src: &[u8]) -> [u8; N] {
    let mut out = [0_u8; N];
    let copy_len = src.len().min(N);
    out[..copy_len].copy_from_slice(&src[..copy_len]);
    out
}

fn exercise_encode_paths(selector_byte: u8, body: &[u8]) {
    let encode_deps = build_base_abi_encode_deps(BaseAbiEncodeDepsOverrides::default());
    let func_idx = usize::from(selector_byte)
        .checked_rem(BaseAbiFunctionKind::ALL.len())
        .unwrap_or(0);
    if let Some(&function) = BaseAbiFunctionKind::ALL.get(func_idx) {
        let ceiling = body.len();
        let payload = build_base_abi_encode_payload_for_function(function);
        if let Err(err) = encode_base_contract_call(
            &encode_deps,
            build_base_abi_encode_params(BaseAbiEncodeParamsOverrides {
                function: Some(function),
                max_calldata_bytes: Some(ceiling),
            }),
            payload,
        ) {
            assert!(!err.to_string().is_empty());
        }
    }

    let precompile_deps =
        build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());
    let rip_input = Rip7212P256AttestationInput {
        message_hash: fill_fixed_bytes::<32>(body),
        r: fill_fixed_bytes::<32>(body.get(32..).unwrap_or(&[])),
        s: fill_fixed_bytes::<32>(body.get(64..).unwrap_or(&[])),
        public_key_x: fill_fixed_bytes::<32>(body.get(96..).unwrap_or(&[])),
        public_key_y: fill_fixed_bytes::<32>(body.get(128..).unwrap_or(&[])),
    };
    if let Err(err) = encode_base_precompile_call(
        &precompile_deps,
        build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Rip7212P256Verify),
        }),
        BasePrecompileEncodePayload::Rip7212P256Verify(rip_input),
    ) {
        assert!(!err.to_string().is_empty());
    }
    if let Err(err) = encode_base_precompile_call(
        &precompile_deps,
        build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip2537Bls12G1Add),
        }),
        BasePrecompileEncodePayload::Bls12G1Add {
            lhs: fill_fixed_bytes::<128>(body),
            rhs: sample_bls12_g1_evm_bytes(),
        },
    ) {
        assert!(!err.to_string().is_empty());
    }
    if let Err(err) = encode_base_precompile_call(
        &precompile_deps,
        build_base_precompile_encode_params(BasePrecompileEncodeParamsOverrides {
            kind: Some(BasePairingPrecompileKind::Eip196Bn254G1Add),
        }),
        BasePrecompileEncodePayload::Bn254G1Add {
            lhs: fill_fixed_bytes::<64>(body),
            rhs: sample_bn254_g1_evm_bytes(),
        },
    ) {
        assert!(!err.to_string().is_empty());
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_ABI_RETURN_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers(bounded);

    let contract_deps = build_base_abi_decode_deps(BaseAbiDecodeDepsOverrides::default());
    let precompile_deps =
        build_base_precompile_codec_deps(BasePrecompileCodecDepsOverrides::default());

    if let Some((&selector_byte, body)) = bounded.split_first() {
        exercise_encode_paths(selector_byte, body);
        let func_idx = usize::from(selector_byte)
            .checked_rem(BaseAbiFunctionKind::ALL.len())
            .unwrap_or(0);
        if let Some(&function) = BaseAbiFunctionKind::ALL.get(func_idx) {
            if let Err(err) = decode_base_contract_return(
                &contract_deps,
                build_base_abi_decode_params(BaseAbiDecodeParamsOverrides {
                    function: Some(function),
                    max_return_bytes: None,
                }),
                build_base_abi_decode_payload(BaseAbiDecodePayloadOverrides {
                    raw_return_bytes: Some(body.to_vec()),
                }),
            ) {
                assert!(!err.to_string().is_empty());
            }
        }
        let prec_idx = usize::from(selector_byte)
            .checked_rem(BasePairingPrecompileKind::ALL.len())
            .unwrap_or(0);
        if let Some(&kind) = BasePairingPrecompileKind::ALL.get(prec_idx) {
            if let Err(err) = decode_base_precompile_return(
                &precompile_deps,
                build_base_precompile_decode_params(BasePrecompileDecodeParamsOverrides {
                    kind: Some(kind),
                }),
                build_base_precompile_decode_payload(BasePrecompileDecodePayloadOverrides {
                    raw_output_bytes: Some(body.to_vec()),
                }),
            ) {
                assert!(!err.to_string().is_empty());
            }
        }
    }
});
