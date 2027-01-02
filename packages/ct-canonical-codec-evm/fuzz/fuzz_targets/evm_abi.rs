//! Coverage-guided `libfuzzer-sys` fuzz target for `ct_canonical_codec_evm::evm_abi` untrusted wire intake (`XA-01@v2`).

#![no_main]

use ct_canonical_codec_evm::evm_abi::{
    EVM_ABI_WORD_BYTES, EvmAbiCodecConstructorParamsOverrides,
    MalformedEvmAbiStrategyParamsOverrides, arb_malformed_evm_abi_bytes, build_evm_abi_codec,
    build_malformed_evm_abi_strategy_params,
};
use ct_canonical_frame::field_frame::{
    ByteLengthBoundsOverrides, DecodeFrameParamsOverrides, DecodeFramePayloadOverrides,
    EncodeFrameParamsOverrides, EncodeFramePayloadOverrides, FieldDescriptor, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, ICanonicalWordCodec, build_byte_length_bounds,
    build_decode_frame_params, build_decode_frame_payload, build_encode_frame_params,
    build_encode_frame_payload, build_field_frame_schema,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5E_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn evm_abi_fuzz_schemas() -> [FieldFrameSchema; 2] {
    let default_schema =
        build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides::default());
    let dynamic_bounds = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(0),
        max_bytes: Some(128),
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
            FieldDescriptor::Bytes(dynamic_bounds),
        ]),
        max_encoded_bytes: Some(2048),
    });
    [default_schema, all_kinds_schema]
}

fuzz_target!(|data: &[u8]| {
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let schemas = evm_abi_fuzz_schemas();
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );

    for schema in &schemas {
        let strategy_params =
            build_malformed_evm_abi_strategy_params(MalformedEvmAbiStrategyParamsOverrides {
                schema: Some(schema.clone()),
                canonical_bytes: None,
            });
        if let Ok(tree) = arb_malformed_evm_abi_bytes(strategy_params).new_tree(&mut runner) {
            let corrupt = tree.current();
            let refused = codec.decode_frame(
                build_decode_frame_params(DecodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_decode_frame_payload(&corrupt, DecodeFramePayloadOverrides),
            );
            assert!(
                refused.is_err(),
                "arb_malformed_evm_abi_bytes sample unexpectedly decoded Ok",
            );
        }

        if let Ok(decoded) = codec.decode_frame(
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(schema.clone()),
            }),
            build_decode_frame_payload(data, DecodeFramePayloadOverrides),
        ) {
            assert!(data.len() <= schema.max_encoded_bytes());
            assert!(data.len().is_multiple_of(EVM_ABI_WORD_BYTES));
            assert_eq!(decoded.frame.field_count(), schema.field_count());
            let reencoded = codec.encode_frame(
                build_encode_frame_params(EncodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_encode_frame_payload(&decoded.frame, EncodeFramePayloadOverrides),
            );
            assert_eq!(
                reencoded.map(|ok| ok.bytes).as_deref(),
                Ok(data),
                "EvmAbiCodec accepted non-canonical EVM ABI wire bytes",
            );
        }
    }
});
