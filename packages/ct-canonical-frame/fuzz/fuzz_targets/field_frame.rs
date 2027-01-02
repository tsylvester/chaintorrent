//! Coverage-guided `libfuzzer-sys` fuzz target for `ct_canonical_frame::field_frame` untrusted intakes (`XA-01@v2`, `BS33`).

#![no_main]

use ct_canonical_frame::field_frame::{
    BS33_HEADER_BYTES, Bs33EncodingVersion, Bs33FrameError, ByteLengthBoundsOverrides,
    Canonical512WordCodecConstructorParamsOverrides, CanonicalSortedByteSet, ClosedEnumTagU8,
    DecodeBs33HeadedFrameParamsOverrides, DecodeBs33HeadedFramePayloadOverrides,
    DecodeCanonicalSortedByteSetParamsOverrides, DecodeFrameParamsOverrides,
    DecodeFramePayloadOverrides, EncodeBs33HeadedFrameParamsOverrides,
    EncodeBs33HeadedFramePayloadOverrides, EncodeFrameParamsOverrides, EncodeFramePayloadOverrides,
    FieldDescriptor, FieldFrameCodecConstructorParamsOverrides, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, ICanonicalWordCodec,
    LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParams, MERKLE_U64LE_BYTES,
    MalformedFrameStrategyParamsOverrides, MalformedWord512FrameStrategyParamsOverrides,
    MerkleU64LeLength, MerkleU64LeLengthConstructorParams, OptionSlot, QRVM_WORD_BYTES,
    QrvmUint512Word, QrvmUint512WordConstructorParams, arb_malformed_512_word_frame_bytes,
    arb_malformed_frame_bytes, build_byte_length_bounds, build_canonical_512_word_codec,
    build_decode_bs33_headed_frame_params, build_decode_bs33_headed_frame_payload,
    build_decode_canonical_sorted_byte_set_params, build_decode_frame_params,
    build_decode_frame_payload, build_encode_bs33_headed_frame_params,
    build_encode_bs33_headed_frame_payload, build_encode_frame_params, build_encode_frame_payload,
    build_field_frame_codec, build_field_frame_schema, build_malformed_frame_strategy_params,
    build_malformed_word512_frame_strategy_params, decode_bs33_headed_frame,
    encode_bs33_headed_frame, ensure_zero_trailing_bytes,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA5_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn field_frame_fuzz_schemas() -> [FieldFrameSchema; 2] {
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

fn exercise_seeded_malformed_strategies(seed: &[u8; 32], schemas: &[FieldFrameSchema]) {
    let tagged_codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let word512_codec =
        build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    for schema in schemas {
        let tagged_params =
            build_malformed_frame_strategy_params(MalformedFrameStrategyParamsOverrides {
                schema: Some(schema.clone()),
                canonical_bytes: None,
            });
        if let Ok(tree) = arb_malformed_frame_bytes(tagged_params).new_tree(&mut runner) {
            let corrupt = tree.current();
            let decoded = tagged_codec.decode_frame(
                build_decode_frame_params(DecodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_decode_frame_payload(&corrupt, DecodeFramePayloadOverrides),
            );
            assert!(
                decoded.is_err(),
                "arb_malformed_frame_bytes sample unexpectedly decoded Ok",
            );
        }

        let word512_params = build_malformed_word512_frame_strategy_params(
            MalformedWord512FrameStrategyParamsOverrides {
                schema: Some(schema.clone()),
                canonical_bytes: None,
            },
        );
        if let Ok(tree) = arb_malformed_512_word_frame_bytes(word512_params).new_tree(&mut runner) {
            let corrupt = tree.current();
            let decoded = word512_codec.decode_frame(
                build_decode_frame_params(DecodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_decode_frame_payload(&corrupt, DecodeFramePayloadOverrides),
            );
            assert!(
                decoded.is_err(),
                "arb_malformed_512_word_frame_bytes sample unexpectedly decoded Ok",
            );
        }
    }
}

fn exercise_bs33_header_and_slots(data: &[u8], schemas: &[FieldFrameSchema]) {
    for schema in schemas {
        if let Ok(decoded) = decode_bs33_headed_frame(
            build_decode_bs33_headed_frame_params(DecodeBs33HeadedFrameParamsOverrides {
                expected_magic: Some(*b"CT01"),
                schema: Some(schema.clone()),
            }),
            build_decode_bs33_headed_frame_payload(data, DecodeBs33HeadedFramePayloadOverrides),
        ) {
            assert!(data.len() >= BS33_HEADER_BYTES);
            assert_eq!(decoded.header.version(), Bs33EncodingVersion::V1);
            let reencoded = encode_bs33_headed_frame(
                build_encode_bs33_headed_frame_params(EncodeBs33HeadedFrameParamsOverrides {
                    magic: Some(*b"CT01"),
                    version: Some(Bs33EncodingVersion::V1),
                    schema: Some(schema.clone()),
                }),
                build_encode_bs33_headed_frame_payload(
                    &decoded.frame,
                    EncodeBs33HeadedFramePayloadOverrides,
                ),
            );
            assert_eq!(
                reencoded.map(|ok| ok.bytes).as_deref(),
                Ok(data),
                "decode_bs33_headed_frame accepted non-canonical wire bytes",
            );
        }
    }

    let mut opt_cursor = data;
    if let Ok(slot) = OptionSlot::decode_from(0, &mut opt_cursor, |idx, rem| {
        let Some((chunk, rest)) = rem.split_first_chunk::<2>() else {
            return Err(Bs33FrameError::TruncatedSlot {
                index: idx,
                needed_bytes: 2,
                remaining_bytes: rem.len(),
            });
        };
        *rem = rest;
        Ok(u16::from_be_bytes(*chunk))
    }) {
        let consumed = data.len().saturating_sub(opt_cursor.len());
        let mut reencoded = Vec::with_capacity(consumed);
        slot.encode_into(&mut reencoded, |val, out| {
            out.extend_from_slice(&val.to_be_bytes());
        });
        assert_eq!(reencoded.as_slice(), &data[..consumed]);
    }

    let mut enum_cursor = data;
    if let Ok(tag) = ClosedEnumTagU8::decode_from(0, &mut enum_cursor, &[1_u8, 2_u8, 4_u8]) {
        assert!([1_u8, 2_u8, 4_u8].contains(&tag.get()));
    }

    let mut set_cursor = data;
    if let Ok(sorted_set) = CanonicalSortedByteSet::decode_from(
        build_decode_canonical_sorted_byte_set_params(
            DecodeCanonicalSortedByteSetParamsOverrides::default(),
        ),
        &mut set_cursor,
    ) {
        assert!(
            sorted_set
                .items()
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
        if ensure_zero_trailing_bytes(set_cursor).is_ok() {
            let mut reencoded = Vec::new();
            assert!(sorted_set.encode_into(0, &mut reencoded).is_ok());
            assert_eq!(reencoded.as_slice(), data);
        }
    }
}

fn exercise_frame_decoders_and_boundaries(data: &[u8], schemas: &[FieldFrameSchema]) {
    let tagged_codec = build_field_frame_codec(FieldFrameCodecConstructorParamsOverrides);
    let word512_codec =
        build_canonical_512_word_codec(Canonical512WordCodecConstructorParamsOverrides);

    for schema in schemas {
        if let Ok(decoded) = tagged_codec.decode_frame(
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(schema.clone()),
            }),
            build_decode_frame_payload(data, DecodeFramePayloadOverrides),
        ) {
            assert_eq!(decoded.frame.field_count(), schema.field_count());
            let reencoded = tagged_codec.encode_frame(
                build_encode_frame_params(EncodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_encode_frame_payload(&decoded.frame, EncodeFramePayloadOverrides),
            );
            assert_eq!(
                reencoded.map(|ok| ok.bytes).as_deref(),
                Ok(data),
                "FieldFrameCodec accepted non-canonical wire bytes",
            );
        }

        if let Ok(decoded) = word512_codec.decode_frame(
            build_decode_frame_params(DecodeFrameParamsOverrides {
                schema: Some(schema.clone()),
            }),
            build_decode_frame_payload(data, DecodeFramePayloadOverrides),
        ) {
            assert!(data.len().is_multiple_of(QRVM_WORD_BYTES));
            assert_eq!(decoded.frame.field_count(), schema.field_count());
            let reencoded = word512_codec.encode_frame(
                build_encode_frame_params(EncodeFrameParamsOverrides {
                    schema: Some(schema.clone()),
                }),
                build_encode_frame_payload(&decoded.frame, EncodeFramePayloadOverrides),
            );
            assert_eq!(
                reencoded.map(|ok| ok.bytes).as_deref(),
                Ok(data),
                "Canonical512WordCodec accepted non-canonical 512-bit word bytes",
            );
        }
    }

    if let Ok(candidate_name) = std::str::from_utf8(data) {
        match FieldKind::try_from_name(candidate_name) {
            Ok(kind) => {
                assert_eq!(kind.name(), candidate_name);
                assert!(FieldKind::ALL.contains(&kind));
            }
            Err(_) => {
                assert!(!FieldKind::ALL.iter().any(|k| k.name() == candidate_name));
            }
        }
    }

    for require_u64_range in [false, true] {
        if let Ok(word) = QrvmUint512Word::try_new(QrvmUint512WordConstructorParams {
            big_endian_bytes: data.to_vec(),
            require_u64_range,
        }) {
            assert_eq!(data.len(), QRVM_WORD_BYTES);
            assert_eq!(word.be_bytes().as_slice(), data);
            assert_eq!(word.to_field_value(), FieldValue::Bytes64(*word.be_bytes()));
            if require_u64_range {
                assert_eq!(&word.be_bytes()[..56], &[0_u8; 56]);
                assert!(word.try_to_u64_be().is_ok());
            }
        }
    }

    if let Ok(merkle_len) = MerkleU64LeLength::try_new(MerkleU64LeLengthConstructorParams {
        little_endian_bytes: data.to_vec(),
    }) {
        assert_eq!(data.len(), MERKLE_U64LE_BYTES);
        assert_eq!(merkle_len.le_bytes().as_slice(), data);
        assert_eq!(merkle_len.value().to_le_bytes(), *merkle_len.le_bytes());
    }

    let derived_modulus = data
        .split_first_chunk::<8>()
        .map_or(8_380_417_u64, |(head, _)| u64::from_le_bytes(*head));
    for (modulus, payload) in [
        (8_380_417_u64, data),
        (derived_modulus, data.get(8..).unwrap_or(data)),
    ] {
        if let Ok(coeffs) = LittleEndianU64Coeffs::try_new(LittleEndianU64CoeffsConstructorParams {
            modulus,
            little_endian_bytes: payload.to_vec(),
        }) {
            assert!(coeffs.modulus() >= 2);
            assert!(!coeffs.le_bytes().is_empty());
            assert!(coeffs.le_bytes().len().is_multiple_of(MERKLE_U64LE_BYTES));
            assert_eq!(coeffs.le_bytes(), payload);
            assert!(coeffs.coefficients().iter().all(|&c| c < coeffs.modulus()));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let schemas = field_frame_fuzz_schemas();
    let seed = derive_seed_32(data);
    exercise_seeded_malformed_strategies(&seed, &schemas);
    exercise_bs33_header_and_slots(data, &schemas);
    exercise_frame_decoders_and_boundaries(data, &schemas);
});
