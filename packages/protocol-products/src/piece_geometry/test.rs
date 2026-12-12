//! Unit tests for protocol alignment constants, closed identifier and form-descriptor projections, boundary admission,
//! and `PieceGeometryError` thread-safety and source-recovery contracts.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::error::Error;

use canonical_codec::field_frame::CanonicalCodecError;

use super::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS,
    AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout,
    DecodeGroupIndexReceiptParamsOverrides, ExtentWireWidth, GROUP_INDEX_MAX_ENCODED_BYTES,
    GroupIndexForm, GroupIndexProduct, MAX_GROUP_INDEX, MAX_PIECE_INDEX, MAX_PIECE_SIZE_BYTES,
    MIN_PIECE_SIZE_BYTES, PIECE_GEOMETRY_MAX_ENCODED_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryError, PieceGeometryForm, PieceGeometryWireEncoding,
    build_decode_group_index_receipt_params,
};

/// Covers: CR-01, CR-06, XA-01, BRANCH-WIRE-ENCODING-NAME, BRANCH-WIRE-ENCODING-ADMIT-KNOWN, BRANCH-WIRE-ENCODING-ADMIT-UNKNOWN
/// Contract: protocol alignment constants equal their declared values and PieceGeometryWireEncoding exposes distinct canonical spellings, TryFrom<&str> round-trips, and unknown-name refusals.
/// Arrange: PieceGeometryWireEncoding::ALL alongside unknown boundary inputs ("", "FIELD_FRAME", "rlp").
/// Act: inspect protocol constants, map PieceGeometryWireEncoding::ALL to spellings and back via try_from_name and TryFrom<&str>, and attempt admission on unknown spellings.
/// Assert: all 13 constants equal declared bounds, ALL has 2 distinct spellings ("field_frame", "evm_abi") round-tripping to their variants, and every unknown spelling returns Err(PieceGeometryError::UnknownWireEncodingName).
#[test]
fn protocol_alignment_constants_and_wire_encoding_identifiers_satisfy_spellings_and_admission() {
    // Arrange
    let unknown_names = ["", "FIELD_FRAME", "rlp"];

    // Act
    let spellings: Vec<&'static str> = PieceGeometryWireEncoding::ALL
        .into_iter()
        .map(PieceGeometryWireEncoding::name)
        .collect();
    let distinct_spellings: BTreeSet<&'static str> = spellings.iter().copied().collect();

    // Assert
    assert_eq!(AES_CTR_BLOCK_BYTES, 16);
    assert_eq!(MIN_PIECE_SIZE_BYTES, 16_384);
    assert_eq!(MAX_PIECE_SIZE_BYTES, 2_147_483_648);
    assert_eq!(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 16_384);
    assert_eq!(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 4_194_304);
    assert_eq!(AES_CTR_64_64_MAX_BLOCKS, 1_u128 << 64);
    assert_eq!(AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, 1_u128 << 68);
    assert_eq!(AES_CTR_96_32_MAX_BLOCKS, 1_u128 << 32);
    assert_eq!(AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, 1_u128 << 36);
    assert_eq!(MAX_PIECE_INDEX, (1_u64 << 54) - 1);
    assert_eq!(MAX_GROUP_INDEX, (1_u64 << 54) - 1);
    assert_eq!(GROUP_INDEX_MAX_ENCODED_BYTES, 32);
    assert_eq!(PIECE_GEOMETRY_MAX_ENCODED_BYTES, 192);
    assert_eq!(spellings, vec!["field_frame", "evm_abi"]);
    assert_eq!(distinct_spellings.len(), 2);
    for variant in PieceGeometryWireEncoding::ALL {
        let name = variant.name();
        assert_eq!(PieceGeometryWireEncoding::try_from_name(name), Ok(variant));
        assert_eq!(PieceGeometryWireEncoding::try_from(name), Ok(variant));
    }
    for raw in unknown_names {
        let outcome = PieceGeometryWireEncoding::try_from_name(raw);
        assert_eq!(
            outcome,
            Err(PieceGeometryError::UnknownWireEncodingName {
                unrecognized_name: String::from(raw),
            }),
            "case {raw}"
        );
    }
} // protocol_alignment_constants_and_wire_encoding_identifiers_satisfy_spellings_and_admission

/// Covers: CR-06, XA-01, BRANCH-COUNTER-LAYOUT-METADATA, BRANCH-COUNTER-LAYOUT-ADMIT-NAME-KNOWN, BRANCH-COUNTER-LAYOUT-ADMIT-NAME-UNKNOWN, BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-KNOWN, BRANCH-COUNTER-LAYOUT-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: CounterLayout projects exact IV/counter widths, wire codes, and ceilings for both layouts and admits or refuses boundary names and wire codes deterministically.
/// Arrange: CounterLayout::ALL variants alongside unknown boundary names ("", "aes_ctr_128") and out-of-set wire codes (0, 3, u8::MAX).
/// Act: project each CounterLayout variant's metadata and invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across known and unknown inputs.
/// Assert: AesCtr64Iv64Block and AesCtr96Iv32Block match all declared tuples, known names and wire codes round-trip, and unknown names/wire codes return UnknownCounterLayoutName and UnknownCounterLayoutWireCode.
#[test]
fn counter_layout_metadata_name_and_wire_code_admission_cover_all_variants_and_refusals() {
    // Arrange
    let l64 = CounterLayout::AesCtr64Iv64Block;
    let l96 = CounterLayout::AesCtr96Iv32Block;
    let unknown_names = ["", "aes_ctr_128", "AES_CTR_64_IV_64_BLOCK"];
    let unknown_codes = [0_u8, 3_u8, u8::MAX];

    // Act
    let meta_64 = (
        l64.name(),
        l64.wire_code(),
        l64.iv_bits(),
        l64.counter_bits(),
        l64.block_bytes(),
        l64.max_blocks(),
        l64.max_addressable_bytes(),
    );
    let meta_96 = (
        l96.name(),
        l96.wire_code(),
        l96.iv_bits(),
        l96.counter_bits(),
        l96.block_bytes(),
        l96.max_blocks(),
        l96.max_addressable_bytes(),
    );
    let known_name_64 = CounterLayout::try_from_name("aes_ctr_64_iv_64_block");
    let known_name_96 = CounterLayout::try_from("aes_ctr_96_iv_32_block");
    let known_code_64 = CounterLayout::try_from_wire_code(1_u8);
    let known_code_96 = CounterLayout::try_from(2_u8);
    let bad_name_outcomes: Vec<(&str, Result<CounterLayout, PieceGeometryError>)> = unknown_names
        .into_iter()
        .map(|raw| (raw, CounterLayout::try_from_name(raw)))
        .collect();
    let bad_code_outcomes: Vec<(u8, Result<CounterLayout, PieceGeometryError>)> = unknown_codes
        .into_iter()
        .map(|code| (code, CounterLayout::try_from_wire_code(code)))
        .collect();

    // Assert
    assert_eq!(CounterLayout::ALL, [l64, l96]);
    assert_eq!(
        meta_64,
        (
            "aes_ctr_64_iv_64_block",
            1_u8,
            64_u8,
            64_u8,
            16_u32,
            1_u128 << 64,
            1_u128 << 68,
        )
    );
    assert_eq!(
        meta_96,
        (
            "aes_ctr_96_iv_32_block",
            2_u8,
            96_u8,
            32_u8,
            16_u32,
            1_u128 << 32,
            1_u128 << 36,
        )
    );
    assert_eq!(known_name_64, Ok(l64));
    assert_eq!(known_name_96, Ok(l96));
    assert_eq!(known_code_64, Ok(l64));
    assert_eq!(known_code_96, Ok(l96));
    for (raw, outcome) in bad_name_outcomes {
        assert_eq!(
            outcome,
            Err(PieceGeometryError::UnknownCounterLayoutName {
                unrecognized_name: String::from(raw),
            }),
            "case {raw}"
        );
    }
    for (code, outcome) in bad_code_outcomes {
        assert_eq!(
            outcome,
            Err(PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: code }),
            "code {code}"
        );
    }
} // counter_layout_metadata_name_and_wire_code_admission_cover_all_variants_and_refusals

/// Covers: CR-01, XA-01, BRANCH-EXTENT-WIDTH-NAME, BRANCH-EXTENT-WIDTH-ADMIT-KNOWN, BRANCH-EXTENT-WIDTH-ADMIT-UNKNOWN, BRANCH-GROUP-INDEX-FORM-NAME, BRANCH-GROUP-INDEX-FORM-ADMIT-KNOWN, BRANCH-GROUP-INDEX-FORM-ADMIT-UNKNOWN
/// Contract: ExtentWireWidth and GroupIndexForm expose distinct canonical spellings, wire-encoding projections, TryFrom<&str> round-trips, and unknown-spelling refusals.
/// Arrange: ExtentWireWidth::ALL, GroupIndexForm::ALL, and unrecognized boundary names ("uint128", "group_index_json").
/// Act: query name and wire_encoding on every variant and invoke try_from_name and TryFrom<&str> across known and unknown spellings.
/// Assert: ExtentWireWidth spellings are ("uint64", "uint256"), GroupIndexForm spellings and encodings match ("group_index_field_frame"/FieldFrame, "group_index_evm_abi"/EvmAbi), known names round-trip, and unknown names return typed errors.
#[test]
fn extent_wire_width_and_group_index_form_spellings_and_admission_cover_known_and_unknown_inputs() {
    // Arrange
    let bad_width = "uint128";
    let bad_group_form = "group_index_json";

    // Act
    let width_names = ExtentWireWidth::ALL.map(ExtentWireWidth::name);
    let width_64 = ExtentWireWidth::try_from_name("uint64");
    let width_256 = ExtentWireWidth::try_from("uint256");
    let width_unknown = ExtentWireWidth::try_from_name(bad_width);

    let group_meta = GroupIndexForm::ALL.map(|form| (form.name(), form.wire_encoding()));
    let group_ff = GroupIndexForm::try_from_name("group_index_field_frame");
    let group_abi = GroupIndexForm::try_from("group_index_evm_abi");
    let group_unknown = GroupIndexForm::try_from_name(bad_group_form);

    // Assert
    assert_eq!(width_names, ["uint64", "uint256"]);
    assert_eq!(width_64, Ok(ExtentWireWidth::Uint64));
    assert_eq!(width_256, Ok(ExtentWireWidth::Uint256));
    assert_eq!(
        width_unknown,
        Err(PieceGeometryError::UnknownExtentWireWidthName {
            unrecognized_name: String::from(bad_width),
        })
    );
    assert_eq!(
        group_meta,
        [
            (
                "group_index_field_frame",
                PieceGeometryWireEncoding::FieldFrame
            ),
            ("group_index_evm_abi", PieceGeometryWireEncoding::EvmAbi),
        ]
    );
    assert_eq!(group_ff, Ok(GroupIndexForm::FieldFrame));
    assert_eq!(group_abi, Ok(GroupIndexForm::EvmAbi));
    assert_eq!(
        group_unknown,
        Err(PieceGeometryError::UnknownGroupIndexFormName {
            unrecognized_name: String::from(bad_group_form),
        })
    );
} // extent_wire_width_and_group_index_form_spellings_and_admission_cover_known_and_unknown_inputs

/// Covers: CR-01, CR-06, XA-01, BRANCH-PIECE-GEOMETRY-FORM-NAME, BRANCH-PIECE-GEOMETRY-FORM-ADMIT-KNOWN, BRANCH-PIECE-GEOMETRY-FORM-ADMIT-UNKNOWN
/// Contract: all 8 closed PieceGeometryForm::ALL combinations expose unique canonical spellings, accurate component projections, TryFrom<&str> round-trips, and unknown-spelling refusals.
/// Arrange: PieceGeometryForm::ALL (8 variants) alongside unrecognized boundary names ("", "piece_geometry_rlp").
/// Act: project name, wire_encoding, counter_layout, and extent_width across PieceGeometryForm::ALL and invoke try_from_name and TryFrom<&str> on known and unknown spellings.
/// Assert: all 8 spellings are distinct and match expected canonical strings, every component projection matches the variant's fields, all 8 spellings round-trip, and unknown spellings return UnknownPieceGeometryFormName.
#[test]
fn piece_geometry_form_all_eight_combinations_expose_distinct_spellings_projections_and_admission()
{
    // Arrange
    let expected_table = [
        (
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint64,
            },
            "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64",
            PieceGeometryWireEncoding::FieldFrame,
            CounterLayout::AesCtr64Iv64Block,
            ExtentWireWidth::Uint64,
        ),
        (
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint256,
            },
            "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint256",
            PieceGeometryWireEncoding::FieldFrame,
            CounterLayout::AesCtr64Iv64Block,
            ExtentWireWidth::Uint256,
        ),
        (
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint64,
            },
            "piece_geometry_field_frame_aes_ctr_96_iv_32_block_uint64",
            PieceGeometryWireEncoding::FieldFrame,
            CounterLayout::AesCtr96Iv32Block,
            ExtentWireWidth::Uint64,
        ),
        (
            PieceGeometryForm::FieldFrame {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint256,
            },
            "piece_geometry_field_frame_aes_ctr_96_iv_32_block_uint256",
            PieceGeometryWireEncoding::FieldFrame,
            CounterLayout::AesCtr96Iv32Block,
            ExtentWireWidth::Uint256,
        ),
        (
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint64,
            },
            "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint64",
            PieceGeometryWireEncoding::EvmAbi,
            CounterLayout::AesCtr64Iv64Block,
            ExtentWireWidth::Uint64,
        ),
        (
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint256,
            },
            "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint256",
            PieceGeometryWireEncoding::EvmAbi,
            CounterLayout::AesCtr64Iv64Block,
            ExtentWireWidth::Uint256,
        ),
        (
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint64,
            },
            "piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint64",
            PieceGeometryWireEncoding::EvmAbi,
            CounterLayout::AesCtr96Iv32Block,
            ExtentWireWidth::Uint64,
        ),
        (
            PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint256,
            },
            "piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint256",
            PieceGeometryWireEncoding::EvmAbi,
            CounterLayout::AesCtr96Iv32Block,
            ExtentWireWidth::Uint256,
        ),
    ];

    // Act
    let distinct_names: BTreeSet<&'static str> = PieceGeometryForm::ALL
        .into_iter()
        .map(PieceGeometryForm::name)
        .collect();
    let unknown_empty = PieceGeometryForm::try_from_name("");
    let unknown_rlp = PieceGeometryForm::try_from("piece_geometry_rlp");

    // Assert
    assert_eq!(PieceGeometryForm::ALL.len(), 8);
    assert_eq!(distinct_names.len(), 8);
    for (idx, (expected_form, expected_name, expected_wire, expected_layout, expected_width)) in
        expected_table.into_iter().enumerate()
    {
        let actual_form = PieceGeometryForm::ALL[idx];
        assert_eq!(actual_form, expected_form, "slot {idx}");
        assert_eq!(actual_form.name(), expected_name, "slot {idx}");
        assert_eq!(actual_form.wire_encoding(), expected_wire, "slot {idx}");
        assert_eq!(actual_form.counter_layout(), expected_layout, "slot {idx}");
        assert_eq!(actual_form.extent_width(), expected_width, "slot {idx}");
        assert_eq!(
            PieceGeometryForm::try_from_name(expected_name),
            Ok(expected_form),
            "slot {idx}"
        );
        assert_eq!(
            PieceGeometryForm::try_from(expected_name),
            Ok(expected_form),
            "slot {idx}"
        );
    }
    assert_eq!(
        unknown_empty,
        Err(PieceGeometryError::UnknownPieceGeometryFormName {
            unrecognized_name: String::new(),
        })
    );
    assert_eq!(
        unknown_rlp,
        Err(PieceGeometryError::UnknownPieceGeometryFormName {
            unrecognized_name: String::from("piece_geometry_rlp"),
        })
    );
} // piece_geometry_form_all_eight_combinations_expose_distinct_spellings_projections_and_admission

/// Covers: XA-01, BRANCH-DECODE-GROUP-INDEX-CODEC-REFUSAL
/// Contract: PieceGeometryError satisfies Send + Sync + 'static + Display + Error and preserves CanonicalCodecError unchanged via Error::source.
/// Arrange: an empty-wire GroupIndexProduct under GroupIndexForm::FieldFrame and a domain PieceGeometryError::CounterLayoutMismatch value.
/// Act: decode the empty GroupIndexProduct receipt, box the resulting error as Box<dyn Error + Send + Sync + 'static>, and inspect Display and Error::source on both errors.
/// Assert: receipt decode returns PieceGeometryError::CanonicalCodec(TruncatedHeader { needed_bytes: 2, actual_bytes: 0 }), Error::source downcasts to that exact CanonicalCodecError, and domain error Display renders canonical layout names with source() None.
#[test]
fn piece_geometry_error_is_send_sync_static_and_preserves_canonical_codec_error_source() {
    // Arrange
    let truncated_product = GroupIndexProduct {
        form: GroupIndexForm::FieldFrame,
        encoding: Vec::new(),
    };
    let domain_error = PieceGeometryError::CounterLayoutMismatch {
        expected_layout: CounterLayout::AesCtr64Iv64Block,
        actual_layout: CounterLayout::AesCtr96Iv32Block,
    };
    let expected_codec_error = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 2,
        actual_bytes: 0,
    };

    // Act
    let decode_outcome = truncated_product.decode_receipt(build_decode_group_index_receipt_params(
        DecodeGroupIndexReceiptParamsOverrides {
            accepted_form: Some(GroupIndexForm::FieldFrame),
        },
    ));
    let codec_error =
        decode_outcome.expect_err("empty wire bytes must fail FieldFrameCodec::decode_frame");
    let domain_text = domain_error.to_string();
    let boxed: Box<dyn Error + Send + Sync + 'static> = Box::new(codec_error.clone());

    // Assert
    assert_eq!(
        codec_error,
        PieceGeometryError::CanonicalCodec(expected_codec_error.clone())
    );
    assert!(domain_error.source().is_none());
    assert!(domain_text.contains("aes_ctr_64_iv_64_block"));
    assert!(domain_text.contains("aes_ctr_96_iv_32_block"));
    let recovered = boxed
        .source()
        .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
    assert_eq!(recovered, Some(&expected_codec_error));
} // piece_geometry_error_is_send_sync_static_and_preserves_canonical_codec_error_source
