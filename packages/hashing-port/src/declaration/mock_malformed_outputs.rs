//! Shrinking malformed-encoding `proptest` generators for output single-family boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH,
};

use super::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, HASHING_SECRET_XOF_HEADER_BYTES, HashingBytes64DigestForm,
    HashingBytes64DigestProduct, HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingEncodingVersion, HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct, HashingXofOutputForm,
    HashingXofOutputProduct, MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES,
    MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES, MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
    MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES, MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
};
use super::mock_malformed::{arb_unsupported_version_tag, secret_form_with_declared_len};

fn valid_root_bytes_for_scheme(scheme_id: CommitmentSchemeId) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            buf[..32].fill(0x5A_u8);
            buf
        }
    }
}

/// Shrinking `proptest` generator emitting malformed [`HashingVerifiedBytesProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_verified_bytes_product(
    form: HashingVerifiedBytesForm,
) -> BoxedStrategy<HashingVerifiedBytesProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let variant_code = form.variant_wire_code();
    let scheme_code = form.scheme_id().wire_code();
    let max_bytes = form.max_slice_bytes();
    let root_bytes = valid_root_bytes_for_scheme(form.scheme_id());

    let make_header = move |var_c: u8,
                            sch_c: u8,
                            max_b: u32,
                            r_bytes: [u8; 64],
                            total: u64,
                            start: u64,
                            v_len: u32,
                            payload_len: usize| {
        let mut frame = Vec::with_capacity(91 + payload_len);
        frame.push(v1);
        frame.push(var_c);
        frame.push(sch_c);
        frame.extend_from_slice(&max_b.to_le_bytes());
        frame.extend_from_slice(&r_bytes);
        frame.extend_from_slice(&total.to_le_bytes());
        frame.extend_from_slice(&start.to_le_bytes());
        frame.extend_from_slice(&v_len.to_le_bytes());
        frame.resize(91 + payload_len, 0x33_u8);
        frame
    };

    let mut non_canonical_bao_root = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    non_canonical_bao_root[..32].fill(0x5A_u8);
    non_canonical_bao_root[63] = 0x01_u8;
    let bad_root = match form.scheme_id() {
        CommitmentSchemeId::CtMerkle512_4kV1 => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => non_canonical_bao_root,
    };

    let raw_strategy = prop_oneof![
        // Empty encoding
        Just(Vec::new()),
        // Over-ceiling frame
        Just(vec![v1; MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES + 1]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=32)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 header (< 91 bytes)
        collection::vec(any::<u8>(), 0..=89).prop_map(move |mut tail| {
            let mut frame = vec![v1];
            frame.append(&mut tail);
            frame
        }),
        // variant_wire_code outside 1..=4 or mismatched
        prop_oneof![
            Just(0_u8),
            5_u8..=u8::MAX,
            Just(if variant_code == 1 { 2_u8 } else { 1_u8 }),
        ]
        .prop_map(move |bad_var| {
            make_header(bad_var, scheme_code, max_bytes, root_bytes, 0, 0, 0, 0)
        }),
        // Invalid scheme wire code or Blake3Bao1k (2_u8) on PlaintextPublic / mismatched scheme
        prop_oneof![
            Just(0_u8),
            Just(if scheme_code == 1 { 2_u8 } else { 1_u8 }),
            3_u8..=u8::MAX,
        ]
        .prop_map(move |bad_scheme| {
            make_header(variant_code, bad_scheme, max_bytes, root_bytes, 0, 0, 0, 0)
        }),
        // Mismatched max_slice_bytes in header
        Just(make_header(
            variant_code,
            scheme_code,
            max_bytes.wrapping_add(1),
            root_bytes,
            0,
            0,
            0,
            0,
        )),
        // All-zero or non-canonical Blake3Bao1k MerkleRoot
        Just(make_header(
            variant_code,
            scheme_code,
            max_bytes,
            bad_root,
            0,
            0,
            0,
            0,
        )),
        // Framing length mismatch (trailing byte)
        Just(make_header(
            variant_code,
            scheme_code,
            max_bytes,
            root_bytes,
            0,
            0,
            0,
            1,
        )),
        // Domain slice-bound violations: 0-byte object with non-zero start, non-empty object with 0 verified bytes,
        // or u64 slice_start + verified_len overflow
        prop_oneof![
            Just(make_header(
                variant_code,
                scheme_code,
                max_bytes,
                root_bytes,
                0,
                1,
                0,
                0
            )),
            Just(make_header(
                variant_code,
                scheme_code,
                max_bytes,
                root_bytes,
                4_096,
                0,
                0,
                0
            )),
            Just(make_header(
                variant_code,
                scheme_code,
                max_bytes,
                root_bytes,
                u64::MAX,
                u64::MAX,
                1_u32.min(max_bytes),
                usize::try_from(1_u32.min(max_bytes)).unwrap_or(0),
            )),
        ],
    ];

    raw_strategy
        .prop_map(move |canonical_bytes| HashingVerifiedBytesProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed [`HashingCustodyAuditOutcomeProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_custody_audit_outcome_product(
    form: HashingCustodyAuditOutcomeForm,
) -> BoxedStrategy<HashingCustodyAuditOutcomeProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let scheme_code = form.scheme_id.wire_code();
    let wrong_scheme_code = if scheme_code == 1 { 2_u8 } else { 1_u8 };
    let root_bytes = valid_root_bytes_for_scheme(form.scheme_id);
    let non_zero_nonce = [0xA5_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let leaf_bytes_u32 = u32::try_from(form.scheme_id.leaf_byte_length()).unwrap_or(4_096);

    let make_frame =
        move |s_code: u8, nonce: [u8; 32], r_bytes: [u8; 64], total: u64, idx: u64, v_leaf: u32| {
            let mut frame = Vec::with_capacity(118);
            frame.push(v1);
            frame.push(s_code);
            frame.extend_from_slice(&nonce);
            frame.extend_from_slice(&r_bytes);
            frame.extend_from_slice(&total.to_le_bytes());
            frame.extend_from_slice(&idx.to_le_bytes());
            frame.extend_from_slice(&v_leaf.to_le_bytes());
            frame
        };

    let mut non_canonical_bao_root = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    non_canonical_bao_root[..32].fill(0x5A_u8);
    non_canonical_bao_root[32] = 0x01_u8;
    let bad_root = match form.scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => non_canonical_bao_root,
    };

    let raw_strategy = prop_oneof![
        // Empty encoding
        Just(Vec::new()),
        // Over-ceiling frame (> 160 bytes)
        (1_usize..=8_usize).prop_map(move |extra| vec![
            v1;
            MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES
                + extra
        ]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=32)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 frame (< 118 bytes)
        collection::vec(any::<u8>(), 0..=116).prop_map(move |mut tail| {
            let mut frame = vec![v1];
            frame.append(&mut tail);
            frame
        }),
        // Trailing bytes (119..=160 bytes)
        collection::vec(any::<u8>(), 1..=32).prop_map(move |mut extra| {
            let mut frame = make_frame(scheme_code, non_zero_nonce, root_bytes, 0, 0, 0);
            frame.append(&mut extra);
            frame
        }),
        // Invalid or mismatched scheme wire code
        prop_oneof![Just(0_u8), Just(wrong_scheme_code), 3_u8..=u8::MAX].prop_map(
            move |bad_scheme| make_frame(bad_scheme, non_zero_nonce, root_bytes, 0, 0, 0)
        ),
        // All-zero challenge_nonce
        Just(make_frame(
            scheme_code,
            [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
            root_bytes,
            0,
            0,
            0,
        )),
        // All-zero or non-canonical MerkleRoot
        Just(make_frame(scheme_code, non_zero_nonce, bad_root, 0, 0, 0,)),
        // challenged_leaf_index >= total_leaf_count
        Just(make_frame(scheme_code, non_zero_nonce, root_bytes, 0, 1, 0,)),
        // verified_leaf_byte_length != expected_leaf_byte_length
        Just(make_frame(
            scheme_code,
            non_zero_nonce,
            root_bytes,
            u64::from(leaf_bytes_u32),
            0,
            leaf_bytes_u32 - 1,
        )),
    ];

    raw_strategy
        .prop_map(move |canonical_bytes| HashingCustodyAuditOutcomeProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed [`HashingBytes64DigestProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_bytes64_digest_product(
    form: HashingBytes64DigestForm,
) -> BoxedStrategy<HashingBytes64DigestProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let tier_code = form.security_tier.wire_code();
    let wrong_tier_code = if tier_code == 1 { 2_u8 } else { 1_u8 };
    let mode_code = form.customization_mode.wire_code();
    let wrong_mode_code = if mode_code == 1 { 2_u8 } else { 1_u8 };

    let raw_strategy = prop_oneof![
        // Empty encoding
        Just(Vec::new()),
        // Over-ceiling frame (> 96 bytes)
        (1_usize..=8_usize).prop_map(move |extra| vec![
            v1;
            MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES
                + extra
        ]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=16)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 frame (< 67 bytes)
        collection::vec(any::<u8>(), 0..=65).prop_map(move |mut tail| {
            let mut frame = vec![v1];
            frame.append(&mut tail);
            frame
        }),
        // Trailing bytes (68..=96 bytes)
        collection::vec(any::<u8>(), 1..=28).prop_map(move |mut extra| {
            let mut frame = vec![v1, tier_code, mode_code];
            frame.resize(3 + BYTES64_DIGEST_BYTE_LENGTH, 0x11_u8);
            frame.append(&mut extra);
            frame
        }),
        // Invalid or mismatched security_tier or customization_mode wire code
        prop_oneof![
            Just((0_u8, mode_code)),
            Just((3_u8, mode_code)),
            Just((wrong_tier_code, mode_code)),
            Just((tier_code, 0_u8)),
            Just((tier_code, 3_u8)),
            Just((tier_code, wrong_mode_code)),
        ]
        .prop_map(move |(t, m)| {
            let mut frame = vec![v1, t, m];
            frame.resize(3 + BYTES64_DIGEST_BYTE_LENGTH, 0x11_u8);
            frame
        }),
    ];

    raw_strategy
        .prop_map(move |canonical_bytes| HashingBytes64DigestProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed [`HashingXofOutputProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_xof_output_product(
    form: HashingXofOutputForm,
) -> BoxedStrategy<HashingXofOutputProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let tier_code = form.security_tier.wire_code();
    let wrong_tier_code = if tier_code == 1 { 2_u8 } else { 1_u8 };
    let mode_code = form.customization_mode.wire_code();
    let wrong_mode_code = if mode_code == 1 { 2_u8 } else { 1_u8 };
    let out_len_u32 = form.output_byte_length.max(1);
    let out_len = usize::try_from(out_len_u32).unwrap_or(1);

    let raw_strategy = prop_oneof![
        // Empty encoding
        Just(Vec::new()),
        // Over-ceiling frame (> MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES)
        (1_usize..=8_usize)
            .prop_map(move |extra| vec![v1; MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES + extra]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=16)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 header (< 7 bytes)
        collection::vec(any::<u8>(), 0..=5).prop_map(move |mut tail| {
            let mut frame = vec![v1];
            frame.append(&mut tail);
            frame
        }),
        // Invalid or mismatched tier, mode, or output_byte_length in header
        prop_oneof![
            Just((0_u8, mode_code, out_len_u32)),
            Just((wrong_tier_code, mode_code, out_len_u32)),
            Just((tier_code, 0_u8, out_len_u32)),
            Just((tier_code, wrong_mode_code, out_len_u32)),
            Just((tier_code, mode_code, 0_u32)),
            Just((tier_code, mode_code, out_len_u32.wrapping_add(1))),
        ]
        .prop_map(move |(t, m, l)| {
            let mut frame = vec![v1, t, m];
            frame.extend_from_slice(&l.to_le_bytes());
            frame.resize(7 + out_len, 0x22_u8);
            frame
        }),
        // Payload length mismatch (truncated or trailing byte)
        prop_oneof![Just(7 + out_len - 1), Just(7 + out_len + 1)].prop_map(move |total_len| {
            let mut frame = vec![v1, tier_code, mode_code];
            frame.extend_from_slice(&out_len_u32.to_le_bytes());
            frame.resize(total_len, 0x22_u8);
            frame
        }),
    ];

    raw_strategy
        .prop_map(move |canonical_bytes| HashingXofOutputProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed [`HashingSecretXofOutputProduct`] frames wrapped under `form`.
pub fn arb_malformed_hashing_secret_xof_output_product(
    form: HashingSecretXofOutputForm,
) -> BoxedStrategy<HashingSecretXofOutputProduct> {
    let v1 = HashingEncodingVersion::V1.wire_tag();
    let tier_code = form.security_tier.wire_code();
    let wrong_tier_code = if tier_code == 1 { 2_u8 } else { 1_u8 };
    let mode_code = form.customization_mode.wire_code();
    let wrong_mode_code = if mode_code == 1 { 2_u8 } else { 1_u8 };
    let mat_tag = form.output_secret_form.material_kind().tag();
    let wrong_mat_tag = if mat_tag == 1 { 2_u8 } else { 1_u8 };
    let cust_tag = form.output_secret_form.custody_class().tag();
    let wrong_cust_tag = if cust_tag == 1 { 2_u8 } else { 1_u8 };
    let declared = form.output_secret_form.declared_byte_length().max(1);
    let declared_u32 = u32::try_from(declared).unwrap_or(1);

    let raw_secret_strategy = prop_oneof![
        // Over-ceiling frame (> MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES)
        (1_usize..=8_usize).prop_map(move |extra| vec![
            v1;
            MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES
                + extra
        ]),
        // Unsupported version wire tag (0 or >= 2)
        (
            arb_unsupported_version_tag(),
            collection::vec(any::<u8>(), 0..=16)
        )
            .prop_map(|(bad_ver, mut tail)| {
                let mut frame = vec![bad_ver];
                frame.append(&mut tail);
                frame
            }),
        // Truncated V1 header (1..9 bytes)
        collection::vec(any::<u8>(), 0..=(HASHING_SECRET_XOF_HEADER_BYTES - 2)).prop_map(
            move |mut tail| {
                let mut frame = vec![v1];
                frame.append(&mut tail);
                frame
            }
        ),
        // Mismatched header tags or declared_byte_length
        prop_oneof![
            Just((wrong_tier_code, mode_code, mat_tag, cust_tag, declared_u32)),
            Just((tier_code, wrong_mode_code, mat_tag, cust_tag, declared_u32)),
            Just((tier_code, mode_code, wrong_mat_tag, cust_tag, declared_u32)),
            Just((tier_code, mode_code, mat_tag, wrong_cust_tag, declared_u32)),
            Just((tier_code, mode_code, mat_tag, cust_tag, 0_u32)),
            Just((
                tier_code,
                mode_code,
                mat_tag,
                cust_tag,
                declared_u32.wrapping_add(1)
            )),
        ]
        .prop_map(move |(t, m, mk, ck, dl)| {
            let mut frame = vec![v1, t, m, mk, ck];
            frame.extend_from_slice(&dl.to_le_bytes());
            frame.resize(HASHING_SECRET_XOF_HEADER_BYTES + declared, 0x55_u8);
            frame
        }),
        // Trailing byte beyond HASHING_SECRET_XOF_HEADER_BYTES + declared_byte_length
        (1_usize..=8_usize).prop_map(move |extra| {
            let mut frame = vec![v1, tier_code, mode_code, mat_tag, cust_tag];
            frame.extend_from_slice(&declared_u32.to_le_bytes());
            frame.resize(HASHING_SECRET_XOF_HEADER_BYTES + declared + extra, 0x55_u8);
            frame
        }),
    ];

    raw_secret_strategy
        .prop_map(move |frame| {
            let raw_form = secret_form_with_declared_len(form.output_secret_form, frame.len());
            let encoded_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(raw_form),
                secret_bytes: Some(frame),
            });
            HashingSecretXofOutputProduct {
                form,
                encoded_secret,
            }
        })
        .boxed()
}
