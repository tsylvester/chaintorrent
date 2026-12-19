//! Shrinking malformed-encoding `proptest` generators for [`MerkleVerifiedSliceProduct`],
//! [`MerkleCustodyChallengeProduct`], and mismatched `(Request, AuditPacket)` custody-challenge pairs.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCommitmentEncodingVersion,
    PlaintextRootDisclosureMode,
};
use super::interface_products::{
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct, MerkleCustodyChallengeView,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
};
use super::mock::{canonical_root_bytes_for_scheme, canonical_root_for_scheme};
use super::mock_malformed::{
    arb_slice_wire_corruptions, arb_wire_corruptions, challenge_audit_schema,
    challenge_request_schema, encode_for_codec, encode_for_codec_version, slice_v1_schema,
    slice_v2_schema,
};
use super::mock_proptest::{
    RelatedCustodyChallengeStrategyParams, RelatedMerkleCustodyChallengePair,
};
use super::mock_streaming::{
    MerkleCustodyChallengeAuditPacketViewOverrides,
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides,
    MerkleVerifiedSliceProductConstructorParamsOverrides,
    build_merkle_custody_challenge_audit_packet_view, build_merkle_custody_challenge_product,
    build_merkle_custody_challenge_request_view, build_merkle_verified_slice_product,
    synthesize_single_leaf_path_bytes, synthesize_slice_proof_bytes,
};

/// Composes shrinking malformed [`MerkleVerifiedSliceProduct`] encodings wrapped under `form`.
pub fn arb_malformed_merkle_verified_slice_product(
    form: MerkleVerifiedSliceForm,
) -> BoxedStrategy<MerkleVerifiedSliceProduct> {
    let v1_schema = slice_v1_schema();
    let v2_schema = slice_v2_schema();
    let seed_product =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        });
    let codec_kind = form.codec_kind();
    let scheme_id = form.scheme_id();
    let role_code = form.role().wire_code();
    let scheme_code = scheme_id.wire_code();
    let disc_code = form
        .disclosure_mode()
        .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
    let root_bytes = canonical_root_bytes_for_scheme(scheme_id, 0x62);
    let leaf_bytes = scheme_id.leaf_byte_length();
    let leaf_u32 = u32::try_from(leaf_bytes).expect("leaf bytes fit in u32");
    let total = u64::try_from(leaf_bytes * 2).expect("total fits in u64");
    let valid_proof = synthesize_slice_proof_bytes(scheme_id, total, 0, 0, 0x33);
    let valid_slice = vec![0x44_u8; leaf_bytes];

    let v1_seed = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V1,
        codec_kind,
        &v1_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(valid_proof.clone()),
            FieldValue::Bytes(valid_slice.clone()),
        ],
    );
    let wire_arm = arb_slice_wire_corruptions(
        codec_kind,
        v1_schema.clone(),
        v1_seed,
        v2_schema.clone(),
        seed_product.canonical_bytes,
    );
    let bad_range = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(total + 1),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(valid_proof.clone()),
            FieldValue::Bytes(valid_slice.clone()),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(Vec::new()),
        ],
    );
    let bad_leaf_geom = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(2),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(valid_proof.clone()),
            FieldValue::Bytes(valid_slice.clone()),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(Vec::new()),
        ],
    );
    let bad_final_leaf = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32.saturating_sub(1)),
            FieldValue::Bytes(valid_proof.clone()),
            FieldValue::Bytes(valid_slice.clone()),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(Vec::new()),
        ],
    );
    let bad_leading_witness = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(valid_proof.clone()),
            FieldValue::Bytes(valid_slice.clone()),
            FieldValue::Bytes(vec![0x77_u8; 3]),
            FieldValue::Bytes(Vec::new()),
        ],
    );
    let bad_trailing_witness = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(valid_proof.clone()),
            FieldValue::Bytes(valid_slice.clone()),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(vec![0x88_u8; 5]),
        ],
    );
    let non_aligned_v1 = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V1,
        codec_kind,
        &v1_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(1),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(valid_proof),
            FieldValue::Bytes(vec![0x44_u8; leaf_bytes.saturating_sub(1)]),
        ],
    );
    let mut bad_proof_prefix_bytes = synthesize_slice_proof_bytes(scheme_id, total, 0, 0, 0x33);
    bad_proof_prefix_bytes[..8].copy_from_slice(&(total + 99).to_le_bytes());
    let bad_proof_prefix = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(bad_proof_prefix_bytes),
            FieldValue::Bytes(valid_slice.clone()),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(Vec::new()),
        ],
    );
    let short_proof_header = encode_for_codec_version(
        MerkleCommitmentEncodingVersion::V2,
        codec_kind,
        &v2_schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(total),
            FieldValue::Uint64(0),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(leaf_u32),
            FieldValue::Bytes(vec![0x33_u8; 3]),
            FieldValue::Bytes(valid_slice),
            FieldValue::Bytes(Vec::new()),
            FieldValue::Bytes(Vec::new()),
        ],
    );

    prop_oneof![
        wire_arm,
        Just(bad_range),
        Just(bad_leaf_geom),
        Just(bad_final_leaf),
        Just(bad_leading_witness),
        Just(bad_trailing_witness),
        Just(non_aligned_v1),
        Just(bad_proof_prefix),
        Just(short_proof_header),
    ]
    .prop_map(move |canonical_bytes| MerkleVerifiedSliceProduct {
        form,
        canonical_bytes,
    })
    .boxed()
}

/// Composes shrinking malformed [`MerkleCustodyChallengeProduct`] encodings wrapped under `form`.
pub fn arb_malformed_merkle_custody_challenge_product(
    form: MerkleCustodyChallengeForm,
) -> BoxedStrategy<MerkleCustodyChallengeProduct> {
    let seed_product = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let codec_kind = form.codec_kind();
    let scheme_id = form.scheme_id();
    let scheme_code = scheme_id.wire_code();
    let root_bytes = canonical_root_bytes_for_scheme(scheme_id, 0x4E);
    let nonce = [0x81_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let leaf_bytes = scheme_id.leaf_byte_length();
    let leaf_u32 = u32::try_from(leaf_bytes).expect("leaf bytes fit in u32");
    let total = u64::try_from(leaf_bytes * 2).expect("total fits in u64");

    match form {
        MerkleCustodyChallengeForm::Request { .. } => {
            let schema = challenge_request_schema();
            let wire_arm =
                arb_wire_corruptions(codec_kind, schema.clone(), seed_product.canonical_bytes);
            let zero_nonce = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(1_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32([0_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(0),
                    FieldValue::Uint32(leaf_u32),
                ],
            );
            let oob_leaf = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(1_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(5),
                    FieldValue::Uint32(leaf_u32),
                ],
            );
            let bad_expected_len = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(1_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(0),
                    FieldValue::Uint32(leaf_u32.saturating_sub(1)),
                ],
            );
            prop_oneof![
                wire_arm,
                Just(zero_nonce),
                Just(oob_leaf),
                Just(bad_expected_len)
            ]
            .prop_map(move |canonical_bytes| MerkleCustodyChallengeProduct {
                form,
                canonical_bytes,
            })
            .boxed()
        }
        MerkleCustodyChallengeForm::AuditPacket { .. } => {
            let schema = challenge_audit_schema();
            let wire_arm =
                arb_wire_corruptions(codec_kind, schema.clone(), seed_product.canonical_bytes);
            let valid_path = synthesize_single_leaf_path_bytes(scheme_id, total, 0, 0x33);
            let zero_nonce = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(2_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32([0_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(0),
                    FieldValue::Bytes(vec![0x11_u8; leaf_bytes]),
                    FieldValue::Bytes(valid_path.clone()),
                ],
            );
            let bad_leaf_len = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(2_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(0),
                    FieldValue::Bytes(vec![0x11_u8; leaf_bytes.saturating_sub(1)]),
                    FieldValue::Bytes(valid_path),
                ],
            );
            let bad_path_len = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(2_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(0),
                    FieldValue::Bytes(vec![0x11_u8; leaf_bytes]),
                    FieldValue::Bytes(total.to_le_bytes().to_vec()),
                ],
            );
            let short_path_header = encode_for_codec(
                codec_kind,
                &schema,
                vec![
                    FieldValue::Uint8(2_u8),
                    FieldValue::Uint8(scheme_code),
                    FieldValue::Bytes32(nonce),
                    FieldValue::Bytes64(root_bytes),
                    FieldValue::Uint64(total),
                    FieldValue::Uint64(0),
                    FieldValue::Bytes(vec![0x11_u8; leaf_bytes]),
                    FieldValue::Bytes(vec![0x33_u8; 3]),
                ],
            );
            prop_oneof![
                wire_arm,
                Just(zero_nonce),
                Just(bad_leaf_len),
                Just(bad_path_len),
                Just(short_path_header),
            ]
            .prop_map(move |canonical_bytes| MerkleCustodyChallengeProduct {
                form,
                canonical_bytes,
            })
            .boxed()
        }
    }
}

/// Composes relationally mismatched `(Request, AuditPacket)` [`RelatedMerkleCustodyChallengePair`] tuples.
pub fn arb_mismatched_merkle_custody_challenge_pair(
    params: RelatedCustodyChallengeStrategyParams,
) -> BoxedStrategy<RelatedMerkleCustodyChallengePair> {
    let scheme_id = params.scheme_id;
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id,
        codec_kind: params.request_codec_kind,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id,
        codec_kind: params.audit_packet_codec_kind,
    };
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf bytes fit in u64");
    let total = leaf_u64 * 4;
    let base_nonce = [0x91_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let alt_nonce = [0x92_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let base_root = canonical_root_for_scheme(scheme_id, 0x33);
    let alt_root = canonical_root_for_scheme(scheme_id, 0x44);

    let audit_packet = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(audit_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        scheme_id: Some(scheme_id),
                        challenge_nonce: Some(base_nonce),
                        target_root: Some(base_root),
                        total_byte_length: Some(total),
                        challenged_leaf_index: Some(0),
                        ..Default::default()
                    },
                ),
            )),
        },
    );

    let make_req = |overrides: MerkleCustodyChallengeRequestViewOverrides| {
        build_merkle_custody_challenge_product(
            MerkleCustodyChallengeProductConstructorParamsOverrides {
                form: Some(req_form),
                view: Some(MerkleCustodyChallengeView::Request(
                    build_merkle_custody_challenge_request_view(overrides),
                )),
            },
        )
    };

    let wrong_nonce = make_req(MerkleCustodyChallengeRequestViewOverrides {
        scheme_id: Some(scheme_id),
        challenge_nonce: Some(alt_nonce),
        target_root: Some(base_root),
        total_byte_length: Some(total),
        challenged_leaf_index: Some(0),
        expected_leaf_byte_length: None,
    });
    let wrong_root = make_req(MerkleCustodyChallengeRequestViewOverrides {
        scheme_id: Some(scheme_id),
        challenge_nonce: Some(base_nonce),
        target_root: Some(alt_root),
        total_byte_length: Some(total),
        challenged_leaf_index: Some(0),
        expected_leaf_byte_length: None,
    });
    let wrong_total = make_req(MerkleCustodyChallengeRequestViewOverrides {
        scheme_id: Some(scheme_id),
        challenge_nonce: Some(base_nonce),
        target_root: Some(base_root),
        total_byte_length: Some(total + leaf_u64),
        challenged_leaf_index: Some(0),
        expected_leaf_byte_length: None,
    });
    let wrong_leaf_idx = make_req(MerkleCustodyChallengeRequestViewOverrides {
        scheme_id: Some(scheme_id),
        challenge_nonce: Some(base_nonce),
        target_root: Some(base_root),
        total_byte_length: Some(total),
        challenged_leaf_index: Some(1),
        expected_leaf_byte_length: None,
    });
    let other_scheme = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => CommitmentSchemeId::Blake3Bao1k,
        CommitmentSchemeId::Blake3Bao1k => CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let wrong_scheme_req = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(MerkleCustodyChallengeForm::Request {
                scheme_id: other_scheme,
                codec_kind: params.request_codec_kind,
            }),
            view: None,
        },
    );

    prop_oneof![
        Just(wrong_nonce),
        Just(wrong_root),
        Just(wrong_total),
        Just(wrong_leaf_idx),
        Just(wrong_scheme_req),
        Just(audit_packet.clone()),
    ]
    .prop_map(move |request| RelatedMerkleCustodyChallengePair {
        request,
        audit_packet: audit_packet.clone(),
    })
    .boxed()
}
