//! Unit tests verifying `TransportTransferEnvelope::compute_envelope_fingerprint` sensitivity to verified-slice `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` boundary-leaf witnesses.

#![allow(clippy::expect_used)]

use protocol_products::merkle_commitment::{
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceViewOverrides, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};
use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};

use super::{
    ObjectSeedingTransferEnvelopeOverrides, SwarmObjectTarget, TransportFingerprintParamsOverrides,
    TransportTransferEnvelope, VerifiedPieceBatchPayload, VerifiedTransportPieceOverrides,
    build_object_seeding_transfer_envelope, build_swarm_object_target,
    build_transport_fingerprint_params, build_verified_transport_piece,
};

fn build_witnessed_slice(
    target: &SwarmObjectTarget,
    slice_start: u64,
    slice_bytes: Vec<u8>,
    leading_leaf_prefix_bytes: Vec<u8>,
    trailing_leaf_suffix_bytes: Vec<u8>,
) -> MerkleVerifiedSliceProduct {
    let slice_form = target.form().merkle_verified_slice_form();
    let view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        scheme_id: Some(slice_form.scheme_id()),
        disclosure_mode: Some(slice_form.disclosure_mode()),
        root: Some(target.decoded_root()),
        total_byte_length: Some(target.total_byte_length()),
        slice_start: Some(slice_start),
        slice_bytes: Some(slice_bytes),
        leading_leaf_prefix_bytes: Some(leading_leaf_prefix_bytes),
        trailing_leaf_suffix_bytes: Some(trailing_leaf_suffix_bytes),
        ..Default::default()
    });
    build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
        form: Some(slice_form),
        view: Some(view),
    })
}

fn build_seeding_envelope_with_witness_fills(
    target: &SwarmObjectTarget,
    trailing_fill: u8,
    leading_fill: u8,
) -> TransportTransferEnvelope {
    let piece_one_idx = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let first_slice = build_witnessed_slice(
        target,
        16_384,
        vec![0xA1_u8; 17],
        Vec::new(),
        vec![trailing_fill; 4_079],
    );
    let second_slice = build_witnessed_slice(
        target,
        16_401,
        vec![0xB2_u8; 16_367],
        vec![leading_fill; 17],
        Vec::new(),
    );
    let piece_one = build_verified_transport_piece(VerifiedTransportPieceOverrides {
        expected_target_form: Some(target.form()),
        target: Some(target.clone()),
        piece_index: Some(piece_one_idx),
        verified_slices: Some(vec![first_slice, second_slice]),
    });
    TransportTransferEnvelope::StageVerifiedObjectForSeeding(
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            target: Some(target.clone()),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece_one],
            }),
            ..Default::default()
        }),
    )
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-ENVELOPE-FINGERPRINT-PRIMITIVE-OR-SUCCESS@v2
/// Contract: TransportTransferEnvelope::compute_envelope_fingerprint frames verified-slice leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes in its public transcript so envelopes differing solely in either boundary-leaf witness yield distinct InputFingerprints while identical witness bytes remain deterministic.
/// Arrange: three valid StageVerifiedObjectForSeeding envelopes over the same 32 KiB target and identical non-leaf-aligned piece-1 slice geometry, proof_bytes, and slice_bytes: base (trailing 0x11, leading 0x22), trailing-mutated (trailing 0x33, leading 0x22), and leading-mutated (trailing 0x11, leading 0x44), plus a 32-byte KMAC256 digest key.
/// Act: invoke compute_envelope_fingerprint twice on the base envelope and once each on the trailing-mutated and leading-mutated envelopes.
/// Assert: repeated base calls produce equal InputFingerprints, mutating trailing_leaf_suffix_bytes alone and mutating leading_leaf_prefix_bytes alone each produce an InputFingerprint distinct from the base and from each other.
#[test]
fn envelope_fingerprint_distinguishes_leading_and_trailing_boundary_leaf_witness_bytes() {
    // Arrange
    let target = build_swarm_object_target(Default::default());
    let base_env = build_seeding_envelope_with_witness_fills(&target, 0x11, 0x22);
    let trailing_diff_env = build_seeding_envelope_with_witness_fills(&target, 0x33, 0x22);
    let leading_diff_env = build_seeding_envelope_with_witness_fills(&target, 0x11, 0x44);
    let valid_key = b"transport-envelope-kmac256-prf-key";

    // Act
    let fp_base_first = base_env
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("base witnessed envelope fingerprint succeeds");
    let fp_base_second = base_env
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("repeated base witnessed envelope fingerprint succeeds");
    let fp_trailing_diff = trailing_diff_env
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("trailing-witness-mutated envelope fingerprint succeeds");
    let fp_leading_diff = leading_diff_env
        .compute_envelope_fingerprint(build_transport_fingerprint_params(
            valid_key,
            None,
            TransportFingerprintParamsOverrides,
        ))
        .expect("leading-witness-mutated envelope fingerprint succeeds");

    // Assert
    assert_eq!(fp_base_first, fp_base_second);
    assert_ne!(fp_base_first, fp_trailing_diff);
    assert_ne!(fp_base_first, fp_leading_diff);
    assert_ne!(fp_trailing_diff, fp_leading_diff);
} // envelope_fingerprint_distinguishes_leading_and_trailing_boundary_leaf_witness_bytes
