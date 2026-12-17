//! Coverage-guided `libfuzzer-sys` fuzz target for `protocol_products::merkle_commitment` untrusted intakes (`CR-02@v3`, `EC-02@v2`, `SW-04@v2`, `XA-01@v3`).

#![no_main]

use canonical_codec::field_frame::FieldValue;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
    DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerificationSecretParams, DecodeMerkleVerifiedSliceParams, LeafGeometryParams,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentEncodingVersion,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootForm, MerkleRootFromFieldValueParams, MerkleRootNarrowing, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, PlaintextRootCommitment,
    PlaintextRootCommitmentConstructorParams, PlaintextRootDisclosureMode,
    RelatedCustodyChallengeStrategyParams, SliceGeometryParams,
    arb_malformed_merkle_custody_challenge_product, arb_malformed_merkle_outboard_product,
    arb_malformed_merkle_root_product, arb_malformed_merkle_verification_secret_product,
    arb_malformed_merkle_verified_slice_product, arb_merkle_custody_challenge_product,
    arb_merkle_outboard_product, arb_merkle_root_product, arb_merkle_verification_secret_product,
    arb_merkle_verified_slice_product, arb_mismatched_merkle_custody_challenge_pair,
    arb_related_merkle_custody_challenge_pair,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x4C_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn exercise_boundary_admissions_and_roots(data: &[u8]) {
    for &byte in data.iter().take(16) {
        if let Ok(scheme) = CommitmentSchemeId::try_from_wire_code(byte) {
            assert_eq!(scheme.wire_code(), byte);
        }
        if let Ok(mode) = PlaintextRootDisclosureMode::try_from_wire_code(byte) {
            assert_eq!(mode.wire_code(), byte);
        }
        if let Ok(codec) = MerkleCodecKind::try_from_wire_code(byte) {
            assert_eq!(codec.wire_code(), byte);
        }
        if let Ok(version) = MerkleCommitmentEncodingVersion::try_from_wire_tag(byte) {
            assert_eq!(version.wire_tag(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(scheme) = CommitmentSchemeId::try_from_name(text) {
            assert_eq!(scheme.name(), text);
        }
        if let Ok(mode) = PlaintextRootDisclosureMode::try_from_name(text) {
            assert_eq!(mode.name(), text);
        }
        if let Ok(codec) = MerkleCodecKind::try_from_name(text) {
            assert_eq!(codec.name(), text);
        }
    }

    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let scheme_id = select_from_slice(
        &CommitmentSchemeId::ALL,
        s0,
        CommitmentSchemeId::CtMerkle512_4kV1,
    );
    let disclosure_mode = select_from_slice(
        &PlaintextRootDisclosureMode::ALL,
        s1,
        PlaintextRootDisclosureMode::Public,
    );
    let root_bytes = read_fixed_array::<MERKLE_ROOT_BYTE_LENGTH>(data, 2);

    if let Ok(root) = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: root_bytes,
    }) {
        let field = root.to_field_value();
        assert_eq!(
            MerkleRoot::try_from_field_value(MerkleRootFromFieldValueParams {
                scheme_id,
                field_value: &field,
            }),
            Ok(root)
        );
    }

    let wrong_field = FieldValue::Uint8(s0);
    assert!(
        MerkleRoot::try_from_field_value(MerkleRootFromFieldValueParams {
            scheme_id,
            field_value: &wrong_field,
        })
        .is_err()
    );

    if let Ok(ct_root) =
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: root_bytes })
    {
        assert_eq!(ct_root.to_bytes(), root_bytes);
        assert_eq!(
            ct_root.into_merkle_root().into_narrowing(),
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root)
        );
    }

    if let Ok(commitment) =
        PlaintextRootCommitment::try_new(PlaintextRootCommitmentConstructorParams {
            disclosure_mode,
            deployment_scheme_id: scheme_id,
            root_bytes,
        })
    {
        assert_eq!(commitment.disclosure_mode(), disclosure_mode);
        assert_eq!(commitment.wire_root_bytes(), root_bytes);
    }

    let total_byte_length = u64::from_le_bytes(read_fixed_array::<8>(data, 2));
    let first_leaf = u64::from_le_bytes(read_fixed_array::<8>(data, 10));
    let last_leaf = u64::from_le_bytes(read_fixed_array::<8>(data, 18));
    let _ = scheme_id.total_leaf_count(total_byte_length);
    let _ = scheme_id.expected_outboard_byte_length(total_byte_length);
    let _ = scheme_id.expected_leaf_byte_length(LeafGeometryParams {
        total_byte_length,
        leaf_index: first_leaf,
    });
    let _ = scheme_id.expected_single_leaf_path_byte_length(LeafGeometryParams {
        total_byte_length,
        leaf_index: first_leaf,
    });
    let _ = scheme_id.expected_slice_proof_byte_length(SliceGeometryParams {
        total_byte_length,
        first_leaf_index: first_leaf,
        last_leaf_index: last_leaf,
    });
}

fn exercise_seeded_product_decoders(data: &[u8], seed: &[u8; 32]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    let root_form = select_from_slice(
        &MerkleRootForm::ALL,
        s0,
        MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) = arb_malformed_merkle_root_product(root_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: root_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_merkle_root_product(root_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form,
        }) {
            assert_eq!(
                MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                    form: root_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let secret_form = select_from_slice(
        &MerkleVerificationSecretForm::ALL,
        s1,
        MerkleVerificationSecretForm {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) =
        arb_malformed_merkle_verification_secret_product(secret_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeMerkleVerificationSecretParams {
                    accepted_form: secret_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_merkle_verification_secret_product(secret_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeMerkleVerificationSecretParams {
            accepted_form: secret_form,
        }) {
            assert_eq!(
                MerkleVerificationSecretProduct::try_new(
                    MerkleVerificationSecretProductConstructorParams {
                        form: secret_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }

    let outboard_form = select_from_slice(
        &MerkleOutboardForm::ALL,
        s2,
        MerkleOutboardForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) = arb_malformed_merkle_outboard_product(outboard_form).new_tree(&mut runner) {
        assert!(
            tree.current()
                .decode_receipt(DecodeMerkleOutboardParams {
                    accepted_form: outboard_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_merkle_outboard_product(outboard_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: outboard_form,
        }) {
            assert_eq!(
                MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                    form: outboard_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let slice_form = select_from_slice(
        &MerkleVerifiedSliceForm::ALL,
        s0,
        MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) = arb_malformed_merkle_verified_slice_product(slice_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: slice_form,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_merkle_verified_slice_product(slice_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice_form,
        }) {
            assert_eq!(
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: slice_form,
                    view: decoded.view,
                }),
                Ok(valid)
            );
        }
    }

    let challenge_form = select_from_slice(
        &MerkleCustodyChallengeForm::ALL,
        s1,
        MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    );
    if let Ok(tree) =
        arb_malformed_merkle_custody_challenge_product(challenge_form).new_tree(&mut runner)
    {
        assert!(
            tree.current()
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: challenge_form,
                    expected_request: None,
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_merkle_custody_challenge_product(challenge_form).new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(decoded) = valid.decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: challenge_form,
            expected_request: None,
        }) {
            assert_eq!(
                MerkleCustodyChallengeProduct::try_new(
                    MerkleCustodyChallengeProductConstructorParams {
                        form: challenge_form,
                        view: decoded.view,
                    }
                ),
                Ok(valid)
            );
        }
    }

    let rel_scheme = select_from_slice(
        &CommitmentSchemeId::ALL,
        s0,
        CommitmentSchemeId::CtMerkle512_4kV1,
    );
    let req_codec = select_from_slice(&MerkleCodecKind::ALL, s1, MerkleCodecKind::FieldFrame);
    let audit_codec = select_from_slice(&MerkleCodecKind::ALL, s2, MerkleCodecKind::EvmAbi);
    let rel_params = RelatedCustodyChallengeStrategyParams {
        scheme_id: rel_scheme,
        request_codec_kind: req_codec,
        audit_packet_codec_kind: audit_codec,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: rel_scheme,
        codec_kind: audit_codec,
    };
    if let Ok(tree) = arb_mismatched_merkle_custody_challenge_pair(rel_params).new_tree(&mut runner)
    {
        let pair = tree.current();
        assert!(
            pair.audit_packet
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: audit_form,
                    expected_request: Some(&pair.request),
                })
                .is_err()
        );
    }
    if let Ok(tree) = arb_related_merkle_custody_challenge_pair(rel_params).new_tree(&mut runner) {
        let pair = tree.current();
        assert!(
            pair.audit_packet
                .decode_receipt(DecodeMerkleCustodyChallengeParams {
                    accepted_form: audit_form,
                    expected_request: Some(&pair.request),
                })
                .is_ok()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_admissions_and_roots(data);
    exercise_seeded_product_decoders(data, &seed);
});
