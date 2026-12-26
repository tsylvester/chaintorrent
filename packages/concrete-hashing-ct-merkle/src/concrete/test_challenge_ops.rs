//! Unit tests proving `AnswerCustodyChallenge` (with supplied or derived outboard) and `AuditCustodyResponse` across
//! `0`-byte root leaves, partial final leaves, `5,256`-byte `9`-level `4 KiB`-leaf audit packets, `Public`/`Keyed`
//! modes, `FieldFrame`/`EvmAbi` codecs, and malformed/tampered refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use hashing_port::declaration::{
    DecodeHashingCustodyAuditOutcomeParams, HashingByteInputRole, HashingDeclarationError,
    HashingInput, HashingOutput, HashingStagePlanParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParams,
    DecodeMerkleRootParams, MerkleCodecKind, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView, MerkleRoot, MerkleRootForm,
    MerkleRootView, RelatedCustodyChallengeStrategyParams,
    arb_malformed_merkle_custody_challenge_product, arb_mismatched_merkle_custody_challenge_pair,
};

use crate::error::{CtMerkleChallengeField, CtMerkleError};

use super::build_ct_merkle_hashing_concrete;
use super::test::{
    assert_member_value_refusal, assert_member_value_refusal_with_recovery, deterministic_pattern,
    invoke_fresh, make_byte_input, make_verification_secret, test_key,
};

fn answer_challenge_ok(
    concrete: &super::CtMerkleHashingConcrete,
    key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    output_codec_kind: MerkleCodecKind,
    object_bytes: hashing_port::declaration::HashingByteInputProduct,
    outboard: Option<protocol_products::merkle_commitment::MerkleOutboardProduct>,
    challenge_request: MerkleCustodyChallengeProduct,
    verification_secret: Option<
        protocol_products::merkle_commitment::MerkleVerificationSecretProduct,
    >,
) -> MerkleCustodyChallengeProduct {
    let HashingOutput::AnswerCustodyChallenge { audit_packet } = invoke_fresh(
        concrete,
        key,
        HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind },
        HashingInput::AnswerCustodyChallenge {
            object_bytes,
            outboard,
            challenge_request,
            verification_secret,
        },
    )
    .expect("AnswerCustodyChallenge must succeed") else {
        panic!("expected AnswerCustodyChallenge");
    };
    audit_packet
}

fn audit_challenge_ok(
    concrete: &super::CtMerkleHashingConcrete,
    key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    challenge_request: MerkleCustodyChallengeProduct,
    audit_packet: MerkleCustodyChallengeProduct,
    verification_secret: Option<
        protocol_products::merkle_commitment::MerkleVerificationSecretProduct,
    >,
) -> hashing_port::declaration::HashingCustodyAuditOutcomeProduct {
    let HashingOutput::AuditCustodyResponse { outcome } = invoke_fresh(
        concrete,
        key,
        HashingStagePlanParams::AuditCustodyResponse,
        HashingInput::AuditCustodyResponse {
            challenge_request,
            audit_packet,
            verification_secret,
        },
    )
    .expect("AuditCustodyResponse must succeed") else {
        panic!("expected AuditCustodyResponse");
    };
    outcome
}

fn make_challenge_request(
    challenge_nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    target_root: MerkleRoot,
    total_byte_length: u64,
    challenged_leaf_index: u64,
    expected_leaf_byte_length: u32,
) -> MerkleCustodyChallengeProduct {
    MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
        form: MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            challenge_nonce,
            target_root,
            total_byte_length,
            challenged_leaf_index,
            expected_leaf_byte_length,
        }),
    })
    .expect("valid challenge request")
}

fn commit_with_outboard_ok(
    concrete: &super::CtMerkleHashingConcrete,
    key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    target_root_form: MerkleRootForm,
    payload_bytes: hashing_port::declaration::HashingByteInputProduct,
    verification_secret: Option<
        protocol_products::merkle_commitment::MerkleVerificationSecretProduct,
    >,
) -> (
    MerkleRoot,
    protocol_products::merkle_commitment::MerkleOutboardProduct,
) {
    let HashingOutput::CommitMerkle {
        root,
        outboard: Some(outboard),
    } = invoke_fresh(
        concrete,
        key,
        HashingStagePlanParams::CommitMerkle {
            target_root_form,
            emit_outboard: true,
        },
        HashingInput::CommitMerkle {
            payload_bytes,
            verification_secret,
        },
    )
    .expect("CommitMerkle with outboard must succeed")
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let decoded = root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: target_root_form,
        })
        .expect("root decodes");
    let raw_root = match decoded.view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => root,
        MerkleRootView::PlaintextAbsent => panic!("absent root has no tree"),
    };
    (raw_root, outboard)
}

/// Covers: SW-04, CR-02@v2, E93, BRANCH-ANSWER-CHALLENGE-WITH-OUTBOARD-SUCCESS@v2, BRANCH-ANSWER-CHALLENGE-DERIVED-OUTBOARD-SUCCESS@v2, BRANCH-AUDIT-CHALLENGE-SUCCESS@v2
/// Contract: AnswerCustodyChallenge produces identical verified 5,256-byte 9-level 4 KiB-leaf audit packets with supplied or derived outboards, supports 0-byte and keyed partial-final-leaf trees, and AuditCustodyResponse authenticates each packet root-to-leaf.
/// Arrange: CtMerkleHashingConcrete, 2 MiB (512-leaf, 9-level) public object, 0-byte public object, and 9_000-byte keyed object.
/// Act: commit each object, answer custody challenges via both Some(outboard) and None (derived outboard), and audit every emitted AuditPacket via AuditCustodyResponse.
/// Assert: 9-level audit packet carries 4_096-byte leaf + 1_160-byte path = 5_256 bytes, supplied and derived packets match bit-for-bit, and every audit outcome reports exact target_root, nonce, leaf index, and verified_leaf_byte_length.
#[test]
fn answer_and_audit_custody_challenge_cover_5256b_9_level_zero_and_keyed_partial_leaf() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();

    // 1. 2 MiB (512 leaves => 9-level binary tree) -> 5,256-byte audit packet (4_096 leaf + 1_160 path)
    let two_mib = deterministic_pattern(512 * 4_096, 0x71);
    let two_mib_prod = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        512 * 4_096,
        two_mib,
    );
    let pub_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let (root_2m, ob_2m) =
        commit_with_outboard_ok(&concrete, key, pub_form, two_mib_prod.clone(), None);
    let nonce_2m = [0xC3_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let req_2m = make_challenge_request(nonce_2m, root_2m, 512 * 4_096, 257, 4_096);

    // Act — supplied outboard + derived outboard
    let supplied_2m = answer_challenge_ok(
        &concrete,
        key,
        MerkleCodecKind::EvmAbi,
        two_mib_prod.clone(),
        Some(ob_2m),
        req_2m.clone(),
        None,
    );
    let derived_2m = answer_challenge_ok(
        &concrete,
        key,
        MerkleCodecKind::EvmAbi,
        two_mib_prod,
        None,
        req_2m.clone(),
        None,
    );
    let outcome_2m = audit_challenge_ok(&concrete, key, req_2m.clone(), supplied_2m.clone(), None);

    // 2. 0-byte public root leaf
    let zero_prod = make_byte_input(HashingByteInputRole::AsServedPlaintext, 4_096, Vec::new());
    let (zero_root, zero_ob) =
        commit_with_outboard_ok(&concrete, key, pub_form, zero_prod.clone(), None);
    let zero_nonce = [0x4D_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let zero_req = make_challenge_request(zero_nonce, zero_root, 0, 0, 0);
    let zero_pkt = answer_challenge_ok(
        &concrete,
        key,
        MerkleCodecKind::FieldFrame,
        zero_prod,
        Some(zero_ob),
        zero_req.clone(),
        None,
    );
    let zero_outcome = audit_challenge_ok(&concrete, key, zero_req, zero_pkt, None);

    // 3. Keyed partial final leaf (9_000 bytes => leaf 2 has 808 bytes)
    let keyed_obj = deterministic_pattern(9_000, 0x3D);
    let keyed_prod = make_byte_input(HashingByteInputRole::AsServedPlaintext, 16_384, keyed_obj);
    let keyed_secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        0x7E,
    );
    let keyed_form = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let (keyed_root, _keyed_ob) = commit_with_outboard_ok(
        &concrete,
        key,
        keyed_form,
        keyed_prod.clone(),
        Some(keyed_secret.clone()),
    );
    let keyed_nonce = [0x6B_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let keyed_req = make_challenge_request(keyed_nonce, keyed_root, 9_000, 2, 808);
    let keyed_pkt = answer_challenge_ok(
        &concrete,
        key,
        MerkleCodecKind::FieldFrame,
        keyed_prod,
        None,
        keyed_req.clone(),
        Some(keyed_secret.clone()),
    );
    let keyed_outcome =
        audit_challenge_ok(&concrete, key, keyed_req, keyed_pkt, Some(keyed_secret));

    // Assert
    let decoded_2m = supplied_2m
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: supplied_2m.form(),
            expected_request: Some(&req_2m),
        })
        .expect("audit packet decodes relationally");
    let MerkleCustodyChallengeView::AuditPacket(pkt_2m) = decoded_2m.view else {
        panic!("expected AuditPacket view");
    };
    assert_eq!(supplied_2m, derived_2m);
    assert_eq!(pkt_2m.leaf_bytes.len(), 4_096);
    assert_eq!(pkt_2m.merkle_path_bytes.len(), 1_160);
    assert_eq!(
        pkt_2m.leaf_bytes.len() + pkt_2m.merkle_path_bytes.len(),
        5_256
    );
    let decoded_outcome_2m = outcome_2m
        .decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
            accepted_form: outcome_2m.form(),
        })
        .expect("outcome decodes");
    assert_eq!(decoded_outcome_2m.view.target_root, root_2m);
    assert_eq!(decoded_outcome_2m.view.challenge_nonce, nonce_2m);
    assert_eq!(decoded_outcome_2m.view.challenged_leaf_index, 257);
    assert_eq!(decoded_outcome_2m.view.verified_leaf_byte_length, 4_096);

    let decoded_zero_outcome = zero_outcome
        .decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
            accepted_form: zero_outcome.form(),
        })
        .expect("0-byte outcome decodes");
    assert_eq!(decoded_zero_outcome.view.target_root, zero_root);
    assert_eq!(decoded_zero_outcome.view.challenge_nonce, zero_nonce);
    assert_eq!(decoded_zero_outcome.view.challenged_leaf_index, 0);
    assert_eq!(decoded_zero_outcome.view.verified_leaf_byte_length, 0);

    let decoded_keyed_outcome = keyed_outcome
        .decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
            accepted_form: keyed_outcome.form(),
        })
        .expect("keyed outcome decodes");
    assert_eq!(decoded_keyed_outcome.view.target_root, keyed_root);
    assert_eq!(decoded_keyed_outcome.view.challenge_nonce, keyed_nonce);
    assert_eq!(decoded_keyed_outcome.view.challenged_leaf_index, 2);
    assert_eq!(decoded_keyed_outcome.view.verified_leaf_byte_length, 808);
} // answer_and_audit_custody_challenge_cover_5256b_9_level_zero_and_keyed_partial_leaf

/// Covers: SW-04, CR-02@v2, EC-02, BRANCH-ANSWER-CHALLENGE-RECEIPT-OR-ENGINE-REFUSED@v2, BRANCH-AUDIT-CHALLENGE-RECEIPT-OR-ENGINE-REFUSED@v2
/// Contract: AnswerCustodyChallenge refuses malformed requests, object-length mismatches, and outboard target-root mismatches, and AuditCustodyResponse refuses relationally mismatched (request, audit_packet) pairs, tampered leaf bytes, and wrong keyed secrets with intact Error::source() chains.
/// Arrange: CtMerkleHashingConcrete, malformed challenge request, mismatched (request, audit_packet) pair, committed keyed object, tampered leaf audit packet, and wrong verification secret.
/// Act: invoke AnswerCustodyChallenge and AuditCustodyResponse across every refusal scenario.
/// Assert: every call returns ValueRefusal downcasting to the exact expected CtMerkleError variant and preserving MerkleCommitmentError source chains on receipt refusals.
#[test]
fn answer_and_audit_custody_challenge_refuse_malformed_relational_and_tampered_inputs() {
    // Arrange
    let concrete = build_ct_merkle_hashing_concrete(Default::default());
    let key = test_key();
    let mut runner = TestRunner::deterministic();
    let mut bad_req_tree =
        arb_malformed_merkle_custody_challenge_product(MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
        .expect("malformed request tree");
    while bad_req_tree.simplify() {}
    let malformed_req = bad_req_tree.current();

    let mut mismatched_tree =
        arb_mismatched_merkle_custody_challenge_pair(RelatedCustodyChallengeStrategyParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            request_codec_kind: MerkleCodecKind::FieldFrame,
            audit_packet_codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
        .expect("mismatched pair tree");
    while mismatched_tree.simplify() {}
    let mismatched_pair = mismatched_tree.current();
    let mismatch_req = mismatched_pair.request;
    let mismatch_pkt = mismatched_pair.audit_packet;

    // Commit valid keyed object and answer leaf 1
    let obj_bytes = deterministic_pattern(8_192, 0x4C);
    let obj_prod = make_byte_input(HashingByteInputRole::AsServedPlaintext, 16_384, obj_bytes);
    let secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        0x22,
    );
    let wrong_secret = make_verification_secret(
        CommitmentSchemeId::CtMerkle512_4kV1,
        MerkleCodecKind::FieldFrame,
        0x88,
    );
    let keyed_form = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let (root, valid_ob) = commit_with_outboard_ok(
        &concrete,
        key,
        keyed_form,
        obj_prod.clone(),
        Some(secret.clone()),
    );
    let valid_req = make_challenge_request(
        [0x91_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        root,
        8_192,
        1,
        4_096,
    );
    let valid_pkt = answer_challenge_ok(
        &concrete,
        key,
        MerkleCodecKind::FieldFrame,
        obj_prod.clone(),
        Some(valid_ob.clone()),
        valid_req.clone(),
        Some(secret.clone()),
    );

    // Act & Assert — AnswerCustodyChallenge malformed request + object length mismatch
    let err_bad_req = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingInput::AnswerCustodyChallenge {
            object_bytes: obj_prod,
            outboard: None,
            challenge_request: malformed_req,
            verification_secret: None,
        },
    )
    .expect_err("malformed request must fail");
    let _ = assert_member_value_refusal_with_recovery(err_bad_req, Vec::new(), |bad_req_ct| {
        assert!(matches!(
            bad_req_ct,
            CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(_))
        ));
        assert!(bad_req_ct.source().and_then(Error::source).is_some());
    });

    let err_obj_len = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingInput::AnswerCustodyChallenge {
            object_bytes: make_byte_input(
                HashingByteInputRole::AsServedPlaintext,
                16_384,
                vec![0x11; 100],
            ),
            outboard: None,
            challenge_request: valid_req.clone(),
            verification_secret: Some(secret.clone()),
        },
    )
    .expect_err("mismatched object length must fail");
    assert_member_value_refusal(
        err_obj_len,
        &CtMerkleError::ObjectLengthMismatch {
            declared_total_bytes: 8_192,
            actual_object_bytes: 100,
        },
    );

    // Different target root with derived vs supplied outboard
    let other_root = MerkleRoot::try_new(
        protocol_products::merkle_commitment::MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [0xFE_u8; 64],
        },
    )
    .expect("other root");
    let wrong_root_req = make_challenge_request(
        [0x91_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        other_root,
        8_192,
        1,
        4_096,
    );
    let err_wrong_target_derived = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingInput::AnswerCustodyChallenge {
            object_bytes: make_byte_input(
                HashingByteInputRole::AsServedPlaintext,
                16_384,
                deterministic_pattern(8_192, 0x4C),
            ),
            outboard: None,
            challenge_request: wrong_root_req.clone(),
            verification_secret: Some(secret.clone()),
        },
    )
    .expect_err("wrong target root with derived outboard must fail with OutboardRootMismatch");
    assert_member_value_refusal(
        err_wrong_target_derived,
        &CtMerkleError::OutboardRootMismatch {
            total_byte_length: 8_192,
        },
    );

    let err_wrong_target_supplied = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AnswerCustodyChallenge {
            output_codec_kind: MerkleCodecKind::FieldFrame,
        },
        HashingInput::AnswerCustodyChallenge {
            object_bytes: make_byte_input(
                HashingByteInputRole::AsServedPlaintext,
                16_384,
                deterministic_pattern(8_192, 0x4C),
            ),
            outboard: Some(valid_ob),
            challenge_request: wrong_root_req,
            verification_secret: Some(secret.clone()),
        },
    )
    .expect_err("wrong target root with supplied outboard must fail with ChallengePacketMismatch");
    assert_member_value_refusal(
        err_wrong_target_supplied,
        &CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::TargetRoot,
        },
    );

    // AuditCustodyResponse: relational mismatch + tampered leaf + wrong keyed secret
    let err_relational = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AuditCustodyResponse,
        HashingInput::AuditCustodyResponse {
            challenge_request: mismatch_req,
            audit_packet: mismatch_pkt,
            verification_secret: None,
        },
    )
    .expect_err("relationally mismatched request/packet must fail");
    let _ = assert_member_value_refusal_with_recovery(err_relational, Vec::new(), |rel_ct| {
        assert!(matches!(
            rel_ct,
            CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(_))
        ));
        assert!(rel_ct.source().and_then(Error::source).is_some());
    });

    let MerkleCustodyChallengeView::AuditPacket(mut tampered_pkt_view) = valid_pkt
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: valid_pkt.form(),
            expected_request: Some(&valid_req),
        })
        .expect("decode valid packet")
        .view
    else {
        panic!("expected AuditPacket");
    };
    tampered_pkt_view.leaf_bytes[0] ^= 0x01;
    let tampered_pkt =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: valid_pkt.form(),
            view: MerkleCustodyChallengeView::AuditPacket(tampered_pkt_view),
        })
        .expect("re-encode tampered packet");
    let err_tampered = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AuditCustodyResponse,
        HashingInput::AuditCustodyResponse {
            challenge_request: valid_req.clone(),
            audit_packet: tampered_pkt,
            verification_secret: Some(secret),
        },
    )
    .expect_err("tampered leaf must fail custody audit");
    assert_member_value_refusal(
        err_tampered,
        &CtMerkleError::ChallengeAuthenticationFailed {
            total_byte_length: 8_192,
            challenged_leaf_index: 1,
        },
    );

    let err_wrong_secret = invoke_fresh(
        &concrete,
        key,
        HashingStagePlanParams::AuditCustodyResponse,
        HashingInput::AuditCustodyResponse {
            challenge_request: valid_req,
            audit_packet: valid_pkt,
            verification_secret: Some(wrong_secret),
        },
    )
    .expect_err("wrong keyed secret must fail custody audit");
    assert_member_value_refusal(
        err_wrong_secret,
        &CtMerkleError::ChallengeAuthenticationFailed {
            total_byte_length: 8_192,
            challenged_leaf_index: 1,
        },
    );
} // answer_and_audit_custody_challenge_refuse_malformed_relational_and_tampered_inputs
