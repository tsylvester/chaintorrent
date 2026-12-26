//! Custody-challenge answering and auditing tests (unkeyed and keyed success paths and per-field
//! mismatch refusals) for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hashing_port::declaration::{
    DecodeHashingCustodyAuditOutcomeParams, HashingByteInputRole, HashingInput,
    HashingOperationKind, HashingOutput, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParams,
    DecodeMerkleRootParams, LeafGeometryParams, MerkleCodecKind, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView, MerkleRootForm, MerkleRootView,
    VERIFICATION_SECRET_BYTE_LENGTH,
};

use crate::error::{Blake3BaoCustodyMismatchField, Blake3BaoErrorKind};

use super::test::{
    assert_member_value_refusal, build_test_member, make_byte_input, make_verification_secret,
    test_idempotency_key,
};

fn invoke_audit_expect_field_refusal(
    member: &hashing_port::call::HashingCallMember,
    key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    challenge_request: MerkleCustodyChallengeProduct,
    audit_packet: MerkleCustodyChallengeProduct,
    verification_secret: Option<
        protocol_products::merkle_commitment::MerkleVerificationSecretProduct,
    >,
    expected_field: Blake3BaoCustodyMismatchField,
) {
    let err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AuditCustodyResponse,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AuditCustodyResponse {
                    challenge_request,
                    audit_packet,
                    verification_secret,
                }),
            },
        )
        .expect_err("mismatched custody audit must be refused");
    assert!(
        assert_member_value_refusal(
            err,
            HashingOperationKind::AuditCustodyResponse,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: expected_field,
            },
            Vec::new(),
        )
        .is_empty()
    );
}

/// Covers: CR-02@v2, E93, BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-SUCCESS@v2, BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-REFUSAL@v2, BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-SUCCESS@v2, BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-REFUSAL@v2
/// Contract: AnswerCustodyChallenge (with and without outboard) and AuditCustodyResponse succeed on valid unkeyed and keyed challenges and classify every custody mismatch field (Nonce, TargetRoot, TotalByteLength, ChallengedLeafIndex, LeafProof) cleanly.
/// Arrange: 3_500-byte Ciphertext payload (4 leaves) committed with outboard, plus a second payload for mismatched root/length and tampered audit packets.
/// Act: answer challenge with Some(outboard) and None, audit valid response, then test every mismatch field refusal.
/// Assert: valid answers and audits match expected nonce/root/leaf metadata, and each mismatch downcasts to its exact Blake3BaoCustodyMismatchField.
#[test]
fn custody_challenge_answer_and_audit_success_and_per_field_refusals() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let payload: Vec<u8> = (0..3_500)
        .map(|i| u8::try_from((i * 37 + 11) & 0xFF).expect("byte"))
        .collect();
    let obj = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        4_096,
        payload.clone(),
    );
    let ct_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let HashingOutput::CommitMerkle {
        root: root_prod,
        outboard: Some(outboard_prod),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: ct_form,
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: obj.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect("commit succeeds")
    else {
        panic!("expected CommitMerkle with outboard");
    };
    let MerkleRootView::Ciphertext {
        root: target_root, ..
    } = root_prod
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: ct_form,
        })
        .expect("root decodes")
        .view
    else {
        panic!("expected Ciphertext root");
    };

    let total_byte_length = u64::try_from(payload.len()).expect("fits u64");
    let challenged_leaf_index = 3_u64;
    let expected_leaf_len = CommitmentSchemeId::Blake3Bao1k
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length,
            leaf_index: challenged_leaf_index,
        })
        .expect("leaf 3 valid");
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let nonce = [0x7E_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let challenge_req =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: req_form,
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                challenge_nonce: nonce,
                target_root,
                total_byte_length,
                challenged_leaf_index,
                expected_leaf_byte_length: expected_leaf_len,
            }),
        })
        .expect("valid custody request");

    // Act: Answer with Some(outboard) and with None (on-demand outboard)
    let mut packets = Vec::new();
    for ob_opt in [Some(outboard_prod.clone()), None] {
        let HashingOutput::AnswerCustodyChallenge { audit_packet } = member
            .port
            .invoke(
                HashingPortParams {
                    plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                        output_codec_kind: MerkleCodecKind::EvmAbi,
                    },
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::AnswerCustodyChallenge {
                            object_bytes: obj.clone(),
                            outboard: ob_opt,
                            challenge_request: challenge_req.clone(),
                            verification_secret: None,
                        },
                    ),
                },
            )
            .expect("AnswerCustodyChallenge succeeds")
        else {
            panic!("expected AnswerCustodyChallenge output");
        };
        packets.push(audit_packet);
    }
    assert_eq!(packets[0], packets[1]);
    let valid_packet = packets.remove(0);

    // Audit valid packet
    let HashingOutput::AuditCustodyResponse { outcome } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AuditCustodyResponse,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AuditCustodyResponse {
                    challenge_request: challenge_req.clone(),
                    audit_packet: valid_packet.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect("AuditCustodyResponse succeeds")
    else {
        panic!("expected AuditCustodyResponse output");
    };
    // Assert
    let outcome_view = outcome
        .decode_receipt(DecodeHashingCustodyAuditOutcomeParams {
            accepted_form: outcome.form(),
        })
        .expect("outcome decodes")
        .view;
    assert_eq!(outcome_view.challenge_nonce, nonce);
    assert_eq!(outcome_view.target_root, target_root);
    assert_eq!(outcome_view.total_byte_length, total_byte_length);
    assert_eq!(outcome_view.challenged_leaf_index, challenged_leaf_index);
    assert_eq!(outcome_view.verified_leaf_byte_length, expected_leaf_len);

    // Answer refusal: mismatched object length -> CustodyChallengeMismatch(TotalByteLength)
    let short_obj = make_byte_input(HashingByteInputRole::EncryptedPayload, 4_096, vec![1; 100]);
    let answer_len_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                    object_bytes: short_obj,
                    outboard: None,
                    challenge_request: challenge_req.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect_err("wrong object length must fail AnswerCustodyChallenge");
    assert!(
        assert_member_value_refusal(
            answer_len_err,
            HashingOperationKind::AnswerCustodyChallenge,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::TotalByteLength,
            },
            Vec::new(),
        )
        .is_empty()
    );

    // Audit per-field refusals: Nonce, TargetRoot, TotalByteLength, ChallengedLeafIndex, LeafProof
    let audit_form = valid_packet.form();
    let MerkleCustodyChallengeView::AuditPacket(valid_pkt_view) = valid_packet
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: audit_form,
            expected_request: Some(&challenge_req),
        })
        .expect("packet decodes")
        .view
    else {
        panic!("expected AuditPacket");
    };

    // 1. Nonce mismatch
    let mut wrong_nonce_view = valid_pkt_view.clone();
    wrong_nonce_view.challenge_nonce[0] ^= 0xFF;
    let wrong_nonce_pkt =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: audit_form,
            view: MerkleCustodyChallengeView::AuditPacket(wrong_nonce_view),
        })
        .expect("valid packet");
    invoke_audit_expect_field_refusal(
        &member,
        key,
        challenge_req.clone(),
        wrong_nonce_pkt,
        None,
        Blake3BaoCustodyMismatchField::Nonce,
    );

    // 2. TargetRoot mismatch (request with different root)
    let other_obj = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        4_096,
        vec![0x99; 3_500],
    );
    let HashingOutput::CommitMerkle {
        root: other_root_prod,
        ..
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: ct_form,
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: other_obj,
                    verification_secret: None,
                }),
            },
        )
        .expect("other commit succeeds")
    else {
        panic!("expected CommitMerkle");
    };
    let MerkleRootView::Ciphertext {
        root: other_root, ..
    } = other_root_prod
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: ct_form,
        })
        .expect("decodes")
        .view
    else {
        panic!("expected Ciphertext root");
    };
    let wrong_root_req =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: req_form,
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                challenge_nonce: nonce,
                target_root: other_root,
                total_byte_length,
                challenged_leaf_index,
                expected_leaf_byte_length: expected_leaf_len,
            }),
        })
        .expect("valid request");
    invoke_audit_expect_field_refusal(
        &member,
        key,
        wrong_root_req.clone(),
        valid_packet.clone(),
        None,
        Blake3BaoCustodyMismatchField::TargetRoot,
    );

    // Also test AnswerCustodyChallenge TargetRoot mismatch with supplied outboard
    let answer_root_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                    object_bytes: obj,
                    outboard: Some(outboard_prod),
                    challenge_request: wrong_root_req,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("answer target_root mismatch refused");
    assert!(
        assert_member_value_refusal(
            answer_root_err,
            HashingOperationKind::AnswerCustodyChallenge,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::TargetRoot,
            },
            Vec::new(),
        )
        .is_empty()
    );

    // 3. ChallengedLeafIndex mismatch
    let leaf0_req =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: req_form,
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                challenge_nonce: nonce,
                target_root,
                total_byte_length,
                challenged_leaf_index: 0,
                expected_leaf_byte_length: 1_024,
            }),
        })
        .expect("valid leaf 0 request");
    invoke_audit_expect_field_refusal(
        &member,
        key,
        leaf0_req,
        valid_packet,
        None,
        Blake3BaoCustodyMismatchField::ChallengedLeafIndex,
    );

    // 4. LeafProof tampered leaf byte
    let mut tampered_leaf_view = valid_pkt_view;
    tampered_leaf_view.leaf_bytes[0] ^= 0xFF;
    let tampered_leaf_pkt =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: audit_form,
            view: MerkleCustodyChallengeView::AuditPacket(tampered_leaf_view),
        })
        .expect("valid tampered packet");
    invoke_audit_expect_field_refusal(
        &member,
        key,
        challenge_req,
        tampered_leaf_pkt,
        None,
        Blake3BaoCustodyMismatchField::LeafProof,
    );
} // custody_challenge_answer_and_audit_success_and_per_field_refusals

/// Covers: CR-02@v2, BRANCH-INVOKE-ANSWER-CUSTODY-CHALLENGE-SUCCESS@v2, BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-SUCCESS@v2, BRANCH-INVOKE-AUDIT-CUSTODY-RESPONSE-REFUSAL@v2
/// Contract: PlaintextKeyed custody challenges succeed under the matching 32-byte verification secret and refuse an incorrect verification secret with CustodyChallengeMismatch(LeafProof).
/// Arrange: Blake3Bao HashingCallMember, keyed plaintext payload, matching verification secret, and wrong verification secret.
/// Act: commit, answer, and audit with matching secret, then audit with the wrong secret.
/// Assert: matching secret succeeds and wrong secret returns ValueRefusal downcasting to CustodyChallengeMismatch(LeafProof).
#[test]
fn keyed_plaintext_custody_challenge_roundtrip_and_wrong_key_refusal() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let keyed_sec = make_verification_secret(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        vec![0x33_u8; VERIFICATION_SECRET_BYTE_LENGTH],
    );
    let wrong_sec = make_verification_secret(
        CommitmentSchemeId::Blake3Bao1k,
        MerkleCodecKind::FieldFrame,
        vec![0x44_u8; VERIFICATION_SECRET_BYTE_LENGTH],
    );
    let keyed_pt = make_byte_input(
        HashingByteInputRole::AsServedPlaintext,
        64,
        b"secret-pt".to_vec(),
    );
    let keyed_form = MerkleRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    // Act
    let HashingOutput::CommitMerkle {
        root: k_root_prod,
        outboard: Some(k_outboard),
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: keyed_form,
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: keyed_pt.clone(),
                    verification_secret: Some(keyed_sec.clone()),
                }),
            },
        )
        .expect("keyed commit succeeds")
    else {
        panic!("expected keyed CommitMerkle");
    };
    let MerkleRootView::PlaintextKeyed { root: k_root, .. } = k_root_prod
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: keyed_form,
        })
        .expect("decodes")
        .view
    else {
        panic!("expected PlaintextKeyed root");
    };
    let k_req =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: MerkleCustodyChallengeForm::Request {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                challenge_nonce: [0x66_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                target_root: k_root,
                total_byte_length: 9,
                challenged_leaf_index: 0,
                expected_leaf_byte_length: 9,
            }),
        })
        .expect("valid keyed request");
    let HashingOutput::AnswerCustodyChallenge {
        audit_packet: k_pkt,
    } = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::FieldFrame,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                    object_bytes: keyed_pt,
                    outboard: Some(k_outboard),
                    challenge_request: k_req.clone(),
                    verification_secret: Some(keyed_sec.clone()),
                }),
            },
        )
        .expect("keyed answer succeeds")
    else {
        panic!("expected AnswerCustodyChallenge");
    };
    let _ = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::AuditCustodyResponse,
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::AuditCustodyResponse {
                    challenge_request: k_req.clone(),
                    audit_packet: k_pkt.clone(),
                    verification_secret: Some(keyed_sec),
                }),
            },
        )
        .expect("keyed audit succeeds");
    // Assert
    invoke_audit_expect_field_refusal(
        &member,
        key,
        k_req,
        k_pkt,
        Some(wrong_sec),
        Blake3BaoCustodyMismatchField::LeafProof,
    );
} // keyed_plaintext_custody_challenge_roundtrip_and_wrong_key_refusal
