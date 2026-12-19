//! Corrupted cryptographic proof, root, verification-secret, and out-of-object slice-range `ValueRefusal` checks for
//! [`super::mock_consumer_malformed_merkle`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, DecodeMerkleCustodyChallengeParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, LeafGeometryParams, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView, MerkleOutboardProduct,
    MerkleRootProduct, MerkleVerificationSecretProduct, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
};

use crate::declaration::{
    HashingByteInputProduct, HashingInput, HashingOperationKind, HashingOutput,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeView, HashingStagePlanParams,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::call_hashing;
use super::interface::{HashingCallDeps, HashingCallParams};
use super::mock_consumer_malformed_merkle::{build_keyed_secret, root_from_view};
use super::mock_consumer_runner::{
    assert_call_accepted, assert_port_value_refusal, checked_consumer_tally,
};
use super::mock_contract_impls::AcceptedMerkleProfile;
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
};

pub(super) struct CorruptedMerkleFixture {
    pub(super) stream_prof: AcceptedMerkleProfile,
    pub(super) slice_form: MerkleVerifiedSliceForm,
    pub(super) range_form: HashingSliceRangeForm,
    pub(super) max_slice_u32: u32,
    pub(super) obj_len: usize,
    pub(super) obj_a: HashingByteInputProduct,
    pub(super) obj_b: HashingByteInputProduct,
    pub(super) sec_a: Option<MerkleVerificationSecretProduct>,
    pub(super) root_a: MerkleRootProduct,
    pub(super) root_b: MerkleRootProduct,
    pub(super) outboard_a: MerkleOutboardProduct,
    pub(super) valid_range: HashingSliceRangeProduct,
    pub(super) slice_a: MerkleVerifiedSliceProduct,
}

pub(super) fn verify_corrupted_domain_merkle_refusals(
    call_deps: &HashingCallDeps,
    deps: &HashingConsumerContractDeps,
    fx: CorruptedMerkleFixture,
) -> Result<usize, HashingConsumerContractError> {
    let decl = &deps.declaration;
    let scheme_id = decl.commitment_scheme_id();
    let codec = fx.stream_prof.codec_kind;
    let check = HashingConsumerContractCheck::MalformedOrInvalidValueRefused;
    let key = build_stage_idempotency_key(Default::default());
    let mut total = 0_usize;

    let refuse_fresh = |plan_params: HashingStagePlanParams,
                        input: HashingInput,
                        label: &str|
     -> Result<usize, HashingConsumerContractError> {
        assert_port_value_refusal(
            deps,
            check,
            plan_params,
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(input),
            },
            None,
            label,
        )
    };
    let extract_plan = HashingStagePlanParams::ExtractVerifiedSlice {
        max_slice_bytes: fx.max_slice_u32,
    };
    let verify_plan = HashingStagePlanParams::VerifySliceProof {
        max_slice_bytes: fx.max_slice_u32,
    };

    let oob_range = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
        form: fx.range_form,
        view: HashingSliceRangeView {
            slice_start: u64::try_from(fx.obj_len + 1).expect("fits u64"),
            slice_byte_length: 1.min(fx.max_slice_u32),
        },
    })
    .expect("valid wire slice range past object EOF");
    for (plan, input, label, op) in [
        (
            extract_plan.clone(),
            HashingInput::ExtractVerifiedSlice {
                object_bytes: fx.obj_a.clone(),
                outboard: fx.outboard_a.clone(),
                slice_range: oob_range,
                verification_secret: fx.sec_a.clone(),
            },
            "slice_range_exceeds_committed_object_bytes",
            HashingOperationKind::ExtractVerifiedSlice,
        ),
        (
            extract_plan,
            HashingInput::ExtractVerifiedSlice {
                object_bytes: fx.obj_b,
                outboard: fx.outboard_a.clone(),
                slice_range: fx.valid_range,
                verification_secret: fx.sec_a.clone(),
            },
            "outboard_does_not_match_object_bytes",
            HashingOperationKind::ExtractVerifiedSlice,
        ),
        (
            verify_plan.clone(),
            HashingInput::VerifySliceProof {
                expected_root: fx.root_b,
                candidate_slice: fx.slice_a.clone(),
                verification_secret: fx.sec_a.clone(),
            },
            "verify_slice_against_wrong_expected_root",
            HashingOperationKind::VerifySliceProof,
        ),
    ] {
        checked_consumer_tally(&mut total, refuse_fresh(plan, input, label)?, op)?;
    }

    if fx.obj_len > 0 {
        let mut tampered_view = fx
            .slice_a
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: fx.slice_form,
            })
            .expect("slice_a decodes")
            .view;
        tampered_view.slice_bytes[0] ^= 0xFF;
        let tampered_slice =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: fx.slice_form,
                view: tampered_view,
            })
            .expect("tampered slice byte remains canonically framed");
        checked_consumer_tally(
            &mut total,
            refuse_fresh(
                verify_plan.clone(),
                HashingInput::VerifySliceProof {
                    expected_root: fx.root_a.clone(),
                    candidate_slice: tampered_slice,
                    verification_secret: fx.sec_a.clone(),
                },
                "verify_slice_tampered_payload_byte",
            )?,
            HashingOperationKind::VerifySliceProof,
        )?;
    }

    if fx.obj_len >= 3 {
        let non_aligned_len =
            u32::try_from((fx.obj_len - 2).min(usize::try_from(fx.max_slice_u32).unwrap_or(1)))
                .expect("non-aligned len fits u32")
                .max(1);
        let non_aligned_range =
            HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                form: fx.range_form,
                view: HashingSliceRangeView {
                    slice_start: 1,
                    slice_byte_length: non_aligned_len,
                },
            })
            .expect("non-leaf-aligned range valid");
        let na_extract = call_hashing(
            call_deps,
            HashingCallParams {
                identifier: decl.identifier(),
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: fx.max_slice_u32,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: fx.obj_a.clone(),
                    outboard: fx.outboard_a.clone(),
                    slice_range: non_aligned_range,
                    verification_secret: fx.sec_a.clone(),
                }),
            },
        )
        .expect("non-leaf-aligned ExtractVerifiedSlice setup succeeds");
        let HashingOutput::ExtractVerifiedSlice {
            verified_slice: na_slice,
        } = na_extract
        else {
            unreachable!("ExtractVerifiedSlice produces slice");
        };
        checked_consumer_tally(
            &mut total,
            assert_call_accepted(
                call_deps,
                deps,
                HashingConsumerContractCheck::AcceptedFormCombinationSucceeds,
                verify_plan.clone(),
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                        expected_root: fx.root_a.clone(),
                        candidate_slice: na_slice.clone(),
                        verification_secret: fx.sec_a.clone(),
                    }),
                },
                "verify_non_leaf_aligned_slice_accepted",
            )?,
            HashingOperationKind::VerifySliceProof,
        )?;
        let na_view = na_slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: fx.slice_form,
            })
            .expect("non-leaf-aligned slice decodes")
            .view;
        let mut tampered_prefix_view = na_view.clone();
        tampered_prefix_view.leading_leaf_prefix_bytes[0] ^= 0xFF;
        let tampered_prefix_slice =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: fx.slice_form,
                view: tampered_prefix_view,
            })
            .expect("tampered leading witness remains canonically framed");
        checked_consumer_tally(
            &mut total,
            refuse_fresh(
                verify_plan.clone(),
                HashingInput::VerifySliceProof {
                    expected_root: fx.root_a.clone(),
                    candidate_slice: tampered_prefix_slice,
                    verification_secret: fx.sec_a.clone(),
                },
                "verify_slice_tampered_leading_leaf_prefix_byte",
            )?,
            HashingOperationKind::VerifySliceProof,
        )?;
        let mut tampered_suffix_view = na_view;
        tampered_suffix_view.trailing_leaf_suffix_bytes[0] ^= 0xFF;
        let tampered_suffix_slice =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: fx.slice_form,
                view: tampered_suffix_view,
            })
            .expect("tampered trailing witness remains canonically framed");
        checked_consumer_tally(
            &mut total,
            refuse_fresh(
                verify_plan.clone(),
                HashingInput::VerifySliceProof {
                    expected_root: fx.root_a.clone(),
                    candidate_slice: tampered_suffix_slice,
                    verification_secret: fx.sec_a.clone(),
                },
                "verify_slice_tampered_trailing_leaf_suffix_byte",
            )?,
            HashingOperationKind::VerifySliceProof,
        )?;
    }

    if fx.stream_prof.needs_verification_secret {
        let wrong_sec = build_keyed_secret(scheme_id, codec, 0x99);
        checked_consumer_tally(
            &mut total,
            refuse_fresh(
                verify_plan,
                HashingInput::VerifySliceProof {
                    expected_root: fx.root_a.clone(),
                    candidate_slice: fx.slice_a,
                    verification_secret: Some(wrong_sec),
                },
                "verify_slice_wrong_verification_secret",
            )?,
            HashingOperationKind::VerifySliceProof,
        )?;
    }

    let total_u64 = u64::try_from(fx.obj_len).expect("fits u64");
    let expected_leaf_len = scheme_id
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: total_u64,
            leaf_index: 0,
        })
        .expect("leaf 0 valid");
    let target_root_val = root_from_view(
        fx.root_a
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: fx.stream_prof.target_root_form,
            })
            .expect("root_a decodes")
            .view,
    );
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id,
        codec_kind: codec,
    };
    let req_a =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: req_form,
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id,
                challenge_nonce: [0x55_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
                target_root: target_root_val,
                total_byte_length: total_u64,
                challenged_leaf_index: 0,
                expected_leaf_byte_length: expected_leaf_len,
            }),
        })
        .expect("valid request A");
    let answer_a = call_hashing(
        call_deps,
        HashingCallParams {
            identifier: decl.identifier(),
            plan_params: HashingStagePlanParams::AnswerCustodyChallenge {
                output_codec_kind: codec,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::AnswerCustodyChallenge {
                object_bytes: fx.obj_a,
                outboard: Some(fx.outboard_a),
                challenge_request: req_a.clone(),
                verification_secret: fx.sec_a.clone(),
            }),
        },
    )
    .expect("AnswerCustodyChallenge setup A succeeds");
    let HashingOutput::AnswerCustodyChallenge { audit_packet } = answer_a else {
        unreachable!("AnswerCustodyChallenge produces audit packet");
    };
    if fx.obj_len > 0 {
        let audit_form = audit_packet.form();
        let MerkleCustodyChallengeView::AuditPacket(mut pkt_view) = audit_packet
            .decode_receipt(DecodeMerkleCustodyChallengeParams {
                accepted_form: audit_form,
                expected_request: Some(&req_a),
            })
            .expect("audit_packet decodes")
            .view
        else {
            unreachable!("audit packet decodes to AuditPacket view");
        };
        pkt_view.leaf_bytes[0] ^= 0xFF;
        let tampered_audit = MerkleCustodyChallengeProduct::try_new(
            MerkleCustodyChallengeProductConstructorParams {
                form: audit_form,
                view: MerkleCustodyChallengeView::AuditPacket(pkt_view),
            },
        )
        .expect("tampered leaf byte remains canonically framed");
        checked_consumer_tally(
            &mut total,
            refuse_fresh(
                HashingStagePlanParams::AuditCustodyResponse,
                HashingInput::AuditCustodyResponse {
                    challenge_request: req_a,
                    audit_packet: tampered_audit,
                    verification_secret: fx.sec_a,
                },
                "audit_custody_tampered_leaf_byte",
            )?,
            HashingOperationKind::AuditCustodyResponse,
        )?;
    }

    Ok(total)
}
