//! Self-consistent cryptographic Merkle commitment, slice extraction/verification, and custody-challenge derivation
//! chains for [`super::run_hashing_producer_contract`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, DecodeMerkleRootParams, LeafGeometryParams,
    MAX_VERIFIED_SLICE_BYTES, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleRoot, MerkleRootView, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, arb_merkle_verification_secret_product,
};

use crate::declaration::{
    DecodeHashingByteInputParams, HashingByteInputForm, HashingByteInputProduct, HashingInput,
    HashingMemberDeclaration, HashingOperationKind, HashingOutput, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    HashingStagePlanParams, MAX_HASHING_PUBLIC_INPUT_BYTES, arb_hashing_byte_input_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::interface::HashingCallDeps;
use super::mock_contract_impls::{AcceptedMerkleProfile, build_leaf_aligned_slice_range_product};
use super::mock_contract_interface::{
    HashingProducerContractCheck, HashingProducerContractError, HashingProducerContractParams,
};
use super::mock_producer_runner::{
    checked_producer_tally_pub, invoke_and_verify_producer_case, run_seeded_producer_proptest_pub,
};

fn extract_root_from_view(view: MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(root),
        MerkleRootView::PlaintextAbsent => None,
    }
}

#[derive(Debug)]
struct MerkleChainSample {
    object_bytes: HashingByteInputProduct,
    secret: Option<MerkleVerificationSecretProduct>,
    selector: u64,
    nonce_fill: u8,
}

pub(super) fn run_one_merkle_profile(
    call_deps: &HashingCallDeps,
    decl: &HashingMemberDeclaration,
    params: HashingProducerContractParams,
    profile: AcceptedMerkleProfile,
) -> Result<usize, HashingProducerContractError> {
    let scheme_id = decl.commitment_scheme_id();
    let max_slice = u32::try_from(
        decl.max_verified_slice_bytes()
            .min(MAX_VERIFIED_SLICE_BYTES),
    )
    .unwrap_or(4_096);
    let mut max_pub = decl
        .max_public_input_bytes()
        .min(MAX_HASHING_PUBLIC_INPUT_BYTES)
        .min(16_384);
    if profile.supports_streaming
        && usize::try_from(max_slice).unwrap_or(0) < scheme_id.leaf_byte_length()
    {
        max_pub = max_pub.min(usize::try_from(max_slice).unwrap_or(max_pub));
    }
    let byte_form = HashingByteInputForm {
        input_role: profile.byte_input_role,
        max_payload_bytes: u32::try_from(max_pub).unwrap_or(4_096),
    };
    let secret_strategy: BoxedStrategy<Option<MerkleVerificationSecretProduct>> =
        if profile.needs_verification_secret {
            arb_merkle_verification_secret_product(MerkleVerificationSecretForm {
                scheme_id,
                codec_kind: profile.codec_kind,
            })
            .prop_map(Some)
            .boxed()
        } else {
            Just(None).boxed()
        };
    let strategy = (
        arb_hashing_byte_input_product(byte_form),
        secret_strategy,
        any::<u64>(),
        1_u8..=u8::MAX,
    )
        .prop_map(
            |(object_bytes, secret, selector, nonce_fill)| MerkleChainSample {
                object_bytes,
                secret,
                selector,
                nonce_fill,
            },
        )
        .boxed();

    let key = build_stage_idempotency_key(Default::default());
    run_seeded_producer_proptest_pub(
        params,
        HashingOperationKind::CommitMerkle,
        strategy,
        |sample| {
            let mut count = 0_usize;
            let _ = invoke_and_verify_producer_case(
                call_deps,
                decl,
                HashingStagePlanParams::CommitMerkle {
                    target_root_form: profile.target_root_form,
                    emit_outboard: false,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: sample.object_bytes.clone(),
                        verification_secret: sample.secret.clone(),
                    }),
                },
                None,
            )?;
            checked_producer_tally_pub(&mut count, 1, HashingOperationKind::CommitMerkle)?;

            if !profile.supports_streaming {
                return Ok(count);
            }

            let commit_out = invoke_and_verify_producer_case(
                call_deps,
                decl,
                HashingStagePlanParams::CommitMerkle {
                    target_root_form: profile.target_root_form,
                    emit_outboard: true,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                        payload_bytes: sample.object_bytes.clone(),
                        verification_secret: sample.secret.clone(),
                    }),
                },
                None,
            )?;
            checked_producer_tally_pub(&mut count, 1, HashingOperationKind::CommitMerkle)?;

            let HashingOutput::CommitMerkle {
                root: root_prod,
                outboard: Some(outboard_prod),
            } = commit_out
            else {
                return Err(HashingProducerContractError {
                    failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
                    operation: HashingOperationKind::CommitMerkle,
                    detail: String::from("CommitMerkle emit_outboard true omitted outboard"),
                });
            };

            let decoded_bytes = sample
                .object_bytes
                .decode_receipt(DecodeHashingByteInputParams {
                    accepted_form: byte_form,
                })
                .expect("generated byte sample decodes")
                .view
                .payload_bytes;
            let total_len = u64::try_from(decoded_bytes.len()).expect("len fits u64");
            let range_prod = build_leaf_aligned_slice_range_product(
                scheme_id,
                total_len,
                max_slice,
                sample.selector,
            );
            let extract_out = invoke_and_verify_producer_case(
                call_deps,
                decl,
                HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: max_slice,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(
                        HashingInput::ExtractVerifiedSlice {
                            object_bytes: sample.object_bytes.clone(),
                            outboard: outboard_prod.clone(),
                            slice_range: range_prod,
                            verification_secret: sample.secret.clone(),
                        },
                    ),
                },
                None,
            )?;
            checked_producer_tally_pub(&mut count, 1, HashingOperationKind::ExtractVerifiedSlice)?;

            let HashingOutput::ExtractVerifiedSlice { verified_slice } = extract_out else {
                return Err(HashingProducerContractError {
                    failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
                    operation: HashingOperationKind::ExtractVerifiedSlice,
                    detail: String::from("unexpected non-ExtractVerifiedSlice output"),
                });
            };
            let _ = invoke_and_verify_producer_case(
                call_deps,
                decl,
                HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: max_slice,
                },
                HashingPortPayload {
                    idempotency_key: key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                        expected_root: root_prod.clone(),
                        candidate_slice: verified_slice,
                        verification_secret: sample.secret.clone(),
                    }),
                },
                None,
            )?;
            checked_producer_tally_pub(&mut count, 1, HashingOperationKind::VerifySliceProof)?;

            if total_len >= 3 {
                let non_aligned_len = u32::try_from((total_len - 2).min(u64::from(max_slice)))
                    .expect("non-aligned len fits u32")
                    .max(1);
                let non_aligned_range =
                    HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
                        form: HashingSliceRangeForm {
                            max_slice_bytes: max_slice,
                        },
                        view: HashingSliceRangeView {
                            slice_start: 1,
                            slice_byte_length: non_aligned_len,
                        },
                    })
                    .expect("non-leaf-aligned slice range valid");
                let na_extract_out = invoke_and_verify_producer_case(
                    call_deps,
                    decl,
                    HashingStagePlanParams::ExtractVerifiedSlice {
                        max_slice_bytes: max_slice,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(
                            HashingInput::ExtractVerifiedSlice {
                                object_bytes: sample.object_bytes.clone(),
                                outboard: outboard_prod.clone(),
                                slice_range: non_aligned_range,
                                verification_secret: sample.secret.clone(),
                            },
                        ),
                    },
                    None,
                )?;
                checked_producer_tally_pub(
                    &mut count,
                    1,
                    HashingOperationKind::ExtractVerifiedSlice,
                )?;
                let HashingOutput::ExtractVerifiedSlice {
                    verified_slice: na_slice,
                } = na_extract_out
                else {
                    return Err(HashingProducerContractError {
                        failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
                        operation: HashingOperationKind::ExtractVerifiedSlice,
                        detail: String::from(
                            "unexpected non-ExtractVerifiedSlice output on non-leaf-aligned slice",
                        ),
                    });
                };
                let _ = invoke_and_verify_producer_case(
                    call_deps,
                    decl,
                    HashingStagePlanParams::VerifySliceProof {
                        max_slice_bytes: max_slice,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(
                            HashingInput::VerifySliceProof {
                                expected_root: root_prod.clone(),
                                candidate_slice: na_slice,
                                verification_secret: sample.secret.clone(),
                            },
                        ),
                    },
                    None,
                )?;
                checked_producer_tally_pub(&mut count, 1, HashingOperationKind::VerifySliceProof)?;
            }

            let root_view = root_prod
                .decode_receipt(DecodeMerkleRootParams {
                    accepted_form: profile.target_root_form,
                })
                .expect("verified root decodes")
                .view;
            let target_root =
                extract_root_from_view(root_view).expect("streaming root form carries MerkleRoot");
            let leaf_count = scheme_id.total_leaf_count(total_len);
            let challenged_leaf_index = sample.selector % leaf_count;
            let expected_leaf_byte_length = scheme_id
                .expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length: total_len,
                    leaf_index: challenged_leaf_index,
                })
                .expect("valid leaf index");
            let req_form = MerkleCustodyChallengeForm::Request {
                scheme_id,
                codec_kind: profile.codec_kind,
            };
            let challenge_req = MerkleCustodyChallengeProduct::try_new(
                MerkleCustodyChallengeProductConstructorParams {
                    form: req_form,
                    view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                        scheme_id,
                        challenge_nonce: [sample.nonce_fill; CUSTODY_CHALLENGE_NONCE_BYTES],
                        target_root,
                        total_byte_length: total_len,
                        challenged_leaf_index,
                        expected_leaf_byte_length,
                    }),
                },
            )
            .expect("valid derived custody challenge request");

            for outboard_opt in [Some(outboard_prod), None] {
                let answer_out = invoke_and_verify_producer_case(
                    call_deps,
                    decl,
                    HashingStagePlanParams::AnswerCustodyChallenge {
                        output_codec_kind: profile.codec_kind,
                    },
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(
                            HashingInput::AnswerCustodyChallenge {
                                object_bytes: sample.object_bytes.clone(),
                                outboard: outboard_opt,
                                challenge_request: challenge_req.clone(),
                                verification_secret: sample.secret.clone(),
                            },
                        ),
                    },
                    Some(&challenge_req),
                )?;
                checked_producer_tally_pub(
                    &mut count,
                    1,
                    HashingOperationKind::AnswerCustodyChallenge,
                )?;

                let HashingOutput::AnswerCustodyChallenge { audit_packet } = answer_out else {
                    return Err(HashingProducerContractError {
                        failed_check: HashingProducerContractCheck::OutputDescriptorMatchesComputed,
                        operation: HashingOperationKind::AnswerCustodyChallenge,
                        detail: String::from("unexpected non-AnswerCustodyChallenge output"),
                    });
                };
                let _ = invoke_and_verify_producer_case(
                    call_deps,
                    decl,
                    HashingStagePlanParams::AuditCustodyResponse,
                    HashingPortPayload {
                        idempotency_key: key,
                        envelope: HashingInvocationEnvelope::Fresh(
                            HashingInput::AuditCustodyResponse {
                                challenge_request: challenge_req.clone(),
                                audit_packet,
                                verification_secret: sample.secret.clone(),
                            },
                        ),
                    },
                    None,
                )?;
                checked_producer_tally_pub(
                    &mut count,
                    1,
                    HashingOperationKind::AuditCustodyResponse,
                )?;
            }
            Ok(count)
        },
    )
}
