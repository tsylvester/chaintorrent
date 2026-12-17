//! Shrinking malformed Merkle product generators (`arb_malformed_merkle_*`,
//! `arb_mismatched_merkle_custody_challenge_pair`) and corrupted cryptographic proof, root, secret, and range refusal
//! checks for [`super::mock_consumer_malformed`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::prelude::Strategy;
use protocol_products::merkle_commitment::{
    MAX_VERIFIED_SLICE_BYTES, MerkleCustodyChallengeForm, MerkleOutboardForm, MerkleRootForm,
    MerkleRootView, MerkleVerificationSecretForm, MerkleVerificationSecretProduct,
    MerkleVerificationSecretProductConstructorParams, MerkleVerificationSecretView,
    MerkleVerifiedSliceForm, RelatedCustodyChallengeStrategyParams,
    VERIFICATION_SECRET_BYTE_LENGTH, arb_malformed_merkle_custody_challenge_product,
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verification_secret_product, arb_malformed_merkle_verified_slice_product,
    arb_mismatched_merkle_custody_challenge_pair,
};

use crate::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputView, HashingInput, HashingOperationKind, HashingOutput, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    HashingStagePlanParams, arb_malformed_hashing_slice_range_product,
};
use crate::port::{HashingInvocationEnvelope, HashingPortPayload};

use super::call_hashing;
use super::interface::{HashingCallDeps, HashingCallParams};
use super::mock_consumer_corrupted_merkle::{
    CorruptedMerkleFixture, verify_corrupted_domain_merkle_refusals,
};
use super::mock_consumer_runner::{
    assert_port_value_refusal, checked_consumer_tally, run_seeded_consumer_proptest,
};
use super::mock_contract_impls::{AcceptedMerkleProfile, enumerate_accepted_merkle_profiles};
use super::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerContractParams,
};

fn counterpart_forms(
    root_form: MerkleRootForm,
) -> Option<(MerkleOutboardForm, MerkleVerifiedSliceForm)> {
    match root_form {
        MerkleRootForm::PlaintextPublic { codec_kind } => Some((
            MerkleOutboardForm::PlaintextPublic { codec_kind },
            MerkleVerifiedSliceForm::PlaintextPublic { codec_kind },
        )),
        MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => Some((
            MerkleOutboardForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            },
            MerkleVerifiedSliceForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            },
        )),
        MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        } => Some((
            MerkleOutboardForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
            MerkleVerifiedSliceForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
        )),
        MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        } => Some((
            MerkleOutboardForm::Sidecar {
                scheme_id,
                codec_kind,
            },
            MerkleVerifiedSliceForm::Sidecar {
                scheme_id,
                codec_kind,
            },
        )),
        MerkleRootForm::PlaintextAbsent { .. } | MerkleRootForm::ClaimSet { .. } => None,
    }
}

pub(super) fn build_keyed_secret(
    scheme_id: protocol_products::merkle_commitment::CommitmentSchemeId,
    codec_kind: protocol_products::merkle_commitment::MerkleCodecKind,
    fill: u8,
) -> MerkleVerificationSecretProduct {
    let secret_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
        }),
        secret_bytes: Some(vec![fill; VERIFICATION_SECRET_BYTE_LENGTH]),
    });
    MerkleVerificationSecretProduct::try_new(MerkleVerificationSecretProductConstructorParams {
        form: MerkleVerificationSecretForm {
            scheme_id,
            codec_kind,
        },
        view: MerkleVerificationSecretView {
            scheme_id,
            verification_secret: secret_wrapper,
        },
    })
    .expect("valid keyed verification secret")
}

pub(super) fn root_from_view(
    view: MerkleRootView,
) -> protocol_products::merkle_commitment::MerkleRoot {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => root,
        MerkleRootView::PlaintextAbsent => unreachable!("streaming root form carries root"),
    }
}

pub(super) fn verify_merkle_malformed_and_corrupted_refusals(
    call_deps: &HashingCallDeps,
    deps: &HashingConsumerContractDeps,
    params: HashingConsumerContractParams,
) -> Result<usize, HashingConsumerContractError> {
    let decl = &deps.declaration;
    let check = HashingConsumerContractCheck::MalformedOrInvalidValueRefused;
    let key = build_stage_idempotency_key(Default::default());
    let mut total = 0_usize;

    let profiles = enumerate_accepted_merkle_profiles(decl);
    let Some(stream_prof) = profiles
        .iter()
        .copied()
        .find(|p: &AcceptedMerkleProfile| p.supports_streaming)
    else {
        return Ok(0);
    };
    let (outboard_form, slice_form) = counterpart_forms(stream_prof.target_root_form)
        .expect("streaming profile has counterparts");
    let scheme_id = decl.commitment_scheme_id();
    let codec = stream_prof.codec_kind;
    let leaf_bytes = scheme_id.leaf_byte_length();
    let max_slice = decl
        .max_verified_slice_bytes()
        .min(MAX_VERIFIED_SLICE_BYTES);
    let max_slice_u32 = u32::try_from(max_slice).expect("max_slice fits u32");
    let obj_len = leaf_bytes.min(max_slice).min(decl.max_public_input_bytes());
    let obj_form = HashingByteInputForm {
        input_role: stream_prof.byte_input_role,
        max_payload_bytes: u32::try_from(obj_len).expect("obj_len fits u32"),
    };
    let obj_a = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: obj_form,
        view: HashingByteInputView {
            input_role: stream_prof.byte_input_role,
            payload_bytes: vec![0xA1_u8; obj_len],
        },
    })
    .expect("valid object A");
    let obj_b = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: obj_form,
        view: HashingByteInputView {
            input_role: stream_prof.byte_input_role,
            payload_bytes: vec![0xB2_u8; obj_len],
        },
    })
    .expect("valid object B");
    let sec_a = stream_prof
        .needs_verification_secret
        .then(|| build_keyed_secret(scheme_id, codec, 0x33));

    let commit_a = call_hashing(
        call_deps,
        HashingCallParams {
            identifier: decl.identifier(),
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: stream_prof.target_root_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: obj_a.clone(),
                verification_secret: sec_a.clone(),
            }),
        },
    )
    .expect("CommitMerkle setup A succeeds");
    let HashingOutput::CommitMerkle {
        root: root_a,
        outboard: Some(outboard_a),
    } = commit_a
    else {
        unreachable!("emit_outboard true produces outboard");
    };
    let commit_b = call_hashing(
        call_deps,
        HashingCallParams {
            identifier: decl.identifier(),
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: stream_prof.target_root_form,
                emit_outboard: false,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: obj_b.clone(),
                verification_secret: sec_a.clone(),
            }),
        },
    )
    .expect("CommitMerkle setup B succeeds");
    let HashingOutput::CommitMerkle { root: root_b, .. } = commit_b else {
        unreachable!("CommitMerkle produces root");
    };

    let range_form = HashingSliceRangeForm {
        max_slice_bytes: max_slice_u32,
    };
    let valid_range =
        HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: range_form,
            view: HashingSliceRangeView {
                slice_start: 0,
                slice_byte_length: u32::try_from(obj_len).expect("obj_len fits u32"),
            },
        })
        .expect("valid full-leaf range");
    let extract_a = call_hashing(
        call_deps,
        HashingCallParams {
            identifier: decl.identifier(),
            plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                max_slice_bytes: max_slice_u32,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                object_bytes: obj_a.clone(),
                outboard: outboard_a.clone(),
                slice_range: valid_range.clone(),
                verification_secret: sec_a.clone(),
            }),
        },
    )
    .expect("ExtractVerifiedSlice setup A succeeds");
    let HashingOutput::ExtractVerifiedSlice {
        verified_slice: slice_a,
    } = extract_a
    else {
        unreachable!("ExtractVerifiedSlice produces slice");
    };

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
        max_slice_bytes: max_slice_u32,
    };
    let verify_plan = HashingStagePlanParams::VerifySliceProof {
        max_slice_bytes: max_slice_u32,
    };

    // Shrinking malformed Merkle & slice-range generators
    let c_merkle_mal = run_seeded_consumer_proptest(
        params,
        check,
        HashingOperationKind::VerifySliceProof,
        (
            arb_malformed_hashing_slice_range_product(range_form),
            arb_malformed_merkle_outboard_product(outboard_form),
            arb_malformed_merkle_root_product(stream_prof.target_root_form),
            arb_malformed_merkle_verified_slice_product(slice_form),
            arb_malformed_merkle_custody_challenge_product(MerkleCustodyChallengeForm::Request {
                scheme_id,
                codec_kind: codec,
            }),
            arb_malformed_merkle_custody_challenge_product(
                MerkleCustodyChallengeForm::AuditPacket {
                    scheme_id,
                    codec_kind: codec,
                },
            ),
            arb_mismatched_merkle_custody_challenge_pair(RelatedCustodyChallengeStrategyParams {
                scheme_id,
                request_codec_kind: codec,
                audit_packet_codec_kind: codec,
            }),
        )
            .boxed(),
        |(bad_range, bad_outboard, bad_root, bad_slice, bad_req, bad_audit, mismatched_pair)| {
            let mut cnt = 0_usize;
            for (plan, input, label) in [
                (
                    extract_plan.clone(),
                    HashingInput::ExtractVerifiedSlice {
                        object_bytes: obj_a.clone(),
                        outboard: outboard_a.clone(),
                        slice_range: bad_range,
                        verification_secret: sec_a.clone(),
                    },
                    "malformed_slice_range",
                ),
                (
                    extract_plan.clone(),
                    HashingInput::ExtractVerifiedSlice {
                        object_bytes: obj_a.clone(),
                        outboard: bad_outboard,
                        slice_range: valid_range.clone(),
                        verification_secret: sec_a.clone(),
                    },
                    "malformed_outboard",
                ),
                (
                    verify_plan.clone(),
                    HashingInput::VerifySliceProof {
                        expected_root: bad_root,
                        candidate_slice: slice_a.clone(),
                        verification_secret: sec_a.clone(),
                    },
                    "malformed_expected_root",
                ),
                (
                    verify_plan.clone(),
                    HashingInput::VerifySliceProof {
                        expected_root: root_a.clone(),
                        candidate_slice: bad_slice,
                        verification_secret: sec_a.clone(),
                    },
                    "malformed_verified_slice",
                ),
                (
                    HashingStagePlanParams::AnswerCustodyChallenge {
                        output_codec_kind: codec,
                    },
                    HashingInput::AnswerCustodyChallenge {
                        object_bytes: obj_a.clone(),
                        outboard: None,
                        challenge_request: bad_req,
                        verification_secret: sec_a.clone(),
                    },
                    "malformed_challenge_request",
                ),
                (
                    HashingStagePlanParams::AuditCustodyResponse,
                    HashingInput::AuditCustodyResponse {
                        challenge_request: mismatched_pair.request.clone(),
                        audit_packet: bad_audit,
                        verification_secret: sec_a.clone(),
                    },
                    "malformed_challenge_audit_packet",
                ),
                (
                    HashingStagePlanParams::AuditCustodyResponse,
                    HashingInput::AuditCustodyResponse {
                        challenge_request: mismatched_pair.request,
                        audit_packet: mismatched_pair.audit_packet,
                        verification_secret: sec_a.clone(),
                    },
                    "mismatched_challenge_request_and_audit_packet",
                ),
            ] {
                cnt += refuse_fresh(plan, input, label)?;
            }
            Ok(cnt)
        },
    )?;
    checked_consumer_tally(
        &mut total,
        c_merkle_mal,
        HashingOperationKind::VerifySliceProof,
    )?;

    if let Some(keyed_prof) = profiles.iter().find(|p| p.needs_verification_secret) {
        let sec_form = MerkleVerificationSecretForm {
            scheme_id,
            codec_kind: keyed_prof.codec_kind,
        };
        let keyed_byte_prod =
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form: HashingByteInputForm {
                    input_role: keyed_prof.byte_input_role,
                    max_payload_bytes: 16,
                },
                view: HashingByteInputView {
                    input_role: keyed_prof.byte_input_role,
                    payload_bytes: vec![0x12_u8; 4],
                },
            })
            .expect("valid keyed byte input");
        let target_rf = keyed_prof.target_root_form;
        let c_mal_sec = run_seeded_consumer_proptest(
            params,
            check,
            HashingOperationKind::CommitMerkle,
            arb_malformed_merkle_verification_secret_product(sec_form),
            |bad_vsec| {
                refuse_fresh(
                    HashingStagePlanParams::CommitMerkle {
                        target_root_form: target_rf,
                        emit_outboard: false,
                    },
                    HashingInput::CommitMerkle {
                        payload_bytes: keyed_byte_prod.clone(),
                        verification_secret: Some(bad_vsec),
                    },
                    "malformed_merkle_verification_secret",
                )
            },
        )?;
        checked_consumer_tally(&mut total, c_mal_sec, HashingOperationKind::CommitMerkle)?;
    }

    let corrupted_verified = verify_corrupted_domain_merkle_refusals(
        call_deps,
        deps,
        CorruptedMerkleFixture {
            stream_prof,
            slice_form,
            range_form,
            max_slice_u32,
            obj_len,
            obj_a,
            obj_b,
            sec_a,
            root_a,
            root_b,
            outboard_a,
            valid_range,
            slice_a,
        },
    )?;
    checked_consumer_tally(
        &mut total,
        corrupted_verified,
        HashingOperationKind::VerifySliceProof,
    )?;

    Ok(total)
}
