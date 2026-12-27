//! Merkle fixture materialization helper for [`super::mock_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingInput, HashingOutput, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::merkle_commitment::{
    LeafGeometryParams, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleRootForm,
};
use seed_host_port::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload,
    MaterializeMerkleFixtureReturn, SeedHostMerkleObjectFixture,
    build_structural_seed_host_merkle_fixture,
};
use seed_host_port::declaration::SeedHostObjectRole;

use crate::declaration::hashing_identifier_for_commitment_scheme;

use super::invoke_admissibility::decode_merkle_root_product;

pub(super) fn materialize_fixture_via_hashing(
    hashing_deps: &HashingCallDeps,
    initial_unix_millis: u64,
    params: MaterializeMerkleFixtureParams,
    payload: MaterializeMerkleFixturePayload,
) -> MaterializeMerkleFixtureReturn {
    let hashing_id = hashing_identifier_for_commitment_scheme(params.scheme_id);
    let target_root_form = match params.object_role {
        SeedHostObjectRole::Ciphertext => MerkleRootForm::Ciphertext {
            scheme_id: params.scheme_id,
            codec_kind: params.merkle_codec_kind,
        },
        SeedHostObjectRole::Sidecar => MerkleRootForm::Sidecar {
            scheme_id: params.scheme_id,
            codec_kind: params.merkle_codec_kind,
        },
    };
    let input_role = match params.object_role {
        SeedHostObjectRole::Ciphertext => HashingByteInputRole::EncryptedPayload,
        SeedHostObjectRole::Sidecar => HashingByteInputRole::HeaderSidecar,
    };
    let max_payload_bytes = u32::try_from(payload.object_bytes.len().max(1)).unwrap_or(u32::MAX);
    let Ok(byte_input) =
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role,
                max_payload_bytes,
            },
            view: HashingByteInputView {
                input_role,
                payload_bytes: payload.object_bytes.clone(),
            },
        })
    else {
        return build_structural_seed_host_merkle_fixture(params, payload);
    };
    let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::InnerFamilyCall,
        correlation_id: [0xA5_u8; 32],
        stage_identity_digest: [0x5A_u8; 64],
        issued_at_unix_millis: initial_unix_millis.max(1_u64),
    })
    .expect("fixture stage key");
    let commit_res = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: hashing_id,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: byte_input.clone(),
                verification_secret: None,
            }),
        },
    );
    let Ok(HashingOutput::CommitMerkle {
        root: target_root,
        outboard: Some(outboard),
    }) = commit_res
    else {
        return build_structural_seed_host_merkle_fixture(params, payload);
    };
    let Ok(root) = decode_merkle_root_product(&target_root) else {
        return build_structural_seed_host_merkle_fixture(params, payload);
    };
    let total_len = u64::try_from(payload.object_bytes.len()).unwrap_or(0_u64);
    let slice_len = u32::try_from(payload.object_bytes.len()).unwrap_or(0_u32);
    let mut verified_slices = Vec::new();
    if let Ok(slice_range) =
        HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: slice_len.max(1_u32),
            },
            view: HashingSliceRangeView {
                slice_start: 0_u64,
                slice_byte_length: slice_len,
            },
        })
        && let Ok(HashingOutput::ExtractVerifiedSlice { verified_slice }) = call_hashing(
            hashing_deps,
            HashingCallParams {
                identifier: hashing_id,
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: slice_len.max(1_u32),
                },
            },
            HashingPortPayload {
                idempotency_key: stage_key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: byte_input,
                    outboard: outboard.clone(),
                    slice_range,
                    verification_secret: None,
                }),
            },
        )
    {
        verified_slices.push(verified_slice);
    }
    let expected_leaf_byte_length = params
        .scheme_id
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: total_len,
            leaf_index: params.challenged_leaf_index,
        })
        .unwrap_or(0_u32);
    let Ok(challenge_request) =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: MerkleCustodyChallengeForm::Request {
                scheme_id: params.scheme_id,
                codec_kind: params.merkle_codec_kind,
            },
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id: params.scheme_id,
                target_root: root,
                total_byte_length: total_len,
                challenged_leaf_index: params.challenged_leaf_index,
                expected_leaf_byte_length,
                challenge_nonce: payload.challenge_nonce,
            }),
        })
    else {
        return build_structural_seed_host_merkle_fixture(params, payload);
    };
    Ok(SeedHostMerkleObjectFixture {
        root,
        target_root,
        outboard,
        verified_slices,
        challenge_request,
    })
}
