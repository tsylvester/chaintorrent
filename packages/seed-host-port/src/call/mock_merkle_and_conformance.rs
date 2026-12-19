//! Structural verified-streaming Merkle object fixture builder, entry-mode dispatch helper, and receipt-decoder output conformance verifier for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, CompositeInputFingerprintParams, IdempotencyScopeKind,
    InputFingerprint, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, LeafGeometryParams, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView, SliceGeometryParams,
};

use crate::declaration::{
    MAX_PIN_VERIFIED_SLICES, SeedHostIdentifier, SeedHostInvocationEnvelope, SeedHostObjectRole,
    SeedHostPlanParams,
};
use crate::error::SeedHostBoundaryError;
use crate::port::{SeedHostPortParams, SeedHostPortPayload, SeedHostPortReturn};

use super::call_seed_host;
use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload,
    MaterializeMerkleFixtureReturn, SeedHostCallDeps, SeedHostCallParams, SeedHostCallPayload,
    SeedHostContractEntryMode, SeedHostContractError, SeedHostMemberHandle,
    SeedHostMerkleObjectFixture,
};

const STRUCTURAL_FIXTURE_KMAC_KEY: &[u8] = b"chaintorrent.seed-host-port.structural-merkle-key.v1";
const STRUCTURAL_FIXTURE_KMAC_CUSTOMIZATION: &[u8] =
    b"chaintorrent.seed-host-port.structural-merkle.v1";
const BAO_U64LE_HEADER_BYTES: usize = 8;

fn synthesize_structural_root(
    object_role: SeedHostObjectRole,
    scheme_id: CommitmentSchemeId,
    object_bytes: &[u8],
) -> Result<MerkleRoot, SeedHostContractError> {
    let chunk_limit = MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH.saturating_sub(128);
    let mut running_digest = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    let mut header = Vec::with_capacity(18);
    header.push(object_role.wire_code());
    header.push(scheme_id.wire_code());
    let total_len_u64 = u64::try_from(object_bytes.len()).unwrap_or(u64::MAX);
    header.extend_from_slice(&total_len_u64.to_le_bytes());

    if object_bytes.is_empty() {
        let fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: STRUCTURAL_FIXTURE_KMAC_KEY,
            customization: STRUCTURAL_FIXTURE_KMAC_CUSTOMIZATION,
            public_input_bytes: &header,
            secret_digests: &[],
        })
        .map_err(|e| {
            SeedHostContractError::Boundary(SeedHostBoundaryError::IdempotencyPrimitive(e))
        })?;
        running_digest = *fp.as_bytes();
    } else {
        for (chunk_idx, chunk) in object_bytes.chunks(chunk_limit).enumerate() {
            let mut frame =
                Vec::with_capacity(header.len().saturating_add(72).saturating_add(chunk.len()));
            frame.extend_from_slice(&header);
            let idx_u64 = u64::try_from(chunk_idx).unwrap_or(0_u64);
            frame.extend_from_slice(&idx_u64.to_le_bytes());
            frame.extend_from_slice(&running_digest);
            frame.extend_from_slice(chunk);
            let fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
                digest_key: STRUCTURAL_FIXTURE_KMAC_KEY,
                customization: STRUCTURAL_FIXTURE_KMAC_CUSTOMIZATION,
                public_input_bytes: &frame,
                secret_digests: &[],
            })
            .map_err(|e| {
                SeedHostContractError::Boundary(SeedHostBoundaryError::IdempotencyPrimitive(e))
            })?;
            running_digest = *fp.as_bytes();
        }
    }

    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => {
            if running_digest == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                running_digest[0] = 1_u8;
            }
        }
        CommitmentSchemeId::Blake3Bao1k => {
            running_digest[32..MERKLE_ROOT_BYTE_LENGTH].fill(0_u8);
            if running_digest[..32] == [0_u8; 32] {
                running_digest[0] = 1_u8;
            }
        }
    }

    MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: running_digest,
    })
    .map_err(|e| SeedHostContractError::Boundary(SeedHostBoundaryError::MerkleCommitment(e)))
}

/// Materializes deterministic, receipt-decodable structural Merkle root, outboard, verified-slice, and `Request` custody-challenge wrappers for structural contract harnesses (`SW-03`).
pub fn build_structural_seed_host_merkle_fixture(
    params: MaterializeMerkleFixtureParams,
    payload: MaterializeMerkleFixturePayload,
) -> MaterializeMerkleFixtureReturn {
    let scheme_id = params.scheme_id;
    let codec_kind = params.merkle_codec_kind;
    let total_byte_length = u64::try_from(payload.object_bytes.len()).unwrap_or(u64::MAX);
    let root = synthesize_structural_root(params.object_role, scheme_id, &payload.object_bytes)?;

    let (root_form, root_view, outboard_form, slice_form) = match params.object_role {
        SeedHostObjectRole::Ciphertext => (
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
            MerkleRootView::Ciphertext { scheme_id, root },
            MerkleOutboardForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
            MerkleVerifiedSliceForm::Ciphertext {
                scheme_id,
                codec_kind,
            },
        ),
        SeedHostObjectRole::Sidecar => (
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind,
            },
            MerkleRootView::Sidecar { scheme_id, root },
            MerkleOutboardForm::Sidecar {
                scheme_id,
                codec_kind,
            },
            MerkleVerifiedSliceForm::Sidecar {
                scheme_id,
                codec_kind,
            },
        ),
    };

    let target_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form,
        view: root_view,
    })
    .map_err(|e| SeedHostContractError::Boundary(SeedHostBoundaryError::MerkleCommitment(e)))?;

    let outboard_bytes = match scheme_id.expected_outboard_byte_length(total_byte_length) {
        Some(expected_len) => {
            let mut buf = vec![0x71_u8; expected_len];
            if let Some(prefix) = buf.get_mut(..BAO_U64LE_HEADER_BYTES) {
                prefix.copy_from_slice(&total_byte_length.to_le_bytes());
            }
            buf
        }
        None => total_byte_length.to_le_bytes().to_vec(),
    };
    let outboard = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
        form: outboard_form,
        view: MerkleOutboardView {
            scheme_id,
            disclosure_mode: None,
            root,
            total_byte_length,
            outboard_bytes,
        },
    })
    .map_err(|e| SeedHostContractError::Boundary(SeedHostBoundaryError::MerkleCommitment(e)))?;

    let mut verified_slices = Vec::new();
    if total_byte_length == 0 {
        let proof_len = scheme_id
            .expected_slice_proof_byte_length(SliceGeometryParams {
                total_byte_length: 0,
                first_leaf_index: 0,
                last_leaf_index: 0,
            })
            .unwrap_or(BAO_U64LE_HEADER_BYTES);
        let mut proof_bytes = vec![0x33_u8; proof_len];
        proof_bytes[..BAO_U64LE_HEADER_BYTES].copy_from_slice(&0_u64.to_le_bytes());
        let slice_product =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: slice_form,
                view: MerkleVerifiedSliceView {
                    scheme_id,
                    disclosure_mode: None,
                    root,
                    total_byte_length: 0,
                    slice_start: 0,
                    first_leaf_index: 0,
                    spanned_leaf_count: 1,
                    final_leaf_byte_length: 0,
                    proof_bytes,
                    slice_bytes: Vec::new(),
                    leading_leaf_prefix_bytes: Vec::new(),
                    trailing_leaf_suffix_bytes: Vec::new(),
                },
            })
            .map_err(|e| {
                SeedHostContractError::Boundary(SeedHostBoundaryError::MerkleCommitment(e))
            })?;
        verified_slices.push(slice_product);
    } else {
        let leaf_bytes = scheme_id.leaf_byte_length();
        let leaf_bytes_u64 = u64::try_from(leaf_bytes).unwrap_or(1_u64);
        let max_pin_u64 = u64::try_from(MAX_PIN_VERIFIED_SLICES).unwrap_or(256_u64);
        let chunk_width = if scheme_id.total_leaf_count(total_byte_length) <= max_pin_u64 {
            leaf_bytes
        } else {
            MAX_VERIFIED_SLICE_BYTES
        };
        let mut offset_usize = 0_usize;
        while offset_usize < payload.object_bytes.len() {
            let end_usize = offset_usize
                .saturating_add(chunk_width)
                .min(payload.object_bytes.len());
            let chunk = &payload.object_bytes[offset_usize..end_usize];
            let slice_start = u64::try_from(offset_usize).unwrap_or(0_u64);
            let chunk_len_u64 = u64::try_from(chunk.len()).unwrap_or(1_u64);
            let first_leaf_index = slice_start.checked_div(leaf_bytes_u64).unwrap_or(0_u64);
            let last_byte = slice_start
                .saturating_add(chunk_len_u64)
                .saturating_sub(1_u64);
            let last_leaf_index = last_byte.checked_div(leaf_bytes_u64).unwrap_or(0_u64);
            let spanned_leaf_count = last_leaf_index
                .saturating_sub(first_leaf_index)
                .saturating_add(1_u64);
            let spanned_u32 = u32::try_from(spanned_leaf_count).unwrap_or(1_u32);
            let final_leaf_byte_length = scheme_id
                .expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length,
                    leaf_index: last_leaf_index,
                })
                .unwrap_or(0_u32);
            let proof_len = scheme_id
                .expected_slice_proof_byte_length(SliceGeometryParams {
                    total_byte_length,
                    first_leaf_index,
                    last_leaf_index,
                })
                .unwrap_or(BAO_U64LE_HEADER_BYTES);
            let mut proof_bytes = vec![0x33_u8; proof_len];
            proof_bytes[..BAO_U64LE_HEADER_BYTES].copy_from_slice(&total_byte_length.to_le_bytes());
            let first_leaf_start_usize =
                usize::try_from(first_leaf_index.saturating_mul(leaf_bytes_u64))
                    .unwrap_or(offset_usize);
            let last_leaf_end_usize = usize::try_from(
                last_leaf_index
                    .saturating_mul(leaf_bytes_u64)
                    .saturating_add(u64::from(final_leaf_byte_length)),
            )
            .unwrap_or(end_usize)
            .min(payload.object_bytes.len());
            let leading_leaf_prefix_bytes =
                payload.object_bytes[first_leaf_start_usize..offset_usize].to_vec();
            let trailing_leaf_suffix_bytes =
                payload.object_bytes[end_usize..last_leaf_end_usize].to_vec();
            let slice_product =
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: slice_form,
                    view: MerkleVerifiedSliceView {
                        scheme_id,
                        disclosure_mode: None,
                        root,
                        total_byte_length,
                        slice_start,
                        first_leaf_index,
                        spanned_leaf_count: spanned_u32,
                        final_leaf_byte_length,
                        proof_bytes,
                        slice_bytes: chunk.to_vec(),
                        leading_leaf_prefix_bytes,
                        trailing_leaf_suffix_bytes,
                    },
                })
                .map_err(|e| {
                    SeedHostContractError::Boundary(SeedHostBoundaryError::MerkleCommitment(e))
                })?;
            verified_slices.push(slice_product);
            offset_usize = end_usize;
        }
    }

    let expected_leaf_byte_length = scheme_id
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length,
            leaf_index: params.challenged_leaf_index,
        })
        .unwrap_or(0_u32);
    let challenge_request =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: MerkleCustodyChallengeForm::Request {
                scheme_id,
                codec_kind,
            },
            view: MerkleCustodyChallengeView::Request(MerkleCustodyChallengeRequestView {
                scheme_id,
                challenge_nonce: payload.challenge_nonce,
                target_root: root,
                total_byte_length,
                challenged_leaf_index: params.challenged_leaf_index,
                expected_leaf_byte_length,
            }),
        })
        .map_err(|e| SeedHostContractError::Boundary(SeedHostBoundaryError::MerkleCommitment(e)))?;

    Ok(SeedHostMerkleObjectFixture {
        root,
        target_root,
        outboard,
        verified_slices,
        challenge_request,
    })
}

pub(super) fn derive_contract_stage_key(
    deterministic_seed: [u8; 32],
    sequence: u64,
) -> Result<StageIdempotencyKey, SeedHostContractError> {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    correlation_id.copy_from_slice(&deterministic_seed);
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 0x5A_u8;
    }
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..32].copy_from_slice(&deterministic_seed);
    stage_identity_digest[32..40].copy_from_slice(&sequence.to_le_bytes());
    stage_identity_digest[40] = 0xA5_u8;
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: 1_700_000_000_000_u64.saturating_add(sequence),
    })
    .map_err(|e| SeedHostContractError::Boundary(SeedHostBoundaryError::IdempotencyPrimitive(e)))
}

pub(super) async fn invoke_via_entry_mode(
    entry_mode: SeedHostContractEntryMode,
    member_id: SeedHostIdentifier,
    member: &SeedHostMemberHandle,
    plan_params: SeedHostPlanParams,
    idempotency_key: StageIdempotencyKey,
    envelope: SeedHostInvocationEnvelope,
) -> SeedHostPortReturn {
    match entry_mode {
        SeedHostContractEntryMode::FamilyCall => {
            let deps = SeedHostCallDeps {
                members: BTreeMap::from([(member_id, Arc::clone(member))]),
            };
            call_seed_host(
                &deps,
                SeedHostCallParams {
                    identifier: member_id,
                    plan_params,
                },
                SeedHostCallPayload {
                    idempotency_key,
                    envelope,
                },
            )
            .await
        }
        SeedHostContractEntryMode::DirectPort => {
            member
                .invoke(
                    SeedHostPortParams { plan_params },
                    SeedHostPortPayload {
                        idempotency_key,
                        lease_context: None,
                        envelope,
                    },
                )
                .await
        }
    }
}
