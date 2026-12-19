//! Left-balanced binary Bao Merkle tree commitment, slice-proof, and single-leaf custody-path helpers for
//! [`super::test_reference_port::ReferenceTestHashingPort`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, LeafGeometryParams, MerkleCustodyChallengeAuditPacketView,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeView, MerkleObjectRole,
    MerkleOutboardProduct, MerkleRootProduct, MerkleVerificationSecretProduct,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView,
    PlaintextRootDisclosureMode,
};

use crate::declaration::{
    DecodeHashingByteInputParams, DecodeHashingSliceRangeParams, HashingByteInputProduct,
    HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingCustodyAuditOutcomeProductConstructorParams, HashingCustodyAuditOutcomeView,
    HashingIdentifier, HashingOperationKind, HashingOutput, HashingSliceRangeProduct,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView,
};
use crate::port::HashingPortReturn;

pub(super) use super::test_reference_bao_tree::compute_bao_root_and_outboard;
use super::test_reference_bao_tree::{
    VerifySubtreeCtx, cv_to_merkle_root, extract_single_leaf_path_from_outboard,
    extract_spanned_nodes, make_bao_key, root_from_merkle_root_view, verify_single_leaf_path,
    verify_spanned_subtree,
};
use super::test_reference_port::{decode_optional_secret, member_value_refusal};

pub(super) fn handle_extract_verified_slice(
    id: HashingIdentifier,
    verified_slice_form: MerkleVerifiedSliceForm,
    object_bytes: HashingByteInputProduct,
    outboard: MerkleOutboardProduct,
    slice_range: HashingSliceRangeProduct,
    verification_secret: Option<MerkleVerificationSecretProduct>,
) -> HashingPortReturn {
    let op = HashingOperationKind::ExtractVerifiedSlice;
    let obj_form = object_bytes.form();
    let out_form = outboard.form();
    let range_form = slice_range.form();
    let sec_form = verification_secret
        .as_ref()
        .map(MerkleVerificationSecretProduct::form);
    let bytes = object_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: obj_form,
        })
        .map_err(|_| member_value_refusal(id, op, 530, Vec::new()))?
        .view
        .payload_bytes;
    let out_view = outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: out_form,
        })
        .map_err(|_| member_value_refusal(id, op, 531, Vec::new()))?
        .view;
    let range_view = slice_range
        .decode_receipt(DecodeHashingSliceRangeParams {
            accepted_form: range_form,
        })
        .map_err(|_| member_value_refusal(id, op, 532, Vec::new()))?
        .view;
    let vk = decode_optional_secret(id, op, sec_form, verification_secret)?;

    let scheme_id = verified_slice_form.scheme_id();
    let (expected_root, expected_outboard) = compute_bao_root_and_outboard(
        scheme_id,
        verified_slice_form.role(),
        verified_slice_form.disclosure_mode(),
        vk.as_deref(),
        &bytes,
    );
    let total = u64::try_from(bytes.len()).expect("len fits u64");
    if out_view.root != expected_root
        || out_view.total_byte_length != total
        || out_view.outboard_bytes != expected_outboard
    {
        return Err(member_value_refusal(id, op, 533, Vec::new()));
    }

    let leaf_width_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf fits u64");
    let (
        first_leaf,
        last_leaf,
        final_leaf_byte_length,
        slice_bytes,
        leading_leaf_prefix_bytes,
        trailing_leaf_suffix_bytes,
    ) = if total == 0 {
        if range_view.slice_start != 0 || range_view.slice_byte_length != 0 {
            return Err(member_value_refusal(id, op, 534, Vec::new()));
        }
        (0_u64, 0_u64, 0_u32, Vec::new(), Vec::new(), Vec::new())
    } else {
        let len_u64 = u64::from(range_view.slice_byte_length);
        let Some(end) = range_view.slice_start.checked_add(len_u64) else {
            return Err(member_value_refusal(id, op, 535, Vec::new()));
        };
        if len_u64 == 0 || end > total {
            return Err(member_value_refusal(id, op, 536, Vec::new()));
        }
        let first = range_view.slice_start / leaf_width_u64;
        let last = (end - 1) / leaf_width_u64;
        let final_leaf_len = scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: total,
                leaf_index: last,
            })
            .ok_or_else(|| member_value_refusal(id, op, 539, Vec::new()))?;
        let first_leaf_start = usize::try_from(first * leaf_width_u64).expect("fits usize");
        let last_leaf_end =
            usize::try_from(last * leaf_width_u64 + u64::from(final_leaf_len)).expect("fits usize");
        let s_idx = usize::try_from(range_view.slice_start).expect("start fits usize");
        let e_idx = usize::try_from(end).expect("end fits usize");
        (
            first,
            last,
            final_leaf_len,
            bytes[s_idx..e_idx].to_vec(),
            bytes[first_leaf_start..s_idx].to_vec(),
            bytes[e_idx..last_leaf_end].to_vec(),
        )
    };

    let mut proof_bytes = total.to_le_bytes().to_vec();
    let mut cursor = 0_usize;
    if !extract_spanned_nodes(
        scheme_id.parent_node_byte_length(),
        &expected_outboard[8..],
        &mut cursor,
        scheme_id.total_leaf_count(total),
        Some(first_leaf),
        Some(last_leaf),
        &mut proof_bytes,
    ) {
        return Err(member_value_refusal(id, op, 538, Vec::new()));
    }
    let spanned_leaf_count = u32::try_from(last_leaf - first_leaf + 1).expect("spanned fits u32");

    let verified_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: verified_slice_form,
            view: MerkleVerifiedSliceView {
                scheme_id,
                disclosure_mode: verified_slice_form.disclosure_mode(),
                root: expected_root,
                total_byte_length: total,
                slice_start: range_view.slice_start,
                first_leaf_index: first_leaf,
                spanned_leaf_count,
                final_leaf_byte_length,
                proof_bytes,
                slice_bytes,
                leading_leaf_prefix_bytes,
                trailing_leaf_suffix_bytes,
            },
        })
        .map_err(|_| member_value_refusal(id, op, 540, Vec::new()))?;
    Ok(HashingOutput::ExtractVerifiedSlice { verified_slice })
}

pub(super) fn handle_verify_slice_proof(
    id: HashingIdentifier,
    verified_bytes_form: HashingVerifiedBytesForm,
    expected_root: MerkleRootProduct,
    candidate_slice: MerkleVerifiedSliceProduct,
    verification_secret: Option<MerkleVerificationSecretProduct>,
) -> HashingPortReturn {
    let op = HashingOperationKind::VerifySliceProof;
    let root_form = expected_root.form();
    let slice_form = candidate_slice.form();
    let sec_form = verification_secret
        .as_ref()
        .map(MerkleVerificationSecretProduct::form);
    let root_view = expected_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form,
        })
        .map_err(|_| member_value_refusal(id, op, 550, Vec::new()))?
        .view;
    let Some(target_root) = root_from_merkle_root_view(root_view) else {
        return Err(member_value_refusal(id, op, 551, Vec::new()));
    };
    let slice_view = candidate_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice_form,
        })
        .map_err(|_| member_value_refusal(id, op, 552, Vec::new()))?
        .view;
    let vk = decode_optional_secret(id, op, sec_form, verification_secret)?;
    if slice_view.root != target_root
        || slice_view.slice_bytes.len()
            > usize::try_from(verified_bytes_form.max_slice_bytes()).unwrap_or(0)
    {
        return Err(member_value_refusal(id, op, 553, Vec::new()));
    }

    let scheme_id = verified_bytes_form.scheme_id();
    let mut full_spanned_bytes = Vec::with_capacity(
        slice_view.leading_leaf_prefix_bytes.len()
            + slice_view.slice_bytes.len()
            + slice_view.trailing_leaf_suffix_bytes.len(),
    );
    full_spanned_bytes.extend_from_slice(&slice_view.leading_leaf_prefix_bytes);
    full_spanned_bytes.extend_from_slice(&slice_view.slice_bytes);
    full_spanned_bytes.extend_from_slice(&slice_view.trailing_leaf_suffix_bytes);
    let key = make_bao_key(
        scheme_id,
        verified_bytes_form.role(),
        verified_bytes_form.disclosure_mode(),
        vk.as_deref(),
    );
    let last_leaf = slice_view.first_leaf_index + u64::from(slice_view.spanned_leaf_count) - 1;
    let ctx = VerifySubtreeCtx {
        scheme_id,
        key: &key,
        total_byte_length: slice_view.total_byte_length,
        proof_tail: &slice_view.proof_bytes[8..],
        slice_bytes: &full_spanned_bytes,
    };
    let mut cursors = (0_usize, 0_usize);
    let Some(root_cv) = verify_spanned_subtree(
        &ctx,
        0,
        scheme_id.total_leaf_count(slice_view.total_byte_length),
        slice_view.first_leaf_index,
        last_leaf,
        true,
        &mut cursors,
    ) else {
        return Err(member_value_refusal(id, op, 555, Vec::new()));
    };
    if cursors.0 != ctx.proof_tail.len()
        || cursors.1 != full_spanned_bytes.len()
        || cv_to_merkle_root(scheme_id, &root_cv) != target_root
    {
        return Err(member_value_refusal(id, op, 556, Vec::new()));
    }

    let view = match verified_bytes_form {
        HashingVerifiedBytesForm::PlaintextPublic { .. } => {
            HashingVerifiedBytesView::PlaintextPublic {
                root: target_root,
                total_byte_length: slice_view.total_byte_length,
                slice_start: slice_view.slice_start,
                verified_bytes: slice_view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::PlaintextKeyed { scheme_id: s, .. } => {
            HashingVerifiedBytesView::PlaintextKeyed {
                scheme_id: s,
                root: target_root,
                total_byte_length: slice_view.total_byte_length,
                slice_start: slice_view.slice_start,
                verified_bytes: slice_view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::Ciphertext { scheme_id: s, .. } => {
            HashingVerifiedBytesView::Ciphertext {
                scheme_id: s,
                root: target_root,
                total_byte_length: slice_view.total_byte_length,
                slice_start: slice_view.slice_start,
                verified_bytes: slice_view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::Sidecar { scheme_id: s, .. } => {
            HashingVerifiedBytesView::Sidecar {
                scheme_id: s,
                root: target_root,
                total_byte_length: slice_view.total_byte_length,
                slice_start: slice_view.slice_start,
                verified_bytes: slice_view.slice_bytes,
            }
        }
    };
    let verified_bytes =
        HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
            form: verified_bytes_form,
            view,
        })
        .map_err(|_| member_value_refusal(id, op, 557, Vec::new()))?;
    Ok(HashingOutput::VerifySliceProof { verified_bytes })
}

pub(super) fn handle_answer_custody_challenge(
    id: HashingIdentifier,
    audit_packet_form: MerkleCustodyChallengeForm,
    object_bytes: HashingByteInputProduct,
    outboard: Option<MerkleOutboardProduct>,
    challenge_request: MerkleCustodyChallengeProduct,
    verification_secret: Option<MerkleVerificationSecretProduct>,
) -> HashingPortReturn {
    let op = HashingOperationKind::AnswerCustodyChallenge;
    let obj_form = object_bytes.form();
    let req_form = challenge_request.form();
    let sec_form = verification_secret
        .as_ref()
        .map(MerkleVerificationSecretProduct::form);
    let bytes = object_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: obj_form,
        })
        .map_err(|_| member_value_refusal(id, op, 560, Vec::new()))?
        .view
        .payload_bytes;
    let req_decoded = challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req_form,
            expected_request: None,
        })
        .map_err(|_| member_value_refusal(id, op, 561, Vec::new()))?
        .view;
    let MerkleCustodyChallengeView::Request(req_view) = req_decoded else {
        return Err(member_value_refusal(id, op, 562, Vec::new()));
    };
    let vk = decode_optional_secret(id, op, sec_form, verification_secret)?;
    let total = u64::try_from(bytes.len()).expect("len fits u64");
    if req_view.total_byte_length != total {
        return Err(member_value_refusal(id, op, 563, Vec::new()));
    }

    let role = match obj_form.input_role {
        crate::declaration::HashingByteInputRole::AsServedPlaintext => MerkleObjectRole::Plaintext,
        crate::declaration::HashingByteInputRole::EncryptedPayload => MerkleObjectRole::Ciphertext,
        crate::declaration::HashingByteInputRole::HeaderSidecar => MerkleObjectRole::Sidecar,
        crate::declaration::HashingByteInputRole::ClaimSetTranscript
        | crate::declaration::HashingByteInputRole::DomainMessage => {
            return Err(member_value_refusal(id, op, 564, Vec::new()));
        }
    };
    let disclosure = match (role, vk.is_some()) {
        (MerkleObjectRole::Plaintext, true) => Some(PlaintextRootDisclosureMode::Keyed),
        (MerkleObjectRole::Plaintext, false) => Some(PlaintextRootDisclosureMode::Public),
        (
            MerkleObjectRole::Ciphertext | MerkleObjectRole::Sidecar | MerkleObjectRole::ClaimSet,
            _,
        ) => None,
    };
    let scheme_id = audit_packet_form.scheme_id();
    let (computed_root, computed_outboard) =
        compute_bao_root_and_outboard(scheme_id, role, disclosure, vk.as_deref(), &bytes);
    if computed_root != req_view.target_root {
        return Err(member_value_refusal(id, op, 565, Vec::new()));
    }
    if let Some(out_prod) = outboard {
        let out_form = out_prod.form();
        let out_view = out_prod
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: out_form,
            })
            .map_err(|_| member_value_refusal(id, op, 566, Vec::new()))?
            .view;
        if out_view.root != computed_root
            || out_view.total_byte_length != total
            || out_view.outboard_bytes != computed_outboard
        {
            return Err(member_value_refusal(id, op, 567, Vec::new()));
        }
    }

    let leaf_width = scheme_id.leaf_byte_length();
    let leaf_bytes = if total == 0 {
        Vec::new()
    } else {
        let start = usize::try_from(req_view.challenged_leaf_index)
            .expect("idx fits usize")
            .saturating_mul(leaf_width);
        let end = (start + usize::try_from(req_view.expected_leaf_byte_length).unwrap_or(0))
            .min(bytes.len());
        bytes[start..end].to_vec()
    };
    let mut merkle_path_bytes = total.to_le_bytes().to_vec();
    let mut cursor = 0_usize;
    if !extract_single_leaf_path_from_outboard(
        scheme_id.parent_node_byte_length(),
        &computed_outboard[8..],
        &mut cursor,
        scheme_id.total_leaf_count(total),
        Some(req_view.challenged_leaf_index),
        &mut merkle_path_bytes,
    ) {
        return Err(member_value_refusal(id, op, 568, Vec::new()));
    }

    let audit_packet =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: audit_packet_form,
            view: MerkleCustodyChallengeView::AuditPacket(MerkleCustodyChallengeAuditPacketView {
                scheme_id,
                challenge_nonce: req_view.challenge_nonce,
                target_root: req_view.target_root,
                total_byte_length: total,
                challenged_leaf_index: req_view.challenged_leaf_index,
                leaf_bytes,
                merkle_path_bytes,
            }),
        })
        .map_err(|_| member_value_refusal(id, op, 569, Vec::new()))?;
    Ok(HashingOutput::AnswerCustodyChallenge { audit_packet })
}

pub(super) fn handle_audit_custody_response(
    id: HashingIdentifier,
    outcome_form: HashingCustodyAuditOutcomeForm,
    challenge_request: MerkleCustodyChallengeProduct,
    audit_packet: MerkleCustodyChallengeProduct,
    verification_secret: Option<MerkleVerificationSecretProduct>,
) -> HashingPortReturn {
    let op = HashingOperationKind::AuditCustodyResponse;
    let audit_form = audit_packet.form();
    let sec_form = verification_secret
        .as_ref()
        .map(MerkleVerificationSecretProduct::form);
    let decoded = audit_packet
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: audit_form,
            expected_request: Some(&challenge_request),
        })
        .map_err(|_| member_value_refusal(id, op, 570, Vec::new()))?
        .view;
    let MerkleCustodyChallengeView::AuditPacket(pkt) = decoded else {
        return Err(member_value_refusal(id, op, 571, Vec::new()));
    };
    let vk = decode_optional_secret(id, op, sec_form, verification_secret)?;
    let scheme_id = outcome_form.scheme_id;

    let key = make_bao_key(scheme_id, MerkleObjectRole::Plaintext, None, vk.as_deref());
    if verify_single_leaf_path(
        scheme_id,
        &key,
        pkt.total_byte_length,
        pkt.challenged_leaf_index,
        &pkt.leaf_bytes,
        &pkt.merkle_path_bytes,
    ) != Some(pkt.target_root)
    {
        return Err(member_value_refusal(id, op, 572, Vec::new()));
    }

    let verified_leaf_byte_length = u32::try_from(pkt.leaf_bytes.len()).expect("leaf len fits u32");
    let outcome = HashingCustodyAuditOutcomeProduct::try_new(
        HashingCustodyAuditOutcomeProductConstructorParams {
            form: outcome_form,
            view: HashingCustodyAuditOutcomeView {
                scheme_id,
                challenge_nonce: pkt.challenge_nonce,
                target_root: pkt.target_root,
                total_byte_length: pkt.total_byte_length,
                challenged_leaf_index: pkt.challenged_leaf_index,
                verified_leaf_byte_length,
            },
        },
    )
    .map_err(|_| member_value_refusal(id, op, 573, Vec::new()))?;
    Ok(HashingOutput::AuditCustodyResponse { outcome })
}
