//! Deterministic binary framing for `ClaimVoucherView` public custody payloads in [`super`].

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, ClaimProofClassIdentifier, ClaimVoucherView,
    PqClaimVoucherView, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use crate::error::RedbStorageFailureKind;

use super::codec_views::{ByteCursor, push_len_prefixed};
use super::interface::AdapterBytesReturn;

pub(super) fn encode_claim_voucher_view(view: &ClaimVoucherView) -> AdapterBytesReturn {
    let mut out = Vec::new();
    match view {
        ClaimVoucherView::BaseDualSigned(v) => {
            out.push(1_u8);
            out.extend_from_slice(&v.chain_id.to_be_bytes());
            out.extend_from_slice(&v.registry_contract);
            out.push(v.voucher_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.voucher_nonce.nonce().to_be_bytes());
            out.extend_from_slice(&v.verifier_key_id);
            out.extend_from_slice(&v.claimant_identity);
            out.extend_from_slice(&v.claimant_pq_commitment);
            out.extend_from_slice(&v.claimant_param_set_digest);
            out.push(v.proof_class.wire_code());
            out.push(v.claim_set_root.scheme_id().wire_code());
            out.extend_from_slice(v.claim_set_root.as_bytes());
            out.extend_from_slice(&v.issued_at_unix_seconds.to_be_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            out.extend_from_slice(&v.pq_verifier_scheme.wire_code().to_be_bytes());
            out.extend_from_slice(&v.pq_verifier_key_commitment);
            push_len_prefixed(&mut out, &v.mldsa87_signature)?;
            out.extend_from_slice(&v.classical_verifier_key_id);
            out.extend_from_slice(&v.classical_verifier_scheme.wire_code().to_be_bytes());
            out.extend_from_slice(&v.classical_verifier_key_commitment);
            push_len_prefixed(&mut out, &v.classical_signature)?;
        }
        ClaimVoucherView::PqPureMlDsa87(v) => {
            out.push(2_u8);
            out.extend_from_slice(&v.chain_id.to_be_bytes());
            out.extend_from_slice(&v.registry_contract);
            out.push(v.voucher_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.voucher_nonce.nonce().to_be_bytes());
            out.extend_from_slice(&v.verifier_key_id);
            out.extend_from_slice(&v.claimant_identity);
            out.extend_from_slice(&v.claimant_pq_commitment);
            out.extend_from_slice(&v.claimant_param_set_digest);
            out.push(v.proof_class.wire_code());
            out.push(v.claim_set_root.scheme_id().wire_code());
            out.extend_from_slice(v.claim_set_root.as_bytes());
            out.extend_from_slice(&v.issued_at_unix_seconds.to_be_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            out.extend_from_slice(&v.pq_verifier_scheme.wire_code().to_be_bytes());
            out.extend_from_slice(&v.pq_verifier_key_commitment);
            push_len_prefixed(&mut out, &v.mldsa87_signature)?;
        }
    }
    Ok(out)
}

pub(super) fn decode_claim_voucher_view(
    bytes: &[u8],
) -> Result<ClaimVoucherView, RedbStorageFailureKind> {
    let mut cursor = ByteCursor::new(bytes);
    let view = match cursor.take_u8()? {
        1_u8 => {
            let chain_id = cursor.take_u64()?;
            let registry_contract = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode,
                nonce: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_identity = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let claimant_pq_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_param_set_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let scheme_id = CommitmentSchemeId::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: cursor.take_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let issued_at_unix_seconds = cursor.take_u64()?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let pq_verifier_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let pq_verifier_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let mldsa87_signature = cursor.take_vec()?;
            let classical_verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let classical_verifier_scheme =
                SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                    .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let classical_verifier_key_commitment =
                cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let classical_signature = cursor.take_vec()?;
            ClaimVoucherView::BaseDualSigned(BaseDualSignedClaimVoucherView {
                chain_id,
                registry_contract,
                voucher_nonce,
                verifier_key_id,
                claimant_identity,
                claimant_pq_commitment,
                claimant_param_set_digest,
                proof_class,
                claim_set_root,
                issued_at_unix_seconds,
                expires_at_unix_seconds,
                pq_verifier_scheme,
                pq_verifier_key_commitment,
                mldsa87_signature,
                classical_verifier_key_id,
                classical_verifier_scheme,
                classical_verifier_key_commitment,
                classical_signature,
            })
        }
        2_u8 => {
            let chain_id = cursor.take_u64()?;
            let registry_contract = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode,
                nonce: cursor.take_u64()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_identity = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_pq_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_param_set_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let scheme_id = CommitmentSchemeId::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: cursor.take_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?,
            })
            .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let issued_at_unix_seconds = cursor.take_u64()?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let pq_verifier_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| RedbStorageFailureKind::RecordFraming)?;
            let pq_verifier_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let mldsa87_signature = cursor.take_vec()?;
            ClaimVoucherView::PqPureMlDsa87(PqClaimVoucherView {
                chain_id,
                registry_contract,
                voucher_nonce,
                verifier_key_id,
                claimant_identity,
                claimant_pq_commitment,
                claimant_param_set_digest,
                proof_class,
                claim_set_root,
                issued_at_unix_seconds,
                expires_at_unix_seconds,
                pq_verifier_scheme,
                pq_verifier_key_commitment,
                mldsa87_signature,
            })
        }
        _ => return Err(RedbStorageFailureKind::RecordFraming),
    };
    cursor.finish()?;
    Ok(view)
}
