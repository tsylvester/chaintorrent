//! Compact deterministic binary encode/decode helpers for `IssuanceSecretView`, `SignedIntentView`, and `ClaimVoucherView` reconstructed through each owning product's `try_new` for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    AlternativeDIssuanceSecretMaterialView, BonehBoyenIssuanceSecretMaterialView,
    C12MpIssuanceSecretMaterialView, IssuanceSecretFormDescriptor, IssuanceSecretView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    ClaimVoucherView, EIP712_HASH_BYTES, EvmSignedIntentView, IntentActionKind, IntentNonce,
    IntentNonceConstructorParams, PqClaimVoucherView, PqSignedIntentView,
    SignedIntentFormDescriptor, SignedIntentView, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
};

use super::interface::IdempotencyStoreSubstituteMemberError;
use super::interface_contract::InternalBytesDecodeReturn;

struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    slot_index: u16,
}

impl<'a> ByteCursor<'a> {
    const fn new(bytes: &'a [u8], slot_index: u16) -> Self {
        Self {
            bytes,
            offset: 0,
            slot_index,
        }
    }

    const fn err(&self) -> IdempotencyStoreSubstituteMemberError {
        IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed {
            slot_index: self.slot_index,
        }
    }

    fn take_slice(
        &mut self,
        len: usize,
    ) -> Result<&'a [u8], IdempotencyStoreSubstituteMemberError> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(self.err());
        };
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(self.err());
        };
        self.offset = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, IdempotencyStoreSubstituteMemberError> {
        let slice = self.take_slice(1)?;
        slice.first().copied().ok_or_else(|| self.err())
    }

    fn take_u16(&mut self) -> Result<u16, IdempotencyStoreSubstituteMemberError> {
        let bytes = self.take_fixed::<2>()?;
        Ok(u16::from_le_bytes(bytes))
    }

    fn take_u64(&mut self) -> Result<u64, IdempotencyStoreSubstituteMemberError> {
        let bytes = self.take_fixed::<8>()?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn take_fixed<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], IdempotencyStoreSubstituteMemberError> {
        let slice = self.take_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take_vec(&mut self) -> Result<Vec<u8>, IdempotencyStoreSubstituteMemberError> {
        let len_bytes = self.take_fixed::<4>()?;
        let Ok(len) = usize::try_from(u32::from_le_bytes(len_bytes)) else {
            return Err(self.err());
        };
        let slice = self.take_slice(len)?;
        Ok(slice.to_vec())
    }

    const fn finish(&self) -> Result<(), IdempotencyStoreSubstituteMemberError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(self.err())
        }
    }
}

fn push_len_prefixed(
    buf: &mut Vec<u8>,
    bytes: &[u8],
    slot_index: u16,
) -> Result<(), IdempotencyStoreSubstituteMemberError> {
    let Ok(len_u32) = u32::try_from(bytes.len()) else {
        return Err(
            IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index },
        );
    };
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn digest_bytes(
    digest: &ParameterSetDigest,
    slot_index: u16,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IdempotencyStoreSubstituteMemberError> {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(
            |_| IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index },
        )
}

fn decode_param_digest(
    cursor: &mut ByteCursor<'_>,
) -> Result<ParameterSetDigest, IdempotencyStoreSubstituteMemberError> {
    let bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(|_| cursor.err())
}

fn wrap_issuance_secret(
    bytes: Vec<u8>,
    slot_index: u16,
) -> Result<SecretWrapper, IdempotencyStoreSubstituteMemberError> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: bytes.len(),
        },
        secret_bytes: bytes,
    })
    .map_err(|_| IdempotencyStoreSubstituteMemberError::CustodyCipherIntegrityFailed { slot_index })
}

pub(super) fn encode_issuance_secret_view(
    view: &IssuanceSecretView,
    slot_index: u16,
) -> InternalBytesDecodeReturn {
    let mut out = Vec::new();
    match view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            out.extend_from_slice(&digest_bytes(&m.parameter_set_digest, slot_index)?);
            push_len_prefixed(&mut out, m.trapdoor_t0.expose_secret_bytes(), slot_index)?;
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => {
            out.extend_from_slice(&digest_bytes(&m.parameter_set_digest, slot_index)?);
            push_len_prefixed(
                &mut out,
                m.master_scalar_alpha.expose_secret_bytes(),
                slot_index,
            )?;
        }
        IssuanceSecretView::AlternativeDDualEntitlement(m) => {
            out.extend_from_slice(&digest_bytes(&m.parameter_set_digest, slot_index)?);
            push_len_prefixed(&mut out, m.trapdoor_t0.expose_secret_bytes(), slot_index)?;
            push_len_prefixed(
                &mut out,
                m.master_scalar_alpha.expose_secret_bytes(),
                slot_index,
            )?;
        }
    }
    Ok(out)
}

pub(super) fn decode_issuance_secret_view(
    form: IssuanceSecretFormDescriptor,
    bytes: &[u8],
    slot_index: u16,
) -> Result<IssuanceSecretView, IdempotencyStoreSubstituteMemberError> {
    let mut cursor = ByteCursor::new(bytes, slot_index);
    let parameter_set_digest = decode_param_digest(&mut cursor)?;
    let view = match form {
        IssuanceSecretFormDescriptor::C12MpCat5Asset => {
            let trapdoor_t0 = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::C12MpCat5Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest,
                trapdoor_t0,
            })
        }
        IssuanceSecretFormDescriptor::C12MpCat3Asset => {
            let trapdoor_t0 = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::C12MpCat3Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest,
                trapdoor_t0,
            })
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
            let master_scalar_alpha = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha,
            })
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
            let master_scalar_alpha = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                BonehBoyenIssuanceSecretMaterialView {
                    parameter_set_digest,
                    master_scalar_alpha,
                },
            )
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
            let master_scalar_alpha = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::BonehBoyenBn254Asset(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha,
            })
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
            let master_scalar_alpha = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::BonehBoyenBn254Entitlement(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha,
            })
        }
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
            let trapdoor_t0 = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            let master_scalar_alpha = wrap_issuance_secret(cursor.take_vec()?, slot_index)?;
            IssuanceSecretView::AlternativeDDualEntitlement(
                AlternativeDIssuanceSecretMaterialView {
                    parameter_set_digest,
                    trapdoor_t0,
                    master_scalar_alpha,
                },
            )
        }
    };
    cursor.finish()?;
    Ok(view)
}

pub(super) fn encode_signed_intent_view(
    view: &SignedIntentView,
    slot_index: u16,
) -> InternalBytesDecodeReturn {
    let mut out = Vec::new();
    match view {
        SignedIntentView::EvmEip712(v) => {
            out.extend_from_slice(&v.chain_id.to_le_bytes());
            out.extend_from_slice(&v.target_contract);
            out.extend_from_slice(&v.acting_identity);
            out.push(v.action_kind.wire_code());
            out.push(v.intent_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.intent_nonce.counter().to_le_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_le_bytes());
            out.extend_from_slice(&v.eip712_domain_separator);
            out.extend_from_slice(&v.eip712_struct_hash);
            push_len_prefixed(&mut out, &v.call_payload, slot_index)?;
            out.extend_from_slice(&v.signer_scheme.wire_code().to_le_bytes());
            out.extend_from_slice(&v.signer_key_commitment);
            push_len_prefixed(&mut out, &v.signature_bytes, slot_index)?;
        }
        SignedIntentView::PqNativeMlDsa87(v) => {
            out.extend_from_slice(&v.chain_id.to_le_bytes());
            out.extend_from_slice(&v.target_contract);
            out.extend_from_slice(&v.acting_identity);
            out.push(v.action_kind.wire_code());
            out.push(v.intent_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.intent_nonce.counter().to_le_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_le_bytes());
            out.extend_from_slice(&v.unsigned_intent_digest);
            push_len_prefixed(&mut out, &v.call_payload, slot_index)?;
            out.extend_from_slice(&v.signer_scheme.wire_code().to_le_bytes());
            out.extend_from_slice(&v.signer_key_commitment);
            push_len_prefixed(&mut out, &v.signature_bytes, slot_index)?;
        }
    }
    Ok(out)
}

pub(super) fn decode_signed_intent_view(
    form: SignedIntentFormDescriptor,
    bytes: &[u8],
    slot_index: u16,
) -> Result<SignedIntentView, IdempotencyStoreSubstituteMemberError> {
    let mut cursor = ByteCursor::new(bytes, slot_index);
    let view = match form {
        SignedIntentFormDescriptor::EvmEip712 => {
            let chain_id = cursor.take_u64()?;
            let target_contract = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let acting_identity = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let counter = cursor.take_u64()?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter,
            })
            .map_err(|_| cursor.err())?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let eip712_domain_separator = cursor.take_fixed::<EIP712_HASH_BYTES>()?;
            let eip712_struct_hash = cursor.take_fixed::<EIP712_HASH_BYTES>()?;
            let call_payload = cursor.take_vec()?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| cursor.err())?;
            let signer_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let signature_bytes = cursor.take_vec()?;
            SignedIntentView::EvmEip712(EvmSignedIntentView {
                chain_id,
                target_contract,
                acting_identity,
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                eip712_domain_separator,
                eip712_struct_hash,
                call_payload,
                signer_scheme,
                signer_key_commitment,
                signature_bytes,
            })
        }
        SignedIntentFormDescriptor::PqNativeMlDsa87 => {
            let chain_id = cursor.take_u64()?;
            let target_contract = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let acting_identity = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let counter = cursor.take_u64()?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode,
                counter,
            })
            .map_err(|_| cursor.err())?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let unsigned_intent_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let call_payload = cursor.take_vec()?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| cursor.err())?;
            let signer_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let signature_bytes = cursor.take_vec()?;
            SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                chain_id,
                target_contract,
                acting_identity,
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                unsigned_intent_digest,
                call_payload,
                signer_scheme,
                signer_key_commitment,
                signature_bytes,
            })
        }
    };
    cursor.finish()?;
    Ok(view)
}

pub(super) fn encode_claim_voucher_view(
    view: &ClaimVoucherView,
    slot_index: u16,
) -> InternalBytesDecodeReturn {
    let mut out = Vec::new();
    match view {
        ClaimVoucherView::BaseDualSigned(v) => {
            out.extend_from_slice(&v.chain_id.to_le_bytes());
            out.extend_from_slice(&v.registry_contract);
            out.push(v.voucher_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.voucher_nonce.nonce().to_le_bytes());
            out.extend_from_slice(&v.verifier_key_id);
            out.extend_from_slice(&v.claimant_identity);
            out.extend_from_slice(&v.claimant_pq_commitment);
            out.extend_from_slice(&v.claimant_param_set_digest);
            out.push(v.proof_class.wire_code());
            out.push(v.claim_set_root.scheme_id().wire_code());
            out.extend_from_slice(v.claim_set_root.as_bytes());
            out.extend_from_slice(&v.issued_at_unix_seconds.to_le_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_le_bytes());
            out.extend_from_slice(&v.pq_verifier_scheme.wire_code().to_le_bytes());
            out.extend_from_slice(&v.pq_verifier_key_commitment);
            push_len_prefixed(&mut out, &v.mldsa87_signature, slot_index)?;
            out.extend_from_slice(&v.classical_verifier_key_id);
            out.extend_from_slice(&v.classical_verifier_scheme.wire_code().to_le_bytes());
            out.extend_from_slice(&v.classical_verifier_key_commitment);
            push_len_prefixed(&mut out, &v.classical_signature, slot_index)?;
        }
        ClaimVoucherView::PqPureMlDsa87(v) => {
            out.extend_from_slice(&v.chain_id.to_le_bytes());
            out.extend_from_slice(&v.registry_contract);
            out.push(v.voucher_nonce.replay_mode().wire_code());
            out.extend_from_slice(&v.voucher_nonce.nonce().to_le_bytes());
            out.extend_from_slice(&v.verifier_key_id);
            out.extend_from_slice(&v.claimant_identity);
            out.extend_from_slice(&v.claimant_pq_commitment);
            out.extend_from_slice(&v.claimant_param_set_digest);
            out.push(v.proof_class.wire_code());
            out.push(v.claim_set_root.scheme_id().wire_code());
            out.extend_from_slice(v.claim_set_root.as_bytes());
            out.extend_from_slice(&v.issued_at_unix_seconds.to_le_bytes());
            out.extend_from_slice(&v.expires_at_unix_seconds.to_le_bytes());
            out.extend_from_slice(&v.pq_verifier_scheme.wire_code().to_le_bytes());
            out.extend_from_slice(&v.pq_verifier_key_commitment);
            push_len_prefixed(&mut out, &v.mldsa87_signature, slot_index)?;
        }
    }
    Ok(out)
}

pub(super) fn decode_claim_voucher_view(
    form: ClaimVoucherFormDescriptor,
    bytes: &[u8],
    slot_index: u16,
) -> Result<ClaimVoucherView, IdempotencyStoreSubstituteMemberError> {
    let mut cursor = ByteCursor::new(bytes, slot_index);
    let view = match form {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            let chain_id = cursor.take_u64()?;
            let registry_contract = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let nonce = cursor.take_u64()?;
            let voucher_nonce =
                VoucherNonce::try_new(VoucherNonceConstructorParams { replay_mode, nonce })
                    .map_err(|_| cursor.err())?;
            let verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_identity = cursor.take_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let claimant_pq_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_param_set_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let scheme_id = CommitmentSchemeId::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let root_bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(|_| cursor.err())?;
            let issued_at_unix_seconds = cursor.take_u64()?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let pq_verifier_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| cursor.err())?;
            let pq_verifier_key_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let mldsa87_signature = cursor.take_vec()?;
            let classical_verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let classical_verifier_scheme =
                SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                    .map_err(|_| cursor.err())?;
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
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => {
            let chain_id = cursor.take_u64()?;
            let registry_contract = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let replay_mode = ReplayKeyingModeIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let nonce = cursor.take_u64()?;
            let voucher_nonce =
                VoucherNonce::try_new(VoucherNonceConstructorParams { replay_mode, nonce })
                    .map_err(|_| cursor.err())?;
            let verifier_key_id = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_identity = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_pq_commitment = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_param_set_digest = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let scheme_id = CommitmentSchemeId::try_from_wire_code(cursor.take_u8()?)
                .map_err(|_| cursor.err())?;
            let root_bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: root_bytes,
            })
            .map_err(|_| cursor.err())?;
            let issued_at_unix_seconds = cursor.take_u64()?;
            let expires_at_unix_seconds = cursor.take_u64()?;
            let pq_verifier_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16()?)
                .map_err(|_| cursor.err())?;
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
    };
    cursor.finish()?;
    Ok(view)
}
