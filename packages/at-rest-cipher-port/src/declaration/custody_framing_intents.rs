//! Non-consuming deterministic custody framing and `try_new` reconstruction for `SignedIntentProduct` and `ClaimVoucherProduct`.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherView, ClaimProofClassIdentifier, ClaimVoucherConstructorParams,
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, ClaimVoucherReceiptParams, ClaimVoucherView,
    EIP712_HASH_BYTES, EvmSignedIntentView, IntentActionKind, IntentAndVoucherFormsError,
    IntentNonce, IntentNonceConstructorParams, PqClaimVoucherView, PqSignedIntentView,
    SignedIntentConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentReceiptParams, SignedIntentView, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use super::custody_framing::{
    push_length_prefixed_slice, read_length_prefixed_vec, wrap_staged_secret,
};
use super::interface::{
    AtRestCipherDeclarationError, AtRestCustodySubject, InternalSecretWrapperReturn,
    ReconstructCustodySubjectReturn,
};
use super::products_context::ByteCursor;

pub(super) fn stage_signed_intent(
    product: &SignedIntentProduct,
    intent_form: SignedIntentFormDescriptor,
) -> InternalSecretWrapperReturn {
    let _ = product
        .expose_for_custody()
        .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    let view = product
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: intent_form,
        })
        .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    let mut buf = Vec::new();
    buf.push(intent_form.wire_code());
    match view {
        SignedIntentView::EvmEip712(v) => {
            buf.extend_from_slice(&v.chain_id.to_be_bytes());
            buf.extend_from_slice(&v.target_contract);
            buf.extend_from_slice(&v.acting_identity);
            buf.push(v.action_kind.wire_code());
            buf.extend_from_slice(&v.intent_nonce.counter().to_be_bytes());
            buf.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            buf.extend_from_slice(&v.eip712_domain_separator);
            buf.extend_from_slice(&v.eip712_struct_hash);
            buf.extend_from_slice(&v.signer_scheme.wire_code().to_be_bytes());
            buf.extend_from_slice(&v.signer_key_commitment);
            push_length_prefixed_slice(&mut buf, &v.call_payload)?;
            push_length_prefixed_slice(&mut buf, &v.signature_bytes)?;
        }
        SignedIntentView::PqNativeMlDsa87(v) => {
            buf.extend_from_slice(&v.chain_id.to_be_bytes());
            buf.extend_from_slice(&v.target_contract);
            buf.extend_from_slice(&v.acting_identity);
            buf.push(v.action_kind.wire_code());
            buf.extend_from_slice(&v.intent_nonce.counter().to_be_bytes());
            buf.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            buf.extend_from_slice(&v.unsigned_intent_digest);
            buf.extend_from_slice(&v.signer_scheme.wire_code().to_be_bytes());
            buf.extend_from_slice(&v.signer_key_commitment);
            buf.extend_from_slice(&v.signature_bytes);
            push_length_prefixed_slice(&mut buf, &v.call_payload)?;
        }
    }
    let declared_byte_length = buf.len();
    wrap_staged_secret(
        SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        buf,
    )
}

pub(super) fn reconstruct_signed_intent(
    intent_form: SignedIntentFormDescriptor,
    raw_bytes: &[u8],
) -> ReconstructCustodySubjectReturn {
    let mut cursor = ByteCursor::new(raw_bytes);
    let wire_form = SignedIntentFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    if wire_form != intent_form {
        return Err(AtRestCipherDeclarationError::PlaintextFormMismatch {
            expected_form: super::interface::AtRestPlaintextFormDescriptor::SignedIntent {
                intent_form,
            },
            actual_form: super::interface::AtRestPlaintextFormDescriptor::SignedIntent {
                intent_form: wire_form,
            },
        });
    }
    let view = match intent_form {
        SignedIntentFormDescriptor::EvmEip712 => {
            let chain_id = cursor.read_u64_be()?;
            let target_contract = cursor.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let acting_identity = cursor.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.read_u8()?)
                .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: cursor.read_u64_be()?,
            })
            .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let expires_at_unix_seconds = cursor.read_u64_be()?;
            let eip712_domain_separator = cursor.read_fixed::<EIP712_HASH_BYTES>()?;
            let eip712_struct_hash = cursor.read_fixed::<EIP712_HASH_BYTES>()?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
                .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
            let signer_key_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let call_payload = read_length_prefixed_vec(&mut cursor)?;
            let signature_bytes = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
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
            let chain_id = cursor.read_u64_be()?;
            let target_contract = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let acting_identity = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let action_kind = IntentActionKind::try_from_wire_code(cursor.read_u8()?)
                .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: cursor.read_u64_be()?,
            })
            .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let expires_at_unix_seconds = cursor.read_u64_be()?;
            let unsigned_intent_digest = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
                .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
            let signer_key_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let signature_bytes = cursor.read_slice(ML_DSA_87_SIGNATURE_BYTES)?.to_vec();
            let call_payload = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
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
    let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: intent_form,
        view,
    })
    .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    Ok(AtRestCustodySubject::SignedIntent(product))
}

pub(super) fn stage_claim_voucher(
    product: &ClaimVoucherProduct,
    voucher_form: ClaimVoucherFormDescriptor,
) -> InternalSecretWrapperReturn {
    let _ = product
        .expose_for_custody()
        .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    let view = product
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: voucher_form,
        })
        .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    let mut buf = Vec::new();
    buf.push(voucher_form.wire_code());
    match view {
        ClaimVoucherView::BaseDualSigned(v) => {
            buf.extend_from_slice(&v.chain_id.to_be_bytes());
            buf.extend_from_slice(&v.registry_contract);
            buf.extend_from_slice(&v.voucher_nonce.nonce().to_be_bytes());
            buf.extend_from_slice(&v.verifier_key_id);
            buf.extend_from_slice(&v.claimant_identity);
            buf.extend_from_slice(&v.claimant_pq_commitment);
            buf.extend_from_slice(&v.claimant_param_set_digest);
            buf.push(v.proof_class.wire_code());
            buf.push(v.claim_set_root.scheme_id().wire_code());
            buf.extend_from_slice(&v.claim_set_root.to_bytes());
            buf.extend_from_slice(&v.issued_at_unix_seconds.to_be_bytes());
            buf.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            buf.extend_from_slice(&v.pq_verifier_scheme.wire_code().to_be_bytes());
            buf.extend_from_slice(&v.pq_verifier_key_commitment);
            buf.extend_from_slice(&v.mldsa87_signature);
            buf.extend_from_slice(&v.classical_verifier_key_id);
            buf.extend_from_slice(&v.classical_verifier_scheme.wire_code().to_be_bytes());
            buf.extend_from_slice(&v.classical_verifier_key_commitment);
            push_length_prefixed_slice(&mut buf, &v.classical_signature)?;
        }
        ClaimVoucherView::PqPureMlDsa87(v) => {
            buf.extend_from_slice(&v.chain_id.to_be_bytes());
            buf.extend_from_slice(&v.registry_contract);
            buf.extend_from_slice(&v.voucher_nonce.nonce().to_be_bytes());
            buf.extend_from_slice(&v.verifier_key_id);
            buf.extend_from_slice(&v.claimant_identity);
            buf.extend_from_slice(&v.claimant_pq_commitment);
            buf.extend_from_slice(&v.claimant_param_set_digest);
            buf.push(v.proof_class.wire_code());
            buf.push(v.claim_set_root.scheme_id().wire_code());
            buf.extend_from_slice(&v.claim_set_root.to_bytes());
            buf.extend_from_slice(&v.issued_at_unix_seconds.to_be_bytes());
            buf.extend_from_slice(&v.expires_at_unix_seconds.to_be_bytes());
            buf.extend_from_slice(&v.pq_verifier_scheme.wire_code().to_be_bytes());
            buf.extend_from_slice(&v.pq_verifier_key_commitment);
            buf.extend_from_slice(&v.mldsa87_signature);
        }
    }
    let declared_byte_length = buf.len();
    wrap_staged_secret(
        SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        buf,
    )
}

pub(super) fn reconstruct_claim_voucher(
    voucher_form: ClaimVoucherFormDescriptor,
    raw_bytes: &[u8],
) -> ReconstructCustodySubjectReturn {
    let mut cursor = ByteCursor::new(raw_bytes);
    let wire_form = ClaimVoucherFormDescriptor::try_from_wire_code(cursor.read_u8()?)
        .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    if wire_form != voucher_form {
        return Err(AtRestCipherDeclarationError::PlaintextFormMismatch {
            expected_form: super::interface::AtRestPlaintextFormDescriptor::ClaimVoucher {
                voucher_form,
            },
            actual_form: super::interface::AtRestPlaintextFormDescriptor::ClaimVoucher {
                voucher_form: wire_form,
            },
        });
    }
    let view = match voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            let chain_id = cursor.read_u64_be()?;
            let registry_contract = cursor.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                nonce: cursor.read_u64_be()?,
            })
            .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let verifier_key_id = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_identity = cursor.read_fixed::<EVM_PRINCIPAL_ID_BYTES>()?;
            let claimant_pq_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_param_set_digest = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(cursor.read_u8()?)
                .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let root_scheme = CommitmentSchemeId::try_from_wire_code(cursor.read_u8()?)
                .map_err(IntentAndVoucherFormsError::MerkleCommitment)
                .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: root_scheme,
                bytes: cursor.read_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?,
            })
            .map_err(IntentAndVoucherFormsError::MerkleCommitment)
            .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let issued_at_unix_seconds = cursor.read_u64_be()?;
            let expires_at_unix_seconds = cursor.read_u64_be()?;
            let pq_verifier_scheme = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
                .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
            let pq_verifier_key_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let mldsa87_signature = cursor.read_slice(ML_DSA_87_SIGNATURE_BYTES)?.to_vec();
            let classical_verifier_key_id = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let classical_verifier_scheme =
                SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
                    .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
            let classical_verifier_key_commitment =
                cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let classical_signature = read_length_prefixed_vec(&mut cursor)?;
            cursor.finish_empty()?;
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
            let chain_id = cursor.read_u64_be()?;
            let registry_contract = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                nonce: cursor.read_u64_be()?,
            })
            .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let verifier_key_id = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_identity = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_pq_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let claimant_param_set_digest = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let proof_class = ClaimProofClassIdentifier::try_from_wire_code(cursor.read_u8()?)
                .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let root_scheme = CommitmentSchemeId::try_from_wire_code(cursor.read_u8()?)
                .map_err(IntentAndVoucherFormsError::MerkleCommitment)
                .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let claim_set_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: root_scheme,
                bytes: cursor.read_fixed::<MERKLE_ROOT_BYTE_LENGTH>()?,
            })
            .map_err(IntentAndVoucherFormsError::MerkleCommitment)
            .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
            let issued_at_unix_seconds = cursor.read_u64_be()?;
            let expires_at_unix_seconds = cursor.read_u64_be()?;
            let pq_verifier_scheme = SignatureSchemeId::try_from_wire_code(cursor.read_u16_be()?)
                .map_err(AtRestCipherDeclarationError::KeyCommitment)?;
            let pq_verifier_key_commitment = cursor.read_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
            let mldsa87_signature = cursor.read_slice(ML_DSA_87_SIGNATURE_BYTES)?.to_vec();
            cursor.finish_empty()?;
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
    let product = ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
        form_descriptor: voucher_form,
        view,
    })
    .map_err(AtRestCipherDeclarationError::IntentAndVoucherForms)?;
    Ok(AtRestCustodySubject::ClaimVoucher(product))
}
