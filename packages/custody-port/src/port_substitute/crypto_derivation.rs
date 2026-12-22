//! Deterministic `KMAC256` public-binding, commitment, public-key, and recovered recipient-key derivations for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, PAIRING_SCALAR_BYTES,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDPublicKeyView, AlternativeDSecretKeyView, ElGamalBls12_381PublicKeyView,
    ElGamalBn254PublicKeyView, ElGamalRecipientSecretKeyView, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView,
    MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_SECRET_KEY_BYTES, MLWE_MATRIX_SEED_B_BYTES,
    MlweEnvelopePublicKeyView, MlweEnvelopeSecretKeyView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};

use crate::declaration::{CustodyRecordKind, RecipientEnvelopeAlgebra};

use super::crypto_and_codec::compute_nonzero_digest;
use super::interface::{CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION, CustodySubstituteMemberError};
use super::interface_contract::InternalCryptoReturn;

pub(super) fn derive_principal_id(
    wrapping_key: &SecretWrapper,
    form: PrincipalIdFormDescriptor,
    seed_bytes: &[u8],
) -> InternalCryptoReturn<PrincipalId> {
    let digest = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"principal-id",
        seed_bytes,
        CustodyRecordKind::HolderSeed,
    )?;
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let mut bytes = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            bytes.copy_from_slice(&digest[..EVM_PRINCIPAL_ID_BYTES]);
            if bytes.iter().all(|&b| b == 0_u8) {
                bytes[0] = 0x11_u8;
            }
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: digest })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted {
        record_kind: CustodyRecordKind::HolderSeed,
    })
}

pub(super) fn derive_handshake_commitment(
    wrapping_key: &SecretWrapper,
    form: HandshakeKeyCommitmentFormDescriptor,
    scheme_id: SignatureSchemeId,
    seed_bytes: &[u8],
    record_kind: CustodyRecordKind,
) -> InternalCryptoReturn<HandshakeKeyCommitment> {
    let mut ctx = Vec::with_capacity(seed_bytes.len().saturating_add(4));
    ctx.extend_from_slice(&scheme_id.wire_code().to_be_bytes());
    ctx.extend_from_slice(seed_bytes);
    let commitment = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"handshake-commitment",
        &ctx,
        record_kind,
    )?;
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: form,
        view: HandshakeKeyCommitmentView {
            scheme_id,
            commitment,
        },
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })
}

pub(super) fn derive_pq_anchor_commitment(
    wrapping_key: &SecretWrapper,
    form: PqKeyCommitmentFormDescriptor,
    seed_bytes: &[u8],
) -> InternalCryptoReturn<PqKeyCommitment> {
    let record_kind = CustodyRecordKind::RootPqAnchorKey;
    let first = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"pq-anchor-commitment-a",
        seed_bytes,
        record_kind,
    )?;
    let view = match form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {
            PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: first,
            })
        }
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let mut second = compute_nonzero_digest(
                wrapping_key,
                CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
                b"pq-anchor-commitment-b",
                seed_bytes,
                record_kind,
            )?;
            if second == first {
                second[0] ^= 0xFF_u8;
                if second.iter().all(|&b| b == 0_u8) {
                    second[1] = 0x55_u8;
                }
            }
            let pk_byte = if first[0] == 0_u8 { 0x42_u8 } else { first[0] };
            let sig_byte = if second[0] == 0_u8 {
                0x24_u8
            } else {
                second[0]
            };
            PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                previous_commitment: first,
                new_commitment: second,
                explicit_rotation_nonce: 1_u64,
                authorizing_mldsa87_public_key: vec![pk_byte; ML_DSA_87_PUBLIC_KEY_BYTES],
                mldsa87_self_signature: vec![sig_byte; ML_DSA_87_SIGNATURE_BYTES],
            })
        }
    };
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })
}

fn fill_eip2537_words(seed: &[u8; BYTES64_IDENTIFIER_BYTES], out: &mut [u8]) {
    for (word_idx, word) in out.chunks_mut(EIP2537_FP_WORD_BYTES).enumerate() {
        for b in &mut word[..EIP2537_FP_ZERO_PAD_BYTES] {
            *b = 0_u8;
        }
        let tag = u8::try_from(word_idx.rem_euclid(251))
            .unwrap_or(1_u8)
            .max(1_u8);
        for (i, dst) in word[EIP2537_FP_ZERO_PAD_BYTES..].iter_mut().enumerate() {
            let s = seed[i.rem_euclid(seed.len())];
            let mixed = s ^ tag;
            *dst = if mixed == 0_u8 { 0x3C_u8 } else { mixed };
        }
    }
}

pub(super) fn derive_recipient_public_key(
    wrapping_key: &SecretWrapper,
    algebra: RecipientEnvelopeAlgebra,
    suite_id: CompatibilitySuiteId,
    secret_bytes: &[u8],
) -> InternalCryptoReturn<EnvelopePublicKeyProduct> {
    let record_kind = CustodyRecordKind::RecipientEnvelopeSecret;
    let d1 = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"recipient-pk-1",
        secret_bytes,
        record_kind,
    )?;
    let d2 = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"recipient-pk-2",
        secret_bytes,
        record_kind,
    )?;
    let mut matrix_seed_b = [0_u8; MLWE_MATRIX_SEED_B_BYTES];
    matrix_seed_b.copy_from_slice(&d1[..MLWE_MATRIX_SEED_B_BYTES]);
    if matrix_seed_b.iter().all(|&b| b == 0_u8) {
        matrix_seed_b[0] = 0x71_u8;
    }
    let tb_fill = if d2[0] == 0_u8 { 0x62_u8 } else { d2[0] };
    let public_vector_t_b = vec![tb_fill; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES];
    let (form_descriptor, view) = match algebra {
        RecipientEnvelopeAlgebra::ModuleLweCat5 => (
            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            EnvelopePublicKeyView::ModuleLweCat5Recipient(MlweEnvelopePublicKeyView {
                suite_id,
                matrix_seed_b,
                public_vector_t_b,
            }),
        ),
        RecipientEnvelopeAlgebra::ModuleLweCat3 => (
            EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            EnvelopePublicKeyView::ModuleLweCat3Recipient(MlweEnvelopePublicKeyView {
                suite_id,
                matrix_seed_b,
                public_vector_t_b,
            }),
        ),
        RecipientEnvelopeAlgebra::ElGamalBls12_381 => {
            let mut pk1_g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
            let mut pk2_g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
            fill_eip2537_words(&d1, &mut pk1_g1);
            fill_eip2537_words(&d2, &mut pk2_g2);
            (
                EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                EnvelopePublicKeyView::ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView {
                    suite_id,
                    pk1_g1,
                    pk2_g2,
                }),
            )
        }
        RecipientEnvelopeAlgebra::ElGamalBn254 => {
            let mut pk1_g1 = [0_u8; BN254_EIP196_G1_BYTES];
            let mut pk2_g2 = [0_u8; BN254_EIP197_G2_BYTES];
            pk1_g1.copy_from_slice(&d1);
            pk2_g2[..BYTES64_IDENTIFIER_BYTES].copy_from_slice(&d1);
            pk2_g2[BYTES64_IDENTIFIER_BYTES..].copy_from_slice(&d2);
            (
                EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
                    suite_id,
                    pk1_g1,
                    pk2_g2,
                }),
            )
        }
        RecipientEnvelopeAlgebra::DualModuleLweBls12_381 => {
            let mut pk1_g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
            let mut pk2_g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
            fill_eip2537_words(&d1, &mut pk1_g1);
            fill_eip2537_words(&d2, &mut pk2_g2);
            (
                EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                EnvelopePublicKeyView::AlternativeDDualRecipient(AlternativeDPublicKeyView {
                    suite_id,
                    matrix_seed_b,
                    public_vector_t_b,
                    pk1_g1,
                    pk2_g2,
                }),
            )
        }
    };
    EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })
}

pub(super) fn synthesize_recovered_recipient_secret_key(
    wrapping_key: &SecretWrapper,
    algebra: RecipientEnvelopeAlgebra,
    holder_seed_bytes: &[u8],
) -> InternalCryptoReturn<(EnvelopeSecretKeyProduct, EnvelopePublicKeyProduct)> {
    let record_kind = CustodyRecordKind::RecipientEnvelopeSecret;
    let mut seed_ctx = Vec::with_capacity(holder_seed_bytes.len().saturating_add(4));
    seed_ctx.push(algebra.wire_code());
    seed_ctx.extend_from_slice(holder_seed_bytes);
    let suite_bytes = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"recover-suite-id",
        &seed_ctx,
        record_kind,
    )?;
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: suite_bytes },
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })?;
    let sk_seed = compute_nonzero_digest(
        wrapping_key,
        CUSTODY_SUBSTITUTE_DERIVATION_CUSTOMIZATION,
        b"recover-recipient-sk",
        &seed_ctx,
        record_kind,
    )?;
    let mk_secret = |bytes: Vec<u8>| -> InternalCryptoReturn<SecretWrapper> {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: bytes.len(),
            },
            secret_bytes: bytes,
        })
        .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })
    };
    let s_fill = if sk_seed[0] == 0_u8 {
        0x44_u8
    } else {
        sk_seed[0]
    };
    let x_bytes = sk_seed[..PAIRING_SCALAR_BYTES].to_vec();
    let mut y_bytes = sk_seed[PAIRING_SCALAR_BYTES..].to_vec();
    if y_bytes == x_bytes {
        y_bytes[0] ^= 0xFF_u8;
        if y_bytes.iter().all(|&b| b == 0_u8) {
            y_bytes[1] = 0x33_u8;
        }
    }
    let view = match algebra {
        RecipientEnvelopeAlgebra::ModuleLweCat5 => {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(MlweEnvelopeSecretKeyView {
                suite_id: suite_id.clone(),
                short_secret_s_b: mk_secret(vec![s_fill; MIN_MLWE_SECRET_KEY_BYTES])?,
            })
        }
        RecipientEnvelopeAlgebra::ModuleLweCat3 => {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(MlweEnvelopeSecretKeyView {
                suite_id: suite_id.clone(),
                short_secret_s_b: mk_secret(vec![s_fill; MIN_MLWE_SECRET_KEY_BYTES])?,
            })
        }
        RecipientEnvelopeAlgebra::ElGamalBls12_381 => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(ElGamalRecipientSecretKeyView {
                suite_id: suite_id.clone(),
                scalar_x: mk_secret(x_bytes)?,
                scalar_y: mk_secret(y_bytes)?,
            })
        }
        RecipientEnvelopeAlgebra::ElGamalBn254 => {
            EnvelopeSecretKeyView::ElGamalBn254Recipient(ElGamalRecipientSecretKeyView {
                suite_id: suite_id.clone(),
                scalar_x: mk_secret(x_bytes)?,
                scalar_y: mk_secret(y_bytes)?,
            })
        }
        RecipientEnvelopeAlgebra::DualModuleLweBls12_381 => {
            EnvelopeSecretKeyView::AlternativeDDualRecipient(AlternativeDSecretKeyView {
                suite_id: suite_id.clone(),
                short_secret_s_b: mk_secret(vec![s_fill; MIN_MLWE_SECRET_KEY_BYTES])?,
                scalar_x: mk_secret(x_bytes)?,
                scalar_y: mk_secret(y_bytes)?,
            })
        }
    };
    let sk_product = EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
        form_descriptor: algebra.secret_key_form(),
        view,
    })
    .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })?;
    let sk_bytes = sk_product
        .expose_for_custody()
        .map_err(|_| CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind })?;
    let pk_product = derive_recipient_public_key(wrapping_key, algebra, suite_id, sk_bytes)?;
    Ok((sk_product, pk_product))
}
