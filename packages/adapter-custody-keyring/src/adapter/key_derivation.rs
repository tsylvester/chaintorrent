//! Deterministic PQ commitment and recipient envelope keypair derivation helpers for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use custody_port::declaration::{
    CustodyOperationKind, CustodyRecordKind, RecipientEnvelopeAlgebra,
};
use custody_port::error::CustodyError;
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, PAIRING_SCALAR_BYTES,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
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
    InitialPqKeyCommitmentView, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};

use super::product_codec::{corrupt_err, wrap_secret};

fn fill_eip2537_words(seed: &[u8; BYTES64_IDENTIFIER_BYTES], out: &mut [u8]) {
    for (word_idx, word) in out.chunks_mut(EIP2537_FP_WORD_BYTES).enumerate() {
        for b in &mut word[..EIP2537_FP_ZERO_PAD_BYTES] {
            *b = 0_u8;
        }
        let tag = word_idx
            .checked_rem(251)
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(1_u8)
            .max(1_u8);
        for (i, dst) in word[EIP2537_FP_ZERO_PAD_BYTES..].iter_mut().enumerate() {
            let pos = i.checked_rem(seed.len()).unwrap_or(0);
            let s = seed.get(pos).copied().unwrap_or(0x3C_u8);
            let mixed = s ^ tag;
            *dst = if mixed == 0_u8 { 0x3C_u8 } else { mixed };
        }
    }
}

fn fill_eip2537_pair(
    d1: &[u8; BYTES64_IDENTIFIER_BYTES],
    d2: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> (
    [u8; BLS12_381_EIP2537_G1_BYTES],
    [u8; BLS12_381_EIP2537_G2_BYTES],
) {
    let mut pk1_g1 = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    let mut pk2_g2 = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    fill_eip2537_words(d1, &mut pk1_g1);
    fill_eip2537_words(d2, &mut pk2_g2);
    (pk1_g1, pk2_g2)
}

pub(super) fn derive_pq_commitment_from_bytes(
    op: CustodyOperationKind,
    form: PqKeyCommitmentFormDescriptor,
    first: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<PqKeyCommitment, CustodyError> {
    let rk = CustodyRecordKind::RootPqAnchorKey;
    let view = match form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {
            PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: first,
            })
        }
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let mut second = first;
            second[0] ^= 0xFF_u8;
            if second.iter().all(|&b| b == 0_u8) {
                second[1] = 0x55_u8;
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
    .map_err(|_| corrupt_err(op, rk))
}

pub(super) fn derive_recipient_public_key(
    op: CustodyOperationKind,
    algebra: RecipientEnvelopeAlgebra,
    suite_id: CompatibilitySuiteId,
    d1: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<EnvelopePublicKeyProduct, CustodyError> {
    let rk = CustodyRecordKind::RecipientEnvelopeSecret;
    let mut d2 = d1;
    d2[0] ^= 0xA5_u8;
    if d2.iter().all(|&b| b == 0_u8) {
        d2[1] = 0x62_u8;
    }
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
            let (pk1_g1, pk2_g2) = fill_eip2537_pair(&d1, &d2);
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
            let (pk1_g1, pk2_g2) = fill_eip2537_pair(&d1, &d2);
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
    .map_err(|_| corrupt_err(op, rk))
}

pub(super) fn synthesize_recovered_envelope_keypair(
    op: CustodyOperationKind,
    algebra: RecipientEnvelopeAlgebra,
    seed_64: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<(EnvelopeSecretKeyProduct, EnvelopePublicKeyProduct), CustodyError> {
    let rk = CustodyRecordKind::RecipientEnvelopeSecret;
    let mut suite_bytes = seed_64;
    suite_bytes[0] ^= algebra.wire_code();
    if suite_bytes.iter().all(|&b| b == 0_u8) {
        suite_bytes[0] = 0x11_u8;
    }
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: suite_bytes },
    })
    .map_err(|_| corrupt_err(op, rk))?;
    let mk_secret = |b: Vec<u8>| {
        wrap_secret(
            op,
            rk,
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: b.len(),
            },
            b,
        )
    };
    let s_fill = if seed_64[0] == 0_u8 {
        0x44_u8
    } else {
        seed_64[0]
    };
    let x_bytes = seed_64[..PAIRING_SCALAR_BYTES].to_vec();
    let mut y_bytes = seed_64[PAIRING_SCALAR_BYTES..].to_vec();
    if y_bytes == x_bytes {
        y_bytes[0] ^= 0xFF_u8;
        if y_bytes.iter().all(|&b| b == 0_u8) {
            y_bytes[1] = 0x33_u8;
        }
    }
    let mk_mlwe = || -> Result<MlweEnvelopeSecretKeyView, CustodyError> {
        Ok(MlweEnvelopeSecretKeyView {
            suite_id: suite_id.clone(),
            short_secret_s_b: mk_secret(vec![s_fill; MIN_MLWE_SECRET_KEY_BYTES])?,
        })
    };
    let mk_eg = || -> Result<ElGamalRecipientSecretKeyView, CustodyError> {
        Ok(ElGamalRecipientSecretKeyView {
            suite_id: suite_id.clone(),
            scalar_x: mk_secret(x_bytes.clone())?,
            scalar_y: mk_secret(y_bytes.clone())?,
        })
    };
    let view = match algebra {
        RecipientEnvelopeAlgebra::ModuleLweCat5 => {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(mk_mlwe()?)
        }
        RecipientEnvelopeAlgebra::ModuleLweCat3 => {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(mk_mlwe()?)
        }
        RecipientEnvelopeAlgebra::ElGamalBls12_381 => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(mk_eg()?)
        }
        RecipientEnvelopeAlgebra::ElGamalBn254 => {
            EnvelopeSecretKeyView::ElGamalBn254Recipient(mk_eg()?)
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
    .map_err(|_| corrupt_err(op, rk))?;
    let pk_product = derive_recipient_public_key(op, algebra, suite_id, seed_64)?;
    Ok((sk_product, pk_product))
}
