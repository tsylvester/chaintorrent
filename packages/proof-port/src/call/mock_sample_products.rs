//! Deterministic `ParameterSetDigest`- and `CompatibilitySuiteId`-aligned witness, wrap-coins, author secret-key, and delivery-proof product constructors for [`super::mock_sample_source`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::credential_forms::{
    AlternativeDMintWitnessMaterialView, AlternativeDTransferWitnessMaterialView,
    BN254_EIP197_G2_BYTES, BonehBoyenMintWitnessMaterialView,
    BonehBoyenTransferWitnessMaterialView, C12MpMintWitnessMaterialView,
    C12MpTransferWitnessMaterialView, CredentialForm, MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
    MAX_C12_MP_CREDENTIAL_E_REST_BYTES, MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
    MIN_C12_MP_CREDENTIAL_E_REST_BYTES, PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParams, ReissueWitnessView,
};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintProofView, AlternativeDConjunctiveTransferProofView,
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryProofConstructorParams, DeliveryProofFormDescriptor,
    DeliveryProofProduct, DeliveryProofView, DeliveryPurpose, LNP22_FIAT_SHAMIR_ROUND_COUNT,
    Lnp22VeProofView, MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES,
    MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES, SCHNORR_MINT_SCALAR_COUNT,
    SCHNORR_TRANSFER_SCALAR_COUNT, SchnorrBn254G2FirstMessageMintProofView,
    SchnorrBn254G2FirstMessageTransferProofView, SchnorrG2DirectMintProofView,
    SchnorrG2DirectTransferProofView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ParameterSetDigest,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDSecretKeyView, AlternativeDWrapCoinsView, ElGamalRecipientSecretKeyView,
    ElGamalWrapCoinsView, EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView, MAX_MLWE_SECRET_KEY_BYTES,
    MAX_MLWE_WRAP_COINS_BYTES, MIN_MLWE_SECRET_KEY_BYTES, MIN_MLWE_WRAP_COINS_BYTES,
    MlweEnvelopeSecretKeyView, MlweWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParams, WrapCoinsView,
};

use super::mock_sample_source::SeedCursor;

fn select_len(min_len: usize, max_len: usize, mode_slot: u64, cursor: &mut SeedCursor) -> usize {
    if min_len >= max_len {
        return min_len;
    }
    match mode_slot {
        0 => min_len,
        1 => max_len,
        _ => {
            let cap = max_len.saturating_sub(min_len).min(1_024_usize);
            let divisor = u64::try_from(cap)
                .expect("cap <= 1024 fits in u64")
                .saturating_add(1_u64);
            let rem = cursor.next_u64().checked_rem(divisor).unwrap_or(0_u64);
            let off = usize::try_from(rem).expect("bounded offset fits in usize");
            min_len.saturating_add(off).min(max_len)
        }
    }
}

fn wrap_witness_secret(bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        }),
        secret_bytes: Some(bytes),
    })
}

fn wrap_envelope_secret(bytes: Vec<u8>) -> SecretWrapper {
    let declared_byte_length = bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length,
        }),
        secret_bytes: Some(bytes),
    })
}

pub(super) fn build_witness_for_form(
    form: ReissueWitnessFormDescriptor,
    digest: &ParameterSetDigest,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> ReissueWitnessProduct {
    let fill_a = cursor.next_non_zero_byte();
    let fill_b = cursor.next_distinct_non_zero_byte(fill_a);
    let e_rest_len = select_len(
        MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
        MAX_C12_MP_CREDENTIAL_E_REST_BYTES,
        mode_slot,
        cursor,
    );
    let coset_len = select_len(
        MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
        MAX_C12_MP_COSET_PERTURBATION_R_BYTES,
        mode_slot,
        cursor,
    );
    let bb_mint = || BonehBoyenMintWitnessMaterialView {
        parameter_set_digest: digest.clone(),
        master_scalar_alpha: wrap_witness_secret(vec![fill_a; PAIRING_SCALAR_BYTES]),
        issuance_scalar_r: wrap_witness_secret(vec![fill_b; PAIRING_SCALAR_BYTES]),
    };
    let bb_transfer = || BonehBoyenTransferWitnessMaterialView {
        parameter_set_digest: digest.clone(),
        rerandomization_scalar_s: wrap_witness_secret(vec![fill_a; PAIRING_SCALAR_BYTES]),
    };
    let c12_mint = || C12MpMintWitnessMaterialView {
        parameter_set_digest: digest.clone(),
        credential_e_rest: wrap_witness_secret(vec![fill_a; e_rest_len]),
    };
    let c12_transfer = || C12MpTransferWitnessMaterialView {
        parameter_set_digest: digest.clone(),
        credential_e_rest: wrap_witness_secret(vec![fill_a; e_rest_len]),
        coset_perturbation_r: wrap_witness_secret(vec![fill_b; coset_len]),
    };
    let view = match form {
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint => {
            ReissueWitnessView::C12MpCat5AssetMint(c12_mint())
        }
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer => {
            ReissueWitnessView::C12MpCat5AssetTransfer(c12_transfer())
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetMint => {
            ReissueWitnessView::C12MpCat3AssetMint(c12_mint())
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => {
            ReissueWitnessView::C12MpCat3AssetTransfer(c12_transfer())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint => {
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(bb_mint())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer => {
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(bb_transfer())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(bb_mint())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(bb_transfer())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint => {
            ReissueWitnessView::BonehBoyenBn254AssetMint(bb_mint())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer => {
            ReissueWitnessView::BonehBoyenBn254AssetTransfer(bb_transfer())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
            ReissueWitnessView::BonehBoyenBn254EntitlementMint(bb_mint())
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
            ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(bb_transfer())
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
            ReissueWitnessView::AlternativeDDualEntitlementMint(
                AlternativeDMintWitnessMaterialView {
                    parameter_set_digest: digest.clone(),
                    credential_e_rest: wrap_witness_secret(vec![fill_a; e_rest_len]),
                    master_scalar_alpha: wrap_witness_secret(vec![fill_a; PAIRING_SCALAR_BYTES]),
                    issuance_scalar_r: wrap_witness_secret(vec![fill_b; PAIRING_SCALAR_BYTES]),
                },
            )
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                AlternativeDTransferWitnessMaterialView {
                    parameter_set_digest: digest.clone(),
                    credential_e_rest: wrap_witness_secret(vec![fill_a; e_rest_len]),
                    coset_perturbation_r: wrap_witness_secret(vec![fill_b; coset_len]),
                    rerandomization_scalar_s: wrap_witness_secret(vec![
                        fill_a;
                        PAIRING_SCALAR_BYTES
                    ]),
                },
            )
        }
    };
    ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid ReissueWitnessView constructs ReissueWitnessProduct")
}

pub(super) fn build_wrap_coins_for_form(
    form: WrapCoinsFormDescriptor,
    digest: &ParameterSetDigest,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> WrapCoinsProduct {
    let rho_byte = cursor.next_non_zero_byte();
    let sigma_byte = cursor.next_distinct_non_zero_byte(rho_byte);
    let mlwe_len = select_len(
        MIN_MLWE_WRAP_COINS_BYTES,
        MAX_MLWE_WRAP_COINS_BYTES,
        mode_slot,
        cursor,
    );
    let elgamal_for = |cf: CredentialForm| ElGamalWrapCoinsView {
        credential_form: cf,
        parameter_set_digest: digest.clone(),
        coin_rho: wrap_witness_secret(vec![rho_byte; PAIRING_SCALAR_BYTES]),
        coin_sigma: wrap_witness_secret(vec![sigma_byte; PAIRING_SCALAR_BYTES]),
    };
    let mlwe_view = || MlweWrapCoinsView {
        parameter_set_digest: digest.clone(),
        lattice_wrap_coins: wrap_witness_secret(vec![rho_byte; mlwe_len]),
    };
    let view = match form {
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe => {
            WrapCoinsView::C12MpCat5AssetMlwe(mlwe_view())
        }
        WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => {
            WrapCoinsView::C12MpCat3AssetMlwe(mlwe_view())
        }
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(elgamal_for(
                CredentialForm::BonehBoyenBls12_381Asset,
            ))
        }
        WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(elgamal_for(
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ))
        }
        WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal => {
            WrapCoinsView::BonehBoyenBn254AssetElGamal(elgamal_for(
                CredentialForm::BonehBoyenBn254Asset,
            ))
        }
        WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            WrapCoinsView::BonehBoyenBn254EntitlementElGamal(elgamal_for(
                CredentialForm::BonehBoyenBn254Entitlement,
            ))
        }
        WrapCoinsFormDescriptor::AlternativeDDualEntitlement
        | WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
        | WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            WrapCoinsView::AlternativeDDualEntitlement(AlternativeDWrapCoinsView {
                parameter_set_digest: digest.clone(),
                lattice_wrap_coins: wrap_witness_secret(vec![rho_byte; mlwe_len]),
                coin_rho: wrap_witness_secret(vec![rho_byte; PAIRING_SCALAR_BYTES]),
                coin_sigma: wrap_witness_secret(vec![sigma_byte; PAIRING_SCALAR_BYTES]),
            })
        }
    };
    WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid WrapCoinsView constructs WrapCoinsProduct")
}

pub(super) fn build_author_secret_for_form(
    form: EnvelopeSecretKeyFormDescriptor,
    suite_id: &CompatibilitySuiteId,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> EnvelopeSecretKeyProduct {
    let x_byte = cursor.next_non_zero_byte();
    let y_byte = cursor.next_distinct_non_zero_byte(x_byte);
    let mlwe_len = select_len(
        MIN_MLWE_SECRET_KEY_BYTES,
        MAX_MLWE_SECRET_KEY_BYTES,
        mode_slot,
        cursor,
    );
    let elgamal = || ElGamalRecipientSecretKeyView {
        suite_id: suite_id.clone(),
        scalar_x: wrap_envelope_secret(vec![x_byte; PAIRING_SCALAR_BYTES]),
        scalar_y: wrap_envelope_secret(vec![y_byte; PAIRING_SCALAR_BYTES]),
    };
    let mlwe = || MlweEnvelopeSecretKeyView {
        suite_id: suite_id.clone(),
        short_secret_s_b: wrap_envelope_secret(vec![x_byte; mlwe_len]),
    };
    let view = match form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(mlwe())
        }
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(mlwe())
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(elgamal())
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopeSecretKeyView::ElGamalBn254Recipient(elgamal())
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient
        | EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            EnvelopeSecretKeyView::AlternativeDDualRecipient(AlternativeDSecretKeyView {
                suite_id: suite_id.clone(),
                short_secret_s_b: wrap_envelope_secret(vec![x_byte; mlwe_len]),
                scalar_x: wrap_envelope_secret(vec![x_byte; PAIRING_SCALAR_BYTES]),
                scalar_y: wrap_envelope_secret(vec![y_byte; PAIRING_SCALAR_BYTES]),
            })
        }
    };
    EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid EnvelopeSecretKeyView constructs EnvelopeSecretKeyProduct")
}

fn reduced_scalars<const N: usize>(fill: u8) -> [[u8; PAIRING_SCALAR_BYTES]; N] {
    let mut out = [[0_u8; PAIRING_SCALAR_BYTES]; N];
    let nz = fill.max(1_u8);
    for (idx, scalar) in out.iter_mut().enumerate() {
        let tag = u8::try_from(idx.saturating_add(1)).expect("scalar index <= 6 fits in u8");
        scalar[1..].fill(nz);
        scalar[PAIRING_SCALAR_BYTES - 1] = tag;
    }
    out
}

fn reduced_bn254_g2_messages(
    fill: u8,
) -> [[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT] {
    let mut out = [[0_u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT];
    let nz = fill.max(1_u8);
    for (idx, msg) in out.iter_mut().enumerate() {
        let tag = u8::try_from(idx.saturating_add(1)).expect("message index <= 3 fits in u8");
        for word in msg.as_chunks_mut::<PAIRING_SCALAR_BYTES>().0 {
            word[1..].fill(nz);
            word[PAIRING_SCALAR_BYTES - 1] = tag;
        }
    }
    out
}

fn round_digests(fill: u8) -> [[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT] {
    let mut out = [[0_u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT];
    let nz = fill.max(1_u8);
    for (idx, digest) in out.iter_mut().enumerate() {
        let tag = u8::try_from(idx.saturating_add(1)).expect("round index <= 4 fits in u8");
        digest.fill(nz);
        digest[0] = tag;
    }
    out
}

pub(super) fn build_proof_product_for_form_and_binding(
    form: DeliveryProofFormDescriptor,
    purpose: DeliveryPurpose,
    shared_t3: [u8; BYTES64_IDENTIFIER_BYTES],
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> DeliveryProofProduct {
    let fill = cursor.next_non_zero_byte();
    let vf = form.verifier_form();
    let (min_abdlop, max_abdlop) = if vf.is_statistically_binding_regime_a() {
        (
            MIN_LNP22_REGIME_A_PROOF_BYTES,
            MAX_LNP22_REGIME_A_PROOF_BYTES,
        )
    } else {
        (
            MIN_LNP22_REGIME_B_PROOF_BYTES,
            MAX_LNP22_REGIME_B_PROOF_BYTES,
        )
    };
    let abdlop_len = select_len(min_abdlop, max_abdlop, mode_slot, cursor);
    let mint_scalars = reduced_scalars::<SCHNORR_MINT_SCALAR_COUNT>(fill);
    let transfer_scalars = reduced_scalars::<SCHNORR_TRANSFER_SCALAR_COUNT>(fill);
    let g2_msgs = reduced_bn254_g2_messages(fill);
    let rounds = round_digests(fill);
    let t3 = if shared_t3 == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        [fill; BYTES64_IDENTIFIER_BYTES]
    } else {
        shared_t3
    };
    let lnp_view = || Lnp22VeProofView {
        verifier_form: vf,
        purpose,
        round_challenge_digests: rounds,
        abdlop_commitment_and_opening_bytes: vec![fill; abdlop_len],
    };
    let view = match form {
        DeliveryProofFormDescriptor::SchnorrG2DirectMint => {
            DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
                purpose,
                schnorr_scalars: mint_scalars,
            })
        }
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => {
            DeliveryProofView::SchnorrG2DirectTransfer(SchnorrG2DirectTransferProofView {
                purpose,
                schnorr_scalars: transfer_scalars,
            })
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
            DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                SchnorrBn254G2FirstMessageMintProofView {
                    purpose,
                    schnorr_scalars: mint_scalars,
                    g2_first_messages: g2_msgs,
                },
            )
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
            DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                SchnorrBn254G2FirstMessageTransferProofView {
                    purpose,
                    schnorr_scalars: transfer_scalars,
                    g2_first_messages: g2_msgs,
                },
            )
        }
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => {
            DeliveryProofView::Lnp22VeCat5RegimeB(lnp_view())
        }
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => {
            DeliveryProofView::Lnp22VeCat5RegimeA(lnp_view())
        }
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => {
            DeliveryProofView::Lnp22VeCat3RegimeB(lnp_view())
        }
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
            DeliveryProofView::Lnp22VeCat3RegimeA(lnp_view())
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                AlternativeDConjunctiveMintProofView {
                    verifier_form: vf,
                    purpose,
                    shared_t3_context_digest: t3,
                    schnorr_scalars: mint_scalars,
                    round_challenge_digests: rounds,
                    abdlop_commitment_and_opening_bytes: vec![fill; abdlop_len],
                },
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(
                AlternativeDConjunctiveTransferProofView {
                    verifier_form: vf,
                    purpose,
                    shared_t3_context_digest: t3,
                    schnorr_scalars: transfer_scalars,
                    round_challenge_digests: rounds,
                    abdlop_commitment_and_opening_bytes: vec![fill; abdlop_len],
                },
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeAMint(
                AlternativeDConjunctiveMintProofView {
                    verifier_form: vf,
                    purpose,
                    shared_t3_context_digest: t3,
                    schnorr_scalars: mint_scalars,
                    round_challenge_digests: rounds,
                    abdlop_commitment_and_opening_bytes: vec![fill; abdlop_len],
                },
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(
                AlternativeDConjunctiveTransferProofView {
                    verifier_form: vf,
                    purpose,
                    shared_t3_context_digest: t3,
                    schnorr_scalars: transfer_scalars,
                    round_challenge_digests: rounds,
                    abdlop_commitment_and_opening_bytes: vec![fill; abdlop_len],
                },
            )
        }
    };
    DeliveryProofProduct::try_new(DeliveryProofConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid DeliveryProofView constructs DeliveryProofProduct")
}
