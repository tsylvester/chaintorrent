//! Deterministic `CompatibilitySuiteId`- and `ParameterSetDigest`-aligned identity, recipient public-key, wrapped-credential envelope, and [`DeliveryStatementProduct`] constructors for [`super::mock_sample_source`].

#![allow(clippy::expect_used)]

use protocol_products::credential_forms::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm,
};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintStatementView, AlternativeDConjunctiveTransferStatementView,
    ChainedSchnorrMintStatementView, ChainedSchnorrTransferStatementView, DeliveryPurpose,
    DeliveryStatementCommonContext, DeliveryStatementConstructorParams,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementView,
    UnchainedLnp22StatementView, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
    IntervalIndexFormDescriptor, IntervalIndexView, ParameterSetDigest, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementView, ProtocolBytes64PrincipalView,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDEnvelopeView, AlternativeDPublicKeyView, ElGamalBls12_381EnvelopeView,
    ElGamalBls12_381PublicKeyView, ElGamalBn254EnvelopeView, ElGamalBn254PublicKeyView,
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeView,
    MAX_MLWE_ENVELOPE_CT_KEM_BYTES, MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
    MAX_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
    MIN_MLWE_ENVELOPE_CT_PAY_BYTES, MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MLWE_MATRIX_SEED_B_BYTES,
    MlweCredentialEnvelopeView, MlweEnvelopePublicKeyView,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use crate::declaration::DeliveryProofSlotProfile;

use super::mock_sample_source::{
    SeedCursor, canonical_eip2537_g1, canonical_eip2537_g2, select_bounded_length,
};

fn build_principal_with_byte(form: PrincipalIdFormDescriptor, fill: u8) -> PrincipalId {
    let nz = fill.max(1_u8);
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [nz; EVM_PRINCIPAL_ID_BYTES],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [nz; BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("non-zero PrincipalIdView constructs PrincipalId")
}

fn build_entitlement_with_byte(form: EntitlementIdFormDescriptor, fill: u8) -> EntitlementId {
    let nz = fill.max(1_u8);
    let view = match form {
        EntitlementIdFormDescriptor::EvmUint256 => {
            EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                bytes: [nz; EVM_UINT256_ENTITLEMENT_ID_BYTES],
            })
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
                bytes: [nz; BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("non-zero EntitlementIdView constructs EntitlementId")
}

fn build_interval(form: IntervalIndexFormDescriptor, interval: u64) -> IntervalIndex {
    IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: form,
        view: IntervalIndexView { interval },
    })
    .expect("valid interval value constructs IntervalIndex")
}

fn build_envelope_public_key_for_form(
    form: EnvelopePublicKeyFormDescriptor,
    suite_id: &CompatibilitySuiteId,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> EnvelopePublicKeyProduct {
    let fill = cursor.next_non_zero_byte();
    let tb_len = select_bounded_length(
        MIN_MLWE_PUBLIC_VECTOR_TB_BYTES,
        MAX_MLWE_PUBLIC_VECTOR_TB_BYTES,
        mode_slot,
        cursor,
    );
    let mlwe = || MlweEnvelopePublicKeyView {
        suite_id: suite_id.clone(),
        matrix_seed_b: [fill; MLWE_MATRIX_SEED_B_BYTES],
        public_vector_t_b: vec![fill; tb_len],
    };
    let view = match form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(mlwe())
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopePublicKeyView::ModuleLweCat3Recipient(mlwe())
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView {
                suite_id: suite_id.clone(),
                pk1_g1: canonical_eip2537_g1(fill),
                pk2_g2: canonical_eip2537_g2(fill),
            })
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
                suite_id: suite_id.clone(),
                pk1_g1: [fill; BN254_EIP196_G1_BYTES],
                pk2_g2: [fill; BN254_EIP197_G2_BYTES],
            })
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient
        | EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            EnvelopePublicKeyView::AlternativeDDualRecipient(AlternativeDPublicKeyView {
                suite_id: suite_id.clone(),
                matrix_seed_b: [fill; MLWE_MATRIX_SEED_B_BYTES],
                public_vector_t_b: vec![fill; tb_len],
                pk1_g1: canonical_eip2537_g1(fill),
                pk2_g2: canonical_eip2537_g2(fill),
            })
        }
    };
    EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid EnvelopePublicKeyView constructs EnvelopePublicKeyProduct")
}

fn build_envelope_for_form(
    form: EnvelopeProductFormDescriptor,
    digest: &ParameterSetDigest,
    distinct_tag: u8,
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> EnvelopeProduct {
    let base_fill = cursor.next_non_zero_byte();
    let fill = if base_fill == distinct_tag {
        cursor.next_distinct_non_zero_byte(distinct_tag)
    } else {
        base_fill
    };
    let mut pk_digest = [fill; BYTES64_IDENTIFIER_BYTES];
    pk_digest[0] = distinct_tag.max(1_u8);
    let ct_kem_len = select_bounded_length(
        MIN_MLWE_ENVELOPE_CT_KEM_BYTES,
        MAX_MLWE_ENVELOPE_CT_KEM_BYTES,
        mode_slot,
        cursor,
    );
    let ct_pay_len = select_bounded_length(
        MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
        MAX_MLWE_ENVELOPE_CT_PAY_BYTES,
        mode_slot,
        cursor,
    );
    let mlwe = || MlweCredentialEnvelopeView {
        parameter_set_digest: digest.clone(),
        recipient_public_key_digest: pk_digest,
        kem_ciphertext_ct_kem: vec![fill; ct_kem_len],
        payload_stream_ct_pay: vec![fill; ct_pay_len],
    };
    let bls_for = |cf: CredentialForm| ElGamalBls12_381EnvelopeView {
        credential_form: cf,
        parameter_set_digest: digest.clone(),
        recipient_public_key_digest: pk_digest,
        c1_g1: canonical_eip2537_g1(fill),
        c2_g1: canonical_eip2537_g1(fill),
        d1_g2: canonical_eip2537_g2(fill),
        d2_g2: canonical_eip2537_g2(fill),
    };
    let bn_for = |cf: CredentialForm| ElGamalBn254EnvelopeView {
        credential_form: cf,
        parameter_set_digest: digest.clone(),
        recipient_public_key_digest: pk_digest,
        c1_g1: [fill; BN254_EIP196_G1_BYTES],
        c2_g1: [fill; BN254_EIP196_G1_BYTES],
        d1_g2: [fill; BN254_EIP197_G2_BYTES],
        d2_g2: [fill; BN254_EIP197_G2_BYTES],
    };
    let view = match form {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => {
            EnvelopeView::C12MpCat5AssetMlwe(mlwe())
        }
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => {
            EnvelopeView::C12MpCat3AssetMlwe(mlwe())
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(bls_for(
                CredentialForm::BonehBoyenBls12_381Asset,
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(bls_for(
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
            EnvelopeView::BonehBoyenBn254AssetElGamal(bn_for(CredentialForm::BonehBoyenBn254Asset))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            EnvelopeView::BonehBoyenBn254EntitlementElGamal(bn_for(
                CredentialForm::BonehBoyenBn254Entitlement,
            ))
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
        | EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            EnvelopeView::AlternativeDDualEntitlement(AlternativeDEnvelopeView {
                parameter_set_digest: digest.clone(),
                recipient_public_key_digest: pk_digest,
                kem_ciphertext_ct_kem: vec![fill; ct_kem_len],
                payload_stream_ct_pay: vec![fill; ct_pay_len],
                c1_g1: canonical_eip2537_g1(fill),
                c2_g1: canonical_eip2537_g1(fill),
                d1_g2: canonical_eip2537_g2(fill),
                d2_g2: canonical_eip2537_g2(fill),
            })
        }
    };
    EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .expect("valid EnvelopeView constructs EnvelopeProduct")
}

pub(super) fn build_statement_for_profile(
    profile: &DeliveryProofSlotProfile,
    suite_id: &CompatibilitySuiteId,
    digest: &ParameterSetDigest,
    shared_t3: [u8; BYTES64_IDENTIFIER_BYTES],
    mode_slot: u64,
    cursor: &mut SeedCursor,
) -> DeliveryStatementProduct {
    let purpose = profile.plan_params.purpose;
    let contract_byte = cursor.next_non_zero_byte();
    let author_byte = cursor.next_distinct_non_zero_byte(contract_byte);
    let recipient_byte = cursor.next_distinct_non_zero_byte(author_byte);
    let src_ent_byte = cursor.next_non_zero_byte();
    let dst_ent_byte = if purpose.requires_distinct_entitlements() {
        cursor.next_distinct_non_zero_byte(src_ent_byte)
    } else {
        src_ent_byte
    };
    let (chain_id, expiry_unix_seconds, base_interval) = match mode_slot {
        0 => (1_u64, 1_u64, 0_u64),
        1 => (u64::MAX, u64::MAX, u64::MAX.saturating_sub(1_u64)),
        _ => (
            cursor.next_u64().max(1_u64),
            cursor.next_u64().max(1_u64),
            cursor.next_u64() % 1_000_000_u64,
        ),
    };
    let (old_interval, new_interval) = match purpose {
        DeliveryPurpose::Mint => (
            build_interval(IntervalIndexFormDescriptor::GenesisZero, 0_u64),
            build_interval(IntervalIndexFormDescriptor::GenesisZero, 0_u64),
        ),
        DeliveryPurpose::Grant => (
            build_interval(IntervalIndexFormDescriptor::UnconstrainedU64, base_interval),
            build_interval(IntervalIndexFormDescriptor::GenesisZero, 0_u64),
        ),
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => (
            build_interval(IntervalIndexFormDescriptor::UnconstrainedU64, base_interval),
            build_interval(
                IntervalIndexFormDescriptor::PostGenesisPositive,
                base_interval.saturating_add(1_u64),
            ),
        ),
    };
    let common = DeliveryStatementCommonContext {
        purpose,
        suite_id: suite_id.clone(),
        chain_id,
        entitlement_contract: build_principal_with_byte(profile.principal_form, contract_byte),
        asset_root: MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [cursor.next_non_zero_byte(); MERKLE_ROOT_BYTE_LENGTH],
        })
        .expect("non-zero bytes construct MerkleRoot"),
        parameter_set_digest: digest.clone(),
        source_entitlement: build_entitlement_with_byte(profile.entitlement_form, src_ent_byte),
        target_entitlement: build_entitlement_with_byte(profile.entitlement_form, dst_ent_byte),
        old_interval,
        new_interval,
        author_principal: build_principal_with_byte(profile.principal_form, author_byte),
        recipient_principal: build_principal_with_byte(profile.principal_form, recipient_byte),
        recipient_pq_key_commitment: PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
            form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                scheme_id: SignatureSchemeId::MlDsa87,
                commitment: [cursor.next_non_zero_byte(); BYTES64_IDENTIFIER_BYTES],
            }),
        })
        .expect("non-zero MlDsa87 anchor constructs PqKeyCommitment"),
        expiry_unix_seconds,
    };
    let recipient_pk = build_envelope_public_key_for_form(
        profile.recipient_public_key_form,
        suite_id,
        mode_slot,
        cursor,
    );
    let author_pk = build_envelope_public_key_for_form(
        profile.recipient_public_key_form,
        suite_id,
        mode_slot,
        cursor,
    );
    let prev_env = build_envelope_for_form(profile.envelope_form, digest, 1_u8, mode_slot, cursor);
    let new_env = build_envelope_for_form(profile.envelope_form, digest, 2_u8, mode_slot, cursor);
    let prev_digest = [cursor.next_non_zero_byte(); BYTES64_IDENTIFIER_BYTES];
    let vf: VerifierForm = profile.plan_params.verifier_form;
    let cf: CredentialForm = profile.plan_params.credential_form;
    let schnorr_mint = || ChainedSchnorrMintStatementView {
        verifier_form: vf,
        credential_form: cf,
        common: common.clone(),
        recipient_envelope_public_key: recipient_pk.clone(),
        new_envelope: new_env.clone(),
    };
    let schnorr_transfer = || ChainedSchnorrTransferStatementView {
        verifier_form: vf,
        credential_form: cf,
        common: common.clone(),
        author_envelope_public_key: author_pk.clone(),
        recipient_envelope_public_key: recipient_pk.clone(),
        previous_envelope_digest: prev_digest,
        previous_envelope: prev_env.clone(),
        new_envelope: new_env.clone(),
    };
    let unchained = || UnchainedLnp22StatementView {
        verifier_form: vf,
        common: common.clone(),
        recipient_envelope_public_key: recipient_pk.clone(),
        new_envelope: new_env.clone(),
    };
    let view = match profile.statement_form {
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(schnorr_mint())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(schnorr_mint())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => {
            DeliveryStatementView::ChainedSchnorrBn254AssetMint(schnorr_mint())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
            DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(schnorr_mint())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(schnorr_transfer())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(schnorr_transfer())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => {
            DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(schnorr_transfer())
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
            DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(schnorr_transfer())
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset => {
            DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(unchained())
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset => {
            DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(unchained())
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(unchained())
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(unchained())
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                AlternativeDConjunctiveMintStatementView {
                    verifier_form: vf,
                    common,
                    shared_t3_context_digest: shared_t3,
                    recipient_envelope_public_key: recipient_pk,
                    new_envelope: new_env,
                },
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(
                AlternativeDConjunctiveMintStatementView {
                    verifier_form: vf,
                    common,
                    shared_t3_context_digest: shared_t3,
                    recipient_envelope_public_key: recipient_pk,
                    new_envelope: new_env,
                },
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(
                AlternativeDConjunctiveTransferStatementView {
                    verifier_form: vf,
                    common,
                    shared_t3_context_digest: shared_t3,
                    author_envelope_public_key: author_pk,
                    recipient_envelope_public_key: recipient_pk,
                    previous_envelope_digest: prev_digest,
                    previous_envelope: prev_env,
                    new_envelope: new_env,
                },
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(
                AlternativeDConjunctiveTransferStatementView {
                    verifier_form: vf,
                    common,
                    shared_t3_context_digest: shared_t3,
                    author_envelope_public_key: author_pk,
                    recipient_envelope_public_key: recipient_pk,
                    previous_envelope_digest: prev_digest,
                    previous_envelope: prev_env,
                    new_envelope: new_env,
                },
            )
        }
    };
    DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
        form_descriptor: profile.statement_form,
        view,
    })
    .expect("valid DeliveryStatementView constructs DeliveryStatementProduct")
}
