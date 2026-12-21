//! Boundary product packaging helpers (`ParameterSetProduct`, `DeliveryStatementProduct`,
//! `ReissueWitnessProduct`, `WrapCoinsProduct`, and `DeliveryProofProduct`) for [`super::mock_seeded`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, AlternativeDMintWitnessMaterialView,
    AlternativeDParameterSetMaterialView, AlternativeDTransferWitnessMaterialView,
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, C12MpMintWitnessMaterialView,
    C12MpParameterSetMaterialView, C12MpTransferWitnessMaterialView, CredentialForm,
    EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, PAIRING_SCALAR_BYTES,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParams,
    ParameterSetView, ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParams, ReissueWitnessView, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    AlternativeDConjunctiveMintStatementViewOverrides,
    AlternativeDConjunctiveTransferStatementViewOverrides, DeliveryPurpose,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementView,
    UnchainedLnp22StatementViewOverrides, VerifierForm,
    build_alternative_d_conjunctive_mint_statement_view,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, ParameterSetDigest,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDEnvelopeView, AlternativeDPublicKeyView, AlternativeDWrapCoinsView,
    EnvelopeProduct, EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeView,
    MlweCredentialEnvelopeView, MlweEnvelopePublicKeyView, MlweWrapCoinsView,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParams, WrapCoinsView,
};

use crate::c12_mp_kem::{
    C12MpKemEngine, C12MpKemEngineConstructorParams, IC12MpKemCapability, PackMintWitnessParams,
    PackMintWitnessPayload, PackTransferWitnessParams, PackTransferWitnessPayload,
    PackedC12MpPublicParameters,
};
use crate::discrete_gaussian::{DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams};
use crate::mlwe_envelope_pop::{MlweEnvelopeCiphertext, MlweRecipientPublicKey};
use crate::mp12_trapdoor::{Mp12TrapdoorEngine, Mp12TrapdoorEngineConstructorParams};
use crate::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};

use super::interface::Lnp22VeParameterSet;
use super::mock_seeded_helpers::PlantedC12Bundle;

fn is_cat3_credential_form(credential_form: CredentialForm) -> bool {
    match credential_form {
        CredentialForm::C12MpCat3Asset => true,
        CredentialForm::C12MpCat5Asset
        | CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement => false,
    }
}

pub(super) fn resolve_credential_form(
    parameter_set: &Lnp22VeParameterSet,
    is_alt_d: bool,
) -> CredentialForm {
    if is_alt_d {
        CredentialForm::AlternativeDDualEntitlement
    } else {
        match parameter_set.capability_choice() {
            AlgebraicCapabilityChoice::ModuleLweCat3 => CredentialForm::C12MpCat3Asset,
            AlgebraicCapabilityChoice::ModuleLweCat5
            | AlgebraicCapabilityChoice::Bls12_381
            | AlgebraicCapabilityChoice::Bn254
            | AlgebraicCapabilityChoice::DualModuleLweBls12_381 => CredentialForm::C12MpCat5Asset,
        }
    }
}

fn canonical_eip2537_g1(fill: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    out[EIP2537_FP_ZERO_PAD_BYTES..EIP2537_FP_WORD_BYTES].fill(fill);
    out[EIP2537_FP_WORD_BYTES.saturating_add(EIP2537_FP_ZERO_PAD_BYTES)..].fill(fill);
    out
}

fn canonical_eip2537_g2(fill: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut out = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(fill);
    }
    out
}

fn build_pairing_scalar_wrapper(fill: u8) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: PAIRING_SCALAR_BYTES,
        }),
        secret_bytes: Some(vec![fill; PAIRING_SCALAR_BYTES]),
    })
}

pub(super) fn build_fixture_parameter_set_product(
    is_alt_d: bool,
    credential_form: CredentialForm,
    param_digest: &ParameterSetDigest,
    packed_c12: &PackedC12MpPublicParameters,
) -> ParameterSetProduct {
    if is_alt_d {
        let g1 = canonical_eip2537_g1(0x54);
        let g2 = canonical_eip2537_g2(0x67);
        return ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
            form_descriptor: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            view: ParameterSetView::AlternativeDDualEntitlement(
                AlternativeDParameterSetMaterialView {
                    parameter_set_digest: param_digest.clone(),
                    matrix_a_bytes: packed_c12.matrix_a_bytes.clone(),
                    target_syndrome_u_bytes: packed_c12.target_syndrome_u_bytes.clone(),
                    public_hint_z_pub_bytes: packed_c12.public_hint_z_pub_bytes.clone(),
                    g1,
                    u0: g1,
                    u1: g1,
                    g2,
                    hpub: g2,
                },
            ),
        })
        .expect("AlternativeD ParameterSetProduct valid");
    }
    let inner = C12MpParameterSetMaterialView {
        parameter_set_digest: param_digest.clone(),
        matrix_a_bytes: packed_c12.matrix_a_bytes.clone(),
        target_syndrome_u_bytes: packed_c12.target_syndrome_u_bytes.clone(),
        public_hint_z_pub_bytes: packed_c12.public_hint_z_pub_bytes.clone(),
    };
    let (ps_form, ps_view) = if is_cat3_credential_form(credential_form) {
        (
            ParameterSetFormDescriptor::C12MpCat3Asset,
            ParameterSetView::C12MpCat3Asset(inner),
        )
    } else {
        (
            ParameterSetFormDescriptor::C12MpCat5Asset,
            ParameterSetView::C12MpCat5Asset(inner),
        )
    };
    ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor: ps_form,
        view: ps_view,
    })
    .expect("C12Mp ParameterSetProduct valid")
}

pub(super) struct FixtureStatementBuildInputs<'a> {
    pub(super) is_alt_d: bool,
    pub(super) verifier_form: VerifierForm,
    pub(super) credential_form: CredentialForm,
    pub(super) purpose: DeliveryPurpose,
    pub(super) suite_id: CompatibilitySuiteId,
    pub(super) param_digest: &'a ParameterSetDigest,
    pub(super) public_key: &'a MlweRecipientPublicKey,
    pub(super) ciphertext: &'a MlweEnvelopeCiphertext,
    pub(super) shared_t3_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) struct BuiltFixtureStatementProduct {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) statement_product: DeliveryStatementProduct,
}

pub(super) struct BuiltFixtureWitnessAndCoinsProducts {
    pub(super) witness_product: ReissueWitnessProduct,
    pub(super) wrap_coins_product: WrapCoinsProduct,
}

pub(super) fn build_fixture_statement_product(
    inputs: FixtureStatementBuildInputs<'_>,
) -> BuiltFixtureStatementProduct {
    let FixtureStatementBuildInputs {
        is_alt_d,
        verifier_form,
        credential_form,
        purpose,
        suite_id,
        param_digest,
        public_key,
        ciphertext,
        shared_t3_digest,
    } = inputs;
    let rec_pk_digest = [0x73_u8; BYTES64_IDENTIFIER_BYTES];
    let (recipient_pk_product, new_envelope_product) = if is_alt_d {
        let pk_prod =
            EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                form_descriptor: EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                view: EnvelopePublicKeyView::AlternativeDDualRecipient(AlternativeDPublicKeyView {
                    suite_id: suite_id.clone(),
                    matrix_seed_b: *public_key.matrix_seed_b(),
                    public_vector_t_b: public_key.public_vector_t_b().to_vec(),
                    pk1_g1: canonical_eip2537_g1(0x41),
                    pk2_g2: canonical_eip2537_g2(0x52),
                }),
            })
            .expect("AltD public key product valid");
        let env_prod = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
            form_descriptor: EnvelopeProductFormDescriptor::AlternativeDDualEntitlement,
            view: EnvelopeView::AlternativeDDualEntitlement(AlternativeDEnvelopeView {
                parameter_set_digest: param_digest.clone(),
                recipient_public_key_digest: rec_pk_digest,
                kem_ciphertext_ct_kem: ciphertext.kem_ciphertext_ct_kem().to_vec(),
                payload_stream_ct_pay: ciphertext.payload_stream_ct_pay().to_vec(),
                c1_g1: canonical_eip2537_g1(0x61),
                c2_g1: canonical_eip2537_g1(0x62),
                d1_g2: canonical_eip2537_g2(0x63),
                d2_g2: canonical_eip2537_g2(0x64),
            }),
        })
        .expect("AltD envelope product valid");
        (pk_prod, env_prod)
    } else {
        let pk_inner = MlweEnvelopePublicKeyView {
            suite_id: suite_id.clone(),
            matrix_seed_b: *public_key.matrix_seed_b(),
            public_vector_t_b: public_key.public_vector_t_b().to_vec(),
        };
        let env_inner = MlweCredentialEnvelopeView {
            parameter_set_digest: param_digest.clone(),
            recipient_public_key_digest: rec_pk_digest,
            kem_ciphertext_ct_kem: ciphertext.kem_ciphertext_ct_kem().to_vec(),
            payload_stream_ct_pay: ciphertext.payload_stream_ct_pay().to_vec(),
        };
        let (pk_form, pk_view, env_form, env_view) = if is_cat3_credential_form(credential_form) {
            (
                EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                EnvelopePublicKeyView::ModuleLweCat3Recipient(pk_inner),
                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                EnvelopeView::C12MpCat3AssetMlwe(env_inner),
            )
        } else {
            (
                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                EnvelopePublicKeyView::ModuleLweCat5Recipient(pk_inner),
                EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                EnvelopeView::C12MpCat5AssetMlwe(env_inner),
            )
        };
        (
            EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
                form_descriptor: pk_form,
                view: pk_view,
            })
            .expect("MLWE public key product valid"),
            EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
                form_descriptor: env_form,
                view: env_view,
            })
            .expect("MLWE envelope product valid"),
        )
    };

    let common = build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
        purpose: Some(purpose),
        suite_id: Some(suite_id),
        parameter_set_digest: Some(param_digest.clone()),
        ..DeliveryStatementCommonContextOverrides::default()
    });
    let statement_form =
        DeliveryStatementFormDescriptor::resolve(verifier_form, credential_form, purpose)
            .expect("admitted (verifier_form, credential_form, purpose) resolves statement form");
    let unchained_overrides = || UnchainedLnp22StatementViewOverrides {
        verifier_form: Some(verifier_form),
        common: Some(common.clone()),
        recipient_envelope_public_key: Some(recipient_pk_product.clone()),
        new_envelope: Some(new_envelope_product.clone()),
    };
    let alt_mint_overrides = || AlternativeDConjunctiveMintStatementViewOverrides {
        verifier_form: Some(verifier_form),
        common: Some(common.clone()),
        shared_t3_context_digest: Some(shared_t3_digest),
        recipient_envelope_public_key: Some(recipient_pk_product.clone()),
        new_envelope: Some(new_envelope_product.clone()),
    };
    let alt_transfer_overrides = || AlternativeDConjunctiveTransferStatementViewOverrides {
        verifier_form: Some(verifier_form),
        common: Some(common.clone()),
        shared_t3_context_digest: Some(shared_t3_digest),
        recipient_envelope_public_key: Some(recipient_pk_product.clone()),
        new_envelope: Some(new_envelope_product.clone()),
        ..AlternativeDConjunctiveTransferStatementViewOverrides::default()
    };

    let statement_view = match statement_form {
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset => {
            DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                build_unchained_lnp22_statement_view(unchained_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset => {
            DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(
                build_unchained_lnp22_statement_view(unchained_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(
                build_unchained_lnp22_statement_view(unchained_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(
                build_unchained_lnp22_statement_view(unchained_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_statement_view(alt_mint_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(
                build_alternative_d_conjunctive_mint_statement_view(alt_mint_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(
                build_alternative_d_conjunctive_transfer_statement_view(alt_transfer_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(
                build_alternative_d_conjunctive_transfer_statement_view(alt_transfer_overrides()),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(
                build_unchained_lnp22_statement_view(unchained_overrides()),
            )
        }
    };
    let statement_product =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(statement_form),
            view: Some(statement_view),
        });
    BuiltFixtureStatementProduct {
        statement_form,
        statement_product,
    }
}

pub(super) fn build_fixture_witness_and_wrap_coins_products(
    is_alt_d: bool,
    credential_form: CredentialForm,
    origin: WitnessOrigin,
    param_digest: ParameterSetDigest,
    planted: &PlantedC12Bundle,
    packed_coins: SecretWrapper,
) -> BuiltFixtureWitnessAndCoinsProducts {
    let ring_eng = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let gauss_eng = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
    let trap_eng = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
        ring_capability: ring_eng,
        gaussian_capability: gauss_eng,
    });
    let kem_eng = C12MpKemEngine::new(C12MpKemEngineConstructorParams {
        ring_capability: ring_eng,
        gaussian_capability: gauss_eng,
        trapdoor_capability: trap_eng,
    });

    let witness_product = match origin {
        WitnessOrigin::MintIssuance => {
            let e_rest = kem_eng
                .pack_mint_witness(
                    PackMintWitnessParams,
                    PackMintWitnessPayload {
                        mint_witness: &planted.mint_witness,
                    },
                )
                .expect("pack_mint_witness succeeds")
                .credential_e_rest;
            if is_alt_d {
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor: ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint,
                    view: ReissueWitnessView::AlternativeDDualEntitlementMint(
                        AlternativeDMintWitnessMaterialView {
                            parameter_set_digest: param_digest.clone(),
                            credential_e_rest: e_rest,
                            master_scalar_alpha: build_pairing_scalar_wrapper(0x11),
                            issuance_scalar_r: build_pairing_scalar_wrapper(0x22),
                        },
                    ),
                })
                .expect("AltD Mint ReissueWitnessProduct valid")
            } else {
                let inner = C12MpMintWitnessMaterialView {
                    parameter_set_digest: param_digest.clone(),
                    credential_e_rest: e_rest,
                };
                let (form_descriptor, view) = if is_cat3_credential_form(credential_form) {
                    (
                        ReissueWitnessFormDescriptor::C12MpCat3AssetMint,
                        ReissueWitnessView::C12MpCat3AssetMint(inner),
                    )
                } else {
                    (
                        ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                        ReissueWitnessView::C12MpCat5AssetMint(inner),
                    )
                };
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("Mint ReissueWitnessProduct valid")
            }
        }
        WitnessOrigin::TransferReissue => {
            let tw = kem_eng
                .pack_transfer_witness(
                    PackTransferWitnessParams,
                    PackTransferWitnessPayload {
                        transfer_witness: &planted.transfer_witness,
                    },
                )
                .expect("pack_transfer_witness succeeds");
            if is_alt_d {
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor:
                        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
                    view: ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                        AlternativeDTransferWitnessMaterialView {
                            parameter_set_digest: param_digest.clone(),
                            credential_e_rest: tw.credential_e_rest,
                            coset_perturbation_r: tw.coset_perturbation_r,
                            rerandomization_scalar_s: build_pairing_scalar_wrapper(0x33),
                        },
                    ),
                })
                .expect("AltD Transfer ReissueWitnessProduct valid")
            } else {
                let inner = C12MpTransferWitnessMaterialView {
                    parameter_set_digest: param_digest.clone(),
                    credential_e_rest: tw.credential_e_rest,
                    coset_perturbation_r: tw.coset_perturbation_r,
                };
                let (form_descriptor, view) = if is_cat3_credential_form(credential_form) {
                    (
                        ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer,
                        ReissueWitnessView::C12MpCat3AssetTransfer(inner),
                    )
                } else {
                    (
                        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                        ReissueWitnessView::C12MpCat5AssetTransfer(inner),
                    )
                };
                ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("Transfer ReissueWitnessProduct valid")
            }
        }
    };

    let wrap_coins_product = if is_alt_d {
        WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
            form_descriptor: WrapCoinsFormDescriptor::AlternativeDDualEntitlement,
            view: WrapCoinsView::AlternativeDDualEntitlement(AlternativeDWrapCoinsView {
                parameter_set_digest: param_digest,
                lattice_wrap_coins: packed_coins,
                coin_rho: build_pairing_scalar_wrapper(0x41),
                coin_sigma: build_pairing_scalar_wrapper(0x42),
            }),
        })
        .expect("AltD WrapCoinsProduct valid")
    } else {
        let inner = MlweWrapCoinsView {
            parameter_set_digest: param_digest,
            lattice_wrap_coins: packed_coins,
        };
        let (wc_form, wc_view) = if is_cat3_credential_form(credential_form) {
            (
                WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
                WrapCoinsView::C12MpCat3AssetMlwe(inner),
            )
        } else {
            (
                WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                WrapCoinsView::C12MpCat5AssetMlwe(inner),
            )
        };
        WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
            form_descriptor: wc_form,
            view: wc_view,
        })
        .expect("MLWE WrapCoinsProduct valid")
    };
    BuiltFixtureWitnessAndCoinsProducts {
        witness_product,
        wrap_coins_product,
    }
}
