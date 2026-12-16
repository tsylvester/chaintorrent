//! Internal material-to-boundary-product encoders for [`super`] `test-support` builders and conformance runners.

#![allow(clippy::expect_used)]

use protocol_products::credential_forms::{
    AlternativeDCredentialMaterialViewOverrides,
    BonehBoyenBls12_381CredentialMaterialViewOverrides,
    BonehBoyenBn254CredentialMaterialViewOverrides, CredentialForm, CredentialProduct,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    CredentialProductReceiptParams, CredentialView, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_alternative_d_credential_material_view,
    build_boneh_boyen_bls12_381_credential_material_view,
    build_boneh_boyen_bn254_credential_material_view, build_credential_product,
    build_single_use_credential_product,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDDualPopStatementViewOverrides, AlternativeDEnvelopeViewOverrides,
    AlternativeDPublicKeyViewOverrides, AlternativeDSecretKeyViewOverrides,
    AlternativeDWrapCoinsViewOverrides, ElGamalBls12_381EnvelopeViewOverrides,
    ElGamalBls12_381PublicKeyViewOverrides, ElGamalBn254EnvelopeViewOverrides,
    ElGamalBn254PublicKeyViewOverrides, ElGamalRecipientSecretKeyViewOverrides,
    ElGamalWrapCoinsViewOverrides, EnvelopeAlgebraIdentifier, EnvelopeProduct,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides, EnvelopeSecretKeyView, EnvelopeView,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    PopStatementView, SchnorrBls12_381PopStatementViewOverrides,
    SchnorrBn254PopStatementViewOverrides, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView,
    build_alternative_d_dual_pop_statement_view, build_alternative_d_envelope_view,
    build_alternative_d_public_key_view, build_alternative_d_secret_key_view,
    build_alternative_d_wrap_coins_view, build_elgamal_bls12_381_envelope_view,
    build_elgamal_bls12_381_public_key_view, build_elgamal_bn254_envelope_view,
    build_elgamal_bn254_public_key_view, build_elgamal_recipient_secret_key_view,
    build_elgamal_wrap_coins_view, build_envelope_product, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product,
    build_schnorr_bls12_381_pop_statement_view, build_schnorr_bn254_pop_statement_view,
    build_wrap_coins_product,
};

use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalCredentialMaterial, ElGamalPublicKeyMaterial,
    ElGamalSecretKeyMaterial, ElGamalWrapCoinsMaterial, SchnorrPopProofMaterial,
};

pub(super) fn encode_public_key_product_from_material<G1, G2>(
    public_key: &ElGamalPublicKeyMaterial<G1, G2>,
) -> EnvelopePublicKeyProduct {
    let form_descriptor =
        EnvelopePublicKeyFormDescriptor::from_algebra(public_key.envelope_algebra);
    let view = match public_key.envelope_algebra {
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => {
            let pk1_g1 = <[u8; 128]>::try_from(public_key.pk1_g1_evm_bytes.as_slice())
                .expect("BLS12-381 G1 EvmPrecompile bytes are 128 bytes");
            let pk2_g2 = <[u8; 256]>::try_from(public_key.pk2_g2_evm_bytes.as_slice())
                .expect("BLS12-381 G2 EvmPrecompile bytes are 256 bytes");
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: None,
                    pk1_g1: Some(pk1_g1),
                    pk2_g2: Some(pk2_g2),
                }),
            )
        }
        EnvelopeAlgebraIdentifier::ElGamalBn254 => {
            let pk1_g1 = <[u8; 64]>::try_from(public_key.pk1_g1_evm_bytes.as_slice())
                .expect("BN254 G1 EvmPrecompile bytes are 64 bytes");
            let pk2_g2 = <[u8; 128]>::try_from(public_key.pk2_g2_evm_bytes.as_slice())
                .expect("BN254 G2 EvmPrecompile bytes are 128 bytes");
            EnvelopePublicKeyView::ElGamalBn254Recipient(build_elgamal_bn254_public_key_view(
                ElGamalBn254PublicKeyViewOverrides {
                    suite_id: None,
                    pk1_g1: Some(pk1_g1),
                    pk2_g2: Some(pk2_g2),
                },
            ))
        }
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            let pk1_g1 = <[u8; 128]>::try_from(public_key.pk1_g1_evm_bytes.as_slice())
                .expect("BLS12-381 G1 EvmPrecompile bytes are 128 bytes");
            let pk2_g2 = <[u8; 256]>::try_from(public_key.pk2_g2_evm_bytes.as_slice())
                .expect("BLS12-381 G2 EvmPrecompile bytes are 256 bytes");
            EnvelopePublicKeyView::AlternativeDDualRecipient(build_alternative_d_public_key_view(
                AlternativeDPublicKeyViewOverrides {
                    pk1_g1: Some(pk1_g1),
                    pk2_g2: Some(pk2_g2),
                    ..AlternativeDPublicKeyViewOverrides::default()
                },
            ))
        }
        EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ModuleLweCat3
        | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            return build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
        }
    };
    build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_secret_key_product_from_material<S: zeroize::Zeroize>(
    secret_key: &ElGamalSecretKeyMaterial<S>,
) -> EnvelopeSecretKeyProduct {
    let form_descriptor =
        EnvelopeSecretKeyFormDescriptor::from_algebra(secret_key.envelope_algebra);
    let view = match secret_key.envelope_algebra {
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    suite_id: None,
                    scalar_x: Some(secret_key.scalar_x_secret.clone()),
                    scalar_y: Some(secret_key.scalar_y_secret.clone()),
                }),
            )
        }
        EnvelopeAlgebraIdentifier::ElGamalBn254 => EnvelopeSecretKeyView::ElGamalBn254Recipient(
            build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                suite_id: None,
                scalar_x: Some(secret_key.scalar_x_secret.clone()),
                scalar_y: Some(secret_key.scalar_y_secret.clone()),
            }),
        ),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            EnvelopeSecretKeyView::AlternativeDDualRecipient(build_alternative_d_secret_key_view(
                AlternativeDSecretKeyViewOverrides {
                    scalar_x: Some(secret_key.scalar_x_secret.clone()),
                    scalar_y: Some(secret_key.scalar_y_secret.clone()),
                    ..AlternativeDSecretKeyViewOverrides::default()
                },
            ))
        }
        EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ModuleLweCat3
        | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            return build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
        }
    };
    build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_pop_statement_product_from_material<G1, G2, S>(
    pop_proof: &SchnorrPopProofMaterial<G1, G2, S>,
) -> PopStatementProduct {
    let form_descriptor = PopStatementFormDescriptor::from_algebra(pop_proof.envelope_algebra);
    let view = match pop_proof.envelope_algebra {
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => {
            let r1 = <[u8; 128]>::try_from(pop_proof.commitment_r1_g1_evm_bytes.as_slice())
                .expect("BLS12-381 R1 EvmPrecompile bytes are 128 bytes");
            let r2 = <[u8; 256]>::try_from(pop_proof.commitment_r2_g2_evm_bytes.as_slice())
                .expect("BLS12-381 R2 EvmPrecompile bytes are 256 bytes");
            PopStatementView::SchnorrBls12_381Pop(build_schnorr_bls12_381_pop_statement_view(
                SchnorrBls12_381PopStatementViewOverrides {
                    public_key_digest: Some(pop_proof.public_key_digest),
                    commitment_r1_g1: Some(r1),
                    response_s1: Some(pop_proof.response_s1_be_bytes),
                    commitment_r2_g2: Some(r2),
                    response_s2: Some(pop_proof.response_s2_be_bytes),
                    ..SchnorrBls12_381PopStatementViewOverrides::default()
                },
            ))
        }
        EnvelopeAlgebraIdentifier::ElGamalBn254 => {
            let r1 = <[u8; 64]>::try_from(pop_proof.commitment_r1_g1_evm_bytes.as_slice())
                .expect("BN254 R1 EvmPrecompile bytes are 64 bytes");
            let r2 = <[u8; 128]>::try_from(pop_proof.commitment_r2_g2_evm_bytes.as_slice())
                .expect("BN254 R2 EvmPrecompile bytes are 128 bytes");
            PopStatementView::SchnorrBn254Pop(build_schnorr_bn254_pop_statement_view(
                SchnorrBn254PopStatementViewOverrides {
                    public_key_digest: Some(pop_proof.public_key_digest),
                    commitment_r1_g1: Some(r1),
                    response_s1: Some(pop_proof.response_s1_be_bytes),
                    commitment_r2_g2: Some(r2),
                    response_s2: Some(pop_proof.response_s2_be_bytes),
                    ..SchnorrBn254PopStatementViewOverrides::default()
                },
            ))
        }
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            let r1 = <[u8; 128]>::try_from(pop_proof.commitment_r1_g1_evm_bytes.as_slice())
                .expect("BLS12-381 R1 EvmPrecompile bytes are 128 bytes");
            let r2 = <[u8; 256]>::try_from(pop_proof.commitment_r2_g2_evm_bytes.as_slice())
                .expect("BLS12-381 R2 EvmPrecompile bytes are 256 bytes");
            PopStatementView::AlternativeDDualPop(build_alternative_d_dual_pop_statement_view(
                AlternativeDDualPopStatementViewOverrides {
                    public_key_digest: Some(pop_proof.public_key_digest),
                    commitment_r1_g1: Some(r1),
                    response_s1: Some(pop_proof.response_s1_be_bytes),
                    commitment_r2_g2: Some(r2),
                    response_s2: Some(pop_proof.response_s2_be_bytes),
                    ..AlternativeDDualPopStatementViewOverrides::default()
                },
            ))
        }
        EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ModuleLweCat3
        | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => {
            return build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

fn build_credential_view_from_material<G1, G2>(
    credential: &ElGamalCredentialMaterial<G1, G2>,
) -> CredentialView {
    match credential.credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => CredentialView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_bls12_381_credential_material_view(
                BonehBoyenBls12_381CredentialMaterialViewOverrides {
                    parameter_set_digest: None,
                    point_a_g1: Some(credential.point_a_g1_secret.clone()),
                    point_b_g2: Some(credential.point_b_g2_secret.clone()),
                },
            ),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CredentialView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_credential_material_view(
                    BonehBoyenBls12_381CredentialMaterialViewOverrides {
                        parameter_set_digest: None,
                        point_a_g1: Some(credential.point_a_g1_secret.clone()),
                        point_b_g2: Some(credential.point_b_g2_secret.clone()),
                    },
                ),
            )
        }
        CredentialForm::BonehBoyenBn254Asset => {
            CredentialView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_credential_material_view(
                BonehBoyenBn254CredentialMaterialViewOverrides {
                    parameter_set_digest: None,
                    point_a_g1: Some(credential.point_a_g1_secret.clone()),
                    point_b_g2: Some(credential.point_b_g2_secret.clone()),
                },
            ))
        }
        CredentialForm::BonehBoyenBn254Entitlement => CredentialView::BonehBoyenBn254Entitlement(
            build_boneh_boyen_bn254_credential_material_view(
                BonehBoyenBn254CredentialMaterialViewOverrides {
                    parameter_set_digest: None,
                    point_a_g1: Some(credential.point_a_g1_secret.clone()),
                    point_b_g2: Some(credential.point_b_g2_secret.clone()),
                },
            ),
        ),
        CredentialForm::AlternativeDDualEntitlement => CredentialView::AlternativeDDualEntitlement(
            build_alternative_d_credential_material_view(
                AlternativeDCredentialMaterialViewOverrides {
                    point_a_g1: Some(credential.point_a_g1_secret.clone()),
                    point_b_g2: Some(credential.point_b_g2_secret.clone()),
                    ..AlternativeDCredentialMaterialViewOverrides::default()
                },
            ),
        ),
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            let form_descriptor =
                CredentialProductFormDescriptor::from_credential_form(credential.credential_form);
            build_credential_product(CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            })
            .decode_receipt(CredentialProductReceiptParams {
                accepted_form: form_descriptor,
            })
            .expect("default C12-MP credential product decodes")
        }
    }
}

pub(super) fn encode_credential_product_from_material<G1, G2>(
    credential: &ElGamalCredentialMaterial<G1, G2>,
) -> CredentialProduct {
    let form_descriptor =
        CredentialProductFormDescriptor::from_credential_form(credential.credential_form);
    let view = build_credential_view_from_material(credential);
    build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_single_use_credential_product_from_material<G1, G2>(
    credential: &ElGamalCredentialMaterial<G1, G2>,
) -> SingleUseCredentialProduct {
    let form_descriptor =
        CredentialProductFormDescriptor::from_credential_form(credential.credential_form);
    let view = build_credential_view_from_material(credential);
    build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_envelope_product_from_material<G1, G2>(
    ciphertext: &ElGamalCiphertextMaterial<G1, G2>,
) -> EnvelopeProduct {
    let form_descriptor =
        EnvelopeProductFormDescriptor::from_credential_form(ciphertext.credential_form);
    let view = match ciphertext.credential_form {
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement => {
            let c1 = <[u8; 128]>::try_from(ciphertext.c1_g1_evm_bytes.as_slice())
                .expect("BLS12-381 C1 EvmPrecompile bytes are 128 bytes");
            let c2 = <[u8; 128]>::try_from(ciphertext.c2_g1_evm_bytes.as_slice())
                .expect("BLS12-381 C2 EvmPrecompile bytes are 128 bytes");
            let d1 = <[u8; 256]>::try_from(ciphertext.d1_g2_evm_bytes.as_slice())
                .expect("BLS12-381 D1 EvmPrecompile bytes are 256 bytes");
            let d2 = <[u8; 256]>::try_from(ciphertext.d2_g2_evm_bytes.as_slice())
                .expect("BLS12-381 D2 EvmPrecompile bytes are 256 bytes");
            let inner =
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(ciphertext.credential_form),
                    c1_g1: Some(c1),
                    c2_g1: Some(c2),
                    d1_g2: Some(d1),
                    d2_g2: Some(d2),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                });
            if ciphertext.credential_form == CredentialForm::BonehBoyenBls12_381Asset {
                EnvelopeView::BonehBoyenBls12_381AssetElGamal(inner)
            } else {
                EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(inner)
            }
        }
        CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
            let c1 = <[u8; 64]>::try_from(ciphertext.c1_g1_evm_bytes.as_slice())
                .expect("BN254 C1 EvmPrecompile bytes are 64 bytes");
            let c2 = <[u8; 64]>::try_from(ciphertext.c2_g1_evm_bytes.as_slice())
                .expect("BN254 C2 EvmPrecompile bytes are 64 bytes");
            let d1 = <[u8; 128]>::try_from(ciphertext.d1_g2_evm_bytes.as_slice())
                .expect("BN254 D1 EvmPrecompile bytes are 128 bytes");
            let d2 = <[u8; 128]>::try_from(ciphertext.d2_g2_evm_bytes.as_slice())
                .expect("BN254 D2 EvmPrecompile bytes are 128 bytes");
            let inner = build_elgamal_bn254_envelope_view(ElGamalBn254EnvelopeViewOverrides {
                credential_form: Some(ciphertext.credential_form),
                c1_g1: Some(c1),
                c2_g1: Some(c2),
                d1_g2: Some(d1),
                d2_g2: Some(d2),
                ..ElGamalBn254EnvelopeViewOverrides::default()
            });
            if ciphertext.credential_form == CredentialForm::BonehBoyenBn254Asset {
                EnvelopeView::BonehBoyenBn254AssetElGamal(inner)
            } else {
                EnvelopeView::BonehBoyenBn254EntitlementElGamal(inner)
            }
        }
        CredentialForm::AlternativeDDualEntitlement => {
            let c1 = <[u8; 128]>::try_from(ciphertext.c1_g1_evm_bytes.as_slice())
                .expect("BLS12-381 C1 EvmPrecompile bytes are 128 bytes");
            let c2 = <[u8; 128]>::try_from(ciphertext.c2_g1_evm_bytes.as_slice())
                .expect("BLS12-381 C2 EvmPrecompile bytes are 128 bytes");
            let d1 = <[u8; 256]>::try_from(ciphertext.d1_g2_evm_bytes.as_slice())
                .expect("BLS12-381 D1 EvmPrecompile bytes are 256 bytes");
            let d2 = <[u8; 256]>::try_from(ciphertext.d2_g2_evm_bytes.as_slice())
                .expect("BLS12-381 D2 EvmPrecompile bytes are 256 bytes");
            EnvelopeView::AlternativeDDualEntitlement(build_alternative_d_envelope_view(
                AlternativeDEnvelopeViewOverrides {
                    c1_g1: Some(c1),
                    c2_g1: Some(c2),
                    d1_g2: Some(d1),
                    d2_g2: Some(d2),
                    ..AlternativeDEnvelopeViewOverrides::default()
                },
            ))
        }
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            return build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_wrap_coins_product_from_material<S: zeroize::Zeroize>(
    wrap_coins: &ElGamalWrapCoinsMaterial<S>,
) -> WrapCoinsProduct {
    let envelope_form =
        EnvelopeProductFormDescriptor::from_credential_form(wrap_coins.credential_form);
    let form_descriptor = WrapCoinsFormDescriptor::from_envelope_form(envelope_form);
    let view = match wrap_coins.credential_form {
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement => {
            let inner = build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                credential_form: Some(wrap_coins.credential_form),
                parameter_set_digest: None,
                coin_rho: Some(wrap_coins.coin_rho_secret.clone()),
                coin_sigma: Some(wrap_coins.coin_sigma_secret.clone()),
            });
            match wrap_coins.credential_form {
                CredentialForm::BonehBoyenBls12_381Asset => {
                    WrapCoinsView::BonehBoyenBls12_381AssetElGamal(inner)
                }
                CredentialForm::BonehBoyenBls12_381Entitlement => {
                    WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(inner)
                }
                CredentialForm::BonehBoyenBn254Asset => {
                    WrapCoinsView::BonehBoyenBn254AssetElGamal(inner)
                }
                CredentialForm::BonehBoyenBn254Entitlement => {
                    WrapCoinsView::BonehBoyenBn254EntitlementElGamal(inner)
                }
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::AlternativeDDualEntitlement => {
                    return build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        view: None,
                    });
                }
            }
        }
        CredentialForm::AlternativeDDualEntitlement => WrapCoinsView::AlternativeDDualEntitlement(
            build_alternative_d_wrap_coins_view(AlternativeDWrapCoinsViewOverrides {
                coin_rho: Some(wrap_coins.coin_rho_secret.clone()),
                coin_sigma: Some(wrap_coins.coin_sigma_secret.clone()),
                ..AlternativeDWrapCoinsViewOverrides::default()
            }),
        ),
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            return build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: None,
            });
        }
    };
    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}
