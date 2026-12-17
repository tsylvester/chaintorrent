//! Internal public-key, secret-key, envelope, reissue-witness, and wrap-coin boundary-product encoding helpers for `schnorr_prover` `test-support` fixture builders and conformance runners.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::credential_forms::{
    AlternativeDMintWitnessMaterialViewOverrides, AlternativeDTransferWitnessMaterialViewOverrides,
    BonehBoyenMintWitnessMaterialViewOverrides, BonehBoyenTransferWitnessMaterialViewOverrides,
    CredentialForm, ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, ReissueWitnessView, WitnessOrigin,
    build_alternative_d_mint_witness_material_view,
    build_alternative_d_transfer_witness_material_view,
    build_boneh_boyen_mint_witness_material_view, build_boneh_boyen_transfer_witness_material_view,
    build_reissue_witness_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDEnvelopeViewOverrides, AlternativeDPublicKeyViewOverrides,
    AlternativeDSecretKeyViewOverrides, AlternativeDWrapCoinsViewOverrides,
    ElGamalBls12_381EnvelopeViewOverrides, ElGamalBls12_381PublicKeyViewOverrides,
    ElGamalBn254EnvelopeViewOverrides, ElGamalBn254PublicKeyViewOverrides,
    ElGamalRecipientSecretKeyViewOverrides, ElGamalWrapCoinsViewOverrides,
    EnvelopeAlgebraIdentifier, EnvelopeProduct, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides, EnvelopeSecretKeyView, EnvelopeView,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    WrapCoinsView, build_alternative_d_envelope_view, build_alternative_d_public_key_view,
    build_alternative_d_secret_key_view, build_alternative_d_wrap_coins_view,
    build_elgamal_bls12_381_envelope_view, build_elgamal_bls12_381_public_key_view,
    build_elgamal_bn254_envelope_view, build_elgamal_bn254_public_key_view,
    build_elgamal_recipient_secret_key_view, build_elgamal_wrap_coins_view, build_envelope_product,
    build_envelope_public_key_product, build_envelope_secret_key_product, build_wrap_coins_product,
};

use crate::elgamal_envelope::{ElGamalPublicKeyMaterial, ElGamalSecretKeyMaterial};

pub(super) use super::mock_statement_proof_helpers::{
    encode_mint_proof_product_from_material, encode_mint_statement_product_from_context,
    encode_transfer_proof_product_from_material, encode_transfer_statement_product_from_context,
};

pub(super) fn make_suite_id(bytes: [u8; BYTES64_IDENTIFIER_BYTES]) -> CompatibilitySuiteId {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .expect("non-zero suite_id_bytes")
}

pub(super) fn make_param_digest(bytes: [u8; BYTES64_IDENTIFIER_BYTES]) -> ParameterSetDigest {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .expect("non-zero parameter_set_digest_bytes")
}

pub(super) fn encode_public_key_product_for_suite<G1, G2>(
    suite_id_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    public_key: &ElGamalPublicKeyMaterial<G1, G2>,
) -> EnvelopePublicKeyProduct {
    let suite_id = make_suite_id(suite_id_bytes);
    let form_descriptor =
        EnvelopePublicKeyFormDescriptor::from_algebra(public_key.envelope_algebra);
    let view = match public_key.envelope_algebra {
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    pk1_g1: Some(
                        <[u8; 128]>::try_from(public_key.pk1_g1_evm_bytes.as_slice())
                            .expect("128B G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 256]>::try_from(public_key.pk2_g2_evm_bytes.as_slice())
                            .expect("256B G2"),
                    ),
                }),
            )
        }
        EnvelopeAlgebraIdentifier::ElGamalBn254 => EnvelopePublicKeyView::ElGamalBn254Recipient(
            build_elgamal_bn254_public_key_view(ElGamalBn254PublicKeyViewOverrides {
                suite_id: Some(suite_id),
                pk1_g1: Some(
                    <[u8; 64]>::try_from(public_key.pk1_g1_evm_bytes.as_slice()).expect("64B G1"),
                ),
                pk2_g2: Some(
                    <[u8; 128]>::try_from(public_key.pk2_g2_evm_bytes.as_slice()).expect("128B G2"),
                ),
            }),
        ),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            EnvelopePublicKeyView::AlternativeDDualRecipient(build_alternative_d_public_key_view(
                AlternativeDPublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    pk1_g1: Some(
                        <[u8; 128]>::try_from(public_key.pk1_g1_evm_bytes.as_slice())
                            .expect("128B G1"),
                    ),
                    pk2_g2: Some(
                        <[u8; 256]>::try_from(public_key.pk2_g2_evm_bytes.as_slice())
                            .expect("256B G2"),
                    ),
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

pub(super) fn encode_secret_key_product_for_suite<S: zeroize::Zeroize>(
    suite_id_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    secret_key: &ElGamalSecretKeyMaterial<S>,
) -> EnvelopeSecretKeyProduct {
    let suite_id = make_suite_id(suite_id_bytes);
    let form_descriptor =
        EnvelopeSecretKeyFormDescriptor::from_algebra(secret_key.envelope_algebra);
    let view = match secret_key.envelope_algebra {
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                    suite_id: Some(suite_id),
                    scalar_x: Some(secret_key.scalar_x_secret.clone()),
                    scalar_y: Some(secret_key.scalar_y_secret.clone()),
                }),
            )
        }
        EnvelopeAlgebraIdentifier::ElGamalBn254 => EnvelopeSecretKeyView::ElGamalBn254Recipient(
            build_elgamal_recipient_secret_key_view(ElGamalRecipientSecretKeyViewOverrides {
                suite_id: Some(suite_id),
                scalar_x: Some(secret_key.scalar_x_secret.clone()),
                scalar_y: Some(secret_key.scalar_y_secret.clone()),
            }),
        ),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            EnvelopeSecretKeyView::AlternativeDDualRecipient(build_alternative_d_secret_key_view(
                AlternativeDSecretKeyViewOverrides {
                    suite_id: Some(suite_id),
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

pub(super) fn encode_envelope_product_from_evm_slices(
    credential_form: CredentialForm,
    param_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    recipient_pk_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    c1_b: &[u8],
    c2_b: &[u8],
    d1_b: &[u8],
    d2_b: &[u8],
) -> EnvelopeProduct {
    let param_digest = make_param_digest(param_digest_bytes);
    let form_descriptor = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => EnvelopeView::BonehBoyenBls12_381AssetElGamal(
            build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                credential_form: Some(credential_form),
                parameter_set_digest: Some(param_digest),
                recipient_public_key_digest: Some(recipient_pk_digest),
                c1_g1: Some(<[u8; 128]>::try_from(c1_b).expect("128B G1")),
                c2_g1: Some(<[u8; 128]>::try_from(c2_b).expect("128B G1")),
                d1_g2: Some(<[u8; 256]>::try_from(d1_b).expect("256B G2")),
                d2_g2: Some(<[u8; 256]>::try_from(d2_b).expect("256B G2")),
            }),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(credential_form),
                    parameter_set_digest: Some(param_digest),
                    recipient_public_key_digest: Some(recipient_pk_digest),
                    c1_g1: Some(<[u8; 128]>::try_from(c1_b).expect("128B G1")),
                    c2_g1: Some(<[u8; 128]>::try_from(c2_b).expect("128B G1")),
                    d1_g2: Some(<[u8; 256]>::try_from(d1_b).expect("256B G2")),
                    d2_g2: Some(<[u8; 256]>::try_from(d2_b).expect("256B G2")),
                }),
            )
        }
        CredentialForm::BonehBoyenBn254Asset => EnvelopeView::BonehBoyenBn254AssetElGamal(
            build_elgamal_bn254_envelope_view(ElGamalBn254EnvelopeViewOverrides {
                credential_form: Some(credential_form),
                parameter_set_digest: Some(param_digest),
                recipient_public_key_digest: Some(recipient_pk_digest),
                c1_g1: Some(<[u8; 64]>::try_from(c1_b).expect("64B G1")),
                c2_g1: Some(<[u8; 64]>::try_from(c2_b).expect("64B G1")),
                d1_g2: Some(<[u8; 128]>::try_from(d1_b).expect("128B G2")),
                d2_g2: Some(<[u8; 128]>::try_from(d2_b).expect("128B G2")),
            }),
        ),
        CredentialForm::BonehBoyenBn254Entitlement => {
            EnvelopeView::BonehBoyenBn254EntitlementElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    credential_form: Some(credential_form),
                    parameter_set_digest: Some(param_digest),
                    recipient_public_key_digest: Some(recipient_pk_digest),
                    c1_g1: Some(<[u8; 64]>::try_from(c1_b).expect("64B G1")),
                    c2_g1: Some(<[u8; 64]>::try_from(c2_b).expect("64B G1")),
                    d1_g2: Some(<[u8; 128]>::try_from(d1_b).expect("128B G2")),
                    d2_g2: Some(<[u8; 128]>::try_from(d2_b).expect("128B G2")),
                },
            ))
        }
        CredentialForm::AlternativeDDualEntitlement => EnvelopeView::AlternativeDDualEntitlement(
            build_alternative_d_envelope_view(AlternativeDEnvelopeViewOverrides {
                parameter_set_digest: Some(param_digest),
                recipient_public_key_digest: Some(recipient_pk_digest),
                c1_g1: Some(<[u8; 128]>::try_from(c1_b).expect("128B G1")),
                c2_g1: Some(<[u8; 128]>::try_from(c2_b).expect("128B G1")),
                d1_g2: Some(<[u8; 256]>::try_from(d1_b).expect("256B G2")),
                d2_g2: Some(<[u8; 256]>::try_from(d2_b).expect("256B G2")),
                ..AlternativeDEnvelopeViewOverrides::default()
            }),
        ),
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

pub(super) fn encode_mint_witness_product(
    credential_form: CredentialForm,
    param_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    alpha_secret: SecretWrapper,
    r_secret: SecretWrapper,
) -> ReissueWitnessProduct {
    let param_digest = make_param_digest(param_digest_bytes);
    let form_descriptor =
        ReissueWitnessFormDescriptor::resolve(credential_form, WitnessOrigin::MintIssuance);
    let bb_view = || {
        build_boneh_boyen_mint_witness_material_view(BonehBoyenMintWitnessMaterialViewOverrides {
            parameter_set_digest: Some(param_digest.clone()),
            master_scalar_alpha: Some(alpha_secret.clone()),
            issuance_scalar_r: Some(r_secret.clone()),
        })
    };
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(bb_view())
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(bb_view())
        }
        CredentialForm::BonehBoyenBn254Asset => {
            ReissueWitnessView::BonehBoyenBn254AssetMint(bb_view())
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            ReissueWitnessView::BonehBoyenBn254EntitlementMint(bb_view())
        }
        CredentialForm::AlternativeDDualEntitlement => {
            ReissueWitnessView::AlternativeDDualEntitlementMint(
                build_alternative_d_mint_witness_material_view(
                    AlternativeDMintWitnessMaterialViewOverrides {
                        parameter_set_digest: Some(param_digest),
                        master_scalar_alpha: Some(alpha_secret),
                        issuance_scalar_r: Some(r_secret),
                        ..AlternativeDMintWitnessMaterialViewOverrides::default()
                    },
                ),
            )
        }
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            return build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
        }
    };
    build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_transfer_witness_product(
    credential_form: CredentialForm,
    param_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    s_secret: SecretWrapper,
) -> ReissueWitnessProduct {
    let param_digest = make_param_digest(param_digest_bytes);
    let form_descriptor =
        ReissueWitnessFormDescriptor::resolve(credential_form, WitnessOrigin::TransferReissue);
    let bb_view = || {
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides {
                parameter_set_digest: Some(param_digest.clone()),
                rerandomization_scalar_s: Some(s_secret.clone()),
            },
        )
    };
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(bb_view())
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(bb_view())
        }
        CredentialForm::BonehBoyenBn254Asset => {
            ReissueWitnessView::BonehBoyenBn254AssetTransfer(bb_view())
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(bb_view())
        }
        CredentialForm::AlternativeDDualEntitlement => {
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                build_alternative_d_transfer_witness_material_view(
                    AlternativeDTransferWitnessMaterialViewOverrides {
                        parameter_set_digest: Some(param_digest),
                        rerandomization_scalar_s: Some(s_secret),
                        ..AlternativeDTransferWitnessMaterialViewOverrides::default()
                    },
                ),
            )
        }
        CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset => {
            return build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(form_descriptor),
                    view: None,
                },
            );
        }
    };
    build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: Some(view),
    })
}

pub(super) fn encode_wrap_coins_product(
    credential_form: CredentialForm,
    param_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    rho_secret: SecretWrapper,
    sigma_secret: SecretWrapper,
) -> WrapCoinsProduct {
    let param_digest = make_param_digest(param_digest_bytes);
    let env_form = EnvelopeProductFormDescriptor::from_credential_form(credential_form);
    let form_descriptor = WrapCoinsFormDescriptor::from_envelope_form(env_form);
    let eg_view = || {
        build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
            credential_form: Some(credential_form),
            parameter_set_digest: Some(param_digest.clone()),
            coin_rho: Some(rho_secret.clone()),
            coin_sigma: Some(sigma_secret.clone()),
        })
    };
    let view = match credential_form {
        CredentialForm::BonehBoyenBls12_381Asset => {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(eg_view())
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(eg_view())
        }
        CredentialForm::BonehBoyenBn254Asset => {
            WrapCoinsView::BonehBoyenBn254AssetElGamal(eg_view())
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            WrapCoinsView::BonehBoyenBn254EntitlementElGamal(eg_view())
        }
        CredentialForm::AlternativeDDualEntitlement => WrapCoinsView::AlternativeDDualEntitlement(
            build_alternative_d_wrap_coins_view(AlternativeDWrapCoinsViewOverrides {
                parameter_set_digest: Some(param_digest),
                coin_rho: Some(rho_secret),
                coin_sigma: Some(sigma_secret),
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
