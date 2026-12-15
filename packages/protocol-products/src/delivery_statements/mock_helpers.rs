//! Internal `test-support` helper builders for [`super::mock`] and [`super::mock_proptest`].

#![allow(clippy::expect_used)]

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, CredentialForm, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
    EntitlementIdView, EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides,
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexViewOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64EntitlementViewOverrides,
    ProtocolBytes64PrincipalViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_entitlement_id, build_evm_bytes20_principal_view,
    build_evm_uint256_entitlement_view, build_interval_index, build_interval_index_view,
    build_parameter_set_digest, build_parameter_set_digest_view, build_principal_id,
    build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
};
use crate::envelope_and_pop_forms::{
    AlternativeDEnvelopeViewOverrides, AlternativeDPublicKeyViewOverrides,
    ElGamalBls12_381EnvelopeViewOverrides, ElGamalBls12_381PublicKeyViewOverrides,
    ElGamalBn254EnvelopeViewOverrides, ElGamalBn254PublicKeyViewOverrides, EnvelopeProduct,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView, EnvelopeView,
    MIN_MLWE_ENVELOPE_CT_KEM_BYTES, MIN_MLWE_ENVELOPE_CT_PAY_BYTES,
    MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MLWE_MATRIX_SEED_B_BYTES, MlweCredentialEnvelopeViewOverrides,
    MlweEnvelopePublicKeyViewOverrides, build_alternative_d_envelope_view,
    build_alternative_d_public_key_view, build_elgamal_bls12_381_envelope_view,
    build_elgamal_bls12_381_public_key_view, build_elgamal_bn254_envelope_view,
    build_elgamal_bn254_public_key_view, build_envelope_product, build_envelope_public_key_product,
    build_mlwe_credential_envelope_view, build_mlwe_envelope_public_key_view,
};

use super::interface::DeliveryStatementFormDescriptor;
use super::interface_products::DeliveryStatementView;
use super::mock::{
    AlternativeDConjunctiveMintStatementViewOverrides,
    AlternativeDConjunctiveTransferStatementViewOverrides,
    ChainedSchnorrMintStatementViewOverrides, ChainedSchnorrTransferStatementViewOverrides,
    UnchainedLnp22StatementViewOverrides, build_alternative_d_conjunctive_mint_statement_view,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_chained_schnorr_mint_statement_view, build_chained_schnorr_transfer_statement_view,
    build_unchained_lnp22_statement_view,
};

pub(super) fn canonical_eip2537_g1(fill: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let mut out = [fill; BLS12_381_EIP2537_G1_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[..EIP2537_FP_ZERO_PAD_BYTES].fill(0);
    }
    out
}

pub(super) fn canonical_eip2537_g2(fill: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let mut out = [fill; BLS12_381_EIP2537_G2_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[..EIP2537_FP_ZERO_PAD_BYTES].fill(0);
    }
    out
}

pub(super) fn build_suite_id_with_byte(fill: u8) -> CompatibilitySuiteId {
    build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    })
}

pub(super) fn build_param_digest_with_byte(fill: u8) -> ParameterSetDigest {
    build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    })
}

pub(super) fn build_principal_for_form(form: PrincipalIdFormDescriptor, fill: u8) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([fill; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: Some(PrincipalIdView::ProtocolBytes64(
                    build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                        bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    }),
                )),
            })
        }
    }
}

pub(super) fn build_entitlement_for_form(
    form: EntitlementIdFormDescriptor,
    fill: u8,
) -> EntitlementId {
    match form {
        EntitlementIdFormDescriptor::EvmUint256 => {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
                view: Some(EntitlementIdView::EvmUint256(
                    build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                        bytes: Some([fill; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
                    }),
                )),
            })
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: Some(EntitlementIdView::ProtocolBytes64(
                    build_protocol_bytes64_entitlement_view(
                        ProtocolBytes64EntitlementViewOverrides {
                            bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                        },
                    ),
                )),
            })
        }
    }
}

pub(super) fn build_interval_with_value(interval: u64) -> IntervalIndex {
    build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(interval),
        })),
    })
}

pub(super) fn build_matching_public_key(
    pk_form: EnvelopePublicKeyFormDescriptor,
    suite_id: CompatibilitySuiteId,
    fill: u8,
) -> EnvelopePublicKeyProduct {
    let view = match pk_form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    matrix_seed_b: Some([fill; MLWE_MATRIX_SEED_B_BYTES]),
                    public_vector_t_b: Some(vec![fill; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES]),
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopePublicKeyView::ModuleLweCat3Recipient(build_mlwe_envelope_public_key_view(
                MlweEnvelopePublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    matrix_seed_b: Some([fill; MLWE_MATRIX_SEED_B_BYTES]),
                    public_vector_t_b: Some(vec![fill; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES]),
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                build_elgamal_bls12_381_public_key_view(ElGamalBls12_381PublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    pk1_g1: Some(canonical_eip2537_g1(fill)),
                    pk2_g2: Some(canonical_eip2537_g2(fill)),
                }),
            )
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(build_elgamal_bn254_public_key_view(
                ElGamalBn254PublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    pk1_g1: Some([fill; BN254_EIP196_G1_BYTES]),
                    pk2_g2: Some([fill; BN254_EIP197_G2_BYTES]),
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            EnvelopePublicKeyView::AlternativeDDualRecipient(build_alternative_d_public_key_view(
                AlternativeDPublicKeyViewOverrides {
                    suite_id: Some(suite_id),
                    matrix_seed_b: Some([fill; MLWE_MATRIX_SEED_B_BYTES]),
                    public_vector_t_b: Some(vec![fill; MIN_MLWE_PUBLIC_VECTOR_TB_BYTES]),
                    pk1_g1: Some(canonical_eip2537_g1(fill)),
                    pk2_g2: Some(canonical_eip2537_g2(fill)),
                },
            ))
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            return build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(pk_form),
                    view: None,
                },
            );
        }
    };
    build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
        form_descriptor: Some(pk_form),
        view: Some(view),
    })
}

pub(super) fn build_matching_envelope(
    env_form: EnvelopeProductFormDescriptor,
    parameter_set_digest: ParameterSetDigest,
    fill: u8,
) -> EnvelopeProduct {
    let view = match env_form {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => EnvelopeView::C12MpCat5AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                kem_ciphertext_ct_kem: Some(vec![fill; MIN_MLWE_ENVELOPE_CT_KEM_BYTES]),
                payload_stream_ct_pay: Some(vec![fill; MIN_MLWE_ENVELOPE_CT_PAY_BYTES]),
            }),
        ),
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => EnvelopeView::C12MpCat3AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                kem_ciphertext_ct_kem: Some(vec![fill; MIN_MLWE_ENVELOPE_CT_KEM_BYTES]),
                payload_stream_ct_pay: Some(vec![fill; MIN_MLWE_ENVELOPE_CT_PAY_BYTES]),
            }),
        ),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(build_elgamal_bls12_381_envelope_view(
                ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    parameter_set_digest: Some(parameter_set_digest),
                    recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    c1_g1: Some(canonical_eip2537_g1(fill)),
                    c2_g1: Some(canonical_eip2537_g1(fill.wrapping_add(1).max(1))),
                    d1_g2: Some(canonical_eip2537_g2(fill)),
                    d2_g2: Some(canonical_eip2537_g2(fill.wrapping_add(1).max(1))),
                },
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                    parameter_set_digest: Some(parameter_set_digest),
                    recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    c1_g1: Some(canonical_eip2537_g1(fill)),
                    c2_g1: Some(canonical_eip2537_g1(fill.wrapping_add(1).max(1))),
                    d1_g2: Some(canonical_eip2537_g2(fill)),
                    d2_g2: Some(canonical_eip2537_g2(fill.wrapping_add(1).max(1))),
                }),
            )
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
            EnvelopeView::BonehBoyenBn254AssetElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    parameter_set_digest: Some(parameter_set_digest),
                    recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    c1_g1: Some([fill; BN254_EIP196_G1_BYTES]),
                    c2_g1: Some([fill.wrapping_add(1).max(1); BN254_EIP196_G1_BYTES]),
                    d1_g2: Some([fill; BN254_EIP197_G2_BYTES]),
                    d2_g2: Some([fill.wrapping_add(1).max(1); BN254_EIP197_G2_BYTES]),
                },
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            EnvelopeView::BonehBoyenBn254EntitlementElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                    parameter_set_digest: Some(parameter_set_digest),
                    recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    c1_g1: Some([fill; BN254_EIP196_G1_BYTES]),
                    c2_g1: Some([fill.wrapping_add(1).max(1); BN254_EIP196_G1_BYTES]),
                    d1_g2: Some([fill; BN254_EIP197_G2_BYTES]),
                    d2_g2: Some([fill.wrapping_add(1).max(1); BN254_EIP197_G2_BYTES]),
                },
            ))
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
            EnvelopeView::AlternativeDDualEntitlement(build_alternative_d_envelope_view(
                AlternativeDEnvelopeViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    recipient_public_key_digest: Some([fill; BYTES64_IDENTIFIER_BYTES]),
                    kem_ciphertext_ct_kem: Some(vec![fill; MIN_MLWE_ENVELOPE_CT_KEM_BYTES]),
                    payload_stream_ct_pay: Some(vec![fill; MIN_MLWE_ENVELOPE_CT_PAY_BYTES]),
                    c1_g1: Some(canonical_eip2537_g1(fill)),
                    c2_g1: Some(canonical_eip2537_g1(fill.wrapping_add(1).max(1))),
                    d1_g2: Some(canonical_eip2537_g2(fill)),
                    d2_g2: Some(canonical_eip2537_g2(fill.wrapping_add(1).max(1))),
                },
            ))
        }
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            return build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(env_form),
                view: None,
            });
        }
    };
    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(env_form),
        view: Some(view),
    })
}

pub(super) fn default_statement_view_for_form(
    form: DeliveryStatementFormDescriptor,
) -> DeliveryStatementView {
    let vf = form.verifier_form();
    let cf = form.credential_form();
    match form {
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
            DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => {
            DeliveryStatementView::ChainedSchnorrBn254AssetMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => {
            DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
            DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(
                build_chained_schnorr_mint_statement_view(
                    ChainedSchnorrMintStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrMintStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
            DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(
                build_chained_schnorr_transfer_statement_view(
                    ChainedSchnorrTransferStatementViewOverrides {
                        verifier_form: Some(vf),
                        credential_form: Some(cf),
                        ..ChainedSchnorrTransferStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset => {
            DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(vf),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset => {
            DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(vf),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(vf),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )
        }
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => {
            DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(vf),
                    ..UnchainedLnp22StatementViewOverrides::default()
                }),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        verifier_form: Some(vf),
                        ..AlternativeDConjunctiveMintStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(
                build_alternative_d_conjunctive_transfer_statement_view(
                    AlternativeDConjunctiveTransferStatementViewOverrides {
                        verifier_form: Some(vf),
                        ..AlternativeDConjunctiveTransferStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(
                build_alternative_d_conjunctive_mint_statement_view(
                    AlternativeDConjunctiveMintStatementViewOverrides {
                        verifier_form: Some(vf),
                        ..AlternativeDConjunctiveMintStatementViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(
                build_alternative_d_conjunctive_transfer_statement_view(
                    AlternativeDConjunctiveTransferStatementViewOverrides {
                        verifier_form: Some(vf),
                        ..AlternativeDConjunctiveTransferStatementViewOverrides::default()
                    },
                ),
            )
        }
    }
}
