//! Unit tests covering [`EscrowKemAndDeliveryInput`] boundary validation, form projection, and move destructuring in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, build_wrapped_piece_group_key_product,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor,
    IdentityScope, ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProductConstructorParamsOverrides, WitnessOrigin,
    build_credential_product, build_parameter_set_product, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    build_envelope_product,
};
use protocol_products::piece_geometry::CounterLayout;

use crate::error::FirstFinderStageErrorValidationError;

use super::{
    EscrowKemAndDeliveryInput, EscrowKemAndDeliveryInputConstructorParamsOverrides,
    FirstFinderStagePortValidationError, MAX_BOOTSTRAP_SIDECAR_ENTRIES,
    build_escrow_kem_and_delivery_input_constructor_params,
};

/// Covers: FF-04, FF-06, FF-07, CR-05, BRANCH-ESCROW-KEM-NON-ASSET-SCOPE, BRANCH-ESCROW-KEM-CREDENTIAL-FORM-MISMATCH, BRANCH-ESCROW-KEM-NON-MINT-WITNESS, BRANCH-ESCROW-KEM-INVALID-SIDECAR-COLLECTIONS
/// Contract: EscrowKemAndDeliveryInput::try_new refuses entitlement-scoped parameter sets, mismatched credential forms, transfer witnesses, and empty, arity-mismatched, suite-mismatched, layout-mismatched, or incompatible sidecar collections.
/// Arrange: targeted invalid EscrowKemAndDeliveryInputConstructorParams covering each refusal condition.
/// Act: invoke EscrowKemAndDeliveryInput::try_new on each invalid configuration.
/// Assert: every call fails closed with its exact typed FirstFinderStagePortValidationError variant.
#[test]
fn escrow_kem_refuses_scope_form_witness_and_sidecar_defects() {
    // Arrange
    let non_asset = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            parameter_set: Some(build_parameter_set_product(
                ParameterSetProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let credential_mismatch = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            self_grant_credential: Some(build_credential_product(
                CredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let transfer_witness = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            mint_reissue_witness: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let empty_enc_keys = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            encapsulated_keys: Some(Vec::new()),
            ..Default::default()
        },
    );
    let empty_capsules = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            capsules: Some(Vec::new()),
            ..Default::default()
        },
    );
    let arity_mismatch = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            wrapped_piece_group_keys: Some(vec![
                build_wrapped_piece_group_key_product(
                    WrappedPieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                        ),
                        ..Default::default()
                    },
                ),
                build_wrapped_piece_group_key_product(
                    WrappedPieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        },
    );
    let suite_disagreement = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            wrapped_piece_group_keys: Some(vec![build_wrapped_piece_group_key_product(
                WrappedPieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
                    ),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );
    let layout_disagreement = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            capsules: Some(vec![
                protocol_products::capsule_and_key_forms::build_capsule_product(
                    protocol_products::capsule_and_key_forms::CapsuleProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::CapsuleFormDescriptor::C12MpCat5Asset,
                        ),
                        ..Default::default()
                    },
                ),
                protocol_products::capsule_and_key_forms::build_capsule_product(
                    protocol_products::capsule_and_key_forms::CapsuleProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::CapsuleFormDescriptor::C12MpCat5Asset,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            encapsulated_keys: Some(vec![
                protocol_products::capsule_and_key_forms::build_single_use_encapsulated_key_product(
                    protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                        ),
                        ..Default::default()
                    },
                ),
                protocol_products::capsule_and_key_forms::build_single_use_encapsulated_key_product(
                    protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            sidecar_entries: Some(vec![
                protocol_products::capsule_and_key_forms::build_sidecar_entry_product(
                    protocol_products::capsule_and_key_forms::SidecarEntryProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        ),
                        ..Default::default()
                    },
                ),
                protocol_products::capsule_and_key_forms::build_sidecar_entry_product(
                    protocol_products::capsule_and_key_forms::SidecarEntryProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            wrapped_piece_group_keys: Some(vec![
                build_wrapped_piece_group_key_product(
                    WrappedPieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                        ),
                        ..Default::default()
                    },
                ),
                build_wrapped_piece_group_key_product(
                    WrappedPieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            ..Default::default()
        },
    );

    // Act & Assert
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(non_asset),
        Err(
            FirstFinderStagePortValidationError::NonAssetEscrowParameterSet {
                actual_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(credential_mismatch),
        Err(
            FirstFinderStagePortValidationError::EscrowCredentialFormDisagreement {
                expected_form: CredentialForm::C12MpCat5Asset,
                actual_form: CredentialForm::C12MpCat3Asset,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(transfer_witness),
        Err(FirstFinderStagePortValidationError::NonMintReissueWitness {
            actual_origin: WitnessOrigin::TransferReissue,
        })
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(empty_enc_keys),
        Err(FirstFinderStagePortValidationError::ErrorValidation(
            Box::new(FirstFinderStageErrorValidationError::EmptyRecoveredEncapsulatedKeys)
        ))
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(empty_capsules),
        Err(
            FirstFinderStagePortValidationError::SidecarCollectionOutOfBounds {
                actual_count: 0,
                max_count: MAX_BOOTSTRAP_SIDECAR_ENTRIES,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(arity_mismatch),
        Err(
            FirstFinderStagePortValidationError::SidecarCollectionArityDisagreement {
                capsule_count: 1,
                encapsulated_key_count: 1,
                wrapped_key_count: 2,
                sidecar_entry_count: 1,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(suite_disagreement),
        Err(
            FirstFinderStagePortValidationError::SidecarWrapSuiteDisagreement {
                expected_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                actual_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(layout_disagreement),
        Err(
            FirstFinderStagePortValidationError::WrappedPieceGroupKeyCounterLayoutDisagreement {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            }
        )
    );
} // escrow_kem_refuses_scope_form_witness_and_sidecar_defects

/// Covers: FF-04, FF-06, FF-07, CR-05, BRANCH-ESCROW-KEM-INCOMPATIBLE-SELF-GRANT-DELIVERY, BRANCH-ESCROW-KEM-NON-GENESIS-INTERVAL, BRANCH-ESCROW-KEM-VALID
/// Contract: EscrowKemAndDeliveryInput::try_new refuses mismatched self-grant envelopes/coins, non-mint statements, mismatched proofs, and non-genesis intervals while admitting valid inputs with form_descriptor and into_parts.
/// Arrange: invalid envelope, non-mint statement (ChainedSchnorrBls12_381AssetTransfer paired with BonehBoyenBls12_381Asset), mismatched proof, non-genesis interval, and valid default input.
/// Act: invoke EscrowKemAndDeliveryInput::try_new across all five cases and destructure the valid input via into_parts().
/// Assert: each invalid case fails with its exact typed error and the valid input exposes form_descriptor and moves all fields through into_parts().
#[test]
fn escrow_kem_self_grant_delivery_interval_and_valid_parts() {
    // Arrange
    let wrong_envelope = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            self_grant_envelope: Some(build_envelope_product(
                EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let wrong_proof = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            self_grant_proof: Some(build_delivery_proof_product(
                DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let non_mint_bls_statement = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            parameter_set: Some(build_parameter_set_product(
                ParameterSetProductConstructorParamsOverrides {
                    form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
                    ..Default::default()
                },
            )),
            issuance_secret: Some(
                protocol_products::credential_forms::build_issuance_secret_product(
                    protocol_products::credential_forms::IssuanceSecretProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::credential_forms::IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                        ),
                        ..Default::default()
                    },
                ),
            ),
            self_grant_credential: Some(build_credential_product(
                CredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
                    ..Default::default()
                },
            )),
            mint_reissue_witness: Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                    ),
                    ..Default::default()
                },
            )),
            capsules: Some(vec![
                protocol_products::capsule_and_key_forms::build_capsule_product(
                    protocol_products::capsule_and_key_forms::CapsuleProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            encapsulated_keys: Some(vec![
                protocol_products::capsule_and_key_forms::build_single_use_encapsulated_key_product(
                    protocol_products::capsule_and_key_forms::SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            sidecar_entries: Some(vec![
                protocol_products::capsule_and_key_forms::build_sidecar_entry_product(
                    protocol_products::capsule_and_key_forms::SidecarEntryProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
                        ),
                        ..Default::default()
                    },
                ),
            ]),
            finder_envelope_public_key: Some(
                protocol_products::envelope_and_pop_forms::build_envelope_public_key_product(
                    protocol_products::envelope_and_pop_forms::EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::envelope_and_pop_forms::EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                        ),
                        ..Default::default()
                    },
                ),
            ),
            self_grant_envelope: Some(build_envelope_product(
                EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    ),
                    ..Default::default()
                },
            )),
            self_grant_wrap_coins: Some(
                protocol_products::envelope_and_pop_forms::build_wrap_coins_product(
                    protocol_products::envelope_and_pop_forms::WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        ..Default::default()
                    },
                ),
            ),
            self_grant_statement: Some(build_delivery_statement_product(
                DeliveryStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                    ),
                    ..Default::default()
                },
            )),
            self_grant_proof: Some(build_delivery_proof_product(
                DeliveryProofConstructorParamsOverrides {
                    form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectTransfer),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let non_genesis_interval = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            self_grant_interval: Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let valid_params = build_escrow_kem_and_delivery_input_constructor_params(Default::default());

    // Act
    let built = EscrowKemAndDeliveryInput::try_new(valid_params)
        .expect("valid escrow KEM and delivery input succeeds");
    let form = built.form_descriptor();
    let parts = built.into_parts();

    // Assert
    assert_eq!(
        form.parameter_set_form(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(parts.capsules.len(), 1);
    assert_eq!(parts.encapsulated_keys.len(), 1);
    assert_eq!(parts.sidecar_entries.len(), 1);
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(wrong_envelope),
        Err(FirstFinderStagePortValidationError::IncompatibleSelfGrantEnvelopeOrCoins)
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(non_mint_bls_statement),
        Err(
            FirstFinderStagePortValidationError::SelfGrantStatementRefusesMint {
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(wrong_proof),
        Err(
            FirstFinderStagePortValidationError::IncompatibleSelfGrantDelivery {
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            }
        )
    );
    assert_eq!(
        EscrowKemAndDeliveryInput::try_new(non_genesis_interval),
        Err(
            FirstFinderStagePortValidationError::NonGenesisSelfGrantInterval {
                actual_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            }
        )
    );
} // escrow_kem_self_grant_delivery_interval_and_valid_parts
