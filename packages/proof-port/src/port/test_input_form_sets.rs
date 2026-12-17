//! Unit tests proving non-consuming `input_form_set`, `unconsumed_input_descriptors`, and `DeliveryProofInvocationEnvelope::operation_kind` projections across delivery-proof inputs, payloads, and invocation envelopes.

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{
    MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES, MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES,
    ParameterSetFormDescriptor, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, build_parameter_set_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
    WrapCoinsFormDescriptor, build_envelope_secret_key_product,
};

use crate::declaration::{
    DeliveryProofInputFormSet, DeliveryProofIntervalSlotForms, DeliveryProofOperationKind,
};
use crate::error::DeliveryProofUnconsumedInputDescriptors;

use super::{
    DeliveryProofAddressingForms, DeliveryProofInvocationEnvelope, ProveMintInputOverrides,
    ProveMintPayloadOverrides, ProveTransferInputOverrides, ProveTransferPayloadOverrides,
    VerifyDeliveryInputOverrides, VerifyDeliveryPayloadOverrides, build_prove_mint_input,
    build_prove_mint_payload, build_prove_transfer_input, build_prove_transfer_payload,
    build_verify_delivery_input, build_verify_delivery_payload,
};

/// Covers: CD-01, CR-09, BRANCH-INPUT-FORM-SET-PROVE-MINT
/// Contract: ProveMintInput, ProveMintPayload, and DeliveryProofInvocationEnvelope::ProveMint project identical DeliveryProofInputFormSet and DeliveryProofUnconsumedInputDescriptors with ProveMint operation kind and empty author-secret and delivery-proof slots.
/// Arrange: ProveMintInput, ProveMintPayload, and DeliveryProofInvocationEnvelope::ProveMint built with C12MpCat5Asset parameter set, statement, mint witness, and wrap coins.
/// Act: evaluate input_form_set() and unconsumed_input_descriptors() on all three containers plus operation_kind() on the envelope.
/// Assert: operation_kind() is ProveMint, all three input_form_set() projections equal the expected mint form set with None on author secret and delivery proof, and unconsumed_input_descriptors() reports witness and wrap-coins descriptors alone.
#[test]
fn prove_mint_input_payload_and_envelope_project_mint_form_set_and_unconsumed_descriptors() {
    // Arrange
    let mint_input = build_prove_mint_input(ProveMintInputOverrides::default());
    let mint_payload = build_prove_mint_payload(ProveMintPayloadOverrides::default());
    let mint_envelope = DeliveryProofInvocationEnvelope::ProveMint(build_prove_mint_input(
        ProveMintInputOverrides::default(),
    ));
    let expected_witness_single_use = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
        },
    };
    let expected_wrap_single_use = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
        },
    };
    let expected_forms = DeliveryProofInputFormSet {
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        interval_forms: DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        },
        single_use_witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
        witness_single_use_descriptor: Some(expected_witness_single_use),
        single_use_wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        wrap_coins_single_use_descriptor: Some(expected_wrap_single_use),
        author_envelope_secret_key_form: None,
        author_secret_descriptor: None,
        delivery_proof_form: None,
    };
    let expected_unconsumed = DeliveryProofUnconsumedInputDescriptors {
        witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
        credential_form: None,
        wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        single_use_wrapper_form: None,
    };

    // Act
    let op_kind = mint_envelope.operation_kind();
    let input_forms = mint_input.input_form_set();
    let payload_forms = mint_payload.input_form_set();
    let envelope_forms = mint_envelope.input_form_set();
    let input_unconsumed = mint_input.unconsumed_input_descriptors();
    let payload_unconsumed = mint_payload.unconsumed_input_descriptors();
    let envelope_unconsumed = mint_envelope.unconsumed_input_descriptors();

    // Assert
    assert_eq!(op_kind, DeliveryProofOperationKind::ProveMint);
    assert_eq!(input_forms, expected_forms);
    assert_eq!(payload_forms, expected_forms);
    assert_eq!(envelope_forms, expected_forms);
    assert_eq!(input_unconsumed, expected_unconsumed);
    assert_eq!(payload_unconsumed, expected_unconsumed);
    assert_eq!(envelope_unconsumed, expected_unconsumed);
} // prove_mint_input_payload_and_envelope_project_mint_form_set_and_unconsumed_descriptors

/// Covers: CD-02, CR-09, BRANCH-INPUT-FORM-SET-PROVE-TRANSFER-UNCHAINED, BRANCH-INPUT-FORM-SET-PROVE-TRANSFER-WITH-AUTHOR-SECRET
/// Contract: ProveTransferInput, ProveTransferPayload, and DeliveryProofInvocationEnvelope::ProveTransfer project author_envelope_secret_key_form as None on unchained LNP22 transfers and Some(...) alongside author_secret_descriptor on E_o-chained transfers.
/// Arrange: unchained Lnp22VeCat5 resale transfer containers with author_envelope_secret_key: None and chained BLS12-381 resale transfer containers with author_envelope_secret_key: Some(ElGamalBls12_381Recipient).
/// Act: evaluate operation_kind(), input_form_set(), and unconsumed_input_descriptors() on both unchained and chained transfer containers.
/// Assert: both report ProveTransfer operation kind and populated transfer witness/wrap-coins descriptors; unchained leaves author secret descriptors None while chained projects Some(ElGamalBls12_381Recipient) and Some(RecipientEnvelopeSecret).
#[test]
fn prove_transfer_containers_project_unchained_and_author_secret_chained_form_sets() {
    // Arrange
    let unchained_input = build_prove_transfer_input(ProveTransferInputOverrides::default());
    let unchained_payload = build_prove_transfer_payload(ProveTransferPayloadOverrides::default());
    let unchained_envelope = DeliveryProofInvocationEnvelope::ProveTransfer(
        build_prove_transfer_input(ProveTransferInputOverrides::default()),
    );

    let bls_author_secret_descriptor = SecretFormDescriptor::RecipientEnvelopeSecret {
        declared_byte_length: ELGAMAL_SECRET_KEY_ENCODED_BYTES,
    };
    let chained_input = build_prove_transfer_input(ProveTransferInputOverrides {
        author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
                view: None,
            },
        ))),
        author_secret_descriptor: Some(Some(bls_author_secret_descriptor)),
        ..ProveTransferInputOverrides::default()
    });
    let chained_payload = build_prove_transfer_payload(ProveTransferPayloadOverrides {
        input: Some(build_prove_transfer_input(ProveTransferInputOverrides {
            author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    view: None,
                },
            ))),
            author_secret_descriptor: Some(Some(bls_author_secret_descriptor)),
            ..ProveTransferInputOverrides::default()
        })),
        ..ProveTransferPayloadOverrides::default()
    });
    let chained_envelope = DeliveryProofInvocationEnvelope::ProveTransfer(
        build_prove_transfer_input(ProveTransferInputOverrides {
            author_envelope_secret_key: Some(Some(build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    view: None,
                },
            ))),
            author_secret_descriptor: Some(Some(bls_author_secret_descriptor)),
            ..ProveTransferInputOverrides::default()
        }),
    );

    // Act
    let unchained_forms = unchained_input.input_form_set();
    let chained_forms = chained_input.input_form_set();

    // Assert
    assert_eq!(
        unchained_envelope.operation_kind(),
        DeliveryProofOperationKind::ProveTransfer
    );
    assert_eq!(unchained_forms.author_envelope_secret_key_form, None);
    assert_eq!(unchained_forms.author_secret_descriptor, None);
    assert_eq!(unchained_forms.delivery_proof_form, None);
    assert_eq!(unchained_payload.input_form_set(), unchained_forms);
    assert_eq!(unchained_envelope.input_form_set(), unchained_forms);
    assert_eq!(
        unchained_input.unconsumed_input_descriptors(),
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
            credential_form: None,
            wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            single_use_wrapper_form: None,
        }
    );
    assert_eq!(
        unchained_payload.unconsumed_input_descriptors(),
        unchained_input.unconsumed_input_descriptors()
    );
    assert_eq!(
        unchained_envelope.unconsumed_input_descriptors(),
        unchained_input.unconsumed_input_descriptors()
    );

    assert_eq!(
        chained_envelope.operation_kind(),
        DeliveryProofOperationKind::ProveTransfer
    );
    assert_eq!(
        chained_forms,
        DeliveryProofInputFormSet {
            parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            interval_forms: DeliveryProofIntervalSlotForms {
                old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            },
            single_use_witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
            witness_single_use_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES,
                },
            }),
            single_use_wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            wrap_coins_single_use_descriptor: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
                },
            }),
            author_envelope_secret_key_form: Some(
                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
            ),
            author_secret_descriptor: Some(bls_author_secret_descriptor),
            delivery_proof_form: None,
        }
    );
    assert_eq!(chained_payload.input_form_set(), chained_forms);
    assert_eq!(chained_envelope.input_form_set(), chained_forms);
    assert_eq!(
        chained_envelope.unconsumed_input_descriptors(),
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer),
            credential_form: None,
            wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            single_use_wrapper_form: None,
        }
    );
} // prove_transfer_containers_project_unchained_and_author_secret_chained_form_sets

/// Covers: CR-09, BRANCH-INPUT-FORM-SET-VERIFY
/// Contract: VerifyDeliveryInput, VerifyDeliveryPayload, and DeliveryProofInvocationEnvelope::Verify project Some(proof.form_descriptor()) and set all single-use and secret slot descriptors to None.
/// Arrange: VerifyDeliveryInput, VerifyDeliveryPayload, and DeliveryProofInvocationEnvelope::Verify built with SchnorrG2DirectMint proof and ChainedSchnorrBls12_381AssetMint statement.
/// Act: evaluate operation_kind(), input_form_set(), and unconsumed_input_descriptors() across all three containers.
/// Assert: operation_kind() is Verify, delivery_proof_form is Some(SchnorrG2DirectMint), all six secret/single-use fields on DeliveryProofInputFormSet are None, and unconsumed_input_descriptors() has all four fields None.
#[test]
fn verify_delivery_containers_project_proof_descriptor_with_zero_secret_or_single_use_slots() {
    // Arrange
    let verify_input = build_verify_delivery_input(VerifyDeliveryInputOverrides {
        parameter_set: Some(build_parameter_set_product(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
                view: None,
            },
        )),
        statement: Some(build_delivery_statement_product(
            DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                ),
                view: None,
            },
        )),
        addressing_forms: Some(DeliveryProofAddressingForms::for_purpose(
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
            DeliveryPurpose::Mint,
        )),
        proof: Some(build_delivery_proof_product(
            DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
                view: None,
            },
        )),
    });
    let verify_payload = build_verify_delivery_payload(VerifyDeliveryPayloadOverrides {
        input: Some(verify_input.clone()),
        ..VerifyDeliveryPayloadOverrides::default()
    });
    let verify_envelope = DeliveryProofInvocationEnvelope::Verify(verify_input.clone());

    // Act
    let op_kind = verify_envelope.operation_kind();
    let input_forms = verify_input.input_form_set();
    let payload_forms = verify_payload.input_form_set();
    let envelope_forms = verify_envelope.input_form_set();
    let empty_descriptors = DeliveryProofUnconsumedInputDescriptors {
        witness_form: None,
        credential_form: None,
        wrap_coins_form: None,
        single_use_wrapper_form: None,
    };

    // Assert
    assert_eq!(op_kind, DeliveryProofOperationKind::Verify);
    assert_eq!(
        input_forms,
        DeliveryProofInputFormSet {
            parameter_set_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            interval_forms: DeliveryProofIntervalSlotForms {
                old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            },
            single_use_witness_form: None,
            witness_single_use_descriptor: None,
            single_use_wrap_coins_form: None,
            wrap_coins_single_use_descriptor: None,
            author_envelope_secret_key_form: None,
            author_secret_descriptor: None,
            delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
        }
    );
    assert_eq!(payload_forms, input_forms);
    assert_eq!(envelope_forms, input_forms);
    assert_eq!(
        verify_input.unconsumed_input_descriptors(),
        empty_descriptors
    );
    assert_eq!(
        verify_payload.unconsumed_input_descriptors(),
        empty_descriptors
    );
    assert_eq!(
        verify_envelope.unconsumed_input_descriptors(),
        empty_descriptors
    );
} // verify_delivery_containers_project_proof_descriptor_with_zero_secret_or_single_use_slots
