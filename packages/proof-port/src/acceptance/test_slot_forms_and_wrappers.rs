//! Unit tests for operation-slot product-form mismatches (`BRANCH-ACCEPT-WITNESS-FORM-MISMATCH`, `BRANCH-ACCEPT-WRAP-COINS-FORM-MISMATCH`, `BRANCH-ACCEPT-AUTHOR-SECRET-KEY-FORM-MISMATCH`, `BRANCH-ACCEPT-DELIVERY-PROOF-FORM-MISMATCH`) and wrapper byte-length and custody-descriptor refusals.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
    MAX_MLWE_WRAP_COINS_ENCODED_BYTES, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputFormSetOverrides, DeliveryProofInputSlot,
    DeliveryProofIntervalSlotFormsOverrides, DeliveryProofMemberDeclarationOverrides,
    DeliveryProofOperationKind, DeliveryProofStagePlanParamsOverrides,
    build_delivery_proof_input_form_set, build_delivery_proof_interval_slot_forms,
    build_delivery_proof_member_declaration, build_delivery_proof_stage_plan_params,
};

use super::{
    DeliveryProofAcceptanceDepsOverrides, DeliveryProofAcceptanceParams,
    DeliveryProofAcceptanceParamsOverrides, DeliveryProofAcceptancePayload,
    DeliveryProofAcceptancePayloadOverrides, DeliveryProofCompositionRefusal,
    accept_delivery_proof_forms, build_delivery_proof_acceptance_deps,
    build_delivery_proof_acceptance_params, build_delivery_proof_acceptance_payload,
};

struct SlotFormOrWrapperRefusalRow {
    label: &'static str,
    params: DeliveryProofAcceptanceParams,
    payload: DeliveryProofAcceptancePayload,
    expected_refusal: DeliveryProofCompositionRefusal,
}

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-WITNESS-FORM-MISMATCH, BRANCH-ACCEPT-WRAP-COINS-FORM-MISMATCH, BRANCH-ACCEPT-AUTHOR-SECRET-KEY-FORM-MISMATCH, BRANCH-ACCEPT-DELIVERY-PROOF-FORM-MISMATCH
/// Contract: accept_delivery_proof_forms refuses SingleUseWitness, SingleUseWrapCoins, AuthorEnvelopeSecretKey, and Verify DeliveryProof product form descriptors disagreeing with the resolved stage expectations.
/// Arrange: ProveMint carrying a TransferReissue witness form, ProveMint carrying a Cat3 wrap-coins form, DualLnp22SchnorrBls12_381 ProveTransfer carrying an ElGamalBn254Recipient author secret-key form, and Verify carrying a RegimeA proof form on a RegimeB stage.
/// Act: invoke accept_delivery_proof_forms on each product-form mismatch case.
/// Assert: every case returns Err equal to its exact expected *FormMismatch variant.
#[test]
fn accept_refuses_operation_slot_product_form_mismatches() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let rows = [
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WITNESS-FORM-MISMATCH: transfer witness on ProveMint",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            single_use_witness_form: Some(Some(
                                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::WitnessFormMismatch {
                expected_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                actual_form: ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAP-COINS-FORM-MISMATCH: Cat3 wrap-coins on Cat5 ProveMint",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            single_use_wrap_coins_form: Some(Some(
                                WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::WrapCoinsFormMismatch {
                expected_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                actual_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-AUTHOR-SECRET-KEY-FORM-MISMATCH: ElGamalBn254 on Alternative D ProveTransfer",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveTransfer),
                            purpose: Some(DeliveryPurpose::Resale),
                            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        },
                    )),
                },
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            parameter_set_form: Some(
                                ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                            ),
                            statement_form: Some(
                                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                            ),
                            interval_forms: Some(build_delivery_proof_interval_slot_forms(
                                DeliveryProofIntervalSlotFormsOverrides {
                                    old_interval_form: Some(
                                        IntervalIndexFormDescriptor::UnconstrainedU64,
                                    ),
                                    new_interval_form: Some(
                                        IntervalIndexFormDescriptor::PostGenesisPositive,
                                    ),
                                },
                            )),
                            single_use_witness_form: Some(Some(
                                ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
                            )),
                            witness_single_use_descriptor: Some(None),
                            single_use_wrap_coins_form: Some(Some(
                                WrapCoinsFormDescriptor::AlternativeDDualEntitlement,
                            )),
                            wrap_coins_single_use_descriptor: Some(None),
                            author_envelope_secret_key_form: Some(Some(
                                EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
                            )),
                            author_secret_descriptor: Some(None),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::AuthorSecretKeyFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
                actual_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-DELIVERY-PROOF-FORM-MISMATCH: RegimeA proof on RegimeB Verify",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: None,
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::Verify),
                            purpose: Some(DeliveryPurpose::Mint),
                            ..Default::default()
                        },
                    )),
                },
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            single_use_witness_form: Some(None),
                            witness_single_use_descriptor: Some(None),
                            single_use_wrap_coins_form: Some(None),
                            wrap_coins_single_use_descriptor: Some(None),
                            delivery_proof_form: Some(Some(
                                DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::DeliveryProofFormMismatch {
                expected_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            },
        },
    ];

    for row in rows {
        // Act
        let outcome = accept_delivery_proof_forms(&deps, row.params, row.payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_operation_slot_product_form_mismatches

struct AuthorSecretWrapperRefusalRow {
    label: &'static str,
    author_secret_descriptor: SecretFormDescriptor,
    expected_refusal: DeliveryProofCompositionRefusal,
}

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS, BRANCH-ACCEPT-SINGLE-USE-WRAPPER-DESCRIPTOR-MISMATCH, BRANCH-ACCEPT-AUTHOR-SECRET-DESCRIPTOR-MISMATCH
/// Contract: accept_delivery_proof_forms refuses zero-length or ceiling-exceeding wrapper descriptors on SingleUseWitness, SingleUseWrapCoins, and AuthorEnvelopeSecretKey, and enforces exact SingleUseScope/ProtocolWitness/MemoryOnly and RecipientEnvelopeSecret/CustodyProtected custody descriptors on in-bounds lengths.
/// Arrange: zero-byte and ceiling+1 wrapper descriptors across SingleUseWitness, SingleUseWrapCoins, and AuthorEnvelopeSecretKey, plus PublicUnscoped and EntitlementScoped witness/wrap-coins descriptors on an Asset stage and a ProtocolWitness MemoryOnly author secret descriptor on Alternative D ProveTransfer.
/// Act: invoke accept_delivery_proof_forms on each wrapper-custody refusal case.
/// Assert: every case returns Err equal to WrapperByteLengthOutOfBounds, SingleUseWrapperDescriptorMismatch, or AuthorSecretDescriptorMismatch.
#[test]
fn accept_refuses_out_of_bounds_and_mismatched_wrapper_custody_descriptors() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let witness_over_max = MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES + 1;
    let wrap_coins_over_max = MAX_MLWE_WRAP_COINS_ENCODED_BYTES + 1;
    let author_secret_over_max = MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES + 1;

    let rows = [
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS: zero-byte witness descriptor",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            witness_single_use_descriptor: Some(Some(
                                SingleUseFormDescriptor::AssetScoped {
                                    secret_form: SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: 0,
                                    },
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::SingleUseWitness,
                min_bytes: 1,
                max_bytes: MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
                actual_bytes: 0,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS: ceiling+1 witness descriptor",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            witness_single_use_descriptor: Some(Some(
                                SingleUseFormDescriptor::AssetScoped {
                                    secret_form: SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: witness_over_max,
                                    },
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::SingleUseWitness,
                min_bytes: 1,
                max_bytes: MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
                actual_bytes: witness_over_max,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS: zero-byte wrap-coins descriptor",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            wrap_coins_single_use_descriptor: Some(Some(
                                SingleUseFormDescriptor::AssetScoped {
                                    secret_form: SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: 0,
                                    },
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                min_bytes: 1,
                max_bytes: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
                actual_bytes: 0,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS: ceiling+1 wrap-coins descriptor",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            wrap_coins_single_use_descriptor: Some(Some(
                                SingleUseFormDescriptor::AssetScoped {
                                    secret_form: SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: wrap_coins_over_max,
                                    },
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                min_bytes: 1,
                max_bytes: MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
                actual_bytes: wrap_coins_over_max,
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-SINGLE-USE-WRAPPER-DESCRIPTOR-MISMATCH: PublicUnscoped witness",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            witness_single_use_descriptor: Some(Some(
                                SingleUseFormDescriptor::PublicUnscoped {
                                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                                    declared_byte_length: 256,
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch {
                slot: DeliveryProofInputSlot::SingleUseWitness,
                expected_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: 256,
                    },
                },
                actual_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 256,
                },
            },
        },
        SlotFormOrWrapperRefusalRow {
            label: "BRANCH-ACCEPT-SINGLE-USE-WRAPPER-DESCRIPTOR-MISMATCH: EntitlementScoped wrap-coins on Asset stage",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            wrap_coins_single_use_descriptor: Some(Some(
                                SingleUseFormDescriptor::EntitlementScoped {
                                    secret_form: SecretFormDescriptor::ProtocolWitness {
                                        declared_byte_length: 512,
                                    },
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::SingleUseWrapperDescriptorMismatch {
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                expected_descriptor: SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: 512,
                    },
                },
                actual_descriptor: SingleUseFormDescriptor::EntitlementScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: 512,
                    },
                },
            },
        },
    ];

    let author_secret_rows = [
        AuthorSecretWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS: zero-byte author secret descriptor",
            author_secret_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 0,
            },
            expected_refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                min_bytes: 1,
                max_bytes: MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
                actual_bytes: 0,
            },
        },
        AuthorSecretWrapperRefusalRow {
            label: "BRANCH-ACCEPT-WRAPPER-BYTE-LENGTH-OUT-OF-BOUNDS: ceiling+1 author secret descriptor",
            author_secret_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: author_secret_over_max,
            },
            expected_refusal: DeliveryProofCompositionRefusal::WrapperByteLengthOutOfBounds {
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                min_bytes: 1,
                max_bytes: MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
                actual_bytes: author_secret_over_max,
            },
        },
        AuthorSecretWrapperRefusalRow {
            label: "BRANCH-ACCEPT-AUTHOR-SECRET-DESCRIPTOR-MISMATCH: ProtocolWitness MemoryOnly on AuthorEnvelopeSecretKey",
            author_secret_descriptor: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 1024,
            },
            expected_refusal: DeliveryProofCompositionRefusal::AuthorSecretDescriptorMismatch {
                expected_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: 1024,
                },
                actual_descriptor: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 1024,
                },
            },
        },
    ];

    for row in rows {
        // Act
        let outcome = accept_delivery_proof_forms(&deps, row.params, row.payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }

    for row in author_secret_rows {
        let params =
            build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides {
                declaration: Some(build_delivery_proof_member_declaration(
                    DeliveryProofMemberDeclarationOverrides {
                        identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::ProveTransfer),
                        purpose: Some(DeliveryPurpose::Resale),
                        verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                        credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    },
                )),
            });
        let payload =
            build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
                input_forms: Some(build_delivery_proof_input_form_set(
                    DeliveryProofInputFormSetOverrides {
                        parameter_set_form: Some(
                            ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        statement_form: Some(
                            DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                        ),
                        interval_forms: Some(build_delivery_proof_interval_slot_forms(
                            DeliveryProofIntervalSlotFormsOverrides {
                                old_interval_form: Some(
                                    IntervalIndexFormDescriptor::UnconstrainedU64,
                                ),
                                new_interval_form: Some(
                                    IntervalIndexFormDescriptor::PostGenesisPositive,
                                ),
                            },
                        )),
                        single_use_witness_form: Some(Some(
                            ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer,
                        )),
                        witness_single_use_descriptor: Some(None),
                        single_use_wrap_coins_form: Some(Some(
                            WrapCoinsFormDescriptor::AlternativeDDualEntitlement,
                        )),
                        wrap_coins_single_use_descriptor: Some(None),
                        author_envelope_secret_key_form: Some(Some(
                            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
                        )),
                        author_secret_descriptor: Some(Some(row.author_secret_descriptor)),
                        ..Default::default()
                    },
                )),
                companion_forms: Some(None),
            });

        // Act
        let outcome = accept_delivery_proof_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_out_of_bounds_and_mismatched_wrapper_custody_descriptors
