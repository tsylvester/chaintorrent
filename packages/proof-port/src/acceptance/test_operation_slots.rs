//! Unit tests for operation-conditioned slot presence/isolation (`BRANCH-ACCEPT-MISSING-REQUIRED-SLOT`, `BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT`) and pairwise envelope algebra isolation (`BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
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
    DeliveryProofAcceptancePayloadOverrides, DeliveryProofCompanionFormsOverrides,
    DeliveryProofCompositionRefusal, accept_delivery_proof_forms,
    build_delivery_proof_acceptance_deps, build_delivery_proof_acceptance_params,
    build_delivery_proof_acceptance_payload, build_delivery_proof_companion_forms,
};

struct OperationSlotRefusalRow {
    label: &'static str,
    params: DeliveryProofAcceptanceParams,
    payload: DeliveryProofAcceptancePayload,
    expected_refusal: DeliveryProofCompositionRefusal,
}

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-MISSING-REQUIRED-SLOT
/// Contract: accept_delivery_proof_forms inspects operation-conditioned slots in closed DeliveryProofInputSlot order (SingleUseWitness, SingleUseWrapCoins, AuthorEnvelopeSecretKey, DeliveryProof) and refuses the first required slot whose product form is None.
/// Arrange: ProveMint missing SingleUseWitness (and SingleUseWrapCoins), ProveMint missing SingleUseWrapCoins alone, DualLnp22SchnorrBls12_381 ProveTransfer missing AuthorEnvelopeSecretKey, and Verify missing DeliveryProof.
/// Act: invoke accept_delivery_proof_forms on each incomplete composition.
/// Assert: every case returns Err(MissingRequiredInputSlot { operation, slot }) naming the earliest missing required slot.
#[test]
fn accept_refuses_missing_required_operation_slots_in_closed_input_slot_order() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let rows = [
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: SingleUseWitness precedes SingleUseWrapCoins",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            single_use_witness_form: Some(None),
                            witness_single_use_descriptor: Some(None),
                            single_use_wrap_coins_form: Some(None),
                            wrap_coins_single_use_descriptor: Some(None),
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::SingleUseWitness,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: SingleUseWrapCoins on ProveMint",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            single_use_wrap_coins_form: Some(None),
                            wrap_coins_single_use_descriptor: Some(None),
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: AuthorEnvelopeSecretKey on Alternative D ProveTransfer",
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
                            author_envelope_secret_key_form: Some(None),
                            author_secret_descriptor: Some(None),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                operation: DeliveryProofOperationKind::ProveTransfer,
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-MISSING-REQUIRED-SLOT: DeliveryProof on Verify",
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
                            delivery_proof_form: Some(None),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::MissingRequiredInputSlot {
                operation: DeliveryProofOperationKind::Verify,
                slot: DeliveryProofInputSlot::DeliveryProof,
            },
        },
    ];

    for row in rows {
        // Act
        let outcome = accept_delivery_proof_forms(&deps, row.params, row.payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_missing_required_operation_slots_in_closed_input_slot_order

struct VerifyForbiddenSlotRow {
    label: &'static str,
    input_overrides: DeliveryProofInputFormSetOverrides,
    expected_slot: DeliveryProofInputSlot,
}

/// Covers: CR-09, IC-05, BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT
/// Contract: accept_delivery_proof_forms enforces least-authority slot isolation by refusing any omitted slot carrying Some(...) on either its product form or its wrapper descriptor across Verify, ProveMint, and 1-step unchained LNP22 ProveTransfer.
/// Arrange: four Verify cases carrying SingleUseWitness or SingleUseWrapCoins on either product form or wrapper descriptor alone, plus ProveMint carrying AuthorEnvelopeSecretKey product form, 1-step unchained Lnp22VeCat5 ProveTransfer carrying an author secret wrapper descriptor alone, and ProveMint carrying DeliveryProof product form.
/// Act: invoke accept_delivery_proof_forms on each forbidden-slot case.
/// Assert: every case returns Err(UnexpectedInputSlot { operation, slot }) for the populated omitted slot.
#[test]
fn accept_refuses_unexpected_forbidden_slots_across_product_forms_and_wrapper_descriptors() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let verify_rows = [
        VerifyForbiddenSlotRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: witness product form on Verify",
            input_overrides: DeliveryProofInputFormSetOverrides {
                single_use_witness_form: Some(Some(
                    ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                )),
                witness_single_use_descriptor: Some(None),
                single_use_wrap_coins_form: Some(None),
                wrap_coins_single_use_descriptor: Some(None),
                delivery_proof_form: Some(Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)),
                ..Default::default()
            },
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
        },
        VerifyForbiddenSlotRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: witness wrapper descriptor on Verify",
            input_overrides: DeliveryProofInputFormSetOverrides {
                single_use_witness_form: Some(None),
                witness_single_use_descriptor: Some(Some(SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::ProtocolWitness {
                        declared_byte_length: 64,
                    },
                })),
                single_use_wrap_coins_form: Some(None),
                wrap_coins_single_use_descriptor: Some(None),
                delivery_proof_form: Some(Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)),
                ..Default::default()
            },
            expected_slot: DeliveryProofInputSlot::SingleUseWitness,
        },
        VerifyForbiddenSlotRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: wrap-coins product form on Verify",
            input_overrides: DeliveryProofInputFormSetOverrides {
                single_use_witness_form: Some(None),
                witness_single_use_descriptor: Some(None),
                single_use_wrap_coins_form: Some(Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe)),
                wrap_coins_single_use_descriptor: Some(None),
                delivery_proof_form: Some(Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)),
                ..Default::default()
            },
            expected_slot: DeliveryProofInputSlot::SingleUseWrapCoins,
        },
        VerifyForbiddenSlotRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: wrap-coins wrapper descriptor on Verify",
            input_overrides: DeliveryProofInputFormSetOverrides {
                single_use_witness_form: Some(None),
                witness_single_use_descriptor: Some(None),
                single_use_wrap_coins_form: Some(None),
                wrap_coins_single_use_descriptor: Some(Some(
                    SingleUseFormDescriptor::AssetScoped {
                        secret_form: SecretFormDescriptor::ProtocolWitness {
                            declared_byte_length: 64,
                        },
                    },
                )),
                delivery_proof_form: Some(Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)),
                ..Default::default()
            },
            expected_slot: DeliveryProofInputSlot::SingleUseWrapCoins,
        },
    ];

    let prove_rows = [
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: AuthorEnvelopeSecretKey product form on ProveMint",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            author_envelope_secret_key_form: Some(Some(
                                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: AuthorEnvelopeSecretKey wrapper descriptor on 1-step unchained LNP22 ProveTransfer",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: None,
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveTransfer),
                            purpose: Some(DeliveryPurpose::Resale),
                            ..Default::default()
                        },
                    )),
                },
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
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
                                ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                            )),
                            author_secret_descriptor: Some(Some(
                                SecretFormDescriptor::RecipientEnvelopeSecret {
                                    declared_byte_length: 128,
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                operation: DeliveryProofOperationKind::ProveTransfer,
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-UNEXPECTED-FORBIDDEN-SLOT: DeliveryProof on ProveMint",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            delivery_proof_form: Some(Some(
                                DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::DeliveryProof,
            },
        },
    ];

    for row in verify_rows {
        let params =
            build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides {
                declaration: None,
                plan_params: Some(build_delivery_proof_stage_plan_params(
                    DeliveryProofStagePlanParamsOverrides {
                        operation: Some(DeliveryProofOperationKind::Verify),
                        purpose: Some(DeliveryPurpose::Mint),
                        ..Default::default()
                    },
                )),
            });
        let payload =
            build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
                input_forms: Some(build_delivery_proof_input_form_set(row.input_overrides)),
                companion_forms: Some(None),
            });

        // Act
        let outcome = accept_delivery_proof_forms(&deps, params, payload);

        // Assert
        assert_eq!(
            outcome,
            Err(DeliveryProofCompositionRefusal::UnexpectedInputSlot {
                operation: DeliveryProofOperationKind::Verify,
                slot: row.expected_slot,
            }),
            "{}",
            row.label
        );
    }

    for row in prove_rows {
        // Act
        let outcome = accept_delivery_proof_forms(&deps, row.params, row.payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_unexpected_forbidden_slots_across_product_forms_and_wrapper_descriptors

/// Covers: IC-05, BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED
/// Contract: accept_delivery_proof_forms isolates Q17g pairwise device-pairing envelope algebras (MlKem1024Pairwise and MlKem1024P384Pairwise) ahead of form-equality checks across SingleUseWrapCoins, AuthorEnvelopeSecretKey, and companion_forms (reported under DeliveryStatement).
/// Arrange: five pairwise-algebra cases placing MlKem1024Pairwise or MlKem1024P384Pairwise on SingleUseWrapCoins, AuthorEnvelopeSecretKey, companion.envelope_algebra, companion.recipient_public_key_form, and companion.envelope_form.
/// Act: invoke accept_delivery_proof_forms on each pairwise-isolation case.
/// Assert: every case returns Err(NonRecipientEnvelopeAlgebra { slot, actual_algebra }) ahead of form-equality refusal.
#[test]
fn accept_refuses_non_recipient_pairwise_envelope_algebras_ahead_of_form_equality() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let rows = [
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: SingleUseWrapCoins MlKem1024Pairwise",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            single_use_wrap_coins_form: Some(Some(
                                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                            )),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: AuthorEnvelopeSecretKey MlKem1024P384Pairwise",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: Some(build_delivery_proof_member_declaration(
                        DeliveryProofMemberDeclarationOverrides {
                            identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
                            ..Default::default()
                        },
                    )),
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveTransfer),
                            purpose: Some(DeliveryPurpose::Resale),
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            parameter_set_form: Some(
                                ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                            ),
                            statement_form: Some(
                                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                            ),
                            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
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
                                ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
                            )),
                            witness_single_use_descriptor: Some(None),
                            single_use_wrap_coins_form: Some(Some(
                                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                            )),
                            wrap_coins_single_use_descriptor: Some(None),
                            author_envelope_secret_key_form: Some(Some(
                                EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                            )),
                            author_secret_descriptor: Some(None),
                            ..Default::default()
                        },
                    )),
                    companion_forms: Some(None),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                slot: DeliveryProofInputSlot::AuthorEnvelopeSecretKey,
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: companion envelope_algebra",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: None,
                    companion_forms: Some(Some(build_delivery_proof_companion_forms(
                        DeliveryProofCompanionFormsOverrides {
                            envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
                            ..Default::default()
                        },
                    ))),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                slot: DeliveryProofInputSlot::DeliveryStatement,
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: companion recipient_public_key_form",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: None,
                    companion_forms: Some(Some(build_delivery_proof_companion_forms(
                        DeliveryProofCompanionFormsOverrides {
                            recipient_public_key_form: Some(
                                EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                            ),
                            ..Default::default()
                        },
                    ))),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                slot: DeliveryProofInputSlot::DeliveryStatement,
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            },
        },
        OperationSlotRefusalRow {
            label: "BRANCH-ACCEPT-NON-RECIPIENT-ENVELOPE-ALGEBRA-REFUSED: companion envelope_form",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides::default(),
            ),
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: None,
                    companion_forms: Some(Some(build_delivery_proof_companion_forms(
                        DeliveryProofCompanionFormsOverrides {
                            envelope_form: Some(
                                EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                            ),
                            ..Default::default()
                        },
                    ))),
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::NonRecipientEnvelopeAlgebra {
                slot: DeliveryProofInputSlot::DeliveryStatement,
                actual_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        },
    ];

    for row in rows {
        // Act
        let outcome = accept_delivery_proof_forms(&deps, row.params, row.payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_non_recipient_pairwise_envelope_algebras_ahead_of_form_equality
