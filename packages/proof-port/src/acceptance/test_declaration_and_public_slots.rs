//! Unit tests for stage-declaration refusals (`BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED`) and mandatory public-slot form refusals (`BRANCH-ACCEPT-*-FORM-MISMATCH`, `BRANCH-ACCEPT-INTERVAL-FORMS-MISMATCH`).

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};

use crate::declaration::{
    DeliveryProofDeclarationError, DeliveryProofIdentifier, DeliveryProofInputFormSetOverrides,
    DeliveryProofIntervalSlotForms, DeliveryProofIntervalSlotFormsOverrides,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind,
    DeliveryProofStagePlanParamsOverrides, build_delivery_proof_input_form_set,
    build_delivery_proof_interval_slot_forms, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};

use super::{
    DeliveryProofAcceptanceDepsOverrides, DeliveryProofAcceptanceParams,
    DeliveryProofAcceptanceParamsOverrides, DeliveryProofAcceptancePayload,
    DeliveryProofAcceptancePayloadOverrides, DeliveryProofCompositionRefusal,
    accept_delivery_proof_forms, build_delivery_proof_acceptance_deps,
    build_delivery_proof_acceptance_params, build_delivery_proof_acceptance_payload,
};

struct StageDeclarationRefusalCase {
    label: &'static str,
    params: DeliveryProofAcceptanceParams,
    expected_inner: DeliveryProofDeclarationError,
}

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED
/// Contract: accept_delivery_proof_forms refuses incompatible stage plan parameters and holder-assisted Grant under IdentityScope::Entitlement before inspecting input or companion forms, surfacing DeliveryProofDeclarationError intact as StageDeclaration and through Error::source.
/// Arrange: six stage-declaration refusal cases covering unadmitted verifier, unadmitted credential, classical member on ChainPq, disallowed ProveMint Resale, and holder-assisted Grant on BonehBoyenBls12_381Entitlement and AlternativeDDualEntitlement.
/// Act: invoke accept_delivery_proof_forms on each case with default payload.
/// Assert: every case returns Err(StageDeclaration(expected_inner)) and Error::source downcasts to Some(&expected_inner).
#[test]
fn accept_refuses_incompatible_stage_plan_and_entitlement_holder_grant_with_intact_declaration_source()
 {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let cases = [
        StageDeclarationRefusalCase {
            label: "BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED: unadmitted verifier form",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: None,
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_inner: DeliveryProofDeclarationError::UnadmittedVerifierForm {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
        },
        StageDeclarationRefusalCase {
            label: "BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED: unadmitted credential form",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: None,
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            credential_form: Some(CredentialForm::C12MpCat3Asset),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_inner: DeliveryProofDeclarationError::UnadmittedCredentialForm {
                identifier: DeliveryProofIdentifier::Lnp22VeCat5,
                credential_form: CredentialForm::C12MpCat3Asset,
            },
        },
        StageDeclarationRefusalCase {
            label: "BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED: classical Schnorr on ChainPq",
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
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_inner: DeliveryProofDeclarationError::UnadmittedChainForms {
                identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
        },
        StageDeclarationRefusalCase {
            label: "BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED: ProveMint with Resale purpose",
            params: build_delivery_proof_acceptance_params(
                DeliveryProofAcceptanceParamsOverrides {
                    declaration: None,
                    plan_params: Some(build_delivery_proof_stage_plan_params(
                        DeliveryProofStagePlanParamsOverrides {
                            operation: Some(DeliveryProofOperationKind::ProveMint),
                            purpose: Some(DeliveryPurpose::Resale),
                            ..Default::default()
                        },
                    )),
                },
            ),
            expected_inner: DeliveryProofDeclarationError::DisallowedPurposeForOperation {
                operation: DeliveryProofOperationKind::ProveMint,
                purpose: DeliveryPurpose::Resale,
            },
        },
        StageDeclarationRefusalCase {
            label: "BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED: classical Entitlement Grant on ProveTransfer",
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
                            purpose: Some(DeliveryPurpose::Grant),
                            verifier_form: Some(VerifierForm::SchnorrG2Direct),
                            credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                        },
                    )),
                },
            ),
            expected_inner:
                DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                    identity_scope: IdentityScope::Entitlement,
                },
        },
        StageDeclarationRefusalCase {
            label: "BRANCH-ACCEPT-STAGE-DECLARATION-REFUSED: Alternative D Entitlement Grant on Verify",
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
                            operation: Some(DeliveryProofOperationKind::Verify),
                            purpose: Some(DeliveryPurpose::Grant),
                            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        },
                    )),
                },
            ),
            expected_inner:
                DeliveryProofDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form: CredentialForm::AlternativeDDualEntitlement,
                    identity_scope: IdentityScope::Entitlement,
                },
        },
    ];

    for row in cases {
        let payload = build_delivery_proof_acceptance_payload(
            DeliveryProofAcceptancePayloadOverrides::default(),
        );

        // Act
        let outcome = accept_delivery_proof_forms(&deps, row.params, payload);

        // Assert
        let refusal = outcome.expect_err(row.label);
        assert_eq!(
            refusal,
            DeliveryProofCompositionRefusal::StageDeclaration(row.expected_inner.clone()),
            "{}",
            row.label
        );
        let recovered = refusal
            .source()
            .and_then(|err| err.downcast_ref::<DeliveryProofDeclarationError>());
        assert_eq!(recovered, Some(&row.expected_inner), "{}", row.label);
    }
} // accept_refuses_incompatible_stage_plan_and_entitlement_holder_grant_with_intact_declaration_source

struct PublicSlotRefusalCase {
    label: &'static str,
    payload: DeliveryProofAcceptancePayload,
    expected_refusal: DeliveryProofCompositionRefusal,
}

/// Covers: CR-09, IC-05, BRANCH-ACCEPT-PARAMETER-SET-FORM-MISMATCH, BRANCH-ACCEPT-STATEMENT-FORM-MISMATCH, BRANCH-ACCEPT-PRINCIPAL-FORM-MISMATCH, BRANCH-ACCEPT-ENTITLEMENT-FORM-MISMATCH, BRANCH-ACCEPT-INTERVAL-FORMS-MISMATCH
/// Contract: accept_delivery_proof_forms checks ParameterSet, DeliveryStatement, principal_form, entitlement_form, and interval_forms in declared order and returns the specific typed mismatch refusal for the first disagreeing public slot.
/// Arrange: default Lnp22VeCat5 ProveMint stage parameters paired with five input_forms variations each corrupting one mandatory public form descriptor (plus later-slot noise to prove evaluation precedence).
/// Act: invoke accept_delivery_proof_forms on each public-slot mismatch case.
/// Assert: every case returns Err equal to its exact expected DeliveryProofCompositionRefusal variant.
#[test]
fn accept_refuses_public_slot_form_mismatches_in_declared_precedence_order() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let cases = [
        PublicSlotRefusalCase {
            label: "BRANCH-ACCEPT-PARAMETER-SET-FORM-MISMATCH",
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            parameter_set_form: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
                            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::ParameterSetFormMismatch {
                expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                actual_form: ParameterSetFormDescriptor::C12MpCat3Asset,
            },
        },
        PublicSlotRefusalCase {
            label: "BRANCH-ACCEPT-STATEMENT-FORM-MISMATCH",
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            statement_form: Some(
                                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
                            ),
                            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::DeliveryStatementFormMismatch {
                expected_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                actual_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
            },
        },
        PublicSlotRefusalCase {
            label: "BRANCH-ACCEPT-PRINCIPAL-FORM-MISMATCH",
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::PrincipalFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        PublicSlotRefusalCase {
            label: "BRANCH-ACCEPT-ENTITLEMENT-FORM-MISMATCH",
            payload: build_delivery_proof_acceptance_payload(
                DeliveryProofAcceptancePayloadOverrides {
                    input_forms: Some(build_delivery_proof_input_form_set(
                        DeliveryProofInputFormSetOverrides {
                            entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::EntitlementFormMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_form: EntitlementIdFormDescriptor::EvmUint256,
            },
        },
        PublicSlotRefusalCase {
            label: "BRANCH-ACCEPT-INTERVAL-FORMS-MISMATCH",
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
                            ..Default::default()
                        },
                    )),
                    companion_forms: None,
                },
            ),
            expected_refusal: DeliveryProofCompositionRefusal::IntervalSlotFormsMismatch {
                purpose: DeliveryPurpose::Mint,
                expected_forms: DeliveryProofIntervalSlotForms {
                    old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                    new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
                },
                actual_forms: DeliveryProofIntervalSlotForms {
                    old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                    new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                },
            },
        },
    ];

    for row in cases {
        let params = build_delivery_proof_acceptance_params(
            DeliveryProofAcceptanceParamsOverrides::default(),
        );

        // Act
        let outcome = accept_delivery_proof_forms(&deps, params, row.payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_public_slot_form_mismatches_in_declared_precedence_order
