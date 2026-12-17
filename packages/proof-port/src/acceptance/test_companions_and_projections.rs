//! Unit tests for cross-family companion descriptor refusals (`BRANCH-ACCEPT-COMPANION-*`) and `DeliveryProofAcceptedForms` projections and `expected_companion_forms` (`BRANCH-ACCEPTED-FORMS-PROJECTIONS-AND-EXPECTED-COMPANION`).

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};

use crate::declaration::{
    DeliveryProofCrashRepetitionPolicy, DeliveryProofIdentifier, DeliveryProofIntervalSlotForms,
    DeliveryProofMemberDeclarationOverrides, DeliveryProofOperationKind, DeliveryProofOutputForm,
    DeliveryProofStagePlanParamsOverrides, build_delivery_proof_member_declaration,
    build_delivery_proof_stage_plan_params,
};

use super::{
    DeliveryProofAcceptanceCaseOverrides, DeliveryProofAcceptanceDepsOverrides,
    DeliveryProofAcceptanceFn, DeliveryProofAcceptanceParamsOverrides,
    DeliveryProofAcceptancePayloadOverrides, DeliveryProofAcceptedFormsOverrides,
    DeliveryProofCompanionFormsOverrides, DeliveryProofCompositionRefusal,
    accept_delivery_proof_forms, build_delivery_proof_acceptance_case,
    build_delivery_proof_acceptance_deps, build_delivery_proof_acceptance_params,
    build_delivery_proof_acceptance_payload, build_delivery_proof_accepted_forms,
    build_delivery_proof_companion_forms, mock_accept_delivery_proof_forms,
};

struct CompanionRefusalRow {
    label: &'static str,
    companion_overrides: DeliveryProofCompanionFormsOverrides,
    expected_refusal: DeliveryProofCompositionRefusal,
}

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPT-COMPANION-KEM-MISMATCH, BRANCH-ACCEPT-COMPANION-ENVELOPE-MISMATCH, BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH, BRANCH-ACCEPT-COMPANION-SUITE-COLLABORATOR-MISMATCH
/// Contract: accept_delivery_proof_forms checks companion KEM, recipient-envelope, chain-forms/verifier, and compatibility-suite collaborator descriptors in declared precedence order after input_forms pass.
/// Arrange: default Lnp22VeCat5 ProveMint stage paired with seventeen single-field companion_forms mismatch cases (one per DeliveryProofCompanionForms field, with later-group overrides on kem_construction, envelope_construction, and chain_forms proving group evaluation precedence).
/// Act: invoke accept_delivery_proof_forms on each companion mismatch case.
/// Assert: every case returns Err equal to its exact expected Companion*Mismatch variant.
#[test]
fn accept_refuses_companion_kem_envelope_chain_verifier_and_suite_collaborator_mismatches() {
    // Arrange
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let rows = [
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-KEM-MISMATCH: kem_construction ahead of envelope",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                kem_construction: Some(SuiteKemConstructionIdentifier::Bb1DepthOne),
                envelope_construction: Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionKemMismatch {
                expected_construction: SuiteKemConstructionIdentifier::C12Mp,
                actual_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat5Asset,
                expected_identity_scope: IdentityScope::Asset,
                actual_identity_scope: IdentityScope::Asset,
                expected_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-KEM-MISMATCH: kem_credential_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                kem_credential_form: Some(CredentialForm::C12MpCat3Asset),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionKemMismatch {
                expected_construction: SuiteKemConstructionIdentifier::C12Mp,
                actual_construction: SuiteKemConstructionIdentifier::C12Mp,
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat3Asset,
                expected_identity_scope: IdentityScope::Asset,
                actual_identity_scope: IdentityScope::Asset,
                expected_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-KEM-MISMATCH: kem_identity_scope",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                kem_identity_scope: Some(IdentityScope::Entitlement),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionKemMismatch {
                expected_construction: SuiteKemConstructionIdentifier::C12Mp,
                actual_construction: SuiteKemConstructionIdentifier::C12Mp,
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat5Asset,
                expected_identity_scope: IdentityScope::Asset,
                actual_identity_scope: IdentityScope::Entitlement,
                expected_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-KEM-MISMATCH: kem_capability_choice",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                kem_capability_choice: Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionKemMismatch {
                expected_construction: SuiteKemConstructionIdentifier::C12Mp,
                actual_construction: SuiteKemConstructionIdentifier::C12Mp,
                expected_credential_form: CredentialForm::C12MpCat5Asset,
                actual_credential_form: CredentialForm::C12MpCat5Asset,
                expected_identity_scope: IdentityScope::Asset,
                actual_identity_scope: IdentityScope::Asset,
                expected_capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-ENVELOPE-MISMATCH: envelope_construction ahead of chain",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                envelope_construction: Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal),
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch {
                expected_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                actual_construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
                expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                actual_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                expected_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-ENVELOPE-MISMATCH: envelope_algebra",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat3),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch {
                expected_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                actual_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                actual_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
                expected_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-ENVELOPE-MISMATCH: recipient_public_key_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                recipient_public_key_form: Some(
                    EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                ),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch {
                expected_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                actual_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                actual_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                expected_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-ENVELOPE-MISMATCH: envelope_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                envelope_form: Some(EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionEnvelopeMismatch {
                expected_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                actual_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                expected_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                actual_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                expected_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                expected_envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_envelope_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH: chain_forms ahead of suite",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::Evm,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                expected_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                actual_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH: chain_principal_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                chain_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                expected_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                actual_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH: chain_entitlement_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                chain_entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                expected_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                actual_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH: ledger_statement_version",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                ledger_statement_version: Some(DeliveryStatementVersion::AlternativeDConjunctive),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                expected_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                actual_statement_version: DeliveryStatementVersion::AlternativeDConjunctive,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-CHAIN-OR-VERIFIER-MISMATCH: ledger_verifier_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                ledger_verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeA),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionChainOrVerifierMismatch {
                expected_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                expected_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                expected_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                actual_statement_version: DeliveryStatementVersion::UnchainedLnp22,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat5RegimeA,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-SUITE-COLLABORATOR-MISMATCH: compatibility_statement_form",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::HybridDualCombiner,
                ),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch {
                expected_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
                expected_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                actual_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                expected_hash_to_scalar: None,
                actual_hash_to_scalar: None,
                expected_target_group_encoding: None,
                actual_target_group_encoding: None,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-SUITE-COLLABORATOR-MISMATCH: proof_construction",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                proof_construction: Some(
                    SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr,
                ),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch {
                expected_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                expected_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                actual_proof_construction:
                    SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr,
                expected_hash_to_scalar: None,
                actual_hash_to_scalar: None,
                expected_target_group_encoding: None,
                actual_target_group_encoding: None,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-SUITE-COLLABORATOR-MISMATCH: hash_to_scalar",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                hash_to_scalar: Some(Some(SuiteHashToScalarIdentifier::CShake256Wide)),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch {
                expected_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                expected_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                actual_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                expected_hash_to_scalar: None,
                actual_hash_to_scalar: Some(SuiteHashToScalarIdentifier::CShake256Wide),
                expected_target_group_encoding: None,
                actual_target_group_encoding: None,
            },
        },
        CompanionRefusalRow {
            label: "BRANCH-ACCEPT-COMPANION-SUITE-COLLABORATOR-MISMATCH: target_group_encoding",
            companion_overrides: DeliveryProofCompanionFormsOverrides {
                target_group_encoding: Some(Some(
                    SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                )),
                ..Default::default()
            },
            expected_refusal: DeliveryProofCompositionRefusal::CompanionSuiteCollaboratorMismatch {
                expected_statement_form:
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                expected_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                actual_proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                expected_hash_to_scalar: None,
                actual_hash_to_scalar: None,
                expected_target_group_encoding: None,
                actual_target_group_encoding: Some(
                    SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                ),
            },
        },
    ];

    for row in rows {
        let params = build_delivery_proof_acceptance_params(
            DeliveryProofAcceptanceParamsOverrides::default(),
        );
        let payload =
            build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
                input_forms: None,
                companion_forms: Some(Some(build_delivery_proof_companion_forms(
                    row.companion_overrides,
                ))),
            });

        // Act
        let outcome = accept_delivery_proof_forms(&deps, params, payload);

        // Assert
        assert_eq!(outcome, Err(row.expected_refusal), "{}", row.label);
    }
} // accept_refuses_companion_kem_envelope_chain_verifier_and_suite_collaborator_mismatches

/// Covers: CR-09, IC-05, S32, BRANCH-ACCEPTED-FORMS-PROJECTIONS-AND-EXPECTED-COMPANION
/// Contract: every projection getter and expected_companion_forms(&self) on DeliveryProofAcceptedForms returns the resolved stage's closed identifiers, descriptors, flags, BTreeSet constraints/collaborators/inheritance, and coherent DeliveryProofCompanionForms without reading payload bytes, and both accept_delivery_proof_forms and mock_accept_delivery_proof_forms satisfy DeliveryProofAcceptanceFn.
/// Arrange: admitted DualLnp22SchnorrBls12_381 ProveTransfer Resale case on ChainPq and standalone mock_accept_delivery_proof_forms function pointer.
/// Act: invoke accept_delivery_proof_forms via DeliveryProofAcceptanceFn, call every projection getter and expected_companion_forms(), re-submit expected_companion_forms() to accept_delivery_proof_forms, and invoke mock_accept_delivery_proof_forms.
/// Assert: every projection matches its independent expected production value, expected_companion_forms() re-admits identically, and mock_accept_delivery_proof_forms returns default built accepted forms.
#[test]
fn accepted_forms_projections_and_expected_companion_roundtrip_without_payload_bytes() {
    // Arrange
    let prod_fn: DeliveryProofAcceptanceFn = accept_delivery_proof_forms;
    let mock_fn: DeliveryProofAcceptanceFn = mock_accept_delivery_proof_forms;
    let deps = build_delivery_proof_acceptance_deps(DeliveryProofAcceptanceDepsOverrides);
    let expected_plan =
        build_delivery_proof_stage_plan_params(DeliveryProofStagePlanParamsOverrides {
            operation: Some(DeliveryProofOperationKind::ProveTransfer),
            purpose: Some(DeliveryPurpose::Resale),
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
        });
    let case = build_delivery_proof_acceptance_case(DeliveryProofAcceptanceCaseOverrides {
        params: Some(build_delivery_proof_acceptance_params(
            DeliveryProofAcceptanceParamsOverrides {
                declaration: Some(build_delivery_proof_member_declaration(
                    DeliveryProofMemberDeclarationOverrides {
                        identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
                        ..Default::default()
                    },
                )),
                plan_params: Some(expected_plan),
            },
        )),
        payload: None,
    });

    // Act
    let accepted = prod_fn(&deps, case.params.clone(), case.payload)
        .expect("Alternative D ProveTransfer case admitted");
    let projected_companion = accepted.expected_companion_forms();
    let roundtrip = prod_fn(
        &deps,
        case.params,
        build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides {
            input_forms: Some(case.payload.input_forms),
            companion_forms: Some(Some(projected_companion)),
        }),
    )
    .expect("projected expected_companion_forms re-admits cleanly");
    let mocked = mock_fn(
        &deps,
        build_delivery_proof_acceptance_params(DeliveryProofAcceptanceParamsOverrides::default()),
        build_delivery_proof_acceptance_payload(DeliveryProofAcceptancePayloadOverrides::default()),
    )
    .expect("mock_accept_delivery_proof_forms returns Ok");

    // Assert
    assert_eq!(
        accepted.member_identifier(),
        DeliveryProofIdentifier::DualLnp22SchnorrBls12_381
    );
    assert_eq!(accepted.plan_params(), expected_plan);
    assert_eq!(accepted.slot_profile(), &accepted.slot_profile);
    assert_eq!(
        accepted.output_form(),
        DeliveryProofOutputForm::EmittedDeliveryProof {
            proof_form: DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        }
    );
    assert_eq!(
        accepted.statement_form(),
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
    );
    assert_eq!(
        accepted.proof_form(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
    );
    assert_eq!(
        accepted.verifier_form(),
        VerifierForm::AlternativeDConjunctiveRegimeB
    );
    assert_eq!(
        accepted.statement_version(),
        DeliveryStatementVersion::AlternativeDConjunctive
    );
    assert_eq!(
        accepted.credential_form(),
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(accepted.identity_scope(), IdentityScope::Entitlement);
    assert_eq!(
        accepted.capability_choice(),
        AlgebraicCapabilityChoice::DualModuleLweBls12_381
    );
    assert_eq!(
        accepted.envelope_algebra(),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
    );
    assert_eq!(accepted.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(
        accepted.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        accepted.entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        accepted.interval_forms(),
        DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
            new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        }
    );
    assert!(accepted.chains_previous_envelope());
    assert!(accepted.carries_shared_t3_context_digest());
    assert!(accepted.consumes_single_use_inputs());
    assert_eq!(
        accepted.crash_repetition_policy(),
        DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
    );
    assert_eq!(accepted.cross_slot_constraints().len(), 4);
    assert_eq!(accepted.collaborator_expectations().len(), 6);
    assert_eq!(accepted.output_inheritance().len(), 7);
    assert_eq!(
        projected_companion.compatibility_statement_form,
        CompatibilityStatementFormDescriptor::HybridDualCombiner
    );
    assert_eq!(
        projected_companion.hash_to_scalar,
        Some(SuiteHashToScalarIdentifier::CShake256Wide)
    );
    assert_eq!(
        projected_companion.target_group_encoding,
        Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537)
    );
    assert_eq!(roundtrip, accepted);
    assert_eq!(
        mocked,
        build_delivery_proof_accepted_forms(DeliveryProofAcceptedFormsOverrides::default())
    );
} // accepted_forms_projections_and_expected_companion_roundtrip_without_payload_bytes
