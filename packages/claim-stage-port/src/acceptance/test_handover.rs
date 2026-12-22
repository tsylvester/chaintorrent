//! Unit tests for optional `CD-06` encrypted handover-secret and handover-proof refusal checks in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseScope;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IssuanceSecretFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageMemberDeclarationOverrides,
    ClaimStagePlanParametersOverrides, IssuanceHandoverPolicy,
    build_claim_stage_member_declaration, build_claim_stage_plan_parameters,
};

use super::admit_claim_stage_composition;
use super::interface::ClaimStageCompositionRefusal;
use super::mock::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageInputFormsOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_input_forms,
};

/// Covers: IC-05, CD-06, BRANCH-ADMIT-HANDOVER-SECRET-REFUSED, BRANCH-ADMIT-HANDOVER-PROOF-REFUSED
/// Contract: admit_claim_stage_composition refuses all six HandoverSecret custody/scope/algebra/release/chain invariants and all four HandoverProof internal and cross-slot pairing invariants in exact order.
/// Arrange: ClaimEscrow with EncryptedWithCompatibilityProof handover policy, mutating HandoverSecret and HandoverProof across every refusal branch.
/// Act: invoke admit_claim_stage_composition for each refusal case.
/// Assert: returns exact whole-error handover refusal variants.
#[test]
fn refuses_all_handover_secret_and_handover_proof_violations() {
    // Arrange
    let decl =
        build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides::default());
    let plan_pq =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let plan_dual =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    issuance_handover_policy: Some(
                        IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                    ),
                    ..Default::default()
                },
            )),
            release_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
            ..Default::default()
        });

    let valid_secret = ClaimStageInputFormDescriptor::HandoverSecret {
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        secret_material_kind: SecretMaterialKind::IssuanceSecret,
        secret_custody_class: SecretCustodyClass::CustodyProtected,
        single_use_scope: SingleUseScope::AssetScope,
        handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
    };
    let valid_proof = ClaimStageInputFormDescriptor::HandoverProof {
        statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
    };

    let secret_cases = [
        (
            "handover_secret_wrong_material_kind",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                secret_material_kind: SecretMaterialKind::PieceGroupKey,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            ClaimStageCompositionRefusal::InvalidHandoverSecretCustody {
                actual_material_kind: SecretMaterialKind::PieceGroupKey,
                actual_custody_class: SecretCustodyClass::CustodyProtected,
            },
        ),
        (
            "handover_secret_memory_only_custody",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::MemoryOnly,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            ClaimStageCompositionRefusal::InvalidHandoverSecretCustody {
                actual_material_kind: SecretMaterialKind::IssuanceSecret,
                actual_custody_class: SecretCustodyClass::MemoryOnly,
            },
        ),
        (
            "handover_secret_wrong_single_use_scope",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::EntitlementScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            ClaimStageCompositionRefusal::InvalidHandoverSingleUseScope {
                actual_scope: SingleUseScope::EntitlementScope,
            },
        ),
        (
            "handover_secret_requires_asset_identity_scope",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            ClaimStageCompositionRefusal::HandoverIssuanceSecretRequiresAssetScope {
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
            },
        ),
        (
            "handover_secret_refuses_pairwise_algebra",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMustBeRecipientDelivery {
                envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            },
        ),
        (
            "handover_secret_release_disallows_classical",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_pq,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            ClaimStageCompositionRefusal::ReleaseFormDisallowsCompatibilityStatement {
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            },
        ),
        (
            "handover_secret_chain_pq_disallows_bls12_381",
            "BRANCH-ADMIT-HANDOVER-SECRET-REFUSED",
            &plan_dual,
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
            ClaimStageCompositionRefusal::ChainFormsDisallowsCapabilityChoice {
                slot: ClaimStageInputSlot::HandoverSecret,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            },
        ),
    ];

    let proof_cases = [
        (
            "handover_proof_form_mismatch",
            "BRANCH-ADMIT-HANDOVER-PROOF-REFUSED",
            valid_secret,
            ClaimStageInputFormDescriptor::HandoverProof {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            },
            ClaimStageCompositionRefusal::HandoverProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            },
        ),
        (
            "handover_verifier_form_mismatch",
            "BRANCH-ADMIT-HANDOVER-PROOF-REFUSED",
            valid_secret,
            ClaimStageInputFormDescriptor::HandoverProof {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
            ClaimStageCompositionRefusal::HandoverVerifierFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                actual_verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
        ),
        (
            "handover_secret_proof_credential_mismatch",
            "BRANCH-ADMIT-HANDOVER-PROOF-REFUSED",
            valid_secret,
            ClaimStageInputFormDescriptor::HandoverProof {
                statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                proof_form: DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
                verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
            },
            ClaimStageCompositionRefusal::HandoverSecretProofCredentialMismatch {
                issuance_secret_credential_form: CredentialForm::C12MpCat5Asset,
                proof_credential_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "handover_envelope_algebra_mismatch",
            "BRANCH-ADMIT-HANDOVER-PROOF-REFUSED",
            ClaimStageInputFormDescriptor::HandoverSecret {
                issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                secret_material_kind: SecretMaterialKind::IssuanceSecret,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
                single_use_scope: SingleUseScope::AssetScope,
                handover_envelope_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            },
            valid_proof,
            ClaimStageCompositionRefusal::HandoverEnvelopeAlgebraMismatch {
                handover_envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                proof_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            },
        ),
    ];

    // Act
    for (case_name, branch_tag, plan, secret_desc, expected_err) in secret_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(ClaimStageInputSlot::HandoverSecret, secret_desc);
        slots.insert(ClaimStageInputSlot::HandoverProof, valid_proof);
        let result = admit_claim_stage_composition(
            &decl,
            plan,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }

    for (case_name, branch_tag, secret_desc, proof_desc, expected_err) in proof_cases {
        let mut slots =
            build_claim_stage_input_forms(ClaimStageInputFormsOverrides::default()).slots;
        slots.insert(ClaimStageInputSlot::HandoverSecret, secret_desc);
        slots.insert(ClaimStageInputSlot::HandoverProof, proof_desc);
        let result = admit_claim_stage_composition(
            &decl,
            &plan_pq,
            &build_claim_stage_input_forms(ClaimStageInputFormsOverrides { slots: Some(slots) }),
        );
        // Assert
        assert_eq!(result, Err(expected_err), "case {case_name} ({branch_tag})");
    }
} // refuses_all_handover_secret_and_handover_proof_violations
