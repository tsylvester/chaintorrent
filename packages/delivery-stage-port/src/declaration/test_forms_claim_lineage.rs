//! Unit tests for [`ClaimLineageForm`] constructor validation and projections in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ClaimLineageForm, ClaimLineageMode, DeliveryStageDeclarationError, DeliveryStageOperationKind,
};
use super::mock::{
    ClaimLineageFormConstructorParamsOverrides, build_claim_lineage_form_constructor_params,
};

/// Covers: CD-06, BRANCH-CLAIM-LINEAGE-VOUCHER-MISMATCH
/// Contract: ClaimLineageForm::try_new refuses claim-voucher forms whose principal width disagrees with chain_forms.
/// Arrange: ChainPq ClaimLineageFormConstructorParams with BaseDualSigned claim voucher.
/// Act: call ClaimLineageForm::try_new.
/// Assert: returns Err(ClaimVoucherFormMismatch).
#[test]
fn claim_lineage_form_refuses_mismatched_voucher_principal_form() {
    // Arrange
    let params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            claim_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            ..Default::default()
        });

    // Act
    let result = ClaimLineageForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::ClaimVoucherFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            claim_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        })
    );
} // claim_lineage_form_refuses_mismatched_voucher_principal_form

/// Covers: CD-06, BRANCH-CLAIM-LINEAGE-SIGNED-INTENT-MISMATCH
/// Contract: ClaimLineageForm::try_new refuses signed-intent forms whose principal width disagrees with chain_forms.
/// Arrange: ChainPq ClaimLineageFormConstructorParams with EvmEip712 signed intent.
/// Act: call ClaimLineageForm::try_new.
/// Assert: returns Err(SignedIntentFormMismatch).
#[test]
fn claim_lineage_form_refuses_mismatched_signed_intent() {
    // Arrange
    let params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        });

    // Act
    let result = ClaimLineageForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::SignedIntentFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
} // claim_lineage_form_refuses_mismatched_signed_intent

/// Covers: CD-06, BRANCH-CLAIM-LINEAGE-INCOMPATIBLE-PARAMETER-SETS
/// Contract: ClaimLineageForm::try_new refuses source or claimant parameter-set forms disallowed on chain_forms.
/// Arrange: two ChainPq ClaimLineageFormConstructorParams with classical source vs classical claimant parameter sets.
/// Act: invoke ClaimLineageForm::try_new on both.
/// Assert: each returns IncompatibleChainFormsForCapability for the offending parameter set.
#[test]
fn claim_lineage_form_refuses_incompatible_source_or_claimant_parameter_sets() {
    // Arrange
    let bad_source =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            source_parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            ..Default::default()
        });
    let bad_claimant =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            claimant_parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
            ..Default::default()
        });

    // Act
    let source_res = ClaimLineageForm::try_new(bad_source);
    let claimant_res = ClaimLineageForm::try_new(bad_claimant);

    // Assert
    assert_eq!(
        source_res,
        Err(
            DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        claimant_res,
        Err(
            DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bn254,
            }
        )
    );
} // claim_lineage_form_refuses_incompatible_source_or_claimant_parameter_sets

/// Covers: CD-06, BRANCH-CLAIM-LINEAGE-DISALLOWED-COMMITMENT-SCHEME
/// Contract: ClaimLineageForm::try_new refuses Blake3Bao1k sidecar commitment schemes on ChainPq.
/// Arrange: ChainPq ClaimLineageFormConstructorParams with CommitmentSchemeId::Blake3Bao1k.
/// Act: call ClaimLineageForm::try_new.
/// Assert: returns Err(DisallowedCommitmentSchemeForChainForms { chain_forms: ChainPq, commitment_scheme: Blake3Bao1k }).
#[test]
fn claim_lineage_form_refuses_non_ct_merkle_commitment_on_chain_pq() {
    // Arrange
    let params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            sidecar_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        });

    // Act
    let result = ClaimLineageForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::DisallowedCommitmentSchemeForChainForms {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
} // claim_lineage_form_refuses_non_ct_merkle_commitment_on_chain_pq

/// Covers: CD-06, CD-08, BRANCH-CLAIM-LINEAGE-HANDOVER-SCOPE-REFUSED
/// Contract: ClaimLineageForm::try_new refuses IssuanceSecretHandover when source_parameter_set_form is not IdentityScope::Asset.
/// Arrange: IssuanceSecretHandover with AlternativeDDualEntitlement source parameter set.
/// Act: call ClaimLineageForm::try_new.
/// Assert: returns Err(EscrowHandoverRequiresAssetScope).
#[test]
fn claim_lineage_form_refuses_escrow_handover_for_entitlement_source() {
    // Arrange
    let params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
            source_parameter_set_form: Some(
                ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            ),
            replacement_statement_form: Some(None),
            ..Default::default()
        });

    // Act
    let result = ClaimLineageForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::EscrowHandoverRequiresAssetScope {
                source_parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                actual_scope: IdentityScope::Entitlement,
            }
        )
    );
} // claim_lineage_form_refuses_escrow_handover_for_entitlement_source

/// Covers: CD-03, CD-06, LC-11, BRANCH-CLAIM-LINEAGE-REPLACEMENT-STATEMENT-MISSING
/// Contract: ClaimLineageForm::try_new refuses VoluntaryReplacement when replacement_statement_form is None.
/// Arrange: VoluntaryReplacement ClaimLineageFormConstructorParams with replacement_statement_form = None.
/// Act: call ClaimLineageForm::try_new.
/// Assert: returns Err(ReplacementStatementFormMissing).
#[test]
fn claim_lineage_form_refuses_missing_replacement_statement() {
    // Arrange
    let params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::VoluntaryReplacement),
            replacement_statement_form: Some(None),
            ..Default::default()
        });

    // Act
    let result = ClaimLineageForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::ReplacementStatementFormMissing)
    );
} // claim_lineage_form_refuses_missing_replacement_statement

/// Covers: CD-06, BRANCH-CLAIM-LINEAGE-REPLACEMENT-STATEMENT-UNEXPECTED
/// Contract: ClaimLineageForm::try_new refuses a present replacement_statement_form on SidecarAddition, IssuanceSecretHandover, and ParameterSetRetirement.
/// Arrange: three non-replacement ClaimLineageFormConstructorParams carrying Some(UnchainedLnp22Cat5RegimeBAsset).
/// Act: invoke ClaimLineageForm::try_new on all three modes.
/// Assert: every mode returns ReplacementStatementFormUnexpected naming that mode and statement form.
#[test]
fn claim_lineage_form_refuses_unexpected_replacement_statement_on_non_replacement_modes() {
    // Arrange
    let stmt = DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset;
    let cases = [
        ClaimLineageMode::SidecarAddition,
        ClaimLineageMode::IssuanceSecretHandover,
        ClaimLineageMode::ParameterSetRetirement,
    ]
    .map(|mode| {
        (
            mode,
            build_claim_lineage_form_constructor_params(
                ClaimLineageFormConstructorParamsOverrides {
                    lineage_mode: Some(mode),
                    replacement_statement_form: Some(Some(stmt)),
                    ..Default::default()
                },
            ),
        )
    });

    // Act
    let results = cases.map(|(mode, params)| (mode, ClaimLineageForm::try_new(params)));

    // Assert
    for (mode, result) in results {
        assert_eq!(
            result,
            Err(
                DeliveryStageDeclarationError::ReplacementStatementFormUnexpected {
                    lineage_mode: mode,
                    statement_form: stmt,
                }
            )
        );
    }
} // claim_lineage_form_refuses_unexpected_replacement_statement_on_non_replacement_modes

/// Covers: CD-03, CD-06, BRANCH-CLAIM-LINEAGE-REPLACEMENT-STATEMENT-INVALID
/// Contract: ClaimLineageForm::try_new refuses VoluntaryReplacement statements that disallow Replacement or disagree with claimant_parameter_set_form.
/// Arrange: one transfer-only replacement statement (disallows Replacement) and one mismatched-credential statement (Cat3 vs Cat5 claimant).
/// Act: call ClaimLineageForm::try_new on both.
/// Assert: returns PurposeDisallowedForStatementForm and ReplacementStatementCredentialMismatch respectively.
#[test]
fn claim_lineage_form_refuses_invalid_replacement_statement_purpose_or_credential() {
    // Arrange
    let disallowed_purpose =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::VoluntaryReplacement),
            claimant_parameter_set_form: Some(
                ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            ),
            replacement_statement_form: Some(Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            )),
            ..Default::default()
        });
    let credential_mismatch =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::VoluntaryReplacement),
            claimant_parameter_set_form: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            replacement_statement_form: Some(Some(
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
            )),
            ..Default::default()
        });

    // Act
    let purpose_res = ClaimLineageForm::try_new(disallowed_purpose);
    let cred_res = ClaimLineageForm::try_new(credential_mismatch);

    // Assert
    assert_eq!(
        purpose_res,
        Err(
            DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                operation_kind: DeliveryStageOperationKind::ClaimLineage,
                expected_purpose: DeliveryPurpose::Replacement,
                statement_form:
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            }
        )
    );
    assert_eq!(
        cred_res,
        Err(
            DeliveryStageDeclarationError::ReplacementStatementCredentialMismatch {
                claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                statement_credential_form: CredentialForm::C12MpCat3Asset,
            }
        )
    );
} // claim_lineage_form_refuses_invalid_replacement_statement_purpose_or_credential

/// Covers: CD-03, CD-06, LC-11, BRANCH-CLAIM-LINEAGE-FORM-VALID
/// Contract: ClaimLineageForm::try_new constructs valid forms for all four modes projecting exact replay mode, zero-reencryption, replacement proof, retirement, and First Finder presence flags.
/// Arrange: valid parameter sets for VoluntaryReplacement, IssuanceSecretHandover, SidecarAddition, and ParameterSetRetirement.
/// Act: construct all four forms via ClaimLineageForm::try_new and read all accessors.
/// Assert: VoucherIdentifier and preserves_ciphertext_without_reencryption hold across all four; proof is Some solely on VoluntaryReplacement; requires_first_finder_presence holds solely on IssuanceSecretHandover; requires_zero_live_entitlements holds solely on ParameterSetRetirement.
#[test]
fn claim_lineage_form_valid_projects_all_four_modes() {
    // Arrange
    let replacement_params = build_claim_lineage_form_constructor_params(Default::default());
    let handover_params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
            replacement_statement_form: Some(None),
            ..Default::default()
        });
    let sidecar_params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::SidecarAddition),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            claim_voucher_form: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            source_parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            claimant_parameter_set_form: Some(
                ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement,
            ),
            sidecar_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            replacement_statement_form: Some(None),
        });
    let retirement_params =
        build_claim_lineage_form_constructor_params(ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
            replacement_statement_form: Some(None),
            ..Default::default()
        });

    // Act
    let replacement =
        ClaimLineageForm::try_new(replacement_params).expect("valid VoluntaryReplacement form");
    let handover =
        ClaimLineageForm::try_new(handover_params).expect("valid IssuanceSecretHandover form");
    let sidecar =
        ClaimLineageForm::try_new(sidecar_params).expect("valid EVM SidecarAddition form");
    let retirement =
        ClaimLineageForm::try_new(retirement_params).expect("valid ParameterSetRetirement form");

    // Assert
    assert_eq!(
        replacement.lineage_mode(),
        ClaimLineageMode::VoluntaryReplacement
    );
    assert_eq!(
        replacement.chain_forms(),
        SuiteChainFormsIdentifier::ChainPq
    );
    assert_eq!(
        replacement.claim_voucher_form(),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
    assert_eq!(
        replacement.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        replacement.source_parameter_set_form(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        replacement.claimant_parameter_set_form(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        replacement.sidecar_commitment_scheme(),
        CommitmentSchemeId::CtMerkle512_4kV1
    );
    assert_eq!(
        replacement.replacement_statement_form(),
        Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset)
    );
    assert_eq!(
        replacement.replacement_proof_form(),
        Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB)
    );
    assert_eq!(
        replacement.replay_keying_mode(),
        ReplayKeyingModeIdentifier::VoucherIdentifier
    );
    assert!(replacement.preserves_ciphertext_without_reencryption());
    assert!(!replacement.requires_zero_live_entitlements());
    assert!(!replacement.requires_first_finder_presence());

    assert!(handover.requires_first_finder_presence());
    assert_eq!(handover.replacement_proof_form(), None);
    assert!(!sidecar.requires_first_finder_presence());
    assert_eq!(
        sidecar.sidecar_commitment_scheme(),
        CommitmentSchemeId::Blake3Bao1k
    );
    assert!(retirement.requires_zero_live_entitlements());
    assert!(!retirement.requires_first_finder_presence());
    assert!(retirement.preserves_ciphertext_without_reencryption());
} // claim_lineage_form_valid_projects_all_four_modes
