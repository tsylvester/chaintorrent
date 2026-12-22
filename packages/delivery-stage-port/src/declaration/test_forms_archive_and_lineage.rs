//! Unit tests for [`ArchiveEnvelopePickupForm`] and unified [`DeliveryStageFormDescriptor`] projections in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
};

use super::interface::{
    ArchiveEnvelopePickupForm, ArchiveRecoveryChannel, ClaimLineageMode,
    DeliveryStageDeclarationError, DeliveryStageFormDescriptor, DeliveryStageOperationKind,
};
use super::mock::{
    ArchiveEnvelopePickupFormConstructorParamsOverrides,
    ClaimLineageFormConstructorParamsOverrides, ResaleTransferFormConstructorParamsOverrides,
    build_archive_envelope_pickup_form, build_archive_envelope_pickup_form_constructor_params,
    build_asset_scope_grant_form, build_claim_lineage_form, build_mint_delivery_form,
    build_resale_transfer_form,
};

/// Covers: CD-04, BRANCH-ARCHIVE-FORM-PAIRWISE-ENVELOPE-REFUSED
/// Contract: ArchiveEnvelopePickupForm::try_new refuses Q17g pairwise device-sync envelope forms.
/// Arrange: ArchiveEnvelopePickupFormConstructorParams with MlKem1024PairwiseSecretSync and MlKem1024P384PairwiseSecretSync.
/// Act: invoke ArchiveEnvelopePickupForm::try_new on both pairwise forms.
/// Assert: both return Err(PairwiseEnvelopeFormDisallowedForArchive { envelope_form }).
#[test]
fn archive_form_refuses_pairwise_device_sync_envelopes() {
    // Arrange
    let pure = build_archive_envelope_pickup_form_constructor_params(
        ArchiveEnvelopePickupFormConstructorParamsOverrides {
            envelope_form: Some(EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync),
            ..Default::default()
        },
    );
    let hybrid = build_archive_envelope_pickup_form_constructor_params(
        ArchiveEnvelopePickupFormConstructorParamsOverrides {
            envelope_form: Some(EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync),
            ..Default::default()
        },
    );

    // Act
    let pure_res = ArchiveEnvelopePickupForm::try_new(pure);
    let hybrid_res = ArchiveEnvelopePickupForm::try_new(hybrid);

    // Assert
    assert_eq!(
        pure_res,
        Err(
            DeliveryStageDeclarationError::PairwiseEnvelopeFormDisallowedForArchive {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            }
        )
    );
    assert_eq!(
        hybrid_res,
        Err(
            DeliveryStageDeclarationError::PairwiseEnvelopeFormDisallowedForArchive {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
            }
        )
    );
} // archive_form_refuses_pairwise_device_sync_envelopes

/// Covers: CD-04, BRANCH-ARCHIVE-FORM-INCOMPATIBLE-CHAIN-FORMS
/// Contract: ArchiveEnvelopePickupForm::try_new refuses classical pairing envelopes on ChainPqEnvelopeRoot.
/// Arrange: ChainPqEnvelopeRoot with BonehBoyenBls12_381AssetElGamal envelope form.
/// Act: call ArchiveEnvelopePickupForm::try_new.
/// Assert: returns Err(IncompatibleChainFormsForCapability { chain_forms: ChainPq, capability_choice: Bls12_381 }).
#[test]
fn archive_form_refuses_classical_envelope_on_chain_pq_channel() {
    // Arrange
    let params = build_archive_envelope_pickup_form_constructor_params(
        ArchiveEnvelopePickupFormConstructorParamsOverrides {
            recovery_channel: Some(ArchiveRecoveryChannel::ChainPqEnvelopeRoot),
            envelope_form: Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            ..Default::default()
        },
    );

    // Act
    let result = ArchiveEnvelopePickupForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
} // archive_form_refuses_classical_envelope_on_chain_pq_channel

/// Covers: CD-04, BRANCH-ARCHIVE-FORM-VALID
/// Contract: ArchiveEnvelopePickupForm::try_new constructs a validated archive form projecting channel widths, credential form, scope, envelope algebra, and requires_recipient_envelope_secret == false.
/// Arrange: BaseCalldataLogs with BonehBoyenBls12_381EntitlementElGamal, PostGenesisPositive, and Settled tier.
/// Act: call ArchiveEnvelopePickupForm::try_new and inspect all accessors.
/// Assert: every accessor matches the declared Base EVM archive pickup projection.
#[test]
fn archive_form_valid_projects_channel_widths_and_envelope_metadata() {
    // Arrange
    let params = build_archive_envelope_pickup_form_constructor_params(
        ArchiveEnvelopePickupFormConstructorParamsOverrides {
            recovery_channel: Some(ArchiveRecoveryChannel::BaseCalldataLogs),
            envelope_form: Some(
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ),
            interval_form: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Settled),
        },
    );

    // Act
    let form = ArchiveEnvelopePickupForm::try_new(params).expect("valid EVM archive pickup form");

    // Assert
    assert_eq!(
        form.recovery_channel(),
        ArchiveRecoveryChannel::BaseCalldataLogs
    );
    assert_eq!(form.chain_forms(), SuiteChainFormsIdentifier::Evm);
    assert_eq!(form.principal_form(), PrincipalIdFormDescriptor::EvmBytes20);
    assert_eq!(
        form.entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        form.envelope_form(),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
    );
    assert_eq!(
        form.credential_form(),
        CredentialForm::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(form.identity_scope(), IdentityScope::Entitlement);
    assert_eq!(
        form.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
    );
    assert_eq!(
        form.interval_form(),
        IntervalIndexFormDescriptor::PostGenesisPositive
    );
    assert_eq!(
        form.minimum_settlement_tier(),
        SettlementTierIdentifier::Settled
    );
    assert!(!form.requires_recipient_envelope_secret());
} // archive_form_valid_projects_channel_widths_and_envelope_metadata

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, LC-11, BRANCH-UNIFIED-FORM-PROJECTIONS
/// Contract: DeliveryStageFormDescriptor delegates operation_kind, chain_forms, delivery_purpose, identity_scope, statement_form, verifier_form, requires_delivery_only_ownership_transition, and requires_previous_envelope_chain across all variants.
/// Arrange: Mint, chained ResaleTransfer, AssetScopeGrant, ArchiveEnvelopePickup, VoluntaryReplacement ClaimLineage, and SidecarAddition ClaimLineage variants.
/// Act: query all eight unified projection methods on each variant.
/// Assert: every projection matches its wrapped form, with SidecarAddition yielding identity_scope == None and requires_delivery_only_ownership_transition == false while chained ResaleTransfer yields requires_previous_envelope_chain == true.
#[test]
fn unified_form_descriptor_projects_all_operation_variants() {
    // Arrange
    let mint = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let chained_resale = DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(
        ResaleTransferFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            ),
            ..Default::default()
        },
    ));
    let grant = DeliveryStageFormDescriptor::AssetScopeGrant(build_asset_scope_grant_form(
        Default::default(),
    ));
    let archive = DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
        build_archive_envelope_pickup_form(Default::default()),
    );
    let replacement =
        DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(Default::default()));
    let sidecar = DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(
        ClaimLineageFormConstructorParamsOverrides {
            lineage_mode: Some(ClaimLineageMode::SidecarAddition),
            replacement_statement_form: Some(None),
            ..Default::default()
        },
    ));
    let forms = [mint, chained_resale, grant, archive, replacement, sidecar];

    // Act
    let actual = forms.map(|form| {
        (
            form.operation_kind(),
            form.chain_forms(),
            form.delivery_purpose(),
            form.identity_scope(),
            form.statement_form(),
            form.verifier_form(),
            form.requires_delivery_only_ownership_transition(),
            form.requires_previous_envelope_chain(),
        )
    });

    // Assert
    assert_eq!(
        actual,
        [
            (
                DeliveryStageOperationKind::Mint,
                SuiteChainFormsIdentifier::ChainPq,
                Some(DeliveryPurpose::Mint),
                Some(IdentityScope::Asset),
                Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
                Some(VerifierForm::Lnp22VeCat5RegimeB),
                true,
                false,
            ),
            (
                DeliveryStageOperationKind::ResaleTransfer,
                SuiteChainFormsIdentifier::ChainPq,
                Some(DeliveryPurpose::Resale),
                Some(IdentityScope::Entitlement),
                Some(DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer),
                Some(VerifierForm::AlternativeDConjunctiveRegimeB),
                true,
                true,
            ),
            (
                DeliveryStageOperationKind::AssetScopeGrant,
                SuiteChainFormsIdentifier::ChainPq,
                Some(DeliveryPurpose::Grant),
                Some(IdentityScope::Asset),
                Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
                Some(VerifierForm::Lnp22VeCat5RegimeB),
                true,
                false,
            ),
            (
                DeliveryStageOperationKind::ArchiveEnvelopePickup,
                SuiteChainFormsIdentifier::ChainPq,
                None,
                Some(IdentityScope::Asset),
                None,
                None,
                false,
                false,
            ),
            (
                DeliveryStageOperationKind::ClaimLineage,
                SuiteChainFormsIdentifier::ChainPq,
                Some(DeliveryPurpose::Replacement),
                Some(IdentityScope::Asset),
                Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
                Some(VerifierForm::Lnp22VeCat5RegimeB),
                true,
                false,
            ),
            (
                DeliveryStageOperationKind::ClaimLineage,
                SuiteChainFormsIdentifier::ChainPq,
                None,
                None,
                None,
                None,
                false,
                false,
            ),
        ]
    );
} // unified_form_descriptor_projects_all_operation_variants
