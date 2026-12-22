//! Unit tests for identifier semantic/custody projections and [`DeliveryStageDeclarationError`] formatting and source delegation in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ArchiveRecoveryChannel, ClaimLineageMode, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageDeclarationDomain, DeliveryStageDeclarationError, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageInnerFamilyRole, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot, DeliveryStageRefusalCapability,
    DeliveryStageSlotRelation, MAX_DECLARED_DELIVERY_FORMS,
};
use super::mock::{build_delivery_stage_output_inheritance, build_mint_delivery_form};

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, CD-08, BRANCH-OPERATION-KIND-PROJECTIONS
/// Contract: DeliveryStageOperationKind projects exact DeliveryPurpose, asset-scope mandate, and ownership-mutation booleans across all five variants.
/// Arrange: DeliveryStageOperationKind::ALL.
/// Act: evaluate delivery_purpose, requires_asset_identity_scope, and mutates_entitlement_ownership on each variant.
/// Assert: exact (purpose, asset_scope, mutates) triples match Mint, ResaleTransfer, AssetScopeGrant, ArchiveEnvelopePickup, and ClaimLineage.
#[test]
fn operation_kind_projects_purpose_scope_and_ownership_mutation() {
    // Arrange
    let variants = DeliveryStageOperationKind::ALL;

    // Act
    let actual = variants.map(|kind| {
        (
            kind.delivery_purpose(),
            kind.requires_asset_identity_scope(),
            kind.mutates_entitlement_ownership(),
        )
    });

    // Assert
    assert_eq!(
        actual,
        [
            (Some(DeliveryPurpose::Mint), false, true),
            (Some(DeliveryPurpose::Resale), false, true),
            (Some(DeliveryPurpose::Grant), true, true),
            (None, false, false),
            (None, false, false),
        ]
    );
} // operation_kind_projects_purpose_scope_and_ownership_mutation

/// Covers: CD-06, BRANCH-CLAIM-LINEAGE-MODE-PROJECTIONS
/// Contract: ClaimLineageMode projects Replacement purpose, proof requirement, ownership mutation solely on VoluntaryReplacement, zero-live-entitlements solely on ParameterSetRetirement, and zero-reencryption across all four variants.
/// Arrange: ClaimLineageMode::ALL.
/// Act: evaluate all five ClaimLineageMode projections on each variant.
/// Assert: each variant matches its exact declared five-tuple.
#[test]
fn claim_lineage_mode_projects_proof_retirement_and_zero_reencryption_rules() {
    // Arrange
    let modes = ClaimLineageMode::ALL;

    // Act
    let actual = modes.map(|mode| {
        (
            mode.delivery_purpose(),
            mode.requires_delivery_proof(),
            mode.requires_zero_live_entitlements(),
            mode.mutates_entitlement_ownership(),
            mode.preserves_ciphertext_without_reencryption(),
        )
    });

    // Assert
    assert_eq!(
        actual,
        [
            (None, false, false, false, true),
            (None, false, false, false, true),
            (Some(DeliveryPurpose::Replacement), true, false, true, true),
            (None, false, true, false, true),
        ]
    );
} // claim_lineage_mode_projects_proof_retirement_and_zero_reencryption_rules

/// Covers: CD-04, BRANCH-ARCHIVE-CHANNEL-PROJECTIONS
/// Contract: ArchiveRecoveryChannel maps BaseCalldataLogs to (Evm, EvmBytes20, EvmUint256) and ChainPqEnvelopeRoot to (ChainPq, ProtocolBytes64, ProtocolBytes64).
/// Arrange: ArchiveRecoveryChannel::ALL.
/// Act: evaluate chain_forms, principal_form, and entitlement_form on both channels.
/// Assert: both channels project exact SuiteChainFormsIdentifier, PrincipalIdFormDescriptor, and EntitlementIdFormDescriptor values.
#[test]
fn archive_recovery_channel_projects_chain_forms_and_identifier_widths() {
    // Arrange
    let channels = ArchiveRecoveryChannel::ALL;

    // Act
    let actual = channels.map(|ch| (ch.chain_forms(), ch.principal_form(), ch.entitlement_form()));

    // Assert
    assert_eq!(
        actual,
        [
            (
                SuiteChainFormsIdentifier::Evm,
                PrincipalIdFormDescriptor::EvmBytes20,
                EntitlementIdFormDescriptor::EvmUint256,
            ),
            (
                SuiteChainFormsIdentifier::ChainPq,
                PrincipalIdFormDescriptor::ProtocolBytes64,
                EntitlementIdFormDescriptor::ProtocolBytes64,
            ),
        ]
    );
} // archive_recovery_channel_projects_chain_forms_and_identifier_widths

/// Covers: LC-05, LC-11, BRANCH-FINALITY-AND-REFUSAL-PROJECTIONS
/// Contract: DeliveryStageFinalityMode and DeliveryStageRefusalCapability project exact finalizer/compensation, post-effect refusal, downstream placement, and post-admission refusal flags.
/// Arrange: DeliveryStageFinalityMode::ALL and DeliveryStageRefusalCapability::ALL.
/// Act: evaluate all projections on both closed enums.
/// Assert: Compensable alone requires finalizer/compensation and permits post-effect refusal; Terminal and Resumable require downstream placement; refusal capabilities separate NeverAfterAdmission, PreEffectOnly, and MayFollowOwnEffect.
#[test]
fn finality_mode_and_refusal_capability_project_saga_ordering_flags() {
    // Arrange
    let modes = DeliveryStageFinalityMode::ALL;
    let capabilities = DeliveryStageRefusalCapability::ALL;

    // Act
    let mode_flags = modes.map(|m| {
        (
            m.requires_finalizer_and_compensation(),
            m.permits_post_effect_refusal(),
            m.must_stand_downstream_of_other_refusal_stages(),
        )
    });
    let refusal_flags = capabilities.map(|c| {
        (
            c.can_raise_post_admission_refusal(),
            c.can_follow_own_effect(),
        )
    });

    // Assert
    assert_eq!(
        mode_flags,
        [
            (true, true, false),
            (false, false, true),
            (false, false, true),
        ]
    );
    assert_eq!(refusal_flags, [(false, false), (true, false), (true, true)]);
} // finality_mode_and_refusal_capability_project_saga_ordering_flags

/// Covers: CD-01, CD-02, CD-05, CD-06, LC-05, BRANCH-SLOT-CUSTODY-PROJECTIONS
/// Contract: DeliveryStageInputSlot and DeliveryStageOutputSlot classify single-use inputs, secret custody classes, secret material kinds, and output custody modes accurately across all variants.
/// Arrange: DeliveryStageInputSlot::ALL and DeliveryStageOutputSlot::ALL.
/// Act: query is_single_use, expected_secret_custody_class, expected_secret_material_kind on inputs and outcome_custody_mode, is_single_use_output on outputs.
/// Assert: exact classifications match every single input and output slot.
#[test]
fn input_and_output_slots_project_single_use_and_secret_custody_modes() {
    // Arrange
    let inputs = DeliveryStageInputSlot::ALL;
    let outputs = DeliveryStageOutputSlot::ALL;

    // Act
    let input_rows = inputs.map(|slot| {
        (
            slot.is_single_use(),
            slot.expected_secret_custody_class(),
            slot.expected_secret_material_kind(),
        )
    });
    let output_rows =
        outputs.map(|slot| (slot.outcome_custody_mode(), slot.is_single_use_output()));

    // Assert
    assert_eq!(
        input_rows,
        [
            (false, None, None),
            (false, None, None),
            (
                true,
                Some(SecretCustodyClass::CustodyProtected),
                Some(SecretMaterialKind::IssuanceSecret),
            ),
            (
                true,
                Some(SecretCustodyClass::MemoryOnly),
                Some(SecretMaterialKind::DecryptedCredential),
            ),
            (
                true,
                Some(SecretCustodyClass::MemoryOnly),
                Some(SecretMaterialKind::ProtocolWitness),
            ),
            (false, None, None),
            (false, None, None),
            (false, None, None),
            (
                true,
                Some(SecretCustodyClass::MemoryOnly),
                Some(SecretMaterialKind::ProtocolWitness),
            ),
            (false, None, None),
            (true, None, None),
            (false, None, None),
            (true, None, None),
            (false, None, None),
            (false, None, None),
        ]
    );
    assert_eq!(
        output_rows,
        [
            (OutputSlotCustodyMode::PublicMultiUse, false),
            (OutputSlotCustodyMode::PublicMultiUse, false),
            (OutputSlotCustodyMode::PublicMultiUse, false),
            (OutputSlotCustodyMode::PublicMultiUse, false),
            (OutputSlotCustodyMode::PublicMultiUse, false),
            (OutputSlotCustodyMode::PublicMultiUse, false),
            (OutputSlotCustodyMode::EncryptedSingleUseClaimOnce, true),
            (OutputSlotCustodyMode::PublicMultiUse, false),
        ]
    );
} // input_and_output_slots_project_single_use_and_secret_custody_modes

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CD-01, CD-04, CD-06, CD-08, LC-05, LC-11, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: every DeliveryStageDeclarationError variant formats non-empty secret-free diagnostic text via Display, delegates Error::source solely on DeploymentIdentity(err), and is Send + Sync + 'static.
/// Arrange: one sample of every DeliveryStageDeclarationError variant including an upstream DeploymentIdentityError.
/// Act: format each variant via Display, query std::error::Error::source, and check Send + Sync + 'static.
/// Assert: Display is non-empty for all 33 variants, source() downcasts to DeploymentIdentityError solely on DeploymentIdentity, and source() is None on all 32 direct variants.
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<DeliveryStageDeclarationError>();
    let upstream = DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
        attempted_tier: SettlementTierIdentifier::Included,
    };
    let sample_form =
        DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default()));
    let sample_inheritance = build_delivery_stage_output_inheritance(Default::default());
    let direct_variants = [
        DeliveryStageDeclarationError::UnknownIdentifierName {
            domain: DeliveryStageDeclarationDomain::MemberIdentifier,
            unrecognized_name: String::from("bad_name"),
        },
        DeliveryStageDeclarationError::UnknownWireCode {
            domain: DeliveryStageDeclarationDomain::OperationKind,
            wire_code: 0_u8,
        },
        DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_purpose: DeliveryPurpose::Mint,
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
        },
        DeliveryStageDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
            statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            identity_scope: IdentityScope::Entitlement,
        },
        DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            capability_choice: AlgebraicCapabilityChoice::Bls12_381,
        },
        DeliveryStageDeclarationError::SignedIntentFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        },
        DeliveryStageDeclarationError::IncompatibleHashCardForm {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            identity_scope: IdentityScope::Entitlement,
            chain_forms: SuiteChainFormsIdentifier::Evm,
            is_priced: true,
        },
        DeliveryStageDeclarationError::PricedSettlementRequiresCaip19PaymentAsset {
            payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
        },
        DeliveryStageDeclarationError::PairwiseEnvelopeFormDisallowedForArchive {
            envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
        },
        DeliveryStageDeclarationError::ClaimVoucherFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            claim_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
        },
        DeliveryStageDeclarationError::DisallowedCommitmentSchemeForChainForms {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        DeliveryStageDeclarationError::ReplacementStatementFormMissing,
        DeliveryStageDeclarationError::ReplacementStatementFormUnexpected {
            lineage_mode: ClaimLineageMode::SidecarAddition,
            statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        },
        DeliveryStageDeclarationError::ReplacementStatementCredentialMismatch {
            claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            statement_credential_form: CredentialForm::C12MpCat3Asset,
        },
        DeliveryStageDeclarationError::EscrowHandoverRequiresAssetScope {
            source_parameter_set_form: ParameterSetFormDescriptor::AlternativeDDualEntitlement,
            actual_scope: IdentityScope::Entitlement,
        },
        DeliveryStageDeclarationError::CompensableFinalityRequiresFinalizerAndCompensation,
        DeliveryStageDeclarationError::NonCompensableFinalityForbidsCompensationOrFinalizer {
            finality_mode: DeliveryStageFinalityMode::Terminal,
        },
        DeliveryStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
            finality_mode: DeliveryStageFinalityMode::Resumable,
        },
        DeliveryStageDeclarationError::IncompatibleCrashRepetitionForFinality {
            finality_mode: DeliveryStageFinalityMode::Terminal,
            crash_repetition: DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
        },
        DeliveryStageDeclarationError::InvalidPrimaryExecutionScope {
            scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
        },
        DeliveryStageDeclarationError::AcceptedFormsCountOutOfBounds {
            actual_count: 0,
            max_count: MAX_DECLARED_DELIVERY_FORMS,
        },
        DeliveryStageDeclarationError::OperationKindMapMismatch {
            operation_kind: DeliveryStageOperationKind::Mint,
        },
        DeliveryStageDeclarationError::MissingRequiredInputSlot {
            operation_kind: DeliveryStageOperationKind::Mint,
            slot: DeliveryStageInputSlot::IssuanceSecret,
        },
        DeliveryStageDeclarationError::ForbiddenIssuanceSecretInputSlot {
            operation_kind: DeliveryStageOperationKind::ResaleTransfer,
        },
        DeliveryStageDeclarationError::MissingRequiredOutputSlot {
            operation_kind: DeliveryStageOperationKind::Mint,
            slot: DeliveryStageOutputSlot::DeliveredEnvelope,
        },
        DeliveryStageDeclarationError::MissingRequiredSlotRelation {
            relation: DeliveryStageSlotRelation::DeliveryOnlyOwnershipTransition,
        },
        DeliveryStageDeclarationError::EmptyOutputInheritances,
        DeliveryStageDeclarationError::DanglingOutputInheritance {
            inheritance: sample_inheritance,
        },
        DeliveryStageDeclarationError::DisallowedFinalityModeForOperation {
            operation_kind: DeliveryStageOperationKind::ArchiveEnvelopePickup,
            finality_mode: DeliveryStageFinalityMode::Terminal,
        },
        DeliveryStageDeclarationError::MissingRequiredInnerFamilyRole {
            role: DeliveryStageInnerFamilyRole::IdempotencyCustody,
        },
        DeliveryStageDeclarationError::EmptyAdmittedReleaseForms,
        DeliveryStageDeclarationError::ClassicalFormRequiresDualStageRelease { form: sample_form },
    ];
    let wrapped = DeliveryStageDeclarationError::DeploymentIdentity(upstream.clone());

    // Act
    let wrapped_text = wrapped.to_string();
    let wrapped_source = wrapped
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());

    // Assert
    assert!(wrapped_text.contains(&upstream.to_string()));
    assert_eq!(wrapped_source, Some(&upstream));
    assert_eq!(direct_variants.len(), 32);
    for variant in &direct_variants {
        let rendered = variant.to_string();
        assert!(!rendered.is_empty());
        assert!(variant.source().is_none());
    }
} // declaration_error_display_and_source_cover_all_variants
