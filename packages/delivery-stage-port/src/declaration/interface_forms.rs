//! Closed operation form descriptors, static finality declarations, static member declarations, constructor parameter structs, and return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    ArchiveRecoveryChannel, ClaimLineageMode, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityMode, DeliveryStageIdentifier, DeliveryStageInnerFamilyRole,
    DeliveryStageInputSlot, DeliveryStageOperationKind, DeliveryStageOutputInheritance,
    DeliveryStageOutputSlot, DeliveryStageRefusalCapability, DeliveryStageSlotRelation,
};
use super::interface_error::DeliveryStageDeclarationError;

/// Constructor parameters for [`MintDeliveryForm::try_new`] (`CD-01`, `CD-03`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MintDeliveryFormConstructorParams {
    /// Closed delivery-statement form descriptor (must admit `DeliveryPurpose::Mint`).
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Settlement chain-forms profile (`Evm` or `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Signed-intent form descriptor matching `chain_forms.principal_form()`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Deployment hash-card form descriptor compatible with scope, chain forms, and pricing.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Minimum settlement finality tier admitted for this mint deployment.
    pub minimum_settlement_tier: SettlementTierIdentifier,
    /// Whether this mint deployment is priced (`true`) or zero-price (`false`).
    pub is_priced: bool,
}

/// Two-arm constructor return type for [`MintDeliveryForm::try_new`].
pub type MintDeliveryFormTryNewReturn = Result<MintDeliveryForm, DeliveryStageDeclarationError>;

/// Validated closed form descriptor for interval-zero mint deliveries (`CD-01`, `CD-03`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-03, LC-11, BRANCH-MINT-FORM-VALID
/// // Contract: MintDeliveryForm::try_new validates compatible mint statement, chain-forms, signed-intent, hash-card, and settlement-tier parameters and projects exact plan-derived forms.
/// // Arrange: ChainPq UnchainedLnp22Cat5RegimeBAsset mint parameters with PqNativeMlDsa87, ExplicitPublisherPublicRightsHolder, Hard tier, and is_priced = true.
/// // Act: construct MintDeliveryForm via try_new and query proof_form and interval_form.
/// // Assert: proof_form is Lnp22VeCat5RegimeB and interval_form is GenesisZero.
/// use delivery_stage_port::declaration::{
///     DeliveryStageDeclarationError, MintDeliveryForm, MintDeliveryFormConstructorParams,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     IntervalIndexFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let params = MintDeliveryFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     is_priced: true,
/// };
///
/// // Act
/// let form = MintDeliveryForm::try_new(params)?;
///
/// // Assert
/// assert_eq!(form.proof_form(), DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB);
/// assert_eq!(form.interval_form(), IntervalIndexFormDescriptor::GenesisZero);
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MintDeliveryForm {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) hash_card_form: DeploymentHashCardFormDescriptor,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
    pub(super) is_priced: bool,
}

/// Constructor parameters for [`ResaleTransferForm::try_new`] (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResaleTransferFormConstructorParams {
    /// Closed delivery-statement form descriptor (must admit `DeliveryPurpose::Resale`).
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Settlement chain-forms profile (`Evm` or `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Signed-intent form descriptor matching `chain_forms.principal_form()`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Payment-asset form descriptor (`Caip19Native` or `Caip19ContractAsset` whenever `is_priced` is `true`).
    pub payment_asset_form: PaymentAssetIdFormDescriptor,
    /// Minimum settlement finality tier admitted for this resale settlement.
    pub minimum_settlement_tier: SettlementTierIdentifier,
    /// Whether this resale settlement is priced (`true`) or zero-price (`false`).
    pub is_priced: bool,
}

/// Two-arm constructor return type for [`ResaleTransferForm::try_new`].
pub type ResaleTransferFormTryNewReturn = Result<ResaleTransferForm, DeliveryStageDeclarationError>;

/// Validated closed form descriptor for secondary post-genesis resale deliveries (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-02, CD-03, LC-05, LC-11, BRANCH-RESALE-FORM-VALID
/// // Contract: ResaleTransferForm::try_new validates resale statement, chain forms, signed intent, CAIP-19 payment asset, and settlement tier, projecting PostGenesisPositive.
/// // Arrange: ChainPq priced ResaleTransferFormConstructorParams with Caip19Native and Hard tier.
/// // Act: construct ResaleTransferForm via try_new and inspect chains_previous_envelope and interval_form.
/// // Assert: unchained Lnp22Ve reports chains_previous_envelope() == false and interval_form() == PostGenesisPositive.
/// use delivery_stage_port::declaration::{
///     DeliveryStageDeclarationError, ResaleTransferForm, ResaleTransferFormConstructorParams,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
/// use protocol_products::deployment_identity::{
///     IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let params = ResaleTransferFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     is_priced: true,
/// };
///
/// // Act
/// let form = ResaleTransferForm::try_new(params)?;
///
/// // Assert
/// assert!(!form.chains_previous_envelope());
/// assert_eq!(form.interval_form(), IntervalIndexFormDescriptor::PostGenesisPositive);
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResaleTransferForm {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) payment_asset_form: PaymentAssetIdFormDescriptor,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
    pub(super) is_priced: bool,
}

/// Constructor parameters for [`AssetScopeGrantForm::try_new`] (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetScopeGrantFormConstructorParams {
    /// Closed delivery-statement form descriptor (must carry `IdentityScope::Asset` and admit `DeliveryPurpose::Grant`).
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Settlement chain-forms profile (`Evm` or `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Signed-intent form descriptor matching `chain_forms.principal_form()`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Deployment hash-card form descriptor compatible with chain forms and lattice algebra.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Minimum settlement finality tier admitted for this zero-price holder-assisted grant.
    pub minimum_settlement_tier: SettlementTierIdentifier,
}

/// Two-arm constructor return type for [`AssetScopeGrantForm::try_new`].
pub type AssetScopeGrantFormTryNewReturn =
    Result<AssetScopeGrantForm, DeliveryStageDeclarationError>;

/// Validated closed form descriptor for holder-assisted zero-price asset-scope grants (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-03, CD-05, CD-08, LC-11, BRANCH-GRANT-FORM-ENTITLEMENT-SCOPE-REFUSED, BRANCH-GRANT-FORM-VALID
/// // Contract: AssetScopeGrantForm::try_new admits Asset-scoped grant statements and refuses Entitlement-scoped statements with HolderAssistedGrantRefusedForEntitlementScope.
/// // Arrange: one Asset-scoped ChainPq grant and one Entitlement-scoped Alternative D statement.
/// // Act: invoke AssetScopeGrantForm::try_new on both parameter sets.
/// // Assert: Asset-scoped grant succeeds with SingleUseCommitMode::HolderAssistedGrantEmission while Entitlement-scoped fails with HolderAssistedGrantRefusedForEntitlementScope.
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use delivery_stage_port::declaration::{
///     AssetScopeGrantForm, AssetScopeGrantFormConstructorParams, DeliveryStageDeclarationError,
/// };
/// use protocol_products::compatibility_suite::{
///     DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::credential_forms::{CredentialForm, IdentityScope};
/// use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let valid_params = AssetScopeGrantFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let refused_params = AssetScopeGrantFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
///     ..valid_params
/// };
///
/// // Act
/// let grant = AssetScopeGrantForm::try_new(valid_params)?;
/// let refused = AssetScopeGrantForm::try_new(refused_params);
///
/// // Assert
/// assert_eq!(
///     grant.single_use_commit_mode(),
///     SingleUseCommitMode::HolderAssistedGrantEmission
/// );
/// assert!(!grant.requires_first_finder_presence());
/// assert_eq!(
///     refused,
///     Err(
///         DeliveryStageDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
///             statement_form: DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
///             credential_form: CredentialForm::AlternativeDDualEntitlement,
///             identity_scope: IdentityScope::Entitlement,
///         }
///     )
/// );
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetScopeGrantForm {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) hash_card_form: DeploymentHashCardFormDescriptor,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
}

/// Constructor parameters for [`ArchiveEnvelopePickupForm::try_new`] (`CD-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArchiveEnvelopePickupFormConstructorParams {
    /// Public archive recovery channel (`BaseCalldataLogs` or `ChainPqEnvelopeRoot`).
    pub recovery_channel: ArchiveRecoveryChannel,
    /// Recipient credential-envelope form descriptor (refusing `Q17g` pairwise sync forms).
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Target interval-index form descriptor.
    pub interval_form: IntervalIndexFormDescriptor,
    /// Minimum settlement finality tier required ahead of archive pickup.
    pub minimum_settlement_tier: SettlementTierIdentifier,
}

/// Two-arm constructor return type for [`ArchiveEnvelopePickupForm::try_new`].
pub type ArchiveEnvelopePickupFormTryNewReturn =
    Result<ArchiveEnvelopePickupForm, DeliveryStageDeclarationError>;

/// Validated closed form descriptor for public archive credential-envelope pickup (`CD-04`).
///
/// # Examples
///
/// ```
/// // Covers: CD-04, BRANCH-ARCHIVE-FORM-VALID
/// // Contract: ArchiveEnvelopePickupForm::try_new admits chain-compatible recipient envelopes and projects requires_recipient_envelope_secret == false.
/// // Arrange: ChainPqEnvelopeRoot with C12MpCat5AssetMlwe, UnconstrainedU64, and Hard tier.
/// // Act: construct ArchiveEnvelopePickupForm via try_new and inspect principal_form and requires_recipient_envelope_secret.
/// // Assert: principal_form is ProtocolBytes64 and requires_recipient_envelope_secret is false.
/// use delivery_stage_port::declaration::{
///     ArchiveEnvelopePickupForm, ArchiveEnvelopePickupFormConstructorParams,
///     ArchiveRecoveryChannel, DeliveryStageDeclarationError,
/// };
/// use protocol_products::deployment_identity::{
///     IntervalIndexFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
///
/// // Arrange
/// let params = ArchiveEnvelopePickupFormConstructorParams {
///     recovery_channel: ArchiveRecoveryChannel::ChainPqEnvelopeRoot,
///     envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
///     interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
/// };
///
/// // Act
/// let form = ArchiveEnvelopePickupForm::try_new(params)?;
///
/// // Assert
/// assert_eq!(form.principal_form(), PrincipalIdFormDescriptor::ProtocolBytes64);
/// assert!(!form.requires_recipient_envelope_secret());
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArchiveEnvelopePickupForm {
    pub(super) recovery_channel: ArchiveRecoveryChannel,
    pub(super) envelope_form: EnvelopeProductFormDescriptor,
    pub(super) credential_form: CredentialForm,
    pub(super) interval_form: IntervalIndexFormDescriptor,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
}

/// Constructor parameters for [`ClaimLineageForm::try_new`] (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimLineageFormConstructorParams {
    /// Closed claim-lineage sub-operation mode.
    pub lineage_mode: ClaimLineageMode,
    /// Settlement chain-forms profile (`Evm` or `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Claim-voucher form descriptor matching `chain_forms.principal_form()`.
    pub claim_voucher_form: ClaimVoucherFormDescriptor,
    /// Signed-intent form descriptor matching `chain_forms.principal_form()`.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Source parameter-set form descriptor admitted on `chain_forms`.
    pub source_parameter_set_form: ParameterSetFormDescriptor,
    /// Claimant parameter-set form descriptor admitted on `chain_forms`.
    pub claimant_parameter_set_form: ParameterSetFormDescriptor,
    /// Verified-streaming Merkle commitment scheme (`CtMerkle512_4kV1` mandated on `ChainPq`).
    pub sidecar_commitment_scheme: CommitmentSchemeId,
    /// Delivery statement form present if and only if `lineage_mode == ClaimLineageMode::VoluntaryReplacement`.
    pub replacement_statement_form: Option<DeliveryStatementFormDescriptor>,
}

/// Two-arm constructor return type for [`ClaimLineageForm::try_new`].
pub type ClaimLineageFormTryNewReturn = Result<ClaimLineageForm, DeliveryStageDeclarationError>;

/// Validated closed form descriptor for publisher claim-lineage transitions (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-03, CD-06, LC-11, BRANCH-CLAIM-LINEAGE-FORM-VALID
/// // Contract: ClaimLineageForm::try_new validates claim-lineage forms and preserves ciphertext without re-encryption across all four modes.
/// // Arrange: ChainPq SidecarAddition parameters with PqPureMlDsa87, PqNativeMlDsa87, C12MpCat5Asset, CtMerkle512_4kV1, and no replacement statement.
/// // Act: construct ClaimLineageForm via try_new and inspect replay_keying_mode and preserves_ciphertext_without_reencryption.
/// // Assert: replay_keying_mode is VoucherIdentifier and preserves_ciphertext_without_reencryption is true.
/// use delivery_stage_port::declaration::{
///     ClaimLineageForm, ClaimLineageFormConstructorParams, ClaimLineageMode,
///     DeliveryStageDeclarationError,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::ParameterSetFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let params = ClaimLineageFormConstructorParams {
///     lineage_mode: ClaimLineageMode::SidecarAddition,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     claim_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     source_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///     claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///     sidecar_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     replacement_statement_form: None,
/// };
///
/// // Act
/// let form = ClaimLineageForm::try_new(params)?;
///
/// // Assert
/// assert_eq!(form.replay_keying_mode(), ReplayKeyingModeIdentifier::VoucherIdentifier);
/// assert!(form.preserves_ciphertext_without_reencryption());
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimLineageForm {
    pub(super) lineage_mode: ClaimLineageMode,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) claim_voucher_form: ClaimVoucherFormDescriptor,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) source_parameter_set_form: ParameterSetFormDescriptor,
    pub(super) claimant_parameter_set_form: ParameterSetFormDescriptor,
    pub(super) sidecar_commitment_scheme: CommitmentSchemeId,
    pub(super) replacement_statement_form: Option<DeliveryStatementFormDescriptor>,
}

/// Unified closed operation form descriptor sum across all five `delivery-stage-port` operation kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageFormDescriptor {
    /// Interval-zero mint delivery form (`CD-01`, `CD-03`, `LC-11`).
    Mint(MintDeliveryForm),
    /// Secondary post-genesis resale transfer form (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
    ResaleTransfer(ResaleTransferForm),
    /// Holder-assisted zero-price asset-scope grant form (`CD-03`, `CD-05`, `CD-08`, `LC-11`).
    AssetScopeGrant(AssetScopeGrantForm),
    /// Public archive credential-envelope pickup form (`CD-04`).
    ArchiveEnvelopePickup(ArchiveEnvelopePickupForm),
    /// Publisher claim-lineage form (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
    ClaimLineage(ClaimLineageForm),
}

/// Constructor parameters for [`DeliveryStageFinalityDeclaration::try_new`] (`LC-05`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageFinalityDeclarationConstructorParams {
    /// Static saga finality mode (`Compensable`, `Terminal`, or `Resumable`).
    pub finality_mode: DeliveryStageFinalityMode,
    /// Crash-repetition recovery behavior compatible with `finality_mode`.
    pub crash_repetition: DeliveryStageCrashRepetitionBehavior,
    /// Post-admission refusal capability compatible with `finality_mode`.
    pub refusal_capability: DeliveryStageRefusalCapability,
    /// Whether this stage declares an idempotent finalizer hook (required for `Compensable`, forbidden otherwise).
    pub declares_idempotent_finalizer: bool,
    /// Whether this stage declares an idempotent compensation hook (required for `Compensable`, forbidden otherwise).
    pub declares_idempotent_compensation: bool,
    /// Primary execution idempotency scope (`StageExecution` or `InnerFamilyCall`).
    pub execution_scope_kind: ExecutionIdempotencyScopeKind,
    /// Durable settlement outcome-record schema version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Two-arm constructor return type for [`DeliveryStageFinalityDeclaration::try_new`].
pub type DeliveryStageFinalityDeclarationTryNewReturn =
    Result<DeliveryStageFinalityDeclaration, DeliveryStageDeclarationError>;

/// Validated static per-operation finality declaration (`LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-11, BRANCH-FINALITY-DECLARATION-VALID, BRANCH-FINALITY-POST-EFFECT-REFUSAL-NON-COMPENSABLE
/// // Contract: DeliveryStageFinalityDeclaration::try_new admits Compensable stages with both hooks and post-effect refusal while refusing post-effect refusal on Terminal stages.
/// // Arrange: one Compensable declaration with both hooks and one Terminal declaration attempting MayFollowOwnEffect.
/// // Act: invoke DeliveryStageFinalityDeclaration::try_new on both parameter values.
/// // Assert: Compensable succeeds with marks_effect_provisional_until_finalized() == true while Terminal fails with PostEffectRefusalRequiresCompensableFinality.
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
/// };
/// use delivery_stage_port::declaration::{
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageDeclarationError,
///     DeliveryStageFinalityDeclaration, DeliveryStageFinalityDeclarationConstructorParams,
///     DeliveryStageFinalityMode, DeliveryStageRefusalCapability,
/// };
///
/// // Arrange
/// let compensable_params = DeliveryStageFinalityDeclarationConstructorParams {
///     finality_mode: DeliveryStageFinalityMode::Compensable,
///     crash_repetition: DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
///     refusal_capability: DeliveryStageRefusalCapability::MayFollowOwnEffect,
///     declares_idempotent_finalizer: true,
///     declares_idempotent_compensation: true,
///     execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// };
/// let bad_terminal = DeliveryStageFinalityDeclarationConstructorParams {
///     finality_mode: DeliveryStageFinalityMode::Terminal,
///     crash_repetition: DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
///     refusal_capability: DeliveryStageRefusalCapability::MayFollowOwnEffect,
///     declares_idempotent_finalizer: false,
///     declares_idempotent_compensation: false,
///     execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
/// };
///
/// // Act
/// let compensable = DeliveryStageFinalityDeclaration::try_new(compensable_params)?;
/// let refused = DeliveryStageFinalityDeclaration::try_new(bad_terminal);
///
/// // Assert
/// assert!(compensable.marks_effect_provisional_until_finalized());
/// assert_eq!(
///     refused,
///     Err(
///         DeliveryStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
///             finality_mode: DeliveryStageFinalityMode::Terminal,
///         }
///     )
/// );
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageFinalityDeclaration {
    pub(super) finality_mode: DeliveryStageFinalityMode,
    pub(super) crash_repetition: DeliveryStageCrashRepetitionBehavior,
    pub(super) refusal_capability: DeliveryStageRefusalCapability,
    pub(super) declares_idempotent_finalizer: bool,
    pub(super) declares_idempotent_compensation: bool,
    pub(super) execution_scope_kind: ExecutionIdempotencyScopeKind,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
}

/// Constructor parameters for [`DeliveryStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageMemberDeclarationConstructorParams {
    /// Closed family member identifier (`DeliveryStageIdentifier::SettlementDelivery`).
    pub member_id: DeliveryStageIdentifier,
    /// Finite non-empty accepted operation form set (`1..=MAX_DECLARED_DELIVERY_FORMS`).
    pub accepted_forms: BTreeSet<DeliveryStageFormDescriptor>,
    /// Named input slots accepted per declared operation kind.
    pub accepted_input_slots:
        BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>>,
    /// Named output slots emitted per declared operation kind.
    pub emitted_output_slots:
        BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>>,
    /// Declared cross-slot provenance and safety relations.
    pub slot_relations: BTreeSet<DeliveryStageSlotRelation>,
    /// Non-empty output-property inheritance descriptors grounded in `slot_relations` and per-operation slots.
    pub output_inheritances: BTreeSet<DeliveryStageOutputInheritance>,
    /// Static finality declaration per declared operation kind.
    pub finality_by_operation:
        BTreeMap<DeliveryStageOperationKind, DeliveryStageFinalityDeclaration>,
    /// Inner capability-family roles required by this concrete member.
    pub inner_family_roles: BTreeSet<DeliveryStageInnerFamilyRole>,
    /// Release compatibility-set form descriptors admitted by this member.
    pub admitted_release_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor>,
}

/// Two-arm constructor return type for [`DeliveryStageMemberDeclaration::try_new`].
pub type DeliveryStageMemberDeclarationTryNewReturn =
    Result<DeliveryStageMemberDeclaration, DeliveryStageDeclarationError>;

/// Validated static member declaration for a concrete `delivery-stage-port` member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageMemberDeclaration {
    pub(super) member_id: DeliveryStageIdentifier,
    pub(super) accepted_forms: BTreeSet<DeliveryStageFormDescriptor>,
    pub(super) accepted_input_slots:
        BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>>,
    pub(super) emitted_output_slots:
        BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>>,
    pub(super) slot_relations: BTreeSet<DeliveryStageSlotRelation>,
    pub(super) output_inheritances: BTreeSet<DeliveryStageOutputInheritance>,
    pub(super) finality_by_operation:
        BTreeMap<DeliveryStageOperationKind, DeliveryStageFinalityDeclaration>,
    pub(super) inner_family_roles: BTreeSet<DeliveryStageInnerFamilyRole>,
    pub(super) admitted_release_forms: BTreeSet<ReleaseCompatibilitySetFormDescriptor>,
}
