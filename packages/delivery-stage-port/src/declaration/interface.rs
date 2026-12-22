//! Bound constant, closed-set identifiers, output-inheritance descriptor, and public re-exports for [`super`].

pub use super::interface_error::DeliveryStageDeclarationError;
pub use super::interface_forms::{
    ArchiveEnvelopePickupForm, ArchiveEnvelopePickupFormConstructorParams,
    ArchiveEnvelopePickupFormTryNewReturn, AssetScopeGrantForm,
    AssetScopeGrantFormConstructorParams, AssetScopeGrantFormTryNewReturn, ClaimLineageForm,
    ClaimLineageFormConstructorParams, ClaimLineageFormTryNewReturn,
    DeliveryStageFinalityDeclaration, DeliveryStageFinalityDeclarationConstructorParams,
    DeliveryStageFinalityDeclarationTryNewReturn, DeliveryStageFormDescriptor,
    DeliveryStageMemberDeclaration, DeliveryStageMemberDeclarationConstructorParams,
    DeliveryStageMemberDeclarationTryNewReturn, MintDeliveryForm,
    MintDeliveryFormConstructorParams, MintDeliveryFormTryNewReturn, ResaleTransferForm,
    ResaleTransferFormConstructorParams, ResaleTransferFormTryNewReturn,
};

/// Upper bound on the finite closed `BTreeSet<DeliveryStageFormDescriptor>` admitted by a static [`DeliveryStageMemberDeclaration`] (`128`).
pub const MAX_DECLARED_DELIVERY_FORMS: usize = 128;

/// Closed identifier domain typing unknown-spelling and unknown-wire-code boundary refusals in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageDeclarationDomain {
    /// Domain of [`DeliveryStageDeclarationDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`DeliveryStageIdentifier`] (`"member_identifier"`, wire code `2_u8`).
    MemberIdentifier,
    /// Domain of [`DeliveryStageOperationKind`] (`"operation_kind"`, wire code `3_u8`).
    OperationKind,
    /// Domain of [`ClaimLineageMode`] (`"claim_lineage_mode"`, wire code `4_u8`).
    ClaimLineageMode,
    /// Domain of [`ArchiveRecoveryChannel`] (`"archive_recovery_channel"`, wire code `5_u8`).
    ArchiveRecoveryChannel,
    /// Domain of [`DeliveryStageFinalityMode`] (`"finality_mode"`, wire code `6_u8`).
    FinalityMode,
    /// Domain of [`DeliveryStageCrashRepetitionBehavior`] (`"crash_repetition_behavior"`, wire code `7_u8`).
    CrashRepetitionBehavior,
    /// Domain of [`DeliveryStageRefusalCapability`] (`"refusal_capability"`, wire code `8_u8`).
    RefusalCapability,
    /// Domain of [`DeliveryStageInputSlot`] (`"input_slot"`, wire code `9_u8`).
    InputSlot,
    /// Domain of [`DeliveryStageOutputSlot`] (`"output_slot"`, wire code `10_u8`).
    OutputSlot,
    /// Domain of [`DeliveryStageSlotRelation`] (`"slot_relation"`, wire code `11_u8`).
    SlotRelation,
    /// Domain of [`DeliveryStageInnerFamilyRole`] (`"inner_family_role"`, wire code `12_u8`).
    InnerFamilyRole,
}

/// Two-arm boundary admission return type for [`DeliveryStageDeclarationDomain`].
pub type DeliveryStageDeclarationDomainAdmissionReturn =
    Result<DeliveryStageDeclarationDomain, DeliveryStageDeclarationError>;

/// Closed member identifier for the `delivery-stage-port` family (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-04, CD-05, CD-06, LC-05, LC-11, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: DeliveryStageIdentifier admits "settlement_delivery" and wire code 1_u8 and refuses unknown names or 0_u8.
/// // Arrange: DeliveryStageIdentifier::SettlementDelivery alongside an unknown name and reserved wire code 0_u8.
/// // Act: inspect name and wire_code, round-trip through try_from_name and try_from_wire_code, and submit invalid inputs.
/// // Assert: valid inputs return Ok(SettlementDelivery) while invalid inputs return UnknownIdentifierName and UnknownWireCode.
/// use delivery_stage_port::declaration::{
///     DeliveryStageDeclarationDomain, DeliveryStageDeclarationError, DeliveryStageIdentifier,
/// };
///
/// // Arrange
/// let member = DeliveryStageIdentifier::SettlementDelivery;
///
/// // Act
/// let by_name = DeliveryStageIdentifier::try_from_name(member.name())?;
/// let by_code = DeliveryStageIdentifier::try_from_wire_code(member.wire_code())?;
/// let bad_name = DeliveryStageIdentifier::try_from_name("unknown_delivery");
/// let bad_code = DeliveryStageIdentifier::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(member.name(), "settlement_delivery");
/// assert_eq!(member.wire_code(), 1_u8);
/// assert_eq!(by_name, DeliveryStageIdentifier::SettlementDelivery);
/// assert_eq!(by_code, DeliveryStageIdentifier::SettlementDelivery);
/// assert_eq!(
///     bad_name,
///     Err(DeliveryStageDeclarationError::UnknownIdentifierName {
///         domain: DeliveryStageDeclarationDomain::MemberIdentifier,
///         unrecognized_name: String::from("unknown_delivery"),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(DeliveryStageDeclarationError::UnknownWireCode {
///         domain: DeliveryStageDeclarationDomain::MemberIdentifier,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), DeliveryStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageIdentifier {
    /// Selectable write-path settlement delivery stage member (`"settlement_delivery"`, wire code `1_u8`).
    SettlementDelivery,
}

/// Two-arm boundary admission return type for [`DeliveryStageIdentifier`].
pub type DeliveryStageIdentifierAdmissionReturn =
    Result<DeliveryStageIdentifier, DeliveryStageDeclarationError>;

/// Closed operation kind across the `delivery-stage-port` write-path family (`CD-01` to `CD-06`, `CD-08`, `LC-05`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageOperationKind {
    /// Primary interval-zero credential mint delivery (`"mint"`, wire code `1_u8`).
    Mint,
    /// Secondary post-genesis credential resale transfer (`"resale_transfer"`, wire code `2_u8`).
    ResaleTransfer,
    /// Holder-assisted zero-price asset-scope grant delivery (`"asset_scope_grant"`, wire code `3_u8`).
    AssetScopeGrant,
    /// Public archive credential-envelope pickup (`"archive_envelope_pickup"`, wire code `4_u8`).
    ArchiveEnvelopePickup,
    /// Publisher claim-lineage sidecar, handover, replacement, or retirement operation (`"claim_lineage"`, wire code `5_u8`).
    ClaimLineage,
}

/// Two-arm boundary admission return type for [`DeliveryStageOperationKind`].
pub type DeliveryStageOperationKindAdmissionReturn =
    Result<DeliveryStageOperationKind, DeliveryStageDeclarationError>;

/// Closed publisher claim-lineage sub-operation mode (`CD-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimLineageMode {
    /// Attaches a new claimant parameter-set sidecar root without ciphertext re-encryption (`"sidecar_addition"`, wire code `1_u8`).
    SidecarAddition,
    /// Optional First Finder escrow issuance-secret handover to the verified claimant (`"issuance_secret_handover"`, wire code `2_u8`).
    IssuanceSecretHandover,
    /// Superseding voluntary credential replacement delivery carrying a delivery proof (`"voluntary_replacement"`, wire code `3_u8`).
    VoluntaryReplacement,
    /// Parameter-set retirement gated on zero live entitlements (`"parameter_set_retirement"`, wire code `4_u8`).
    ParameterSetRetirement,
}

/// Two-arm boundary admission return type for [`ClaimLineageMode`].
pub type ClaimLineageModeAdmissionReturn = Result<ClaimLineageMode, DeliveryStageDeclarationError>;

/// Closed public archive credential-envelope recovery channel (`CD-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArchiveRecoveryChannel {
    /// `Base` EVM calldata and event-log envelope recovery (`"base_calldata_logs"`, wire code `1_u8`).
    BaseCalldataLogs,
    /// `Chain_PQ` native envelope-root archive recovery (`"chain_pq_envelope_root"`, wire code `2_u8`).
    ChainPqEnvelopeRoot,
}

/// Two-arm boundary admission return type for [`ArchiveRecoveryChannel`].
pub type ArchiveRecoveryChannelAdmissionReturn =
    Result<ArchiveRecoveryChannel, DeliveryStageDeclarationError>;

/// Closed static saga finality classification (`LC-05`, `LC-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageFinalityMode {
    /// Provisional effect guarded by an idempotent finalizer and idempotent compensation (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Atomic non-compensable settlement standing downstream of refusal-capable stages (`"terminal"`, wire code `2_u8`).
    Terminal,
    /// Resumable non-compensable stage standing downstream of refusal-capable stages (`"resumable"`, wire code `3_u8`).
    Resumable,
}

/// Two-arm boundary admission return type for [`DeliveryStageFinalityMode`].
pub type DeliveryStageFinalityModeAdmissionReturn =
    Result<DeliveryStageFinalityMode, DeliveryStageDeclarationError>;

/// Closed crash-repetition recovery classification paired with [`DeliveryStageFinalityMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageCrashRepetitionBehavior {
    /// Re-execution replays idempotently under the stage idempotency key (`"idempotent_under_stage_key"`, wire code `1_u8`).
    IdempotentUnderStageKey,
    /// Lapsed-lease crash recovery reconciles external service state before resuming (`"reconcile_lapsed_lease"`, wire code `2_u8`).
    ReconcileLapsedLease,
    /// Single-shot atomic settlement reconciled without repeated submission (`"single_shot_atomic_settlement"`, wire code `3_u8`).
    SingleShotAtomicSettlement,
}

/// Two-arm boundary admission return type for [`DeliveryStageCrashRepetitionBehavior`].
pub type DeliveryStageCrashRepetitionBehaviorAdmissionReturn =
    Result<DeliveryStageCrashRepetitionBehavior, DeliveryStageDeclarationError>;

/// Closed post-admission refusal capability paired with [`DeliveryStageFinalityMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageRefusalCapability {
    /// Never raises a refusal after stage admission (`"never_after_admission"`, wire code `1_u8`).
    NeverAfterAdmission,
    /// May refuse solely prior to emitting any irreversible effect (`"pre_effect_only"`, wire code `2_u8`).
    PreEffectOnly,
    /// May refuse even after its own provisional effect (admitted solely on `Compensable` stages; `"may_follow_own_effect"`, wire code `3_u8`).
    MayFollowOwnEffect,
}

/// Two-arm boundary admission return type for [`DeliveryStageRefusalCapability`].
pub type DeliveryStageRefusalCapabilityAdmissionReturn =
    Result<DeliveryStageRefusalCapability, DeliveryStageDeclarationError>;

/// Closed named input-slot identifier for `delivery-stage-port` operations.
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-05, CD-06, LC-05, BRANCH-SLOT-CUSTODY-PROJECTIONS
/// // Contract: DeliveryStageInputSlot classifies IssuanceSecret, HolderCredential, ReissueWitness, WrapCoins, SignedIntent, and ClaimVoucher as single-use and projects secret custody class and material kind, while DeliveryStageOutputSlot classifies HandedOverIssuanceSecret as single-use claim-once.
/// // Arrange: IssuanceSecret, HolderCredential, ParameterSet, HandedOverIssuanceSecret, and DeliveredEnvelope slot variants.
/// // Act: query is_single_use, expected_secret_custody_class, expected_secret_material_kind, outcome_custody_mode, and is_single_use_output.
/// // Assert: HolderCredential is single-use MemoryOnly DecryptedCredential, IssuanceSecret is single-use CustodyProtected IssuanceSecret, ParameterSet is public multi-use, and HandedOverIssuanceSecret is EncryptedSingleUseClaimOnce while DeliveredEnvelope is PublicMultiUse.
/// use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use delivery_stage_port::declaration::{DeliveryStageInputSlot, DeliveryStageOutputSlot};
///
/// // Arrange
/// let issuance = DeliveryStageInputSlot::IssuanceSecret;
/// let holder = DeliveryStageInputSlot::HolderCredential;
/// let public_params = DeliveryStageInputSlot::ParameterSet;
/// let handover_out = DeliveryStageOutputSlot::HandedOverIssuanceSecret;
/// let envelope_out = DeliveryStageOutputSlot::DeliveredEnvelope;
///
/// // Act
/// let holder_tuple = (
///     holder.is_single_use(),
///     holder.expected_secret_custody_class(),
///     holder.expected_secret_material_kind(),
/// );
/// let issuance_tuple = (
///     issuance.is_single_use(),
///     issuance.expected_secret_custody_class(),
///     issuance.expected_secret_material_kind(),
/// );
/// let public_tuple = (
///     public_params.is_single_use(),
///     public_params.expected_secret_custody_class(),
///     public_params.expected_secret_material_kind(),
/// );
/// let output_pair = (
///     (handover_out.outcome_custody_mode(), handover_out.is_single_use_output()),
///     (envelope_out.outcome_custody_mode(), envelope_out.is_single_use_output()),
/// );
///
/// // Assert
/// assert_eq!(
///     holder_tuple,
///     (
///         true,
///         Some(SecretCustodyClass::MemoryOnly),
///         Some(SecretMaterialKind::DecryptedCredential),
///     )
/// );
/// assert_eq!(
///     issuance_tuple,
///     (
///         true,
///         Some(SecretCustodyClass::CustodyProtected),
///         Some(SecretMaterialKind::IssuanceSecret),
///     )
/// );
/// assert_eq!(public_tuple, (false, None, None));
/// assert_eq!(
///     output_pair,
///     (
///         (OutputSlotCustodyMode::EncryptedSingleUseClaimOnce, true),
///         (OutputSlotCustodyMode::PublicMultiUse, false),
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageInputSlot {
    /// Deployment hash-card product (`"deployment_hash_card"`, wire code `1_u8`).
    DeploymentHashCard,
    /// Credential-KEM public parameter-set product (`"parameter_set"`, wire code `2_u8`).
    ParameterSet,
    /// Single-use custody-protected issuance secret (`"issuance_secret"`, wire code `3_u8`).
    IssuanceSecret,
    /// Single-use memory-only decrypted holder credential (`"holder_credential"`, wire code `4_u8`).
    HolderCredential,
    /// Single-use memory-only mint or transfer reissue witness (`"reissue_witness"`, wire code `5_u8`).
    ReissueWitness,
    /// Recipient envelope public key (`"recipient_envelope_key"`, wire code `6_u8`).
    RecipientEnvelopeKey,
    /// Previous-holder author envelope public key for chained proofs (`"author_envelope_key"`, wire code `7_u8`).
    AuthorEnvelopeKey,
    /// Previous credential envelope chained in `ChainedSchnorr` or `AlternativeDConjunctive` proofs (`"previous_envelope"`, wire code `8_u8`).
    PreviousEnvelope,
    /// Single-use memory-only wrap-coins witness randomness (`"wrap_coins"`, wire code `9_u8`).
    WrapCoins,
    /// Public verifiable-delivery statement (`"delivery_statement"`, wire code `10_u8`).
    DeliveryStatement,
    /// Single-use public signed account intent (`"signed_intent"`, wire code `11_u8`).
    SignedIntent,
    /// Priced settlement payment-asset identifier (`"payment_asset"`, wire code `12_u8`).
    PaymentAsset,
    /// Single-use public publisher claim voucher (`"claim_voucher"`, wire code `13_u8`).
    ClaimVoucher,
    /// Target interval index (`"target_interval"`, wire code `14_u8`).
    TargetInterval,
    /// Claimant sidecar Merkle root (`"sidecar_merkle_root"`, wire code `15_u8`).
    SidecarMerkleRoot,
}

/// Two-arm boundary admission return type for [`DeliveryStageInputSlot`].
pub type DeliveryStageInputSlotAdmissionReturn =
    Result<DeliveryStageInputSlot, DeliveryStageDeclarationError>;

/// Closed named output-slot identifier emitted by `delivery-stage-port` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageOutputSlot {
    /// Delivered recipient credential envelope (`"delivered_envelope"`, wire code `1_u8`).
    DeliveredEnvelope,
    /// Public delivery statement committed on-chain (`"delivery_statement"`, wire code `2_u8`).
    DeliveryStatement,
    /// Public verifiable-delivery proof committed on-chain (`"delivery_proof"`, wire code `3_u8`).
    DeliveryProof,
    /// Settled target interval index (`"settled_interval"`, wire code `4_u8`).
    SettledInterval,
    /// Settled `CAIP-19` payment-asset binding (`"settled_payment_asset"`, wire code `5_u8`).
    SettledPaymentAsset,
    /// Committed claim-lineage sidecar root (`"claim_sidecar_root"`, wire code `6_u8`).
    ClaimSidecarRoot,
    /// Single-use encrypted handed-over issuance secret (`"handed_over_issuance_secret"`, wire code `7_u8`).
    HandedOverIssuanceSecret,
    /// Retired parameter-set digest (`"retired_parameter_set"`, wire code `8_u8`).
    RetiredParameterSet,
}

/// Two-arm boundary admission return type for [`DeliveryStageOutputSlot`].
pub type DeliveryStageOutputSlotAdmissionReturn =
    Result<DeliveryStageOutputSlot, DeliveryStageDeclarationError>;

/// Closed cross-slot provenance and invariant relation identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageSlotRelation {
    /// Parameter-set form matches deployment hash-card compatibility suite (`"parameter_set_matches_hash_card_suite"`, wire code `1_u8`).
    ParameterSetMatchesHashCardSuite,
    /// Wrap-coins form matches recipient envelope form and identity scope (`"wrap_coins_matches_envelope_and_scope"`, wire code `2_u8`).
    WrapCoinsMatchesEnvelopeAndScope,
    /// Delivery statement binds declared verifier form and delivery purpose (`"statement_binds_verifier_and_purpose"`, wire code `3_u8`).
    StatementBindsVerifierAndPurpose,
    /// Chained previous envelope matches author envelope public key (`"chained_envelope_matches_author_key"`, wire code `4_u8`).
    ChainedEnvelopeMatchesAuthorKey,
    /// Holder-assisted grant enforces `IdentityScope::Asset` (`"grant_requires_asset_identity_scope"`, wire code `5_u8`).
    GrantRequiresAssetIdentityScope,
    /// Signed intent binds chain-forms profile and replay-keying mode (`"signed_intent_binds_chain_and_replay_mode"`, wire code `6_u8`).
    SignedIntentBindsChainAndReplayMode,
    /// Priced delivery payment asset matches settled payment lock (`"payment_asset_matches_priced_lock"`, wire code `7_u8`).
    PaymentAssetMatchesPricedLock,
    /// Entitlement ownership mutates exclusively through verified delivery (`"delivery_only_ownership_transition"`, wire code `8_u8`).
    DeliveryOnlyOwnershipTransition,
    /// Archive recovery channel matches declared chain-forms profile (`"archive_channel_matches_chain_forms"`, wire code `9_u8`).
    ArchiveChannelMatchesChainForms,
    /// Claim voucher binds claimant parameter-set lineage transition (`"claim_voucher_matches_claim_lineage_set"`, wire code `10_u8`).
    ClaimVoucherMatchesClaimLineageSet,
}

/// Two-arm boundary admission return type for [`DeliveryStageSlotRelation`].
pub type DeliveryStageSlotRelationAdmissionReturn =
    Result<DeliveryStageSlotRelation, DeliveryStageDeclarationError>;

/// Closed inner capability-family role identifier declared by a concrete `delivery-stage-port` member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageInnerFamilyRole {
    /// Credential-KEM `issue` / `reissue` capability family (`"credential_kem"`, wire code `1_u8`).
    CredentialKem,
    /// Recipient credential-envelope wrap/unwrap capability family (`"recipient_envelope"`, wire code `2_u8`).
    RecipientEnvelope,
    /// Verifiable-delivery proof prover/verifier capability family (`"delivery_proof"`, wire code `3_u8`).
    DeliveryProof,
    /// On-chain ledger settlement and archive query family (`"ledger_chain"`, wire code `4_u8`).
    LedgerChain,
    /// Priced `CAIP-19` payment lock/settlement family (`"payment_settlement"`, wire code `5_u8`).
    PaymentSettlement,
    /// Signed account-intent submission family (`"intent_submission"`, wire code `6_u8`).
    IntentSubmission,
    /// Envelope storage and archive custody family (`"envelope_custody"`, wire code `7_u8`).
    EnvelopeCustody,
    /// Durable idempotency-store lease and single-use custody family (`"idempotency_custody"`, wire code `8_u8`).
    IdempotencyCustody,
}

/// Two-arm boundary admission return type for [`DeliveryStageInnerFamilyRole`].
pub type DeliveryStageInnerFamilyRoleAdmissionReturn =
    Result<DeliveryStageInnerFamilyRole, DeliveryStageDeclarationError>;

/// Declares which named input slot and cross-slot relation an emitted output slot inherits properties from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageOutputInheritance {
    /// Emitted output slot inheriting static form properties.
    pub output_slot: DeliveryStageOutputSlot,
    /// Source input slot whose properties propagate into `output_slot`.
    pub source_input_slot: DeliveryStageInputSlot,
    /// Cross-slot relation witnessing the property inheritance.
    pub relation: DeliveryStageSlotRelation,
}
