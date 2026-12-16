//! Stage plan parameters, optional-expectation closed descriptors, operation input/output slot form bundles, effect/crash/inner-selection metadata, and static member declarations for [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};

use super::interface::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor, ChainWordLayout,
};
use super::interface_error::ChainFormsDeclarationError;

/// Closed optional hash-card form expectation avoiding `Option` fields on [`ChainFormsPlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashCardFormExpectation {
    /// Stage plan leaves the deployment hash-card form unconstrained.
    Unconstrained,
    /// Stage plan requires the exact [`DeploymentHashCardFormDescriptor`].
    Required(DeploymentHashCardFormDescriptor),
}

/// Closed optional content-terms form expectation avoiding `Option` fields on [`ChainFormsPlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentTermsFormExpectation {
    /// Stage plan leaves the content-terms form unconstrained.
    Unconstrained,
    /// Stage plan requires the exact [`ContentTermsFormDescriptor`].
    Required(ContentTermsFormDescriptor),
}

/// Closed optional payment-asset form expectation avoiding `Option` fields on [`ChainFormsPlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentAssetFormExpectation {
    /// Stage plan leaves the payment-asset form unconstrained.
    Unconstrained,
    /// Stage plan requires the exact [`PaymentAssetIdFormDescriptor`].
    Required(PaymentAssetIdFormDescriptor),
}

/// Closed single-use `deployment_id` allocation slot expectation for [`ChainUnsignedIntentInputForms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentAllocationSlotExpectation {
    /// Action consumes no registry-allocated single-use `deployment_id`.
    Absent,
    /// `RegisterDeployment` consumes a single-use allocation of the carried [`DeploymentIdFormDescriptor`].
    SingleUseAllocation(DeploymentIdFormDescriptor),
}

/// Explicit constructor parameters supplied to [`ChainFormsPlanParams::for_identifier`] with zero hidden defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsPlanConstructorParams {
    /// Target chain-forms member identifier (`Evm` or `Pq`).
    pub identifier: ChainFormsIdentifier,
    /// Release compatibility-set form (`DualStage` or `PostQuantumOnly`).
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Minimum settlement finality tier floor required by the stage.
    pub expected_settlement_tier_floor: SettlementTierIdentifier,
    /// Optional required deployment hash-card form expectation.
    pub expected_hash_card_form: HashCardFormExpectation,
    /// Optional required content-terms form expectation.
    pub expected_content_terms_form: ContentTermsFormExpectation,
    /// Optional required payment-asset form expectation.
    pub expected_payment_asset_form: PaymentAssetFormExpectation,
}

/// Stage plan parameters governing `chain-forms-port` pre-run DAG-fold and on-receipt pre-decode acceptance.
///
/// # Examples
///
/// ```
/// // Covers: LC04, BS32, BS33, BRANCH-PLAN-PARAMS-CONSTRUCT-FOR-IDENTIFIER, BRANCH-PLAN-PARAMS-VALIDATE-VALID
/// // Contract: ChainFormsPlanParams::for_identifier derives coherent Chain_PQ namespace, 512-bit word layout, and 64-byte principal/entitlement widths that pass validate().
/// // Arrange: explicit ChainFormsPlanConstructorParams for ChainFormsIdentifier::Pq under PostQuantumOnly.
/// // Act: construct ChainFormsPlanParams via for_identifier and call validate().
/// // Assert: projected fields match Chain_PQ invariants and validate() returns Ok(ChainFormsPlanParamsValidatedSuccessReturn).
/// use chain_forms_port::declaration::{
///     ChainFormsDeclarationError, ChainFormsIdentifier, ChainFormsPlanConstructorParams,
///     ChainFormsPlanParams, ChainFormsPlanParamsValidatedSuccessReturn, ChainWordLayout,
///     ContentTermsFormExpectation, HashCardFormExpectation, PaymentAssetFormExpectation,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
///
/// // Arrange
/// let params = ChainFormsPlanConstructorParams {
///     identifier: ChainFormsIdentifier::Pq,
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///     expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///     expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///     expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///     expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
/// };
///
/// // Act
/// let plan = ChainFormsPlanParams::for_identifier(params);
/// let validated = plan.validate()?;
///
/// // Assert
/// assert_eq!(plan.expected_caip2_namespace, Caip2ChainNamespace::ChainPq);
/// assert_eq!(plan.expected_word_layout, ChainWordLayout::PqWords512);
/// assert_eq!(plan.expected_principal_form, PrincipalIdFormDescriptor::ProtocolBytes64);
/// assert_eq!(
///     validated,
///     ChainFormsPlanParamsValidatedSuccessReturn {
///         identifier: ChainFormsIdentifier::Pq,
///     }
/// );
/// # Ok::<(), ChainFormsDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsPlanParams {
    /// Selected chain-forms member (`Evm` vs `Pq`).
    pub expected_chain_forms: ChainFormsIdentifier,
    /// Expected `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    pub expected_caip2_namespace: Caip2ChainNamespace,
    /// Expected canonical word layout (`EvmWords256` `32` B vs `PqWords512` `64` B, `BS33`).
    pub expected_word_layout: ChainWordLayout,
    /// Expected principal addressing width (`EvmBytes20` `20` B vs `ProtocolBytes64` `64` B, `LC04`).
    pub expected_principal_form: PrincipalIdFormDescriptor,
    /// Expected entitlement addressing width (`EvmUint256` `32` B vs `ProtocolBytes64` `64` B, `LC04`).
    pub expected_entitlement_form: EntitlementIdFormDescriptor,
    /// Active release compatibility-set form (`DualStage` vs `PostQuantumOnly`).
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Minimum required settlement finality tier floor.
    pub expected_settlement_tier_floor: SettlementTierIdentifier,
    /// Expected deployment hash-card form constraint.
    pub expected_hash_card_form: HashCardFormExpectation,
    /// Expected content-terms form constraint.
    pub expected_content_terms_form: ContentTermsFormExpectation,
    /// Expected payment-asset form constraint.
    pub expected_payment_asset_form: PaymentAssetFormExpectation,
    /// Expected claim-voucher form (`BaseDualSigned` vs `PqPureMlDsa87`).
    pub expected_claim_voucher_form: ClaimVoucherFormDescriptor,
}

/// Verified outcome returned when [`ChainFormsPlanParams::validate`] confirms internal consistency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsPlanParamsValidatedSuccessReturn {
    /// Verified chain-forms member identifier (`expected_chain_forms`).
    pub identifier: ChainFormsIdentifier,
}

/// Two-arm return type for [`ChainFormsPlanParams::validate`].
pub type ChainFormsPlanParamsValidateReturn =
    Result<ChainFormsPlanParamsValidatedSuccessReturn, ChainFormsDeclarationError>;

/// Input slot form bundle for `Base` EVM `bytes20` principal derivation (`DerivePrincipal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmIdentityInputForms {
    /// Canonical EVM word layout (`ChainWordLayout::EvmWords256`).
    pub word_layout: ChainWordLayout,
    /// Release-admitted handshake key-commitment form (`PostQuantumOrHybridHandshake` or `LaunchStageHandshake`).
    pub handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Mandatory initial `ML-DSA-87` post-quantum anchor form (`InitialMlDsa87Anchor`).
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// On-chain DID-document anchor form (`OnChainJcsDigest`).
    pub did_anchor_form: DidDocumentAnchorFormDescriptor,
}

/// Input slot form bundle for `Chain_PQ` native `bytes64` principal derivation (`DerivePrincipal`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqIdentityInputForms {
    /// Canonical `QRVM` word layout (`ChainWordLayout::PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Mandatory initial `ML-DSA-87` post-quantum anchor form (`InitialMlDsa87Anchor`).
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// On-chain DID-document anchor form (`OnChainJcsDigest`).
    pub did_anchor_form: DidDocumentAnchorFormDescriptor,
}

/// Closed input slot form descriptor for [`ChainFormsOperationKind::DerivePrincipal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainIdentityInputForms {
    /// `Base` EVM `bytes20` account derivation requiring a handshake key-commitment slot.
    EvmBytes20(EvmIdentityInputForms),
    /// `Chain_PQ` native `bytes64` account derivation with zero classical handshake slot (`LC04`).
    PqBytes64Native(PqIdentityInputForms),
}

/// Input slot form bundle for delivery-statement transcript encoding (`EncodeStatementTranscript`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStatementInputForms {
    /// Source delivery-statement form descriptor.
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Capability-isolated verifier form.
    pub verifier_form: VerifierForm,
    /// Credential-KEM suite form.
    pub credential_form: CredentialForm,
    /// Recipient delivery envelope algebra.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Delivery settlement purpose.
    pub purpose: DeliveryPurpose,
    /// Compatibility-suite statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Canonical word layout (`32` B vs `64` B, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Entitlement contract principal addressing width (`LC04`).
    pub entitlement_contract_form: PrincipalIdFormDescriptor,
    /// Author principal addressing width (`LC04`).
    pub author_principal_form: PrincipalIdFormDescriptor,
    /// Recipient principal addressing width (`LC04`).
    pub recipient_principal_form: PrincipalIdFormDescriptor,
    /// Source entitlement token addressing width (`LC04`).
    pub source_entitlement_form: EntitlementIdFormDescriptor,
    /// Target entitlement token addressing width (`LC04`).
    pub target_entitlement_form: EntitlementIdFormDescriptor,
    /// Prior interval-index form descriptor.
    pub old_interval_form: IntervalIndexFormDescriptor,
    /// Next interval-index form descriptor.
    pub new_interval_form: IntervalIndexFormDescriptor,
    /// Option C1 asset-root commitment form (`MerkleObjectRole::Plaintext`).
    pub asset_root_form: MerkleRootForm,
    /// Parameter-set digest form descriptor.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Recipient post-quantum anchor form (`InitialMlDsa87Anchor`).
    pub recipient_pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Attempted settlement finality tier.
    pub settlement_tier: SettlementTierIdentifier,
    /// Observed deployment hash-card form expectation.
    pub hash_card_form: HashCardFormExpectation,
    /// Observed content-terms form expectation.
    pub content_terms_form: ContentTermsFormExpectation,
    /// Observed payment-asset form expectation.
    pub payment_asset_form: PaymentAssetFormExpectation,
}

/// Input slot form bundle for recipient PoP registration transcript encoding (`EncodeStatementTranscript`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecipientPopInputForms {
    /// Source recipient PoP statement form descriptor.
    pub pop_form: PopStatementFormDescriptor,
    /// Compatibility-suite statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Canonical word layout (`32` B vs `64` B, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Recipient and registry-contract principal addressing width (`LC04`).
    pub principal_form: PrincipalIdFormDescriptor,
    /// Recipient post-quantum anchor form (`InitialMlDsa87Anchor`).
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
}

/// Closed input slot form descriptor for [`ChainFormsOperationKind::EncodeStatementTranscript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainStatementInputForms {
    /// Verifiable-delivery settlement statement transcript slots.
    DeliveryStatement(DeliveryStatementInputForms),
    /// On-chain recipient key-registration PoP statement transcript slots.
    RecipientPopRegistration(RecipientPopInputForms),
}

/// Input slot form bundle for [`ChainFormsOperationKind::EncodeUnsignedIntentTranscript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainUnsignedIntentInputForms {
    /// `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Canonical word layout (`EvmWords256` vs `PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Target contract principal addressing width (`LC04`).
    pub target_contract_form: PrincipalIdFormDescriptor,
    /// Acting identity principal addressing width (`LC04`).
    pub acting_identity_form: PrincipalIdFormDescriptor,
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Explicit signed replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub replay_mode: ReplayKeyingModeIdentifier,
    /// Single-use `deployment_id` allocation slot presence (`RegisterDeployment` only).
    pub allocation_slot: DeploymentAllocationSlotExpectation,
    /// Observed deployment hash-card form expectation.
    pub hash_card_form: HashCardFormExpectation,
    /// Observed content-terms form expectation.
    pub content_terms_form: ContentTermsFormExpectation,
    /// Observed payment-asset form expectation.
    pub payment_asset_form: PaymentAssetFormExpectation,
    /// Claim-voucher form descriptor (`BaseDualSigned` vs `PqPureMlDsa87`).
    pub claim_voucher_form: ClaimVoucherFormDescriptor,
}

/// Closed signer key-commitment form descriptor for [`ChainAssembleIntentInputForms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainIntentSignerCommitmentForm {
    /// Device-registry or handshake signer commitment (`Base` EVM non-rotation actions only).
    Handshake(HandshakeKeyCommitmentFormDescriptor),
    /// Pure `ML-DSA-87` post-quantum anchor commitment (`Chain_PQ` and `RotatePqKeyCommitment`).
    PqAnchor(PqKeyCommitmentFormDescriptor),
}

/// Input slot form bundle for [`ChainFormsOperationKind::AssembleSignedIntent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAssembleIntentInputForms {
    /// Unsigned intent transcript form descriptor (`EvmEip712` vs `PqMlDsa87`).
    pub intent_transcript_form: ChainIntentTranscriptFormDescriptor,
    /// Canonical word layout (`EvmWords256` vs `PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Target contract principal addressing width (`LC04`).
    pub target_contract_form: PrincipalIdFormDescriptor,
    /// Acting identity principal addressing width (`LC04`).
    pub acting_identity_form: PrincipalIdFormDescriptor,
    /// Closed signed-intent action classification (`LC-13`).
    pub action_kind: IntentActionKind,
    /// Authorizing signature scheme (`ML-DSA-87`-only on `Pq` and `RotatePqKeyCommitment`, `X33`).
    pub signer_scheme: SignatureSchemeId,
    /// Authorizing signer key-commitment form descriptor.
    pub signer_commitment_form: ChainIntentSignerCommitmentForm,
}

/// Input slot form bundle for [`ChainFormsOperationKind::ExtractSignedIntentTranscript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainExtractIntentInputForms {
    /// Borrowed single-use signed-intent form descriptor (`EvmEip712` vs `PqNativeMlDsa87`).
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Canonical word layout (`EvmWords256` vs `PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal addressing width (`EvmBytes20` vs `ProtocolBytes64`, `LC04`).
    pub principal_form: PrincipalIdFormDescriptor,
}

/// Closed per-operation input slot form descriptor consumed by `chain-forms-port/acceptance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsOperationInputForms {
    /// `DerivePrincipal` input slot forms.
    DerivePrincipal(ChainIdentityInputForms),
    /// `EncodeStatementTranscript` input slot forms.
    EncodeStatementTranscript(ChainStatementInputForms),
    /// `EncodeUnsignedIntentTranscript` input slot forms.
    EncodeUnsignedIntentTranscript(ChainUnsignedIntentInputForms),
    /// `AssembleSignedIntent` input slot forms.
    AssembleSignedIntent(ChainAssembleIntentInputForms),
    /// `ExtractSignedIntentTranscript` input slot forms.
    ExtractSignedIntentTranscript(ChainExtractIntentInputForms),
}

/// Closed per-operation output form descriptor computed by `chain-forms-port/acceptance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsOperationOutputForms {
    /// Computed principal and word-layout output forms for `DerivePrincipal`.
    DerivedPrincipal {
        /// Emitted [`PrincipalIdFormDescriptor`] (`EvmBytes20` vs `ProtocolBytes64`, `LC04`).
        principal_form: PrincipalIdFormDescriptor,
        /// Governing [`ChainWordLayout`] (`EvmWords256` vs `PqWords512`, `BS33`).
        word_layout: ChainWordLayout,
    },
    /// Computed [`ChainStatementTranscriptFormDescriptor`] for `EncodeStatementTranscript`.
    StatementTranscript(ChainStatementTranscriptFormDescriptor),
    /// Computed [`ChainIntentTranscriptFormDescriptor`] for `EncodeUnsignedIntentTranscript`.
    UnsignedIntentTranscript(ChainIntentTranscriptFormDescriptor),
    /// Computed [`SignedIntentFormDescriptor`] for `AssembleSignedIntent`.
    AssembledSignedIntent(SignedIntentFormDescriptor),
    /// Computed [`ChainIntentTranscriptFormDescriptor`] for `ExtractSignedIntentTranscript`.
    ExtractedIntentTranscript(ChainIntentTranscriptFormDescriptor),
}

/// Closed side-effect posture identifier for `chain-forms-port` members (`performs_irreversible_effect == false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsEffectPosture {
    /// Pure in-memory deterministic transform performing zero irreversible effects and carrying zero finality mode (`"pure_stateless_transform"`, `1_u8`).
    PureStatelessTransform,
}

/// Closed crash-repetition behavior identifier for `chain-forms-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsCrashRepetition {
    /// Pure deterministic idempotent transform safe to re-run without store recovery (`"pure_deterministic_idempotent"`, `1_u8`).
    PureDeterministicIdempotent,
}

/// Closed inner-family selection declaration for `chain-forms-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsInnerSelections {
    /// Zero inner family selections and zero dependency on signature concretes (`"none"`, `1_u8`).
    None,
}

/// Static member declaration for a `chain-forms-port` concrete (`EVM_CHAIN_FORMS_DECLARATION` or `PQ_CHAIN_FORMS_DECLARATION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsDeclaration {
    /// Selected chain-forms member identifier (`Evm` vs `Pq`).
    pub identifier: ChainFormsIdentifier,
    /// Canonical word layout (`32` B `EvmWords256` vs `64` B `PqWords512`, `BS33`).
    pub word_layout: ChainWordLayout,
    /// Account derivation form descriptor (`EvmBytes20` vs `PqBytes64Native`).
    pub identity_form: ChainIdentityFormDescriptor,
    /// Principal addressing width (`20` B `EvmBytes20` vs `64` B `ProtocolBytes64`, `LC04`).
    pub principal_form: PrincipalIdFormDescriptor,
    /// Entitlement addressing width (`32` B `EvmUint256` vs `64` B `ProtocolBytes64`, `LC04`).
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Required `CAIP-2` chain namespace (`Eip155` vs `ChainPq`, `BS32`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Mandatory explicit intent replay-keying mode (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub required_replay_mode: ReplayKeyingModeIdentifier,
    /// Strictly ascending `SignatureSchemeId` table holding `RotatePqKeyCommitment` authority (`&[MlDsa87]`, `X33`).
    pub rotation_authority_schemes: &'static [SignatureSchemeId],
    /// Strictly ascending table of supported `ChainFormsOperationKind` operations.
    pub accepted_operations: &'static [ChainFormsOperationKind],
    /// Strictly ascending table of admitted `AlgebraicCapabilityChoice` variants.
    pub accepted_capability_choices: &'static [AlgebraicCapabilityChoice],
    /// Strictly ascending table of admitted `CompatibilityStatementFormDescriptor` variants.
    pub accepted_compatibility_statement_forms: &'static [CompatibilityStatementFormDescriptor],
    /// Strictly ascending table of admitted genesis `HandshakeKeyCommitmentFormDescriptor` variants (`&[]` on `Pq`).
    pub accepted_handshake_commitment_forms: &'static [HandshakeKeyCommitmentFormDescriptor],
    /// Strictly ascending table of admitted genesis `PqKeyCommitmentFormDescriptor` variants (`&[InitialMlDsa87Anchor]`).
    pub accepted_pq_anchor_forms: &'static [PqKeyCommitmentFormDescriptor],
    /// Strictly ascending table of admitted on-chain `DidDocumentAnchorFormDescriptor` variants (`&[OnChainJcsDigest]`).
    pub accepted_did_anchor_forms: &'static [DidDocumentAnchorFormDescriptor],
    /// Strictly ascending table of admitted asset-root `CommitmentSchemeId` variants.
    pub accepted_asset_root_schemes: &'static [CommitmentSchemeId],
    /// Strictly ascending table of admitted `DeliveryStatementFormDescriptor` variants.
    pub accepted_delivery_statement_forms: &'static [DeliveryStatementFormDescriptor],
    /// Strictly ascending table of emitted `ChainDeliveryTranscriptFormDescriptor` variants.
    pub accepted_delivery_transcript_forms: &'static [ChainDeliveryTranscriptFormDescriptor],
    /// Strictly ascending table of admitted on-chain `PopStatementFormDescriptor` variants.
    pub accepted_pop_statement_forms: &'static [PopStatementFormDescriptor],
    /// Strictly ascending table of emitted `ChainPopTranscriptFormDescriptor` variants.
    pub accepted_pop_transcript_forms: &'static [ChainPopTranscriptFormDescriptor],
    /// Strictly ascending table of admitted non-rotation `SignatureSchemeId` intent signers.
    pub accepted_intent_signer_schemes: &'static [SignatureSchemeId],
    /// Strictly ascending table of emitted `ChainIntentTranscriptFormDescriptor` variants.
    pub accepted_intent_transcript_forms: &'static [ChainIntentTranscriptFormDescriptor],
    /// Strictly ascending table of emitted/accepted `SignedIntentFormDescriptor` variants.
    pub accepted_signed_intent_forms: &'static [SignedIntentFormDescriptor],
    /// Strictly ascending table of accepted `ClaimVoucherFormDescriptor` variants.
    pub accepted_claim_voucher_forms: &'static [ClaimVoucherFormDescriptor],
    /// Side-effect posture (`ChainFormsEffectPosture::PureStatelessTransform`).
    pub effect_posture: ChainFormsEffectPosture,
    /// Crash-repetition posture (`ChainFormsCrashRepetition::PureDeterministicIdempotent`).
    pub crash_repetition: ChainFormsCrashRepetition,
    /// Fixed inner-family selection declaration (`ChainFormsInnerSelections::None`).
    pub inner_selections: ChainFormsInnerSelections,
    /// Whether the member can raise post-admission runtime value refusals (`true`).
    pub can_raise_post_admission_refusal: bool,
}

/// Verified outcome returned when [`ChainFormsDeclaration::validate`] confirms canonical static declaration equality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsDeclarationValidatedSuccessReturn {
    /// Verified chain-forms member identifier (`self.identifier`).
    pub identifier: ChainFormsIdentifier,
}

/// Two-arm return type for [`ChainFormsDeclaration::validate`].
pub type ChainFormsDeclarationValidateReturn =
    Result<ChainFormsDeclarationValidatedSuccessReturn, ChainFormsDeclarationError>;
