//! Closed domain, slot, and single-use inspection identifiers, four-slot acceptance signature types, and pre-run / pre-decode [`ChainFormsCompositionRefusal`] error surface for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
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
    EnvelopeAlgebraIdentifier, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    ChainFormsDeclaration, ChainFormsDeclarationError, ChainFormsIdentifier,
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainFormsPlanParams, ChainIdentityFormDescriptor, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptFormDescriptor, ChainWordLayout, DeploymentAllocationSlotExpectation,
};

/// Closed identifier naming every identifier domain in [`super`] for typed boundary refusals (`1_u8..=3_u8`, `0_u8` reserved and refused).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: ChainFormsAcceptanceDomain and ChainFormsAcceptanceSlot map closed variants to canonical spellings and nonzero wire codes and refuse reserved 0_u8.
/// // Arrange: ChainFormsAcceptanceDomain::CheckedSlot and boundary wire code 0_u8.
/// // Act: admit "acceptance_slot" via try_from_name and attempt try_from_wire_code(0_u8) on ChainFormsAcceptanceSlot.
/// // Assert: "acceptance_slot" resolves to CheckedSlot at wire code 2_u8 and 0_u8 returns Err(UnknownWireCode).
/// use chain_forms_port::acceptance::{
///     ChainFormsAcceptanceDomain, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
/// };
///
/// // Arrange
/// let domain = ChainFormsAcceptanceDomain::CheckedSlot;
///
/// // Act
/// let admitted = ChainFormsAcceptanceDomain::try_from_name("acceptance_slot")?;
/// let refused_zero = ChainFormsAcceptanceSlot::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(admitted, domain);
/// assert_eq!(domain.wire_code(), 2_u8);
/// assert_eq!(
///     refused_zero,
///     Err(ChainFormsCompositionRefusal::UnknownWireCode {
///         domain: ChainFormsAcceptanceDomain::CheckedSlot,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), ChainFormsCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsAcceptanceDomain {
    /// Domain of [`ChainFormsAcceptanceDomain`] itself (`"acceptance_domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`ChainFormsAcceptanceSlot`] (`"acceptance_slot"`, wire code `2_u8`).
    CheckedSlot,
    /// Domain of [`ChainFormsSingleUseInspection`] (`"single_use_inspection_mode"`, wire code `3_u8`).
    SingleUseInspection,
}

/// Two-arm boundary admission return type for [`ChainFormsAcceptanceDomain`].
pub type ChainFormsAcceptanceDomainAdmissionReturn =
    Result<ChainFormsAcceptanceDomain, ChainFormsCompositionRefusal>;

/// Closed typed slot identifier (`1_u8..=29_u8`, `0_u8` reserved and refused) naming the failing declaration, stage-plan, identity, statement, intent, signer, or single-use custody slot in [`ChainFormsCompositionRefusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsAcceptanceSlot {
    /// Static member declaration slot (`"member_declaration"`, wire code `1_u8`).
    MemberDeclaration,
    /// Stage plan-parameters slot (`"stage_plan_params"`, wire code `2_u8`).
    StagePlanParams,
    /// Account identity derivation slot (`"identity_derivation"`, wire code `3_u8`).
    IdentityDerivation,
    /// Classical/hybrid handshake key-commitment slot (`"handshake_commitment"`, wire code `4_u8`).
    HandshakeCommitment,
    /// Post-quantum `ML-DSA-87` anchor commitment slot (`"post_quantum_anchor"`, wire code `5_u8`).
    PostQuantumAnchor,
    /// On-chain DID-document anchor slot (`"did_document_anchor"`, wire code `6_u8`).
    DidDocumentAnchor,
    /// Verifiable-delivery statement slot (`"delivery_statement"`, wire code `7_u8`).
    DeliveryStatement,
    /// Recipient envelope-key proof-of-possession slot (`"recipient_pop"`, wire code `8_u8`).
    RecipientPop,
    /// Compatibility-suite statement slot (`"compatibility_suite"`, wire code `9_u8`).
    CompatibilitySuite,
    /// Release compatibility-set slot (`"release_compatibility_set"`, wire code `10_u8`).
    ReleaseCompatibilitySet,
    /// Principal addressing slot (`"principal_address"`, wire code `11_u8`).
    PrincipalAddress,
    /// Entitlement token addressing slot (`"entitlement_token"`, wire code `12_u8`).
    EntitlementToken,
    /// Delivery interval-index transition slot (`"interval_transition"`, wire code `13_u8`).
    IntervalTransition,
    /// Option C1 plaintext asset-root commitment slot (`"asset_root_commitment"`, wire code `14_u8`).
    AssetRootCommitment,
    /// Parameter-set digest slot (`"parameter_set_digest"`, wire code `15_u8`).
    ParameterSetDigest,
    /// Settlement finality tier slot (`"settlement_tier"`, wire code `16_u8`).
    SettlementTier,
    /// Deployment hash-card expectation slot (`"deployment_hash_card"`, wire code `17_u8`).
    DeploymentHashCard,
    /// Content-terms expectation slot (`"content_terms"`, wire code `18_u8`).
    ContentTerms,
    /// Payment-asset expectation slot (`"payment_asset"`, wire code `19_u8`).
    PaymentAsset,
    /// `CAIP-2` chain namespace slot (`"caip2_namespace"`, wire code `20_u8`).
    Caip2Namespace,
    /// Chain word-layout slot (`"word_layout"`, wire code `21_u8`).
    WordLayout,
    /// Explicit signed replay-keying mode slot (`"replay_keying"`, wire code `22_u8`).
    ReplayKeying,
    /// Single-use `deployment_id` allocation slot (`"deployment_allocation"`, wire code `23_u8`).
    DeploymentAllocation,
    /// Claim-voucher form and single-use slot (`"claim_voucher"`, wire code `24_u8`).
    ClaimVoucher,
    /// Unsigned intent transcript slot (`"unsigned_intent_transcript"`, wire code `25_u8`).
    UnsignedIntentTranscript,
    /// Authorizing intent signature-scheme slot (`"signer_scheme"`, wire code `26_u8`).
    SignerScheme,
    /// Authorizing signer key-commitment slot (`"signer_key_commitment"`, wire code `27_u8`).
    SignerKeyCommitment,
    /// Move-only single-use signed-intent slot (`"signed_intent"`, wire code `28_u8`).
    SignedIntent,
    /// Single-use wrapper custody inspection slot (`"single_use_custody"`, wire code `29_u8`).
    SingleUseCustody,
}

/// Two-arm boundary admission return type for [`ChainFormsAcceptanceSlot`].
pub type ChainFormsAcceptanceSlotAdmissionReturn =
    Result<ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal>;

/// Closed single-use wrapper inspection mode distinguishing pre-run DAG-fold evaluation from pre-decode on-receipt wrapper verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsSingleUseInspection {
    /// Pre-run DAG-fold evaluation over static declarations and plan parameters with zero runtime single-use wrapper (`"fold_declaration_only"`, wire code `1_u8`).
    FoldDeclarationOnly,
    /// On-receipt pre-decode inspection verifying a non-consuming [`SingleUseFormDescriptor`] (`"receipt_wrapper"`, wire code `2_u8`).
    ReceiptWrapper(SingleUseFormDescriptor),
}

/// Fieldless collaborator struct preserving the four-slot standalone acceptance signature (`accept_chain_forms` calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsAcceptanceDeps;

/// Static member declaration and stage plan parameters supplied to [`super::accept_chain_forms`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC04, BS33, BRANCH-ACCEPT-IDENTITY-VALID, BRANCH-ACCEPT-IDENTITY-LAYOUT-OR-WIDTH-CONFLICT
/// // Contract: accept_chain_forms admits 64-byte native principal derivation on 512-bit Chain_PQ and refuses truncated 20-byte EVM derivation on Chain_PQ.
/// // Arrange: PQ_CHAIN_FORMS_DECLARATION, coherent Chain_PQ ChainFormsPlanParams, valid PqBytes64Native inputs, and 512-bit-tagged EvmBytes20 inputs.
/// // Act: invoke accept_chain_forms on both DerivePrincipal payloads under FoldDeclarationOnly.
/// // Assert: PqBytes64Native computes ProtocolBytes64 + PqWords512 while EvmBytes20 fails with PrincipalWidthConflict on IdentityDerivation.
/// use chain_forms_port::acceptance::{
///     ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
///     ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal, ChainFormsSingleUseInspection,
///     accept_chain_forms,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsIdentifier, ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
///     ChainFormsPlanConstructorParams, ChainFormsPlanParams, ChainIdentityInputForms,
///     ChainWordLayout, ContentTermsFormExpectation, EvmIdentityInputForms,
///     HashCardFormExpectation, PQ_CHAIN_FORMS_DECLARATION, PaymentAssetFormExpectation,
///     PqIdentityInputForms,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor,
/// };
///
/// // Arrange
/// let deps = ChainFormsAcceptanceDeps;
/// let params = ChainFormsAcceptanceParams {
///     declaration: PQ_CHAIN_FORMS_DECLARATION,
///     plan_params: ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
///         identifier: ChainFormsIdentifier::Pq,
///         release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///         expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///         expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///         expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
///     }),
/// };
/// let valid_pq_payload = ChainFormsAcceptancePayload {
///     input_forms: ChainFormsOperationInputForms::DerivePrincipal(
///         ChainIdentityInputForms::PqBytes64Native(PqIdentityInputForms {
///             word_layout: ChainWordLayout::PqWords512,
///             pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         }),
///     ),
///     single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
/// };
/// let truncated_evm_payload = ChainFormsAcceptancePayload {
///     input_forms: ChainFormsOperationInputForms::DerivePrincipal(
///         ChainIdentityInputForms::EvmBytes20(EvmIdentityInputForms {
///             word_layout: ChainWordLayout::PqWords512,
///             handshake_commitment_form:
///                 HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///             did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         }),
///     ),
///     single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
/// };
///
/// // Act
/// let accepted = accept_chain_forms(&deps, params, valid_pq_payload)?;
/// let refused = accept_chain_forms(&deps, params, truncated_evm_payload);
///
/// // Assert
/// assert_eq!(
///     accepted,
///     ChainFormsOperationOutputForms::DerivedPrincipal {
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         word_layout: ChainWordLayout::PqWords512,
///     }
/// );
/// assert_eq!(
///     refused,
///     Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
///         slot: ChainFormsAcceptanceSlot::IdentityDerivation,
///         expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     })
/// );
/// # Ok::<(), ChainFormsCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsAcceptanceParams {
    /// Static member declaration for the selected `chain-forms-port` concrete.
    pub declaration: ChainFormsDeclaration,
    /// Governing stage plan parameters from the admitted or candidate plan.
    pub plan_params: ChainFormsPlanParams,
}

/// Per-operation input slot form descriptors and single-use wrapper inspection mode supplied to [`super::accept_chain_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsAcceptancePayload {
    /// Closed per-operation input slot form descriptor bundle.
    pub input_forms: ChainFormsOperationInputForms,
    /// Pre-run fold-only versus on-receipt single-use wrapper inspection mode.
    pub single_use_inspection: ChainFormsSingleUseInspection,
}

/// Direct two-arm acceptance outcome returning computed [`ChainFormsOperationOutputForms`] or [`ChainFormsCompositionRefusal`] with zero per-function wrapper structs.
pub type ChainFormsAcceptanceReturn =
    Result<ChainFormsOperationOutputForms, ChainFormsCompositionRefusal>;

/// Standalone four-slot function pointer signature for [`super::accept_chain_forms`].
pub type AcceptChainFormsFn = fn(
    &ChainFormsAcceptanceDeps,
    ChainFormsAcceptanceParams,
    ChainFormsAcceptancePayload,
) -> ChainFormsAcceptanceReturn;

pub(super) type InternalAcceptanceAdmissionReturn<T> = Result<T, ChainFormsCompositionRefusal>;
pub(super) type InternalAcceptanceUnitReturn = Result<(), ChainFormsCompositionRefusal>;

/// Uniquely owned thread-safe secret-free pre-run fold and pre-decode receipt composition refusal (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFormsCompositionRefusal {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed acceptance identifier domain rejecting `unrecognized_name`.
        domain: ChainFormsAcceptanceDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed acceptance identifier domain rejecting `wire_code`.
        domain: ChainFormsAcceptanceDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Static [`ChainFormsDeclaration::validate`] rejected a tampered or non-canonical member declaration.
    InvalidDeclaration {
        /// Failing member-declaration slot ([`ChainFormsAcceptanceSlot::MemberDeclaration`]).
        slot: ChainFormsAcceptanceSlot,
        /// Underlying [`ChainFormsDeclarationError`] surfaced intact via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// Stage [`ChainFormsPlanParams::validate`] rejected internally contradictory plan parameters.
    InvalidPlanParams {
        /// Failing stage plan-parameters slot ([`ChainFormsAcceptanceSlot::StagePlanParams`]).
        slot: ChainFormsAcceptanceSlot,
        /// Underlying [`ChainFormsDeclarationError`] surfaced intact via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// `params.declaration.identifier` disagreed with `params.plan_params.expected_chain_forms`.
    SelectedMemberDisagreement {
        /// Chain-forms member declared on `params.declaration`.
        declared_member: ChainFormsIdentifier,
        /// Chain-forms member expected by `params.plan_params`.
        expected_member: ChainFormsIdentifier,
    },
    /// Carried [`ChainWordLayout`] disagreed with `params.plan_params.expected_word_layout` (`BS33`).
    WordLayoutConflict {
        /// Failing word-layout or identity-derivation slot.
        slot: ChainFormsAcceptanceSlot,
        /// Expected [`ChainWordLayout`] (`EvmWords256` vs `PqWords512`).
        expected_layout: ChainWordLayout,
        /// Actual [`ChainWordLayout`] supplied.
        actual_layout: ChainWordLayout,
    },
    /// Carried [`PrincipalIdFormDescriptor`] disagreed with `params.plan_params.expected_principal_form` (`LC04`).
    PrincipalWidthConflict {
        /// Failing principal-address or identity-derivation slot.
        slot: ChainFormsAcceptanceSlot,
        /// Expected [`PrincipalIdFormDescriptor`] (`EvmBytes20` vs `ProtocolBytes64`).
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] supplied.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Carried [`EntitlementIdFormDescriptor`] disagreed with `params.plan_params.expected_entitlement_form` (`LC04`).
    EntitlementWidthConflict {
        /// Failing entitlement-token slot ([`ChainFormsAcceptanceSlot::EntitlementToken`]).
        slot: ChainFormsAcceptanceSlot,
        /// Expected [`EntitlementIdFormDescriptor`] (`EvmUint256` vs `ProtocolBytes64`).
        expected_entitlement_form: EntitlementIdFormDescriptor,
        /// Actual [`EntitlementIdFormDescriptor`] supplied.
        actual_entitlement_form: EntitlementIdFormDescriptor,
    },
    /// `EvmBytes20` account derivation carried `AnySchemeSigner` or carried `LaunchStageHandshake` under `PostQuantumOnly`.
    InadmissibleHandshakeCommitmentForm {
        /// Failing handshake-commitment slot ([`ChainFormsAcceptanceSlot::HandshakeCommitment`]).
        slot: ChainFormsAcceptanceSlot,
        /// Active [`ReleaseCompatibilitySetFormDescriptor`].
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Rejected [`HandshakeKeyCommitmentFormDescriptor`].
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Account derivation or statement slot carried a non-initial [`PqKeyCommitmentFormDescriptor`].
    InadmissiblePqAnchorForm {
        /// Failing post-quantum anchor slot ([`ChainFormsAcceptanceSlot::PostQuantumAnchor`]).
        slot: ChainFormsAcceptanceSlot,
        /// Required [`PqKeyCommitmentFormDescriptor`] (`InitialMlDsa87Anchor`).
        expected_anchor_form: PqKeyCommitmentFormDescriptor,
        /// Rejected [`PqKeyCommitmentFormDescriptor`].
        actual_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Account derivation carried a non-on-chain [`DidDocumentAnchorFormDescriptor`].
    UnsupportedDidAnchorForm {
        /// Governing [`ChainIdentityFormDescriptor`].
        identity_form: ChainIdentityFormDescriptor,
        /// Rejected [`DidDocumentAnchorFormDescriptor`].
        did_anchor_form: DidDocumentAnchorFormDescriptor,
    },
    /// Compatibility-suite statement form disagreed with the statement's capability choice, chain member, or release set.
    IncompatibleSuiteStatement {
        /// Selected [`ChainFormsIdentifier`].
        chain_forms: ChainFormsIdentifier,
        /// Active [`ReleaseCompatibilitySetFormDescriptor`].
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Statement [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
        /// Rejected [`CompatibilityStatementFormDescriptor`].
        compatibility_statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Delivery `(verifier_form, credential_form, envelope_algebra)` slots disagreed with `statement_form`.
    IncompatibleDeliveryCollaborators {
        /// Governing [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Supplied [`VerifierForm`].
        verifier_form: VerifierForm,
        /// Supplied [`CredentialForm`].
        credential_form: CredentialForm,
        /// Supplied [`EnvelopeAlgebraIdentifier`].
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// [`DeliveryPurpose`] is disallowed by `statement_form` or `identity_scope`.
    DisallowedDeliveryPurpose {
        /// Governing [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Governing [`IdentityScope`].
        identity_scope: IdentityScope,
        /// Disallowed [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// [`crate::declaration::ChainDeliveryTranscriptFormDescriptor::resolve`] rejected `statement_form` on `chain_forms`.
    DeliveryTranscriptResolutionFailed {
        /// Selected [`ChainFormsIdentifier`].
        chain_forms: ChainFormsIdentifier,
        /// Rejected [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Underlying [`ChainFormsDeclarationError`] surfaced intact via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// `(purpose, old_interval_form, new_interval_form)` violated genesis versus post-genesis interval transition rules.
    InvalidIntervalTransition {
        /// Governing [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
        /// Supplied prior [`IntervalIndexFormDescriptor`].
        old_interval_form: IntervalIndexFormDescriptor,
        /// Supplied next [`IntervalIndexFormDescriptor`].
        new_interval_form: IntervalIndexFormDescriptor,
    },
    /// [`crate::declaration::ChainPopTranscriptFormDescriptor::resolve`] rejected `pop_form` on `chain_forms`.
    PopTranscriptResolutionFailed {
        /// Selected [`ChainFormsIdentifier`].
        chain_forms: ChainFormsIdentifier,
        /// Rejected [`PopStatementFormDescriptor`].
        pop_form: PopStatementFormDescriptor,
        /// Underlying [`ChainFormsDeclarationError`] surfaced intact via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// Option C1 `asset_root_form` lacked `Plaintext` role or carried `Blake3Bao1k` on `Chain_PQ` (`BS33`).
    InadmissibleAssetRootForm {
        /// Selected [`ChainFormsIdentifier`].
        chain_forms: ChainFormsIdentifier,
        /// Rejected [`MerkleRootForm`].
        asset_root_form: MerkleRootForm,
    },
    /// Attempted [`SettlementTierIdentifier`] fell below `params.plan_params.expected_settlement_tier_floor`.
    InsufficientSettlementTier {
        /// Attempted [`SettlementTierIdentifier`].
        attempted_tier: SettlementTierIdentifier,
        /// Required stage minimum [`SettlementTierIdentifier`].
        required_floor: SettlementTierIdentifier,
    },
    /// Stage plan expectation (`DeploymentHashCard`, `ContentTerms`, `PaymentAsset`, or `ClaimVoucher`) failed.
    PlanExpectationViolated {
        /// Failing expectation [`ChainFormsAcceptanceSlot`].
        slot: ChainFormsAcceptanceSlot,
    },
    /// Carried [`Caip2ChainNamespace`] disagreed with `params.plan_params.expected_caip2_namespace`.
    Caip2NamespaceConflict {
        /// Expected [`Caip2ChainNamespace`] (`Eip155` vs `ChainPq`).
        expected_namespace: Caip2ChainNamespace,
        /// Actual [`Caip2ChainNamespace`] supplied.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Unsigned intent carried a non-`IntentCounter` [`ReplayKeyingModeIdentifier`].
    InadmissibleReplayKeyingMode {
        /// Mandatory [`ReplayKeyingModeIdentifier`] (`IntentCounter`).
        expected_mode: ReplayKeyingModeIdentifier,
        /// Rejected [`ReplayKeyingModeIdentifier`].
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// [`DeploymentAllocationSlotExpectation`] disagreed with `action_kind == IntentActionKind::RegisterDeployment`.
    InvalidDeploymentAllocationSlot {
        /// Governing [`IntentActionKind`].
        action_kind: IntentActionKind,
        /// Rejected [`DeploymentAllocationSlotExpectation`].
        allocation_slot: DeploymentAllocationSlotExpectation,
    },
    /// `AssembleSignedIntent` carried an unsigned [`ChainIntentTranscriptFormDescriptor`] disagreeing with the selected member.
    IntentTranscriptFormDisagreement {
        /// Expected [`ChainIntentTranscriptFormDescriptor`].
        expected_form: ChainIntentTranscriptFormDescriptor,
        /// Actual [`ChainIntentTranscriptFormDescriptor`] supplied.
        actual_form: ChainIntentTranscriptFormDescriptor,
    },
    /// `ExtractSignedIntentTranscript` carried a [`SignedIntentFormDescriptor`] disagreeing with the selected member.
    SignedIntentFormDisagreement {
        /// Expected [`SignedIntentFormDescriptor`].
        expected_form: SignedIntentFormDescriptor,
        /// Actual [`SignedIntentFormDescriptor`] supplied.
        actual_form: SignedIntentFormDescriptor,
    },
    /// `signer_scheme` lacks authority for `action_kind` on `chain_forms` (`ML-DSA-87`-only on `Pq` and `RotatePqKeyCommitment`).
    UnauthorizedIntentSignerScheme {
        /// Selected [`ChainFormsIdentifier`].
        chain_forms: ChainFormsIdentifier,
        /// Target [`IntentActionKind`].
        action_kind: IntentActionKind,
        /// Unauthorized [`SignatureSchemeId`].
        signer_scheme: SignatureSchemeId,
    },
    /// Authorizing [`ChainIntentSignerCommitmentForm`] is incompatible with `(chain_forms, action_kind, signer_scheme)`.
    IncompatibleSignerCommitmentForm {
        /// Selected [`ChainFormsIdentifier`].
        chain_forms: ChainFormsIdentifier,
        /// Target [`IntentActionKind`].
        action_kind: IntentActionKind,
        /// Authorizing [`SignatureSchemeId`].
        signer_scheme: SignatureSchemeId,
        /// Rejected [`ChainIntentSignerCommitmentForm`].
        commitment_form: ChainIntentSignerCommitmentForm,
    },
    /// `ReceiptWrapper` custody was supplied on an operation or intent action that consumes zero single-use wrappers.
    UnexpectedSingleUseWrapper {
        /// Rejecting [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
        /// Failing [`ChainFormsAcceptanceSlot`] (`SingleUseCustody`).
        slot: ChainFormsAcceptanceSlot,
    },
    /// Secret-backed [`SingleUseFormDescriptor`] was supplied on a public chain slot.
    SecretMaterialOnPublicChainSlot {
        /// Failing public chain [`ChainFormsAcceptanceSlot`].
        slot: ChainFormsAcceptanceSlot,
        /// Refused [`SecretMaterialKind`].
        material_kind: SecretMaterialKind,
        /// Refused [`SecretCustodyClass`].
        custody_class: SecretCustodyClass,
    },
    /// Public [`SingleUseFormDescriptor`] carried the wrong [`PublicSingleUseMaterialKind`] or fell outside `min_bytes..=max_bytes`.
    InadmissibleSingleUsePublicForm {
        /// Failing public chain [`ChainFormsAcceptanceSlot`].
        slot: ChainFormsAcceptanceSlot,
        /// Expected [`PublicSingleUseMaterialKind`].
        expected_material: PublicSingleUseMaterialKind,
        /// Rejected [`SingleUseFormDescriptor`].
        actual_form: SingleUseFormDescriptor,
        /// Inclusive minimum permitted byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
    },
}
