//! Public static declaration constants, closed classification enums, admitted member declaration, typed resolver parameters, pre-fold declaration refusal, and four-slot entrypoint types for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration, ChainFormsDeclarationError,
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanParams,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor,
    ContentTermsFormExpectation, EVM_CHAIN_FORMS_DECLARATION, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementFormDescriptor};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::settings::EvmChainFormsSettings;

/// Canonical Stage-1 `Base` EVM static member declaration equal to [`EVM_CHAIN_FORMS_DECLARATION`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
pub const EVM_CHAIN_FORMS_MEMBER_DECLARATION: ChainFormsDeclaration = EVM_CHAIN_FORMS_DECLARATION;

/// Strictly ascending table of all `5` [`AlgebraicCapabilityChoice`] suites admitted on Stage-1 `Base` EVM (`CR-09`, `S32`).
pub const EVM_ADMITTED_CAPABILITY_CHOICES: [AlgebraicCapabilityChoice; 5] = [
    AlgebraicCapabilityChoice::ModuleLweCat5,
    AlgebraicCapabilityChoice::Bls12_381,
    AlgebraicCapabilityChoice::Bn254,
    AlgebraicCapabilityChoice::DualModuleLweBls12_381,
    AlgebraicCapabilityChoice::ModuleLweCat3,
];

/// Strictly ascending table of all `3` [`CompatibilityStatementFormDescriptor`] variants admitted on Stage-1 `Base` EVM (`CR-09`, `S32`).
pub const EVM_ADMITTED_COMPATIBILITY_STATEMENT_FORMS: [CompatibilityStatementFormDescriptor; 3] = [
    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
    CompatibilityStatementFormDescriptor::HybridDualCombiner,
    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
];

/// Strictly ascending table of both [`CommitmentSchemeId`] schemes admitted on Stage-1 `Base` EVM (`CR-09`, `BS33`).
pub const EVM_ADMITTED_COMMITMENT_SCHEMES: [CommitmentSchemeId; 2] = [
    CommitmentSchemeId::CtMerkle512_4kV1,
    CommitmentSchemeId::Blake3Bao1k,
];

/// Strictly ascending table of all `3` Stage-1 `Base` EVM [`ChainDeliveryTranscriptFormDescriptor`] variants (`CR-09`, `BS33`, `S32`).
pub const EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS: [ChainDeliveryTranscriptFormDescriptor; 3] = [
    ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
    ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
    ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
];

/// Strictly ascending table of all `3` Stage-1 `Base` EVM [`ChainPopTranscriptFormDescriptor`] variants (`CR-09`, `BS33`, `S32`).
pub const EVM_ADMITTED_POP_TRANSCRIPT_FORMS: [ChainPopTranscriptFormDescriptor; 3] = [
    ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
    ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
    ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
];

/// Strictly ascending table of all `6` Stage-1 `Base` EVM [`ChainStatementTranscriptFormDescriptor`] variants (`3` delivery forms followed by `3` recipient PoP forms; `CR-09`, `BS33`, `S32`).
pub const EVM_ADMITTED_STATEMENT_TRANSCRIPT_FORMS: [ChainStatementTranscriptFormDescriptor; 6] = [
    ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
    ),
    ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22,
    ),
    ChainStatementTranscriptFormDescriptor::Delivery(
        ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
    ),
    ChainStatementTranscriptFormDescriptor::RecipientPop(
        ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr,
    ),
    ChainStatementTranscriptFormDescriptor::RecipientPop(
        ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey,
    ),
    ChainStatementTranscriptFormDescriptor::RecipientPop(
        ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
    ),
];

/// Strictly ascending table of all `5` [`ChainFormsOperationKind`] operations implemented by Stage-1 `Base` EVM chain forms (`CR-09`, `LC-13`).
pub const EVM_ADMITTED_OPERATIONS: [ChainFormsOperationKind; 5] = [
    ChainFormsOperationKind::DerivePrincipal,
    ChainFormsOperationKind::EncodeStatementTranscript,
    ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
    ChainFormsOperationKind::AssembleSignedIntent,
    ChainFormsOperationKind::ExtractSignedIntentTranscript,
];

/// Strictly ascending table of all `3` move-only [`PublicSingleUseMaterialKind`] artifacts crossing Stage-1 `Base` EVM `IChainFormsPort` slots (`CR-09`, `LC-13`, `X33`).
pub const EVM_ADMITTED_SINGLE_USE_MATERIAL_KINDS: [PublicSingleUseMaterialKind; 3] = [
    PublicSingleUseMaterialKind::DeploymentId,
    PublicSingleUseMaterialKind::SignedIntent,
    PublicSingleUseMaterialKind::ClaimVoucher,
];

/// Strictly ascending table of all `8` [`SignatureSchemeId`] schemes admitted for non-rotation Stage-1 `Base` `ERC-1271`/`EIP-712` device-registry signing (`LC-13`).
pub const EVM_ADMITTED_DEVICE_REGISTRY_SIGNER_SCHEMES: [SignatureSchemeId; 8] = [
    SignatureSchemeId::MlDsa87,
    SignatureSchemeId::MlDsa65,
    SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
    SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
    SignatureSchemeId::Ed25519,
    SignatureSchemeId::Secp256k1,
    SignatureSchemeId::EcdsaP256,
    SignatureSchemeId::EcdsaP384,
];

/// Strictly ascending `1`-element [`SignatureSchemeId`] table enforcing `ML-DSA-87`-only `RotatePqKeyCommitment` post-quantum anchor rotation authority with zero `secp256k1` authority (`X33`).
pub const EVM_PQ_ROTATION_AUTHORITY_SCHEMES: [SignatureSchemeId; 1] = [SignatureSchemeId::MlDsa87];

/// Closed Stage-1 `Base` EVM delivery-statement transcript family making `Chain_PQ` variants unrepresentable (`CR-09`, `BS33`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BS33, S32, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-PROJECTION, BRANCH-DELIVERY-FAMILY-SHARED-T3-CONJUNCTIVE, BRANCH-DELIVERY-FAMILY-SHARED-T3-STANDARD
/// // Contract: EvmDeliveryTranscriptFamily::ALL strictly ascends under Ord, projects onto EVM ChainDeliveryTranscriptFormDescriptor variants, and marks only AlternativeDConjunctive as carrying shared_t3_context_digest.
/// // Arrange: EvmDeliveryTranscriptFamily::ALL.
/// // Act: inspect adjacent Ord ordering, name(), to_port_descriptor(), and carries_shared_t3_context_digest() across ALL.
/// // Assert: ALL strictly ascends, spellings equal ["chained_schnorr", "unchained_lnp22", "alternative_d_conjunctive"], port descriptors match EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS, and carries_shared_t3_context_digest is [false, false, true].
/// use concrete_chain_forms_evm::declaration::{
///     EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS, EvmDeliveryTranscriptFamily,
/// };
///
/// // Arrange
/// let all = EvmDeliveryTranscriptFamily::ALL;
///
/// // Act
/// let names = all.map(EvmDeliveryTranscriptFamily::name);
/// let port_descriptors = all.map(EvmDeliveryTranscriptFamily::to_port_descriptor);
/// let shared_t3_flags = all.map(EvmDeliveryTranscriptFamily::carries_shared_t3_context_digest);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     ["chained_schnorr", "unchained_lnp22", "alternative_d_conjunctive"],
/// );
/// assert_eq!(port_descriptors, EVM_ADMITTED_DELIVERY_TRANSCRIPT_FORMS);
/// assert_eq!(shared_t3_flags, [false, false, true]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmDeliveryTranscriptFamily {
    /// Stage-1 `Base` EVM chained pairing Schnorr delivery transcript (`"chained_schnorr"`).
    ChainedSchnorr,
    /// Stage-1 `Base` EVM unchained `LNP22` lattice delivery transcript (`"unchained_lnp22"`).
    UnchainedLnp22,
    /// Stage-1 `Base` EVM `Alternative D` conjunctive delivery transcript carrying a `64`-byte `shared_t3_context_digest` (`"alternative_d_conjunctive"`, `S32`).
    AlternativeDConjunctive,
}

/// Closed Stage-1 `Base` EVM on-chain recipient PoP transcript family making `Chain_PQ` and off-chain `Q17g` pairwise PoPs unrepresentable (`CR-09`, `BS33`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BS33, S32, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-PROJECTION
/// // Contract: EvmPopTranscriptFamily::ALL strictly ascends under Ord, maps to canonical lowercase snake-case spellings, and projects bijectively onto EVM_ADMITTED_POP_TRANSCRIPT_FORMS.
/// // Arrange: EvmPopTranscriptFamily::ALL.
/// // Act: inspect Ord order, name(), and to_port_descriptor() across ALL.
/// // Assert: ALL strictly ascends, spellings equal ["classical_schnorr", "mlwe_t1_short_key", "alternative_d_dual"], and port descriptors equal EVM_ADMITTED_POP_TRANSCRIPT_FORMS.
/// use concrete_chain_forms_evm::declaration::{
///     EVM_ADMITTED_POP_TRANSCRIPT_FORMS, EvmPopTranscriptFamily,
/// };
///
/// // Arrange
/// let all = EvmPopTranscriptFamily::ALL;
///
/// // Act
/// let names = all.map(EvmPopTranscriptFamily::name);
/// let port_descriptors = all.map(EvmPopTranscriptFamily::to_port_descriptor);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     ["classical_schnorr", "mlwe_t1_short_key", "alternative_d_dual"],
/// );
/// assert_eq!(port_descriptors, EVM_ADMITTED_POP_TRANSCRIPT_FORMS);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmPopTranscriptFamily {
    /// Stage-1 `Base` EVM classical pairing Schnorr recipient PoP transcript (`"classical_schnorr"`).
    ClassicalSchnorr,
    /// Stage-1 `Base` EVM `Module-LWE` `T1` short-key recipient PoP transcript (`"mlwe_t1_short_key"`).
    MlweT1ShortKey,
    /// Stage-1 `Base` EVM `Alternative D` dual recipient PoP transcript (`"alternative_d_dual"`, `S32`).
    AlternativeDDual,
}

/// Closed signer-authority class distinguishing `8`-scheme Stage-1 `Base` `ERC-1271`/`EIP-712` device-registry signing (`LC-13`) from `ML-DSA-87`-only `RotatePqKeyCommitment` rotation authority (`X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-PROJECTION
/// // Contract: EvmIntentSignerAuthorityClass::ALL strictly ascends under Ord and maps to canonical lowercase snake-case spellings.
/// // Arrange: EvmIntentSignerAuthorityClass::ALL.
/// // Act: inspect Ord order and name() across ALL.
/// // Assert: ALL strictly ascends and spellings equal ["device_registry_account", "post_quantum_rotation_anchor"].
/// use concrete_chain_forms_evm::declaration::EvmIntentSignerAuthorityClass;
///
/// // Arrange
/// let all = EvmIntentSignerAuthorityClass::ALL;
///
/// // Act
/// let names = all.map(EvmIntentSignerAuthorityClass::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     ["device_registry_account", "post_quantum_rotation_anchor"],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmIntentSignerAuthorityClass {
    /// General `8`-scheme Stage-1 `Base` `ERC-1271`/`EIP-712` device-registry account signing (`"device_registry_account"`, `LC-13`).
    DeviceRegistryAccount,
    /// Exclusive `ML-DSA-87` post-quantum anchor rotation authority (`"post_quantum_rotation_anchor"`, `X33`).
    PostQuantumRotationAnchor,
}

/// Closed classifier for pre-fold Stage-1 `Base` EVM chain-forms declaration refusals used in structured `tracing` events without relying on `Debug` or `Display` text (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-ENUM-NAME-AND-PROJECTION
/// // Contract: EvmChainFormsDeclarationRefusalKind::ALL strictly ascends under Ord and maps every variant to its distinct canonical lowercase snake-case spelling.
/// // Arrange: EvmChainFormsDeclarationRefusalKind::ALL.
/// // Act: inspect Ord order and name() across ALL.
/// // Assert: ALL strictly ascends and spellings equal all six canonical refusal-kind names.
/// use concrete_chain_forms_evm::declaration::EvmChainFormsDeclarationRefusalKind;
///
/// // Arrange
/// let all = EvmChainFormsDeclarationRefusalKind::ALL;
///
/// // Act
/// let names = all.map(EvmChainFormsDeclarationRefusalKind::name);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "member_mismatch",
///         "plan_params_member_mismatch",
///         "disallowed_delivery_purpose",
///         "pairwise_pop_refusal",
///         "signer_authority_refusal",
///         "port_declaration_failure",
///     ],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmChainFormsDeclarationRefusalKind {
    /// Non-`Evm` chain-forms member identifier routed to Stage-1 `Base` EVM declaration resolution (`"member_mismatch"`).
    MemberMismatch,
    /// Cross-chain non-`Evm` [`ChainFormsPlanParams`] routed to Stage-1 `Base` EVM stage-plan verification (`"plan_params_member_mismatch"`).
    PlanParamsMemberMismatch,
    /// Disallowed `(DeliveryStatementFormDescriptor, DeliveryPurpose)` pairing (`"disallowed_delivery_purpose"`).
    DisallowedDeliveryPurpose,
    /// Off-chain `Q17g` pairwise device-binding PoP supplied for on-chain recipient registration (`"pairwise_pop_refusal"`).
    PairwisePopRefusal,
    /// Unauthorized signer scheme for `IntentActionKind` (`"signer_authority_refusal"`).
    SignerAuthorityRefusal,
    /// Upstream [`ChainFormsDeclarationError`] surfaced during stage plan validation (`"port_declaration_failure"`).
    PortDeclarationFailure,
}

/// Closed pre-fold plan-check mode replacing `Option<ChainFormsPlanParams>` so declaration-graph cycle discovery and stage plan validation are explicit variants (`CR-09`, `LC-13`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmStagePlanCheck {
    /// Pre-fold declaration-graph discovery only (no stage plan validation requested).
    GraphDiscoveryOnly,
    /// Full pre-fold stage plan consistency validation against the carried [`ChainFormsPlanParams`].
    StagePlan(ChainFormsPlanParams),
}

/// Typed constructor parameters for [`EvmChainFormsDeclaration::new`] binding admitted zero-setting [`EvmChainFormsSettings`] (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationConstructorParams {
    /// Admitted Stage-1 `Base` EVM zero-setting configuration value from [`crate::settings`].
    pub settings: EvmChainFormsSettings,
}

/// Owned admitted static Stage-1 `Base` EVM chain-forms member declaration binding [`EvmChainFormsSettings`] to [`EVM_CHAIN_FORMS_DECLARATION`] with zero inner family selections or signature-concrete handles (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-EVM-DECLARATION-CONSTRUCT-AND-PROJECT, BRANCH-EVM-DECLARATION-CAPABILITY-AND-COMMITMENT-ADMISSION, BRANCH-EVM-DECLARATION-SINGLE-USE-FORM-ADMITTED, BRANCH-EVM-DECLARATION-SINGLE-USE-FORM-REFUSED, BRANCH-EVM-DECLARATION-PLAN-PARAMS-FOR-STAGE
/// // Contract: EvmChainFormsDeclaration::new projects fixed Stage-1 Base EVM invariants, evaluates capability/commitment/single-use predicates, and builds validated ChainFormsPlanParams for Evm.
/// // Arrange: admitted EvmChainFormsSettings, EvmStagePlanParams under DualStage, one admitted PublicUnscoped SignedIntent form, and one secret-backed Unscoped form.
/// // Act: construct EvmChainFormsDeclaration::new, query projections, evaluate admission predicates, and call plan_params_for_stage().
/// // Assert: projections match Stage-1 Base EVM invariants, admitted forms return true while secret-backed and non-EVM forms return false, and plan_params_for_stage() passes ChainFormsPlanParams::validate().
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use chain_forms_port::declaration::{
///     ChainFormsIdentifier, ChainFormsInnerSelections, ChainWordLayout,
///     ContentTermsFormExpectation, HashCardFormExpectation, PaymentAssetFormExpectation,
/// };
/// use concrete_chain_forms_evm::declaration::{
///     EVM_CHAIN_FORMS_MEMBER_DECLARATION, EvmChainFormsDeclaration,
///     EvmChainFormsDeclarationConstructorParams, EvmStagePlanParams,
/// };
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let settings = EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
/// let stage_plan_params = EvmStagePlanParams {
///     release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///     expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
///     expected_hash_card_form: HashCardFormExpectation::Unconstrained,
///     expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
///     expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
/// };
/// let signed_intent_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 64,
/// };
/// let secret_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::IdentitySigningKey {
///         declared_byte_length: 32,
///     },
/// };
///
/// // Act
/// let declaration = EvmChainFormsDeclaration::new(EvmChainFormsDeclarationConstructorParams {
///     settings,
/// });
/// let plan = declaration.plan_params_for_stage(stage_plan_params);
///
/// // Assert
/// assert_eq!(declaration.settings(), settings);
/// assert_eq!(declaration.port_declaration(), EVM_CHAIN_FORMS_MEMBER_DECLARATION);
/// assert_eq!(declaration.member_identifier(), ChainFormsIdentifier::Evm);
/// assert_eq!(declaration.word_layout(), ChainWordLayout::EvmWords256);
/// assert_eq!(declaration.caip2_namespace(), Caip2ChainNamespace::Eip155);
/// assert_eq!(declaration.inner_selections(), ChainFormsInnerSelections::None);
/// assert!(declaration.admits_commitment_scheme(CommitmentSchemeId::Blake3Bao1k));
/// assert!(declaration.admits_did_anchor_form(DidDocumentAnchorFormDescriptor::OnChainJcsDigest));
/// assert!(!declaration.admits_did_anchor_form(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument));
/// assert!(declaration.admits_handshake_key_commitment_form(
///     HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
/// ));
/// assert!(!declaration.admits_handshake_key_commitment_form(
///     HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
/// ));
/// assert!(declaration.admits_single_use_form(signed_intent_form));
/// assert!(!declaration.admits_single_use_form(secret_form));
/// assert!(plan.validate().is_ok());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclaration {
    pub(super) settings: EvmChainFormsSettings,
    pub(super) port_declaration: ChainFormsDeclaration,
}

/// Explicit stage plan parameters supplied to [`EvmChainFormsDeclaration::plan_params_for_stage`] with zero hidden production defaults (`CR-09`, `LC-13`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmStagePlanParams {
    /// Active release compatibility-set form (`DualStage` or `PostQuantumOnly`).
    pub release_compatibility_form: ReleaseCompatibilitySetFormDescriptor,
    /// Minimum required settlement finality tier floor.
    pub expected_settlement_tier_floor: SettlementTierIdentifier,
    /// Optional required deployment hash-card form expectation.
    pub expected_hash_card_form: HashCardFormExpectation,
    /// Optional required content-terms form expectation.
    pub expected_content_terms_form: ContentTermsFormExpectation,
    /// Optional required payment-asset form expectation.
    pub expected_payment_asset_form: PaymentAssetFormExpectation,
}

/// Typed parameters for [`EvmChainFormsDeclaration::resolve_delivery_transcript_family`] (`CR-09`, `BS33`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmDeliveryTranscriptResolveParams {
    /// Delivery statement form descriptor to resolve onto Stage-1 `Base` EVM.
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Verifiable-delivery settlement purpose verified against `statement_form.admits_purpose`.
    pub purpose: DeliveryPurpose,
}

/// Typed parameters for [`EvmChainFormsDeclaration::resolve_pop_transcript_family`] (`CR-09`, `BS33`, `S32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmPopTranscriptResolveParams {
    /// Recipient PoP statement form descriptor to resolve onto Stage-1 `Base` EVM.
    pub pop_form: PopStatementFormDescriptor,
}

/// Typed parameters for [`EvmChainFormsDeclaration::admit_intent_signer_scheme`] (`LC-13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmIntentSignerCheckParams {
    /// Candidate intent signature scheme identifier.
    pub scheme_id: SignatureSchemeId,
    /// Target on-chain intent action kind.
    pub action_kind: IntentActionKind,
}

/// Named two-arm return alias for [`EvmChainFormsDeclaration::resolve_delivery_transcript_family`].
pub type EvmDeliveryTranscriptResolveReturn =
    Result<EvmDeliveryTranscriptFamily, EvmChainFormsDeclarationError>;

/// Named two-arm return alias for [`EvmChainFormsDeclaration::resolve_pop_transcript_family`].
pub type EvmPopTranscriptResolveReturn =
    Result<EvmPopTranscriptFamily, EvmChainFormsDeclarationError>;

/// Named two-arm return alias for [`EvmChainFormsDeclaration::admit_intent_signer_scheme`].
pub type EvmIntentSignerAdmissionReturn =
    Result<EvmIntentSignerAuthorityClass, EvmChainFormsDeclarationError>;

/// Distinct uniquely owned thread-safe pre-fold declaration refusal for Stage-1 `Base` EVM chain forms, separate from runtime family errors and carrying zero raw secrets or vendor types (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BS33, S32, X33, BRANCH-EVM-DECLARATION-ERROR-CLASSIFY-AND-RENDER, BRANCH-EVM-DECLARATION-ERROR-SOURCE-NONE, BRANCH-EVM-DECLARATION-ERROR-SOURCE-PORT
/// // Contract: EvmChainFormsDeclarationError::kind classifies each variant, expected_member always returns Evm, Display renders secret-free typed spellings, and Error::source returns Some only for PortDeclaration.
/// // Arrange: one NonEvmMemberRequested refusal and one PortDeclaration(InconsistentPlanParams) refusal.
/// // Act: query kind(), expected_member(), source(), and to_string() on both errors.
/// // Assert: NonEvmMemberRequested has kind MemberMismatch and source None; PortDeclaration has kind PortDeclarationFailure and source downcasting to ChainFormsDeclarationError; both expect Evm and format canonical spellings.
/// use std::error::Error;
///
/// use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsIdentifier};
/// use concrete_chain_forms_evm::declaration::{
///     EvmChainFormsDeclarationError, EvmChainFormsDeclarationRefusalKind,
/// };
///
/// // Arrange
/// let mismatch = EvmChainFormsDeclarationError::NonEvmMemberRequested {
///     actual: ChainFormsIdentifier::Pq,
/// };
/// let port_error = ChainFormsDeclarationError::InconsistentPlanParams {
///     identifier: ChainFormsIdentifier::Evm,
/// };
/// let wrapped = EvmChainFormsDeclarationError::PortDeclaration(port_error.clone());
///
/// // Act
/// let mismatch_text = mismatch.to_string();
/// let wrapped_text = wrapped.to_string();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<ChainFormsDeclarationError>());
///
/// // Assert
/// assert_eq!(mismatch.kind(), EvmChainFormsDeclarationRefusalKind::MemberMismatch);
/// assert_eq!(mismatch.expected_member(), ChainFormsIdentifier::Evm);
/// assert!(mismatch.source().is_none());
/// assert!(mismatch_text.contains("member_mismatch"));
/// assert!(mismatch_text.contains("evm"));
/// assert!(mismatch_text.contains("pq"));
/// assert_eq!(wrapped.kind(), EvmChainFormsDeclarationRefusalKind::PortDeclarationFailure);
/// assert_eq!(wrapped.expected_member(), ChainFormsIdentifier::Evm);
/// assert_eq!(wrapped_source, Some(&port_error));
/// assert!(wrapped_text.contains("port_declaration_failure"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmChainFormsDeclarationError {
    /// Non-`Evm` [`ChainFormsIdentifier`] routed to Stage-1 `Base` EVM declaration resolution.
    NonEvmMemberRequested {
        /// Routed non-`Evm` chain-forms member identifier.
        actual: ChainFormsIdentifier,
    },
    /// Non-`Evm` [`ChainFormsPlanParams`] routed to Stage-1 `Base` EVM stage-plan validation.
    NonEvmPlanParams {
        /// Cross-chain `expected_chain_forms` member identifier carried by the stage plan parameters.
        actual: ChainFormsIdentifier,
    },
    /// Disallowed `(statement_form, purpose)` pair rejected ahead of delivery transcript selection (`CR-09`, `S32`).
    PurposeDisallowedForStatementForm {
        /// Delivery statement form descriptor that refused `purpose`.
        statement_form: DeliveryStatementFormDescriptor,
        /// Disallowed verifiable-delivery settlement purpose.
        purpose: DeliveryPurpose,
    },
    /// Off-chain `Q17g` pairwise device-binding PoP refused on Stage-1 `Base` on-chain recipient registration (`CR-09`).
    PairwisePopDisallowedOnChain {
        /// Rejected pairwise [`PopStatementFormDescriptor`].
        pop_form: PopStatementFormDescriptor,
    },
    /// Unauthorized [`SignatureSchemeId`] refused for `action_kind` (`X33`).
    IntentSignerSchemeRefused {
        /// Rejected candidate signature scheme identifier.
        scheme_id: SignatureSchemeId,
        /// Target on-chain intent action kind.
        action_kind: IntentActionKind,
    },
    /// Upstream [`ChainFormsDeclarationError`] surfaced intact via [`std::error::Error::source`].
    PortDeclaration(ChainFormsDeclarationError),
}

/// Fieldless collaborator dependencies for [`super::resolve_evm_chain_forms_declaration`] holding zero collaborators because static Stage-1 `Base` EVM declaration resolution invokes no port or inner family call (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmChainFormsDeclarationDeps {}

/// Trusted routing and pre-fold check parameters for [`super::resolve_evm_chain_forms_declaration`] (`CR-09`, `LC-13`, `BS33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationParams {
    /// Chain-forms member identifier routed to Stage-1 `Base` EVM declaration resolution (must be [`ChainFormsIdentifier::Evm`]).
    pub expected_member: ChainFormsIdentifier,
    /// Explicit pre-fold check mode distinguishing declaration-graph discovery from stage plan validation.
    pub stage_plan_check: EvmStagePlanCheck,
}

/// Trusted admitted settings payload for [`super::resolve_evm_chain_forms_declaration`] (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsDeclarationPayload {
    /// Admitted Stage-1 `Base` EVM zero-setting configuration value from [`crate::settings`].
    pub settings: EvmChainFormsSettings,
}

/// Named two-arm return alias for [`super::resolve_evm_chain_forms_declaration`].
pub type EvmChainFormsDeclarationReturn =
    Result<EvmChainFormsDeclaration, EvmChainFormsDeclarationError>;

/// Named standalone four-slot function signature for [`super::resolve_evm_chain_forms_declaration`].
pub type ResolveEvmChainFormsDeclarationFn = fn(
    &EvmChainFormsDeclarationDeps,
    EvmChainFormsDeclarationParams,
    EvmChainFormsDeclarationPayload,
) -> EvmChainFormsDeclarationReturn;
