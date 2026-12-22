//! Operation-aligned input structs, unified stage input union, invocation envelope, and execution payload types for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    SidecarEntryProduct, SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, HashCardAdvisoryBacklinkView, HashCardUpstreamAttestationView,
    PayloadCipherIv, ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::{IssuanceSecretProduct, ParameterSetProduct};
use protocol_products::deployment_identity::{
    ContentTermsProduct, DeploymentId, EntitlementId, IntervalIndex, PrincipalId,
    SingleUseDeploymentId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProduct, PopStatementProduct, WrapCoinsProduct,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimProofClassIdentifier, ClaimVoucherProduct, SignedIntentProduct,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment,
};
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::piece_geometry::{GroupIndexProduct, PieceGeometryProduct};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{DependencyClosureEntry, PublishPricingSpecification};

/// Move-only input for explicit publisher Option H1 `KMAC256` key derivation (`CR-05`, `PC-01`).
#[derive(Debug)]
pub struct DerivePublisherKeysInput {
    /// Single-use non-reusable deployment-identifier allocation.
    pub deployment_allocation: SingleUseDeploymentId,
    /// Explicit publisher `KMAC256` root derivation seed confined inside [`SecretWrapper`].
    pub publisher_derivation_seed: SecretWrapper,
    /// Universal `CT-MERKLE-512-4K-V1` plaintext Merkle root.
    pub plaintext_root: MerkleRootProduct,
    /// Immutable cryptographic compatibility statement governing the deployment.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Manifest piece and piece-group geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Ordered piece-group indices in caller derivation sequence.
    pub target_group_indices: Vec<GroupIndexProduct>,
    /// Optional supplementary single-use entropy wrapper.
    pub supplementary_single_use_entropy: Option<SingleUseWrapper>,
}

/// Move-only input for explicit-publisher authenticated deployment publication with mandatory `LI-01` `ContentTermsProduct`, Day-1 `PqKeyCommitment`, `LC-03` catalog pricing, and `FF-09` dependency closure (`PC-01`, `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Debug)]
pub struct PublishDeploymentInput {
    /// Target `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Single-use non-reusable deployment-identifier allocation.
    pub deployment_allocation: SingleUseDeploymentId,
    /// Explicit publisher `KMAC256` derivation seed confined inside [`SecretWrapper`].
    pub publisher_derivation_seed: SecretWrapper,
    /// Publisher authority proof class identifier.
    pub authority_proof_class: ClaimProofClassIdentifier,
    /// Optional move-only `CT-CLAIM-VOUCHER-V1` claim voucher (`PC-03`).
    pub authority_claim_voucher: Option<ClaimVoucherProduct>,
    /// Explicit publisher authority principal identifier.
    pub authority_principal: PrincipalId,
    /// Mandatory Day-1 post-quantum authority key commitment (`PC-01`).
    pub authority_pq_key_commitment: PqKeyCommitment,
    /// Authority DID document anchor.
    pub authority_did_anchor: DidDocumentAnchor,
    /// Authority handshake key commitment.
    pub authority_handshake_key_commitment: HandshakeKeyCommitment,
    /// Mandatory `LI-01` content-terms boundary product.
    pub content_terms: ContentTermsProduct,
    /// Immutable cryptographic compatibility statement governing the deployment.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Release compatibility set governing admissible suites.
    pub release_compatibility_set: ReleaseCompatibilitySetProduct,
    /// Manifest piece and piece-group geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Non-zero payload cipher initialization vector matching `piece_geometry`.
    pub initialization_vector: PayloadCipherIv,
    /// Plaintext Merkle root commitment product.
    pub plaintext_root: MerkleRootProduct,
    /// Ciphertext Merkle root commitment product.
    pub ciphertext_root: MerkleRootProduct,
    /// Verification sidecar Merkle root commitment product.
    pub sidecar_root: MerkleRootProduct,
    /// Public deployment credential parameter set.
    pub parameter_set: ParameterSetProduct,
    /// Move-only deployment credential issuance secret.
    pub issuance_secret: IssuanceSecretProduct,
    /// Header-sidecar entries in deterministic caller slot order.
    pub sidecar_entries: Vec<SidecarEntryProduct>,
    /// Single-use encapsulated keys in deterministic caller slot order.
    pub encapsulated_keys: Vec<SingleUseEncapsulatedKeyProduct>,
    /// Single-use piece-group keys in deterministic caller slot order.
    pub piece_group_keys: Vec<SingleUsePieceGroupKeyProduct>,
    /// Ciphertext swarm locators in deterministic caller slot order.
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Verification sidecar swarm locators in deterministic caller slot order.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Pricing specification (`ZeroPrice` or `PricedCatalog`, `LC-03`, `R10`).
    pub pricing: PublishPricingSpecification,
    /// Single-use signed publication intent.
    pub signed_intent: SignedIntentProduct,
    /// Upstream source attestation view (`RecordedAbsence` or `SignedSourceStatement`).
    pub upstream_attestation: HashCardUpstreamAttestationView,
    /// Advisory metadata backlink view (`Unanchored` or `Anchored`).
    pub advisory_backlink: HashCardAdvisoryBacklinkView,
    /// Transitive dependency-closure entries in deterministic topological order (`FF-09`).
    pub dependency_closure_entries: Vec<DependencyClosureEntry>,
}

/// Target descriptor for verifying an already swarm-native transitive dependency without creating a redundant escrow allocation (`FF-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentDependencyTarget {
    /// Universal `CT-MERKLE-512-4K-V1` plaintext root of the dependency.
    pub dependency_plaintext_root: MerkleRootProduct,
    /// Existing swarm-native deployment identifier to verify.
    pub existing_deployment_id: DeploymentId,
}

/// Move-only target descriptor for bootstrapping an absent transitive dependency under `$0.00` First Finder escrow, omitting publisher seeds, authority vouchers, pricing, and maintainer-identity commitments by type (`FF-09`, `PC-02`, `CR-05`, `LC-03`, `LI-01`).
#[derive(Debug)]
pub struct AbsentEscrowDependencyTarget {
    /// Universal `CT-MERKLE-512-4K-V1` plaintext root of the absent dependency.
    pub dependency_plaintext_root: MerkleRootProduct,
    /// Single-use escrow deployment-identifier allocation.
    pub escrow_allocation: SingleUseDeploymentId,
    /// Manifest piece and piece-group geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Non-zero payload cipher initialization vector matching `piece_geometry`.
    pub initialization_vector: PayloadCipherIv,
    /// Ciphertext Merkle root commitment product.
    pub ciphertext_root: MerkleRootProduct,
    /// Verification sidecar Merkle root commitment product.
    pub sidecar_root: MerkleRootProduct,
    /// Mandatory `LI-01` escrow content-terms product.
    pub escrow_content_terms: ContentTermsProduct,
    /// Public escrow credential parameter set.
    pub escrow_parameter_set: ParameterSetProduct,
    /// Escrow header-sidecar entries in deterministic caller slot order.
    pub escrow_sidecar_entries: Vec<SidecarEntryProduct>,
    /// Upstream source attestation view (`RecordedAbsence` or `SignedSourceStatement`).
    pub upstream_attestation: HashCardUpstreamAttestationView,
    /// Ciphertext swarm locators in deterministic caller slot order.
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Verification sidecar swarm locators in deterministic caller slot order.
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Single-use signed escrow bootstrap intent.
    pub signed_intent: SignedIntentProduct,
}

/// Closed two-arm union enforcing mutual exclusivity between verifying an existing swarm-native dependency and bootstrapping an absent First Finder escrow dependency (`FF-09`, `PC-02`).
#[derive(Debug)]
pub enum DependencyClosureBootstrapTarget {
    /// Verify an already swarm-native dependency without creating a redundant escrow allocation.
    Present(PresentDependencyTarget),
    /// Bootstrap an absent dependency under `$0.00` First Finder escrow.
    AbsentEscrow(Box<AbsentEscrowDependencyTarget>),
}

/// Move-only input for `FF-09` First Finder transitive dependency-closure bootstrap (`FF-09`, `PC-02`, `CR-05`, `LC-03`, `LI-01`).
#[derive(Debug)]
pub struct BootstrapDependencyClosureInput {
    /// Target `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Parent deployment identifier whose transitive dependency closure is bootstrapped.
    pub parent_deployment_id: DeploymentId,
    /// Immutable cryptographic compatibility statement governing the closure bootstrap.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Release compatibility set governing admissible suites.
    pub release_compatibility_set: ReleaseCompatibilitySetProduct,
    /// Dependency targets ordered deterministically in topological closure order.
    pub dependency_targets: Vec<DependencyClosureBootstrapTarget>,
}

/// Move-only input for `R10` post-registration dynamic unbounded supply pricing and discretionary entitlement mint delivery (`R10`, `LC-03`, `LI-01`, `PC-01`).
#[derive(Debug)]
pub struct SetDynamicPricingAndMintInput {
    /// Target `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Registered deployment identifier receiving discretionary mint issuance.
    pub deployment_id: DeploymentId,
    /// Explicit publisher authority principal identifier.
    pub authority_principal: PrincipalId,
    /// Recipient principal identifier receiving the minted entitlement.
    pub recipient_principal: PrincipalId,
    /// Allocated entitlement identifier for this issuance.
    pub entitlement_id: EntitlementId,
    /// Target interval index for the minted entitlement.
    pub interval_index: IntervalIndex,
    /// Immutable cryptographic compatibility statement governing the deployment.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Mandatory `LI-01` content-terms boundary product.
    pub content_terms: ContentTermsProduct,
    /// Public deployment credential parameter set.
    pub parameter_set: ParameterSetProduct,
    /// Move-only deployment credential issuance secret.
    pub issuance_secret: IssuanceSecretProduct,
    /// Recipient asymmetric envelope public key product.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
    /// Recipient proof-of-possession statement product.
    pub recipient_pop_statement: PopStatementProduct,
    /// Recipient post-quantum key commitment.
    pub recipient_pq_key_commitment: PqKeyCommitment,
    /// Move-only single-use envelope wrapping coins.
    pub wrap_coins: WrapCoinsProduct,
    /// Dynamic pricing specification (`ZeroPrice` or `PricedCatalog`, `LC-03`, `R10`).
    pub pricing: PublishPricingSpecification,
    /// Move-only single-use signed minting intent.
    pub signed_intent: SignedIntentProduct,
}

/// Unified move-only stage input union partitioned 1-to-1 with [`crate::declaration::PublishStageOperationKind`] (`CR-05`, `FF-09`, `LC-03`, `LI-01`, `PC-01`, `PC-02`, `PC-03`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10, BRANCH-INPUT-OPERATION-MAPPING, BRANCH-SINGLE-USE-EXTRACT-DERIVE-KEYS, BRANCH-SINGLE-USE-EXTRACT-PUBLISH-DEPLOYMENT, BRANCH-SINGLE-USE-EXTRACT-BOOTSTRAP-CLOSURE, BRANCH-SINGLE-USE-EXTRACT-SET-PRICING-AND-MINT, BRANCH-ENVELOPE-FRESH-DELEGATION
/// // Contract: PublishStageInput maps each variant onto its PublishStageOperationKind and extracts unconsumed single-use inputs in deterministic slot order directly and through PublishInvocationEnvelope::Fresh.
/// // Arrange: build one Fresh payload for each of the four publish-stage operations via test-support builders paired with its independent expected operation kind and single-use input-kind order.
/// // Act: inspect operation(), borrow unconsumed_single_use_input_forms(), and move wrappers via into_unconsumed_single_use_inputs() across all four payloads.
/// // Assert: every operation matches its PublishStageOperationKind, borrowed kinds match the independent expected slot sequence, and moved wrapper forms match borrowed forms identically.
/// # #[cfg(feature = "test-support")]
/// # fn run() {
/// use publish_stage_port::declaration::PublishStageOperationKind;
/// use publish_stage_port::error::{
///     PublishStageSingleUseInput, PublishStageSingleUseInputForm, PublishStageSingleUseInputKind,
/// };
/// use publish_stage_port::port::{
///     BootstrapDependencyClosureInputOverrides, DerivePublisherKeysInputOverrides,
///     PublishDeploymentInputOverrides, PublishInvocationEnvelope, PublishStageInput,
///     PublishStagePayloadOverrides, SetDynamicPricingAndMintInputOverrides,
///     build_bootstrap_dependency_closure_input, build_derive_publisher_keys_input,
///     build_publish_deployment_input, build_publish_stage_payload,
///     build_set_dynamic_pricing_and_mint_input,
/// };
///
/// // Arrange
/// let cases: [(
///     PublishStageInput,
///     PublishStageOperationKind,
///     &[PublishStageSingleUseInputKind],
/// ); 4] = [
///     (
///         PublishStageInput::DerivePublisherKeys(Box::new(build_derive_publisher_keys_input(
///             DerivePublisherKeysInputOverrides::default(),
///         ))),
///         PublishStageOperationKind::DerivePublisherKeys,
///         &[PublishStageSingleUseInputKind::DeploymentAllocation],
///     ),
///     (
///         PublishStageInput::PublishDeployment(Box::new(build_publish_deployment_input(
///             PublishDeploymentInputOverrides::default(),
///         ))),
///         PublishStageOperationKind::PublishDeployment,
///         &[
///             PublishStageSingleUseInputKind::DeploymentAllocation,
///             PublishStageSingleUseInputKind::IssuanceSecret,
///             PublishStageSingleUseInputKind::EncapsulatedKey,
///             PublishStageSingleUseInputKind::PieceGroupKey,
///             PublishStageSingleUseInputKind::SignedIntent,
///         ],
///     ),
///     (
///         PublishStageInput::BootstrapDependencyClosure(Box::new(
///             build_bootstrap_dependency_closure_input(
///                 BootstrapDependencyClosureInputOverrides::default(),
///             ),
///         )),
///         PublishStageOperationKind::BootstrapDependencyClosure,
///         &[
///             PublishStageSingleUseInputKind::DeploymentAllocation,
///             PublishStageSingleUseInputKind::SignedIntent,
///         ],
///     ),
///     (
///         PublishStageInput::SetDynamicPricingAndMint(Box::new(
///             build_set_dynamic_pricing_and_mint_input(
///                 SetDynamicPricingAndMintInputOverrides::default(),
///             ),
///         )),
///         PublishStageOperationKind::SetDynamicPricingAndMint,
///         &[
///             PublishStageSingleUseInputKind::IssuanceSecret,
///             PublishStageSingleUseInputKind::WrapCoins,
///             PublishStageSingleUseInputKind::SignedIntent,
///         ],
///     ),
/// ];
///
/// // Act
/// let observed = cases.map(|(input, expected_op, expected_kinds)| {
///     let payload = build_publish_stage_payload(PublishStagePayloadOverrides {
///         envelope: Some(PublishInvocationEnvelope::Fresh(input)),
///         ..Default::default()
///     });
///     let op = payload.operation();
///     let borrowed_forms = payload.unconsumed_single_use_input_forms();
///     let borrowed_kinds: Vec<PublishStageSingleUseInputKind> = borrowed_forms
///         .iter()
///         .copied()
///         .map(PublishStageSingleUseInputForm::kind)
///         .collect();
///     let moved_forms: Vec<PublishStageSingleUseInputForm> = payload
///         .into_unconsumed_single_use_inputs()
///         .iter()
///         .map(PublishStageSingleUseInput::input_form)
///         .collect();
///     (
///         op,
///         expected_op,
///         borrowed_kinds,
///         expected_kinds,
///         borrowed_forms,
///         moved_forms,
///     )
/// });
///
/// // Assert
/// for (op, expected_op, borrowed_kinds, expected_kinds, borrowed_forms, moved_forms) in observed {
///     assert_eq!(op, Some(expected_op));
///     assert_eq!(borrowed_kinds.as_slice(), expected_kinds);
///     assert_eq!(moved_forms, borrowed_forms);
/// }
/// # }
/// # #[cfg(feature = "test-support")]
/// # run();
/// ```
#[derive(Debug)]
pub enum PublishStageInput {
    /// Explicit publisher Option H1 `KMAC256` key derivation input.
    DerivePublisherKeys(Box<DerivePublisherKeysInput>),
    /// Authenticated explicit-publisher deployment publication input.
    PublishDeployment(Box<PublishDeploymentInput>),
    /// First Finder transitive dependency-closure bootstrap input.
    BootstrapDependencyClosure(Box<BootstrapDependencyClosureInput>),
    /// Dynamic unbounded supply pricing and discretionary entitlement minting input.
    SetDynamicPricingAndMint(Box<SetDynamicPricingAndMintInput>),
}

/// Closed two-arm invocation envelope separating fresh single-use-carrying invocations from key-only durable-custody resumptions.
#[derive(Debug)]
pub enum PublishInvocationEnvelope {
    /// Fresh invocation carrying caller-owned single-use inputs.
    Fresh(PublishStageInput),
    /// Key-only resumption over durable `idempotency-store-port` custody carrying zero caller-held single-use inputs.
    ResumeByKey,
}

/// Move-only stage execution payload supplied to [`super::interface::IPublishStagePort::invoke`].
#[derive(Debug)]
pub struct PublishStagePayload {
    /// Narrowed execution-stage idempotency key (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, or `SagaFinalizer`).
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// `None` before lease acquisition or `Some(FencingToken)` under an active or reclaimed lease.
    pub fencing_token: Option<FencingToken>,
    /// Fresh invocation payload or key-only durable-custody resumption envelope.
    pub envelope: PublishInvocationEnvelope,
}
