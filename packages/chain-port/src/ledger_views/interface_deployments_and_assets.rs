//! State-locked deployment and magnet-sufficient `Deployment.locators` views for [`super`].

use protocol_products::compatibility_suite::{
    AdvisoryBacklinkPresence, CompatibilityStatementProduct, DeploymentAuthorityPosture,
    DeploymentHashCardProduct, PayloadCipherIv,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, ContentTermsProduct, DeploymentId, ParameterSetDigest,
    SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, PlaintextRootCommitment,
};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::BaseCatalogPricingPolicy;
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::SettlementReference;

/// Constructor parameters for [`DeploymentSidecarLocatorEntry::try_new`] (`FF-04`, `LC-09`, `R11`, `BS20`, `BX09`, `BX12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentSidecarLocatorEntryConstructorParams {
    /// Target registry deployment identifier.
    pub deployment_id: DeploymentId,
    /// Target live parameter-set digest.
    pub parameter_set_digest: ParameterSetDigest,
    /// Target header sidecar Merkle root.
    pub sidecar_root: MerkleRoot,
    /// Non-empty magnet-sufficient sidecar locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub locators: Vec<SwarmLocatorProduct>,
}

/// Two-arm boundary constructor return type for [`DeploymentSidecarLocatorEntry::try_new`].
pub type DeploymentSidecarLocatorEntryTryNewReturn =
    Result<DeploymentSidecarLocatorEntry, ChainLedgerViewError>;

/// Validated per-live-parameter-set sidecar root and magnet-sufficient locator binding (`FF-04`, `LC-09`, `R11`, `BS20`, `BX09`, `BX12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentSidecarLocatorEntry {
    pub(super) deployment_id: DeploymentId,
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) sidecar_root: MerkleRoot,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

/// Constructor parameters for [`DeploymentLocatorsView::try_new`] (`FF-04`, `LC-09`, `BS20`, `BX09`, `BX12`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentLocatorsViewConstructorParams {
    /// Consensus snapshot reference at which `Deployment.locators` was read.
    pub settlement_reference: SettlementReference,
    /// Asset Merkle root owning `deployment_id`.
    pub asset_root: MerkleRoot,
    /// Registry-assigned deployment identifier (`FF-04`).
    pub deployment_id: DeploymentId,
    /// Active deployment commitment scheme governing ciphertext and sidecar roots.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Encrypted payload ciphertext Merkle root matching `commitment_scheme_id`.
    pub ciphertext_root: MerkleRoot,
    /// Non-empty magnet-sufficient ciphertext locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub ciphertext_locators: Vec<SwarmLocatorProduct>,
    /// Non-empty duplicate-free per-live-set sidecar locator entries (`1..=MAX_HASH_CARD_LIVE_PARAMETER_SETS`).
    pub sidecar_locators: Vec<DeploymentSidecarLocatorEntry>,
}

/// Two-arm boundary constructor return type for [`DeploymentLocatorsView::try_new`].
pub type DeploymentLocatorsViewTryNewReturn = Result<DeploymentLocatorsView, ChainLedgerViewError>;

/// Read-only magnet-sufficient `Deployment.locators` view free of Layer-1 `ip:port` literals (`BX09`) and static seeder snapshots (`BX12`).
///
/// # Examples
///
/// ```
/// // Covers: FF-04, LC-09, R11, BS20, BX09, BX12, BRANCH-DEPLOYMENT-LOCATORS-VALID
/// // Contract: DeploymentLocatorsView::try_new validates magnet-sufficient ciphertext and per-live-set sidecar locators bound to (deployment_id, parameter_set_digest, root).
/// // Arrange: Chain_PQ SettlementReference, DeploymentId, CtMerkle512_4kV1 roots, and SwarmLocatorProduct instances for DeploymentCiphertext and DeploymentSidecar.
/// // Act: construct DeploymentSidecarLocatorEntry and DeploymentLocatorsView via try_new.
/// // Assert: DeploymentLocatorsView preserves ciphertext_locators and sidecar_locators with matching commitment_scheme_id.
/// use chain_port::ledger_views::{
///     ChainIdentifier, ChainLedgerViewError, ChainPqMultiRootHeaderParams,
///     DeploymentLocatorsView, DeploymentLocatorsViewConstructorParams,
///     DeploymentSidecarLocatorEntry, DeploymentSidecarLocatorEntryConstructorParams,
///     SettlementHeaderRoots, SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
///     ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView, SettlementTierIdentifier,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
///     SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
///     SwarmLocatorView,
/// };
///
/// // Arrange
/// let roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
///         ChainPqMultiRootHeaderParams {
///             block_hash: [0x11_u8; 64],
///             state_root_64b: [0x12_u8; 64],
///             ancestry_mmr_root_64b: [0x13_u8; 64],
///             receipts_root_64b: [0x14_u8; 64],
///             tx_envelope_root_64b: [0x15_u8; 64],
///             witness_root_64b: [0x16_u8; 64],
///             validators_hash_64b: [0x17_u8; 64],
///             next_validators_hash_64b: [0x18_u8; 64],
///         },
///     )),
/// )?;
/// let reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::ChainPq,
///     chain_id_number: 9_001,
///     block_height: 42,
///     settlement_tier: SettlementTierIdentifier::Soft,
///     block_timestamp_unix_seconds: 1_700_000_000,
///     header_roots: roots,
/// })?;
/// let mk_root = |b: u8| MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [b; 64],
/// }).map_err(ChainLedgerViewError::MerkleCommitment);
/// let asset_root = mk_root(0x31)?;
/// let ct_root = mk_root(0x32)?;
/// let sc_root = mk_root(0x33)?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x41_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let param_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView { bytes: [0x42_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let ct_loc = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::DeploymentCiphertext {
///             deployment_id: deployment_id.clone(),
///             object_root: ct_root,
///         },
///         addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
///             relay_hint_uri: None,
///         }),
///     },
/// }).map_err(ChainLedgerViewError::SwarmLocators)?;
/// let sc_loc = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::DeploymentSidecar {
///             deployment_id: deployment_id.clone(),
///             parameter_set_digest: param_digest.clone(),
///             object_root: sc_root,
///         },
///         addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
///             relay_hint_uri: None,
///         }),
///     },
/// }).map_err(ChainLedgerViewError::SwarmLocators)?;
///
/// // Act
/// let sidecar_entry = DeploymentSidecarLocatorEntry::try_new(
///     DeploymentSidecarLocatorEntryConstructorParams {
///         deployment_id: deployment_id.clone(),
///         parameter_set_digest: param_digest,
///         sidecar_root: sc_root,
///         locators: vec![sc_loc],
///     },
/// )?;
/// let view = DeploymentLocatorsView::try_new(DeploymentLocatorsViewConstructorParams {
///     settlement_reference: reference,
///     asset_root,
///     deployment_id,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     ciphertext_root: ct_root,
///     ciphertext_locators: vec![ct_loc],
///     sidecar_locators: vec![sidecar_entry],
/// })?;
///
/// // Assert
/// assert_eq!(view.ciphertext_locators().len(), 1);
/// assert_eq!(view.sidecar_locators().len(), 1);
/// assert_eq!(view.commitment_scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentLocatorsView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) asset_root: MerkleRoot,
    pub(super) deployment_id: DeploymentId,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) ciphertext_root: MerkleRoot,
    pub(super) ciphertext_locators: Vec<SwarmLocatorProduct>,
    pub(super) sidecar_locators: Vec<DeploymentSidecarLocatorEntry>,
}

/// Constructor parameters for [`DeploymentLedgerRecordView::try_new`] (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-04`, `LC-09`, `R11`, `BS20`, `BS29`, `BX09`, `BX12`, `S23`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentLedgerRecordViewConstructorParams {
    /// Consensus snapshot reference at which the deployment record was read.
    pub settlement_reference: SettlementReference,
    /// Asset Merkle root owning this deployment.
    pub asset_root: MerkleRoot,
    /// Registry-assigned non-reusable deployment identifier (`FF-04`).
    pub deployment_id: DeploymentId,
    /// Compatibility-suite identifier governing this deployment.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Immutable cryptographic compatibility statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Authenticated deployment hash-card product.
    pub hash_card: DeploymentHashCardProduct,
    /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Manifest piece and piece-group geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Non-zero stream-cipher initialization vector aligned with `piece_geometry`.
    pub payload_cipher_iv: PayloadCipherIv,
    /// Verified-streaming commitment scheme governing ciphertext and sidecars.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Ciphertext payload Merkle root.
    pub ciphertext_root: MerkleRoot,
    /// Decoupled Option C1 plaintext-root commitment.
    pub plaintext_root_commitment: PlaintextRootCommitment,
    /// Mandatory `LI-01` content-terms product.
    pub content_terms: ContentTermsProduct,
    /// Whether this deployment is priced.
    pub is_priced: bool,
    /// `Base`-only catalog pricing policy (`Some` on `Base`, `None` on `ChainPq`).
    pub base_pricing_policy: Option<BaseCatalogPricingPolicy>,
    /// Minimum settlement finality tier (`Soft` or higher when `is_priced`).
    pub min_settlement_tier: SettlementTierIdentifier,
    /// Declared `tau_soft` attempt freshness window in seconds.
    pub tau_soft_seconds: u32,
    /// Declared `tau_wallet` attempt freshness window in seconds.
    pub tau_wallet_seconds: u32,
    /// Validated magnet-sufficient `Deployment.locators` view covering every live sidecar.
    pub locators_view: DeploymentLocatorsView,
    /// Advisory metadata-backlink presence tag.
    pub advisory_presence: AdvisoryBacklinkPresence,
    /// Optional non-zero advisory Merkle root (`Some` iff `advisory_presence == Anchored`).
    pub advisory_root: Option<MerkleRoot>,
}

/// Two-arm boundary constructor return type for [`DeploymentLedgerRecordView::try_new`].
pub type DeploymentLedgerRecordViewTryNewReturn =
    Result<DeploymentLedgerRecordView, ChainLedgerViewError>;

/// Complete registry state-locked `Deployment` ledger view (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-04`, `LC-09`, `R11`, `BS20`, `BS29`, `S23`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentLedgerRecordView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) asset_root: MerkleRoot,
    pub(super) deployment_id: DeploymentId,
    pub(super) compatibility_suite_id: CompatibilitySuiteId,
    pub(super) compatibility_statement: CompatibilityStatementProduct,
    pub(super) hash_card: DeploymentHashCardProduct,
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) piece_geometry: PieceGeometryProduct,
    pub(super) payload_cipher_iv: PayloadCipherIv,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) ciphertext_root: MerkleRoot,
    pub(super) plaintext_root_commitment: PlaintextRootCommitment,
    pub(super) content_terms: ContentTermsProduct,
    pub(super) is_priced: bool,
    pub(super) base_pricing_policy: Option<BaseCatalogPricingPolicy>,
    pub(super) min_settlement_tier: SettlementTierIdentifier,
    pub(super) tau_soft_seconds: u32,
    pub(super) tau_wallet_seconds: u32,
    pub(super) locators_view: DeploymentLocatorsView,
    pub(super) advisory_presence: AdvisoryBacklinkPresence,
    pub(super) advisory_root: Option<MerkleRoot>,
}
