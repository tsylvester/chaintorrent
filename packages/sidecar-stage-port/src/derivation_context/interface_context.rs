//! Tier-scoped inputs, receipt-decoded views, [`DerivationContext`], fingerprinting parameters, and deployment alignment/single-use binding types for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct, PayloadCipherIv,
    ReleaseCompatibilitySetProduct,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdView, DeploymentId, DeploymentIdView,
    ParameterSetDigest, ParameterSetDigestView, SingleUseDeploymentId,
};
use protocol_products::merkle_commitment::{MerkleRoot, PlaintextRootCommitment};
use protocol_products::piece_geometry::{
    GroupIndex, GroupIndexForm, GroupIndexProduct, GroupSpan, PieceGeometry, PieceGeometryForm,
    PieceGeometryProduct,
};

use super::interface::{AesCtrCounterBlock128, DerivationContextForm};

/// Tier-matched boundary product inputs consumed and receipt-decoded by [`DerivationContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivationScopeParams {
    /// Inputs for [`super::DerivationScopeTier::PublisherHierarchyRoot`].
    PublisherHierarchyRoot {
        /// Registry-assigned `64`-byte compatibility-suite identifier product.
        compatibility_suite_id: CompatibilitySuiteId,
    },
    /// Inputs for [`super::DerivationScopeTier::AssetSetup`].
    AssetSetup {
        /// Registry-assigned `64`-byte compatibility-suite identifier product.
        compatibility_suite_id: CompatibilitySuiteId,
        /// Universal `64`-byte `CT-MERKLE-512-4K-V1` plaintext asset root.
        asset_root: MerkleRoot,
    },
    /// Inputs for [`super::DerivationScopeTier::DeploymentGroupKey`].
    DeploymentGroupKey {
        /// Registry-assigned `64`-byte compatibility-suite identifier product.
        compatibility_suite_id: CompatibilitySuiteId,
        /// Universal `64`-byte `CT-MERKLE-512-4K-V1` plaintext asset root.
        asset_root: MerkleRoot,
        /// Registry-assigned `64`-byte deployment identifier product.
        deployment_id: DeploymentId,
        /// Encrypted payload ciphertext Merkle root under `deployment_commitment_scheme`.
        ciphertext_root: MerkleRoot,
        /// Decoupled Option C1 plaintext-root commitment.
        plaintext_commitment: PlaintextRootCommitment,
        /// Non-zero deployment payload-cipher initialization vector.
        initialization_vector: PayloadCipherIv,
        /// Encoded piece-geometry boundary product.
        piece_geometry: PieceGeometryProduct,
        /// Accepted [`PieceGeometryForm`] enforced during receipt decoding.
        accepted_geometry_form: PieceGeometryForm,
        /// Encoded piece-group index boundary product.
        group_index: GroupIndexProduct,
        /// Accepted [`GroupIndexForm`] enforced during receipt decoding.
        accepted_group_index_form: GroupIndexForm,
    },
    /// Inputs for [`super::DerivationScopeTier::ParameterSetGroup`].
    ParameterSetGroup {
        /// Registry-assigned `64`-byte compatibility-suite identifier product.
        compatibility_suite_id: CompatibilitySuiteId,
        /// Registry-assigned `64`-byte live parameter-set digest product.
        parameter_set_digest: ParameterSetDigest,
        /// Universal `64`-byte `CT-MERKLE-512-4K-V1` publisher asset root (`Some` solely on `PublisherCapsuleCoins`).
        publisher_asset_root: Option<MerkleRoot>,
        /// Registry-assigned `64`-byte deployment identifier product.
        deployment_id: DeploymentId,
        /// Encrypted payload ciphertext Merkle root under `deployment_commitment_scheme`.
        ciphertext_root: MerkleRoot,
        /// Decoupled Option C1 plaintext-root commitment.
        plaintext_commitment: PlaintextRootCommitment,
        /// Non-zero deployment payload-cipher initialization vector.
        initialization_vector: PayloadCipherIv,
        /// Encoded piece-geometry boundary product.
        piece_geometry: PieceGeometryProduct,
        /// Accepted [`PieceGeometryForm`] enforced during receipt decoding.
        accepted_geometry_form: PieceGeometryForm,
        /// Encoded piece-group index boundary product.
        group_index: GroupIndexProduct,
        /// Accepted [`GroupIndexForm`] enforced during receipt decoding.
        accepted_group_index_form: GroupIndexForm,
    },
}

/// Receipt-decoded validated view of a [`DerivationContext`]'s structural bindings across all four [`super::DerivationScopeTier`] variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivationScopeView {
    /// Validated view for [`super::DerivationScopeTier::PublisherHierarchyRoot`].
    PublisherHierarchyRoot {
        /// Decoded `64`-byte compatibility-suite identifier view.
        compatibility_suite_id: CompatibilitySuiteIdView,
    },
    /// Validated view for [`super::DerivationScopeTier::AssetSetup`].
    AssetSetup {
        /// Decoded `64`-byte compatibility-suite identifier view.
        compatibility_suite_id: CompatibilitySuiteIdView,
        /// Validated universal `CT-MERKLE-512-4K-V1` plaintext asset root.
        asset_root: MerkleRoot,
    },
    /// Validated view for [`super::DerivationScopeTier::DeploymentGroupKey`].
    DeploymentGroupKey {
        /// Decoded `64`-byte compatibility-suite identifier view.
        compatibility_suite_id: CompatibilitySuiteIdView,
        /// Validated universal `CT-MERKLE-512-4K-V1` plaintext asset root.
        asset_root: MerkleRoot,
        /// Decoded `64`-byte deployment identifier view.
        deployment_id: DeploymentIdView,
        /// Validated ciphertext Merkle root under `deployment_commitment_scheme`.
        ciphertext_root: MerkleRoot,
        /// Validated Option C1 plaintext-root commitment.
        plaintext_commitment: PlaintextRootCommitment,
        /// Validated deployment payload-cipher initialization vector.
        initialization_vector: PayloadCipherIv,
        /// Validated piece and piece-group geometry.
        piece_geometry: PieceGeometry,
        /// Validated in-range piece-group index.
        group_index: GroupIndex,
        /// Resolved non-empty piece-group byte and block-counter span.
        group_span: GroupSpan,
        /// Disjoint `128`-bit initial `(IV || starting_block_index)` counter block.
        initial_counter_block: AesCtrCounterBlock128,
        /// Disjoint `128`-bit terminal `(IV || ending_block_index)` counter block.
        terminal_counter_block: AesCtrCounterBlock128,
    },
    /// Validated view for [`super::DerivationScopeTier::ParameterSetGroup`].
    ParameterSetGroup {
        /// Decoded `64`-byte compatibility-suite identifier view.
        compatibility_suite_id: CompatibilitySuiteIdView,
        /// Decoded `64`-byte parameter-set digest view.
        parameter_set_digest: ParameterSetDigestView,
        /// Optional universal `CT-MERKLE-512-4K-V1` publisher asset root (`Some` solely on `PublisherCapsuleCoins`).
        publisher_asset_root: Option<MerkleRoot>,
        /// Decoded `64`-byte deployment identifier view.
        deployment_id: DeploymentIdView,
        /// Validated ciphertext Merkle root under `deployment_commitment_scheme`.
        ciphertext_root: MerkleRoot,
        /// Validated Option C1 plaintext-root commitment.
        plaintext_commitment: PlaintextRootCommitment,
        /// Validated deployment payload-cipher initialization vector.
        initialization_vector: PayloadCipherIv,
        /// Validated piece and piece-group geometry.
        piece_geometry: PieceGeometry,
        /// Validated in-range piece-group index.
        group_index: GroupIndex,
        /// Resolved non-empty piece-group byte and block-counter span.
        group_span: GroupSpan,
        /// Disjoint `128`-bit initial `(IV || starting_block_index)` counter block.
        initial_counter_block: AesCtrCounterBlock128,
        /// Disjoint `128`-bit terminal `(IV || ending_block_index)` counter block.
        terminal_counter_block: AesCtrCounterBlock128,
    },
}

/// Constructor parameters for [`DerivationContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationContextConstructorParams {
    /// Closed [`DerivationContextForm`] descriptor validated ahead of product receipt decoding.
    pub form: DerivationContextForm,
    /// Tier-matched boundary product inputs.
    pub scope: DerivationScopeParams,
}

/// Validated domain-separated nonce-unique derivation context pairing private [`DerivationContextForm`], [`DerivationScopeView`], and `1`-byte-versioned injective canonical transcript bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, FF-04, BRANCH-CONTEXT-TRY-NEW-VALID, BRANCH-CONTEXT-INSPECT-PROJECTIONS
/// // Contract: DerivationContext::try_new receipt-decodes CompatibilitySuiteId and encodes a 70-byte V1-prefixed canonical PublisherHierarchyRoot transcript.
/// // Arrange: a PublisherHierarchyRoot DerivationContextForm and a CanonicalBytes64 CompatibilitySuiteId.
/// // Act: construct DerivationContext via try_new and inspect projections and canonical_transcript_bytes.
/// // Assert: transcript length is 70 bytes starting with V1 wire_tag 1_u8, role is PublisherRoot, and deployment_id is None.
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
///     CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
/// };
/// use sidecar_stage_port::derivation_context::{
///     DerivationContext, DerivationContextConstructorParams, DerivationContextForm,
///     DerivationRole, DerivationScopeParams, DerivationScopeTier, DerivationTranscriptVersion,
/// };
///
/// // Arrange
/// let suite_view = CompatibilitySuiteIdView {
///     bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
/// };
/// let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
///     form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     view: suite_view,
/// })?;
/// let form = DerivationContextForm::PublisherHierarchyRoot {
///     credential_form: CredentialForm::C12MpCat5Asset,
///     suite_kdf: SuiteKdfIdentifier::Kmac256,
/// };
///
/// // Act
/// let ctx = DerivationContext::try_new(DerivationContextConstructorParams {
///     form,
///     scope: DerivationScopeParams::PublisherHierarchyRoot {
///         compatibility_suite_id: suite_id,
///     },
/// })?;
///
/// // Assert
/// assert_eq!(ctx.role(), DerivationRole::PublisherRoot);
/// assert_eq!(ctx.scope_tier(), DerivationScopeTier::PublisherHierarchyRoot);
/// assert_eq!(ctx.compatibility_suite_id(), suite_view);
/// assert_eq!(ctx.deployment_id(), None);
/// assert_eq!(ctx.canonical_transcript_bytes().len(), 70);
/// assert_eq!(
///     ctx.canonical_transcript_bytes()[0],
///     DerivationTranscriptVersion::V1.wire_tag()
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationContext {
    pub(super) form: DerivationContextForm,
    pub(super) scope_view: DerivationScopeView,
    pub(super) canonical_transcript: Vec<u8>,
}

/// Borrowed parameters for [`DerivationContext::keyed_digest`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ContextKeyedDigestParams<'a> {
    /// Zeroize-on-drop [`SecretWrapper`] fingerprinted in place without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller context bounded to `0..=MAX_CONTEXT_DIGEST_CALLER_BYTES` (`32_768`).
    pub caller_context: &'a [u8],
}

/// Borrowed parameters for [`DerivationContext::input_fingerprint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContextInputFingerprintParams<'a> {
    /// `KMAC256` PRF key slice delegated to [`boundary_wrappers::idempotency_primitives::InputFingerprint::from_components`].
    pub digest_key: &'a [u8],
    /// Pre-computed secret [`KeyedDigest`] components.
    pub secret_digests: &'a [KeyedDigest],
}

/// Borrowed parameters for [`DerivationContext::verify_hash_card_alignment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyHashCardAlignmentParams<'a> {
    /// Accepted [`DeploymentHashCardFormDescriptor`] enforced during hash-card receipt decoding.
    pub accepted_hash_card_form: DeploymentHashCardFormDescriptor,
    /// Authenticated [`DeploymentHashCardProduct`] verified against `self`.
    pub hash_card: &'a DeploymentHashCardProduct,
    /// Optional [`ReleaseCompatibilitySetProduct`] enforcing release-set suite admission.
    pub admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct>,
}

/// Verified alignment receipt returned by [`DerivationContext::verify_hash_card_alignment`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentHashCardAlignmentReceipt {
    /// Verified [`DeploymentId`] carried by the aligned deployment hash card.
    pub deployment_id: DeploymentId,
    /// Verified [`CompatibilitySuiteId`] carried by the aligned compatibility statement.
    pub compatibility_suite_id: CompatibilitySuiteId,
    /// Count of live parameter-set sidecar bindings on the deployment hash card.
    pub live_sidecar_count: usize,
}

/// Borrowed parameters for [`DerivationContext::verify_single_use_deployment_binding`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct VerifySingleUseDeploymentBindingParams<'a> {
    /// Borrowed registry-assigned [`SingleUseDeploymentId`] inspected without consuming single-use custody.
    pub single_use_deployment_id: &'a SingleUseDeploymentId,
    /// Optional borrowed [`SingleUseWrapper`] carrying [`boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind::PayloadCipherIv`].
    pub single_use_initialization_vector: Option<&'a SingleUseWrapper>,
}

/// Non-consuming single-use binding receipt returned by [`DerivationContext::verify_single_use_deployment_binding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseDeploymentBindingReceipt {
    /// Validated [`SingleUseFormDescriptor`] of the borrow-inspected [`SingleUseDeploymentId`].
    pub deployment_id_form: SingleUseFormDescriptor,
    /// Validated [`SingleUseFormDescriptor`] of the optional borrow-inspected initialization-vector [`SingleUseWrapper`].
    pub initialization_vector_form: Option<SingleUseFormDescriptor>,
}
