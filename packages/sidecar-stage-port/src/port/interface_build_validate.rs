//! `BuildHeaderSidecar`, `ValidateManifestAndSidecar`, and unified [`SidecarStageInput`] / [`SidecarStageOutput`] boundary types for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::capsule_and_key_forms::{SidecarEntryFormDescriptor, SidecarEntryProduct};
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, DeploymentHashCardProduct, PayloadCipherIv,
    ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::ParameterSetProduct;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{
    MerkleRootProduct, MerkleVerificationSecretProduct, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{GroupIndexForm, GroupIndexProduct, PieceGeometryProduct};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorProduct};

use crate::declaration::{
    HeaderSidecarBundle, KeyedVerificationSidecarEntry, SidecarBuildPlanParams,
    SidecarCapsuleCoinInput, SidecarDeploymentIdentityInput, SidecarLocatorSetKind,
    SidecarPieceGroupKeyInput, SidecarPieceGroupKeySlotForm, SidecarValidatePlanParams,
    ValidatedSidecarGateProduct,
};
use crate::derivation_context::{DerivationContext, DerivationContextForm};

use super::interface::{
    UnwrapPieceGroupKeyInput, UnwrapPieceGroupKeyOutput, WrapPieceGroupKeyInput,
    WrapPieceGroupKeyOutput,
};

/// Move-only per-group encapsulation and key-wrapping input for [`SidecarBuildSourceInput::EncapsulateAndWrap`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct SidecarEncapsulateGroupBuildInput {
    /// Encoded zero-based piece-group index product.
    pub group_index: GroupIndexProduct,
    /// Domain-separated `SidecarKeyWrap` derivation context for this group.
    pub wrap_context: DerivationContext,
    /// Domain-separated `PublisherCapsuleCoins` or `KemEncapsulation` derivation context for this group.
    pub kem_encapsulation_context: DerivationContext,
    /// Multi-use or single-use symmetric piece-group key input carrier.
    pub piece_group_key: SidecarPieceGroupKeyInput,
    /// Optional confidential seed or single-use capsule-coin entropy carrier.
    pub capsule_coins: Option<SidecarCapsuleCoinInput>,
}

/// Move-only Option C1 `Keyed`-disclosure verification-entry build input binding zero `GroupIndex` (`!Clone`, `!Copy`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: CR-06, EC-01, BRANCH-PRE-EFFECT-SINGLE-USE-RECOVERY-ORDERED
/// // Contract: SidecarKeyedVerificationBuildInput::into_unconsumed_single_use_items returns its single-use capsule coins by move without exposing secret bytes.
/// // Arrange: a MerkleVerificationSecretProduct paired with a SingleUseEntropy SidecarCapsuleCoinInput.
/// // Act: consume SidecarKeyedVerificationBuildInput via into_unconsumed_single_use_items.
/// // Assert: exactly one SidecarUnconsumedSingleUseItem::CapsuleCoins item is recovered.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleVerificationSecretForm,
///     MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
///     MerkleVerificationSecretView, VERIFICATION_SECRET_BYTE_LENGTH,
/// };
/// use sidecar_stage_port::declaration::{
///     SidecarCapsuleCoinInput, SidecarUnconsumedSingleUseItem,
/// };
/// use sidecar_stage_port::port::SidecarKeyedVerificationBuildInput;
///
/// // Arrange
/// let verif_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
///     },
///     secret_bytes: vec![0x55_u8; VERIFICATION_SECRET_BYTE_LENGTH],
/// })?;
/// let verif_product = MerkleVerificationSecretProduct::try_new(
///     MerkleVerificationSecretProductConstructorParams {
///         form: MerkleVerificationSecretForm {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: MerkleCodecKind::EvmAbi,
///         },
///         view: MerkleVerificationSecretView {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             verification_secret: verif_secret,
///         },
///     },
/// )?;
/// let coin_form = SecretFormDescriptor::EntropyDraw {
///     declared_byte_length: 16,
/// };
/// let coins = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form: coin_form },
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: coin_form,
///             secret_bytes: vec![0x66_u8; 16],
///         },
///     )?),
/// })?;
/// let input = SidecarKeyedVerificationBuildInput {
///     verification_secret: verif_product,
///     capsule_coins: Some(SidecarCapsuleCoinInput::SingleUseEntropy(coins)),
/// };
///
/// // Act
/// let recovered = input.into_unconsumed_single_use_items();
///
/// // Assert
/// assert_eq!(recovered.len(), 1);
/// assert!(matches!(
///     recovered[0],
///     SidecarUnconsumedSingleUseItem::CapsuleCoins(_)
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SidecarKeyedVerificationBuildInput {
    /// Non-zero `32`-byte Option C1 `Keyed`-mode Merkle verification-secret product.
    pub verification_secret: MerkleVerificationSecretProduct,
    /// Optional confidential seed or single-use capsule-coin entropy carrier.
    pub capsule_coins: Option<SidecarCapsuleCoinInput>,
}

/// Move-only per-group source input for [`BuildHeaderSidecarInput`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarBuildSourceInput {
    /// Encapsulates per-group capsules and wraps supplied piece-group keys in contiguous `0..group_count` order.
    EncapsulateAndWrap {
        /// Declared batch `SidecarKeyWrap` derivation-context form descriptor.
        wrap_context_form: DerivationContextForm,
        /// Declared batch capsule-coin / KEM-encapsulation derivation-context form descriptor.
        kem_encapsulation_context_form: DerivationContextForm,
        /// Declared batch piece-group-index form descriptor.
        group_index_form: GroupIndexForm,
        /// Declared batch piece-group-key slot form descriptor.
        piece_group_key_slot: SidecarPieceGroupKeySlotForm,
        /// Per-group encapsulation and wrap inputs ordered by strictly ascending contiguous `GroupIndex` (`0..group_count`).
        groups: Vec<SidecarEncapsulateGroupBuildInput>,
        /// Optional Option C1 `Keyed` verification build input (`Some` iff `PlaintextRootDisclosureMode::Keyed`).
        keyed_verification: Option<SidecarKeyedVerificationBuildInput>,
    },
    /// Assembles pre-wrapped per-group sidecar entries in contiguous `0..group_count` order.
    PreWrappedEntries {
        /// Declared batch `SidecarKeyWrap` derivation-context form descriptor.
        wrap_context_form: DerivationContextForm,
        /// Optional capsule-coin / KEM-encapsulation derivation-context form descriptor.
        kem_encapsulation_context_form: Option<DerivationContextForm>,
        /// Declared batch piece-group-index form descriptor.
        group_index_form: GroupIndexForm,
        /// Declared batch per-group sidecar entry form descriptor.
        entry_form: SidecarEntryFormDescriptor,
        /// Pre-wrapped per-group sidecar entries ordered by strictly ascending contiguous `GroupIndex` (`0..group_count`).
        entries: Vec<SidecarEntryProduct>,
        /// Optional pre-wrapped Option C1 `Keyed` verification sidecar entry.
        keyed_verification_entry: Option<KeyedVerificationSidecarEntry>,
        /// Optional Option C1 `Keyed` verification-secret product paired with `keyed_verification_entry`.
        keyed_verification_secret: Option<MerkleVerificationSecretProduct>,
    },
}

/// Boundary parameters for [`super::ISidecarStagePort::build_header_sidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildHeaderSidecarParams {
    /// Closed stage plan parameters for per-live-parameter-set header-sidecar construction.
    pub plan_params: SidecarBuildPlanParams,
}

/// Move-only boundary input for [`super::ISidecarStagePort::build_header_sidecar`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct BuildHeaderSidecarInput {
    /// Immutable deployment compatibility-statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Multi-use or single-use `64`-byte deployment identifier input carrier.
    pub deployment_id: SidecarDeploymentIdentityInput,
    /// Live public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Validated manifest piece-geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Non-zero deployment payload-cipher initialization vector.
    pub initialization_vector: PayloadCipherIv,
    /// Encrypted payload ciphertext Merkle-root product.
    pub ciphertext_root: MerkleRootProduct,
    /// Option C1 plaintext-commitment Merkle-root product.
    pub plaintext_commitment: MerkleRootProduct,
    /// Move-only per-group encapsulation/wrap or pre-wrapped entry build source.
    pub build_source: SidecarBuildSourceInput,
}

/// Move-only boundary payload for [`super::ISidecarStagePort::build_header_sidecar`] pairing [`StageIdempotencyKey`] with [`BuildHeaderSidecarInput`].
pub struct BuildHeaderSidecarPayload {
    /// Execution-scoped idempotency key for this stage call.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only header-sidecar build input.
    pub input: BuildHeaderSidecarInput,
}

/// Boundary output returned by [`super::ISidecarStagePort::build_header_sidecar`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildHeaderSidecarOutput {
    /// Constructed per-live-parameter-set header-sidecar bundle product.
    pub sidecar_bundle: HeaderSidecarBundle,
}

/// Verification carrier input for [`ValidateManifestAndSidecarInput`] carrying either a complete bundle or a streaming single-group verified slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarVerificationCarrierInput {
    /// Complete per-live-parameter-set header-sidecar bundle product.
    FullBundle(HeaderSidecarBundle),
    /// Streaming single-group verified slice paired with its candidate entry and optional `Keyed` verification entry.
    VerifiedGroupSlice {
        /// Authenticated Bao verified slice over the per-set sidecar stream.
        verified_slice: MerkleVerifiedSliceProduct,
        /// Candidate per-group sidecar entry extracted from `verified_slice`.
        candidate_entry: SidecarEntryProduct,
        /// Optional candidate Option C1 `Keyed`-disclosure verification entry.
        candidate_keyed_verification_entry: Option<KeyedVerificationSidecarEntry>,
    },
}

/// Boundary parameters for [`super::ISidecarStagePort::validate_manifest_and_sidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidateManifestAndSidecarParams {
    /// Closed stage plan parameters for pre-decapsulation manifest, hash-card, and sidecar validation.
    pub plan_params: SidecarValidatePlanParams,
}

/// Pre-decapsulation boundary input for [`super::ISidecarStagePort::validate_manifest_and_sidecar`] omitting all credential products and secret material (`CR-06`, `EC-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateManifestAndSidecarInput {
    /// Authenticated deployment hash-card product.
    pub hash_card: DeploymentHashCardProduct,
    /// Optional `IC-09` release-compatibility-set product.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Immutable deployment compatibility-statement product.
    pub compatibility_statement: CompatibilityStatementProduct,
    /// Authenticated `64`-byte deployment identifier product.
    pub deployment_id: DeploymentId,
    /// Live public parameter-set product.
    pub parameter_set: ParameterSetProduct,
    /// Validated manifest piece-geometry product.
    pub piece_geometry: PieceGeometryProduct,
    /// Optional target piece-group index (`None` on `FullBundle`, `Some` on `VerifiedGroupSlice`).
    pub target_group_index: Option<GroupIndexProduct>,
    /// Expected authenticated `bytes64` `sidecar_root` Merkle-root product.
    pub expected_sidecar_root: MerkleRootProduct,
    /// Single-transport or multi-homed sidecar locator set classification.
    pub locator_set_kind: SidecarLocatorSetKind,
    /// Canonical wire framing selector for `sidecar_locators`.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Wire-ordered duplicate-free per-live-set sidecar locators (`1..=MAX_LOCATORS_PER_SWARM_OBJECT`).
    pub sidecar_locators: Vec<SwarmLocatorProduct>,
    /// Full-bundle or single-group verified-slice verification carrier.
    pub verification_carrier: SidecarVerificationCarrierInput,
}

/// Boundary payload for [`super::ISidecarStagePort::validate_manifest_and_sidecar`] pairing [`StageIdempotencyKey`] with [`ValidateManifestAndSidecarInput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateManifestAndSidecarPayload {
    /// Execution-scoped idempotency key for this stage call.
    pub idempotency_key: StageIdempotencyKey,
    /// Pre-decapsulation manifest and sidecar validation input.
    pub input: ValidateManifestAndSidecarInput,
}

/// Boundary output returned by [`super::ISidecarStagePort::validate_manifest_and_sidecar`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateManifestAndSidecarOutput {
    /// Validated pre-decapsulation sidecar gate product authorizing downstream credential decapsulation.
    pub validated_gate: ValidatedSidecarGateProduct,
}

/// Move-only unified boundary input sum across all four [`crate::declaration::SidecarStageOperationKind`] operations (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarStageInput {
    /// Piece-group key wrap input.
    WrapPieceGroupKey(WrapPieceGroupKeyInput),
    /// Piece-group key unwrap input.
    UnwrapPieceGroupKey(UnwrapPieceGroupKeyInput),
    /// Per-live-parameter-set header-sidecar build input.
    BuildHeaderSidecar(BuildHeaderSidecarInput),
    /// Pre-decapsulation manifest and sidecar validation input.
    ValidateManifestAndSidecar(ValidateManifestAndSidecarInput),
}

/// Move-only unified boundary output sum across all four [`crate::declaration::SidecarStageOperationKind`] operations (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub enum SidecarStageOutput {
    /// Piece-group key wrap output.
    WrapPieceGroupKey(WrapPieceGroupKeyOutput),
    /// Piece-group key unwrap output.
    UnwrapPieceGroupKey(UnwrapPieceGroupKeyOutput),
    /// Per-live-parameter-set header-sidecar build output.
    BuildHeaderSidecar(BuildHeaderSidecarOutput),
    /// Pre-decapsulation manifest and sidecar validation output.
    ValidateManifestAndSidecar(ValidateManifestAndSidecarOutput),
}
