//! Public constants, closed identifiers, closed [`DerivationContextForm`] descriptors, disjoint `128`-bit counter blocks, and [`DerivationContext`] re-exports for [`super`].

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, PayloadCipherIv, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

pub use super::interface_context::{
    ContextInputFingerprintParams, ContextKeyedDigestParams, DeploymentHashCardAlignmentReceipt,
    DerivationContext, DerivationContextConstructorParams, DerivationScopeParams,
    DerivationScopeView, SingleUseDeploymentBindingReceipt, VerifyHashCardAlignmentParams,
    VerifySingleUseDeploymentBindingParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_derive::{
    DerivationContextFormStrategy, DerivationContextStrategy, RelatedDisjointDerivationContextPair,
    RelatedDisjointDerivationContextPairStrategy,
};
pub use super::interface_derive::{
    DerivationHashingSource, DerivationTranscriptRequest, DeriveContextMaterialDeps,
    DeriveContextMaterialError, DeriveContextMaterialErrorConstructorParams,
    DeriveContextMaterialErrorReturn, DeriveContextMaterialFailureReason, DeriveContextMaterialFn,
    DeriveContextMaterialParams, DeriveContextMaterialPayload, DeriveContextMaterialReturn,
    DeriveContextMaterialSuccessReturn,
};
pub use super::interface_error::{
    ContextInputFingerprintReturn, ContextKeyedDigestReturn, CounterBlock128Return,
    DerivationContextError, DerivationContextFormValidateReturn, DerivationContextTryNewReturn,
    SidecarEntryFormProjectionReturn, VerifyHashCardAlignmentReturn, VerifyNonceDisjointnessReturn,
    VerifySingleUseDeploymentBindingReturn,
};

/// Single leading `u8` [`DerivationTranscriptVersion`] discriminant prepended ahead of every canonical [`DerivationContext`] transcript (`1`).
pub const DERIVATION_TRANSCRIPT_VERSION_TAG_BYTES: usize = 1;

/// `128`-bit `AES-256-CTR` counter block width in bytes (`16`), matching [`protocol_products::piece_geometry::AES_CTR_BLOCK_BYTES`].
pub const AES_CTR_COUNTER_BLOCK_BYTES: usize = 16;

/// Exact canonical [`DerivationContext`] transcript byte ceiling (`512`) bounding `70`B `PublisherHierarchyRoot`, `134`B `AssetSetup`, `407`/`411`B `DeploymentGroupKey`, and `408`/`412`/`472`/`476`B `ParameterSetGroup` transcripts.
pub const MAX_DERIVATION_TRANSCRIPT_BYTES: usize = 512;

/// `32 KiB` caller-context byte ceiling (`32_768`) accepted by [`DerivationContext::keyed_digest`].
pub const MAX_CONTEXT_DIGEST_CALLER_BYTES: usize = 32_768;

/// Non-empty `48`-byte `NIST SP 800-185` customization string isolating [`DerivationContext`] keyed digests and execution input fingerprints.
pub const DERIVATION_CONTEXT_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.sidecar-stage.derivation-context.v1";

/// Closed additive canonical transcript framing version absorbed by `KMAC256`, `BLAKE3`, `InputFingerprint`, and `hashing-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivationTranscriptVersion {
    /// Initial `1`-byte versioned canonical derivation transcript layout (`"v1"`, wire tag `1_u8`).
    V1,
}

/// Closed structural input tier classifying the exact commitments, deployment identifiers, and piece-group geometry bound by each [`DerivationRole`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivationScopeTier {
    /// Top-level publisher derivation root binding `compatibility_suite_id` (`"publisher_hierarchy_root"`, wire code `1_u8`).
    PublisherHierarchyRoot,
    /// Per-asset setup tier binding `compatibility_suite_id` and universal `CT-MERKLE-512-4K-V1` `asset_root` (`"asset_setup"`, wire code `2_u8`).
    AssetSetup,
    /// Per-deployment piece-group key tier binding `asset_root`, `deployment_id`, commitments, IV, and group counter span (`"deployment_group_key"`, wire code `3_u8`).
    DeploymentGroupKey,
    /// Per-live-parameter-set piece-group tier binding `parameter_set_digest`, optional publisher `asset_root`, `deployment_id`, commitments, IV, and group counter span (`"parameter_set_group"`, wire code `4_u8`).
    ParameterSetGroup,
}

/// Closed domain-separated derivation role identifier mapping each cryptographic operation to its frozen customization tag and owning [`DerivationScopeTier`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, FF-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-DISCRIMINANT, BRANCH-ROLE-CUSTOMIZATION-AND-TIER-CLASSIFICATION
/// // Contract: DerivationRole::ALL ascends in Ord and nonzero wire_code order and maps each role to its frozen domain customization tag and tier predicates.
/// // Arrange: DerivationRole::PublisherRoot, DerivationRole::SidecarKeyWrap, and DerivationRole::DualKemCombine.
/// // Act: inspect wire_code, name, domain_customization_tag, scope_tier, and posture/form/span predicates.
/// // Assert: wire codes ascend in 1..=9, customization tags match protocol strings, and posture/dual-form/counter-span flags match each role.
/// use sidecar_stage_port::derivation_context::{DerivationRole, DerivationScopeTier};
///
/// // Arrange
/// let root = DerivationRole::PublisherRoot;
/// let wrap = DerivationRole::SidecarKeyWrap;
/// let dual = DerivationRole::DualKemCombine;
///
/// // Act
/// let root_meta = (
///     root.wire_code(),
///     root.name(),
///     root.domain_customization_tag(),
///     root.scope_tier(),
///     root.requires_explicit_publisher_posture(),
///     root.binds_group_counter_span(),
/// );
/// let wrap_meta = (
///     wrap.wire_code(),
///     wrap.domain_customization_tag(),
///     wrap.scope_tier(),
///     wrap.requires_explicit_publisher_posture(),
///     wrap.binds_group_counter_span(),
/// );
///
/// // Assert
/// assert!(root < wrap && wrap < dual);
/// assert_eq!(
///     root_meta,
///     (
///         1_u8,
///         "publisher_root",
///         &b"ct.publisher-root.v1"[..],
///         DerivationScopeTier::PublisherHierarchyRoot,
///         true,
///         false,
///     )
/// );
/// assert_eq!(
///     wrap_meta,
///     (
///         8_u8,
///         &b"ct.sidecar-wrap.v1"[..],
///         DerivationScopeTier::ParameterSetGroup,
///         false,
///         true,
///     )
/// );
/// assert!(dual.requires_alternative_d_dual_form());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivationRole {
    /// Top-level deterministic publisher hierarchy root (`b"ct.publisher-root.v1"`, wire code `1_u8`).
    PublisherRoot,
    /// Per-asset deterministic publisher seed (`b"ct.asset-seed.v1"`, wire code `2_u8`).
    AssetSeed,
    /// Per-asset credential issuance-secret trapdoor/scalar seed (`b"ct.publisher-issuance-secret.v1"`, wire code `3_u8`).
    IssuanceSecretSeed,
    /// Per-asset public parameter-set coins (`b"ct.publisher-parameter-set-public.v1"`, wire code `4_u8`).
    ParameterSetPublicCoins,
    /// Per-parameter-set publisher deterministic capsule coins (`b"ct.publisher-capsule-coins.v1"`, wire code `5_u8`).
    PublisherCapsuleCoins,
    /// Per-deployment deterministic publisher piece-group key (`b"ct.publisher-piece-group-key.v1"`, wire code `6_u8`).
    PublisherPieceGroupKey,
    /// Per-parameter-set credential-KEM encapsulation transcript (`b"ct.kem.encaps.v1"`, wire code `7_u8`).
    KemEncapsulation,
    /// Per-parameter-set header-sidecar piece-group key wrapping mask (`b"ct.sidecar-wrap.v1"`, wire code `8_u8`).
    SidecarKeyWrap,
    /// Per-parameter-set `Alternative D` dual-KEM PRF combiner (`b"ct.dual-kem.v1"`, wire code `9_u8`).
    DualKemCombine,
}

/// Closed classification reporting why two deployment-scoped [`DerivationContext`] instances preserve `(IV, counter)` and capsule-coin uniqueness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonceDisjointnessClassification {
    /// Contexts carry distinct registry-assigned `64`-byte `deployment_id` allocations (`"distinct_deployments"`, wire code `1_u8`).
    DistinctDeployments,
    /// Contexts share one `deployment_id` and identical deployment-fixed parameters across non-overlapping `GroupSpan` block-counter windows (`"disjoint_group_counter_spans"`, wire code `2_u8`).
    DisjointGroupCounterSpans,
    /// Contexts share one `deployment_id` and `GroupIndex` across distinct [`DerivationRole`]s or coexisting [`protocol_products::deployment_identity::ParameterSetDigest`]s (`"separated_role_or_parameter_set"`, wire code `3_u8`).
    SeparatedRoleOrParameterSet,
}

/// Closed field identifier attributing per-deployment nonce-invariant or deployment hash-card alignment conflicts without holding field names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentInvariantField {
    /// Compatibility suite identity or KDF binding (`"compatibility_suite"`, wire code `1_u8`).
    CompatibilitySuite,
    /// Deployment authority posture (`"authority_posture"`, wire code `2_u8`).
    AuthorityPosture,
    /// Credential-KEM form (`"credential_form"`, wire code `3_u8`).
    CredentialForm,
    /// `AES-256-CTR` IV/counter bit-field layout (`"counter_layout"`, wire code `4_u8`).
    CounterLayout,
    /// Non-zero deployment payload-cipher initialization vector (`"initialization_vector"`, wire code `5_u8`).
    InitializationVector,
    /// Manifest piece and piece-group geometry (`"geometry"`, wire code `6_u8`).
    Geometry,
    /// Active deployment verified-streaming commitment scheme (`"commitment_scheme"`, wire code `7_u8`).
    CommitmentScheme,
    /// Encrypted payload ciphertext Merkle root (`"ciphertext_root"`, wire code `8_u8`).
    CiphertextRoot,
    /// Option C1 plaintext-root commitment (`"plaintext_commitment"`, wire code `9_u8`).
    PlaintextCommitment,
}

/// Closed bounded form descriptor for [`DerivationContext`], computable strictly from declarations and stage plan parameters with zero runtime payload values.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, FF-04, BRANCH-FORM-METADATA-AND-SECURITY-TIER-PROJECTIONS, BRANCH-FORM-SIDECAR-ENTRY-PROJECTION-ADMITTED, BRANCH-FORM-VALIDATE-ADMITTED
/// // Contract: DerivationContextForm::validate admits an asset-scoped public FirstFinderEscrow ParameterSetGroup form and projects Category 5 hashing security and sidecar entry forms.
/// // Arrange: a ParameterSetGroup DerivationContextForm for SidecarKeyWrap under FirstFinderEscrow and C12MpCat5Asset.
/// // Act: validate the form and inspect required_hashing_security_tier and sidecar_entry_form.
/// // Assert: validation succeeds, required_hashing_security_tier is PostQuantumCategory5, and sidecar_entry_form resolves C12MpCat5AssetKmac256.
/// use hashing_port::declaration::HashingSecurityTier;
/// use protocol_products::capsule_and_key_forms::{
///     SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
/// use protocol_products::piece_geometry::CounterLayout;
/// use sidecar_stage_port::derivation_context::{
///     DerivationContextError, DerivationContextForm, DerivationRole,
/// };
///
/// // Arrange
/// let form = DerivationContextForm::ParameterSetGroup {
///     role: DerivationRole::SidecarKeyWrap,
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
/// };
///
/// // Act
/// let validated = form.validate()?;
/// let tier = validated.required_hashing_security_tier();
/// let entry_form = validated.sidecar_entry_form()?;
///
/// // Assert
/// assert_eq!(validated, form);
/// assert_eq!(tier, HashingSecurityTier::PostQuantumCategory5);
/// assert_eq!(entry_form, Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256));
/// # Ok::<(), DerivationContextError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivationContextForm {
    /// Form descriptor for top-level [`DerivationRole::PublisherRoot`] hierarchy derivation.
    PublisherHierarchyRoot {
        /// Governing [`CredentialForm`].
        credential_form: CredentialForm,
        /// Suite KDF identifier satisfying Option H1 capability bounds.
        suite_kdf: SuiteKdfIdentifier,
    },
    /// Form descriptor for per-asset publisher setup roles (`AssetSeed`, `IssuanceSecretSeed`, `ParameterSetPublicCoins`).
    AssetSetup {
        /// Selected [`DerivationScopeTier::AssetSetup`] role.
        role: DerivationRole,
        /// Governing [`CredentialForm`].
        credential_form: CredentialForm,
        /// Suite KDF identifier satisfying Option H1 capability bounds.
        suite_kdf: SuiteKdfIdentifier,
    },
    /// Form descriptor for per-deployment [`DerivationRole::PublisherPieceGroupKey`] derivation.
    DeploymentGroupKey {
        /// Governing [`CredentialForm`].
        credential_form: CredentialForm,
        /// Suite KDF identifier satisfying Option H1 capability bounds.
        suite_kdf: SuiteKdfIdentifier,
        /// Declared `AES-256-CTR` IV/counter bit-field layout.
        counter_layout: CounterLayout,
        /// Active deployment verified-streaming commitment scheme.
        deployment_commitment_scheme: CommitmentSchemeId,
        /// Option C1 plaintext-root disclosure mode.
        plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Form descriptor for per-live-parameter-set piece-group roles (`PublisherCapsuleCoins`, `KemEncapsulation`, `SidecarKeyWrap`, `DualKemCombine`).
    ParameterSetGroup {
        /// Selected [`DerivationScopeTier::ParameterSetGroup`] role.
        role: DerivationRole,
        /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
        authority_posture: DeploymentAuthorityPosture,
        /// Governing [`CredentialForm`].
        credential_form: CredentialForm,
        /// Header-sidecar key-wrapping suite satisfying Option H1 capability bounds.
        wrap_suite: SidecarWrapSuiteIdentifier,
        /// Declared `AES-256-CTR` IV/counter bit-field layout.
        counter_layout: CounterLayout,
        /// Active deployment verified-streaming commitment scheme.
        deployment_commitment_scheme: CommitmentSchemeId,
        /// Option C1 plaintext-root disclosure mode.
        plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    },
}

/// Constructor parameters for [`AesCtrCounterBlock128::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AesCtrCounterBlock128ConstructorParams {
    /// Validated non-zero deployment payload-cipher initialization vector (`8`B under `64/64` or `12`B under `96/32`).
    pub initialization_vector: PayloadCipherIv,
    /// Zero-based `16`-byte AES-CTR cipher block counter index.
    pub block_index: u64,
}

/// Disjoint `128`-bit `AES-256-CTR` counter block (`IV || big_endian_counter`) preventing whole-block addition carry across the IV/counter field boundary.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-04, BRANCH-COUNTER-BLOCK-VALID-AND-PROJECTIONS, BRANCH-COUNTER-BLOCK-THIRTY-TWO-BIT-OVERFLOW
/// // Contract: AesCtrCounterBlock128::try_new concatenates 12-byte IV and 4-byte big-endian u32 counter under 96/32 without carry and refuses block indices above u32::MAX.
/// // Arrange: a 12-byte NinetySixIvThirtyTwo PayloadCipherIv filled with 0xFF, block_index u32::MAX, and overflowing block_index u64::from(u32::MAX) + 1.
/// // Act: construct AesCtrCounterBlock128 at u32::MAX and at u64::from(u32::MAX) + 1.
/// // Assert: u32::MAX produces 16 bytes of 0xFF without altering IV bytes, while u64::from(u32::MAX) + 1 returns CounterBlockExceedsThirtyTwoBitLayout.
/// use protocol_products::compatibility_suite::{
///     AES_CTR_96_IV_BYTES, PayloadCipherIv, PayloadCipherIvConstructorParams,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
/// use sidecar_stage_port::derivation_context::{
///     AES_CTR_COUNTER_BLOCK_BYTES, AesCtrCounterBlock128,
///     AesCtrCounterBlock128ConstructorParams, DerivationContextError,
/// };
///
/// // Arrange
/// let iv = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///     counter_layout: CounterLayout::NinetySixIvThirtyTwo,
///     bytes: &[0xFF_u8; AES_CTR_96_IV_BYTES],
/// })?;
/// let max_u32 = u64::from(u32::MAX);
///
/// // Act
/// let valid_block = AesCtrCounterBlock128::try_new(AesCtrCounterBlock128ConstructorParams {
///     initialization_vector: iv,
///     block_index: max_u32,
/// })?;
/// let overflow = AesCtrCounterBlock128::try_new(AesCtrCounterBlock128ConstructorParams {
///     initialization_vector: iv,
///     block_index: max_u32 + 1,
/// });
///
/// // Assert
/// assert_eq!(valid_block.counter_layout(), CounterLayout::NinetySixIvThirtyTwo);
/// assert_eq!(valid_block.block_index(), max_u32);
/// assert_eq!(valid_block.as_bytes(), &[0xFF_u8; AES_CTR_COUNTER_BLOCK_BYTES]);
/// assert_eq!(
///     overflow,
///     Err(DerivationContextError::CounterBlockExceedsThirtyTwoBitLayout {
///         block_index: max_u32 + 1,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AesCtrCounterBlock128 {
    pub(super) counter_layout: CounterLayout,
    pub(super) block_index: u64,
    pub(super) bytes: [u8; AES_CTR_COUNTER_BLOCK_BYTES],
}
