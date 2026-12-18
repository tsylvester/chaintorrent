//! Secret-free uniquely owned thread-safe [`DerivationContextError`] and return type aliases for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseWrapperError};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilitySuiteError, DeploymentAuthorityPosture, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope,
};
use protocol_products::deployment_identity::{DeploymentIdentityError, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCommitmentError, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex, PieceGeometryError};

use super::interface::{
    AesCtrCounterBlock128, DeploymentHashCardAlignmentReceipt, DeploymentInvariantField,
    DerivationContext, DerivationContextForm, DerivationRole, DerivationScopeTier,
    NonceDisjointnessClassification, SingleUseDeploymentBindingReceipt,
};
use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdView, DeploymentIdView, ParameterSetDigestView,
};
use protocol_products::merkle_commitment::{MerkleRoot, PlaintextRootCommitment};
use protocol_products::piece_geometry::{GroupSpan, PieceGeometry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ValidatedGroupScopeParts {
    pub(super) compatibility_suite_id: CompatibilitySuiteIdView,
    pub(super) deployment_id: DeploymentIdView,
    pub(super) ciphertext_root: MerkleRoot,
    pub(super) plaintext_commitment: PlaintextRootCommitment,
    pub(super) initialization_vector: PayloadCipherIv,
    pub(super) piece_geometry: PieceGeometry,
    pub(super) group_index: GroupIndex,
    pub(super) group_span: GroupSpan,
    pub(super) initial_counter_block: AesCtrCounterBlock128,
    pub(super) terminal_counter_block: AesCtrCounterBlock128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DeploymentScopeSnapshot {
    pub(super) deployment_id: DeploymentIdView,
    pub(super) compatibility_suite_id: CompatibilitySuiteIdView,
    pub(super) authority_posture: DeploymentAuthorityPosture,
    pub(super) credential_form: CredentialForm,
    pub(super) suite_kdf: SuiteKdfIdentifier,
    pub(super) counter_layout: CounterLayout,
    pub(super) initialization_vector: PayloadCipherIv,
    pub(super) piece_geometry: PieceGeometry,
    pub(super) deployment_commitment_scheme: CommitmentSchemeId,
    pub(super) ciphertext_root: MerkleRoot,
    pub(super) plaintext_commitment: PlaintextRootCommitment,
    pub(super) group_index: GroupIndex,
    pub(super) group_span: GroupSpan,
    pub(super) parameter_set_digest: Option<ParameterSetDigestView>,
}

pub(super) type InternalGroupScopePartsReturn =
    Result<ValidatedGroupScopeParts, DerivationContextError>;

pub(super) type DeploymentScopeSnapshotReturn =
    Result<DeploymentScopeSnapshot, DerivationContextError>;

pub(super) type InternalTranscriptBytesReturn = Result<Vec<u8>, DerivationContextError>;

pub(super) type InternalUnitCheckReturn = Result<(), DerivationContextError>;

/// Uniquely owned secret-free thread-safe error surface for [`super`] holding zero `Arc`/`Rc` handles and zero raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, FF-04, BRANCH-FORM-VALIDATE-ESCROW-LINEAGE-SCOPE-OR-DISCLOSURE-REFUSAL
/// // Contract: DerivationContextForm::validate refuses deterministic publisher roles under FirstFinderEscrow with PublisherLineageForbiddenUnderEscrow.
/// // Arrange: a ParameterSetGroup form pairing PublisherCapsuleCoins with DeploymentAuthorityPosture::FirstFinderEscrow.
/// // Act: validate the form and render the returned DerivationContextError via Display.
/// // Assert: returns PublisherLineageForbiddenUnderEscrow and formats canonical role and posture spellings.
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
/// use protocol_products::piece_geometry::CounterLayout;
/// use sidecar_stage_port::derivation_context::{
///     DerivationContextError, DerivationContextForm, DerivationRole,
/// };
///
/// // Arrange
/// let invalid_form = DerivationContextForm::ParameterSetGroup {
///     role: DerivationRole::PublisherCapsuleCoins,
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
/// };
///
/// // Act
/// let refusal = invalid_form.validate();
///
/// // Assert
/// let expected = DerivationContextError::PublisherLineageForbiddenUnderEscrow {
///     role: DerivationRole::PublisherCapsuleCoins,
///     posture: DeploymentAuthorityPosture::FirstFinderEscrow,
/// };
/// assert_eq!(refusal, Err(expected.clone()));
/// assert!(expected.to_string().contains("publisher_capsule_coins"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivationContextError {
    /// Underlying [`boundary_wrappers::secret_wrapper`] failure surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper`] failure surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`boundary_wrappers::idempotency_primitives`] failure surfaced intact.
    IdempotencyPrimitives(IdempotencyPrimitiveError),
    /// Underlying [`protocol_products::deployment_identity`] failure surfaced intact.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::piece_geometry`] failure surfaced intact.
    PieceGeometry(PieceGeometryError),
    /// Underlying [`protocol_products::merkle_commitment`] failure surfaced intact.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`protocol_products::credential_forms`] failure surfaced intact.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms`] failure surfaced intact.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`protocol_products::compatibility_suite`] failure surfaced intact.
    CompatibilitySuite(CompatibilitySuiteError),
    /// Supplied [`super::DerivationScopeParams`] tier disagreed with [`DerivationContextForm::scope_tier`].
    FormScopeMismatch {
        /// Expected tier projected from [`DerivationContextForm`].
        expected_tier: DerivationScopeTier,
        /// Actual tier carried by [`super::DerivationScopeParams`].
        actual_tier: DerivationScopeTier,
    },
    /// Selected [`DerivationRole`] belonged to a different [`DerivationScopeTier`].
    InvalidRoleForScopeTier {
        /// Role incompatible with `tier`.
        role: DerivationRole,
        /// Target [`DerivationScopeTier`] on [`DerivationContextForm`].
        tier: DerivationScopeTier,
    },
    /// Deterministic publisher derivation role was paired with [`DeploymentAuthorityPosture::FirstFinderEscrow`].
    PublisherLineageForbiddenUnderEscrow {
        /// Publisher-lineage [`DerivationRole`] forbidden under escrow.
        role: DerivationRole,
        /// Rejected non-publisher authority posture.
        posture: DeploymentAuthorityPosture,
    },
    /// [`DeploymentAuthorityPosture::FirstFinderEscrow`] was paired with non-asset [`IdentityScope`].
    FirstFinderEscrowRequiresAssetScope {
        /// Rejected non-asset [`IdentityScope`].
        actual_scope: IdentityScope,
    },
    /// [`DeploymentAuthorityPosture::FirstFinderEscrow`] was paired with non-public [`PlaintextRootDisclosureMode`].
    FirstFinderEscrowRequiresPublicDisclosure {
        /// Rejected non-public [`PlaintextRootDisclosureMode`].
        actual_mode: PlaintextRootDisclosureMode,
    },
    /// Confidential (`Keyed` or `Absent`) plaintext disclosure was paired with a non-lattice capability choice.
    ConfidentialDisclosureRequiresLatticeCapability {
        /// Requested confidential [`PlaintextRootDisclosureMode`].
        disclosure_mode: PlaintextRootDisclosureMode,
        /// Non-lattice [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// [`SuiteKdfIdentifier`] violated Option H1 post-quantum capability requirements for `capability_choice`.
    DisallowedSuiteKdfForCapability {
        /// Rejected [`SuiteKdfIdentifier`].
        suite_kdf: SuiteKdfIdentifier,
        /// Governing [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// [`SidecarWrapSuiteIdentifier`] violated Option H1 wrapping requirements for `credential_form`.
    DisallowedWrapSuiteForCredentialForm {
        /// Rejected [`SidecarWrapSuiteIdentifier`].
        wrap_suite: SidecarWrapSuiteIdentifier,
        /// Governing [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// [`CommitmentSchemeId`] violated Option H1 post-quantum commitment requirements for `capability_choice`.
    DisallowedCommitmentSchemeForCapability {
        /// Rejected [`CommitmentSchemeId`].
        scheme_id: CommitmentSchemeId,
        /// Governing [`AlgebraicCapabilityChoice`].
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// [`DerivationRole::DualKemCombine`] was paired with a [`CredentialForm`] other than `AlternativeDDualEntitlement`.
    DualKemRoleRequiresAlternativeDForm {
        /// Rejected non-`AlternativeDDualEntitlement` [`CredentialForm`].
        actual_form: CredentialForm,
    },
    /// Universal publisher `asset_root` carried a commitment scheme other than [`CommitmentSchemeId::CtMerkle512_4kV1`].
    PublisherAssetRootRequiresCtMerkle512 {
        /// Non-`CtMerkle512_4kV1` scheme carried by `asset_root`.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// `ParameterSetGroup` under [`DerivationRole::PublisherCapsuleCoins`] omitted `publisher_asset_root`.
    MissingPublisherAssetRootForCapsuleCoins,
    /// `ParameterSetGroup` under a non-`PublisherCapsuleCoins` [`DerivationRole`] supplied `publisher_asset_root`.
    UnexpectedPublisherAssetRoot {
        /// Non-`PublisherCapsuleCoins` [`DerivationRole`] rejecting `publisher_asset_root`.
        role: DerivationRole,
    },
    /// `ciphertext_root.scheme_id()` disagreed with `deployment_commitment_scheme`.
    CiphertextRootSchemeMismatch {
        /// Expected deployment [`CommitmentSchemeId`].
        expected_scheme_id: CommitmentSchemeId,
        /// Actual [`CommitmentSchemeId`] carried by `ciphertext_root`.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Present `asset_root` disagreed with `plaintext_commitment.root()` under [`PlaintextRootDisclosureMode::Public`].
    AssetRootDisagreesWithPublicPlaintextCommitment,
    /// `CounterLayout` disagreed across form descriptor, initialization vector, and decoded piece geometry.
    CounterLayoutMismatch {
        /// Expected [`CounterLayout`] declared by [`DerivationContextForm`].
        expected_layout: CounterLayout,
        /// Actual [`CounterLayout`] carried by `initialization_vector`.
        iv_layout: CounterLayout,
        /// Actual [`CounterLayout`] carried by decoded [`protocol_products::piece_geometry::PieceGeometry`].
        geometry_layout: CounterLayout,
    },
    /// Block counter index exceeded `u32::MAX` under [`CounterLayout::NinetySixIvThirtyTwo`].
    CounterBlockExceedsThirtyTwoBitLayout {
        /// Rejected `64`-bit block counter index (`> u64::from(u32::MAX)`).
        block_index: u64,
    },
    /// `caller_context` supplied to [`DerivationContext::keyed_digest`] exceeded [`super::MAX_CONTEXT_DIGEST_CALLER_BYTES`].
    CallerContextExceedsMaximum {
        /// Actual `caller_context` byte length.
        actual_bytes: usize,
        /// Maximum admissible `caller_context` byte length.
        max_bytes: usize,
    },
    /// Checked transcript framing arithmetic or narrow integer conversion overflowed.
    TranscriptLengthOverflow,
    /// Deployment-scoped verification was invoked on a non-deployment [`DerivationScopeTier`].
    NonDeploymentScopedContext {
        /// Non-deployment [`DerivationScopeTier`] (`PublisherHierarchyRoot` or `AssetSetup`).
        tier: DerivationScopeTier,
    },
    /// Two contexts sharing a `deployment_id` disagreed on a deployment-fixed nonce invariant field.
    DeploymentNonceInvariantConflict {
        /// First conflicting [`DeploymentInvariantField`].
        conflict_field: DeploymentInvariantField,
    },
    /// Two distinct [`GroupIndex`] contexts under one `deployment_id` carried overlapping AES-CTR block-counter windows.
    OverlappingGroupCounterSpans {
        /// Left context [`GroupIndex`].
        left_group: GroupIndex,
        /// Right context [`GroupIndex`].
        right_group: GroupIndex,
    },
    /// Two contexts under one `deployment_id` and `group_index` occupied the identical `(role, parameter_set_digest)` slot.
    DuplicateDerivationSlot {
        /// Duplicated [`DerivationRole`].
        role: DerivationRole,
        /// Duplicated [`GroupIndex`] slot.
        group_index: Option<GroupIndex>,
    },
    /// Decoded [`protocol_products::compatibility_suite::DeploymentHashCardView`] `deployment_id` disagreed with `self`.
    HashCardDeploymentIdMismatch,
    /// Decoded [`protocol_products::compatibility_suite::DeploymentHashCardView`] disagreed with `self` on a deployment-fixed field.
    HashCardBindingMismatch {
        /// First mismatched [`DeploymentInvariantField`].
        mismatch_field: DeploymentInvariantField,
    },
    /// Decoded [`protocol_products::compatibility_suite::DeploymentHashCardView`] omitted a live sidecar entry for `parameter_set_digest`.
    HashCardMissingParameterSetSidecar {
        /// Missing [`ParameterSetDigest`] required by `ParameterSetGroup`.
        parameter_set_digest: ParameterSetDigest,
    },
    /// Borrow-decoded [`protocol_products::deployment_identity::SingleUseDeploymentId`] disagreed with `self`'s `deployment_id`.
    SingleUseDeploymentIdMismatch,
    /// Optional single-use IV wrapper carried a material kind other than [`PublicSingleUseMaterialKind::PayloadCipherIv`].
    SingleUseIvMaterialKindMismatch {
        /// Observed [`PublicSingleUseMaterialKind`], or `None` on secret-backed single-use wrappers.
        actual_kind: Option<PublicSingleUseMaterialKind>,
    },
    /// Borrow-decoded single-use [`protocol_products::compatibility_suite::PayloadCipherIv`] disagreed with `self`'s initialization vector.
    SingleUseInitializationVectorMismatch,
}

/// Two-arm validation outcome returned by [`DerivationContextForm::validate`].
pub type DerivationContextFormValidateReturn =
    Result<DerivationContextForm, DerivationContextError>;

/// Two-arm sidecar-entry form projection outcome returned by [`DerivationContextForm::sidecar_entry_form`].
pub type SidecarEntryFormProjectionReturn =
    Result<Option<SidecarEntryFormDescriptor>, DerivationContextError>;

/// Two-arm construction outcome returned by [`AesCtrCounterBlock128::try_new`].
pub type CounterBlock128Return = Result<AesCtrCounterBlock128, DerivationContextError>;

/// Two-arm construction outcome returned by [`DerivationContext::try_new`].
pub type DerivationContextTryNewReturn = Result<DerivationContext, DerivationContextError>;

/// Two-arm `KMAC256` digest outcome returned by [`DerivationContext::keyed_digest`].
pub type ContextKeyedDigestReturn = Result<KeyedDigest, DerivationContextError>;

/// Two-arm composite fingerprint outcome returned by [`DerivationContext::input_fingerprint`].
pub type ContextInputFingerprintReturn = Result<InputFingerprint, DerivationContextError>;

/// Two-arm `(IV, counter)` disjointness outcome returned by [`DerivationContext::verify_nonce_disjointness`].
pub type VerifyNonceDisjointnessReturn =
    Result<NonceDisjointnessClassification, DerivationContextError>;

/// Two-arm hash-card alignment outcome returned by [`DerivationContext::verify_hash_card_alignment`].
pub type VerifyHashCardAlignmentReturn =
    Result<DeploymentHashCardAlignmentReceipt, DerivationContextError>;

/// Two-arm borrow-only single-use binding outcome returned by [`DerivationContext::verify_single_use_deployment_binding`].
pub type VerifySingleUseDeploymentBindingReturn =
    Result<SingleUseDeploymentBindingReceipt, DerivationContextError>;
