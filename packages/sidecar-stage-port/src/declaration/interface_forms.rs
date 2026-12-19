//! Closed stage plan parameters and input product form descriptors for [`super`].

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
    WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm, PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::derivation_context::DerivationContextForm;

#[cfg(doc)]
use super::interface::SidecarStageOperationKind;
use super::interface::{
    KeyCustodyLifecycleMode, SidecarBuildSourceMode, SidecarCapsuleDerivationMode,
    SidecarLocatorSetKind, SidecarUnwrapSourceKind, SidecarValidationTargetScope,
};

/// Closed release-compatibility-set admission policy for pre-decapsulation sidecar validation (`CR-06`, `EC-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarReleaseAdmissionPolicy {
    /// Enforces `IC-09` membership against a [`ReleaseCompatibilitySetFormDescriptor`] product.
    EnforceReleaseSet(ReleaseCompatibilitySetFormDescriptor),
    /// Validates the hash card's immutable compatibility statement standalone without a release-set product.
    StandaloneStatement,
}

/// Closed stage plan parameters for [`SidecarStageOperationKind::WrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarWrapPlanParams {
    /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Governing credential-KEM form.
    pub credential_form: CredentialForm,
    /// Option H1 key-wrapping suite identifier (`CR-11`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// `AES-256-CTR` IV/counter bit-field layout.
    pub counter_layout: CounterLayout,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Option C1 plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Lifecycle custody mode of the input encapsulated key.
    pub encapsulated_key_custody: KeyCustodyLifecycleMode,
    /// Lifecycle custody mode of the input piece-group key.
    pub piece_group_key_custody: KeyCustodyLifecycleMode,
}

/// Closed stage plan parameters for [`SidecarStageOperationKind::UnwrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarUnwrapPlanParams {
    /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Governing credential-KEM form.
    pub credential_form: CredentialForm,
    /// Option H1 key-wrapping suite identifier (`CR-11`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// `AES-256-CTR` IV/counter bit-field layout.
    pub counter_layout: CounterLayout,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Option C1 plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Lifecycle custody mode of the input encapsulated key.
    pub encapsulated_key_custody: KeyCustodyLifecycleMode,
    /// Closed source carrier kind supplying the wrapped piece-group key.
    pub unwrap_source_kind: SidecarUnwrapSourceKind,
    /// Lifecycle custody mode of the emitted decrypted piece-group key.
    pub emitted_piece_group_key_custody: KeyCustodyLifecycleMode,
}

/// Closed stage plan parameters for [`SidecarStageOperationKind::BuildHeaderSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarBuildPlanParams {
    /// Deployment authority posture (`FirstFinderEscrow` vs `ExplicitPublisher`).
    pub authority_posture: DeploymentAuthorityPosture,
    /// Governing credential-KEM form.
    pub credential_form: CredentialForm,
    /// Option H1 key-wrapping suite identifier (`CR-11`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// `AES-256-CTR` IV/counter bit-field layout.
    pub counter_layout: CounterLayout,
    /// Canonical wire framing selector for `PieceGeometryProduct` and `GroupIndexProduct`.
    pub geometry_wire_encoding: PieceGeometryWireEncoding,
    /// Wire integer width for `PieceGeometry` total byte extent.
    pub extent_wire_width: ExtentWireWidth,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Canonical wire framing selector for Merkle commitment products.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Option C1 plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Whether per-group entries are encapsulated and wrapped during build or supplied pre-wrapped.
    pub build_source_mode: SidecarBuildSourceMode,
    /// Lifecycle custody mode of input piece-group keys when `build_source_mode` is `EncapsulateAndWrap`.
    pub piece_group_key_custody: KeyCustodyLifecycleMode,
    /// Capsule coin derivation mode (`PublisherCapsuleCoins` vs `KemEncapsulation`).
    pub capsule_derivation_mode: SidecarCapsuleDerivationMode,
}

/// Closed stage plan parameters for [`SidecarStageOperationKind::ValidateManifestAndSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarValidatePlanParams {
    /// Closed deployment hash-card form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Closed `IC-09` release-set admission policy.
    pub release_admission_policy: SidecarReleaseAdmissionPolicy,
    /// Governing credential-KEM form of the live parameter set being validated.
    pub credential_form: CredentialForm,
    /// Option H1 key-wrapping suite identifier (`CR-11`).
    pub wrap_suite: SidecarWrapSuiteIdentifier,
    /// `AES-256-CTR` IV/counter bit-field layout.
    pub counter_layout: CounterLayout,
    /// Canonical wire framing selector for `PieceGeometryProduct` and `GroupIndexProduct`.
    pub geometry_wire_encoding: PieceGeometryWireEncoding,
    /// Wire integer width for `PieceGeometry` total byte extent.
    pub extent_wire_width: ExtentWireWidth,
    /// Active deployment verified-streaming commitment scheme.
    pub deployment_commitment_scheme: CommitmentSchemeId,
    /// Canonical wire framing selector for Merkle commitment products.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Canonical wire framing selector for `SwarmLocatorProduct` sidecar locators.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Option C1 plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Single-transport or multi-homed sidecar locator set classification.
    pub locator_set_kind: SidecarLocatorSetKind,
    /// Full-bundle versus single-group verified-slice validation scope.
    pub target_scope: SidecarValidationTargetScope,
}

/// Closed sum of stage plan parameters across all four [`SidecarStageOperationKind`] operations.
///
/// # Examples
///
/// ```
/// // Covers: CR-06, CR-11, EC-01, BRANCH-FORM-AND-PLAN-PROJECTIONS-AND-INHERITANCE, BRANCH-FORM-VALIDATE-AND-RESOLVE-OUTPUT-ADMITTED
/// // Contract: SidecarStagePlanParams::resolve_output_form deterministically computes SidecarStageOutputForm and inherited slot bindings from plan parameters and input forms alone.
/// // Arrange: matching FirstFinderEscrow C12MpCat5Asset Kmac256OptionH1 SidecarWrapPlanParams and SidecarWrapInputForm.
/// // Act: validate plan parameters, resolve SidecarStageOutputForm, and inspect inherited_slot_bindings.
/// // Assert: output resolves to Kmac256SixtyFourIvSixtyFour and C12MpCat5AssetKmac256 with non-empty slot inheritance bindings.
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
///     WrappedPieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
/// use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};
/// use sidecar_stage_port::declaration::{
///     KeyCustodyLifecycleMode, SidecarKeySlotForm, SidecarPieceGroupKeySlotForm,
///     SidecarStageDeclarationError, SidecarStageInputForm, SidecarStageOperationKind,
///     SidecarStageOutputForm, SidecarStagePlanParams, SidecarWrapInputForm,
///     SidecarWrapOutputForm, SidecarWrapPlanParams,
/// };
/// use sidecar_stage_port::derivation_context::{DerivationContextForm, DerivationRole};
///
/// // Arrange
/// let plan = SidecarStagePlanParams::WrapPieceGroupKey(SidecarWrapPlanParams {
///     authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     encapsulated_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
///     piece_group_key_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
/// });
/// let input = SidecarStageInputForm::WrapPieceGroupKey(SidecarWrapInputForm {
///     wrap_context_form: DerivationContextForm::ParameterSetGroup {
///         role: DerivationRole::SidecarKeyWrap,
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         credential_form: CredentialForm::C12MpCat5Asset,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     },
///     encapsulated_key_slot: SidecarKeySlotForm {
///         credential_form: CredentialForm::C12MpCat5Asset,
///         custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
///     },
///     piece_group_key_slot: SidecarPieceGroupKeySlotForm {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         custody_mode: KeyCustodyLifecycleMode::MultiUseInMemory,
///     },
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     group_index_form: GroupIndexForm::EvmAbi,
///     capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
/// });
///
/// // Act
/// let validated_plan = plan.validate()?;
/// let output = validated_plan.resolve_output_form(input)?;
///
/// // Assert
/// assert_eq!(output.operation_kind(), SidecarStageOperationKind::WrapPieceGroupKey);
/// assert!(!output.inherited_slot_bindings().is_empty());
/// assert_eq!(
///     output,
///     SidecarStageOutputForm::WrapPieceGroupKey(SidecarWrapOutputForm {
///         wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
///         sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///     })
/// );
/// # Ok::<(), SidecarStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStagePlanParams {
    /// Stage plan parameters for piece-group key wrapping.
    WrapPieceGroupKey(SidecarWrapPlanParams),
    /// Stage plan parameters for piece-group key unwrapping.
    UnwrapPieceGroupKey(SidecarUnwrapPlanParams),
    /// Stage plan parameters for per-live-parameter-set header-sidecar construction.
    BuildHeaderSidecar(SidecarBuildPlanParams),
    /// Stage plan parameters for pre-decapsulation manifest, hash-card, and sidecar validation.
    ValidateManifestAndSidecar(SidecarValidatePlanParams),
}

/// Closed key-slot form descriptor pairing a [`CredentialForm`] with its [`KeyCustodyLifecycleMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarKeySlotForm {
    /// Governing credential-KEM form fixing [`protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor`].
    pub credential_form: CredentialForm,
    /// Multi-use in-memory versus move-only single-use custody mode.
    pub custody_mode: KeyCustodyLifecycleMode,
}

/// Closed piece-group-key slot form descriptor pairing [`CounterLayout`] with [`KeyCustodyLifecycleMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarPieceGroupKeySlotForm {
    /// `AES-256-CTR` IV/counter bit-field layout fixing [`protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor`].
    pub counter_layout: CounterLayout,
    /// Multi-use in-memory versus move-only single-use custody mode.
    pub custody_mode: KeyCustodyLifecycleMode,
}

/// Closed source-slot form descriptor for [`SidecarStageOperationKind::UnwrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarUnwrapSourceSlotForm {
    /// Unwraps the piece-group key carried inside a per-group [`SidecarEntryFormDescriptor`] entry.
    SidecarEntry(SidecarEntryFormDescriptor),
    /// Unwraps a standalone [`WrappedPieceGroupKeyFormDescriptor`] product under `credential_form`.
    StandaloneWrappedKey {
        /// Closed wrapped piece-group-key form descriptor.
        wrapped_key_form: WrappedPieceGroupKeyFormDescriptor,
        /// Governing credential-KEM form checked against Option H1.
        credential_form: CredentialForm,
    },
}

/// Closed source-slot form descriptor for [`SidecarStageOperationKind::BuildHeaderSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarBuildSourceSlotForm {
    /// Encapsulates per-group capsules and wraps piece-group keys arriving in `piece_group_key_slot`.
    EncapsulateAndWrap {
        /// Piece-group-key input slot form descriptor.
        piece_group_key_slot: SidecarPieceGroupKeySlotForm,
    },
    /// Assembles pre-wrapped per-group sidecar entries conforming to `entry_form`.
    PreWrappedEntries {
        /// Closed per-group sidecar entry form descriptor.
        entry_form: SidecarEntryFormDescriptor,
    },
}

/// Closed verification-carrier slot form descriptor for [`SidecarStageOperationKind::ValidateManifestAndSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarVerificationCarrierForm {
    /// Validates a complete per-parameter-set [`HeaderSidecarBundleForm`].
    FullBundle(HeaderSidecarBundleForm),
    /// Validates a single-group [`MerkleVerifiedSliceForm`] proof carrier and its [`SidecarEntryFormDescriptor`].
    VerifiedGroupSlice {
        /// Closed verified-slice form descriptor (`MerkleObjectRole::Sidecar`).
        slice_form: MerkleVerifiedSliceForm,
        /// Closed per-group sidecar entry form descriptor.
        entry_form: SidecarEntryFormDescriptor,
    },
}

/// Closed input form descriptor bundle for [`SidecarStageOperationKind::WrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarWrapInputForm {
    /// Closed `DerivationRole::SidecarKeyWrap` derivation-context form descriptor.
    pub wrap_context_form: DerivationContextForm,
    /// Encapsulated-key input slot form descriptor.
    pub encapsulated_key_slot: SidecarKeySlotForm,
    /// Piece-group-key input slot form descriptor.
    pub piece_group_key_slot: SidecarPieceGroupKeySlotForm,
    /// Deployment-identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Parameter-set-digest form descriptor.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Piece-group-index form descriptor.
    pub group_index_form: GroupIndexForm,
    /// Pre-encapsulated per-group capsule form descriptor.
    pub capsule_form: CapsuleFormDescriptor,
}

/// Closed input form descriptor bundle for [`SidecarStageOperationKind::UnwrapPieceGroupKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarUnwrapInputForm {
    /// Closed `DerivationRole::SidecarKeyWrap` derivation-context form descriptor.
    pub wrap_context_form: DerivationContextForm,
    /// Encapsulated-key input slot form descriptor.
    pub encapsulated_key_slot: SidecarKeySlotForm,
    /// Sidecar-entry or standalone wrapped-key source slot form descriptor.
    pub unwrap_source_slot: SidecarUnwrapSourceSlotForm,
    /// Deployment-identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Parameter-set-digest form descriptor.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Piece-group-index form descriptor.
    pub group_index_form: GroupIndexForm,
}

/// Closed input form descriptor bundle for [`SidecarStageOperationKind::BuildHeaderSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarBuildInputForm {
    /// Closed `DerivationRole::SidecarKeyWrap` derivation-context form descriptor.
    pub wrap_context_form: DerivationContextForm,
    /// Optional capsule-coin / KEM-encapsulation derivation-context form descriptor (`Some` on `EncapsulateAndWrap`).
    pub kem_encapsulation_context_form: Option<DerivationContextForm>,
    /// Compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Deployment-identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Multi-use versus single-use custody mode of the deployment-identifier input.
    pub deployment_id_custody: KeyCustodyLifecycleMode,
    /// Public parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Manifest piece-geometry form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Piece-group-index form descriptor.
    pub group_index_form: GroupIndexForm,
    /// Ciphertext Merkle-root form descriptor.
    pub ciphertext_root_form: MerkleRootForm,
    /// Option C1 plaintext-commitment Merkle-root form descriptor.
    pub plaintext_commitment_form: MerkleRootForm,
    /// Per-group source slot form descriptor (`EncapsulateAndWrap` vs `PreWrappedEntries`).
    pub build_source_slot: SidecarBuildSourceSlotForm,
    /// Optional `Keyed`-mode verification-secret form descriptor (`Some` iff `PlaintextRootDisclosureMode::Keyed`).
    pub keyed_verification_secret_form: Option<MerkleVerificationSecretForm>,
}

/// Closed input form descriptor bundle for [`SidecarStageOperationKind::ValidateManifestAndSidecar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SidecarValidateInputForm {
    /// Authenticated deployment hash-card form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Optional `IC-09` release-compatibility-set form descriptor.
    pub release_compatibility_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Compatibility-statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Deployment-identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Live parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Manifest piece-geometry form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Optional target piece-group-index form descriptor (`Some` iff `SingleGroupVerifiedSlice`).
    pub group_index_form: Option<GroupIndexForm>,
    /// Per-live-set sidecar Merkle-root form descriptor.
    pub sidecar_root_form: MerkleRootForm,
    /// Single-transport or multi-homed sidecar locator set classification.
    pub locator_set_kind: SidecarLocatorSetKind,
    /// Canonical wire framing selector for sidecar `SwarmLocatorProduct`s.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Full-bundle or single-group verified-slice carrier form descriptor.
    pub verification_carrier_form: SidecarVerificationCarrierForm,
}

/// Closed sum of input form descriptors across all four [`SidecarStageOperationKind`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarStageInputForm {
    /// Input form descriptors for piece-group key wrapping.
    WrapPieceGroupKey(SidecarWrapInputForm),
    /// Input form descriptors for piece-group key unwrapping.
    UnwrapPieceGroupKey(SidecarUnwrapInputForm),
    /// Input form descriptors for per-live-parameter-set header-sidecar construction.
    BuildHeaderSidecar(SidecarBuildInputForm),
    /// Input form descriptors for pre-decapsulation manifest, hash-card, and sidecar validation.
    ValidateManifestAndSidecar(SidecarValidateInputForm),
}

pub use super::interface_member::{
    HeaderSidecarBundleForm, SidecarInnerCapabilityExpectations, SidecarOutputFieldInheritance,
    SidecarStageMemberDeclaration, SidecarStageMemberDeclarationConstructorParams,
    SidecarStageOutputForm, SidecarUnwrapOutputForm, SidecarWrapOutputForm,
    ValidatedSidecarGateForm,
};
